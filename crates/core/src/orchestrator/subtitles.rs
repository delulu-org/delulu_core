use axum::response::sse::Event;
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::addons::query::{authorize, query_subtitles};
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::AddonRepository;
use crate::net::OutboundPolicy;
use crate::orchestrator::cache::MediaCacheManager;
use crate::orchestrator::models::{AddonFailure, UiSubtitleItem};
use crate::orchestrator::{
    capable_addons, channel_to_sse_stream, send_sse_error, sse_done_event,
};
use crate::security::ApiKeyVault;
use dad_local_core::DadRequest;

pub struct SubtitleMerger;

impl SubtitleMerger {
    /// Stream every subtitle link for a title over SSE with live URL deduplication
    /// (first arrived wins; identical `lang_code` with distinct URLs survives).
    ///
    /// - Cached stream-declared links (`stream_subtitles_key`) are emitted immediately.
    /// - If `subtitles_key` (20-minute TTL) hits, cached subtitle-addon tracks are
    ///   emitted immediately without re-querying addons.
    /// - On miss, `has_subtitle_capability` addons run concurrently and stream
    ///   incrementally as each addon responds.
    pub fn resolve_subtitles_sse(
        addon_repo: Arc<dyn AddonRepository>,
        vault: Arc<ApiKeyVault>,
        storage: FileStorageManager,
        outbound: OutboundPolicy,
        cache: MediaCacheManager,
        req: DadRequest,
    ) -> impl Stream<Item = std::result::Result<Event, Infallible>> + Send {
        let (tx, rx) = mpsc::channel::<Event>(64);

        tokio::spawn(async move {
            let cache_key =
                MediaCacheManager::subtitles_key(req.media_type, req.tmdb_id, req.s, req.e);
            let stream_key =
                MediaCacheManager::stream_subtitles_key(req.media_type, req.tmdb_id, req.s, req.e);

            let mut seen_urls: HashSet<String> = HashSet::new();
            let mut emitted_total: usize = 0;

            // 1. Stream-declared links indexed during `/streams` fan-out arrive first.
            let stream_tracks = match cache.get::<Vec<UiSubtitleItem>>(&stream_key).await {
                Ok(Some(items)) => items,
                Ok(None) => Vec::new(),
                Err(e) => {
                    tracing::warn!(
                        "[Orchestrator] Failed to read stream-declared subtitles: {e}"
                    );
                    Vec::new()
                }
            };

            for track in stream_tracks {
                if !seen_urls.insert(track.url.trim().to_string()) {
                    continue;
                }
                if let Ok(data_str) = serde_json::to_string(&track) {
                    if tx
                        .send(Event::default().event("subtitle").data(data_str))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    emitted_total += 1;
                }
            }

            // 2. Check the 20-minute subtitle-addon cache.
            if let Ok(Some(cached_tracks)) = cache.get::<Vec<UiSubtitleItem>>(&cache_key).await {
                tracing::debug!("[Orchestrator] Cache HIT for subtitles key '{}'", cache_key);
                for track in cached_tracks {
                    if !seen_urls.insert(track.url.trim().to_string()) {
                        continue;
                    }
                    if let Ok(data_str) = serde_json::to_string(&track) {
                        if tx
                            .send(Event::default().event("subtitle").data(data_str))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        emitted_total += 1;
                    }
                }
                let _ = tx.send(sse_done_event(emitted_total, &[])).await;
                return;
            }

            tracing::debug!(
                "[Orchestrator] Cache MISS for subtitles key '{}', querying addons",
                cache_key
            );

            // 3. Identify enabled, subtitle-capable addons.
            let candidates =
                match capable_addons(&addon_repo, &vault, |addon| addon.has_subtitle_capability)
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        send_sse_error(&tx, &e).await;
                        return;
                    }
                };

            if candidates.is_empty() {
                let _ = tx.send(sse_done_event(emitted_total, &[])).await;
                return;
            }

            let mut failures: Vec<AddonFailure> = Vec::new();
            let mut addon_tracks: Vec<UiSubtitleItem> = Vec::new();
            let mut seen_addon_urls: HashSet<String> = HashSet::new();
            let mut client_disconnected = false;

            let mut futures = FuturesUnordered::new();

            for addon in candidates {
                let mut addon_req = req.clone();
                if let Err(e) = authorize(&addon, &vault, &mut addon_req) {
                    failures.push(AddonFailure {
                        addon_id: addon.addon_id.clone(),
                        addon_name: addon.name.clone(),
                        capability: "subtitles".to_string(),
                        message: e.to_string(),
                    });
                    continue;
                }

                let addon_storage = storage.clone();
                futures.push(async move {
                    let sub_res =
                        query_subtitles(&addon, &addon_storage, &addon_req, outbound).await;
                    (addon, sub_res)
                });
            }

            // Each subtitle addon owns its post-permit 3.5s timeout so queued waves
            // never suffer false timeouts.
            while let Some((addon, res)) = futures.next().await {
                match res {
                    Ok(items) => {
                        let tracks =
                            UiSubtitleItem::collect(&addon.addon_id, &addon.name, items);
                        for track in tracks {
                            let url_key = track.url.trim().to_string();
                            if seen_addon_urls.insert(url_key.clone()) {
                                addon_tracks.push(track.clone());
                            }
                            if !seen_urls.insert(url_key) {
                                continue;
                            }
                            if let Ok(data_str) = serde_json::to_string(&track) {
                                if tx
                                    .send(Event::default().event("subtitle").data(data_str))
                                    .await
                                    .is_err()
                                {
                                    client_disconnected = true;
                                    break;
                                }
                                emitted_total += 1;
                            }
                        }
                        if client_disconnected {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "[Orchestrator] Subtitle fetch failed for addon '{}': {e}",
                            addon.addon_id
                        );
                        failures.push(AddonFailure {
                            addon_id: addon.addon_id,
                            addon_name: addon.name,
                            capability: "subtitles".to_string(),
                            message: e.to_string(),
                        });
                    }
                }
            }
            drop(futures);

            if client_disconnected {
                return;
            }

            // 4. Cache the subtitle-addon half for 20 minutes.
            if !addon_tracks.is_empty() {
                if let Err(e) = cache
                    .set(
                        &cache_key,
                        "subtitles",
                        &addon_tracks,
                        crate::orchestrator::cache::SUBTITLES_CACHE_TTL_SECS,
                    )
                    .await
                {
                    tracing::warn!("[Orchestrator] Failed to cache subtitles: {e}");
                }
            }

            let _ = tx.send(sse_done_event(emitted_total, &failures)).await;
        });

        channel_to_sse_stream(rx)
    }
}
