use axum::response::sse::Event;
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::addons::query::{authorize, query_streams};
use crate::config::ServerEndpoint;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::net::OutboundPolicy;
use crate::orchestrator::cache::MediaCacheManager;
use crate::orchestrator::models::{AddonFailure, UiStreamItem, UiSubtitleItem};
use crate::orchestrator::{
    capable_addons, channel_to_sse_stream, send_sse_error, sse_done_event,
};
use crate::security::ApiKeyVault;
use crate::server::internal::local_proxy::{
    generate_proxy_token, StreamProxySession, StreamProxyStore,
};
use crate::torrent::{TorrentStreamSession, TorrentStreamStore};
use dad_local_core::{DadRequest, DadStreamType, StreamItem};

pub struct StreamAggregator;

impl StreamAggregator {
    /// Fan-out concurrent queries to all eligible stream-capable addons and emit
    /// clean UI shelf items incrementally over SSE without waiting for slow addons.
    ///
    /// No cross-addon deduplication is applied to streams so addon identity and
    /// user choice remain intact. Subtitle links declared on stream items are
    /// extracted, URL-deduplicated, and cached for `/subtitles` rather than sent
    /// on `/streams`.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_streams_sse(
        addon_repo: Arc<dyn AddonRepository>,
        vault: Arc<ApiKeyVault>,
        storage: FileStorageManager,
        outbound: OutboundPolicy,
        cache: MediaCacheManager,
        proxy_store: Arc<StreamProxyStore>,
        torrent_store: Arc<TorrentStreamStore>,
        endpoint: ServerEndpoint,
        req: DadRequest,
    ) -> impl Stream<Item = std::result::Result<Event, Infallible>> + Send {
        let (tx, rx) = mpsc::channel::<Event>(64);

        tokio::spawn(async move {
            let cache_key = MediaCacheManager::streams_key(req.media_type, req.tmdb_id, req.s, req.e);

            // 1. Check 20-minute stream cache
            if let Ok(Some(cached)) = cache.get::<Vec<UiStreamItem>>(&cache_key).await {
                tracing::debug!("[Orchestrator] Cache HIT for streams key '{}'", cache_key);
                let total = cached.len();
                for item in cached {
                    if let Ok(data_str) = serde_json::to_string(&item) {
                        if tx
                            .send(Event::default().event("stream").data(data_str))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                let _ = tx.send(sse_done_event(total, &[])).await;
                return;
            }

            tracing::debug!(
                "[Orchestrator] Cache MISS for streams key '{}', querying addons",
                cache_key
            );

            // 2. Identify enabled, stream-capable addons
            let candidates = match capable_addons(&addon_repo, &vault, |addon| {
                addon.has_direct_stream_capability || addon.has_torrent_capability
            })
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    send_sse_error(&tx, &e).await;
                    return;
                }
            };

            if candidates.is_empty() {
                tracing::warn!("[Orchestrator] No authorized stream-capable addons available");
                let _ = tx.send(sse_done_event(0, &[])).await;
                return;
            }

            // 3. Fan-out concurrent queries and emit each addon's streams as it finishes.
            // Each addon owns its own post-permit timeout, so queued waves never false-timeout.
            let mut failures: Vec<AddonFailure> = Vec::new();
            let mut stream_subtitle_tracks: Vec<UiSubtitleItem> = Vec::new();
            let mut seen_sub_urls: HashSet<String> = HashSet::new();
            let mut aggregated: Vec<UiStreamItem> = Vec::new();
            let mut client_disconnected = false;

            let mut futures = FuturesUnordered::new();

            for addon in candidates {
                let mut addon_req = req.clone();
                if let Err(e) = authorize(&addon, &vault, &mut addon_req) {
                    failures.push(AddonFailure {
                        addon_id: addon.addon_id.clone(),
                        addon_name: addon.name.clone(),
                        capability: "streams".to_string(),
                        message: e.to_string(),
                    });
                    continue;
                }

                let addon_storage = storage.clone();
                futures.push(async move {
                    let items_res = query_streams(&addon, &addon_storage, &addon_req, outbound).await;
                    (addon, items_res)
                });
            }

            while let Some((addon, res)) = futures.next().await {
                match res {
                    Ok(items) => {
                        tracing::info!(
                            "[Orchestrator] Addon '{}' returned {} stream candidates",
                            addon.addon_id,
                            items.len()
                        );

                        for (idx, item) in items.into_iter().enumerate() {
                            let (ui_item, tracks) = Self::transform_to_ui_item_with_tracks(
                                &addon,
                                item,
                                idx,
                                &endpoint,
                                &proxy_store,
                                &torrent_store,
                            )
                            .await;

                            for track in tracks {
                                if seen_sub_urls.insert(track.url.trim().to_string()) {
                                    stream_subtitle_tracks.push(track);
                                }
                            }

                            if let Ok(data_str) = serde_json::to_string(&ui_item) {
                                if tx
                                    .send(Event::default().event("stream").data(data_str))
                                    .await
                                    .is_err()
                                {
                                    client_disconnected = true;
                                    break;
                                }
                            }
                            aggregated.push(ui_item);
                        }
                        if client_disconnected {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "[Orchestrator] Stream fetch failed for addon '{}': {e}",
                            addon.addon_id
                        );
                        failures.push(AddonFailure {
                            addon_id: addon.addon_id,
                            addon_name: addon.name,
                            capability: "streams".to_string(),
                            message: e.to_string(),
                        });
                    }
                }
            }
            drop(futures);

            if client_disconnected {
                return;
            }

            // 4. Save aggregated streams and extracted subtitles to their 20-minute caches
            if !aggregated.is_empty() {
                let cache_ttl = crate::orchestrator::cache::STREAM_RESPONSE_CACHE_TTL_SECS;
                if let Err(e) = cache
                    .set(&cache_key, "streams", &aggregated, cache_ttl)
                    .await
                {
                    tracing::warn!("[Orchestrator] Failed to cache streams: {e}");
                }

                // Write even if empty to clear stale stream-declared subtitles for this title.
                let subtitle_key = MediaCacheManager::stream_subtitles_key(
                    req.media_type, req.tmdb_id, req.s, req.e,
                );
                if let Err(e) = cache
                    .set(
                        &subtitle_key,
                        "subtitles",
                        &stream_subtitle_tracks,
                        crate::orchestrator::cache::SUBTITLES_CACHE_TTL_SECS,
                    )
                    .await
                {
                    tracing::warn!(
                        "[Orchestrator] Failed to cache stream-declared subtitles: {e}"
                    );
                }
            }

            let _ = tx.send(sse_done_event(aggregated.len(), &failures)).await;
        });

        channel_to_sse_stream(rx)
    }

    /// Transform raw StreamItem from SDK contract into a clean UI shelf item.
    /// If stream requires proxying (`needs_proxy: true`), generates a 64-char SHA-256 token,
    /// stores the upstream session in the persistent database, and emits the proxy playback URL.
    /// If stream is torrent (`stream_type: "torrent"`), generates an on-demand torrent playback URL
    /// (`/api/v1/stream/torrent/{info_hash}/{file_idx}`) and persists session metadata (trackers, name).
    pub async fn transform_to_ui_item(
        addon: &InstalledAddonRecord,
        item: StreamItem,
        index: usize,
        endpoint: &ServerEndpoint,
        proxy_store: &Arc<StreamProxyStore>,
        torrent_store: &Arc<TorrentStreamStore>,
    ) -> UiStreamItem {
        Self::transform_to_ui_item_with_tracks(
            addon,
            item,
            index,
            endpoint,
            proxy_store,
            torrent_store,
        )
        .await
        .0
    }

    async fn transform_to_ui_item_with_tracks(
        addon: &InstalledAddonRecord,
        mut item: StreamItem,
        _index: usize,
        endpoint: &ServerEndpoint,
        proxy_store: &Arc<StreamProxyStore>,
        torrent_store: &Arc<TorrentStreamStore>,
    ) -> (UiStreamItem, Vec<UiSubtitleItem>) {
        let is_proxied = item.needs_proxy.unwrap_or(false);
        let subtitle_tracks = UiSubtitleItem::collect(
            &addon.addon_id,
            &addon.name,
            item.subtitles.take().unwrap_or_default(),
        );

        let playback_url = match item.item_type {
            DadStreamType::Direct => {
                if is_proxied {
                    if let Some(upstream_url) = &item.stream_url {
                        if !crate::net::is_valid_media_url(upstream_url) {
                            tracing::warn!(
                                "[Orchestrator] Discarding invalid proxied stream URL from addon '{}': {}",
                                addon.addon_id, upstream_url
                            );
                            None
                        } else {
                            let headers = item.headers.clone().unwrap_or_default();
                            let token = generate_proxy_token(
                                proxy_store.secret(),
                                &addon.addon_id,
                                upstream_url,
                                &headers,
                            );
                            let now = chrono::Utc::now().timestamp();

                            let session = StreamProxySession {
                                token: token.clone(),
                                addon_id: addon.addon_id.clone(),
                                stream_url: upstream_url.clone(),
                                headers,
                                media_format: item.media_format.clone(),
                                created_at: now,
                            };

                            if let Err(e) = proxy_store.insert_session(session).await {
                                tracing::warn!("[Orchestrator] Failed to register proxy session: {e}");
                            }

                            let base_url = endpoint.base_url();
                            let is_hls = item
                                .media_format
                                .as_deref()
                                .map(|f| f.eq_ignore_ascii_case("hls"))
                                .unwrap_or(false)
                                || upstream_url.contains(".m3u8");

                            if is_hls {
                                Some(format!(
                                    "{}/api/v1/stream/proxy/{}/master.m3u8",
                                    base_url, token
                                ))
                            } else {
                                Some(format!("{}/api/v1/stream/proxy/{}", base_url, token))
                            }
                        }
                    } else {
                        None
                    }
                } else if let Some(direct_url) = item.stream_url {
                    if crate::net::is_valid_media_url(&direct_url) {
                        Some(direct_url)
                    } else {
                        tracing::warn!(
                            "[Orchestrator] Discarding invalid direct play URL from addon '{}': {}",
                            addon.addon_id, direct_url
                        );
                        None
                    }
                } else {
                    None
                }
            }
            DadStreamType::Torrent => {
                if let Some(info_hash) = &item.info_hash {
                    let clean_hash = info_hash.trim().to_lowercase();
                    let file_idx = item.file_idx.unwrap_or(0);
                    let now = chrono::Utc::now().timestamp();

                    let session = TorrentStreamSession {
                        info_hash: clean_hash.clone(),
                        file_idx,
                        title: Some(item.title.clone()),
                        addon_name: addon.name.clone(),
                        trackers: item.trackers.clone().unwrap_or_default(),
                        created_at: now,
                        last_accessed_at: now,
                    };

                    if let Err(e) = torrent_store.register_session(session).await {
                        tracing::warn!(
                            "[Orchestrator] Failed to persist torrent stream session: {e}"
                        );
                    }

                    let base_url = endpoint.base_url();
                    let token = torrent_store.mint_capability_token(&clean_hash, file_idx);
                    Some(format!(
                        "{}/api/v1/stream/torrent/{}/{}?token={}",
                        base_url, clean_hash, file_idx, token
                    ))
                } else {
                    None
                }
            }
        };

        let formatted_size = item.size_gb.map(|gb| {
            if gb >= 1.0 {
                format!("{:.2} GB", gb)
            } else {
                format!("{:.0} MB", gb * 1024.0)
            }
        });

        let ui_item = UiStreamItem {
            title: item.title,
            addon_name: addon.name.clone(),
            stream_type: item.item_type.into(),
            playback_url,
            info_hash: item.info_hash,
            file_idx: item.file_idx,
            seeders: item.seeders,
            trackers: item.trackers,
            resolution: item.resolution,
            media_format: item.media_format,
            codec: item.codec,
            hdr_format: item.hdr_format,
            audio_format: item.audio_format,
            audio_languages: item.audio_languages,
            size_gb: item.size_gb,
            formatted_size,
        };

        (ui_item, subtitle_tracks)
    }
}


