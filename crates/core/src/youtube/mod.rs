pub mod client;
pub mod handlers;
pub mod innertube;
pub mod parser;
pub mod remux;
pub mod signature;
pub mod store;
pub mod types;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use chrono::Utc;
use rand::Rng;
use serde::Serialize;

use crate::server::client_side::AppState;
use remux::{CodecPreference, Session};
use store::YOUTUBE_STORE;
use types::CachedExtractedUrls;

/// When `false`, always use our zero-copy fMP4->HLS remuxer first (CORS-safe + ABR).
const PREFER_DIRECT_YOUTUBE_HLS: bool = false;

/// 1-hour persistent disk cache TTL for extracted YouTube URLs.
pub const YT_EXTRACT_CACHE_TTL_SECS: i64 = 3600;
const MAX_BATCH_IDS: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedTrailerItem {
    pub video_id: String,
    pub url: Option<String>,
    pub is_hls: bool,
    pub source: Option<&'static str>,
}

fn cache_key(video_id: &str) -> String {
    format!("yt:extract:{video_id}")
}

fn min_url_expire(urls: &[&str]) -> Option<i64> {
    urls.iter()
        .filter_map(|raw| url::Url::parse(raw).ok())
        .filter_map(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "expire")
                .and_then(|(_, v)| v.parse::<i64>().ok())
        })
        .min()
}

async fn extract_and_cache(state: &AppState, video_id: &str) -> Result<CachedExtractedUrls> {
    let key = cache_key(video_id);
    if let Ok(Some(cached)) = state.orchestrator.cache().get::<CachedExtractedUrls>(&key).await {
        if cached.expires_at > Utc::now().timestamp() {
            return Ok(cached);
        }
    }

    let _guard = YOUTUBE_STORE.extract_lock().lock().await;

    // Re-check after acquiring lock in case a concurrent caller just populated it.
    if let Ok(Some(cached)) = state.orchestrator.cache().get::<CachedExtractedUrls>(&key).await {
        if cached.expires_at > Utc::now().timestamp() {
            return Ok(cached);
        }
    }

    let info = innertube::extract_video(YOUTUBE_STORE.client(), video_id).await?;

    let video_urls: Vec<String> = info
        .formats
        .iter()
        .filter(|f| f.is_video && !f.is_audio && f.is_mp4)
        .filter_map(|f| f.url.clone())
        .collect();

    let audio_url = info
        .formats
        .iter()
        .filter(|f| f.is_audio && !f.is_video && f.is_mp4 && f.url.is_some())
        .max_by_key(|f| f.bitrate.unwrap_or(0))
        .and_then(|f| f.url.clone());

    let now = Utc::now().timestamp();
    let mut url_refs: Vec<&str> = video_urls.iter().map(String::as_str).collect();
    if let Some(ref a) = audio_url {
        url_refs.push(a.as_str());
    }
    if let Some(ref h) = info.hls_manifest_url {
        url_refs.push(h.as_str());
    }

    let upstream_cap = min_url_expire(&url_refs)
        .map(|exp| exp - 300)
        .unwrap_or(now + YT_EXTRACT_CACHE_TTL_SECS);
    let ttl = (upstream_cap - now).clamp(60, YT_EXTRACT_CACHE_TTL_SECS);
    let expires_at = now + ttl;

    let cached = CachedExtractedUrls {
        hls_manifest_url: info.hls_manifest_url,
        video_urls,
        audio_url,
        expires_at,
    };

    if let Err(e) = state
        .orchestrator
        .cache()
        .set(&key, "youtube_trailer", &cached, ttl)
        .await
    {
        tracing::warn!("[YouTube] Failed to persist 1hr cache for {video_id}: {e}");
    }

    Ok(cached)
}

/// Sequentially resolve up to 5 YouTube video IDs/URLs with 1-hour SQLite disk caching,
/// bot-resistant pacing between uncached extractions, and per-item error isolation.
pub async fn resolve_trailers(
    state: &AppState,
    raw_ids: &[String],
    base_url: &str,
) -> Vec<ResolvedTrailerItem> {
    let mut results = Vec::with_capacity(raw_ids.len().min(MAX_BATCH_IDS));
    let base = base_url.trim_end_matches('/');

    for (idx, raw) in raw_ids.iter().take(MAX_BATCH_IDS).enumerate() {
        let Ok(video_id) = parser::extract_video_id(raw) else {
            results.push(ResolvedTrailerItem {
                video_id: raw.clone(),
                url: None,
                is_hls: false,
                source: None,
            });
            continue;
        };

        let key = cache_key(&video_id);
        let cache_hit = state
            .orchestrator
            .cache()
            .get::<CachedExtractedUrls>(&key)
            .await
            .ok()
            .flatten()
            .filter(|c| c.expires_at > Utc::now().timestamp());

        let extracted = match cache_hit {
            Some(c) => Ok(c),
            None => {
                if idx > 0 {
                    let jitter_ms = rand::thread_rng().gen_range(250..=500);
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                }
                extract_and_cache(state, &video_id).await
            }
        };

        let item = match extracted {
            Ok(data) => {
                let can_remux = !data.video_urls.is_empty() && data.audio_url.is_some();
                if PREFER_DIRECT_YOUTUBE_HLS {
                    if let Some(hls) = data.hls_manifest_url {
                        ResolvedTrailerItem {
                            video_id,
                            url: Some(hls),
                            is_hls: true,
                            source: Some("youtube_hls"),
                        }
                    } else if can_remux {
                        let tok = YOUTUBE_STORE.mint_token(&video_id);
                        ResolvedTrailerItem {
                            url: Some(format!("{base}/api/v1/stream/youtube/{video_id}/master.m3u8?token={tok}")),
                            video_id,
                            is_hls: true,
                            source: Some("youtube_remux"),
                        }
                    } else {
                        ResolvedTrailerItem { video_id, url: None, is_hls: false, source: None }
                    }
                } else if can_remux {
                    let tok = YOUTUBE_STORE.mint_token(&video_id);
                    ResolvedTrailerItem {
                        url: Some(format!("{base}/api/v1/stream/youtube/{video_id}/master.m3u8?token={tok}")),
                        video_id,
                        is_hls: true,
                        source: Some("youtube_remux"),
                    }
                } else if let Some(hls) = data.hls_manifest_url {
                    ResolvedTrailerItem {
                        video_id,
                        url: Some(hls),
                        is_hls: true,
                        source: Some("youtube_hls"),
                    }
                } else {
                    ResolvedTrailerItem { video_id, url: None, is_hls: false, source: None }
                }
            }
            Err(e) => {
                tracing::warn!("[YouTube] Extraction failed for {video_id}: {e}");
                ResolvedTrailerItem {
                    video_id,
                    url: None,
                    is_hls: false,
                    source: None,
                }
            }
        };
        results.push(item);
    }

    results
}

/// Lazily create and cache the fMP4->HLS `Session` when a player requests `master.m3u8`.
pub async fn get_or_init_session(state: &AppState, video_id: &str) -> Result<Arc<Session>> {
    if let Some(existing) = YOUTUBE_STORE.get_session(video_id) {
        return Ok(existing);
    }

    let init_lock = YOUTUBE_STORE.session_init_lock(video_id).await;
    let _guard = init_lock.lock().await;

    if let Some(existing) = YOUTUBE_STORE.get_session(video_id) {
        return Ok(existing);
    }

    let extracted = extract_and_cache(state, video_id).await?;
    let audio_url = extracted
        .audio_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("No MP4 audio stream available for {video_id}"))?;
    if extracted.video_urls.is_empty() {
        bail!("No MP4 video streams available for {video_id}");
    }

    let session = Session::new(
        YOUTUBE_STORE.client(),
        &extracted.video_urls,
        audio_url,
        CodecPreference::Avc,
    )
    .await?;

    Ok(YOUTUBE_STORE.insert_session(video_id, session, extracted.expires_at))
}
