use std::io::Cursor;
use std::time::Duration;
use futures_util::future::join_all;
use m3u8_rs::Playlist;
use reqwest::Client;
use url::Url;

/// Resolves a relative or absolute variant URL against the base master playlist URL,
/// preserving any signed query parameters (e.g., CloudFront Expires, Signature, Key-Pair-Id).
pub fn resolve_variant_url(base_str: &str, variant_uri: &str) -> Option<String> {
    let base = Url::parse(base_str).ok()?;
    let query = base.query().map(|q| q.to_string());

    if let Ok(direct_url) = Url::parse(variant_uri) {
        if direct_url.query().is_none() && query.is_some() {
            let mut resolved = direct_url;
            resolved.set_query(query.as_deref());
            return Some(resolved.to_string());
        }
        return Some(direct_url.to_string());
    }

    let mut resolved = base.join(variant_uri).ok()?;
    if resolved.query().is_none() && query.is_some() {
        resolved.set_query(query.as_deref());
    }
    Some(resolved.to_string())
}

async fn process_hls_trailer(client: &Client, url_str: &str) -> Option<String> {
    let resp = client
        .get(url_str)
        .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() {
        return None;
    }

    let bytes = resp.bytes().await.ok()?;
    match m3u8_rs::parse_playlist_res(&bytes) {
        Ok(Playlist::MasterPlaylist(master)) => {
            let mut eligible: Vec<_> = master
                .variants
                .into_iter()
                .filter(|v| {
                    v.resolution
                        .as_ref()
                        .map(|r| r.height >= 1080)
                        .unwrap_or(false)
                })
                .collect();

            if eligible.is_empty() {
                tracing::debug!("[TrailerGuard] Skipping HLS (no variant >= 1080p): {url_str}");
                return None;
            }

            // Sort descending: highest resolution first, then highest bandwidth
            eligible.sort_by(|a, b| {
                let a_h = a.resolution.as_ref().map(|r| r.height).unwrap_or(0);
                let b_h = b.resolution.as_ref().map(|r| r.height).unwrap_or(0);
                b_h.cmp(&a_h).then_with(|| b.bandwidth.cmp(&a.bandwidth))
            });

            let chosen = &eligible[0];
            let resolved = resolve_variant_url(url_str, &chosen.uri)?;
            tracing::info!(
                "[TrailerGuard] Upgraded HLS trailer to 1080p+ ({}x{}, bw: {}): {resolved}",
                chosen.resolution.as_ref().map(|r| r.width).unwrap_or(0),
                chosen.resolution.as_ref().map(|r| r.height).unwrap_or(0),
                chosen.bandwidth
            );
            Some(resolved)
        }
        Ok(Playlist::MediaPlaylist(_)) => {
            // Standalone media playlist
            Some(url_str.to_string())
        }
        Err(e) => {
            tracing::warn!("[TrailerGuard] Failed to parse m3u8: {e}");
            None
        }
    }
}

async fn process_mp4_trailer(client: &Client, url_str: &str) -> Option<String> {
    let resp = client
        .get(url_str)
        .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        .header("Range", "bytes=0-32767")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        return None;
    }

    let bytes = resp.bytes().await.ok()?;
    let size = bytes.len() as u64;
    let cursor = Cursor::new(bytes);

    if let Ok(reader) = mp4::Mp4Reader::read_header(cursor, size) {
        for track in reader.tracks().values() {
            if let Ok(mp4::TrackType::Video) = track.track_type() {
                if track.height() >= 1080 {
                    tracing::info!(
                        "[TrailerGuard] Verified MP4 resolution >= 1080p ({}x{}): {url_str}",
                        track.width(),
                        track.height()
                    );
                    return Some(url_str.to_string());
                } else {
                    tracing::debug!(
                        "[TrailerGuard] Skipping MP4 (height {} < 1080): {url_str}",
                        track.height()
                    );
                    return None;
                }
            }
        }
    }
    None
}

/// Evaluates a single trailer URL: skips MKV, upgrades/filters HLS to >=1080p, checks MP4 >=1080p.
pub async fn evaluate_trailer(client: &Client, url_str: &str) -> Option<String> {
    let trimmed = url_str.trim();
    if trimmed.is_empty() {
        return None;
    }

    let parsed_url = Url::parse(trimmed).ok()?;
    let path = parsed_url.path().to_ascii_lowercase();

    // 1. Unsupported or unverified formats (e.g. MKV, WebM): discard immediately
    if path.ends_with(".mkv") || path.ends_with(".webm") {
        tracing::debug!("[TrailerGuard] Discarding unsupported/unverified format trailer: {trimmed}");
        return None;
    }

    // 2. HLS stream: parse master playlist and extract >= 1080p variant
    if path.ends_with(".m3u8") {
        return process_hls_trailer(client, trimmed).await;
    }

    // 3. MP4 container: verify resolution >= 1080p
    if path.ends_with(".mp4") {
        return process_mp4_trailer(client, trimmed).await;
    }

    None
}

/// Concurrently filters and upgrades a list of raw trailer URLs to verified >= 1080p quality.
pub async fn filter_and_upgrade_trailers(
    client: &Client,
    raw_trailers: Vec<String>,
) -> Vec<String> {
    if raw_trailers.is_empty() {
        return Vec::new();
    }

    let futures: Vec<_> = raw_trailers
        .into_iter()
        .map(|url| async move { evaluate_trailer(client, &url).await })
        .collect();

    let results = join_all(futures).await;
    let mut verified = Vec::new();
    for res in results.into_iter().flatten() {
        if !verified.contains(&res) {
            verified.push(res);
        }
    }
    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_variant_url() {
        let base = "https://cdn.example.com/mc/vi123/hls/master.m3u8?Expires=9999&Signature=xyz";
        let variant = "sub_8000k.m3u8";
        let resolved = resolve_variant_url(base, variant).unwrap();
        assert_eq!(
            resolved,
            "https://cdn.example.com/mc/vi123/hls/sub_8000k.m3u8?Expires=9999&Signature=xyz"
        );
    }

    #[test]
    fn test_mkv_and_webm_skipped() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = Client::new();
        let mkv_res = rt.block_on(evaluate_trailer(&client, "https://example.com/trailer.mkv"));
        assert!(mkv_res.is_none());
        let webm_res = rt.block_on(evaluate_trailer(&client, "https://example.com/trailer.webm"));
        assert!(webm_res.is_none());
    }
}

