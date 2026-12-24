//! Querying a Stremio addon: resolve TMDB to IMDb, GET the addon's own
//! `/stream` or `/subtitles` route, translate the response into DAD types.
//!
//! Stremio JSON never leaves this module. Everything returned here is a
//! [`StreamItem`] / [`SubtitleItem`], so the orchestrator, the cache, the proxy
//! and the UI keep seeing the contract they already know.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use dad_local_core::{
    DadRequest, DadStreamType, MediaType, StreamItem, SubtitleFormat, SubtitleItem,
};
use dashmap::DashMap;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::error::{AppError, Result};
use crate::net::{is_valid_media_url, safe_get_or_post, OutboundPolicy};

/// The public TMDB -> IMDb resolver Delulu has always used for this mapping.
const ID_API_BASE: &str = "https://id-api.not-phoenix.workers.dev/tmdb";
const ID_CACHE_TTL_SECS: i64 = 24 * 3600;

static IMDB_CACHE: OnceLock<DashMap<(String, u32), (String, i64)>> = OnceLock::new();

fn imdb_cache() -> &'static DashMap<(String, u32), (String, i64)> {
    IMDB_CACHE.get_or_init(DashMap::new)
}

#[derive(Deserialize)]
struct IdResponse {
    #[serde(default)]
    found: bool,
    #[serde(default)]
    imdb_id: Option<String>,
}

/// Resolve the request's TMDB id to an IMDb id, or `None` when the title has no
/// IMDb entry. Network and 5xx failures are errors so the orchestrator records
/// them as a per-addon failure instead of silently returning no streams.
async fn resolve_imdb_id(
    req: &DadRequest,
    addon_id: &str,
    policy: OutboundPolicy,
) -> Result<Option<String>> {
    let kind = match req.media_type {
        MediaType::Movie => "movie",
        MediaType::Tv => "tv",
    };
    let key = (kind.to_string(), req.tmdb_id);

    if let Some(hit) = imdb_cache().get(&key) {
        if chrono::Utc::now().timestamp() - hit.1 < ID_CACHE_TTL_SECS {
            return Ok(Some(hit.0.clone()));
        }
        drop(hit);
        imdb_cache().remove(&key);
    }

    let url = format!("{ID_API_BASE}/{kind}/{}", req.tmdb_id);
    let resp = safe_get_or_post(
        reqwest::Method::GET,
        &url,
        None,
        None,
        Some(Duration::from_secs(3)),
        policy,
    )
    .await
    .map_err(|e| {
        tracing::warn!(
            "[stremio] IMDb id lookup failed for addon '{addon_id}', {kind}/{}: {e}",
            req.tmdb_id
        );
        AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("IMDb id lookup failed: {e}"),
        }
    })?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("IMDb id lookup returned HTTP {}", resp.status()),
        });
    }

    let body: IdResponse = resp.json().await.map_err(|e| AppError::AddonExecution {
        addon_id: addon_id.to_string(),
        message: format!("IMDb id lookup returned an invalid body: {e}"),
    })?;

    let found = body.found;
    let Some(imdb_id) = body.imdb_id.filter(|id| found && is_imdb_id(id)) else {
        return Ok(None);
    };

    imdb_cache().insert(key, (imdb_id.clone(), chrono::Utc::now().timestamp()));
    Ok(Some(imdb_id))
}

fn is_imdb_id(value: &str) -> bool {
    value.len() > 2 && value.starts_with("tt") && value[2..].chars().all(|c| c.is_ascii_digit())
}

fn stremio_id(imdb_id: &str, req: &DadRequest) -> String {
    match req.media_type {
        MediaType::Movie => imdb_id.to_string(),
        MediaType::Tv => match (req.s, req.e) {
            (Some(s), Some(e)) => format!("{imdb_id}:{s}:{e}"),
            (Some(s), None) => format!("{imdb_id}:{s}"),
            (None, _) => imdb_id.to_string(),
        },
    }
}

fn media_segment(req: &DadRequest) -> &'static str {
    match req.media_type {
        MediaType::Movie => "movie",
        MediaType::Tv => "series",
    }
}

async fn get_json(
    url: &str,
    timeout: Duration,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<Option<Value>> {
    let resp = safe_get_or_post(reqwest::Method::GET, url, None, None, Some(timeout), policy)
        .await
        .map_err(|e| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: e.to_string(),
        })?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.chars().take(512).collect();
        return Err(AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("Stremio addon returned HTTP {status}: {snippet}"),
        });
    }

    resp.json()
        .await
        .map(Some)
        .map_err(|e| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("Stremio addon returned invalid JSON: {e}"),
        })
}

#[derive(Deserialize)]
struct StreamsResponse {
    #[serde(default)]
    streams: Vec<StremioStream>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StremioStream {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    info_hash: Option<String>,
    #[serde(default)]
    file_idx: Option<u64>,
    #[serde(default)]
    sources: Option<Vec<String>>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    behavior_hints: Option<StremioStreamHints>,
    #[serde(default)]
    video_size: Option<u64>,
    #[serde(default)]
    subtitles: Option<Vec<StremioSubtitle>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StremioStreamHints {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    video_size: Option<u64>,
    #[serde(default)]
    proxy_headers: Option<StremioProxyHeaders>,
}

#[derive(Deserialize, Default)]
struct StremioProxyHeaders {
    #[serde(default)]
    request: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct SubtitlesResponse {
    #[serde(default)]
    subtitles: Vec<StremioSubtitle>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StremioSubtitle {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    subtitle_file_name: Option<String>,
}

pub async fn fetch_streams(
    base_url: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<Vec<StreamItem>> {
    req.validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let Some(imdb_id) = resolve_imdb_id(req, addon_id, policy).await? else {
        return Ok(Vec::new());
    };

    let url = format!(
        "{}/stream/{}/{}.json",
        base_url.trim_end_matches('/'),
        media_segment(req),
        stremio_id(&imdb_id, req)
    );

    let Some(val) = get_json(&url, Duration::from_secs(10), policy, addon_id).await? else {
        return Ok(Vec::new());
    };
    let response: StreamsResponse =
        serde_json::from_value(val).map_err(|e| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("Stremio stream response has an invalid shape: {e}"),
        })?;

    Ok(response
        .streams
        .iter()
        .filter_map(|stream| translate_stream(stream, addon_id))
        .collect())
}

pub async fn fetch_subtitles(
    base_url: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<Vec<SubtitleItem>> {
    req.validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let Some(imdb_id) = resolve_imdb_id(req, addon_id, policy).await? else {
        return Ok(Vec::new());
    };

    let url = format!(
        "{}/subtitles/{}/{}.json",
        base_url.trim_end_matches('/'),
        media_segment(req),
        stremio_id(&imdb_id, req)
    );

    let Some(val) = get_json(&url, Duration::from_secs(8), policy, addon_id).await? else {
        return Ok(Vec::new());
    };
    let response: SubtitlesResponse =
        serde_json::from_value(val).map_err(|e| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("Stremio subtitle response has an invalid shape: {e}"),
        })?;

    Ok(response
        .subtitles
        .iter()
        .enumerate()
        .filter_map(|(index, sub)| translate_subtitle(sub, addon_id, index))
        .collect())
}

fn translate_stream(stream: &StremioStream, addon_id: &str) -> Option<StreamItem> {
    let title = stream
        .title
        .as_deref()
        .or(stream.name.as_deref())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("Stream")
        .to_string();

    let hints = stream.behavior_hints.as_ref();
    let text = format!(
        "{} {}",
        stream.name.as_deref().unwrap_or_default(),
        stream.title.as_deref().unwrap_or_default()
    );

    let media_format = hints
        .and_then(|h| h.filename.as_deref())
        .and_then(extension_of)
        .and_then(|ext| video_format_from_extension(&ext))
        .or_else(|| stream.url.as_deref().and_then(url_video_format));
    let size_gb = hints
        .and_then(|h| h.video_size)
        .or(stream.video_size)
        .map(bytes_to_gb)
        .or_else(|| parse_size_gb(&text));
    let subtitles: Vec<SubtitleItem> = stream
        .subtitles
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .filter_map(|(index, sub)| translate_subtitle(sub, addon_id, index))
        .collect();

    let common = StreamItem {
        title,
        media_format,
        resolution: parse_resolution(&text),
        codec: parse_codec(&text),
        hdr_format: parse_hdr(&text),
        audio_format: parse_audio(&text),
        size_gb,
        subtitles: (!subtitles.is_empty()).then_some(subtitles),
        ..Default::default()
    };

    if let Some(url) = stream.url.as_deref() {
        // DAD direct streams require HTTPS. A plain-HTTP URL is not upgraded or
        // proxied here; the item is dropped rather than handed to the player.
        if !is_https_media_url(url) {
            return None;
        }
        let headers = hints.and_then(proxy_headers);
        return Some(StreamItem {
            item_type: DadStreamType::Direct,
            stream_url: Some(url.trim().to_string()),
            needs_proxy: headers.as_ref().map(|_| true),
            headers,
            ..common
        });
    }

    let info_hash = stream.info_hash.as_deref()?;
    if !is_info_hash(info_hash) {
        return None;
    }

    let trackers: Vec<String> = stream
        .sources
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s.strip_prefix("tracker:").map(str::trim))
        .filter(|s| has_tracker_scheme(s))
        .map(str::to_string)
        .collect();

    Some(StreamItem {
        item_type: DadStreamType::Torrent,
        info_hash: Some(info_hash.to_ascii_lowercase()),
        // shortcut: Stremio omits fileIdx for single-file torrents; 0 is the
        // single-file index. Upgrade if a multi-file addon omits it.
        file_idx: Some(stream.file_idx.unwrap_or(0)),
        seeders: parse_seeders(&text),
        trackers: (!trackers.is_empty()).then_some(trackers),
        ..common
    })
}

fn translate_subtitle(sub: &StremioSubtitle, addon_id: &str, index: usize) -> Option<SubtitleItem> {
    let url = unwrap_subtitle_url(sub.url.as_deref()?)?;
    let format = subtitle_format(sub, &url)?;

    let lang_code = sub
        .lang
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.to_ascii_lowercase())
        .unwrap_or_else(|| "und".to_string());
    let language = sub
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(&lang_code)
        .to_string();
    let title = sub
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .or(sub.subtitle_file_name.as_deref())
        .unwrap_or(&language)
        .to_string();
    let id = sub
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| format!("stremio:{addon_id}:{id}"))
        .unwrap_or_else(|| format!("stremio:{addon_id}:{index}"));

    Some(SubtitleItem {
        id,
        url,
        lang_code,
        language,
        title,
        format,
        provider: None,
    })
}

/// Stremio may wrap a subtitle in its own local server, e.g.
/// `http://127.0.0.1:11470/subtitles.vtt?from=https%3A%2F%2F...srt`.
/// That server does not exist in Delulu, so unwrap any `from=` value that is a
/// real http(s) URL. Not limited to 127.0.0.1; some addons use their own host.
fn unwrap_subtitle_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Ok(url) = Url::parse(raw) {
        if let Some(inner) = url
            .query_pairs()
            .find(|(key, _)| key == "from")
            .map(|(_, value)| value.into_owned())
        {
            if is_valid_media_url(&inner) {
                return Some(inner);
            }
        }
    }
    is_valid_media_url(raw).then(|| raw.to_string())
}

fn subtitle_format(sub: &StremioSubtitle, url: &str) -> Option<SubtitleFormat> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(name) = sub.subtitle_file_name.as_deref() {
        candidates.push(name);
    }
    if let Some(label) = sub.label.as_deref() {
        candidates.push(label);
    }
    candidates.push(url);

    for candidate in candidates {
        let Some(ext) = extension_of(candidate) else {
            continue;
        };
        if let Some(format) = format_from_extension(&ext) {
            return Some(format);
        }
        if matches!(ext.as_str(), "sub" | "idx" | "zip" | "gz" | "rar" | "7z") {
            return None;
        }
    }

    // mpv sniffs the real container; the badge just needs a plausible value.
    Some(SubtitleFormat::Srt)
}

fn format_from_extension(ext: &str) -> Option<SubtitleFormat> {
    match ext {
        "vtt" => Some(SubtitleFormat::Vtt),
        "srt" => Some(SubtitleFormat::Srt),
        "ass" => Some(SubtitleFormat::Ass),
        "ssa" => Some(SubtitleFormat::Ssa),
        "ttml" => Some(SubtitleFormat::Ttml),
        "dfxp" => Some(SubtitleFormat::Dfxp),
        _ => None,
    }
}

fn extension_of(value: &str) -> Option<String> {
    let path = value.split(['?', '#']).next().unwrap_or(value);
    let file = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = file.rsplit_once('.')?;
    let ext = ext.trim().to_ascii_lowercase();
    (!ext.is_empty()).then_some(ext)
}

fn url_video_format(url: &str) -> Option<String> {
    extension_of(url).and_then(|ext| video_format_from_extension(&ext))
}

fn video_format_from_extension(ext: &str) -> Option<String> {
    let normalized = match ext {
        "m3u8" => "hls",
        "mp4" | "mkv" | "avi" | "webm" | "ts" | "m2ts" | "mov" => ext,
        _ => return None,
    };
    Some(normalized.to_string())
}

fn proxy_headers(hints: &StremioStreamHints) -> Option<BTreeMap<String, String>> {
    let request = hints.proxy_headers.as_ref()?.request.as_ref()?;
    let headers: BTreeMap<String, String> = request
        .iter()
        .filter(|(name, _)| !is_hop_by_hop(name))
        .filter_map(|(name, value)| {
            value
                .as_str()
                .map(|value| (name.clone(), value.to_string()))
        })
        .collect();
    (!headers.is_empty()).then_some(headers)
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "connection"
            | "transfer-encoding"
            | "upgrade"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "te"
            | "trailer"
    )
}

fn is_https_media_url(url: &str) -> bool {
    is_valid_media_url(url) && Url::parse(url.trim()).is_ok_and(|u| u.scheme() == "https")
}

fn is_info_hash(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn has_tracker_scheme(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, rest)| {
        !rest.is_empty()
            && matches!(
                scheme.to_ascii_lowercase().as_str(),
                "udp" | "tcp" | "wss" | "ws" | "https" | "http"
            )
    })
}

fn bytes_to_gb(bytes: u64) -> f64 {
    let gb = bytes as f64 / 1024f64.powi(3);
    (gb * 100.0).round() / 100.0
}

fn parse_resolution(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    [
        ("2160p", "4k"),
        ("4k", "4k"),
        ("uhd", "4k"),
        ("1440p", "1440p"),
        ("2k", "1440p"),
        ("qhd", "1440p"),
        ("1080p", "1080p"),
        ("fhd", "1080p"),
        ("720p", "720p"),
        ("480p", "480p"),
        ("360p", "360p"),
    ]
    .iter()
    .find(|(needle, _)| lower.contains(needle))
    .map(|(_, value)| value.to_string())
}

fn parse_codec(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("hevc") || lower.contains("h.265") || lower.contains("x265") {
        Some("HEVC".to_string())
    } else if lower.contains("av1") {
        Some("AV1".to_string())
    } else if lower.contains("h.264") || lower.contains("x264") || lower.contains("avc") {
        Some("H.264".to_string())
    } else {
        None
    }
}

fn parse_hdr(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("dolby vision") || lower.contains("dovi") {
        Some("Dolby Vision".to_string())
    } else if lower.contains("hdr10+") {
        Some("HDR10+".to_string())
    } else if lower.contains("hdr10") {
        Some("HDR10".to_string())
    } else if lower.contains("hdr") {
        Some("HDR".to_string())
    } else {
        None
    }
}

fn parse_audio(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase().replace(['.', '_'], " ");
    [
        ("dts-hd ma", "DTS-HD MA"),
        ("dts-hd", "DTS-HD"),
        ("truehd", "TrueHD"),
        ("atmos", "Atmos"),
        ("dd+", "DD+"),
        ("eac3", "DD+"),
        ("ac3", "AC3"),
        ("dts", "DTS"),
        ("flac", "FLAC"),
        ("opus", "Opus"),
        ("aac", "AAC"),
    ]
    .iter()
    .find(|(needle, _)| lower.contains(needle))
    .map(|(_, value)| value.to_string())
}

/// Torrentio puts the swarm count after a person emoji, e.g. `👤 43`.
fn parse_seeders(text: &str) -> Option<u64> {
    ["👤", "👥"].iter().find_map(|marker| {
        let rest = &text[text.find(marker)? + marker.len()..];
        let digits: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse().ok()
    })
}

/// Parse `💾 12.5 GB` / `1.2 TB` / `850 MB` out of a display title.
fn parse_size_gb(text: &str) -> Option<f64> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }

        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        let number: f64 = match text[start..i].parse() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let rest = text[i..].trim_start().to_ascii_uppercase();
        let multiplier = if rest.starts_with("TIB") || rest.starts_with("TB") {
            Some(1024.0)
        } else if rest.starts_with("GIB") || rest.starts_with("GB") {
            Some(1.0)
        } else if rest.starts_with("MIB") || rest.starts_with("MB") {
            Some(1.0 / 1024.0)
        } else {
            None
        };

        if let Some(multiplier) = multiplier {
            let gb = number * multiplier;
            return Some((gb * 100.0).round() / 100.0);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(s: Option<u32>, e: Option<u32>) -> DadRequest {
        DadRequest {
            tmdb_id: 550,
            media_type: MediaType::Tv,
            s,
            e,
            auth: None,
        }
    }

    fn parse_streams(value: Value) -> Vec<StreamItem> {
        let response: StreamsResponse = serde_json::from_value(value).unwrap();
        response
            .streams
            .iter()
            .filter_map(|stream| translate_stream(stream, "torrentio"))
            .collect()
    }

    #[test]
    fn translates_a_torrentio_torrent() {
        let items = parse_streams(json!({
            "streams": [{
                "name": "Torrentio\n4k",
                "title": "Movie.2024.2160p.HEVC.HDR10.DTS-HD.MA 👤 43 💾 12.5 GB",
                "infoHash": "0123456789abcdef0123456789abcdef01234567",
                "fileIdx": 2,
                "sources": ["tracker:udp://tracker.example:6969", "dht:abc"]
            }]
        }));

        let item = &items[0];
        assert_eq!(item.item_type, DadStreamType::Torrent);
        assert_eq!(item.file_idx, Some(2));
        assert_eq!(item.seeders, Some(43));
        assert_eq!(item.size_gb, Some(12.5));
        assert_eq!(item.resolution.as_deref(), Some("4k"));
        assert_eq!(item.codec.as_deref(), Some("HEVC"));
        assert_eq!(item.hdr_format.as_deref(), Some("HDR10"));
        assert_eq!(item.audio_format.as_deref(), Some("DTS-HD MA"));
        assert_eq!(
            item.trackers.as_deref(),
            Some(["udp://tracker.example:6969".to_string()].as_slice())
        );
    }

    #[test]
    fn defaults_a_missing_file_index_to_zero() {
        let items = parse_streams(json!({
            "streams": [{
                "title": "Single file",
                "infoHash": "0123456789abcdef0123456789abcdef01234567"
            }]
        }));
        assert_eq!(items[0].file_idx, Some(0));
    }

    #[test]
    fn drops_torrents_with_a_bad_hash() {
        assert!(parse_streams(json!({
            "streams": [{ "title": "Bad", "infoHash": "not-a-hash" }]
        }))
        .is_empty());
    }

    #[test]
    fn translates_a_direct_https_stream() {
        let items = parse_streams(json!({
            "streams": [{ "title": "Direct", "url": "https://cdn.example/movie.mp4" }]
        }));
        assert_eq!(items[0].item_type, DadStreamType::Direct);
        assert_eq!(
            items[0].stream_url.as_deref(),
            Some("https://cdn.example/movie.mp4")
        );
        assert_eq!(items[0].needs_proxy, None);
    }

    #[test]
    fn drops_http_only_direct_streams() {
        assert!(parse_streams(json!({
            "streams": [{ "title": "Insecure", "url": "http://cdn.example/movie.mp4" }]
        }))
        .is_empty());
    }

    #[test]
    fn keeps_proxy_headers_and_drops_hop_by_hop_ones() {
        let items = parse_streams(json!({
            "streams": [{
                "title": "Proxied",
                "url": "https://cdn.example/movie.mp4",
                "behaviorHints": {
                    "proxyHeaders": {
                        "request": { "Referer": "https://example", "Host": "cdn.example", "X-Empty": null }
                    }
                }
            }]
        }));

        let item = &items[0];
        assert_eq!(item.needs_proxy, Some(true));
        assert_eq!(
            item.headers
                .as_ref()
                .unwrap()
                .get("Referer")
                .map(String::as_str),
            Some("https://example")
        );
        assert!(!item.headers.as_ref().unwrap().contains_key("Host"));
        assert!(!item.headers.as_ref().unwrap().contains_key("X-Empty"));
    }

    #[test]
    fn composes_series_ids() {
        assert_eq!(
            stremio_id("tt0944947", &request(Some(1), Some(1))),
            "tt0944947:1:1"
        );
        assert_eq!(
            stremio_id("tt0944947", &request(Some(1), None)),
            "tt0944947:1"
        );
        assert_eq!(stremio_id("tt0944947", &request(None, None)), "tt0944947");
    }

    #[test]
    fn unwraps_a_local_subtitle_wrapper() {
        assert_eq!(
            unwrap_subtitle_url(
                "http://127.0.0.1:11470/subtitles.vtt?from=https%3A%2F%2Fcdn.example%2Fen.srt"
            )
            .as_deref(),
            Some("https://cdn.example/en.srt")
        );
    }

    #[test]
    fn infers_subtitle_format_from_the_filename_when_the_url_has_none() {
        let sub = StremioSubtitle {
            url: Some("https://opensubtitles.example/download/123".to_string()),
            lang: Some("en".to_string()),
            label: Some("English".to_string()),
            subtitle_file_name: Some("en.srt".to_string()),
            ..Default::default()
        };
        let item = translate_subtitle(&sub, "opensubtitles", 0).unwrap();
        assert_eq!(item.format, SubtitleFormat::Srt);
        assert_eq!(item.lang_code, "en");
    }

    #[test]
    fn drops_unsupported_subtitle_containers() {
        let sub = StremioSubtitle {
            url: Some("https://cdn.example/en.sub".to_string()),
            lang: Some("en".to_string()),
            ..Default::default()
        };
        assert!(translate_subtitle(&sub, "subs", 0).is_none());
    }

    #[test]
    fn defaults_an_extensionless_subtitle_to_srt() {
        let sub = StremioSubtitle {
            url: Some("https://cdn.example/download/123".to_string()),
            lang: Some("en".to_string()),
            ..Default::default()
        };
        assert_eq!(
            translate_subtitle(&sub, "subs", 0).unwrap().format,
            SubtitleFormat::Srt
        );
    }

    #[test]
    fn reads_torrentio_stats_out_of_the_title() {
        assert_eq!(parse_seeders("👤 1234"), Some(1234));
        assert_eq!(parse_size_gb("💾 1.2 TB"), Some(1228.8));
        assert_eq!(parse_size_gb("💾 850 MB"), Some(0.83));
    }
}
