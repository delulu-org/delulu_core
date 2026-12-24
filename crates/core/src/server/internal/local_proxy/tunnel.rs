use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::{stream, Stream, StreamExt};
use reqwest::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use super::headers::build_browser_headers;
use super::rewriter::rewrite_hls_playlist;
use super::store::StreamProxyStore;
use crate::error::{AppError, Result};
use crate::net::outbound::MAX_PLAYLIST_BYTES;
use crate::net::OutboundPolicy;

const PEEK_SNIFF_MIN_BYTES: usize = 192;
const BOUNDED_RANGE_FALLBACK_CHUNK: u64 = 2 * 1024 * 1024;

fn bounded_fallback_range_header(
    range_header: Option<&str>,
    status: StatusCode,
) -> Option<String> {
    let should_retry = match (range_header, status) {
        (Some(_), StatusCode::INTERNAL_SERVER_ERROR) => true,
        (None, StatusCode::RANGE_NOT_SATISFIABLE | StatusCode::INTERNAL_SERVER_ERROR) => true,
        _ => false,
    };
    if !should_retry {
        return None;
    }
    let bounded_end = |start: u64| start.saturating_add(BOUNDED_RANGE_FALLBACK_CHUNK - 1);
    match range_header {
        None => Some(format!("bytes=0-{}", bounded_end(0))),
        Some(raw) => {
            let spec = raw.trim().strip_prefix("bytes=")?;
            let (s, e) = spec.split_once('-')?;
            let start = s.trim().parse::<u64>().ok()?;
            let cap_end = bounded_end(start);
            let end_str = e.trim();
            if !end_str.is_empty() {
                let req_end = end_str.parse::<u64>().ok()?;
                if req_end <= cap_end {
                    return None;
                }
            }
            Some(format!("bytes={start}-{cap_end}"))
        }
    }
}

fn is_extm3u_prefix(bytes: &[u8]) -> bool {
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    without_bom.trim_ascii_start().starts_with(b"#EXTM3U")
}

fn sniff_disguised_media_mime(bytes: &[u8]) -> &'static str {
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if without_bom.trim_ascii_start().starts_with(b"WEBVTT") {
        return "text/vtt";
    }
    if bytes.len() >= 8
        && matches!(
            &bytes[4..8],
            b"ftyp" | b"moov" | b"moof" | b"styp" | b"sidx" | b"mdat" | b"free" | b"emsg" | b"prft"
        )
    {
        return "video/mp4";
    }
    if bytes.first() == Some(&0x47) && (bytes.len() <= 188 || bytes[188] == 0x47) {
        return "video/mp2t";
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return "video/x-matroska";
    }
    "application/octet-stream"
}

type BoxedUpstreamStream = Pin<Box<dyn Stream<Item = std::result::Result<Bytes, reqwest::Error>> + Send>>;

struct TrackedByteStream {
    inner: BoxedUpstreamStream,
    store: Arc<StreamProxyStore>,
    token: String,
}

impl TrackedByteStream {
    fn new(inner: BoxedUpstreamStream, store: Arc<StreamProxyStore>, token: String) -> Self {
        store.on_stream_start(&token);
        Self { inner, store, token }
    }
}

impl Stream for TrackedByteStream {
    type Item = std::result::Result<Bytes, reqwest::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl Drop for TrackedByteStream {
    fn drop(&mut self) {
        self.store.on_stream_end(&self.token);
    }
}

/// Forward an HTTP request to upstream with zero-copy stream body, CORS headers,
/// and byte-range support (RFC 7233) for video player seeking.
///
/// Tracks the live HTTP response body via `proxy_store.on_stream_start` / `Drop`
/// so active readers remain observable and disconnects immediately update idle state.
pub async fn tunnel_upstream(
    proxy_store: Arc<StreamProxyStore>,
    token: &str,
    upstream_url: &str,
    in_headers: &HeaderMap,
    custom_headers: Option<&BTreeMap<String, String>>,
    policy: OutboundPolicy,
) -> Result<Response> {
    tunnel_upstream_with_hls(
        proxy_store,
        token,
        upstream_url,
        in_headers,
        custom_headers,
        policy,
        None,
        false,
    )
    .await
}

/// Forward an upstream request while optionally content-sniffing disguised `#EXTM3U`
/// playlists (e.g. extensionless or `image/jpeg`-spoofed manifests) and normalizing
/// misleading `image/*` MIME headers on binary media segments.
#[allow(clippy::too_many_arguments)]
pub async fn tunnel_upstream_with_hls(
    proxy_store: Arc<StreamProxyStore>,
    token: &str,
    upstream_url: &str,
    in_headers: &HeaderMap,
    custom_headers: Option<&BTreeMap<String, String>>,
    policy: OutboundPolicy,
    rewrite_prefix: Option<&str>,
    normalize_spoofed_media: bool,
) -> Result<Response> {
    // 1. Inject browser headers merged with custom provider headers
    let mut forward_headers = HeaderMap::new();
    let headers = build_browser_headers(upstream_url, custom_headers);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            forward_headers.insert(name, val);
        }
    }

    let range_header = in_headers.get(RANGE).and_then(|r| r.to_str().ok());

    // 2. Dispatch upstream request through safe outbound streaming guard
    let mut upstream_resp =
        crate::net::safe_stream_upstream(upstream_url, &forward_headers, range_header, policy)
            .await
            .map_err(|e| AppError::Internal(format!("Proxy upstream connection error: {e}")))?;

    let mut status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    // Some CDNs (e.g. Cloudflare Workers serving chunked .jpg video blobs) crash with 500 on
    // open-ended `Range: bytes=<start>-` or 416 on un-ranged GETs; retry once with a 2 MiB window.
    if let Some(bounded_range) = bounded_fallback_range_header(range_header, status) {
        if let Ok(retry_resp) = crate::net::safe_stream_upstream(
            upstream_url,
            &forward_headers,
            Some(&bounded_range),
            policy,
        )
        .await
        {
            upstream_resp = retry_resp;
            status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    if status.is_client_error() || status.is_server_error() {
        tracing::warn!(
            "[LocalProxy] Upstream returned {} (range={:?}) for {}",
            status,
            range_header,
            upstream_url
        );
    }

    let final_url = upstream_resp.url().to_string();
    let upstream_headers = upstream_resp.headers().clone();
    let content_len = upstream_resp.content_length();
    let ct_lower = upstream_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let is_mpegurl_ct = ct_lower.contains("mpegurl");
    let is_spoofed_image_ct = normalize_spoofed_media && ct_lower.starts_with("image/");
    // MPV/FFmpeg probes playlists with `Range: bytes=0-`; allow full-from-start requests so disguised manifests still rewrite.
    let is_full_from_start_range = range_header
        .map(|r| r.trim().eq_ignore_ascii_case("bytes=0-"))
        .unwrap_or(true);
    let can_be_playlist = rewrite_prefix.is_some()
        && matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT)
        && is_full_from_start_range
        && content_len.is_none_or(|len| len <= MAX_PLAYLIST_BYTES as u64);

    let mut byte_stream: BoxedUpstreamStream = Box::pin(upstream_resp.bytes_stream());
    let mut sniff_override_ct: Option<&'static str> = None;

    if can_be_playlist || (status.is_success() && is_spoofed_image_ct) {
        let mut peek_buf = Vec::new();
        while peek_buf.len() < PEEK_SNIFF_MIN_BYTES {
            match byte_stream.next().await {
                Some(Ok(chunk)) => {
                    peek_buf.extend_from_slice(&chunk);
                    if peek_buf.len() > MAX_PLAYLIST_BYTES {
                        break;
                    }
                }
                Some(Err(e)) => {
                    return Err(AppError::Internal(format!(
                        "Proxy upstream read error: {e}"
                    )));
                }
                None => break,
            }
        }

        if can_be_playlist && (is_mpegurl_ct || is_extm3u_prefix(&peek_buf)) {
            if peek_buf.len() > MAX_PLAYLIST_BYTES {
                return Err(AppError::Validation(format!(
                    "Playlist response exceeds maximum allowed size of {} bytes",
                    MAX_PLAYLIST_BYTES
                )));
            }
            while let Some(next_res) = byte_stream.next().await {
                let chunk = next_res.map_err(|e| {
                    AppError::Internal(format!("Proxy upstream playlist read error: {e}"))
                })?;
                if peek_buf.len() + chunk.len() > MAX_PLAYLIST_BYTES {
                    return Err(AppError::Validation(format!(
                        "Playlist response exceeds maximum allowed size of {} bytes",
                        MAX_PLAYLIST_BYTES
                    )));
                }
                peek_buf.extend_from_slice(&chunk);
            }
            let body_text = String::from_utf8(peek_buf).map_err(|e| {
                AppError::Validation(format!("Playlist payload is not valid UTF-8: {e}"))
            })?;
            let rewritten = rewrite_hls_playlist(
                &body_text,
                &final_url,
                token,
                rewrite_prefix.unwrap_or("/api/v1/stream/proxy"),
                proxy_store.secret(),
            );
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/vnd.apple.mpegurl")
                .header("Access-Control-Allow-Origin", "*")
                .header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
                .header("Access-Control-Allow-Headers", "*")
                .header("Cache-Control", "no-cache")
                .body(Body::from(rewritten))
                .map_err(|e| AppError::Internal(format!("Failed to build playlist response: {e}")));
        }

        if is_spoofed_image_ct {
            sniff_override_ct = Some(sniff_disguised_media_mime(&peek_buf));
        }
        if !peek_buf.is_empty() {
            let prefix_stream = stream::once(std::future::ready(Ok(Bytes::from(peek_buf))));
            byte_stream = Box::pin(prefix_stream.chain(byte_stream));
        }
    }

    let mut out_builder = Response::builder()
        .status(status)
        .header("Access-Control-Allow-Origin", "*")
        .header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        .header("Access-Control-Allow-Headers", "*")
        .header(
            "Access-Control-Expose-Headers",
            "Content-Length, Content-Range, Accept-Ranges",
        )
        .header(ACCEPT_RANGES, "bytes");

    if let Some(mime) = sniff_override_ct {
        out_builder = out_builder.header(CONTENT_TYPE, mime);
    } else if let Some(ct) = upstream_headers.get(CONTENT_TYPE) {
        out_builder = out_builder.header(CONTENT_TYPE, ct);
    }
    if let Some(cl) = upstream_headers.get(CONTENT_LENGTH) {
        out_builder = out_builder.header(CONTENT_LENGTH, cl);
    }
    if let Some(cr) = upstream_headers.get(CONTENT_RANGE) {
        out_builder = out_builder.header(CONTENT_RANGE, cr);
    }
    if let Some(cc) = upstream_headers.get(reqwest::header::CACHE_CONTROL) {
        out_builder = out_builder.header(axum::http::header::CACHE_CONTROL, cc);
    }

    let stream = TrackedByteStream::new(byte_stream, proxy_store, token.to_string());
    out_builder
        .body(Body::from_stream(stream))
        .map_err(|e| AppError::Internal(format!("Failed to build proxy response: {e}")))
}
