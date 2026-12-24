use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use reqwest::Url;
use serde_json::json;

use super::headers::build_browser_headers;
use super::rewriter::{rewrite_hls_playlist, verify_and_decode_segment_url};
use super::tunnel::tunnel_upstream_with_hls;
use crate::error::AppError;
use crate::server::client_side::AppState;
use crate::server::extract::Path;

/// The single error envelope for the proxy.
///
/// The proxy answers a media player, but it must still fail in the same shape as
/// the rest of the API: `{ ok: false, error: { code, message } }`. Before this,
/// each failure built its own ad-hoc body (`{ "error": "..." }`, sometimes with a
/// stray `token` or `upstream_url`), so a client could not branch on a failure
/// without string-matching prose.
fn proxy_err(status: StatusCode, code: &str, message: impl std::fmt::Display) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        json!({
            "ok": false,
            "error": { "code": code, "message": message.to_string() }
        })
        .to_string(),
    )
        .into_response()
}

/// Handler for root stream proxy endpoint: `GET /api/v1/stream/proxy/{token}`
pub async fn stream_proxy_root_handler(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    dispatch_stream_proxy(state, &token, None, &headers).await
}

/// Handler for subpath stream proxy endpoint: `GET /api/v1/stream/proxy/{token}/{*subpath}`
/// Handles HLS playlists (`master.m3u8`), direct filenames (`video.mp4`), and segments (`seg/{b64}`).
pub async fn stream_proxy_subpath_handler(
    State(state): State<AppState>,
    Path((token, subpath)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    dispatch_stream_proxy(state, &token, Some(&subpath), &headers).await
}

async fn dispatch_stream_proxy(
    state: AppState,
    token: &str,
    subpath: Option<&str>,
    req_headers: &HeaderMap,
) -> Response {
    // 1. Look up stream session in memory / SQLite
    let session = match state.proxy_store.get_session(token).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return proxy_err(
                StatusCode::NOT_FOUND,
                "stream_session_not_found",
                "Stream session not found or expired",
            );
        }
        Err(e) => {
            return proxy_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("Session store error: {e}"),
            );
        }
    };

    // 2. Handle HLS segment route: `seg/{token_b64}`
    if let Some(sub) = subpath {
        if let Some(seg_b64) = sub.strip_prefix("seg/") {
            // Constant-time HMAC signature verification BEFORE any network I/O
            let upstream_seg_url = match verify_and_decode_segment_url(
                state.proxy_store.secret(),
                &session.token,
                seg_b64,
            ) {
                Ok(url) => url,
                Err(e) => {
                    return AppError::Forbidden(format!(
                        "Segment URL signature verification failed: {e}"
                    ))
                    .into_response();
                }
            };

            // Enforce host match before forwarding custom session auth headers
            let session_origin_host = Url::parse(&session.stream_url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
            let target_host = Url::parse(&upstream_seg_url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

            let headers_to_forward =
                if session_origin_host.is_some() && session_origin_host == target_host {
                    Some(&session.headers)
                } else {
                    None
                };

            // Acquire concurrency semaphore permit
            let _permit = match state.proxy_store.semaphore().acquire().await {
                Ok(p) => p,
                Err(_) => {
                    return proxy_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "proxy_busy",
                        "Proxy upstream concurrency limit reached",
                    );
                }
            };

            // Tunnel segment or content-sniff disguised child HLS playlists (e.g. image/jpeg or extensionless URLs).
            return match tunnel_upstream_with_hls(
                state.proxy_store.clone(),
                &session.token,
                &upstream_seg_url,
                req_headers,
                headers_to_forward,
                state.config.outbound,
                Some("/api/v1/stream/proxy"),
                true,
            )
            .await
            {
                Ok(resp) => resp,
                Err(e) => proxy_err(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    format!("Segment tunnel error: {e}"),
                ),
            };
        }
    }

    // 3. Determine if stream is HLS
    let is_hls = session
        .media_format
        .as_deref()
        .map(|f| f.eq_ignore_ascii_case("hls"))
        .unwrap_or(false)
        || session.stream_url.contains(".m3u8")
        || subpath
            .map(|s| s.ends_with(".m3u8") || s.contains("m3u8"))
            .unwrap_or(false);

    if is_hls {
        // Fetch and rewrite HLS playlist through guarded outbound client
        let mut forward_headers = HeaderMap::new();
        let browser_headers = build_browser_headers(&session.stream_url, Some(&session.headers));
        for (k, v) in browser_headers {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_str(&v),
            ) {
                forward_headers.insert(name, val);
            }
        }

        match crate::net::safe_fetch_playlist(
            &session.stream_url,
            Some(&forward_headers),
            state.config.outbound,
        )
        .await
        {
            Ok((status, _resp_headers, body_text)) => {
                if !status.is_success() {
                    return proxy_err(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        format!(
                            "Upstream playlist returned status {status} for {}",
                            session.stream_url
                        ),
                    );
                }

                let rewritten = rewrite_hls_playlist(
                    &body_text,
                    &session.stream_url,
                    token,
                    "/api/v1/stream/proxy",
                    state.proxy_store.secret(),
                );

                Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "application/vnd.apple.mpegurl")
                    .header("Access-Control-Allow-Origin", "*")
                    .header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
                    .header("Access-Control-Allow-Headers", "*")
                    .header("Cache-Control", "no-cache")
                    .body(axum::body::Body::from(rewritten))
                    .unwrap_or_else(|_| {
                        (StatusCode::INTERNAL_SERVER_ERROR, "Response build error").into_response()
                    })
            }
            Err(e) => proxy_err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("Upstream request failed: {e}"),
            ),
        }
    } else {
        // 4. Direct stream (MP4/MKV/etc.) with Range seeking + fallback disguised-HLS sniffing
        match tunnel_upstream_with_hls(
            state.proxy_store.clone(),
            &session.token,
            &session.stream_url,
            req_headers,
            Some(&session.headers),
            state.config.outbound,
            Some("/api/v1/stream/proxy"),
            true,
        )
        .await
        {
            Ok(resp) => resp,
            Err(e) => proxy_err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("Stream tunnel error: {e}"),
            ),
        }
    }
}
