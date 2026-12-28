use axum::body::Body;
use axum::extract::State;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;

use super::parser;
use super::remux::{Fragment, TrackKind};
use super::store::YOUTUBE_STORE;
use super::{get_or_init_session, resolve_trailers};
use crate::error::AppError;
use crate::server::client_side::AppState;
use crate::server::extract::{Path, Query};

#[derive(Debug, Deserialize, Default)]
pub struct YouTubeTokenQuery {
    pub token: Option<String>,
}

fn verify_youtube_request(raw_id: &str, query: &YouTubeTokenQuery) -> Result<(String, String), Response> {
    let video_id = parser::extract_video_id(raw_id)
        .map_err(|_| err_response(StatusCode::BAD_REQUEST, "invalid video_id"))?;
    let token = query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| err_response(StatusCode::UNAUTHORIZED, "missing capability token"))?;
    if !YOUTUBE_STORE.verify_token(&video_id, token) {
        return Err(err_response(StatusCode::FORBIDDEN, "invalid capability token"));
    }
    Ok((video_id, token.to_string()))
}

#[derive(Debug, Deserialize)]
pub struct ResolveTrailersRequest {
    pub video_ids: Vec<String>,
}

/// `POST /api/v1/trailer/resolve`
/// Accepts `{ "video_ids": [...] }` (1 for Details, up to 5 for Home Hero) and
/// resolves them sequentially with a 1-hour SQLite disk cache and lazy remux URLs.
pub async fn resolve_trailers_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResolveTrailersRequest>,
) -> std::result::Result<impl IntoResponse, AppError> {
    if req.video_ids.is_empty() {
        return Err(AppError::Validation("video_ids must not be empty".into()));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty())
        .unwrap_or("127.0.0.1");
    let base_url = format!("http://{host}");

    let results = resolve_trailers(&state, &req.video_ids, &base_url).await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "results": results
    })))
}

fn playlist_response(body: String) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/vnd.apple.mpegurl"),
            (header::CACHE_CONTROL, "no-cache, no-store"),
        ],
        body,
    )
        .into_response()
}

fn err_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, msg.into()).into_response()
}

/// `GET /api/v1/stream/youtube/{video_id}/master.m3u8`
/// Lazily indexes `ftyp + moov + sidx` on first playback request.
pub async fn youtube_master_handler(
    State(state): State<AppState>,
    Path(video_id): Path<String>,
    Query(query): Query<YouTubeTokenQuery>,
) -> Response {
    let (video_id, token) = match verify_youtube_request(&video_id, &query) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match get_or_init_session(&state, &video_id).await {
        Ok(session) => playlist_response(session.master_playlist(&token)),
        Err(e) => {
            tracing::warn!("[YouTubeRemux] master.m3u8 failed for {video_id}: {e}");
            err_response(StatusCode::BAD_GATEWAY, format!("YouTube remux init failed: {e}"))
        }
    }
}

/// `GET /api/v1/stream/youtube/{video_id}/{variant}/index.m3u8`
pub async fn youtube_playlist_handler(
    State(state): State<AppState>,
    Path((video_id, variant)): Path<(String, String)>,
    Query(query): Query<YouTubeTokenQuery>,
) -> Response {
    let (video_id, token) = match verify_youtube_request(&video_id, &query) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let session = match get_or_init_session(&state, &video_id).await {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::BAD_GATEWAY, format!("{e}")),
    };
    let Some(track) = session.track(&variant) else {
        return err_response(StatusCode::NOT_FOUND, "unknown variant");
    };
    playlist_response(session.media_playlist(track, &token))
}

/// `GET /api/v1/stream/youtube/{video_id}/{variant}/init.mp4`
pub async fn youtube_init_handler(
    State(state): State<AppState>,
    Path((video_id, variant)): Path<(String, String)>,
    Query(query): Query<YouTubeTokenQuery>,
) -> Response {
    let (video_id, _) = match verify_youtube_request(&video_id, &query) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let session = match get_or_init_session(&state, &video_id).await {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::BAD_GATEWAY, format!("{e}")),
    };
    let Some(track) = session.track(&variant) else {
        return err_response(StatusCode::NOT_FOUND, "unknown variant");
    };
    let mut resp = Response::new(Body::from(track.init.clone()));
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(match track.kind {
            TrackKind::Video => "video/mp4",
            TrackKind::Audio => "audio/mp4",
        }),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(track.init.len()));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600, immutable"),
    );
    resp
}

/// `GET /api/v1/stream/youtube/{video_id}/{variant}/{file}`
pub async fn youtube_segment_handler(
    State(state): State<AppState>,
    Path((video_id, variant, file)): Path<(String, String, String)>,
    Query(query): Query<YouTubeTokenQuery>,
) -> Response {
    let (video_id, _) = match verify_youtube_request(&video_id, &query) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let session = match get_or_init_session(&state, &video_id).await {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::BAD_GATEWAY, format!("{e}")),
    };
    let Some(track) = session.track(&variant) else {
        return err_response(StatusCode::NOT_FOUND, "unknown variant");
    };
    let Some(index) = file
        .strip_suffix(".m4s")
        .and_then(|s| s.parse::<usize>().ok())
    else {
        return err_response(StatusCode::NOT_FOUND, "segment name must be <index>.m4s");
    };
    let Some(fragment) = track.fragments.get(index) else {
        return err_response(StatusCode::NOT_FOUND, "segment index out of range");
    };

    match open_upstream_range(YOUTUBE_STORE.client(), &track.url, fragment).await {
        Ok(upstream) => {
            let stream = upstream.bytes_stream().map(|chunk| {
                chunk.map_err(|e| std::io::Error::other(format!("upstream stream error: {e}")))
            });
            let mut resp = Response::new(Body::from_stream(stream));
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(match track.kind {
                    TrackKind::Video => "video/mp4",
                    TrackKind::Audio => "audio/mp4",
                }),
            );
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(fragment.size));
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("none"));
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600, immutable"),
            );
            resp
        }
        Err(e) => {
            tracing::warn!("[YouTubeRemux] segment {video_id}/{variant}/{index} failed: {e}");
            err_response(StatusCode::BAD_GATEWAY, format!("upstream error: {e}"))
        }
    }
}

async fn open_upstream_range(
    client: &wreq::Client,
    url: &str,
    fragment: &Fragment,
) -> anyhow::Result<wreq::Response> {
    if fragment.size == 0 {
        anyhow::bail!("empty segment fragment");
    }
    let end = fragment
        .offset
        .checked_add(fragment.size)
        .and_then(|s| s.checked_sub(1))
        .ok_or_else(|| anyhow::anyhow!("segment range overflow"))?;
    let resp = client
        .get(url)
        .header("Range", format!("bytes={}-{end}", fragment.offset))
        .send()
        .await?;
    let status = resp.status();
    if status != wreq::StatusCode::PARTIAL_CONTENT
        && !(status == wreq::StatusCode::OK && fragment.offset == 0)
    {
        anyhow::bail!("upstream HTTP {status}");
    }
    Ok(resp)
}
