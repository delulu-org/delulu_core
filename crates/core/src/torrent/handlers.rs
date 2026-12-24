use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;

use crate::error::{AppError, Result};
use crate::server::client_side::AppState;
use crate::server::extract::{Path, Query};

#[derive(Debug, Deserialize, Default)]
pub struct TorrentTokenQuery {
    pub token: Option<String>,
}

fn resolve_token(headers: &HeaderMap, query: &TorrentTokenQuery) -> Option<String> {
    if let Some(ref t) = query.token {
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(h) = headers.get("x-capability-token").and_then(|v| v.to_str().ok()) {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = auth.strip_prefix("Bearer ").map(str::trim) {
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }

    None
}

/// Stream a specific file within a torrent by its info_hash and file_idx.
/// Requires an HMAC-signed capability token in query param (?token=) or header.
/// Emits 206 Partial Content for media players upon valid token and range.
pub async fn stream_torrent_handler(
    State(state): State<AppState>,
    Path((info_hash, file_idx)): Path<(String, u64)>,
    Query(query): Query<TorrentTokenQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let clean_hash = info_hash.trim().to_lowercase();

    // 1. Authenticate capability token
    let token = match resolve_token(&headers, &query) {
        Some(t) => t,
        None => {
            return Err(AppError::Unauthorized(
                "Missing required torrent capability token".to_string(),
            ));
        }
    };

    if !state
        .torrent_store
        .verify_capability_token(&clean_hash, file_idx, &token)
    {
        return Err(AppError::Forbidden(
            "Invalid or expired torrent capability token".to_string(),
        ));
    }

    let session = state
        .torrent_store
        .get_session(&clean_hash, file_idx)
        .await?;

    state
        .torrent_engine
        .stream_file(&clean_hash, file_idx, &headers, session.as_ref())
        .await
}

/// Fallback / convenience handler defaulting `file_idx` to 0.
pub async fn stream_torrent_root_handler(
    State(state): State<AppState>,
    Path(info_hash): Path<String>,
    Query(query): Query<TorrentTokenQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    stream_torrent_handler(State(state), Path((info_hash, 0)), Query(query), headers).await
}

/// Retrieve live swarm and buffer stats for a torrent item (all files or whole torrent).
pub async fn stream_torrent_stats_handler(
    State(state): State<AppState>,
    Path(info_hash): Path<String>,
    Query(query): Query<TorrentTokenQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let clean_hash = info_hash.trim().to_lowercase();

    let token = match resolve_token(&headers, &query) {
        Some(t) => t,
        None => {
            return Err(AppError::Unauthorized(
                "Missing required torrent capability token".to_string(),
            ));
        }
    };

    if !state.torrent_store.verify_stats_token(&clean_hash, &token) {
        return Err(AppError::Forbidden(
            "Invalid or expired torrent capability token".to_string(),
        ));
    }

    let stats = state.torrent_engine.get_stats(&clean_hash, None).await?;
    Ok(Json(stats).into_response())
}

/// Retrieve live swarm and buffer stats for a specific file in a torrent.
pub async fn stream_torrent_file_stats_handler(
    State(state): State<AppState>,
    Path((info_hash, file_idx)): Path<(String, u64)>,
    Query(query): Query<TorrentTokenQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let clean_hash = info_hash.trim().to_lowercase();

    let token = match resolve_token(&headers, &query) {
        Some(t) => t,
        None => {
            return Err(AppError::Unauthorized(
                "Missing required torrent capability token".to_string(),
            ));
        }
    };

    if !state
        .torrent_store
        .verify_capability_token(&clean_hash, file_idx, &token)
        && !state.torrent_store.verify_stats_token(&clean_hash, &token)
    {
        return Err(AppError::Forbidden(
            "Invalid or expired torrent capability token".to_string(),
        ));
    }

    let stats = state
        .torrent_engine
        .get_stats(&clean_hash, Some(file_idx))
        .await?;
    Ok(Json(stats).into_response())
}
