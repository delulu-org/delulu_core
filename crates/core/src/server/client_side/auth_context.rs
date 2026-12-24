use axum::{
    extract::FromRef,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::error::AppError;
use crate::server::client_side::AppState;

/// Full authenticated context: verified owner + active profile session.
///
/// Two-token model:
///   1. Authorization: Bearer <account_token> — long-lived, from Credential Manager
///   2. X-Profile-Token: <profile_session_token> — process-lifetime, from POST /profiles/{id}/select
///
/// What each kind of endpoint needs:
///   * Account and profile management — the account itself, and listing,
///     creating, selecting, renaming or deleting a profile — needs the bearer
///     alone. These act *on* profiles, so they cannot presuppose one.
///   * Everything a profile owns or acts through — the library, the catalog
///     (`/catalog*`, including refresh) and the addon surface (install,
///     uninstall, enable/disable, API keys, health) — needs both. Those actions
///     are performed *as* a profile, so the profile's PIN policy applies to them.
///   * Media resolution (`/streams`, `/meta`, `/subtitles`, resume playback)
///     needs both as well, but for a different reason: the profile is *who is
///     asking*. The answer itself is the complete superset the core can find and
///     is deliberately not shaped to a profile's preferences — the core has no
///     player, so it has no basis to filter. The session is an admission check on
///     the request, never a per-profile payload.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Stable account owner identifier ('local' in local mode, supabase UUID in cloud mode).
    pub owner_id: String,
    /// Active profile ID — resolved from the profile session token.
    pub profile_id: String,
    /// Profile session token (forwarded to allow logout/revoke).
    pub profile_token: String,
}

/// Lightweight auth — only the bearer token, no profile session required.
/// Used for profile management endpoints (list, create, delete, select).
#[derive(Debug, Clone)]
pub struct BearerAuth {
    pub owner_id: String,
}

// ── BearerAuth extractor ──────────────────────────────────────────────────────

impl<S> axum::extract::FromRequestParts<S> for BearerAuth
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state_ref: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state_ref);
        let owner_id = resolve_owner(&parts.headers, &state).await?;
        Ok(BearerAuth { owner_id })
    }
}

// ── Full AuthContext extractor ────────────────────────────────────────────────

impl<S> axum::extract::FromRequestParts<S> for AuthContext
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state_ref: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state_ref);

        // 1. Verify account bearer token and resolve active owner
        let owner_id = resolve_owner(&parts.headers, &state).await?;

        // 2. Resolve profile session token from X-Profile-Token header
        let profile_token = parts
            .headers
            .get("x-profile-token")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "ok": false,
                        "error": {
                            "code": "no_profile_session",
                            "message": "Missing X-Profile-Token header. Call POST /api/v1/profiles/{id}/select first."
                        }
                    })),
                )
                    .into_response()
            })?;

        // 3. Validate session exists and belongs to this owner
        let session = state
            .session_store
            .get_session(&profile_token)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"ok": false, "error": {"code": "internal_error", "message": e.to_string()}})),
                )
                    .into_response()
            })?
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "ok": false,
                        "error": {
                            "code": "invalid_profile_session",
                            "message": "Profile session token is invalid or expired. Please select a profile again."
                        }
                    })),
                )
                    .into_response()
            })?;

        if session.owner_id != owner_id {
            return Err(AppError::Forbidden(
                "Profile session does not belong to authenticated account".to_string(),
            )
            .into_response());
        }

        Ok(AuthContext {
            owner_id,
            profile_id: session.profile_id,
            profile_token,
        })
    }
}

// ── Shared helpers ────────────────────────────────────────────────────────────

#[allow(clippy::result_large_err)]
pub async fn resolve_owner(
    headers: &axum::http::HeaderMap,
    state: &AppState,
) -> std::result::Result<String, Response> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let token = match auth_header {
        Some(h) if h.starts_with("Bearer ") => h["Bearer ".len()..].trim(),
        _ => {
            return Err(AppError::Unauthorized(
                "Missing or invalid Authorization header (expected 'Bearer <token>')".to_string(),
            )
            .into_response());
        }
    };

    if !state.config.verify_token(token) {
        return Err(
            AppError::Unauthorized("Invalid Bearer authentication token".to_string())
                .into_response(),
        );
    }

    // 1. Check if caller explicitly requested an owner via X-Owner-Id
    // Must be "local" (for offline account) or match the active authenticated cloud account
    if let Some(explicit_owner) = headers.get("x-owner-id").and_then(|h| h.to_str().ok()) {
        let trimmed = explicit_owner.trim();
        let active_id = state.cloud_auth_store.get_active_account_id().await;
        if trimmed == "local" || active_id.as_deref() == Some(trimmed) {
            return Ok(trimmed.to_string());
        }
        return Err(AppError::Forbidden(
            "Supplied X-Owner-Id is not authorized for this session".to_string(),
        )
        .into_response());
    }

    // 2. Check if an active account is currently selected in CloudAuthStore
    if let Some(active_id) = state.cloud_auth_store.get_active_account_id().await {
        return Ok(active_id);
    }

    // 3. Fallback to "local" offline account
    Ok("local".to_string())
}
