//! Profile management handlers.
//!
//! Endpoint summary:
//!   GET    /api/v1/profiles                   → list profiles (bearer only)
//!   POST   /api/v1/profiles                   → create profile (bearer only, max 5, optional 4-digit PIN)
//!   DELETE /api/v1/profiles/{id}              → delete profile (bearer only, PIN verified if set)
//!   PATCH  /api/v1/profiles/{id}              → update profile (identity fields PIN-gated if a PIN is set)
//!   POST   /api/v1/profiles/{id}/select       → select profile → returns profile_token (PIN verified if set)
//!   POST   /api/v1/profiles/{id}/pin          → set/change/remove PIN (current PIN required to change/remove)
//!   POST   /api/v1/profiles/session/revoke    → revoke current profile session
//!   GET    /api/v1/profile/preferences        → read the session profile's playback preferences
//!   PATCH  /api/v1/profile/preferences        → write the session profile's playback preferences
//!
//! PIN policy (local-mode profile lock):
//!   * PINs are exactly 4 digits.
//!   * A profile without a PIN is open — no gate.
//!   * When a profile has a PIN, every sensitive operation on it (select,
//!     rename/avatar, delete, change/remove PIN) requires that PIN.
//!   * Preferences are settings *as* the profile, not identity, so they need the
//!     session and never the PIN: a session only exists because the PIN was
//!     verified at select time. The PIN is re-presented only for actions that act
//!     *on* the profile (rename/avatar, delete, change/remove the PIN itself).
//!   * Changing or removing a PIN requires the current PIN, so the gate cannot be
//!     bypassed by clearing the lock first.
//!   * Verification is rate-limited: 10 consecutive failures lock that profile
//!     for 30 minutes (HTTP 429 with `retry_after_seconds`). Locking ejects: the
//!     attempt that trips the threshold revokes the profile's live sessions.

use axum::{extract::State, http::{HeaderMap, StatusCode}};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::database::sqlite::traits::{
    CreateProfileDto, Profile, ProfilePreferences, ProfileResponse, SelectProfileDto, SetPinDto,
    UpdatePreferencesDto, UpdateProfileDto,
};
use crate::error::AppError;
use crate::server::client_side::{AppState, auth_context::BearerAuth, AuthContext};
use crate::server::extract::{Json, Path};

// ── PIN policy helpers ────────────────────────────────────────────────────────

/// The only accepted PIN length.
const PIN_LEN: usize = 4;

fn api_err(status: StatusCode, code: &str, message: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"ok": false, "error": {"code": code, "message": message}})),
    )
}

/// The canonical envelope for an [`AppError`], from the one mapping the whole
/// core shares ([`AppError::response_parts`]).
///
/// Profile routes that fail with a plain `AppError` go through this, so they
/// cannot answer with a status or a code that differs from every other handler's
/// answer for the same error.
fn err_parts(e: AppError) -> (StatusCode, Json<Value>) {
    let (status, code, message) = e.response_parts();
    (
        status,
        Json(json!({"ok": false, "error": {"code": code, "message": message}})),
    )
}

/// A request-validation failure, in the canonical envelope.
fn validation_err(message: impl Into<String>) -> (StatusCode, Json<Value>) {
    err_parts(AppError::Validation(message.into()))
}

fn internal_err(e: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", &e.to_string())
}

fn profile_not_found() -> (StatusCode, Json<Value>) {
    api_err(StatusCode::NOT_FOUND, "not_found", "Profile not found")
}

fn too_many_attempts(retry_after: u64) -> (StatusCode, Json<Value>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "ok": false,
            "error": {
                "code": "too_many_attempts",
                "message": "Too many incorrect PIN attempts. Try again later.",
                "retry_after_seconds": retry_after
            }
        })),
    )
}

/// Validate an avatar seed (plain seed <= 128 chars or valid `https://` URL <= 512 chars).
fn validate_avatar_seed(raw: &str) -> Result<String, (StatusCode, Json<Value>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains("://") {
        if !trimmed.starts_with("https://") || trimmed.len() > 512 {
            return Err(validation_err(
                "Custom avatar URL must be a valid https:// URL (max 512 chars)",
            ));
        }
        let parsed = reqwest::Url::parse(trimmed).map_err(|_| {
            validation_err("Custom avatar URL must be a valid https:// URL")
        })?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(validation_err(
                "Custom avatar URL must be a valid https:// URL",
            ));
        }
        return Ok(trimmed.to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("file:")
        || lower.starts_with("vbscript:")
        || trimmed.len() > 128
    {
        return Err(validation_err("Invalid avatar seed"));
    }
    Ok(trimmed.to_string())
}

fn map_pin_rpc_error(res: &Value) -> (StatusCode, Json<Value>) {
    let err_code = res.get("error").and_then(|v| v.as_str()).unwrap_or("wrong_pin");
    match err_code {
        "too_many_attempts" | "profile_locked" => {
            let retry = res
                .get("retry_after_seconds")
                .and_then(|v| v.as_u64())
                .unwrap_or(1800);
            too_many_attempts(retry)
        }
        "pin_required" => api_err(
            StatusCode::UNAUTHORIZED,
            "pin_required",
            "This profile requires a PIN",
        ),
        "cannot_delete_root" => err_parts(AppError::Forbidden(
            "Root profile cannot be deleted".to_string(),
        )),
        "not_found" => profile_not_found(),
        "forbidden" => err_parts(AppError::Forbidden("Forbidden".to_string())),
        _ => {
            let attempts_left = res.get("attempts_left").and_then(|v| v.as_i64()).unwrap_or(9);
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "ok": false,
                    "error": {
                        "code": "wrong_pin",
                        "message": "Incorrect PIN",
                        "attempts_left": attempts_left
                    }
                })),
            )
        }
    }
}

fn require_cloud_profile_auth<'a>(
    state: &'a AppState,
    owner_id: &str,
    profile_id: &str,
) -> Result<(&'a crate::auth::supabase::SupabaseClient, String, String), (StatusCode, Json<Value>)> {
    let supabase = state.supabase.as_ref().as_ref().ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "Cloud auth is not configured",
        )
    })?;
    let sess = state.cloud_auth_store.get_session(owner_id).ok_or_else(|| {
        api_err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "No active cloud session for this owner",
        )
    })?;
    let pat = state
        .cloud_auth_store
        .get_profile_access_token(profile_id)
        .ok_or_else(|| {
            err_parts(AppError::ProfileSessionExpired(
                "Profile session expired or not active. Please select profile again.".to_string(),
            ))
        })?;
    Ok((supabase, sess.access_token, pat))
}

/// Validate that a PIN is exactly [`PIN_LEN`] numeric digits. Returns the trimmed PIN.
fn validate_pin(pin: &str) -> Result<&str, (StatusCode, Json<Value>)> {
    let trimmed = pin.trim();
    if trimmed.len() != PIN_LEN || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(validation_err("PIN must be exactly 4 digits"));
    }
    Ok(trimmed)
}

/// Verify a profile's PIN under the lockout policy.
///
/// * No PIN on the profile → `Ok(())`.
/// * Missing PIN while one is required → `401 pin_required` (not counted).
/// * Locked profile → `429` (checked before any verification, persisted in SQLite).
/// * Wrong PIN → counted; `401 wrong_pin`, or `429` when the threshold trips.
/// * Correct PIN → counters cleared; legacy hashes are transparently re-peppered.
async fn verify_profile_pin(
    state: &AppState,
    profile: &Profile,
    provided: Option<&str>,
) -> Result<(), (StatusCode, Json<Value>)> {
    let Some(hash) = profile.pin_hash.clone() else {
        return Ok(());
    };

    let now = chrono::Utc::now().timestamp();

    // 1. Lockout gate — checked from persistent SQLite storage first.
    if profile.pin_locked_until > now {
        let retry_after = (profile.pin_locked_until - now) as u64;
        return Err(too_many_attempts(retry_after));
    }
    if let Some(retry_after) = state.pin_guard.lockout_remaining(&profile.id) {
        return Err(too_many_attempts(retry_after));
    }

    // 2. A PIN is required but none supplied — not counted as a failed attempt.
    let provided = provided.unwrap_or("").trim().to_string();
    if provided.is_empty() {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "pin_required",
            "This profile requires a PIN",
        ));
    }

    // 3. Constant-time verification, off the async runtime.
    let vault_c = state.vault.clone();
    let valid = tokio::task::spawn_blocking(move || vault_c.verify_pin(&provided, &hash))
        .await
        .map_err(internal_err)?;

    if !valid {
        let lockout = state
            .profile_repo
            .record_pin_failure(&profile.owner_id, &profile.id)
            .await
            .map_err(internal_err)?;
        state.pin_guard.record_failure(&profile.id);

        return match lockout {
            Some(retry_after) => {
                if let Err(e) = state.session_store.revoke_all_for_profile(&profile.id).await {
                    tracing::warn!(
                        profile_id = %profile.id,
                        error = %e,
                        "[PIN] lockout tripped but revoking the profile's sessions failed"
                    );
                }
                Err(too_many_attempts(retry_after))
            }
            None => Err(api_err(StatusCode::UNAUTHORIZED, "wrong_pin", "Incorrect PIN")),
        };
    }

    let _ = state
        .profile_repo
        .record_pin_success(&profile.owner_id, &profile.id)
        .await;
    state.pin_guard.record_success(&profile.id);

    Ok(())
}

// ── List Profiles ─────────────────────────────────────────────────────────────

pub async fn list_profiles_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let rows = supabase
                    .list_profiles(&sess.access_token)
                    .await
                    .map_err(map_err)?;

                let items: Vec<ProfileResponse> = rows
                    .into_iter()
                    .filter_map(|r| {
                        let id = r.get("id")?.as_str()?.to_string();
                        let owner_id = r.get("owner_id")?.as_str()?.to_string();
                        let name = r.get("name")?.as_str()?.to_string();
                        let avatar_seed = r.get("avatar_seed")?.as_str()?.to_string();
                        let has_pin = r.get("has_pin").and_then(|v| v.as_bool()).unwrap_or(false);
                        let is_root = r.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false);
                        let created_at = r
                            .get("created_at")
                            .and_then(|v| v.as_str())
                            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.timestamp())
                            .unwrap_or(0);
                        Some(ProfileResponse {
                            id,
                            owner_id,
                            name,
                            avatar_seed,
                            has_pin,
                            is_root,
                            created_at,
                        })
                    })
                    .collect();

                return Ok(Json(json!({ "ok": true, "profiles": items })));
            }
        }
    }

    let profiles = state
        .profile_repo
        .list_profiles(&owner_id)
        .await
        .map_err(map_err)?;

    let items: Vec<ProfileResponse> = profiles.into_iter().map(Into::into).collect();
    Ok(Json(json!({ "ok": true, "profiles": items })))
}

// ── Create Profile ────────────────────────────────────────────────────────────

pub async fn create_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Json(mut dto): Json<CreateProfileDto>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    if dto.name.trim().is_empty() {
        return Err(validation_err("Profile name cannot be empty"));
    }

    // Validate PIN format if provided (an empty string means "no PIN")
    if let Some(ref pin) = dto.pin {
        if !pin.trim().is_empty() {
            validate_pin(pin)?;
        }
    }

    if let Some(ref raw_seed) = dto.avatar_seed {
        if !raw_seed.trim().is_empty() {
            dto.avatar_seed = Some(validate_avatar_seed(raw_seed)?);
        }
    }

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let seed = dto
                    .avatar_seed
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| dto.name.trim().to_string());
                let pin_opt = dto
                    .pin
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty());

                let created_val = supabase
                    .create_profile(&sess.access_token, dto.name.trim(), &seed, pin_opt)
                    .await
                    .map_err(map_err)?;

                let profile_id = created_val
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| internal_err("Supabase profile missing id"))?
                    .to_string();
                let is_root = created_val.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false);
                let has_pin = created_val
                    .get("has_pin")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(pin_opt.is_some());

                let resp = ProfileResponse {
                    id: profile_id,
                    owner_id,
                    name: dto.name.trim().to_string(),
                    avatar_seed: seed,
                    has_pin,
                    is_root,
                    created_at: chrono::Utc::now().timestamp(),
                };

                return Ok((
                    StatusCode::CREATED,
                    Json(json!({ "ok": true, "profile": resp })),
                ));
            }
        }
    }

    let profile = state
        .profile_repo
        .create_profile(&owner_id, dto)
        .await
        .map_err(map_err)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "ok": true, "profile": ProfileResponse::from(profile) })),
    ))
}

// ── Delete Profile ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct DeleteProfileBody {
    #[serde(default)]
    pub pin: Option<String>,
}

pub async fn delete_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
    body: Option<Json<DeleteProfileBody>>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let pin = body.and_then(|b| b.0.pin);

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let res = supabase
                    .delete_profile(&sess.access_token, &profile_id, pin.as_deref())
                    .await
                    .map_err(map_err)?;
                if !res.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                    return Err(map_pin_rpc_error(&res));
                }
                state.cloud_auth_store.remove_profile_access_token(&profile_id);
                state.session_store.revoke_all_for_profile(&profile_id).await.map_err(map_err)?;
                return Ok(Json(json!({ "ok": true, "deleted": profile_id })));
            }
        }
    }

    // Fetch profile to check PIN
    let profile = state
        .profile_repo
        .get_profile(&owner_id, &profile_id)
        .await
        .map_err(map_err)?
        .ok_or_else(profile_not_found)?;

    // The root profile is undeletable by construction. Refuse *before* the PIN
    // check on purpose: there is nothing to authorize, and asking for a PIN (or
    // burning an attempt) would suggest the operation could ever succeed.
    if profile.is_root {
        return Err(err_parts(AppError::Forbidden(
            "Root profile cannot be deleted".to_string(),
        )));
    }

    // Verify PIN if the profile has one (rate-limited)
    verify_profile_pin(&state, &profile, pin.as_deref()).await?;

    // Revoke all in-memory sessions for this profile
    state
        .session_store
        .revoke_all_for_profile(&profile_id)
        .await
        .ok();

    state
        .profile_repo
        .delete_profile(&owner_id, &profile_id)
        .await
        .map_err(map_err)?;

    Ok(Json(json!({ "ok": true, "message": "Profile deleted" })))
}

// ── Update / Rename Profile ───────────────────────────────────────────────────

/// `PATCH /api/v1/profiles/{id}` body.
///
/// `serde(flatten)` keeps the on-the-wire shape flat: the profile fields plus an
/// optional `pin` used only for authorization.
#[derive(Debug, Deserialize)]
pub struct UpdateProfileBody {
    #[serde(flatten)]
    pub dto: UpdateProfileDto,
    /// Required when changing identity fields on a PIN-protected profile.
    #[serde(default)]
    pub pin: Option<String>,
}

pub async fn update_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
    Json(body): Json<UpdateProfileBody>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let UpdateProfileBody { mut dto, pin } = body;

    if let Some(ref name) = dto.name {
        if name.trim().is_empty() {
            return Err(validation_err("Profile name cannot be empty"));
        }
    }
    if let Some(ref raw_seed) = dto.avatar_seed {
        if !raw_seed.trim().is_empty() {
            dto.avatar_seed = Some(validate_avatar_seed(raw_seed)?);
        }
    }

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let res = supabase
                    .update_profile(
                        &sess.access_token,
                        &profile_id,
                        dto.name.as_deref(),
                        dto.avatar_seed.as_deref(),
                        pin.as_deref(),
                    )
                    .await
                    .map_err(map_err)?;

                if !res.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                    return Err(map_pin_rpc_error(&res));
                }

                let updated = res.get("profile").unwrap_or(&res);
                let name = updated.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let avatar_seed = updated.get("avatar_seed").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let has_pin = updated.get("has_pin").and_then(|v| v.as_bool()).unwrap_or(false);
                let is_root = updated.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false);
                let created_at = updated
                    .get("created_at")
                    .and_then(|v| v.as_i64())
                    .or_else(|| {
                        updated
                            .get("created_at")
                            .and_then(|v| v.as_str())
                            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.timestamp())
                    })
                    .unwrap_or(0);

                let resp = ProfileResponse {
                    id: profile_id,
                    owner_id,
                    name,
                    avatar_seed,
                    has_pin,
                    is_root,
                    created_at,
                };
                return Ok(Json(json!({ "ok": true, "profile": resp })));
            }
        }
    }

    // Renaming the profile or changing its avatar is an identity change and is
    // PIN-gated. Playback preferences are not identity and are not accepted here
    // at all: they live behind the session-scoped `/profile/preferences` route.
    if dto.name.is_some() || dto.avatar_seed.is_some() {
        let profile = state
            .profile_repo
            .get_profile(&owner_id, &profile_id)
            .await
            .map_err(map_err)?
            .ok_or_else(profile_not_found)?;
        verify_profile_pin(&state, &profile, pin.as_deref()).await?;
    }

    let profile = state
        .profile_repo
        .update_profile(&owner_id, &profile_id, dto)
        .await
        .map_err(map_err)?;

    Ok(Json(json!({ "ok": true, "profile": ProfileResponse::from(profile) })))
}

// ── Playback preferences (per profile, session-scoped, never PIN-gated) ───────

/// `GET /api/v1/profile/preferences` — read the current session profile's
/// playback preferences.
pub async fn get_preferences_handler(
    AuthContext { owner_id, profile_id, .. }: AuthContext,
    State(state): State<AppState>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    if owner_id != "local" {
        let (supabase, access_token, pat) = require_cloud_profile_auth(&state, &owner_id, &profile_id)?;
        let preferences = match supabase
            .get_profile_preferences(&access_token, &pat, &profile_id)
            .await
        {
            Ok(p) => p.unwrap_or_default(),
            Err(e @ AppError::ProfileSessionExpired(_)) => {
                state.cloud_auth_store.remove_profile_access_token(&profile_id);
                let _ = state.session_store.revoke_all_for_profile(&profile_id).await;
                return Err(map_err(e));
            }
            Err(e) => return Err(map_err(e)),
        };
        return Ok(Json(json!({ "ok": true, "preferences": preferences })));
    }

    let preferences = state
        .profile_repo
        .get_preferences(&owner_id, &profile_id)
        .await
        .map_err(map_err)?
        .ok_or_else(profile_not_found)?;

    Ok(Json(json!({ "ok": true, "preferences": preferences })))
}

/// `PATCH /api/v1/profile/preferences` — update the current session profile's
/// playback preferences.
///
/// No PIN: the profile session is itself the proof that the PIN was verified when
/// the profile was selected. A field omitted from the body is left unchanged; an
/// empty string clears it.
pub async fn update_preferences_handler(
    AuthContext { owner_id, profile_id, .. }: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<UpdatePreferencesDto>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let current = if owner_id != "local" {
        let (supabase, access_token, pat) = require_cloud_profile_auth(&state, &owner_id, &profile_id)?;
        match supabase
            .get_profile_preferences(&access_token, &pat, &profile_id)
            .await
        {
            Ok(p) => p.unwrap_or_default(),
            Err(e @ AppError::ProfileSessionExpired(_)) => {
                state.cloud_auth_store.remove_profile_access_token(&profile_id);
                let _ = state.session_store.revoke_all_for_profile(&profile_id).await;
                return Err(map_err(e));
            }
            Err(e) => return Err(map_err(e)),
        }
    } else {
        state
            .profile_repo
            .get_preferences(&owner_id, &profile_id)
            .await
            .map_err(map_err)?
            .ok_or_else(profile_not_found)?
    };

    let merged = ProfilePreferences {
        preferred_audio_lang: merge_string_pref(current.preferred_audio_lang, dto.preferred_audio_lang, "original"),
        preferred_sub_lang: merge_string_pref(current.preferred_sub_lang, dto.preferred_sub_lang, "eng"),
        auto_load_subtitles: dto.auto_load_subtitles.unwrap_or(current.auto_load_subtitles),
        sub_size: dto.sub_size.filter(|s| !s.trim().is_empty()).unwrap_or(current.sub_size),
        sub_color: dto.sub_color.filter(|s| !s.trim().is_empty()).unwrap_or(current.sub_color),
        sub_outline_color: dto.sub_outline_color.filter(|s| !s.trim().is_empty()).unwrap_or(current.sub_outline_color),
        show_discord_activity: dto.show_discord_activity.unwrap_or(current.show_discord_activity),
        preferred_resolution: dto.preferred_resolution
            .map(|r| normalize_resolution(&r))
            .unwrap_or(current.preferred_resolution),
        preferred_stream_type: dto.preferred_stream_type
            .map(|s| normalize_stream_type(&s))
            .unwrap_or(current.preferred_stream_type),
        auto_play_source: dto.auto_play_source.unwrap_or(current.auto_play_source),
        resolution_fallback_mode: dto.resolution_fallback_mode
            .map(|m| normalize_fallback_mode(&m))
            .unwrap_or(current.resolution_fallback_mode),
        dead_torrent_guard: dto.dead_torrent_guard.unwrap_or(current.dead_torrent_guard),
        torrent_min_seeders: dto.torrent_min_seeders.unwrap_or(current.torrent_min_seeders),
        autoplay_next_episode: dto.autoplay_next_episode.unwrap_or(current.autoplay_next_episode),
        prefetch_next_episode: dto.prefetch_next_episode.unwrap_or(current.prefetch_next_episode),
        next_episode_toast: dto.next_episode_toast.unwrap_or(current.next_episode_toast),
    };

    let preferences = if owner_id != "local" {
        let (supabase, access_token, pat) = require_cloud_profile_auth(&state, &owner_id, &profile_id)?;
        match supabase
            .update_profile_preferences(&access_token, &pat, &profile_id, &merged)
            .await
        {
            Ok(p) => p,
            Err(e @ AppError::ProfileSessionExpired(_)) => {
                state.cloud_auth_store.remove_profile_access_token(&profile_id);
                let _ = state.session_store.revoke_all_for_profile(&profile_id).await;
                return Err(map_err(e));
            }
            Err(e) => return Err(map_err(e)),
        }
    } else {
        state
            .profile_repo
            .set_preferences(&owner_id, &profile_id, merged)
            .await
            .map_err(map_err)?
    };

    Ok(Json(json!({ "ok": true, "preferences": preferences })))
}

fn normalize_resolution(input: &str) -> String {
    let s = input.trim().to_ascii_lowercase();
    match s.as_str() {
        "4k" | "2160p" | "2160" => "4k".to_string(),
        "1440p" | "1440" => "1440p".to_string(),
        "1080p" | "1080" => "1080p".to_string(),
        "720p" | "720" => "720p".to_string(),
        "480p" | "480" => "480p".to_string(),
        "360p" | "360" => "360p".to_string(),
        _ => "1080p".to_string(),
    }
}

fn normalize_stream_type(input: &str) -> String {
    let s = input.trim().to_ascii_lowercase();
    match s.as_str() {
        "http" => "http".to_string(),
        "torrent" => "torrent".to_string(),
        _ => "auto".to_string(),
    }
}

fn normalize_fallback_mode(input: &str) -> String {
    let s = input.trim().to_ascii_lowercase();
    match s.as_str() {
        "higher" => "higher".to_string(),
        _ => "lower".to_string(),
    }
}

fn merge_string_pref(current: String, incoming: Option<String>, default: &str) -> String {
    match incoming {
        None => current,
        Some(v) if v.trim().is_empty() => default.to_string(),
        Some(v) => v.trim().to_string(),
    }
}


// ── Select Profile (the "Who's Watching?" action) ────────────────────────────

pub async fn select_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
    body: Option<Json<SelectProfileDto>>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let provided_pin = body.and_then(|b| b.0.pin).unwrap_or_default();

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                state.cloud_auth_store.clear_all_profile_access_tokens();

                let pin_param = if provided_pin.trim().is_empty() {
                    None
                } else {
                    Some(provided_pin.trim())
                };

                let login_res = supabase
                    .login_profile(&profile_id, pin_param, &sess.access_token)
                    .await
                    .map_err(map_err)?;

                let acquired = login_res.get("acquired").and_then(|v| v.as_bool()).unwrap_or(false);
                if !acquired {
                    return Err(map_pin_rpc_error(&login_res));
                }

                let pat = login_res
                    .get("profile_access_token")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| internal_err("Supabase login_profile missing profile_access_token"))?;
                state.cloud_auth_store.set_profile_access_token(&profile_id, pat);

                let returned_profile = login_res.get("profile");
                let prof_name = returned_profile
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Profile")
                    .to_string();
                let prof_avatar = returned_profile
                    .and_then(|p| p.get("avatar_seed"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let prof_is_root = returned_profile
                    .and_then(|p| p.get("is_root"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let prof_has_pin = returned_profile
                    .and_then(|p| p.get("has_pin"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let prof_created_at = returned_profile
                    .and_then(|p| p.get("created_at"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or_else(|| chrono::Utc::now().timestamp());
                let session = state
                    .session_store
                    .create_session(&owner_id, &profile_id)
                    .await
                    .map_err(map_err)?;

                let real_resp = ProfileResponse {
                    id: profile_id,
                    owner_id,
                    name: prof_name,
                    avatar_seed: prof_avatar,
                    has_pin: prof_has_pin,
                    is_root: prof_is_root,
                    created_at: prof_created_at,
                };

                return Ok(Json(json!({
                    "ok": true,
                    "profile_token": session.token,
                    "profile": real_resp,
                    "session_lifetime": "process",
                    "lease": Value::Null,
                })));
            }
        }
    }

    // Local profile selection
    let profile = state
        .profile_repo
        .get_profile(&owner_id, &profile_id)
        .await
        .map_err(map_err)?
        .ok_or_else(profile_not_found)?;

    // Verify PIN if the profile has one (rate-limited)
    verify_profile_pin(&state, &profile, Some(provided_pin.as_str())).await?;

    let session = state
        .session_store
        .create_session(&owner_id, &profile_id)
        .await
        .map_err(map_err)?;

    Ok(Json(json!({
        "ok": true,
        "profile_token": session.token,
        "profile": ProfileResponse::from(profile),
        "session_lifetime": "process",
        "lease": Value::Null,
    })))
}

/// POST /api/v1/profiles/{id}/release - Release active profile session
pub async fn release_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(target_id): Path<String>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let pat = state.cloud_auth_store.remove_profile_access_token(&target_id);

    if let Some(token) = headers.get("x-profile-token").and_then(|v| v.to_str().ok()) {
        let _ = state.session_store.revoke_session(token).await;
    }

    if owner_id != "local" {
        if let Some(pat) = pat {
            if let Some(supabase) = state.supabase.as_ref() {
                if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
                    let _ = supabase
                        .logout_profile(&target_id, &pat, &sess.access_token)
                        .await;
                }
            }
        }
    }

    Ok(Json(json!({
        "ok": true,
        "released": true,
    })))
}

// ── Set / Change / Remove PIN ─────────────────────────────────────────────────

pub async fn set_pin_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
    Json(dto): Json<SetPinDto>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    if let Some(ref pin) = dto.pin {
        if !pin.trim().is_empty() {
            validate_pin(pin)?;
        }
    }

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let new_pin_trimmed = dto.pin.as_ref().map(|p| p.trim()).filter(|p| !p.is_empty());
                let res = supabase
                    .set_profile_pin(
                        &sess.access_token,
                        &profile_id,
                        new_pin_trimmed,
                        dto.current_pin.as_deref(),
                    )
                    .await
                    .map_err(map_err)?;

                if !res.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                    return Err(map_pin_rpc_error(&res));
                }

                let has_pin_resp = res.get("has_pin").and_then(|v| v.as_bool()).unwrap_or(new_pin_trimmed.is_some());
                let msg = if has_pin_resp { "PIN set" } else { "PIN removed" };
                return Ok(Json(json!({ "ok": true, "message": msg, "has_pin": has_pin_resp })));
            }
        }
    }

    // Local profile PIN setting
    let profile = state
        .profile_repo
        .get_profile(&owner_id, &profile_id)
        .await
        .map_err(map_err)?
        .ok_or_else(profile_not_found)?;

    // Changing or removing an existing PIN requires the current PIN, so the
    // gate can never be bypassed by clearing the lock first.
    if profile.pin_hash.is_some() {
        verify_profile_pin(&state, &profile, dto.current_pin.as_deref()).await?;
    }

    let new_hash = match dto.pin.as_deref().map(str::trim) {
        Some(pin) if !pin.is_empty() => {
            let pin = validate_pin(pin)?.to_string();
            let vault_c = state.vault.clone();
            let hash = tokio::task::spawn_blocking(move || vault_c.hash_pin(&pin))
                .await
                .map_err(internal_err)?
                .map_err(map_err)?;
            Some(hash)
        }
        _ => None, // empty / None → remove PIN
    };

    state
        .profile_repo
        .set_pin(&owner_id, &profile_id, new_hash.clone())
        .await
        .map_err(map_err)?;

    let msg = if new_hash.is_some() { "PIN set" } else { "PIN removed" };
    Ok(Json(json!({ "ok": true, "message": msg })))
}

// ── Revoke Current Profile Session ───────────────────────────────────────────

pub async fn revoke_session_handler(
    AuthContext { profile_token, .. }: AuthContext,
    State(state): State<AppState>,
) -> impl axum::response::IntoResponse {
    state.session_store.revoke_session(&profile_token).await.ok();
    Json(json!({ "ok": true, "message": "Profile session revoked" }))
}

// ── Ensure root profile (called at startup / account setup) ──────────────────

pub async fn ensure_root_profile_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Result<impl axum::response::IntoResponse, (StatusCode, Json<Value>)> {
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Me")
        .trim()
        .to_string();

    if owner_id != "local" {
        if let Some(sess) = state.cloud_auth_store.get_session(&owner_id) {
            if let Some(supabase) = state.supabase.as_ref() {
                let existing = supabase.list_profiles(&sess.access_token).await.map_err(map_err)?;
                if let Some(root) = existing.into_iter().find(|p| p.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false)) {
                    let id = root.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let name = root.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let avatar_seed = root.get("avatar_seed").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let has_pin = root.get("has_pin").and_then(|v| v.as_bool()).unwrap_or(false);
                    let is_root = true;
                    let created_at = root
                        .get("created_at")
                        .and_then(|v| v.as_str())
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0);
                    return Ok(Json(json!({
                        "ok": true,
                        "profile": ProfileResponse {
                            id,
                            owner_id,
                            name,
                            avatar_seed,
                            has_pin,
                            is_root,
                            created_at,
                        }
                    })));
                }

                let created_val = supabase
                    .create_profile(&sess.access_token, &name, &name, None)
                    .await
                    .map_err(map_err)?;

                let id = created_val.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                return Ok(Json(json!({
                    "ok": true,
                    "profile": ProfileResponse {
                        id,
                        owner_id,
                        name: name.clone(),
                        avatar_seed: name,
                        has_pin: false,
                        is_root: true,
                        created_at: chrono::Utc::now().timestamp(),
                    }
                })));
            }
        }
    }

    let profile = state
        .profile_repo
        .ensure_root_profile(&owner_id, &name)
        .await
        .map_err(map_err)?;

    Ok(Json(json!({
        "ok": true,
        "profile": ProfileResponse::from(profile)
    })))
}

// ── Error mapping ─────────────────────────────────────────────────────────────

/// Delegate to the one canonical mapping rather than keeping a second one here.
///
/// A local copy is how the same variant ended up meaning `422 validation` on
/// these routes and `400 validation_error` everywhere else. There is now exactly
/// one answer per `AppError`, whoever the handler is.
fn map_err(e: AppError) -> (StatusCode, Json<Value>) {
    err_parts(e)
}
