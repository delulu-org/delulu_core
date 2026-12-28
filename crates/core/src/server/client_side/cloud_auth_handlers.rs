//! HTTP handlers for Local & Cloud Authentication, Device Identity, and PKCE OAuth.

use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{generate_state, PkceChallenge, PersistedCloudSession, SupabaseClient, SupabaseSession};
use crate::database::sqlite::traits::Account;
use crate::error::{AppError, Result};
use crate::server::client_side::auth_context::BearerAuth;
use crate::server::client_side::handlers::CreateLocalAccountBody;
use crate::server::client_side::AppState;

fn account_json(acc: &Account) -> Value {
    json!({
        "id": acc.id,
        "account_type": acc.account_type,
        "email": acc.email,
        "display_name": acc.display_name,
        "created_at": acc.created_at,
    })
}

// ── Local Auth Endpoints ────────────────────────────────────────────────────

/// POST /api/v1/auth/local - Initialize or activate local offline account
pub async fn auth_local_handler(
    _auth: BearerAuth,
    State(state): State<AppState>,
    body: Option<Json<CreateLocalAccountBody>>,
) -> Result<Json<Value>> {
    let display_name = body
        .and_then(|b| b.0.display_name)
        .or_else(|| Some("Local Account".to_string()));

    let account = state
        .account_repo
        .get_or_create_local_account(display_name)
        .await?;

    // Demoting an active cloud session is legal (the user chose "Continue
    // locally"), but must never be silent: the cloud session stays in-memory
    // and persisted, so the next boot restores it — the user just opted out
    // for this run.
    if let Some(prev) = state.cloud_auth_store.get_active_account_id().await {
        if prev != "local" {
            tracing::info!(
                "[Auth] Local account activated; cloud session for user {prev} demoted for this run (kept for next-boot restore)"
            );
        }
    }
    state
        .cloud_auth_store
        .set_active_account_id(Some("local".to_string()))
        .await;

    let profile_count = state.profile_repo.count_profiles(&account.id).await?;

    Ok(Json(json!({
        "ok": true,
        "account": account_json(&account),
        "profile_count": profile_count,
        "setup_complete": profile_count >= 1,
        "max_profiles": 5,
    })))
}

// ── Cloud Auth Endpoints ────────────────────────────────────────────────────

fn require_supabase(state: &AppState) -> Result<&SupabaseClient> {
    state
        .supabase
        .as_ref()
        .as_ref()
        .ok_or_else(|| AppError::Validation("Cloud auth is not configured on this Delulu Core instance".to_string()))
}

/// Persist the cloud session into the OS credential store.
///
/// Writes the [`PersistedCloudSession`] slim payload (identity + refresh token
/// only). Windows Credential Manager rejects blobs over 2560 bytes, and a full
/// session JSON — dominated by the short-lived access-token JWT — exceeds that,
/// which is exactly why boot-restore used to find nothing.
fn persist_cloud_session(state: &AppState, sess: &SupabaseSession) {
    match serde_json::to_string(&PersistedCloudSession::from(sess)) {
        Ok(json) => {
            let len = json.len();
            if let Err(e) = state.config.credential_store.set_credential("cloud_session", &json) {
                tracing::error!(
                    "Failed to persist cloud session for user {} to the OS credential store: {e}",
                    sess.user_id
                );
            } else {
                tracing::debug!(
                    "[Auth] Persisted cloud session credential ({} bytes) for user {}",
                    len,
                    sess.user_id
                );
            }
        }
        Err(e) => {
            tracing::error!(
                "Failed to serialize cloud session for persistence (user {}): {e}",
                sess.user_id
            );
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CloudCredentialsBody {
    pub email: String,
    pub password: String,
}

/// POST /api/v1/auth/cloud/signup - Register new cloud account with email & password
pub async fn cloud_signup_handler(
    _auth: BearerAuth,
    State(state): State<AppState>,
    Json(body): Json<CloudCredentialsBody>,
) -> Result<Json<Value>> {
    let supabase = require_supabase(&state)?;
    let email = body.email.trim().to_lowercase();
    if email.is_empty() || body.password.len() < 6 {
        return Err(AppError::Validation(
            "Valid email and password (minimum 6 characters) are required".to_string(),
        ));
    }

    let resp = supabase
        .sign_up_password(&email, &body.password, "delulu://auth/callback")
        .await?;

    // If Supabase immediately granted a session (e.g. email confirmations disabled)
    if let Ok(sess) = SupabaseSession::from_token_response(&resp) {
        state.cloud_auth_store.save_session(sess.clone());
        state
            .cloud_auth_store
            .set_active_account_id(Some(sess.user_id.clone()))
            .await;

        persist_cloud_session(&state, &sess);

        let profiles = supabase.list_profiles(&sess.access_token).await.unwrap_or_default();
        let profile_count = profiles.len();

        let account = json!({
            "id": sess.user_id,
            "account_type": "cloud",
            "email": sess.email,
            "display_name": sess.email,
            "created_at": sess.created_at,
        });

        return Ok(Json(json!({
            "ok": true,
            "confirmed": true,
            "account": account,
            "session": sess,
            "profile_count": profile_count,
            "setup_complete": profile_count >= 1,
            "max_profiles": 5,
        })));
    }

    Ok(Json(json!({
        "ok": true,
        "confirmed": false,
        "message": "Confirmation link sent. Please verify your email.",
        "raw": resp,
    })))
}

/// POST /api/v1/auth/cloud/login - Sign in with email & password
pub async fn cloud_login_handler(
    _auth: BearerAuth,
    State(state): State<AppState>,
    Json(body): Json<CloudCredentialsBody>,
) -> Result<Json<Value>> {
    let supabase = require_supabase(&state)?;
    let email = body.email.trim().to_lowercase();

    let sess = supabase.sign_in_password(&email, &body.password).await?;

    state.cloud_auth_store.save_session(sess.clone());
    state
        .cloud_auth_store
        .set_active_account_id(Some(sess.user_id.clone()))
        .await;

    persist_cloud_session(&state, &sess);

    let profiles = supabase.list_profiles(&sess.access_token).await.unwrap_or_default();
    let profile_count = profiles.len();

    let account = json!({
        "id": sess.user_id,
        "account_type": "cloud",
        "email": sess.email,
        "display_name": sess.email,
        "created_at": sess.created_at,
    });

    Ok(Json(json!({
        "ok": true,
        "account": account,
        "session": sess,
        "profile_count": profile_count,
        "setup_complete": profile_count >= 1,
        "max_profiles": 5,
    })))
}

/// GET /api/v1/auth/cloud/oauth/{provider} - Begin PKCE OAuth flow (Google, GitHub, etc.)
pub async fn cloud_oauth_url_handler(
    _auth: BearerAuth,
    State(state): State<AppState>,
    Path(provider): Path<String>,
) -> Result<Json<Value>> {
    let supabase = require_supabase(&state)?;
    let state_token = generate_state();
    let pkce = PkceChallenge::generate();

    // HTTPS bridge page on delusion.tech forwards query/hash to delulu://auth/callback
    let redirect_to = "https://delusion.tech/auth/callback";

    state.cloud_auth_store.save_pkce_attempt(
        state_token.clone(),
        pkce.code_verifier.clone(),
        provider.clone(),
    );

    let url = supabase.authorize_url(&provider, redirect_to, &pkce.code_challenge, &state_token);

    Ok(Json(json!({
        "ok": true,
        "provider": provider,
        "url": url,
        "state": state_token,
        "redirect_to": redirect_to,
    })))
}

#[derive(Debug, Deserialize)]
pub struct CloudCallbackBody {
    /// Full callback URL (e.g. "delulu://auth/callback?code=...&state=...")
    #[serde(default)]
    pub url: Option<String>,
    /// Or extracted authorization code directly
    #[serde(default)]
    pub code: Option<String>,
    /// CSRF state token (may be absent: some providers omit it on OAuth redirects)
    #[serde(default)]
    pub state: Option<String>,
    /// Token-hash confirmation branch: Supabase's email confirmation links carry
    /// `token_hash` instead of a PKCE `code` (and `type` = signup/email/...).
    #[serde(default)]
    pub token_hash: Option<String>,
    #[serde(default, rename = "type", alias = "auth_type")]
    pub auth_type: Option<String>,
}

/// POST /api/v1/auth/cloud/callback - Ingest deep link callback (PKCE code or token-hash verify)
pub async fn cloud_callback_handler(
    _auth: BearerAuth,
    State(state): State<AppState>,
    Json(body): Json<CloudCallbackBody>,
) -> Result<Json<Value>> {
    tracing::info!(
        url_present = body.url.is_some(),
        code_present = body.code.is_some(),
        state_present = body.state.is_some(),
        token_hash_present = body.token_hash.is_some(),
        "[CloudCallback] entry"
    );
    match cloud_callback_inner(state, body).await {
        Ok(resp) => Ok(resp),
        Err(e) => {
            let (status, code, message) = e.response_parts();
            tracing::error!(
                status = %status,
                code,
                message = %message,
                "[CloudCallback] rejected"
            );
            Err(e)
        }
    }
}

async fn cloud_callback_inner(state: AppState, body: CloudCallbackBody) -> Result<Json<Value>> {
    let supabase = require_supabase(&state)?;

    let has_token_hash = body
        .token_hash
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| !t.is_empty());

    // ── Branch 1: token-hash confirmation links (no PKCE exchange involved) ──
    let (sess, grant_flow) = if has_token_hash {
        let token_type = body
            .auth_type
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or("signup");
        tracing::info!(
            flow = "token_hash",
            token_type = token_type,
            "Completing email confirmation callback via GoTrue /auth/v1/verify"
        );
        (
            supabase
                .verify_email(body.token_hash.as_deref().unwrap_or_default(), token_type)
                .await?,
            "token_hash",
        )
    } else {
        // ── Branch 2: standard OAuth/PKCE authorization code ──
        let (code, state_param) = if let Some(ref raw_url) = body.url {
            let parsed = reqwest::Url::parse(raw_url).map_err(|e| {
                tracing::warn!("[CloudAuth] Invalid callback URL '{raw_url}': {e}");
                AppError::Validation("Invalid OAuth callback URL.".to_string())
            })?;
            let mut code_val = None;
            let mut state_val = None;
            for (k, v) in parsed.query_pairs() {
                if k == "code" {
                    code_val = Some(v.to_string());
                } else if k == "state" {
                    state_val = Some(v.to_string());
                }
            }
            (
                code_val.ok_or_else(|| AppError::Validation("Callback URL missing 'code' param".to_string()))?,
                state_val,
            )
        } else if let Some(code) = body.code {
            (code, body.state.clone())
        } else {
            return Err(AppError::Validation(
                "Either full 'url' or 'code' is required".to_string(),
            ));
        };

        if state_param.is_none() {
            // Provider-observation marker: with PKCE the code_verifier↔code binding
            // (validated by GoTrue at exchange time) is the primary CSRF control;
            // `state` matching is defense-in-depth, so its absence is tolerated.
            tracing::info!(
                flow = "pkce",
                state_absent = true,
                "OAuth callback arrived without 'state'; matching against newest in-flight PKCE attempt"
            );
        }

        let code_len = code.len();
        let attempt = state
            .cloud_auth_store
            .consume_pkce_attempt(state_param.as_deref())
            .ok_or_else(|| {
                tracing::warn!(
                    flow = "pkce",
                    code_chars = code_len,
                    state_supplied = state_param.is_some(),
                    "No active or unexpired OAuth authorization attempt found for callback"
                );
                AppError::Unauthorized("No active or unexpired OAuth authorization attempt found".to_string())
            })?;

        (
            supabase
                .exchange_pkce_code(&code, &attempt.code_verifier)
                .await?,
            "pkce",
        )
    };

    state.cloud_auth_store.save_session(sess.clone());
    state
        .cloud_auth_store
        .set_active_account_id(Some(sess.user_id.clone()))
        .await;

    persist_cloud_session(&state, &sess);

    let profiles = supabase.list_profiles(&sess.access_token).await.unwrap_or_default();
    let profile_count = profiles.len();

    let account = json!({
        "id": sess.user_id,
        "account_type": "cloud",
        "email": sess.email,
        "display_name": sess.email,
        "created_at": sess.created_at,
    });

    tracing::info!(
        flow = grant_flow,
        user_id = %sess.user_id,
        profile_count,
        "Cloud callback completed; session saved"
    );

    Ok(Json(json!({
        "ok": true,
        "account": account,
        "session": sess,
        "profile_count": profile_count,
        "setup_complete": profile_count >= 1,
        "max_profiles": 5,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RefreshTokenBody {
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// POST /api/v1/auth/cloud/refresh - Refresh cloud session tokens
pub async fn cloud_refresh_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    body: Option<Json<RefreshTokenBody>>,
) -> Result<Json<Value>> {
    let supabase = require_supabase(&state)?;

    let refresh_token = body
        .and_then(|b| b.0.refresh_token)
        .or_else(|| {
            state
                .cloud_auth_store
                .get_session(&owner_id)
                .map(|s| s.refresh_token)
        })
        .or_else(|| {
            state
                .cloud_auth_store
                .get_first_session()
                .map(|s| s.refresh_token)
        })
        .ok_or_else(|| AppError::Unauthorized("No refresh token provided or active".to_string()))?;

    let sess = supabase.refresh(&refresh_token).await?;
    state.cloud_auth_store.save_session(sess.clone());
    persist_cloud_session(&state, &sess);

    Ok(Json(json!({
        "ok": true,
        "session": sess,
    })))
}

/// GET /api/v1/auth/cloud/session - Inspect current active cloud session
pub async fn cloud_session_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let session = state
        .cloud_auth_store
        .get_session(&owner_id)
        .or_else(|| state.cloud_auth_store.get_first_session());

    match session {
        Some(sess) => Ok(Json(json!({
            "ok": true,
            "has_session": true,
            "session": sess,
        }))),
        None => Ok(Json(json!({
            "ok": true,
            "has_session": false,
            "session": Value::Null,
        }))),
    }
}

#[cfg(test)]
mod callback_tests {
    use super::*;
    use crate::auth::store::CloudAuthStore;

    /// Replicates the exact JSON body the shell bridge builds for a GitHub
    /// callback whose deep link carried no `state` — the shape that produced a
    /// locally-raised 400 on `POST /api/v1/auth/cloud/callback`.
    #[test]
    fn bridge_payload_deserializes() {
        let v = serde_json::json!({
            "url": "delulu://auth/callback?code=6e543668-27a0-4e28-8091-7a0417b04722",
            "code": "6e543668-27a0-4e28-8091-7a0417b04722",
            "state": null,
            "token_hash": null,
            "type": null,
        });
        let _body: CloudCallbackBody = serde_json::from_value(v)
            .expect("bridge callback body must deserialize into CloudCallbackBody");
    }

    /// The extraction half of the handler: a `delulu://` deep-link URL must parse
    /// under `reqwest::Url` and yield its `code` query pair. If this fails, the
    /// handler's `Validation("Invalid callback URL...")` arm is the 400.
    #[test]
    fn deep_link_url_parses_and_yields_code() {
        let raw = "delulu://auth/callback?code=6e543668-27a0-4e28-8091-7a0417b04722";
        let parsed = reqwest::Url::parse(raw)
            .expect("a deep-link callback URL must parse for the core handler");
        let mut code_val = None;
        for (k, v) in parsed.query_pairs() {
            if k == "code" {
                code_val = Some(v.to_string());
            }
        }
        assert_eq!(code_val.as_deref(), Some("6e543668-27a0-4e28-8091-7a0417b04722"));
    }

    /// The lookup half: with state absent, the newest in-flight attempt must be
    /// consumable — this is what turns `consume_pkce_attempt(None)` into a
    /// viable OAuth completion path.
    #[test]
    fn attempt_lookup_falls_back_to_newest_when_state_absent() {
        let store = CloudAuthStore::new();
        store.save_pkce_attempt(
            "state-a".to_string(),
            "verifier-a".to_string(),
            "github".to_string(),
        );
        let attempt = store
            .consume_pkce_attempt(None)
            .expect("state-less callback must consume the newest in-flight attempt");
        assert_eq!(attempt.code_verifier, "verifier-a");
        // One-shot semantics: it must not be consumable twice.
        assert!(store.consume_pkce_attempt(Some("state-a")).is_none());
    }
}


