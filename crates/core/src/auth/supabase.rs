//! Minimal Supabase client (GoTrue auth) used by the core.
//!
//! The core is the **only** component that talks to Supabase. The shell/UI never
//! sees a project URL, an anon key, a JWT, or an RLS concept — it asks the core
//! to begin a sign-in and polls the resulting session. Google/GitHub are never
//! contacted directly either: Supabase is the OAuth broker, and we only pass a
//! provider name plus a PKCE challenge to its `/authorize` endpoint.
//!
//! All outbound calls go through [`safe_get_or_post`], so they inherit the
//! core's SSRF guard and the "require HTTPS whenever an API key is attached"
//! rule. A self-hosted Supabase on a private address is therefore reachable only
//! when the host opts into it, via `Config.outbound`.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde_json::Value;

use crate::error::{AppError, Result};
use crate::net::outbound::safe_get_or_post;
use crate::net::OutboundPolicy;

use super::session::SupabaseSession;
use crate::database::sqlite::traits::ProfilePreferences;

const AUTH_TIMEOUT: Duration = Duration::from_secs(15);

/// A thin GoTrue client bound to one Supabase project and one outbound policy.
#[derive(Clone)]
pub struct SupabaseClient {
    base_url: String,
    anon_key: String,
    outbound: OutboundPolicy,
}

impl SupabaseClient {
    /// Build a client from a project URL, its (public) anon key, and the
    /// outbound policy this core reaches the network under.
    pub fn new(
        base_url: impl Into<String>,
        anon_key: impl Into<String>,
        outbound: OutboundPolicy,
    ) -> Result<Self> {
        let base_url = base_url
            .into()
            .trim()
            .trim_end_matches('/')
            .to_string();
        let anon_key = anon_key.into().trim().to_string();
        if base_url.is_empty() || anon_key.is_empty() {
            return Err(AppError::Validation(
                "Supabase project URL and anon key are both required".to_string(),
            ));
        }
        Ok(Self {
            base_url,
            anon_key,
            outbound,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Headers for unauthenticated calls: the public anon key acts as the API key.
    fn anon_headers(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.anon_key) {
            h.insert("apikey", v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer {}", self.anon_key)) {
            h.insert(AUTHORIZATION, v);
        }
        h
    }

    /// Headers for calls made on behalf of a signed-in user (RLS applies).
    fn user_headers(&self, access_token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.anon_key) {
            h.insert("apikey", v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer {access_token}")) {
            h.insert(AUTHORIZATION, v);
        }
        h
    }

    /// Headers for profile-scoped calls enforced by DB-level `x-profile-access-token` RLS/RPCs.
    fn user_profile_headers(&self, access_token: &str, profile_access_token: &str) -> HeaderMap {
        let mut h = self.user_headers(access_token);
        if let Ok(v) = HeaderValue::from_str(profile_access_token) {
            h.insert("x-profile-access-token", v);
        }
        h
    }

    /// Build the Supabase authorize URL to open in the user's browser.
    ///
    /// `redirect_to` must already be allowlisted in the Supabase dashboard. The
    /// core derives it from its own reachable base URL, so the same value works
    /// whether the core runs on loopback or on a remote host.
    pub fn authorize_url(
        &self,
        provider: &str,
        redirect_to: &str,
        challenge: &str,
        state: &str,
    ) -> String {
        format!(
            "{}/auth/v1/authorize?provider={}&redirect_to={}&code_challenge={}&code_challenge_method=s256&state={}",
            self.base_url,
            urlencoding::encode(provider),
            urlencoding::encode(redirect_to),
            urlencoding::encode(challenge),
            urlencoding::encode(state),
        )
    }

    /// Exchange an OAuth authorization code (PKCE) for a session.
    pub async fn exchange_pkce_code(
        &self,
        auth_code: &str,
        code_verifier: &str,
    ) -> Result<SupabaseSession> {
        let url = format!("{}/auth/v1/token?grant_type=pkce", self.base_url);
        let body = serde_json::json!({
            "auth_code": auth_code,
            "code_verifier": code_verifier,
        });
        let v = self.post_json(&url, self.anon_headers(), body).await?;
        SupabaseSession::from_token_response(&v)
    }

    /// Email + password sign-in.
    pub async fn sign_in_password(&self, email: &str, password: &str) -> Result<SupabaseSession> {
        let url = format!("{}/auth/v1/token?grant_type=password", self.base_url);
        let body = serde_json::json!({ "email": email, "password": password });
        let v = self.post_json(&url, self.anon_headers(), body).await?;
        SupabaseSession::from_token_response(&v)
    }

    /// Email + password sign-up. With confirmation enabled Supabase emails a
    /// link; the raw JSON response is returned so the caller can report whether
    /// a session was granted immediately or confirmation is pending.
    pub async fn sign_up_password(
        &self,
        email: &str,
        password: &str,
        redirect_to: &str,
    ) -> Result<Value> {
        let url = format!("{}/auth/v1/signup", self.base_url);
        let body = serde_json::json!({
            "email": email,
            "password": password,
            "options": { "email_redirect_to": redirect_to },
        });
        self.post_json(&url, self.anon_headers(), body).await
    }

    /// Refresh an expired access token.
    pub async fn refresh(&self, refresh_token: &str) -> Result<SupabaseSession> {
        let url = format!("{}/auth/v1/token?grant_type=refresh_token", self.base_url);
        let body = serde_json::json!({ "refresh_token": refresh_token });
        let v = self.post_json(&url, self.anon_headers(), body).await?;
        SupabaseSession::from_token_response(&v)
    }

    /// Complete an email-confirmation link flow (`POST /auth/v1/verify`).
    ///
    /// Covers the token-hash format Supabase sends in confirmation emails
    /// (`/<redirect>?token_hash=...&type=signup|token_hash=...&type=email`),
    /// which carries no `code` and therefore cannot go through the PKCE
    /// exchange branch of the deep-link callback. Returns the session the
    /// verification grants, when the token is still valid.
    pub async fn verify_email(&self, token_hash: &str, token_type: &str) -> Result<SupabaseSession> {
        let url = format!("{}/auth/v1/verify", self.base_url);
        let body = serde_json::json!({
            "type": token_type,
            "token_hash": token_hash,
        });
        let v = self.post_json(&url, self.anon_headers(), body).await?;
        SupabaseSession::from_token_response(&v)
    }

    /// Best-effort sign-out: revokes the refresh token server-side.
    pub async fn sign_out(&self, access_token: &str) -> Result<()> {
        let url = format!("{}/auth/v1/logout", self.base_url);
        let _ = self
            .post_json(&url, self.user_headers(access_token), serde_json::json!({}))
            .await;
        Ok(())
    }

    /// Generic RPC execution on Supabase PostgREST (`POST /rest/v1/rpc/{name}`).
    pub async fn rpc(
        &self,
        rpc_name: &str,
        params: Value,
        access_token: Option<&str>,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/rpc/{}", self.base_url, rpc_name);
        let headers = match access_token {
            Some(token) => self.user_headers(token),
            None => self.anon_headers(),
        };
        self.post_json(&url, headers, params).await
    }

    /// Validate an access token against GoTrue (`GET /auth/v1/user`).
    pub async fn get_user(&self, access_token: &str) -> Result<Value> {
        let url = format!("{}/auth/v1/user", self.base_url);
        self.request_json(reqwest::Method::GET, &url, self.user_headers(access_token), None).await
    }

    /// List safe profile metadata for "Who's Watching?" via `list_my_profiles` RPC.
    pub async fn list_profiles(&self, access_token: &str) -> Result<Vec<Value>> {
        let val = self
            .rpc("list_my_profiles", serde_json::json!({}), Some(access_token))
            .await?;
        match val {
            Value::Array(items) => Ok(items),
            _ => Ok(vec![]),
        }
    }

    /// Create profile for authenticated user via `create_profile_secure` RPC.
    pub async fn create_profile(
        &self,
        access_token: &str,
        name: &str,
        avatar_seed: &str,
        pin: Option<&str>,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "p_name": name,
            "p_avatar_seed": avatar_seed,
            "p_pin": pin,
        });
        self.rpc("create_profile_secure", body, Some(access_token)).await
    }

    /// Update profile name/avatar via `update_profile_identity` RPC (verifies PIN in Postgres).
    pub async fn update_profile(
        &self,
        access_token: &str,
        profile_id: &str,
        name: Option<&str>,
        avatar_seed: Option<&str>,
        pin: Option<&str>,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_name": name,
            "p_avatar_seed": avatar_seed,
            "p_pin": pin,
        });
        self.rpc("update_profile_identity", body, Some(access_token)).await
    }

    /// Delete non-root profile via `delete_profile_verified` RPC (verifies PIN in Postgres).
    pub async fn delete_profile(
        &self,
        access_token: &str,
        profile_id: &str,
        pin: Option<&str>,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_pin": pin,
        });
        self.rpc("delete_profile_verified", body, Some(access_token)).await
    }

    /// Read playback preferences for a profile (enforced by `x-profile-access-token` RLS).
    pub async fn get_profile_preferences(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
    ) -> Result<Option<ProfilePreferences>> {
        let url = format!(
            "{}/rest/v1/profiles?id=eq.{}&select=preferred_audio_lang,preferred_sub_lang,auto_load_subtitles,sub_size,sub_color,sub_outline_color,show_discord_activity,preferred_resolution,preferred_stream_type,auto_play_source,resolution_fallback_mode,dead_torrent_guard,torrent_min_seeders,autoplay_next_episode,prefetch_next_episode,next_episode_toast",
            self.base_url,
            urlencoding::encode(profile_id)
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        match val {
            Value::Array(items) => {
                if let Some(first) = items.into_iter().next() {
                    let prefs = serde_json::from_value::<ProfilePreferences>(first)
                        .map_err(|e| AppError::Internal(format!("Failed to parse profile preferences: {e}")))?;
                    Ok(Some(prefs))
                } else {
                    Err(AppError::ProfileSessionExpired(
                        "Profile session expired or replaced on another device".to_string(),
                    ))
                }
            }
            _ => Err(AppError::ProfileSessionExpired(
                "Profile session expired or replaced on another device".to_string(),
            )),
        }
    }

    /// Update playback preferences for a profile (enforced by `x-profile-access-token` RLS).
    pub async fn update_profile_preferences(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        prefs: &ProfilePreferences,
    ) -> Result<ProfilePreferences> {
        let url = format!(
            "{}/rest/v1/profiles?id=eq.{}&select=preferred_audio_lang,preferred_sub_lang,auto_load_subtitles,sub_size,sub_color,sub_outline_color,show_discord_activity,preferred_resolution,preferred_stream_type,auto_play_source,resolution_fallback_mode,dead_torrent_guard,torrent_min_seeders,autoplay_next_episode,prefetch_next_episode,next_episode_toast",
            self.base_url,
            urlencoding::encode(profile_id)
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let body = serde_json::to_value(prefs)
            .map_err(|e| AppError::Internal(format!("Failed to serialize preferences: {e}")))?;
        let val = self
            .request_json(reqwest::Method::PATCH, &url, headers, Some(body))
            .await?;
        match val {
            Value::Array(items) => {
                if let Some(first) = items.into_iter().next() {
                    serde_json::from_value::<ProfilePreferences>(first)
                        .map_err(|e| AppError::Internal(format!("Failed to parse updated preferences: {e}")))
                } else {
                    Err(AppError::ProfileSessionExpired(
                        "Profile session expired or replaced on another device".to_string(),
                    ))
                }
            }
            Value::Object(_) => {
                serde_json::from_value::<ProfilePreferences>(val)
                    .map_err(|e| AppError::Internal(format!("Failed to parse updated preferences: {e}")))
            }
            _ => Ok(prefs.clone()),
        }
    }

    /// Set, change, or remove profile PIN via `set_profile_pin` RPC (old PIN verified in Postgres).
    pub async fn set_profile_pin(
        &self,
        access_token: &str,
        profile_id: &str,
        pin: Option<&str>,
        current_pin: Option<&str>,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_pin": pin,
            "p_current_pin": current_pin,
        });
        self.rpc("set_profile_pin", body, Some(access_token)).await
    }

    /// Verify PIN (if set), invalidate any prior device session, and issue a fresh profile access token.
    pub async fn login_profile(
        &self,
        profile_id: &str,
        pin: Option<&str>,
        access_token: &str,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_pin": pin,
        });
        self.rpc("login_profile", body, Some(access_token)).await
    }

    /// Explicitly delete this device's active profile session in Supabase.
    pub async fn logout_profile(
        &self,
        profile_id: &str,
        profile_access_token: &str,
        access_token: &str,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/rpc/logout_profile", self.base_url);
        let body = serde_json::json!({ "p_profile_id": profile_id });
        self.post_json(
            &url,
            self.user_profile_headers(access_token, profile_access_token),
            body,
        )
        .await
    }

    /// Verify that `profile_access_token` is still active in Supabase (throws 42501 if kicked).
    pub async fn assert_profile_session(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
    ) -> Result<()> {
        let url = format!("{}/rest/v1/rpc/assert_profile_session", self.base_url);
        let body = serde_json::json!({ "p_profile_id": profile_id });
        let _ = self
            .post_json(
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                body,
            )
            .await?;
        Ok(())
    }

    /// Delete user account from Supabase GoTrue Auth using SECURITY DEFINER RPC.
    pub async fn delete_user_account(&self, access_token: &str) -> Result<()> {
        let _ = self
            .rpc("delete_user_account", serde_json::json!({}), Some(access_token))
            .await?;
        Ok(())
    }

    // ── Watchlist PostgREST Methods ──────────────────────────────────────────

    /// Retrieve watchlist for a profile from Supabase PostgREST.
    /// Retrieve watchlist for a profile from Supabase PostgREST.
    pub async fn get_watchlist(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "{}/rest/v1/watchlist?profile_id=eq.{}&select=id,profile_id,tmdb_id,media_type,added_at&order=added_at.desc&limit={}&offset={}",
            self.base_url,
            urlencoding::encode(profile_id),
            limit,
            offset
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        let items = match val {
            Value::Array(items) => items,
            _ => vec![],
        };
        if items.is_empty() {
            self.assert_profile_session(access_token, profile_access_token, profile_id)
                .await?;
        }
        Ok(items)
    }

    /// Add an item to profile watchlist in Supabase PostgREST.
    pub async fn add_to_watchlist(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        tmdb_id: u32,
        media_type: &str,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/watchlist", self.base_url);
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("resolution=merge-duplicates,return=representation"),
        );
        let body = serde_json::json!({
            "profile_id": profile_id,
            "tmdb_id": tmdb_id,
            "media_type": media_type,
        });
        let val = self
            .request_json(reqwest::Method::POST, &url, headers, Some(body))
            .await?;
        if let Value::Array(mut items) = val {
            return Ok(items.pop().unwrap_or(serde_json::Value::Null));
        }
        Ok(val)
    }

    /// Remove an item from profile watchlist in Supabase PostgREST.
    pub async fn remove_from_watchlist(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/watchlist?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let val = self
            .request_json(reqwest::Method::DELETE, &url, headers, None)
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    /// Check if item is in profile watchlist in Supabase PostgREST.
    pub async fn is_in_watchlist(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/watchlist?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}&select=id",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(false)
        }
    }

    /// Retrieve all watchlist item keys (`media_type:tmdb_id`) for quick indexing.
    pub async fn get_watchlist_ids(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
    ) -> Result<Vec<String>> {
        let url = format!(
            "{}/rest/v1/watchlist?profile_id=eq.{}&select=media_type,tmdb_id",
            self.base_url,
            urlencoding::encode(profile_id)
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        match val {
            Value::Array(items) => {
                if items.is_empty() {
                    self.assert_profile_session(access_token, profile_access_token, profile_id)
                        .await?;
                }
                let ids = items
                    .iter()
                    .filter_map(|it| {
                        let m = it.get("media_type")?.as_str()?;
                        let id = it.get("tmdb_id")?.as_i64()?;
                        Some(format!("{}:{}", m, id))
                    })
                    .collect();
                Ok(ids)
            }
            _ => Ok(Vec::new()),
        }
    }

    // ── Favorites PostgREST Methods ──────────────────────────────────────────

    /// Retrieve favorites for a profile from Supabase PostgREST.
    pub async fn get_favorites(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "{}/rest/v1/favorites?profile_id=eq.{}&select=id,profile_id,tmdb_id,media_type,added_at&order=added_at.desc&limit={}&offset={}",
            self.base_url,
            urlencoding::encode(profile_id),
            limit,
            offset
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        let items = match val {
            Value::Array(items) => items,
            _ => vec![],
        };
        if items.is_empty() {
            self.assert_profile_session(access_token, profile_access_token, profile_id)
                .await?;
        }
        Ok(items)
    }

    /// Add an item to profile favorites in Supabase PostgREST.
    pub async fn add_to_favorites(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        tmdb_id: u32,
        media_type: &str,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/favorites", self.base_url);
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("resolution=merge-duplicates,return=representation"),
        );
        let body = serde_json::json!({
            "profile_id": profile_id,
            "tmdb_id": tmdb_id,
            "media_type": media_type,
        });
        let val = self
            .request_json(reqwest::Method::POST, &url, headers, Some(body))
            .await?;
        if let Value::Array(mut items) = val {
            return Ok(items.pop().unwrap_or(serde_json::Value::Null));
        }
        Ok(val)
    }

    /// Remove an item from profile favorites in Supabase PostgREST.
    pub async fn remove_from_favorites(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/favorites?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let val = self
            .request_json(reqwest::Method::DELETE, &url, headers, None)
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    /// Check if item is in profile favorites in Supabase PostgREST.
    pub async fn is_in_favorites(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/favorites?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}&select=id",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(false)
        }
    }

    /// Retrieve all favorite item keys (`media_type:tmdb_id`) for quick indexing.
    pub async fn get_favorites_ids(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
    ) -> Result<Vec<String>> {
        let url = format!(
            "{}/rest/v1/favorites?profile_id=eq.{}&select=media_type,tmdb_id",
            self.base_url,
            urlencoding::encode(profile_id)
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        match val {
            Value::Array(items) => {
                if items.is_empty() {
                    self.assert_profile_session(access_token, profile_access_token, profile_id)
                        .await?;
                }
                let ids = items
                    .iter()
                    .filter_map(|it| {
                        let m = it.get("media_type")?.as_str()?;
                        let id = it.get("tmdb_id")?.as_i64()?;
                        Some(format!("{}:{}", m, id))
                    })
                    .collect();
                Ok(ids)
            }
            _ => Ok(Vec::new()),
        }
    }

    // ── Watch History PostgREST Methods ──────────────────────────────────────

    /// Retrieve watched history for a profile from Supabase PostgREST.
    pub async fn get_watched_history(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&select=id,profile_id,tmdb_id,media_type,season_number,episode_number,completed,up_next_dismissed,watched_at&order=watched_at.desc&limit={}&offset={}",
            self.base_url,
            urlencoding::encode(profile_id),
            limit,
            offset
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        let items = match val {
            Value::Array(items) => items,
            _ => vec![],
        };
        if items.is_empty() {
            self.assert_profile_session(access_token, profile_access_token, profile_id)
                .await?;
        }
        Ok(items)
    }

    /// Retrieve title-level watched items (`season_number = -1, episode_number = -1, completed = true`) for a profile.
    pub async fn get_title_watched(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&completed=eq.true&season_number=eq.-1&episode_number=eq.-1&select=id,profile_id,tmdb_id,media_type,season_number,episode_number,completed,watched_at&order=watched_at.desc&limit={}&offset={}",
            self.base_url,
            urlencoding::encode(profile_id),
            limit,
            offset
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        let items = match val {
            Value::Array(items) => items,
            _ => vec![],
        };
        if items.is_empty() {
            self.assert_profile_session(access_token, profile_access_token, profile_id)
                .await?;
        }
        Ok(items)
    }

    /// Retrieve all title-level watched item keys (`media_type:tmdb_id`) for quick indexing.
    pub async fn get_watched_title_ids(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
    ) -> Result<Vec<String>> {
        let url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&completed=eq.true&season_number=eq.-1&episode_number=eq.-1&select=media_type,tmdb_id",
            self.base_url,
            urlencoding::encode(profile_id)
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        match val {
            Value::Array(items) => {
                if items.is_empty() {
                    self.assert_profile_session(access_token, profile_access_token, profile_id)
                        .await?;
                }
                let ids = items
                    .iter()
                    .filter_map(|it| {
                        let m = it.get("media_type")?.as_str()?;
                        let id = it.get("tmdb_id")?.as_i64()?;
                        Some(format!("{}:{}", m, id))
                    })
                    .collect();
                Ok(ids)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Dismiss "Up Next" for a TV show in Supabase PostgREST without deleting watch history.
    pub async fn dismiss_up_next(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let body = serde_json::json!({ "up_next_dismissed": true });
        let val = self
            .request_json(reqwest::Method::PATCH, &url, headers, Some(body))
            .await?;
        if let Value::Array(items) = val {
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    /// Record watched title or episode in Supabase PostgREST.
    pub async fn record_watched(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        tmdb_id: u32,
        media_type: &str,
        season_number: Option<i32>,
        episode_number: Option<i32>,
        completed: bool,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/watch_history", self.base_url);
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("resolution=merge-duplicates,return=representation"),
        );
        let body = serde_json::json!({
            "profile_id": profile_id,
            "tmdb_id": tmdb_id,
            "media_type": media_type,
            "season_number": season_number.unwrap_or(-1),
            "episode_number": episode_number.unwrap_or(-1),
            "completed": completed,
            "up_next_dismissed": false,
            "watched_at": chrono::Utc::now().to_rfc3339(),
        });
        let val = self
            .request_json(reqwest::Method::POST, &url, headers, Some(body))
            .await?;
        if let Value::Array(mut items) = val {
            return Ok(items.pop().unwrap_or(serde_json::Value::Null));
        }
        Ok(val)
    }

    /// Remove title or episode from watched history in Supabase PostgREST.
    pub async fn remove_watched(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season_number: Option<i32>,
        episode_number: Option<i32>,
    ) -> Result<bool> {
        let mut url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        if let Some(s) = season_number {
            url.push_str(&format!("&season_number=eq.{}", s));
        }
        if let Some(e) = episode_number {
            url.push_str(&format!("&episode_number=eq.{}", e));
        }
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let val = self
            .request_json(reqwest::Method::DELETE, &url, headers, None)
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    /// Remove a watch history item by primary key ID in Supabase PostgREST.
    pub async fn remove_watched_by_id(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        id: i64,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/watch_history?id=eq.{}&profile_id=eq.{}",
            self.base_url,
            id,
            urlencoding::encode(profile_id)
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let val = self
            .request_json(reqwest::Method::DELETE, &url, headers, None)
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    /// Check if title or episode is marked watched in Supabase PostgREST.
    pub async fn is_watched(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season_number: Option<i32>,
        episode_number: Option<i32>,
    ) -> Result<bool> {
        let mut url = format!(
            "{}/rest/v1/watch_history?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}&select=id",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        if let Some(s) = season_number {
            url.push_str(&format!("&season_number=eq.{}", s));
        }
        if let Some(e) = episode_number {
            url.push_str(&format!("&episode_number=eq.{}", e));
        }
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(false)
        }
    }

    /// Retrieve aggregate meta status (watchlist, favorites, and 3-level watched hierarchy) via RPC.
    pub async fn get_media_meta_status(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/rpc/get_media_meta_status", self.base_url);
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_media_type": media_type,
            "p_tmdb_id": tmdb_id,
        });
        self.request_json(
            reqwest::Method::POST,
            &url,
            self.user_profile_headers(access_token, profile_access_token),
            Some(body),
        )
        .await
    }

    /// Execute atomic watched mutation (mark/unmark for single or batch items up to 500) via RPC.
    pub async fn mutate_watched_items(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        action: &str,
        items: &[crate::database::sqlite::traits::WatchedItemKey],
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/rpc/mutate_watched_items", self.base_url);
        let body = serde_json::json!({
            "p_profile_id": profile_id,
            "p_media_type": media_type,
            "p_tmdb_id": tmdb_id,
            "p_action": action,
            "p_items": items,
        });
        self.request_json(
            reqwest::Method::POST,
            &url,
            self.user_profile_headers(access_token, profile_access_token),
            Some(body),
        )
        .await
    }

    // ── Continue Watching PostgREST Methods ──────────────────────────────────

    /// List unfinished continue watching items (< 95%) from Supabase PostgREST.
    pub async fn list_continue_watching(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        limit: u32,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "{}/rest/v1/continue_watching?profile_id=eq.{}&progress_percentage=lt.95&select=id,profile_id,tmdb_id,media_type,season_number,episode_number,current_time_sec,duration_sec,progress_percentage,updated_at&order=updated_at.desc&limit={}",
            self.base_url,
            urlencoding::encode(profile_id),
            limit
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        let items = match val {
            Value::Array(items) => items,
            _ => vec![],
        };
        if items.is_empty() {
            self.assert_profile_session(access_token, profile_access_token, profile_id)
                .await?;
        }
        Ok(items)
    }

    /// Retrieve progress for a specific title/episode from Supabase PostgREST.
    pub async fn get_continue_watching_item(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season_number: Option<i32>,
        episode_number: Option<i32>,
    ) -> Result<Option<Value>> {
        let s = season_number.unwrap_or(-1);
        let e = episode_number.unwrap_or(-1);
        let url = format!(
            "{}/rest/v1/continue_watching?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}&season_number=eq.{}&episode_number=eq.{}&select=id,profile_id,tmdb_id,media_type,season_number,episode_number,current_time_sec,duration_sec,progress_percentage,updated_at",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id,
            s,
            e
        );
        let val = self
            .request_json(
                reqwest::Method::GET,
                &url,
                self.user_profile_headers(access_token, profile_access_token),
                None,
            )
            .await?;
        if let Value::Array(mut items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(items.pop())
        } else {
            Ok(None)
        }
    }

    /// Upsert playback progress into Supabase PostgREST.
    pub async fn upsert_continue_watching(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        tmdb_id: u32,
        media_type: &str,
        season_number: Option<i32>,
        episode_number: Option<i32>,
        current_time_sec: f64,
        duration_sec: f64,
        progress_percentage: f64,
    ) -> Result<Value> {
        let url = format!("{}/rest/v1/continue_watching?on_conflict=profile_id,tmdb_id,media_type,season_number,episode_number", self.base_url);
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("resolution=merge-duplicates,return=representation"),
        );
        let body = serde_json::json!({
            "profile_id": profile_id,
            "tmdb_id": tmdb_id,
            "media_type": media_type,
            "season_number": season_number.unwrap_or(-1),
            "episode_number": episode_number.unwrap_or(-1),
            "current_time_sec": current_time_sec,
            "duration_sec": duration_sec,
            "progress_percentage": progress_percentage,
        });
        let val = self
            .request_json(reqwest::Method::POST, &url, headers, Some(body))
            .await?;
        if let Value::Array(mut items) = val {
            return Ok(items.pop().unwrap_or(serde_json::Value::Null));
        }
        Ok(val)
    }

    /// Remove an item from continue watching in Supabase PostgREST.
    pub async fn delete_continue_watching(
        &self,
        access_token: &str,
        profile_access_token: &str,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        _season_number: Option<i32>,
        _episode_number: Option<i32>,
    ) -> Result<bool> {
        let url = format!(
            "{}/rest/v1/continue_watching?profile_id=eq.{}&media_type=eq.{}&tmdb_id=eq.{}",
            self.base_url,
            urlencoding::encode(profile_id),
            urlencoding::encode(media_type),
            tmdb_id
        );
        let mut headers = self.user_profile_headers(access_token, profile_access_token);
        headers.insert(
            "Prefer",
            reqwest::header::HeaderValue::from_static("return=representation"),
        );
        let val = self
            .request_json(reqwest::Method::DELETE, &url, headers, None)
            .await?;
        if let Value::Array(items) = val {
            if items.is_empty() {
                self.assert_profile_session(access_token, profile_access_token, profile_id)
                    .await?;
            }
            Ok(!items.is_empty())
        } else {
            Ok(true)
        }
    }

    async fn post_json(&self, url: &str, headers: HeaderMap, body: Value) -> Result<Value> {
        self.request_json(reqwest::Method::POST, url, headers, Some(body)).await
    }

    async fn request_json(
        &self,
        method: reqwest::Method,
        url: &str,
        headers: HeaderMap,
        body: Option<Value>,
    ) -> Result<Value> {
        let resp = safe_get_or_post(
            method,
            url,
            Some(headers),
            body,
            Some(AUTH_TIMEOUT),
            self.outbound,
        )
        .await?;

        let status = resp.status();
        let value: Value = resp.json().await.map_err(AppError::Http)?;

        if !status.is_success() {
            let pg_code = value.get("code").and_then(|x| x.as_str()).unwrap_or("");
            let message = value
                .get("error_description")
                .or_else(|| value.get("msg"))
                .or_else(|| value.get("message"))
                .or_else(|| value.get("error"))
                .and_then(|x| x.as_str())
                .unwrap_or("Supabase request failed")
                .to_string();
            if pg_code == "42501"
                || message.contains("invalid_profile_session")
                || message.contains("row-level security policy")
            {
                return Err(AppError::ProfileSessionExpired(
                    "Profile session expired or replaced on another device".to_string(),
                ));
            }
            return Err(match status.as_u16() {
                400 | 401 | 403 | 409 | 422 => AppError::Unauthorized(message),
                404 => AppError::NotFound(message),
                _ => AppError::Internal(format!("Supabase error ({status}): {message}")),
            });
        }

        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(url: &str, key: &str) -> Result<SupabaseClient> {
        SupabaseClient::new(url, key, OutboundPolicy::default())
    }

    #[test]
    fn trims_trailing_slash_and_rejects_empty_credentials() {
        let c = client("https://proj.supabase.co/", "anon").unwrap();
        assert_eq!(c.base_url(), "https://proj.supabase.co");
        assert!(client("", "anon").is_err());
        assert!(client("https://proj.supabase.co", "").is_err());
    }

    #[test]
    fn authorize_url_carries_and_encodes_every_param() {
        let c = client("https://proj.supabase.co", "anon").unwrap();
        let url = c.authorize_url(
            "google",
            "http://127.0.0.1:27650/api/v1/auth/callback",
            "CHAL-1",
            "STATE-1",
        );
        assert!(url.starts_with("https://proj.supabase.co/auth/v1/authorize?"));
        assert!(url.contains("provider=google"));
        assert!(url.contains("code_challenge=CHAL-1"));
        assert!(url.contains("code_challenge_method=s256"));
        assert!(url.contains("state=STATE-1"));
        assert!(url.contains(
            "redirect_to=http%3A%2F%2F127.0.0.1%3A27650%2Fapi%2Fv1%2Fauth%2Fcallback"
        ));
    }
}
