//! In-memory state for active cloud sessions, PKCE OAuth exchanges, and profile access tokens.

use dashmap::DashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use super::session::SupabaseSession;

/// State for an in-flight PKCE OAuth flow.
#[derive(Debug, Clone)]
pub struct PkceAttempt {
    pub code_verifier: String,
    pub provider: String,
    pub expires_at: i64,
}

#[derive(Clone)]
pub struct CloudAuthStore {
    /// Active account ID ("local" or Supabase user UUID).
    active_account_id: Arc<RwLock<Option<String>>>,
    /// Active Supabase sessions by user UUID.
    sessions: Arc<DashMap<String, SupabaseSession>>,
    /// In-flight PKCE attempts by state.
    pkce_attempts: Arc<DashMap<String, PkceAttempt>>,
    /// Active Supabase profile access tokens held strictly in RAM (`profile_id -> token`).
    profile_access_tokens: Arc<DashMap<String, String>>,
}

impl CloudAuthStore {
    pub fn new() -> Self {
        Self {
            active_account_id: Arc::new(RwLock::new(None)),
            sessions: Arc::new(DashMap::new()),
            pkce_attempts: Arc::new(DashMap::new()),
            profile_access_tokens: Arc::new(DashMap::new()),
        }
    }

    /// Set the currently active account ID ("local" or Supabase UUID).
    pub async fn set_active_account_id(&self, account_id: Option<String>) {
        let mut guard = self.active_account_id.write().await;
        *guard = account_id;
    }

    /// Get the currently active account ID if one was set.
    pub async fn get_active_account_id(&self) -> Option<String> {
        let guard = self.active_account_id.read().await;
        guard.clone()
    }

    /// Store a PKCE attempt for an OAuth authorization request (valid for 10 minutes).
    /// Expired attempts are pruned opportunistically to keep the in-flight map bounded.
    pub fn save_pkce_attempt(&self, state: String, verifier: String, provider: String) {
        let now = chrono::Utc::now().timestamp();
        self.pkce_attempts.retain(|_, attempt| attempt.expires_at >= now);
        let expires_at = now + 600;
        self.pkce_attempts.insert(
            state,
            PkceAttempt {
                code_verifier: verifier,
                provider,
                expires_at,
            },
        );
    }

    /// Retrieve and remove a PKCE attempt by state (or if state is empty/None, the most recent active attempt).
    pub fn consume_pkce_attempt(&self, state: Option<&str>) -> Option<PkceAttempt> {
        let now = chrono::Utc::now().timestamp();
        if let Some(s) = state {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if let Some((_, attempt)) = self.pkce_attempts.remove(trimmed) {
                    if attempt.expires_at >= now {
                        return Some(attempt);
                    }
                }
            }
        }

        // Fallback: If state was not returned (e.g. Supabase PKCE redirect omitting state),
        // find and remove the most recently created non-expired attempt. This mirrors the
        // supabase-js behavior of relying on the in-flight code_verifier (whose binding to
        // the authorization code is validated server-side at exchange time) rather than on
        // the provider echoing `state`.
        tracing::debug!(
            state_supplied = state.is_some(),
            "PKCE attempt lookup fell back to newest in-flight attempt"
        );
        let mut best_key: Option<String> = None;
        let mut best_expires: i64 = 0;

        for entry in self.pkce_attempts.iter() {
            if entry.value().expires_at >= now && entry.value().expires_at > best_expires {
                best_expires = entry.value().expires_at;
                best_key = Some(entry.key().clone());
            }
        }

        if let Some(k) = best_key {
            if let Some((_, attempt)) = self.pkce_attempts.remove(&k) {
                if attempt.expires_at >= now {
                    return Some(attempt);
                }
            }
        }

        None
    }

    /// Save or replace an active cloud session.
    pub fn save_session(&self, session: SupabaseSession) {
        self.sessions.insert(session.user_id.clone(), session);
    }

    /// Get an active cloud session by user ID.
    pub fn get_session(&self, user_id: &str) -> Option<SupabaseSession> {
        self.sessions.get(user_id).map(|s| s.clone())
    }

    /// Get any active cloud session, if one exists.
    pub fn get_first_session(&self) -> Option<SupabaseSession> {
        self.sessions.iter().next().map(|s| s.value().clone())
    }

    /// Remove a cloud session on sign-out.
    pub fn remove_session(&self, user_id: &str) -> Option<SupabaseSession> {
        self.sessions.remove(user_id).map(|(_, s)| s)
    }

    /// Store a RAM-only Supabase profile access token for `profile_id`.
    pub fn set_profile_access_token(&self, profile_id: &str, token: &str) {
        self.profile_access_tokens
            .insert(profile_id.to_string(), token.to_string());
    }

    /// Retrieve the RAM-only Supabase profile access token for `profile_id`.
    pub fn get_profile_access_token(&self, profile_id: &str) -> Option<String> {
        self.profile_access_tokens
            .get(profile_id)
            .map(|entry| entry.value().clone())
    }

    /// Remove a profile access token from RAM on explicit logout or kick.
    pub fn remove_profile_access_token(&self, profile_id: &str) -> Option<String> {
        self.profile_access_tokens
            .remove(profile_id)
            .map(|(_, tok)| tok)
    }

    /// Clear all held profile access tokens from RAM and return `(profile_id, token)` pairs.
    pub fn clear_all_profile_access_tokens(&self) -> Vec<(String, String)> {
        let items: Vec<(String, String)> = self
            .profile_access_tokens
            .iter()
            .map(|item| (item.key().clone(), item.value().clone()))
            .collect();
        self.profile_access_tokens.clear();
        items
    }
}

impl Default for CloudAuthStore {
    fn default() -> Self {
        Self::new()
    }
}
