//! Cloud (Supabase) account session model.
//!
//! A [`SupabaseSession`] is the result of a successful sign-in with any method
//! (Google/GitHub OAuth, or email + password). Its `user_id` is the account
//! `owner_id` used across the rest of the core, so every existing owner-scoped
//! endpoint works unchanged for cloud accounts.

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};

/// A Supabase GoTrue session: tokens + the identity they belong to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupabaseSession {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds at which `access_token` expires.
    pub expires_at: i64,
    /// Supabase user UUID — this is the account `owner_id`.
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub created_at: i64,
}

/// The durable half of a cloud session — exactly what the OS credential store
/// should keep.
///
/// The short-lived `access_token` is deliberately **not** persisted: after a
/// core reboot it is worthless, and redeeming `refresh_token` for a fresh
/// session is both strictly more reliable and one request. Keeping the payload
/// minimal also matters practically: Windows Credential Manager rejects blobs
/// over 2560 bytes (the access-token JWT alone exceeds that), which is why full
/// session JSON silently failed to persist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCloudSession {
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
    pub refresh_token: String,
    #[serde(default)]
    pub created_at: i64,
}

impl From<&SupabaseSession> for PersistedCloudSession {
    fn from(s: &SupabaseSession) -> Self {
        Self {
            user_id: s.user_id.clone(),
            email: s.email.clone(),
            refresh_token: s.refresh_token.clone(),
            created_at: s.created_at,
        }
    }
}

impl PersistedCloudSession {
    /// An in-memory session with no access token. Used when the network is
    /// unreachable at boot: the account is retained optimistically and the
    /// proactive refresher treats `expires_at == 0` as "refresh on next tick".
    pub fn tokenless_session(&self) -> SupabaseSession {
        SupabaseSession {
            access_token: String::new(),
            refresh_token: self.refresh_token.clone(),
            expires_at: 0,
            user_id: self.user_id.clone(),
            email: self.email.clone(),
            created_at: self.created_at,
        }
    }
}

/// Parse a persisted blob. Accepts the slim format natively and also tolerates
/// legacy full-session JSON (unknown fields are ignored by serde).
pub fn parse_persisted_cloud_session(
    json: &str,
) -> std::result::Result<PersistedCloudSession, serde_json::Error> {
    serde_json::from_str(json)
}

impl SupabaseSession {
    /// Parse a GoTrue token response (`POST /auth/v1/token?grant_type=...`).
    pub fn from_token_response(v: &serde_json::Value) -> Result<Self> {
        let access_token = v
            .get("access_token")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                AppError::Unauthorized("Supabase response missing access_token".to_string())
            })?
            .to_string();
        let refresh_token = v
            .get("refresh_token")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                AppError::Unauthorized("Supabase response missing refresh_token".to_string())
            })?
            .to_string();
        let expires_in = v.get("expires_in").and_then(|x| x.as_i64()).unwrap_or(3600);
        let user = v.get("user").ok_or_else(|| {
            AppError::Unauthorized("Supabase response missing user object".to_string())
        })?;
        let user_id = user
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| AppError::Unauthorized("Supabase user missing id".to_string()))?
            .to_string();
        let email = user
            .get("email")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let created_at = user
            .get("created_at")
            .and_then(|x| x.as_str())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp())
            .unwrap_or_else(|| chrono::Utc::now().timestamp());

        Ok(Self {
            access_token,
            refresh_token,
            expires_at: chrono::Utc::now().timestamp() + expires_in,
            user_id,
            email,
            created_at,
        })
    }

    /// True if the access token is expired, or will expire within `skew_secs`.
    pub fn is_expired(&self, skew_secs: i64) -> bool {
        chrono::Utc::now().timestamp() + skew_secs >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_go_true_token_response() {
        let v = serde_json::json!({
            "access_token": "at.jwt",
            "token_type": "bearer",
            "expires_in": 3600,
            "refresh_token": "rt-123",
            "user": { "id": "2f9c-uuid", "email": "user@example.com" }
        });
        let s = SupabaseSession::from_token_response(&v).unwrap();
        assert_eq!(s.user_id, "2f9c-uuid");
        assert_eq!(s.email.as_deref(), Some("user@example.com"));
        assert_eq!(s.refresh_token, "rt-123");
        assert!(!s.is_expired(0));
    }

    #[test]
    fn rejects_responses_missing_required_fields() {
        assert!(SupabaseSession::from_token_response(&serde_json::json!({})).is_err());
        // user present, but no id
        let missing_id = serde_json::json!({
            "access_token": "a", "refresh_token": "r", "user": {}
        });
        assert!(SupabaseSession::from_token_response(&missing_id).is_err());
    }

    #[test]
    fn persisted_session_is_slim_and_round_trips() {
        let sess = SupabaseSession {
            access_token: "x".repeat(4000), // realistic oversized JWT
            refresh_token: "rt-xyz".to_string(),
            expires_at: 1_700_000_000,
            user_id: "da05f031-2bec-40ca-bbd2-a3f8d813e134".to_string(),
            email: Some("user@example.com".to_string()),
            created_at: 1_700_000_000,
        };
        let json = serde_json::to_string(&PersistedCloudSession::from(&sess))
            .expect("slim payload serializes");
        // The Windows Credential Manager blob limit is 2560 bytes; a full
        // session JSON (dominated by the access-token JWT) blows past it.
        assert!(
            json.len() < 2560,
            "slim payload must fit the OS credential store limit, got {} bytes",
            json.len()
        );
        let parsed = parse_persisted_cloud_session(&json).expect("slim payload parses");
        assert_eq!(parsed.refresh_token, "rt-xyz");
        assert_eq!(parsed.user_id, "da05f031-2bec-40ca-bbd2-a3f8d813e134");
        assert!(parsed.tokenless_session().access_token.is_empty());
    }

    #[test]
    fn persisted_session_accepts_legacy_full_session_json() {
        // An old-format blob (written before the slim change) must still parse;
        // unknown fields such as access_token are ignored.
        let legacy = serde_json::json!({
            "access_token": "huge-token",
            "refresh_token": "rt-legacy",
            "expires_at": 1_700_000_000,
            "user_id": "u-1",
            "email": "legacy@example.com",
            "created_at": 1_700_000_000
        });
        let parsed = parse_persisted_cloud_session(&legacy.to_string())
            .expect("legacy full-session JSON parses into the slim struct");
        assert_eq!(parsed.refresh_token, "rt-legacy");
        assert_eq!(parsed.email.as_deref(), Some("legacy@example.com"));
    }

    #[test]
    fn expiry_honours_skew() {
        let mut s = SupabaseSession {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_at: chrono::Utc::now().timestamp() + 30,
            user_id: "u".into(),
            email: None,
            created_at: chrono::Utc::now().timestamp(),
        };
        assert!(!s.is_expired(0));
        assert!(s.is_expired(60)); // within 60s of expiry -> treated as expiring
        s.expires_at = chrono::Utc::now().timestamp() - 1;
        assert!(s.is_expired(0));
    }
}
