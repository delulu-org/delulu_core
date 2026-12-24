use async_trait::async_trait;
use dashmap::DashMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::database::sqlite::traits::{ProfileSession, ProfileSessionStore};
use crate::error::Result;
use crate::security::ApiKeyVault;

/// Process-lifetime in-memory profile session store.
/// All sessions are cryptographically signed using the OS Credential Manager master key.
/// All sessions are lost when the process exits — this is intentional.
/// "Who's Watching?" is shown on every app boot.
#[derive(Clone)]
pub struct InMemoryProfileSessionStore {
    /// token -> ProfileSession
    sessions: Arc<DashMap<String, ProfileSession>>,
    vault: Arc<ApiKeyVault>,
}

impl InMemoryProfileSessionStore {
    pub fn new(vault: Arc<ApiKeyVault>) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            vault,
        }
    }
}

#[async_trait]
impl ProfileSessionStore for InMemoryProfileSessionStore {
    async fn create_session(&self, owner_id: &str, profile_id: &str) -> Result<ProfileSession> {
        let session_uuid = Uuid::new_v4().to_string();
        let token = self.vault.sign_session_token(profile_id, &session_uuid);
        let now = chrono::Utc::now().timestamp();
        let session = ProfileSession {
            token: token.clone(),
            profile_id: profile_id.to_string(),
            owner_id: owner_id.to_string(),
            created_at: now,
            expires_at: now + 7 * 86400, // 7 days session lifetime
        };
        self.sessions.insert(token, session.clone());
        Ok(session)
    }

    async fn get_session(&self, token: &str) -> Result<Option<ProfileSession>> {
        if let Some(session) = self.sessions.get(token) {
            let now = chrono::Utc::now().timestamp();
            if session.expires_at > 0 && session.expires_at < now {
                drop(session);
                self.sessions.remove(token);
                return Ok(None);
            }
            if self.vault.verify_session_token(&session.profile_id, token) {
                return Ok(Some(session.clone()));
            }
        }
        Ok(None)
    }

    async fn revoke_session(&self, token: &str) -> Result<()> {
        self.sessions.remove(token);
        Ok(())
    }

    async fn revoke_all_for_profile(&self, profile_id: &str) -> Result<()> {
        self.sessions
            .retain(|_, session| session.profile_id != profile_id);
        Ok(())
    }

    async fn revoke_all_for_owner(&self, owner_id: &str) -> Result<()> {
        self.sessions
            .retain(|_, session| session.owner_id != owner_id);
        Ok(())
    }
}
