use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::error::Result;
use crate::torrent::session::TorrentStreamSession;

#[derive(Debug, Clone)]
struct TorrentEntry {
    session: TorrentStreamSession,
    active_readers: usize,
}

/// Per-boot in-memory torrent stream store.
///
/// Uses a random per-boot HMAC secret so minted capability URLs invalidate
/// automatically on Core restart, and tracks active HTTP readers to coordinate
/// lazy swarm/reader lifecycle without touching SQLite.
#[derive(Clone)]
pub struct TorrentStreamStore {
    cache: Arc<RwLock<HashMap<(String, u64), TorrentEntry>>>,
    secret: [u8; 32],
}

impl TorrentStreamStore {
    /// Random ephemeral secret bound to this Core boot.
    pub fn new() -> Self {
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        Self::with_secret(secret)
    }

    /// Explicit secret (for deterministic tests).
    pub fn with_secret(secret: [u8; 32]) -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            secret,
        }
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn mint_capability_token(&self, info_hash: &str, file_idx: u64) -> String {
        crate::torrent::session::generate_torrent_token(&self.secret, info_hash, file_idx)
    }

    pub fn verify_capability_token(&self, info_hash: &str, file_idx: u64, token: &str) -> bool {
        crate::torrent::session::verify_torrent_token(&self.secret, info_hash, file_idx, token)
    }

    pub fn mint_stats_token(&self, info_hash: &str) -> String {
        crate::torrent::session::generate_torrent_stats_token(&self.secret, info_hash)
    }

    pub fn verify_stats_token(&self, info_hash: &str, token: &str) -> bool {
        crate::torrent::session::verify_torrent_stats_token(&self.secret, info_hash, token)
    }

    /// Register or update a torrent stream session in RAM.
    pub async fn register_session(&self, session: TorrentStreamSession) -> Result<()> {
        let key = (session.info_hash.to_lowercase(), session.file_idx);
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let active_readers = lock.get(&key).map(|e| e.active_readers).unwrap_or(0);
        lock.insert(
            key,
            TorrentEntry {
                session,
                active_readers,
            },
        );
        Ok(())
    }

    /// Lookup torrent session by `info_hash` and `file_idx`.
    pub async fn get_session(
        &self,
        info_hash: &str,
        file_idx: u64,
    ) -> Result<Option<TorrentStreamSession>> {
        let key = (info_hash.trim().to_lowercase(), file_idx);
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        Ok(lock.get(&key).map(|e| e.session.clone()))
    }

    /// Update `last_accessed_at` timestamp in RAM.
    pub async fn touch_session(&self, info_hash: &str, file_idx: u64) -> Result<()> {
        let key = (info_hash.trim().to_lowercase(), file_idx);
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get_mut(&key) {
            entry.session.last_accessed_at = now;
        }
        Ok(())
    }

    /// Mark an active HTTP reader on `(info_hash, file_idx)`.
    pub fn on_stream_start(&self, info_hash: &str, file_idx: u64) {
        let key = (info_hash.trim().to_lowercase(), file_idx);
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get_mut(&key) {
            entry.active_readers += 1;
            entry.session.last_accessed_at = now;
        }
    }

    /// Release an active HTTP reader on `(info_hash, file_idx)` on disconnect/EOF.
    pub fn on_stream_end(&self, info_hash: &str, file_idx: u64) {
        let key = (info_hash.trim().to_lowercase(), file_idx);
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get_mut(&key) {
            entry.active_readers = entry.active_readers.saturating_sub(1);
            entry.session.last_accessed_at = now;
        }
    }

    /// Current number of active HTTP readers for `(info_hash, file_idx)`.
    pub fn active_readers(&self, info_hash: &str, file_idx: u64) -> usize {
        let key = (info_hash.trim().to_lowercase(), file_idx);
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        lock.get(&key).map(|e| e.active_readers).unwrap_or(0)
    }

    /// Check if any file session exists for the given `info_hash`.
    pub async fn has_session_for_hash(&self, info_hash: &str) -> Result<bool> {
        let clean_hash = info_hash.trim().to_lowercase();
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        Ok(lock.iter().any(|((h, _), _)| h == &clean_hash))
    }

    /// Return the most recently accessed `file_idx` for `info_hash`, if any.
    pub fn latest_file_idx_for_hash(&self, info_hash: &str) -> Option<u64> {
        let clean_hash = info_hash.trim().to_lowercase();
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        lock.iter()
            .filter(|((h, _), _)| h == &clean_hash)
            .max_by_key(|(_, e)| (e.active_readers > 0, e.session.last_accessed_at))
            .map(|((_, idx), _)| *idx)
    }

    /// Sweep entries with zero active readers that have been idle for `max_idle_secs`.
    pub async fn cleanup_idle(&self, max_idle_secs: i64) -> Result<usize> {
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let before = lock.len();
        lock.retain(|_, entry| {
            entry.active_readers > 0
                || now.saturating_sub(entry.session.last_accessed_at) < max_idle_secs
        });
        Ok(before.saturating_sub(lock.len()))
    }
}

impl Default for TorrentStreamStore {
    fn default() -> Self {
        Self::new()
    }
}
