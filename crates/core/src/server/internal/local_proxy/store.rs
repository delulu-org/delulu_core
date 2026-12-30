use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};

use super::session::StreamProxySession;
use crate::error::Result;

pub const DEFAULT_MAX_CONCURRENT_UPSTREAM: usize = 32;

#[derive(Debug, Clone)]
struct StreamProxyEntry {
    session: StreamProxySession,
    active_readers: usize,
    last_active_at: Arc<AtomicI64>,
}

/// Per-boot in-memory stream proxy session store.
///
/// Sessions live only in RAM for the current Core process lifetime (with a random
/// per-boot HMAC secret), so restarting Core invalidates every old-session URL.
/// Active readers keep an entry pinned across long pauses; idle entries with zero
/// readers can be swept via [`StreamProxyStore::cleanup_idle`].
#[derive(Clone)]
pub struct StreamProxyStore {
    cache: Arc<RwLock<HashMap<String, StreamProxyEntry>>>,
    secret: [u8; 32],
    upstream_semaphore: Arc<tokio::sync::Semaphore>,
}

impl StreamProxyStore {
    /// Create a store with a fresh random secret for this Core boot.
    pub fn new() -> Self {
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        Self::with_secret(secret)
    }

    /// Create a store with an explicit secret (used by deterministic tests).
    pub fn with_secret(secret: [u8; 32]) -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            secret,
            upstream_semaphore: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_UPSTREAM,
            )),
        }
    }

    /// Retrieve the per-boot secret used for HMAC-SHA256 token and signature generation.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Retrieve the semaphore limiting concurrent upstream streaming requests.
    pub fn semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.upstream_semaphore
    }

    /// Register or refresh a stream proxy session in RAM.
    pub async fn insert_session(&self, session: StreamProxySession) -> Result<()> {
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let active_readers = lock
            .get(&session.token)
            .map(|existing| existing.active_readers)
            .unwrap_or(0);
        lock.insert(
            session.token.clone(),
            StreamProxyEntry {
                session,
                active_readers,
                last_active_at: Arc::new(AtomicI64::new(now)),
            },
        );
        Ok(())
    }

    /// Retrieve a stream session by its 64-char token and bump its activity timestamp.
    pub async fn get_session(&self, token: &str) -> Result<Option<StreamProxySession>> {
        let now = chrono::Utc::now().timestamp();
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get(token) {
            entry.last_active_at.store(now, Ordering::Relaxed);
            return Ok(Some(entry.session.clone()));
        }
        Ok(None)
    }

    /// Mark an active HTTP reader on `token`.
    pub fn on_stream_start(&self, token: &str) {
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get_mut(token) {
            entry.active_readers += 1;
            entry.last_active_at.store(now, Ordering::Relaxed);
        }
    }

    /// Release an active HTTP reader on `token` when the stream drops or disconnects.
    pub fn on_stream_end(&self, token: &str) {
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = lock.get_mut(token) {
            entry.active_readers = entry.active_readers.saturating_sub(1);
            entry.last_active_at.store(now, Ordering::Relaxed);
        }
    }

    /// Current number of active HTTP readers streaming this token.
    pub fn active_readers(&self, token: &str) -> usize {
        let lock = self.cache.read().unwrap_or_else(|e| e.into_inner());
        lock.get(token).map(|e| e.active_readers).unwrap_or(0)
    }

    /// Sweep entries that have no active readers and have been idle for `max_idle_secs`.
    pub async fn cleanup_idle(&self, max_idle_secs: i64) -> Result<usize> {
        let now = chrono::Utc::now().timestamp();
        let mut lock = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let before = lock.len();
        lock.retain(|_, entry| {
            entry.active_readers > 0
                || now.saturating_sub(entry.last_active_at.load(Ordering::Relaxed)) < max_idle_secs
        });
        Ok(before.saturating_sub(lock.len()))
    }
}

impl Default for StreamProxyStore {
    fn default() -> Self {
        Self::new()
    }
}
