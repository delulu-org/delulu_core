use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use super::client;
use super::remux::Session;

type HmacSha256 = Hmac<Sha256>;
const MAX_SESSIONS: usize = 8;

pub static YOUTUBE_STORE: LazyLock<YouTubeRemuxStore> = LazyLock::new(YouTubeRemuxStore::new);

struct StoredSession {
    seq: u64,
    expires_at: i64,
    session: Arc<Session>,
}

/// Separate in-memory store for lazy-loaded YouTube ABR remux sessions.
///
/// Intentionally decoupled from `local_proxy::StreamProxyStore` because each
/// session indexes multiple MP4 video/audio `videoplayback` URLs into an ABR
/// HLS master playlist rather than proxying a single upstream URL with headers.
pub struct YouTubeRemuxStore {
    client: wreq::Client,
    hmac_key: [u8; 32],
    sessions: RwLock<HashMap<String, StoredSession>>,
    next_seq: AtomicU64,
    /// Serializes uncached YouTube extractions to avoid burst bot-detection.
    extract_lock: tokio::sync::Mutex<()>,
    /// Single-flight locks per `video_id` for `Session::new`.
    session_init_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl YouTubeRemuxStore {
    pub fn new() -> Self {
        let client = client::build_client().expect("failed to build YouTube wreq client");
        let mut hmac_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut hmac_key);
        Self {
            client,
            hmac_key,
            sessions: RwLock::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
            extract_lock: tokio::sync::Mutex::new(()),
            session_init_locks: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn client(&self) -> &wreq::Client {
        &self.client
    }

    pub fn extract_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.extract_lock
    }

    pub async fn session_init_lock(&self, video_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.session_init_locks.lock().await;
        if locks.len() >= 64 {
            locks.retain(|_, v| Arc::strong_count(v) > 1);
        }
        locks
            .entry(video_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub fn mint_token(&self, video_id: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC key is 32 bytes");
        mac.update(video_id.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn verify_token(&self, video_id: &str, token: &str) -> bool {
        let Ok(sig_bytes) = hex::decode(token.trim()) else {
            return false;
        };
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC key is 32 bytes");
        mac.update(video_id.as_bytes());
        mac.verify_slice(&sig_bytes).is_ok()
    }

    pub fn get_session(&self, video_id: &str) -> Option<Arc<Session>> {
        let now = Utc::now().timestamp();
        let guard = self.sessions.read().ok()?;
        let entry = guard.get(video_id)?;
        if entry.expires_at <= now {
            return None;
        }
        Some(Arc::clone(&entry.session))
    }

    pub fn insert_session(&self, video_id: &str, session: Session, expires_at: i64) -> Arc<Session> {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let arc = Arc::new(session);
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now().timestamp();
        sessions.retain(|_, v| v.expires_at > now);
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(video_id) {
            if let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, v)| v.seq)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(
            video_id.to_string(),
            StoredSession {
                seq,
                expires_at,
                session: Arc::clone(&arc),
            },
        );
        arc
    }
}
