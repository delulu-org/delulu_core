use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use dashmap::DashMap;
use tokio::sync::mpsc;

use super::messages::ServerMessage;
use crate::torrent::TorrentStats;

pub type ClientSender = mpsc::Sender<ServerMessage>;

/// Central real-time hub for server -> client pushes.
///
/// The socket is **push-only** today: it carries live torrent telemetry to
/// subscribed connections. Client writes never flow through here — playback
/// progress is persisted over REST. Profile-scoped fan-out (live multi-device
/// sync within one account) is intentionally absent until that scope lands;
/// when it does, this is where the `profile_id -> connections` map returns.
#[derive(Clone, Default)]
pub struct RealtimeHub {
    /// Maps `info_hash` -> Map of `conn_id` -> sender
    torrent_subscribers: Arc<DashMap<String, DashMap<usize, ClientSender>>>,
    next_conn_id: Arc<AtomicUsize>,
}

impl RealtimeHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate a unique connection ID for a newly accepted WebSocket client.
    pub fn allocate_conn_id(&self) -> usize {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Release a connection on disconnect, pruning any torrent subscriptions.
    pub fn unregister(&self, conn_id: usize) {
        // Remove from any torrent subscriptions and prune empty maps
        let mut empty_hashes = Vec::new();
        for entry in self.torrent_subscribers.iter() {
            entry.value().remove(&conn_id);
            if entry.value().is_empty() {
                empty_hashes.push(entry.key().clone());
            }
        }
        for hash in empty_hashes {
            self.torrent_subscribers.remove(&hash);
        }
    }

    /// Subscribe an existing connection to live torrent swarm statistics.
    pub fn subscribe_torrent(&self, info_hash: &str, conn_id: usize, sender: ClientSender) {
        let clean_hash = info_hash.trim().to_lowercase();
        let subs = self.torrent_subscribers.entry(clean_hash).or_default();
        subs.insert(conn_id, sender);
    }

    /// Unsubscribe a connection from a torrent stream, pruning map if empty.
    pub fn unsubscribe_torrent(&self, info_hash: &str, conn_id: usize) {
        let clean_hash = info_hash.trim().to_lowercase();
        if let Some(subs) = self.torrent_subscribers.get(&clean_hash) {
            subs.remove(&conn_id);
            if subs.is_empty() {
                drop(subs);
                self.torrent_subscribers.remove(&clean_hash);
            }
        }
    }

    /// Snapshot the currently subscribed torrent `info_hash` keys.
    pub fn subscribed_torrent_hashes(&self) -> Vec<String> {
        self.torrent_subscribers
            .iter()
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Broadcast live torrent swarm telemetry to all clients subscribed to `info_hash`.
    pub fn broadcast_torrent_stats(&self, info_hash: &str, stats: &TorrentStats) {
        let clean_hash = info_hash.trim().to_lowercase();
        if let Some(subs) = self.torrent_subscribers.get(&clean_hash) {
            let msg = ServerMessage::TorrentStats {
                data: stats.clone(),
            };
            let mut dead = Vec::new();
            for item in subs.iter() {
                let (conn_id, sender) = item.pair();
                if sender.try_send(msg.clone()).is_err() {
                    dead.push(*conn_id);
                }
            }
            for d in dead {
                subs.remove(&d);
            }
            if subs.is_empty() {
                drop(subs);
                self.torrent_subscribers.remove(&clean_hash);
            }
        }
    }
}
