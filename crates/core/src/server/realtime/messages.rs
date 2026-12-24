use serde::{Deserialize, Serialize};

use crate::torrent::TorrentStats;

/// Inbound messages sent by the client over WebSocket.
///
/// The socket is **push-only by design**: the server never treats a client frame
/// as a write. Playback progress is persisted exclusively over REST
/// (`PUT /api/v1/continue-watching`), so the only inbound messages are liveness
/// and topic subscriptions. Frame types that used to carry playback writes
/// (`progress`, `playback_event`) have been intentionally removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Heartbeat ping from client
    Ping,
    /// Subscribe to a real-time topic (e.g. "torrent:<info_hash>")
    Subscribe {
        topic: String,
    },
    /// Unsubscribe from a real-time topic
    Unsubscribe {
        topic: String,
    },
}

/// Outbound messages sent by the server over WebSocket
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// Pong response to client ping
    Pong {
        timestamp: i64,
    },
    /// Live swarm statistics for subscribed torrents
    TorrentStats {
        data: TorrentStats,
    },
    /// Acknowledgment of topic subscription
    Subscribed {
        topic: String,
    },
    /// Acknowledgment of topic unsubscription
    Unsubscribed {
        topic: String,
    },
    /// Structured error notification
    Error {
        code: String,
        message: String,
    },
}
