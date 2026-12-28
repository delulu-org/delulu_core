//! Delulu Core — the streaming server and addon orchestrator behind Delulu.
//!
//! Provides the HTTP/WebSocket API, SQLite-backed account/profile/library
//! storage, addon orchestration, and media stream proxying. It runs as a
//! loopback-only local server, normally launched as a sidecar by the desktop
//! shell but runnable as a standalone binary.

pub mod addons;
pub mod auth;
pub mod config;
pub mod database;
pub mod error;
pub mod net;
pub mod orchestrator;
pub mod runtime;
pub mod security;
pub mod server;
pub mod torrent;
pub mod youtube;

// Canonical alias for the internal stream proxy engine
pub use server::internal::local_proxy as proxy;

pub use addons::AddonType;
pub use config::{AppMode, Config};
pub use error::{AppError, Result};
pub use orchestrator::AddonOrchestrator;
pub use server::internal::local_proxy::{LocalProxyEngine, StreamProxyStore};
pub use torrent::{TorrentEngine, TorrentStreamStore};
