use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::database::sqlite::connection::DbManager;
use crate::error::{AppError, Result};
use crate::torrent::swarm::identity::{ClientIdentity, QBITTORRENT_VERSION};

pub const PEER_ID_KEY: &str = "torrent_peer_id";
pub const ENGINE_SETTINGS_KEY: &str = "engine_settings";

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_CACHE_SIZE: u64 = 1024 * 1024 * 1024; // 1 GiB
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_CACHE_SIZE: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_MAX_CONNECTIONS: usize = 35;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_MAX_CONNECTIONS: usize = 55;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_BUFFER_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_BUFFER_BYTES: u64 = 15 * 1024 * 1024; // 15 MiB

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_CIRCULAR_BUFFER_BYTES: u64 = 24 * 1024 * 1024; // 24 MiB
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_CIRCULAR_BUFFER_BYTES: u64 = 45 * 1024 * 1024; // 45 MiB

pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 4000;
pub const DEFAULT_SPEED_SOFT_LIMIT: u64 = 52_428_800; // 50 MB/s
pub const DEFAULT_SPEED_HARD_LIMIT: u64 = 73_400_320; // 70 MB/s
pub const DEFAULT_MIN_PEERS_FOR_STABLE: usize = 5;
pub const DEFAULT_ENGINE_IDLE_TIMEOUT_SECS: u64 = 120;
pub const MIN_DISK_CACHE_SIZE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateEngineSettingsDto {
    #[serde(alias = "cache_root")]
    pub cache_root: Option<String>,
    #[serde(alias = "cache_size")]
    pub cache_size: Option<u64>,
    #[serde(alias = "bt_max_connections")]
    pub bt_max_connections: Option<usize>,
    #[serde(alias = "bt_request_timeout")]
    pub bt_request_timeout: Option<u64>,
    #[serde(alias = "bt_download_speed_soft_limit")]
    pub bt_download_speed_soft_limit: Option<u64>,
    #[serde(alias = "bt_download_speed_hard_limit")]
    pub bt_download_speed_hard_limit: Option<u64>,
    #[serde(alias = "bt_min_peers_for_stable")]
    pub bt_min_peers_for_stable: Option<usize>,
    #[serde(alias = "bt_use_utp")]
    pub bt_use_utp: Option<bool>,
    #[serde(default, alias = "reset_bt_defaults")]
    pub reset_bt_defaults: Option<bool>,
}

/// Accepts either an object `{ "type": "memory", "size": N }` or a plain integer `N`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CircularBuffer {
    Size(u64),
    Config {
        #[serde(rename = "type", default)]
        kind: Option<String>,
        #[serde(default = "default_circular_buffer_size")]
        size: u64,
    },
}

fn default_circular_buffer_size() -> u64 {
    DEFAULT_CIRCULAR_BUFFER_BYTES
}

impl CircularBuffer {
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::Size(size) => *size,
            Self::Config { size, .. } => *size,
        }
    }
}

impl Default for CircularBuffer {
    fn default() -> Self {
        Self::Config {
            kind: Some("memory".to_string()),
            size: DEFAULT_CIRCULAR_BUFFER_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSettings {
    #[serde(default)]
    pub cache_root: String,

    #[serde(default = "default_cache_size")]
    pub cache_size: u64,

    #[serde(default = "default_max_connections")]
    pub bt_max_connections: usize,

    #[serde(default = "default_request_timeout")]
    pub bt_request_timeout: u64,

    #[serde(default = "default_speed_soft_limit")]
    pub bt_download_speed_soft_limit: u64,

    #[serde(default = "default_speed_hard_limit")]
    pub bt_download_speed_hard_limit: u64,

    #[serde(default = "default_min_peers")]
    pub bt_min_peers_for_stable: usize,

    #[serde(default = "default_use_utp")]
    pub bt_use_utp: bool,

    #[serde(default = "default_engine_idle_timeout_secs")]
    pub engine_idle_timeout_secs: u64,

    /// Read-ahead / incomplete-piece budget in bytes.
    #[serde(default = "default_buffer_bytes")]
    pub buffer: u64,

    /// RAM-only circular ring buffer cap (when `cache_size == 0`).
    #[serde(default)]
    pub circular_buffer: CircularBuffer,

    /// Bytes of verified pieces retained in RAM even in disk cache mode.
    #[serde(default)]
    pub storage_memory_cache: u64,
}

fn default_cache_size() -> u64 {
    DEFAULT_CACHE_SIZE
}
fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}
fn default_request_timeout() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_MS
}
fn default_speed_soft_limit() -> u64 {
    DEFAULT_SPEED_SOFT_LIMIT
}
fn default_speed_hard_limit() -> u64 {
    DEFAULT_SPEED_HARD_LIMIT
}
fn default_min_peers() -> usize {
    DEFAULT_MIN_PEERS_FOR_STABLE
}
fn default_use_utp() -> bool {
    true
}
fn default_engine_idle_timeout_secs() -> u64 {
    DEFAULT_ENGINE_IDLE_TIMEOUT_SECS
}
fn default_buffer_bytes() -> u64 {
    DEFAULT_BUFFER_BYTES
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            cache_root: String::new(),
            cache_size: default_cache_size(),
            bt_max_connections: default_max_connections(),
            bt_request_timeout: default_request_timeout(),
            bt_download_speed_soft_limit: default_speed_soft_limit(),
            bt_download_speed_hard_limit: default_speed_hard_limit(),
            bt_min_peers_for_stable: default_min_peers(),
            bt_use_utp: default_use_utp(),
            engine_idle_timeout_secs: default_engine_idle_timeout_secs(),
            buffer: default_buffer_bytes(),
            circular_buffer: CircularBuffer::default(),
            storage_memory_cache: 0,
        }
    }
}

impl EngineSettings {
    pub fn default_for_data_dir(data_dir: &Path) -> Self {
        Self {
            cache_root: data_dir
                .join("torrent_cache")
                .to_string_lossy()
                .into_owned(),
            ..Self::default()
        }
    }

    pub fn fill_missing_cache_root(mut self, data_dir: &Path) -> Self {
        if self.cache_root.trim().is_empty() {
            self.cache_root = data_dir
                .join("torrent_cache")
                .to_string_lossy()
                .into_owned();
        }
        self
    }

    pub fn is_bt_optimized(&self) -> bool {
        let def = Self::default();
        self.bt_max_connections == def.bt_max_connections
            && self.bt_request_timeout == def.bt_request_timeout
            && self.bt_download_speed_soft_limit == def.bt_download_speed_soft_limit
            && self.bt_download_speed_hard_limit == def.bt_download_speed_hard_limit
            && self.bt_min_peers_for_stable == def.bt_min_peers_for_stable
            && self.bt_use_utp == def.bt_use_utp
    }

    pub fn apply_patch(&self, patch: UpdateEngineSettingsDto) -> Result<Self> {
        let mut next = self.clone();

        if patch.reset_bt_defaults == Some(true) {
            let def = Self::default();
            next.bt_max_connections = def.bt_max_connections;
            next.bt_request_timeout = def.bt_request_timeout;
            next.bt_download_speed_soft_limit = def.bt_download_speed_soft_limit;
            next.bt_download_speed_hard_limit = def.bt_download_speed_hard_limit;
            next.bt_min_peers_for_stable = def.bt_min_peers_for_stable;
            next.bt_use_utp = def.bt_use_utp;
        }

        if let Some(root) = patch.cache_root {
            let trimmed = root.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation(
                    "cacheRoot cannot be empty".to_string(),
                ));
            }
            next.cache_root = trimmed.to_string();
        }

        if let Some(size) = patch.cache_size {
            if size != 0 && size < MIN_DISK_CACHE_SIZE_BYTES {
                return Err(AppError::Validation(format!(
                    "cacheSize must be 0 (no disk cache) or at least {} bytes (512 MiB)",
                    MIN_DISK_CACHE_SIZE_BYTES
                )));
            }
            next.cache_size = size;
        }

        if let Some(max_conn) = patch.bt_max_connections {
            if !(1..=500).contains(&max_conn) {
                return Err(AppError::Validation(
                    "btMaxConnections must be between 1 and 500".to_string(),
                ));
            }
            next.bt_max_connections = max_conn;
        }

        if let Some(req_timeout) = patch.bt_request_timeout {
            if !(500..=60_000).contains(&req_timeout) {
                return Err(AppError::Validation(
                    "btRequestTimeout must be between 500 and 60000 ms".to_string(),
                ));
            }
            next.bt_request_timeout = req_timeout;
        }

        if let Some(soft) = patch.bt_download_speed_soft_limit {
            if soft != 0 && soft < 64 * 1024 {
                return Err(AppError::Validation(
                    "btDownloadSpeedSoftLimit must be 0 or at least 65536 bytes/s".to_string(),
                ));
            }
            next.bt_download_speed_soft_limit = soft;
        }

        if let Some(hard) = patch.bt_download_speed_hard_limit {
            if hard != 0 && hard < 64 * 1024 {
                return Err(AppError::Validation(
                    "btDownloadSpeedHardLimit must be 0 or at least 65536 bytes/s".to_string(),
                ));
            }
            next.bt_download_speed_hard_limit = hard;
        }

        if next.bt_download_speed_hard_limit > 0
            && next.bt_download_speed_soft_limit > next.bt_download_speed_hard_limit
        {
            return Err(AppError::Validation(
                "btDownloadSpeedHardLimit must be >= btDownloadSpeedSoftLimit".to_string(),
            ));
        }

        if let Some(min_peers) = patch.bt_min_peers_for_stable {
            if !(1..=100).contains(&min_peers) {
                return Err(AppError::Validation(
                    "btMinPeersForStable must be between 1 and 100".to_string(),
                ));
            }
            next.bt_min_peers_for_stable = min_peers;
        }

        if let Some(use_utp) = patch.bt_use_utp {
            next.bt_use_utp = use_utp;
        }

        Ok(next)
    }
}

/// Loads or initializes the persistent `-qB4600-` peer ID in SQLite `local_engine_settings`.
pub fn load_or_create_peer_id(db: &DbManager) -> Result<ClientIdentity> {
    let conn = db.get_conn()?;
    let existing_json: Option<String> = conn
        .query_row(
            "SELECT value_json FROM local_engine_settings WHERE key = ?1",
            params![PEER_ID_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AppError::Database(e.to_string()))?;

    if let Some(json_str) = existing_json {
        if let Ok(saved) = serde_json::from_str::<String>(&json_str) {
            if let Some(identity) = ClientIdentity::from_saved_str(&saved, Some(QBITTORRENT_VERSION))
            {
                return Ok(identity);
            }
        }
    }

    let generated = ClientIdentity::generate(Some(QBITTORRENT_VERSION));
    let value_json = serde_json::to_string(&generated.peer_id_str)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let now = Utc::now().timestamp();

    conn.execute(
        "INSERT OR IGNORE INTO local_engine_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
        params![PEER_ID_KEY, value_json, now],
    )
    .map_err(|e| AppError::Database(e.to_string()))?;

    let final_json: String = conn
        .query_row(
            "SELECT value_json FROM local_engine_settings WHERE key = ?1",
            params![PEER_ID_KEY],
            |row| row.get(0),
        )
        .map_err(|e| AppError::Database(e.to_string()))?;

    if let Ok(saved) = serde_json::from_str::<String>(&final_json) {
        if let Some(identity) = ClientIdentity::from_saved_str(&saved, Some(QBITTORRENT_VERSION)) {
            return Ok(identity);
        }
    }

    // Fallback if stored value was malformed: overwrite once.
    let overwrite_json = serde_json::to_string(&generated.peer_id_str)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    conn.execute(
        "INSERT INTO local_engine_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![PEER_ID_KEY, overwrite_json, now],
    )
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(generated)
}

/// Loads device-local engine settings from SQLite, falling back to platform defaults under `data_dir`.
pub fn load_engine_settings(db: &DbManager, data_dir: &Path) -> Result<EngineSettings> {
    let conn = db.get_conn()?;
    let existing_json: Option<String> = conn
        .query_row(
            "SELECT value_json FROM local_engine_settings WHERE key = ?1",
            params![ENGINE_SETTINGS_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AppError::Database(e.to_string()))?;

    if let Some(json_str) = existing_json {
        if let Ok(parsed) = serde_json::from_str::<EngineSettings>(&json_str) {
            return Ok(parsed.fill_missing_cache_root(data_dir));
        }
    }

    Ok(EngineSettings::default_for_data_dir(data_dir))
}

/// Persists device-local engine settings to SQLite `local_engine_settings`.
pub fn save_engine_settings(db: &DbManager, settings: &EngineSettings) -> Result<()> {
    let conn = db.get_conn()?;
    let value_json =
        serde_json::to_string(settings).map_err(|e| AppError::Internal(e.to_string()))?;
    let now = Utc::now().timestamp();

    conn.execute(
        "INSERT INTO local_engine_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![ENGINE_SETTINGS_KEY, value_json, now],
    )
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}
