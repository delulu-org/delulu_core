use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// In-memory session metadata for an on-demand torrent stream.
/// Kept ready so when a player requests byte ranges, the engine knows which
/// trackers to connect to and which file within the torrent to stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentStreamSession {
    /// 40-char (v1) or 64-char (v2) hex-encoded torrent info hash.
    pub info_hash: String,
    /// Targeted media file index inside the torrent metadata.
    pub file_idx: u64,
    /// Optional display title or filename hint.
    pub title: Option<String>,
    /// Provider add-on human-friendly name.
    pub addon_name: String,
    /// List of tracker announce URLs provided by the add-on.
    pub trackers: Vec<String>,
    /// UNIX timestamp (seconds) when this torrent stream was discovered.
    pub created_at: i64,
    /// UNIX timestamp (seconds) when this torrent was last requested by a player.
    pub last_accessed_at: i64,
}

/// Generates a per-boot HMAC-SHA256 capability token for streaming a specific torrent file.
pub fn generate_torrent_token(secret: &[u8], info_hash: &str, file_idx: u64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
    mac.update(b"torrent|");
    mac.update(info_hash.trim().to_ascii_lowercase().as_bytes());
    mac.update(b"|");
    mac.update(file_idx.to_string().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a per-boot torrent capability token.
pub fn verify_torrent_token(
    secret: &[u8],
    info_hash: &str,
    file_idx: u64,
    token: &str,
) -> bool {
    let expected = generate_torrent_token(secret, info_hash, file_idx);
    token.len() == expected.len()
        && bool::from(subtle::ConstantTimeEq::ct_eq(
            token.as_bytes(),
            expected.as_bytes(),
        ))
}

/// Generates a per-boot torrent capability token for checking stats.
pub fn generate_torrent_stats_token(secret: &[u8], info_hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
    mac.update(b"torrent_stats|");
    mac.update(info_hash.trim().to_ascii_lowercase().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies a torrent stats token (accepts stats token only).
pub fn verify_torrent_stats_token(secret: &[u8], info_hash: &str, token: &str) -> bool {
    let expected_stats = generate_torrent_stats_token(secret, info_hash);
    token.len() == expected_stats.len()
        && bool::from(subtle::ConstantTimeEq::ct_eq(
            token.as_bytes(),
            expected_stats.as_bytes(),
        ))
}
