use rand::Rng;

/// Universal TorrentBD & Private Tracker Whitelisted Identity.
pub const QBITTORRENT_VERSION: &str = "qB4600";
pub const DEFAULT_USER_AGENT: &str = "qBittorrent/4.6.0";

#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub peer_id: [u8; 20],
    pub peer_id_str: String,
    pub user_agent: &'static str,
}

impl ClientIdentity {
    /// Parses a persisted 20-byte ASCII peer ID string if it matches the expected prefix.
    pub fn from_saved_str(saved: &str, custom_tag: Option<&str>) -> Option<Self> {
        let tag = custom_tag.unwrap_or(QBITTORRENT_VERSION);
        let prefix = format!("-{}-", tag);
        let trimmed = saved.trim();
        if trimmed.len() == 20 && trimmed.starts_with(&prefix) {
            let mut peer_id = [0u8; 20];
            peer_id.copy_from_slice(trimmed.as_bytes());
            Some(Self {
                peer_id,
                peer_id_str: trimmed.to_string(),
                user_agent: DEFAULT_USER_AGENT,
            })
        } else {
            None
        }
    }

    /// Generates a random 20-byte Peer ID prefixed with `-qB4600-` (or custom tag).
    pub fn generate(custom_tag: Option<&str>) -> Self {
        let tag = custom_tag.unwrap_or(QBITTORRENT_VERSION);
        let prefix = format!("-{}-", tag);
        let mut rng = rand::thread_rng();
        const CHARSET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let needed = 20usize.saturating_sub(prefix.len());
        let random_chars: String = (0..needed)
            .map(|_| {
                let idx = rng.gen_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect();

        let generated_str = format!("{}{}", prefix, random_chars);
        let mut peer_id = [0u8; 20];
        let bytes = generated_str.as_bytes();
        let copy_len = bytes.len().min(20);
        peer_id[..copy_len].copy_from_slice(&bytes[..copy_len]);

        Self {
            peer_id,
            peer_id_str: generated_str,
            user_agent: DEFAULT_USER_AGENT,
        }
    }
}
