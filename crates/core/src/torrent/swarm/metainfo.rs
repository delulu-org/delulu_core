use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub length: u64,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetainfoFile {
    pub name: String,
    pub path: String,
    pub length: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentInfo {
    pub name: String,
    #[serde(rename = "piece length")]
    pub piece_length: usize,
    pub pieces: serde_bytes::ByteBuf,
    pub length: Option<u64>,
    pub files: Option<Vec<FileInfo>>,
    pub private: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentMetaRaw {
    pub announce: Option<String>,
    #[serde(rename = "announce-list")]
    pub announce_list: Option<Vec<Vec<String>>>,
    pub info: TorrentInfo,
}

pub const DEFAULT_TRACKERS: &[&str] = &[
    "udp://tracker.opentrackr.org:1337/announce",
    "https://tracker2.ctix.cn:443/announce",
    "https://tracker1.520.jp:443/announce",
    "udp://opentracker.i2p.rocks:6969/announce",
    "udp://open.tracker.cl:1337/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.openbittorrent.com:6969/announce",
    "http://tracker.openbittorrent.com:80/announce",
    "udp://open.stealth.si:80/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://explodie.org:6969/announce",
    "udp://uploads.gamecoast.net:6969/announce",
    "udp://tracker1.bt.moack.co.kr:80/announce",
    "udp://tracker.tiny-vps.com:6969/announce",
    "udp://tracker.moeking.me:6969/announce",
    "udp://tracker-udp.gbitt.info:80/announce",
    "udp://p4p.arenabg.com:1337/announce",
    "https://tracker.gbitt.info:443/announce",
    "http://tracker.gbitt.info:80/announce",
];

pub fn is_torrentbd_tracker(url: &str) -> bool {
    let lower = url.to_lowercase();
    lower.contains("torrentbd.net")
        || lower.contains("torrentbd.org")
        || lower.contains("torrentbd.com")
        || lower.contains("torrentbd.me")
}

/// Normalizes an infohash from 40-char hex or 32-char Base32 into `([u8; 20], lowercase 40-char hex)`.
pub fn normalize_info_hash(input: &str) -> Option<([u8; 20], String)> {
    let s = input.trim();
    if s.len() == 40 {
        if let Ok(bytes) = hex::decode(s) {
            if bytes.len() == 20 {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&bytes);
                return Some((arr, hex::encode(arr).to_lowercase()));
            }
        }
    } else if s.len() == 32 {
        if let Ok(bytes) = data_encoding::BASE32.decode(s.to_ascii_uppercase().as_bytes()) {
            if bytes.len() == 20 {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&bytes);
                return Some((arr, hex::encode(arr).to_lowercase()));
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub enum TorrentInput {
    TorrentFile(Torrent),
    MagnetOrHash {
        info_hash: [u8; 20],
        info_hash_hex: String,
        name: Option<String>,
        trackers: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct Torrent {
    pub info_hash: [u8; 20],
    pub info_hash_hex: String,
    pub name: String,
    pub piece_length: usize,
    pub pieces: Vec<[u8; 20]>,
    pub total_length: u64,
    pub files: Vec<MetainfoFile>,
    pub announce: Vec<String>,
    pub is_private: bool,
    pub is_torrentbd: bool,
    pub raw_info_bytes: Option<Vec<u8>>,
}

impl Torrent {
    /// Parses a `.torrent` byte buffer and computes exact SHA-1 info_hash.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: TorrentMetaRaw = serde_bencode::from_bytes(bytes)
            .context("Failed to deserialize torrent bencode")?;

        let info_bytes = extract_info_dict_slice(bytes)
            .context("Failed to locate info dictionary in torrent bytes")?;
        let mut hasher = Sha1::new();
        hasher.update(info_bytes);
        let info_hash: [u8; 20] = hasher.finalize().into();
        let info_hash_hex = hex::encode(info_hash);

        let mut announce = Vec::new();
        if let Some(ref a) = raw.announce {
            let trimmed = a.trim();
            if !trimmed.is_empty() {
                announce.push(trimmed.to_string());
            }
        }
        if let Some(ref list) = raw.announce_list {
            for tier in list {
                for url in tier {
                    let trimmed = url.trim();
                    if !trimmed.is_empty() && !announce.iter().any(|u| u == trimmed) {
                        announce.push(trimmed.to_string());
                    }
                }
            }
        }

        let is_torrentbd = announce.iter().any(|a| is_torrentbd_tracker(a));
        let is_private = raw.info.private == Some(1) || is_torrentbd;

        Self::build_from_info(
            info_hash,
            info_hash_hex,
            raw.info,
            announce,
            is_private,
            is_torrentbd,
            Some(info_bytes.to_vec()),
        )
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let bytes = std::fs::read(path).context("Failed to read torrent file")?;
        Self::from_bytes(&bytes)
    }

    /// Constructs a full `Torrent` from the exact bencoded `info` dictionary slice.
    pub fn from_info_bytes(info_bytes: &[u8], mut announce: Vec<String>) -> Result<Self> {
        let info: TorrentInfo = serde_bencode::from_bytes(info_bytes)
            .context("Failed to deserialize torrent info dictionary")?;

        let mut hasher = Sha1::new();
        hasher.update(info_bytes);
        let info_hash: [u8; 20] = hasher.finalize().into();
        let info_hash_hex = hex::encode(info_hash).to_lowercase();

        let is_torrentbd = announce.iter().any(|a| is_torrentbd_tracker(a));
        let is_private = info.private == Some(1) || is_torrentbd;

        if !is_private && announce.is_empty() {
            announce = DEFAULT_TRACKERS.iter().map(|s| s.to_string()).collect();
        }

        Self::build_from_info(
            info_hash,
            info_hash_hex,
            info,
            announce,
            is_private,
            is_torrentbd,
            Some(info_bytes.to_vec()),
        )
    }

    fn build_from_info(
        info_hash: [u8; 20],
        info_hash_hex: String,
        info: TorrentInfo,
        announce: Vec<String>,
        is_private: bool,
        is_torrentbd: bool,
        raw_info_bytes: Option<Vec<u8>>,
    ) -> Result<Self> {
        let pieces_raw = info.pieces.as_ref();
        if pieces_raw.len() % 20 != 0 {
            return Err(anyhow!("Invalid pieces length: not divisible by 20"));
        }
        let mut pieces = Vec::with_capacity(pieces_raw.len() / 20);
        for chunk in pieces_raw.chunks_exact(20) {
            let mut piece = [0u8; 20];
            piece.copy_from_slice(chunk);
            pieces.push(piece);
        }

        let mut files = Vec::new();
        let mut total_length = 0u64;

        if let Some(ref raw_files) = info.files {
            for f in raw_files {
                let rel_path = f.path.join("/");
                files.push(MetainfoFile {
                    name: f.path.last().cloned().unwrap_or_else(|| rel_path.clone()),
                    path: rel_path,
                    length: f.length,
                    offset: total_length,
                });
                total_length = total_length.saturating_add(f.length);
            }
        } else if let Some(len) = info.length {
            files.push(MetainfoFile {
                name: info.name.clone(),
                path: info.name.clone(),
                length: len,
                offset: 0,
            });
            total_length = len;
        } else {
            return Err(anyhow!("Torrent has neither 'files' nor 'length'"));
        }

        Ok(Self {
            info_hash,
            info_hash_hex,
            name: info.name,
            piece_length: info.piece_length,
            pieces,
            total_length,
            files,
            announce,
            is_private,
            is_torrentbd,
            raw_info_bytes,
        })
    }

    pub fn parse_magnet_link(link: &str) -> Result<([u8; 20], String, Option<String>, Vec<String>)> {
        if !link.starts_with("magnet:?") {
            return Err(anyhow!("Not a magnet link"));
        }
        let query = &link[8..];
        let mut info_hash = None;
        let mut name = None;
        let mut trackers = Vec::new();

        for part in query.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "xt" => {
                        if let Some(h) = v.strip_prefix("urn:btih:") {
                            if let Some((hash_arr, _)) = normalize_info_hash(h) {
                                info_hash = Some(hash_arr);
                            }
                        }
                    }
                    "dn" => {
                        name = Some(urlencoding_decode(v));
                    }
                    "tr" => {
                        trackers.push(urlencoding_decode(v));
                    }
                    _ => {}
                }
            }
        }

        let hash = info_hash.ok_or_else(|| anyhow!("Missing or invalid xt=urn:btih: in magnet link"))?;
        let hash_hex = hex::encode(hash).to_lowercase();
        Ok((hash, hash_hex, name, trackers))
    }

    pub fn parse_input(input: &str) -> Result<TorrentInput> {
        let trimmed = input.trim();
        let p = Path::new(trimmed);
        if p.exists() && (trimmed.to_lowercase().ends_with(".torrent") || p.is_file()) {
            let torrent = Self::from_file(p)?;
            return Ok(TorrentInput::TorrentFile(torrent));
        }

        if trimmed.starts_with("magnet:?") {
            let (info_hash, info_hash_hex, name, mut trackers) = Self::parse_magnet_link(trimmed)?;
            if trackers.is_empty() {
                trackers = DEFAULT_TRACKERS.iter().map(|s| s.to_string()).collect();
            }
            return Ok(TorrentInput::MagnetOrHash {
                info_hash,
                info_hash_hex,
                name,
                trackers,
            });
        }

        if let Some((info_hash, info_hash_hex)) = normalize_info_hash(trimmed) {
            let trackers = DEFAULT_TRACKERS.iter().map(|s| s.to_string()).collect();
            return Ok(TorrentInput::MagnetOrHash {
                info_hash,
                info_hash_hex,
                name: None,
                trackers,
            });
        }

        Err(anyhow!("Invalid input: must be a .torrent file path, magnet:? URI, or 40-hex/32-base32 infohash"))
    }
}

fn urlencoding_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

pub fn extract_info_dict_slice(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.is_empty() || bytes[0] != b'd' {
        return Err(anyhow!("Root bencode must be a dictionary"));
    }
    let mut pos = 1;
    while pos < bytes.len() && bytes[pos] != b'e' {
        let key_len = parse_bencode_token_len(&bytes[pos..])?;
        let key = &bytes[pos..pos + key_len];
        pos += key_len;

        let val_len = parse_bencode_token_len(&bytes[pos..])?;
        if key == b"4:info" {
            return Ok(&bytes[pos..pos + val_len]);
        }
        pos += val_len;
    }
    Err(anyhow!("No 'info' key found in torrent dictionary"))
}

pub fn parse_bencode_token_len(buf: &[u8]) -> Result<usize> {
    if buf.is_empty() {
        return Err(anyhow!("Unexpected EOF while parsing bencode"));
    }
    match buf[0] {
        b'i' => {
            let e_pos = buf
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| anyhow!("Unterminated integer in bencode"))?;
            Ok(e_pos + 1)
        }
        b'l' => {
            let mut pos = 1;
            while pos < buf.len() && buf[pos] != b'e' {
                let item_len = parse_bencode_token_len(&buf[pos..])?;
                pos += item_len;
            }
            if pos >= buf.len() || buf[pos] != b'e' {
                return Err(anyhow!("Unterminated list in bencode"));
            }
            Ok(pos + 1)
        }
        b'd' => {
            let mut pos = 1;
            while pos < buf.len() && buf[pos] != b'e' {
                let key_len = parse_bencode_token_len(&buf[pos..])?;
                pos += key_len;
                let val_len = parse_bencode_token_len(&buf[pos..])?;
                pos += val_len;
            }
            if pos >= buf.len() || buf[pos] != b'e' {
                return Err(anyhow!("Unterminated dictionary in bencode"));
            }
            Ok(pos + 1)
        }
        b'0'..=b'9' => {
            let colon_pos = buf
                .iter()
                .position(|&b| b == b':')
                .ok_or_else(|| anyhow!("Invalid string length in bencode"))?;
            let len_str = std::str::from_utf8(&buf[..colon_pos])
                .context("Invalid UTF-8 in string length")?;
            let str_len: usize = len_str
                .parse()
                .context("Failed to parse string length")?;
            let total = colon_pos + 1 + str_len;
            if total > buf.len() {
                return Err(anyhow!("String length out of bounds"));
            }
            Ok(total)
        }
        other => Err(anyhow!("Unexpected byte in bencode: 0x{:02x}", other)),
    }
}
