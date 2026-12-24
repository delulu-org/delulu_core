use anyhow::{anyhow, Result};
use bitvec::prelude::*;
use bytes::Bytes;
use librqbit_utp::UtpSocketUdp;
use parking_lot::RwLock;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio::time::sleep;
use tracing::{info, warn};

use crate::net::outbound::is_restricted_ip;
use crate::net::OutboundPolicy;
use futures_util::StreamExt;
use librqbit_dht::{Dht, Id20};
use crate::torrent::settings::EngineSettings;

use super::cache;
use super::file_stream::LocklessFileStream;
use super::identity::ClientIdentity;
use super::mapper::{PieceMapper, BLOCK_SIZE};
use super::metainfo::{is_torrentbd_tracker, MetainfoFile, Torrent, TorrentInput, DEFAULT_TRACKERS};
use super::piece_buffer::{BlockArrival, PartialArrival, PieceBuffer};
use super::scheduler::{Selection, DeluluScheduler};
use super::speedometer::Speedometer;
use super::storage::{PunchOutcome, StorageManager, StorageOptions};

const DISK_LOOKAHEAD_MIN_BYTES: u64 = 64 * 1024 * 1024;
const DISK_LOOKAHEAD_MAX_BYTES: u64 = 256 * 1024 * 1024;
const DISK_RETAINED_BEHIND_BYTES: u64 = 64 * 1024 * 1024;
const DISK_EDGE_RESERVE_BYTES: u64 = 10 * 1024 * 1024;
const DISK_SEEK_GRACE_MS: u64 = 3_000;
const DISK_EVICT_BATCH_LIMIT: usize = 32;
const CONNECT_FAIL_COOLDOWN_MS: u64 = 30_000;
const STALLED_PEER_TIMEOUT_SECS: u64 = 15;
const MIN_PUBLIC_TRACKERS: usize = 5;
const MAGNET_PLACEHOLDER_LEFT_BYTES: u64 = 1_073_741_824;
const SLOW_PEER_TRICKLE_FLOOR_BPS: usize = 4 * 1024;
const SLOW_PEER_BROADBAND_THRESHOLD_BPS: usize = 32 * 1024;
const SLOW_PEER_BROADBAND_SWARM_BPS: usize = 1_048_576;
const SLOW_PEER_MIN_AGE_SECS: u64 = 20;
const EMPTY_BITFIELD_MAX_AGE_SECS: u64 = 4;
const SLOW_PEER_CHURN_BATCH: usize = 3;
const CRITICAL_STALL_TIMEOUT_MS: u64 = 800;
use super::tracker::{TrackerClient, TrackerEvent};
use super::wire_session::{run_peer_connection, WireCommand, WireEvent, WireSession};

trait PeerStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PeerStream for T {}
type DynPeerStream = Box<dyn PeerStream>;

pub struct SwarmEngine {
    pub info_hash: [u8; 20],
    pub info_hash_hex: String,
    pub name: Arc<RwLock<Option<String>>>,
    pub announce: Arc<RwLock<Vec<String>>>,
    pub is_private: Arc<RwLock<bool>>,
    pub is_torrentbd: Arc<RwLock<bool>>,
    pub torrent: Arc<RwLock<Option<Torrent>>>,
    pub mapper: Arc<RwLock<Option<PieceMapper>>>,
    pub identity: ClientIdentity,
    pub settings: EngineSettings,
    pub outbound: OutboundPolicy,
    pub peer_port: u16,
    pub http_client: reqwest::Client,
    pub storage: Arc<RwLock<Option<StorageManager>>>,
    pub pieces: Arc<RwLock<Vec<PieceBuffer>>>,
    pub reservations: Arc<RwLock<Vec<Vec<Option<usize>>>>>,
    pub verified: Arc<RwLock<BitVec<u8, Msb0>>>,
    pub selections: Arc<RwLock<Vec<Selection>>>,
    pub wires: Arc<RwLock<HashMap<usize, WireSession>>>,
    pub block_tx: broadcast::Sender<BlockArrival>,
    pub partial_tx: broadcast::Sender<PartialArrival>,
    pub event_tx: mpsc::Sender<WireEvent>,
    pub selection_counter: AtomicUsize,
    pub wire_counter: AtomicUsize,
    pub is_destroyed: AtomicBool,
    pub is_paused: AtomicBool,
    pub downloaded_bytes: AtomicU64,
    pub uploaded_bytes: AtomicU64,
    pub speedometer: Arc<RwLock<Speedometer>>,
    pub upload_speedometer: Arc<RwLock<Speedometer>>,
    pub update_notify: Arc<tokio::sync::Notify>,
    pub resume_notify: Arc<tokio::sync::Notify>,
    pub destroy_notify: Arc<tokio::sync::Notify>,
    pub is_ready: Arc<AtomicBool>,
    pub ready_notify: Arc<tokio::sync::Notify>,
    pub metadata_size: Arc<RwLock<Option<usize>>>,
    pub metadata_pieces: Arc<RwLock<HashMap<u32, Bytes>>>,
    pub metadata_raw: Arc<RwLock<Option<Vec<u8>>>>,
    pub peer_pool: Arc<RwLock<HashSet<SocketAddr>>>,
    pub critical_pieces: Arc<RwLock<HashSet<usize>>>,
    pub inflight_budget: u64,
    last_inflight_sweep: AtomicU64,
    last_disk_sweep: AtomicU64,
    last_seek_ms: AtomicU64,
    disk_punch_unsupported: AtomicBool,
    disk_budget: RwLock<Option<Arc<cache::DiskCacheBudget>>>,
    swarms_ref: RwLock<Option<Arc<RwLock<HashMap<String, Arc<SwarmEngine>>>>>>,
    pub utp_socket: Arc<RwLock<Option<Arc<UtpSocketUdp>>>>,
    pub connecting: Arc<RwLock<HashSet<SocketAddr>>>,
    pub failed_peers: Arc<RwLock<HashMap<SocketAddr, u64>>>,
    dht_started: AtomicBool,
}

fn apply_resume(
    storage: &StorageManager,
    mapper: &PieceMapper,
    verified: &mut BitVec<u8, Msb0>,
    pieces: &mut [PieceBuffer],
) {
    let Some(bits) = storage.load_bitfield() else {
        return;
    };
    *verified = bits;
    for real_idx in 0..verified.len() {
        if !verified[real_idx] {
            continue;
        }
        if !storage.has_real_piece_on_disk(real_idx) {
            verified.set(real_idx, false);
            continue;
        }
        for v_idx in mapper.real_to_virtual_range(real_idx) {
            storage.mark_virtual_committed(v_idx);
            if let Some(piece) = pieces.get_mut(v_idx) {
                piece.mark_complete();
            }
        }
    }
}

fn merge_trackers(existing: &mut Vec<String>, extra: &[String]) {
    for tr in extra {
        let trimmed = tr.trim();
        if !trimmed.is_empty() && !existing.iter().any(|u| u == trimmed) {
            existing.push(trimmed.to_string());
        }
    }
}

fn apply_public_fallback_trackers(
    trackers: &mut Vec<String>,
    is_private: bool,
    is_torrentbd: bool,
    outbound: OutboundPolicy,
) {
    if is_private
        || is_torrentbd
        || outbound.allow_private
        || trackers.len() >= MIN_PUBLIC_TRACKERS
    {
        return;
    }
    for tr in DEFAULT_TRACKERS {
        if !trackers.iter().any(|u| u == tr) {
            trackers.push((*tr).to_string());
        }
    }
}

fn compute_tracker_left(total_len: Option<u64>, downloaded: u64) -> u64 {
    match total_len {
        // Advertise non-zero remaining bytes before magnet metadata resolves so trackers return seeders.
        Some(len) => len.saturating_sub(downloaded),
        None => MAGNET_PLACEHOLDER_LEFT_BYTES,
    }
}

fn slow_churn_threshold_bps(total_speed: usize, active_downloading_peers: usize) -> usize {
    if total_speed < SLOW_PEER_BROADBAND_SWARM_BPS || active_downloading_peers == 0 {
        // On slower links or rare swarms, keep modest peers and rotate only near-dead trickles (< 4 KB/s).
        SLOW_PEER_TRICKLE_FLOOR_BPS
    } else {
        let avg = total_speed / active_downloading_peers;
        (avg / 4).clamp(SLOW_PEER_TRICKLE_FLOOR_BPS, SLOW_PEER_BROADBAND_THRESHOLD_BPS)
    }
}

impl SwarmEngine {
    pub fn new_with_torrent(
        torrent: Torrent,
        settings: EngineSettings,
        identity: ClientIdentity,
        outbound: OutboundPolicy,
        peer_port: u16,
        http_client: reqwest::Client,
    ) -> (Arc<Self>, mpsc::Receiver<WireEvent>) {
        let mapper = PieceMapper::new(torrent.total_length, torrent.piece_length, true);
        let num_virtual = mapper.num_virtual_pieces;
        let num_real = mapper.num_real_pieces;

        let mut pieces = Vec::with_capacity(num_virtual);
        for i in 0..num_virtual {
            pieces.push(PieceBuffer::new(mapper.virtual_piece_len_at(i)));
        }
        let reservations = vec![Vec::new(); num_virtual];

        let mut verified = bitvec![u8, Msb0; 0; num_real];
        let disk_cache_dir = if settings.cache_size > 0 && !settings.cache_root.is_empty() {
            Some(PathBuf::from(&settings.cache_root).join(&torrent.info_hash_hex))
        } else {
            None
        };

        let storage = StorageManager::new(
            mapper.clone(),
            torrent.pieces.clone(),
            StorageOptions::for_settings(
                settings.cache_size,
                settings.circular_buffer.size_bytes(),
                settings.storage_memory_cache,
            ),
            disk_cache_dir,
            Some(torrent.clone()),
        );
        apply_resume(&storage, &mapper, &mut verified, &mut pieces);

        let (block_tx, _) = broadcast::channel(128);
        let (partial_tx, _) = broadcast::channel(256);
        let (event_tx, event_rx) = mpsc::channel(1024);
        let update_notify = Arc::new(tokio::sync::Notify::new());
        let resume_notify = Arc::new(tokio::sync::Notify::new());
        let destroy_notify = Arc::new(tokio::sync::Notify::new());
        let ready_notify = Arc::new(tokio::sync::Notify::new());

        let info_hash = torrent.info_hash;
        let info_hash_hex = torrent.info_hash_hex.clone();
        let name = torrent.name.clone();
        let mut announce = torrent.announce.clone();
        let is_private = torrent.is_private;
        let is_torrentbd = torrent.is_torrentbd;
        apply_public_fallback_trackers(&mut announce, is_private, is_torrentbd, outbound);
        let metadata_raw = torrent.raw_info_bytes.clone();
        let inflight_budget = settings.buffer;

        let engine = Arc::new(Self {
            info_hash,
            info_hash_hex,
            name: Arc::new(RwLock::new(Some(name))),
            announce: Arc::new(RwLock::new(announce)),
            is_private: Arc::new(RwLock::new(is_private)),
            is_torrentbd: Arc::new(RwLock::new(is_torrentbd)),
            torrent: Arc::new(RwLock::new(Some(torrent))),
            mapper: Arc::new(RwLock::new(Some(mapper))),
            identity,
            settings,
            outbound,
            peer_port,
            http_client,
            storage: Arc::new(RwLock::new(Some(storage))),
            pieces: Arc::new(RwLock::new(pieces)),
            reservations: Arc::new(RwLock::new(reservations)),
            verified: Arc::new(RwLock::new(verified)),
            selections: Arc::new(RwLock::new(Vec::new())),
            wires: Arc::new(RwLock::new(HashMap::new())),
            block_tx,
            partial_tx,
            event_tx,
            selection_counter: AtomicUsize::new(1),
            wire_counter: AtomicUsize::new(1),
            is_destroyed: AtomicBool::new(false),
            is_paused: AtomicBool::new(false),
            downloaded_bytes: AtomicU64::new(0),
            uploaded_bytes: AtomicU64::new(0),
            speedometer: Arc::new(RwLock::new(Speedometer::new(5))),
            upload_speedometer: Arc::new(RwLock::new(Speedometer::new(5))),
            update_notify,
            resume_notify,
            destroy_notify,
            is_ready: Arc::new(AtomicBool::new(true)),
            ready_notify,
            metadata_size: Arc::new(RwLock::new(None)),
            metadata_pieces: Arc::new(RwLock::new(HashMap::new())),
            metadata_raw: Arc::new(RwLock::new(metadata_raw)),
            peer_pool: Arc::new(RwLock::new(HashSet::new())),
            critical_pieces: Arc::new(RwLock::new(HashSet::new())),
            inflight_budget,
            last_inflight_sweep: AtomicU64::new(0),
            last_disk_sweep: AtomicU64::new(0),
            last_seek_ms: AtomicU64::new(0),
            disk_punch_unsupported: AtomicBool::new(false),
            disk_budget: RwLock::new(None),
            swarms_ref: RwLock::new(None),
            utp_socket: Arc::new(RwLock::new(None)),
            connecting: Arc::new(RwLock::new(HashSet::new())),
            failed_peers: Arc::new(RwLock::new(HashMap::new())),
            dht_started: AtomicBool::new(false),
        });

        (engine, event_rx)
    }

    pub fn new_with_input(
        input: TorrentInput,
        settings: EngineSettings,
        identity: ClientIdentity,
        outbound: OutboundPolicy,
        peer_port: u16,
        http_client: reqwest::Client,
    ) -> (Arc<Self>, mpsc::Receiver<WireEvent>) {
        match input {
            TorrentInput::TorrentFile(torrent) => {
                Self::new_with_torrent(torrent, settings, identity, outbound, peer_port, http_client)
            }
            TorrentInput::MagnetOrHash {
                info_hash,
                info_hash_hex,
                name,
                mut trackers,
            } => {
                let is_tbd = trackers.iter().any(|t| is_torrentbd_tracker(t));

                if settings.cache_size > 0 && !settings.cache_root.is_empty() {
                    let cache_path = PathBuf::from(&settings.cache_root)
                        .join(&info_hash_hex)
                        .join("cache");
                    if cache_path.is_file() {
                        if let Ok(mut torrent) = Torrent::from_file(&cache_path) {
                            merge_trackers(&mut torrent.announce, &trackers);
                            torrent.is_torrentbd = torrent.is_torrentbd
                                || torrent.announce.iter().any(|a| is_torrentbd_tracker(a));
                            torrent.is_private = torrent.is_private || torrent.is_torrentbd;
                            info!(
                                "[Torrent] Loaded cached metadata from disk for {}",
                                info_hash_hex
                            );
                            return Self::new_with_torrent(
                                torrent,
                                settings,
                                identity,
                                outbound,
                                peer_port,
                                http_client,
                            );
                        }
                    }
                }

                if !is_tbd && trackers.is_empty() && outbound.allow_private {
                    trackers = DEFAULT_TRACKERS.iter().map(|s| s.to_string()).collect();
                } else {
                    apply_public_fallback_trackers(&mut trackers, false, is_tbd, outbound);
                }

                let (block_tx, _) = broadcast::channel(128);
                let (partial_tx, _) = broadcast::channel(256);
                let (event_tx, event_rx) = mpsc::channel(1024);
                let update_notify = Arc::new(tokio::sync::Notify::new());
                let resume_notify = Arc::new(tokio::sync::Notify::new());
                let destroy_notify = Arc::new(tokio::sync::Notify::new());
                let ready_notify = Arc::new(tokio::sync::Notify::new());
                let inflight_budget = settings.buffer;

                let engine = Arc::new(Self {
                    info_hash,
                    info_hash_hex,
                    name: Arc::new(RwLock::new(name)),
                    announce: Arc::new(RwLock::new(trackers)),
                    is_private: Arc::new(RwLock::new(is_tbd)),
                    is_torrentbd: Arc::new(RwLock::new(is_tbd)),
                    torrent: Arc::new(RwLock::new(None)),
                    mapper: Arc::new(RwLock::new(None)),
                    identity,
                    settings,
                    outbound,
                    peer_port,
                    http_client,
                    storage: Arc::new(RwLock::new(None)),
                    pieces: Arc::new(RwLock::new(Vec::new())),
                    reservations: Arc::new(RwLock::new(Vec::new())),
                    verified: Arc::new(RwLock::new(bitvec![u8, Msb0; 0; 0])),
                    selections: Arc::new(RwLock::new(Vec::new())),
                    wires: Arc::new(RwLock::new(HashMap::new())),
                    block_tx,
                    partial_tx,
                    event_tx,
                    selection_counter: AtomicUsize::new(1),
                    wire_counter: AtomicUsize::new(1),
                    is_destroyed: AtomicBool::new(false),
                    is_paused: AtomicBool::new(false),
                    downloaded_bytes: AtomicU64::new(0),
                    uploaded_bytes: AtomicU64::new(0),
                    speedometer: Arc::new(RwLock::new(Speedometer::new(5))),
                    upload_speedometer: Arc::new(RwLock::new(Speedometer::new(5))),
                    update_notify,
                    resume_notify,
                    destroy_notify,
                    is_ready: Arc::new(AtomicBool::new(false)),
                    ready_notify,
                    metadata_size: Arc::new(RwLock::new(None)),
                    metadata_pieces: Arc::new(RwLock::new(HashMap::new())),
                    metadata_raw: Arc::new(RwLock::new(None)),
                    peer_pool: Arc::new(RwLock::new(HashSet::new())),
                    critical_pieces: Arc::new(RwLock::new(HashSet::new())),
                    inflight_budget,
                    last_inflight_sweep: AtomicU64::new(0),
                    last_disk_sweep: AtomicU64::new(0),
                    last_seek_ms: AtomicU64::new(0),
                    disk_punch_unsupported: AtomicBool::new(false),
                    disk_budget: RwLock::new(None),
                    swarms_ref: RwLock::new(None),
                    utp_socket: Arc::new(RwLock::new(None)),
                    connecting: Arc::new(RwLock::new(HashSet::new())),
                    failed_peers: Arc::new(RwLock::new(HashMap::new())),
                    dht_started: AtomicBool::new(false),
                });

                (engine, event_rx)
            }
        }
    }

    pub fn is_ready(&self) -> bool {
        self.is_ready.load(Ordering::SeqCst)
    }

    pub async fn wait_ready(&self, max_wait: Duration) -> Result<()> {
        if self.is_ready() {
            return Ok(());
        }
        tokio::time::timeout(max_wait, async {
            while !self.is_ready() {
                if self.is_destroyed.load(Ordering::Relaxed) {
                    return Err(anyhow!("Torrent swarm destroyed before metadata resolved"));
                }
                tokio::select! {
                    _ = self.ready_notify.notified() => {},
                    _ = self.destroy_notify.notified() => {
                        return Err(anyhow!("Torrent swarm destroyed before metadata resolved"));
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| anyhow!("Timed out waiting for torrent metadata"))?
    }

    pub fn init_metadata(&self, torrent: Torrent, info_bytes: &[u8]) {
        let mapper = PieceMapper::new(torrent.total_length, torrent.piece_length, true);
        let num_virtual = mapper.num_virtual_pieces;
        let num_real = mapper.num_real_pieces;

        let mut pieces_vec = Vec::with_capacity(num_virtual);
        for i in 0..num_virtual {
            pieces_vec.push(PieceBuffer::new(mapper.virtual_piece_len_at(i)));
        }
        let res_vec = vec![Vec::new(); num_virtual];

        let mut verified = bitvec![u8, Msb0; 0; num_real];
        let disk_cache_dir = if self.settings.cache_size > 0 && !self.settings.cache_root.is_empty()
        {
            Some(PathBuf::from(&self.settings.cache_root).join(&self.info_hash_hex))
        } else {
            None
        };

        if let Some(ref cache_dir) = disk_cache_dir {
            let _ = std::fs::create_dir_all(cache_dir);
            let cache_file = cache_dir.join("cache");
            let announce_url = torrent.announce.first().cloned().unwrap_or_default();
            let mut full_torrent = Vec::new();
            full_torrent.extend_from_slice(b"d8:announce");
            full_torrent
                .extend_from_slice(format!("{}:{}", announce_url.len(), announce_url).as_bytes());
            full_torrent.extend_from_slice(b"4:info");
            full_torrent.extend_from_slice(info_bytes);
            full_torrent.push(b'e');
            let _ = std::fs::write(&cache_file, &full_torrent);
        }

        let storage = StorageManager::new(
            mapper.clone(),
            torrent.pieces.clone(),
            StorageOptions::for_settings(
                self.settings.cache_size,
                self.settings.circular_buffer.size_bytes(),
                self.settings.storage_memory_cache,
            ),
            disk_cache_dir,
            Some(torrent.clone()),
        );
        apply_resume(&storage, &mapper, &mut verified, &mut pieces_vec);

        *self.pieces.write() = pieces_vec;
        *self.reservations.write() = res_vec;
        *self.verified.write() = verified;
        *self.storage.write() = Some(storage);
        *self.mapper.write() = Some(mapper);
        *self.metadata_raw.write() = Some(info_bytes.to_vec());
        *self.name.write() = Some(torrent.name.clone());
        *self.is_private.write() = torrent.is_private;
        *self.is_torrentbd.write() = torrent.is_torrentbd;
        *self.torrent.write() = Some(torrent.clone());

        {
            let mut wires = self.wires.write();
            for w in wires.values_mut() {
                if w.peer_pieces.is_empty() {
                    w.peer_pieces = bitvec![u8, Msb0; 0; num_real];
                } else if w.peer_pieces.len() > num_real {
                    w.peer_pieces.truncate(num_real);
                } else if w.peer_pieces.len() < num_real {
                    w.peer_pieces.resize(num_real, false);
                }
            }
        }

        self.is_ready.store(true, Ordering::SeqCst);
        self.ready_notify.notify_waiters();
        self.update_notify.notify_one();
        info!(
            "[Torrent] Swarm ready for {}: {} ({} bytes, {} files)",
            self.info_hash_hex,
            torrent.name,
            torrent.total_length,
            torrent.files.len()
        );
    }

    pub fn handle_extended_handshake(
        &self,
        wire_id: usize,
        ut_metadata_id: Option<u8>,
        metadata_size: Option<usize>,
    ) {
        if let Some(w) = self.wires.write().get_mut(&wire_id) {
            w.ut_metadata_id = ut_metadata_id;
            w.metadata_size = metadata_size;
        }

        if self.is_ready() {
            if let Some(ref raw) = *self.metadata_raw.read() {
                if let Some(w) = self.wires.read().get(&wire_id) {
                    let _ = w.cmd_tx.try_send(WireCommand::ExtendedHandshake {
                        metadata_size: Some(raw.len()),
                    });
                }
            }
            return;
        }

        if let Some(remote_id) = ut_metadata_id {
            if let Some(size) = metadata_size {
                if self.metadata_size.read().is_none() {
                    *self.metadata_size.write() = Some(size);
                }

                let num_pieces = size.div_ceil(16384) as u32;
                let pieces = self.metadata_pieces.read();
                if let Some(w) = self.wires.read().get(&wire_id) {
                    for piece_idx in 0..num_pieces {
                        if !pieces.contains_key(&piece_idx) {
                            let _ = w.cmd_tx.try_send(WireCommand::RequestMetadata {
                                piece: piece_idx,
                                ut_metadata_id: remote_id,
                            });
                        }
                    }
                }
            }
        }
    }

    pub fn handle_metadata_piece(
        &self,
        _wire_id: usize,
        piece: u32,
        total_size: usize,
        data: Bytes,
    ) {
        if self.is_ready() {
            return;
        }

        let num_pieces = total_size.div_ceil(16384) as u32;
        {
            let mut pieces = self.metadata_pieces.write();
            pieces.insert(piece, data);
            if pieces.len() < num_pieces as usize {
                return;
            }
        }

        let mut assembled = Vec::with_capacity(total_size);
        {
            let pieces = self.metadata_pieces.read();
            for i in 0..num_pieces {
                if let Some(slice) = pieces.get(&i) {
                    assembled.extend_from_slice(slice);
                } else {
                    return;
                }
            }
        }

        assembled.truncate(total_size);

        let mut hasher = Sha1::new();
        hasher.update(&assembled);
        let hash: [u8; 20] = hasher.finalize().into();

        if hash != self.info_hash {
            warn!(
                "[Torrent] Metadata SHA-1 mismatch: expected {}, got {}",
                self.info_hash_hex,
                hex::encode(hash)
            );
            self.metadata_pieces.write().clear();
            return;
        }

        match Torrent::from_info_bytes(&assembled, self.announce.read().clone()) {
            Ok(torrent) => {
                self.init_metadata(torrent, &assembled);
            }
            Err(e) => {
                warn!("[Torrent] Failed to parse discovered info dict: {:?}", e);
            }
        }
    }

    pub fn handle_metadata_request(&self, wire_id: usize, piece: u32, ut_metadata_id: u8) {
        let raw_opt = self.metadata_raw.read().clone();
        if let Some(ref raw) = raw_opt {
            let offset = piece as usize * 16384;
            if offset < raw.len() {
                let end = (offset + 16384).min(raw.len());
                let slice = Bytes::copy_from_slice(&raw[offset..end]);
                if let Some(w) = self.wires.read().get(&wire_id) {
                    let _ = w.cmd_tx.try_send(WireCommand::SendMetadataPiece {
                        piece,
                        total_size: raw.len(),
                        data: slice,
                        ut_metadata_id,
                    });
                    return;
                }
            }
        }

        if let Some(w) = self.wires.read().get(&wire_id) {
            let _ = w.cmd_tx.try_send(WireCommand::RejectMetadata {
                piece,
                ut_metadata_id,
            });
        }
    }

    pub fn pause(&self) {
        self.is_paused.store(true, Ordering::SeqCst);
        if let Some(ref storage) = *self.storage.read() {
            let bits = self.verified.read().clone();
            storage.persist_bitfield(&bits, true);
        }
    }

    pub fn resume(&self) {
        let was_paused = self.is_paused.swap(false, Ordering::SeqCst);
        if was_paused {
            let now = Instant::now();
            let mut wires = self.wires.write();
            for w in wires.values_mut() {
                if w.am_interested {
                    let _ = w.cmd_tx.try_send(WireCommand::Interested);
                }
                w.last_rx_at = now;
                if w.peer_choking {
                    w.choked_at = Some(now);
                }
            }
            drop(wires);
            self.update_notify.notify_one();
            self.resume_notify.notify_waiters();
        }
    }

    pub fn add_peer_to_pool(&self, addr: SocketAddr) {
        self.peer_pool.write().insert(addr);
    }

    pub fn is_critical(&self, v_piece: usize) -> bool {
        self.critical_pieces.read().contains(&v_piece)
    }

    fn sweep_inflight_pieces(&self) {
        let now = cache::now_ms();
        if now.saturating_sub(self.last_inflight_sweep.load(Ordering::Relaxed)) < 1000 {
            return;
        }
        self.last_inflight_sweep.store(now, Ordering::Relaxed);

        let budget = self.inflight_budget;
        if budget == 0 {
            return;
        }

        let victims = {
            let pieces = self.pieces.read();
            let total: u64 = pieces
                .iter()
                .filter(|p| !p.flushed)
                .map(|p| p.stored_bytes as u64)
                .sum();
            if total <= budget {
                return;
            }
            let critical = self.critical_pieces.read();
            let sels = self.selections.read();
            let droppable = |v: usize| -> bool {
                if critical.contains(&v) {
                    return false;
                }
                let mut covered = false;
                for s in sels.iter() {
                    if s.from <= v && v <= s.to {
                        covered = true;
                        if v >= s.read_from {
                            return false;
                        }
                    }
                }
                !covered
            };
            let mut victims: Vec<(usize, usize)> = Vec::new();
            for (v, p) in pieces.iter().enumerate() {
                if p.flushed || p.stored_bytes == 0 {
                    continue;
                }
                if droppable(v) {
                    victims.push((v, p.length));
                }
            }
            victims
        };

        if victims.is_empty() {
            return;
        }

        let mut pieces = self.pieces.write();
        let mut reservations = self.reservations.write();
        for (v, len) in victims {
            let p = &mut pieces[v];
            if p.flushed || p.stored_bytes == 0 {
                continue;
            }
            *p = PieceBuffer::new(len);
            if let Some(res) = reservations.get_mut(v) {
                res.clear();
            }
        }
    }

    pub fn attach_disk_budget(
        &self,
        budget: Arc<cache::DiskCacheBudget>,
        swarms: Arc<RwLock<HashMap<String, Arc<SwarmEngine>>>>,
    ) {
        *self.disk_budget.write() = Some(budget);
        *self.swarms_ref.write() = Some(swarms);
    }

    fn enforce_disk_budget(&self) {
        let budget = self.settings.cache_size;
        if budget == 0 {
            return;
        }
        let now = cache::now_ms();
        if now.saturating_sub(self.last_disk_sweep.load(Ordering::Relaxed)) < 250 {
            return;
        }
        self.last_disk_sweep.store(now, Ordering::Relaxed);

        let Some(storage) = self.storage.read().clone() else {
            return;
        };
        if !storage.has_disk() {
            return;
        }
        let Some(mapper) = self.mapper.read().clone() else {
            return;
        };

        let budget_tracker = self.disk_budget.read().clone();
        let global_bytes = budget_tracker.as_ref().map(|b| b.current_bytes()).unwrap_or(0);
        let self_retained =
            (self.verified.read().count_ones() as u64).saturating_mul(mapper.real_piece_len as u64);
        let effective_bytes = global_bytes.max(self_retained);
        if effective_bytes <= budget {
            return;
        }

        // First reclaim older inactive directories asynchronously so we avoid punching the active stream unnecessarily.
        let mut launched_inactive_reclaim = false;
        if global_bytes > budget && !self.settings.cache_root.is_empty() {
            if let Some(tracker) = budget_tracker.clone() {
                if tracker.try_begin_evict(now, 2_000) {
                    launched_inactive_reclaim = true;
                    let root = PathBuf::from(&self.settings.cache_root);
                    let active: HashSet<String> = self
                        .swarms_ref
                        .read()
                        .as_ref()
                        .map(|s| s.read().keys().cloned().collect())
                        .unwrap_or_default();
                    let protect = self.info_hash_hex.clone();
                    let notify = Arc::clone(&self.update_notify);
                    tokio::task::spawn_blocking(move || {
                        let report = cache::enforce(&root, budget, &active, Some(&protect));
                        tracker.finish_evict(&report);
                        if report.after > budget {
                            notify.notify_one();
                        }
                    });
                }
            }
        }

        if self.disk_punch_unsupported.load(Ordering::Relaxed) {
            return;
        }
        if self_retained <= budget && launched_inactive_reclaim {
            return;
        }

        let selections = self.selections.read().clone();
        if selections.is_empty() {
            return;
        }

        let overshoot = effective_bytes > budget.saturating_add(budget / 4);
        let last_seek = self.last_seek_ms.load(Ordering::Relaxed);
        if !overshoot && now.saturating_sub(last_seek) < DISK_SEEK_GRACE_MS {
            return;
        }

        let victims = {
            let verified = self.verified.read();
            let torrent_guard = self.torrent.read();
            let files = torrent_guard
                .as_ref()
                .map(|t| t.files.as_slice())
                .unwrap_or(&[]);
            let critical = self.critical_pieces.read();
            plan_disk_evictions(
                &verified,
                &mapper,
                files,
                &selections,
                &critical,
                |v_range| storage.is_range_locked(v_range),
                effective_bytes,
                budget,
                DISK_EVICT_BATCH_LIMIT,
            )
        };

        if victims.is_empty() {
            return;
        }

        let mut punched_any = false;
        for real_idx in victims {
            let v_range = mapper.real_to_virtual_range(real_idx);
            if storage.is_range_locked(&v_range) {
                continue;
            }
            // Clear verified & in-memory state before punching disk so readers/peers never observe zeros.
            self.verified.write().set(real_idx, false);
            storage.reset_virtual_range(&v_range);
            {
                let mut pieces = self.pieces.write();
                let mut reservations = self.reservations.write();
                for v in v_range.clone() {
                    if let Some(p) = pieces.get_mut(v) {
                        *p = PieceBuffer::new(mapper.virtual_piece_len_at(v));
                    }
                    if let Some(res) = reservations.get_mut(v) {
                        res.fill(None);
                    }
                }
            }

            match storage.punch_real_piece(real_idx) {
                Ok(PunchOutcome::Punched) => {
                    punched_any = true;
                    if let Some(ref tracker) = budget_tracker {
                        tracker.sub_bytes(mapper.real_piece_len_at(real_idx) as u64);
                    }
                }
                Ok(PunchOutcome::Unsupported) => {
                    // Filesystem cannot punch holes (e.g. FAT32/exFAT); restore metadata since bytes remain intact.
                    self.verified.write().set(real_idx, true);
                    for v in v_range {
                        storage.mark_virtual_committed(v);
                    }
                    self.disk_punch_unsupported.store(true, Ordering::Relaxed);
                    warn!("[Torrent] Disk hole punching unsupported by filesystem; disabling rolling punch");
                    break;
                }
                Err(err) => {
                    // Leave piece un-verified so it cannot serve corrupt data if partially zeroed.
                    warn!("[Torrent] Disk hole punch failed for piece {}: {}", real_idx, err);
                }
            }
        }

        if punched_any {
            let bits = self.verified.read().clone();
            storage.persist_bitfield(&bits, true);
        }
    }

    pub fn handle_block_request(&self, wire_id: usize, real_piece: u32, begin: u32, length: u32) {
        let is_verified = self
            .verified
            .read()
            .get(real_piece as usize)
            .as_deref()
            .copied()
            .unwrap_or(false);
        if !is_verified {
            return;
        }

        let storage = match self.storage.read().clone() {
            Some(s) => s,
            None => return,
        };

        if let Some(block_bytes) = storage.get_real_block(real_piece as usize, begin, length) {
            let wires = self.wires.read();
            if let Some(w) = wires.get(&wire_id) {
                let len = block_bytes.len();
                if w.cmd_tx
                    .try_send(WireCommand::SendPiece {
                        index: real_piece,
                        begin,
                        data: block_bytes,
                    })
                    .is_ok()
                {
                    self.uploaded_bytes.fetch_add(len as u64, Ordering::Relaxed);
                    self.upload_speedometer.write().add(len);
                }
            }
        }
    }

    pub fn check_swarm_cap(&self) -> bool {
        let hard_limit = self.settings.bt_download_speed_hard_limit;
        let soft_limit = self.settings.bt_download_speed_soft_limit;
        let limit = if hard_limit > 0 {
            hard_limit
        } else if soft_limit > 0 {
            soft_limit
        } else {
            return false;
        };

        let current_speed = self.speedometer.write().speed() as u64;
        let unchoked_peers = self
            .wires
            .read()
            .values()
            .filter(|w| !w.peer_choking)
            .count();
        let min_peers = self.settings.bt_min_peers_for_stable;

        current_speed > limit && unchoked_peers > min_peers
    }

    fn effective_lookahead_bytes(&self) -> usize {
        if self.settings.cache_size > 0 {
            (self.settings.cache_size / 4)
                .clamp(DISK_LOOKAHEAD_MIN_BYTES, DISK_LOOKAHEAD_MAX_BYTES)
                .min(usize::MAX as u64) as usize
        } else {
            self.settings.buffer.min(usize::MAX as u64) as usize
        }
    }

    pub fn select(&self, from_v_piece: usize, to_v_piece: usize, priority: usize) -> usize {
        let mapper = match self.mapper.read().clone() {
            Some(m) => m,
            None => return 0,
        };

        let id = self.selection_counter.fetch_add(1, Ordering::SeqCst);
        let lookahead = if priority == 0 {
            None
        } else {
            Some(DeluluScheduler::calculate_lookahead_pieces(
                mapper.virtual_piece_len,
                Some(self.effective_lookahead_bytes()),
            ))
        };
        let sel = Selection::new(id, from_v_piece, to_v_piece, priority, lookahead);
        self.selections.write().push(sel);
        self.update_notify.notify_one();
        id
    }

    fn repair_window_backing(
        &self,
        from_v: usize,
        end_v: usize,
        mapper: &PieceMapper,
        storage: &StorageManager,
    ) {
        let max_v = end_v.min(mapper.num_virtual_pieces.saturating_sub(1));
        let critical_end = from_v.saturating_add(4);
        let mut broken = Vec::new();
        {
            let pieces = self.pieces.read();
            for v in from_v..=max_v {
                let Some(p) = pieces.get(v) else {
                    break;
                };
                if !p.flushed || storage.has_in_circular(v) {
                    continue;
                }
                if !storage.is_virtual_committed(v)
                    || (v < critical_end && storage.get_virtual_piece(v).is_none())
                {
                    broken.push(v);
                }
            }
        }
        if broken.is_empty() {
            return;
        }
        let mut pieces = self.pieces.write();
        let mut reservations = self.reservations.write();
        let mut verified = self.verified.write();
        for v in broken {
            storage.reset_virtual_range(&(v..v + 1));
            let real_idx = mapper.virtual_to_real(v);
            if real_idx < verified.len() {
                verified.set(real_idx, false);
            }
            if let Some(p) = pieces.get_mut(v) {
                *p = PieceBuffer::new(mapper.virtual_piece_len_at(v));
            }
            if let Some(res) = reservations.get_mut(v) {
                res.clear();
            }
        }
    }

    pub fn create_read_stream(
        self: &Arc<Self>,
        file_idx: usize,
        start_byte: u64,
        end_byte: u64,
    ) -> Result<LocklessFileStream> {
        let torrent = self
            .torrent
            .read()
            .clone()
            .ok_or_else(|| anyhow!("Torrent metadata not ready"))?;
        let mapper = self
            .mapper
            .read()
            .clone()
            .ok_or_else(|| anyhow!("Torrent mapper not ready"))?;
        let storage = self
            .storage
            .read()
            .clone()
            .ok_or_else(|| anyhow!("Torrent storage not ready"))?;

        let file = torrent
            .files
            .get(file_idx)
            .ok_or_else(|| anyhow!("File index out of bounds"))?;

        let global_start = file.offset + start_byte;
        let global_end = file.offset + end_byte;

        let from_v = (global_start / mapper.virtual_piece_len as u64) as usize;
        let to_v = (global_end / mapper.virtual_piece_len as u64) as usize;

        let lookahead_bytes = self.effective_lookahead_bytes();
        let lookahead_pieces = DeluluScheduler::calculate_lookahead_pieces(
            mapper.virtual_piece_len,
            Some(lookahead_bytes),
        );
        self.repair_window_backing(
            from_v,
            to_v.min(from_v.saturating_add(lookahead_pieces).saturating_add(8)),
            &mapper,
            &storage,
        );

        let in_piece = (global_start % mapper.virtual_piece_len as u64) as usize;
        if let Some(pb) = self.pieces.write().get_mut(from_v) {
            pb.install_playhead(in_piece / BLOCK_SIZE);
        }

        self.last_seek_ms.store(cache::now_ms(), Ordering::Relaxed);
        self.sweep_inflight_pieces();

        let sel_id = self.select(from_v, to_v, 10);

        Ok(LocklessFileStream::new(
            storage,
            mapper,
            self.pieces.clone(),
            self.block_tx.subscribe(),
            self.partial_tx.subscribe(),
            self.selections.clone(),
            self.update_notify.clone(),
            Some(self.critical_pieces.clone()),
            global_start,
            global_end,
            sel_id,
        )
        .with_lookahead(lookahead_bytes))
    }

    #[inline]
    fn allow_pex_and_dht(&self) -> bool {
        !(*self.is_private.read() || *self.is_torrentbd.read())
    }

    #[inline]
    fn is_discovered_peer_allowed(&self, addr: &SocketAddr) -> bool {
        !addr.ip().is_unspecified()
            && addr.port() != 0
            && (self.outbound.allow_private || !is_restricted_ip(addr.ip()))
    }

    /// Queries the shared Mainline DHT (`librqbit-dht`) for public torrents and feeds discovered peers
    /// into the pool without blocking or leaking private swarms.
    pub fn start_dht_lookup(self: &Arc<Self>, dht: Dht) {
        if !self.allow_pex_and_dht() || self.is_destroyed.load(Ordering::Relaxed) {
            return;
        }
        if self.dht_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let info_hash = Id20::new(engine.info_hash);
            let mut cold_rounds: u32 = 0;
            loop {
                if engine.is_destroyed.load(Ordering::Relaxed) || !engine.allow_pex_and_dht() {
                    break;
                }
                if !engine.is_paused.load(Ordering::Relaxed) {
                    let announce_port = (engine.peer_port > 0).then_some(engine.peer_port);
                    let mut stream = dht.get_peers(info_hash, announce_port);
                    loop {
                        tokio::select! {
                            biased;
                            _ = engine.destroy_notify.notified() => return,
                            next = stream.next() => {
                                match next {
                                    Some(addr) => {
                                        if !engine.is_discovered_peer_allowed(&addr) {
                                            continue;
                                        }
                                        engine.add_peer_to_pool(addr);
                                        if !engine.is_paused.load(Ordering::Relaxed) {
                                            engine.connect_peer(addr);
                                        }
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                }
                let unchoked_wires = engine.wires.read().values().filter(|w| !w.peer_choking).count();
                let delay = if unchoked_wires < 20 {
                    cold_rounds = cold_rounds.saturating_add(1);
                    if cold_rounds <= 3 {
                        Duration::from_secs(12)
                    } else {
                        Duration::from_secs(45)
                    }
                } else {
                    cold_rounds = 0;
                    Duration::from_secs(180)
                };
                let deadline = tokio::time::Instant::now() + delay;
                loop {
                    tokio::select! {
                        biased;
                        _ = engine.destroy_notify.notified() => return,
                        _ = engine.resume_notify.notified() => {
                            let cur_unchoked = engine.wires.read().values().filter(|w| !w.peer_choking).count();
                            if cur_unchoked < 10 {
                                break;
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => break,
                    }
                }
            }
        });
    }

    /// Connects to a P2P peer over TCP (fast timeout, no outgoing uTP fallback) while
    /// preserving the incoming uTP listener for NATed peers.
    pub fn connect_peer(self: &Arc<Self>, addr: SocketAddr) {
        let max_conn = self.settings.bt_max_connections;
        if self.is_destroyed.load(Ordering::Relaxed) || self.wires.read().len() >= max_conn {
            return;
        }
        let now = cache::now_ms();
        if let Some(&failed_at) = self.failed_peers.read().get(&addr) {
            if now.saturating_sub(failed_at) < CONNECT_FAIL_COOLDOWN_MS {
                return;
            }
        }
        let dial_cap = max_conn.saturating_mul(3).clamp(120, 200.max(max_conn));
        if self.connecting.read().len() >= dial_cap {
            return;
        }
        if !self.connecting.write().insert(addr) {
            return;
        }

        let engine = Arc::clone(self);
        tokio::spawn(async move {
            struct ConnectingGuard(Arc<RwLock<HashSet<SocketAddr>>>, SocketAddr);
            impl Drop for ConnectingGuard {
                fn drop(&mut self) {
                    self.0.write().remove(&self.1);
                }
            }
            let _guard = ConnectingGuard(Arc::clone(&engine.connecting), addr);

            let tcp_timeout = Duration::from_millis(2500);
            let stream: DynPeerStream = match tokio::time::timeout(tcp_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => Box::new(stream),
                Ok(Err(_)) | Err(_) => {
                    engine.failed_peers.write().insert(addr, cache::now_ms());
                    return;
                }
            };

            if engine.is_destroyed.load(Ordering::Relaxed) || engine.wires.read().len() >= max_conn {
                return;
            }

            let wire_id = engine.wire_counter.fetch_add(1, Ordering::SeqCst);
            let (cmd_tx, cmd_rx) = mpsc::channel(512);

            let num_real = engine
                .mapper
                .read()
                .as_ref()
                .map(|m| m.num_real_pieces)
                .unwrap_or(0);
            let session = WireSession::new(wire_id, addr, num_real, cmd_tx);
            engine.wires.write().insert(wire_id, session);
            let allow_pex = engine.allow_pex_and_dht();

            let _ = run_peer_connection(
                wire_id,
                addr,
                stream,
                engine.info_hash,
                engine.identity.peer_id,
                allow_pex,
                engine.event_tx.clone(),
                cmd_rx,
            )
            .await;
        });
    }

    pub fn handle_incoming_peer<S>(self: &Arc<Self>, stream: S, addr: SocketAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if self.is_destroyed.load(Ordering::Relaxed) {
            return;
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let wire_id = engine.wire_counter.fetch_add(1, Ordering::SeqCst);
            let (cmd_tx, cmd_rx) = mpsc::channel(512);

            let num_real = engine
                .mapper
                .read()
                .as_ref()
                .map(|m| m.num_real_pieces)
                .unwrap_or(0);
            let session = WireSession::new(wire_id, addr, num_real, cmd_tx);
            engine.wires.write().insert(wire_id, session);
            let allow_pex = engine.allow_pex_and_dht();

            let _ = run_peer_connection(
                wire_id,
                addr,
                stream,
                engine.info_hash,
                engine.identity.peer_id,
                allow_pex,
                engine.event_tx.clone(),
                cmd_rx,
            )
            .await;
        });
    }

    pub fn handle_block_partial(
        &self,
        wire_id: usize,
        real_piece: u32,
        real_offset: u32,
        frag: Bytes,
    ) -> Option<Bytes> {
        let mapper = self.mapper.read().clone()?;
        let (v_idx, v_offset) = mapper.from_wire_block(real_piece, real_offset);
        let block_idx = v_offset / BLOCK_SIZE;

        let (completed, avail) = {
            let mut pieces = self.pieces.write();
            let reservations = self.reservations.read();
            let owned = reservations
                .get(v_idx)
                .and_then(|r| r.get(block_idx))
                .copied()
                .flatten()
                == Some(wire_id);
            if !owned {
                return None;
            }
            match pieces.get_mut(v_idx) {
                Some(p) => p.write_partial(block_idx, &frag),
                None => return None,
            }
        };

        let _ = self.partial_tx.send(PartialArrival {
            v_idx,
            v_offset: block_idx * BLOCK_SIZE,
            avail,
        });

        self.sweep_inflight_pieces();
        completed
    }

    pub fn handle_block_received(
        &self,
        wire_id: usize,
        real_piece: u32,
        real_offset: u32,
        data: Bytes,
    ) {
        let mapper = match self.mapper.read().clone() {
            Some(m) => m,
            None => return,
        };
        let storage = match self.storage.read().clone() {
            Some(s) => s,
            None => return,
        };

        let (v_idx, v_offset) = mapper.from_wire_block(real_piece, real_offset);
        let block_idx = v_offset / BLOCK_SIZE;
        let block_len = data.len();

        let _ = self.block_tx.send(BlockArrival {
            v_idx,
            v_offset,
            data: data.clone(),
        });

        self.downloaded_bytes
            .fetch_add(block_len as u64, Ordering::Relaxed);
        self.speedometer.write().add(block_len);
        self.update_notify.notify_one();

        if let Some(wire) = self.wires.write().get_mut(&wire_id) {
            wire.pending_requests.remove(&(real_piece, real_offset));
            wire.downloaded_blocks += 1;
            wire.last_rx_at = Instant::now();
        }

        if let Some(res) = self.reservations.write().get_mut(v_idx) {
            if block_idx < res.len() {
                res[block_idx] = None;
            }
        }

        let is_complete = {
            let mut pieces = self.pieces.write();
            if let Some(p) = pieces.get_mut(v_idx) {
                p.set(block_idx, data)
            } else {
                false
            }
        };

        self.sweep_inflight_pieces();

        if is_complete {
            let piece_buf = {
                let mut pieces = self.pieces.write();
                pieces[v_idx].flush()
            };

            if let Some(buf) = piece_buf {
                if let Some(res) = self.reservations.write().get_mut(v_idx) {
                    *res = Vec::new();
                }
                let selected_ranges: Vec<(usize, usize)> = self
                    .selections
                    .read()
                    .iter()
                    .map(|s| (s.read_from, s.select_to))
                    .collect();

                let (stored, evicted) =
                    storage.put_virtual_piece_with_eviction(v_idx, buf, &selected_ranges);
                if !evicted.is_empty() {
                    let has_disk = storage.has_disk();
                    let mut pieces = self.pieces.write();
                    let mut reservations = self.reservations.write();
                    let mut verified = self.verified.write();
                    for ev in evicted {
                        if has_disk && storage.is_virtual_committed(ev) {
                            continue;
                        }
                        let real_idx = mapper.virtual_to_real(ev);
                        if real_idx < verified.len() {
                            verified.set(real_idx, false);
                        }
                        if let Some(p) = pieces.get_mut(ev) {
                            *p = PieceBuffer::new(mapper.virtual_piece_len_at(ev));
                        }
                        if let Some(res) = reservations.get_mut(ev) {
                            res.clear();
                        }
                    }
                }
                if !stored {
                    warn!(
                        "[Torrent] Memory cache full at {} bytes; re-queueing virtual piece {}",
                        storage.cache_bytes(),
                        v_idx
                    );
                    if let Some(p) = self.pieces.write().get_mut(v_idx) {
                        *p = PieceBuffer::new(mapper.virtual_piece_len_at(v_idx));
                    }
                    if let Some(res) = self.reservations.write().get_mut(v_idx) {
                        res.fill(None);
                    }
                    return;
                }
                self.critical_pieces.write().remove(&v_idx);

                let mapper = mapper.clone();
                let storage = storage.clone();
                let verified = Arc::clone(&self.verified);
                let wires = Arc::clone(&self.wires);
                let pieces_clone = Arc::clone(&self.pieces);
                let reservations_clone = Arc::clone(&self.reservations);
                let disk_budget = self.disk_budget.read().clone();
                let cache_cap = self.settings.cache_size;
                let update_notify = Arc::clone(&self.update_notify);
                tokio::spawn(async move {
                    let storage_verify = storage.clone();
                    let verify_res = tokio::task::spawn_blocking(move || storage_verify.verify_cluster(v_idx))
                        .await
                        .ok()
                        .flatten();
                    match verify_res {
                        Some((real_idx, true)) => {
                            verified.write().set(real_idx, true);
                            {
                                let bits = verified.read();
                                storage.persist_bitfield(&bits, false);
                            }
                            if storage.has_disk() {
                                if let Some(ref tracker) = disk_budget {
                                    let total = tracker
                                        .add_bytes(mapper.real_piece_len_at(real_idx) as u64);
                                    if cache_cap > 0 && total > cache_cap {
                                        update_notify.notify_one();
                                    }
                                }
                            }
                            let wires = wires.read();
                            for wire in wires.values() {
                                let _ = wire.cmd_tx.try_send(WireCommand::Have {
                                    index: real_idx as u32,
                                });
                            }
                        }
                        Some((real_idx, false)) => {
                            warn!(
                                "[Torrent] Clustered SHA-1 verification failed for real piece {}",
                                real_idx
                            );
                            let v_range = mapper.real_to_virtual_range(real_idx);
                            storage.reset_virtual_range(&v_range);
                            let mut pieces = pieces_clone.write();
                            let mut reservations = reservations_clone.write();
                            for v in v_range {
                                if v < mapper.num_virtual_pieces {
                                    pieces[v] =
                                        PieceBuffer::new(mapper.virtual_piece_len_at(v));
                                    reservations[v].clear();
                                }
                            }
                        }
                        None => {
                            // If part of the cluster was evicted from RAM before verification,
                            // reset any flushed-but-missing virtual pieces so they remain requestable.
                            let real_idx = mapper.virtual_to_real(v_idx);
                            let v_range = mapper.real_to_virtual_range(real_idx);
                            let mut pieces = pieces_clone.write();
                            let mut reservations = reservations_clone.write();
                            let mut healed = false;
                            for v in v_range {
                                if let Some(p) = pieces.get_mut(v) {
                                    if p.flushed
                                        && !storage.is_virtual_committed(v)
                                        && !storage.has_in_circular(v)
                                    {
                                        *p = PieceBuffer::new(mapper.virtual_piece_len_at(v));
                                        if let Some(res) = reservations.get_mut(v) {
                                            res.clear();
                                        }
                                        healed = true;
                                    }
                                }
                            }
                            if healed {
                                update_notify.notify_one();
                            }
                        }
                    }
                });
            }
        }
    }

    pub fn handle_peer_choke(&self, wire_id: usize) {
        let pending = if let Some(wire) = self.wires.write().get_mut(&wire_id) {
            wire.peer_choking = true;
            wire.download_speed = 0;
            wire.pending_requests
                .drain()
                .map(|(_, req)| req)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let mut pieces = self.pieces.write();
        let mut reservations = self.reservations.write();
        for req in pending {
            if let Some(p) = pieces.get_mut(req.v_idx) {
                p.cancel(req.block_idx);
                p.reset_partial(req.block_idx);
            }
            if let Some(res) = reservations.get_mut(req.v_idx) {
                if req.block_idx < res.len() && res[req.block_idx] == Some(wire_id) {
                    res[req.block_idx] = None;
                }
            }
        }
    }

    pub fn handle_peer_disconnect(&self, wire_id: usize) {
        let pending = if let Some(wire) = self.wires.write().remove(&wire_id) {
            wire.pending_requests.into_values().collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let mut pieces = self.pieces.write();
        let mut reservations = self.reservations.write();
        for req in pending {
            if let Some(p) = pieces.get_mut(req.v_idx) {
                p.cancel(req.block_idx);
                p.reset_partial(req.block_idx);
            }
            if let Some(res) = reservations.get_mut(req.v_idx) {
                if req.block_idx < res.len() && res[req.block_idx] == Some(wire_id) {
                    res[req.block_idx] = None;
                }
            }
        }
    }

    fn rank_accepts(
        wire_speed: usize,
        max_requests: usize,
        tries: &mut usize,
        piece_missing: usize,
        real_idx: usize,
        wire_id: usize,
        peer_snapshot: &[(usize, usize, BitVec<u8, Msb0>)],
    ) -> bool {
        let speed_threshold = 3 * BLOCK_SIZE;
        if *tries == 0 || wire_speed > speed_threshold {
            return true;
        }

        let secs =
            (max_requests.max(1) as f64) * (BLOCK_SIZE as f64) / (wire_speed.max(1) as f64);
        let mut missing = piece_missing as f64;
        for (other_id, other_speed, other_pieces) in peer_snapshot {
            if *other_id == wire_id {
                continue;
            }
            if *other_speed >= speed_threshold || *other_speed <= wire_speed {
                continue;
            }
            if other_pieces.get(real_idx).as_deref().copied().unwrap_or(false) {
                missing -= *other_speed as f64 * secs;
                if missing <= 0.0 {
                    *tries -= 1;
                    return false;
                }
            }
        }
        true
    }

    pub fn schedule_tick(&self) {
        self.enforce_disk_budget();

        if self.is_paused.load(Ordering::Relaxed) || !self.is_ready() || self.check_swarm_cap() {
            return;
        }

        let mapper = match self.mapper.read().clone() {
            Some(m) => m,
            None => return,
        };

        let unchoked_count = self
            .wires
            .read()
            .values()
            .filter(|w| !w.peer_choking)
            .count();
        let max_requests = DeluluScheduler::calculate_pipeline_size(unchoked_count);

        let mut selections = self.selections.read().clone();
        if selections.is_empty() {
            return;
        }
        selections.sort_by(|a, b| b.priority.cmp(&a.priority));

        let critical = self.critical_pieces.read().clone();
        let timeout_duration = std::time::Duration::from_millis(self.settings.bt_request_timeout);
        let critical_stall_duration = std::time::Duration::from_millis(CRITICAL_STALL_TIMEOUT_MS);
        let mut timed_out_requests = Vec::new();
        {
            let mut wires = self.wires.write();
            let peer_piece_bits: Vec<(usize, BitVec<u8, Msb0>)> = wires
                .iter()
                .filter(|(_, w)| !w.peer_choking)
                .map(|(id, w)| (*id, w.peer_pieces.clone()))
                .collect();

            for (wire_id, wire) in wires.iter_mut() {
                let wire_silent_slow = wire.download_speed < BLOCK_SIZE
                    && wire.last_rx_at.elapsed() >= critical_stall_duration;
                let timed_out: Vec<super::wire_session::PendingBlockRequest> = wire
                    .pending_requests
                    .values()
                    .filter(|r| {
                        if r.requested_at.elapsed() > timeout_duration {
                            return true;
                        }
                        if wire_silent_slow
                            && critical.contains(&r.v_idx)
                            && r.requested_at.elapsed() >= critical_stall_duration
                        {
                            // Only fail-fast critical head blocks when another unchoked peer holds the piece.
                            let real_idx = r.real_piece as usize;
                            return peer_piece_bits.iter().any(|(other_id, bits)| {
                                *other_id != *wire_id
                                    && bits.get(real_idx).as_deref().copied().unwrap_or(false)
                            });
                        }
                        false
                    })
                    .cloned()
                    .collect();

                for req in timed_out {
                    wire.pending_requests
                        .remove(&(req.real_piece, req.real_offset));
                    let _ = wire.cmd_tx.try_send(WireCommand::Cancel {
                        index: req.real_piece,
                        begin: req.real_offset,
                        length: req.length,
                    });
                    timed_out_requests.push((*wire_id, req));
                }
            }
        }

        if !timed_out_requests.is_empty() {
            let mut pieces = self.pieces.write();
            let mut reservations = self.reservations.write();
            for (wire_id, req) in timed_out_requests {
                if let Some(p) = pieces.get_mut(req.v_idx) {
                    p.cancel(req.block_idx);
                    p.reset_partial(req.block_idx);
                }
                if let Some(res) = reservations.get_mut(req.v_idx) {
                    if req.block_idx < res.len() && res[req.block_idx] == Some(wire_id) {
                        res[req.block_idx] = None;
                    }
                }
            }
        }

        struct SchedWire {
            wire_id: usize,
            wire_speed: usize,
            peer_max_requests: usize,
            in_flight: usize,
            peer_pieces: BitVec<u8, Msb0>,
        }

        let mut peer_speeds = HashMap::new();
        let mut peer_snapshot: Vec<(usize, usize, BitVec<u8, Msb0>)> = Vec::new();
        let mut sched_wires: Vec<SchedWire> = Vec::new();
        {
            let wires = self.wires.read();
            let speed_threshold = 3 * BLOCK_SIZE;
            for (id, wire) in wires.iter() {
                peer_speeds.insert(*id, wire.download_speed);
                if wire.download_speed < speed_threshold {
                    peer_snapshot.push((*id, wire.download_speed, wire.peer_pieces.clone()));
                }
                if wire.peer_choking {
                    continue;
                }
                let wire_speed = wire.download_speed;
                let peer_max_requests = if wire_speed > 5_000_000 {
                    max_requests.max(256)
                } else if wire_speed > 1_000_000 {
                    max_requests.max(128)
                } else if wire_speed > 250_000 {
                    max_requests.max(48)
                } else {
                    max_requests.max(16)
                };
                let in_flight = wire.pending_requests.len();
                if in_flight < peer_max_requests {
                    sched_wires.push(SchedWire {
                        wire_id: *id,
                        wire_speed,
                        peer_max_requests,
                        in_flight,
                        peer_pieces: wire.peer_pieces.clone(),
                    });
                }
            }
        }

        if sched_wires.is_empty() {
            return;
        }
        // Always let fastest peers claim playhead blocks first instead of random HashMap iteration.
        sched_wires.sort_unstable_by(|a, b| b.wire_speed.cmp(&a.wire_speed));

        let cache_pressured = self.storage.read().as_ref().is_some_and(|s| {
            let cap = s.cache_capacity();
            cap > 0 && s.cache_bytes() >= (cap * 3) / 4
        });
        let now = std::time::Instant::now();

        let mut hotswap_cancels: Vec<(usize, Vec<(u32, u32, u32)>)> = Vec::new();
        let mut new_requests: Vec<(usize, super::wire_session::PendingBlockRequest)> = Vec::new();

        for mut sw in sched_wires {
            let mut rank_tries = 10usize;
            let mut pieces = self.pieces.write();
            let mut reservations = self.reservations.write();

            for sel in &selections {
                let start_v = sel.read_from.max(sel.from + sel.offset);
                let end_v = if cache_pressured {
                    sel.select_to.min(start_v.saturating_add(mapper.ratio.saturating_mul(2)))
                } else {
                    sel.select_to
                };
                for v_idx in start_v..=end_v {
                    let real_idx = mapper.virtual_to_real(v_idx);

                    if !sw
                        .peer_pieces
                        .get(real_idx)
                        .as_deref()
                        .copied()
                        .unwrap_or(false)
                    {
                        continue;
                    }

                    if let (Some(p), Some(res)) =
                        (pieces.get_mut(v_idx), reservations.get_mut(v_idx))
                    {
                        if p.flushed {
                            continue;
                        }

                        if !Self::rank_accepts(
                            sw.wire_speed,
                            max_requests,
                            &mut rank_tries,
                            p.missing,
                            real_idx,
                            sw.wire_id,
                            &peer_snapshot,
                        ) {
                            continue;
                        }

                        while sw.in_flight < sw.peer_max_requests {
                            if res.len() < p.parts {
                                res.resize(p.parts, None);
                            }
                            let mut block_opt = p.reserve();

                            if block_opt.is_none() {
                                let is_crit = critical.contains(&v_idx);
                                if let Some((victim_id, freed_blocks)) = DeluluScheduler::try_hotswap(
                                    sw.wire_id,
                                    sw.wire_speed,
                                    p,
                                    res,
                                    &peer_speeds,
                                    is_crit,
                                ) {
                                    if !freed_blocks.is_empty() {
                                        let cancels: Vec<(u32, u32, u32)> = freed_blocks
                                            .into_iter()
                                            .map(|block_idx| {
                                                mapper.to_wire_request(
                                                    v_idx,
                                                    block_idx * BLOCK_SIZE,
                                                    p.block_size(block_idx),
                                                )
                                            })
                                            .collect();
                                        hotswap_cancels.push((victim_id, cancels));
                                    }
                                    block_opt = p.reserve();
                                }
                            }

                            if let Some(block_idx) = block_opt {
                                res[block_idx] = Some(sw.wire_id);
                                p.reset_partial(block_idx);
                                let (req_real_idx, req_offset, req_len) = mapper.to_wire_request(
                                    v_idx,
                                    block_idx * BLOCK_SIZE,
                                    p.block_size(block_idx),
                                );

                                new_requests.push((
                                    sw.wire_id,
                                    super::wire_session::PendingBlockRequest {
                                        real_piece: req_real_idx,
                                        real_offset: req_offset,
                                        length: req_len,
                                        v_idx,
                                        block_idx,
                                        requested_at: now,
                                    },
                                ));

                                sw.in_flight += 1;
                            } else {
                                break;
                            }
                        }
                    }

                    if sw.in_flight >= sw.peer_max_requests {
                        break;
                    }
                }

                if sw.in_flight >= sw.peer_max_requests {
                    break;
                }
            }
        }

        if hotswap_cancels.is_empty() && new_requests.is_empty() {
            return;
        }

        let mut aborted_requests: Vec<(usize, super::wire_session::PendingBlockRequest)> =
            Vec::new();
        {
            let mut wires = self.wires.write();
            for (victim_id, cancels) in hotswap_cancels {
                if let Some(victim) = wires.get_mut(&victim_id) {
                    for (index, begin, length) in cancels {
                        victim.pending_requests.remove(&(index, begin));
                        let _ = victim
                            .cmd_tx
                            .try_send(WireCommand::Cancel { index, begin, length });
                    }
                }
            }
            for (wire_id, req) in new_requests {
                if let Some(wire) = wires.get_mut(&wire_id).filter(|w| !w.peer_choking) {
                    let key = (req.real_piece, req.real_offset);
                    let index = req.real_piece;
                    let begin = req.real_offset;
                    let length = req.length;
                    wire.pending_requests.insert(key, req);
                    let _ = wire
                        .cmd_tx
                        .try_send(WireCommand::Request { index, begin, length });
                } else {
                    aborted_requests.push((wire_id, req));
                }
            }
        }

        if !aborted_requests.is_empty() {
            let mut pieces = self.pieces.write();
            let mut reservations = self.reservations.write();
            for (wire_id, req) in aborted_requests {
                if let Some(p) = pieces.get_mut(req.v_idx) {
                    p.cancel(req.block_idx);
                    p.reset_partial(req.block_idx);
                }
                if let Some(res) = reservations.get_mut(req.v_idx) {
                    if req.block_idx < res.len() && res[req.block_idx] == Some(wire_id) {
                        res[req.block_idx] = None;
                    }
                }
            }
        }
    }

    pub fn spawn_loops(self: &Arc<Self>, mut event_rx: mpsc::Receiver<WireEvent>) {
        // 1. Wire Event Loop
        let engine_events = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    biased;
                    _ = engine_events.destroy_notify.notified() => break,
                    maybe = event_rx.recv() => match maybe {
                        Some(ev) => ev,
                        None => break,
                    }
                };
                if engine_events.is_destroyed.load(Ordering::Relaxed) {
                    break;
                }
                match event {
                    WireEvent::HandshakeOk {
                        wire_id,
                        peer_id: _,
                        peer_extended,
                    } => {
                        let verified_bits = engine_events.verified.read().clone();
                        let peer_addr = {
                            let mut wires = engine_events.wires.write();
                            if let Some(w) = wires.get_mut(&wire_id) {
                                w.peer_extended = peer_extended;
                                w.am_interested = true;
                                w.choked_at = Some(Instant::now());
                                if verified_bits.any() {
                                    let _ = w.cmd_tx.try_send(WireCommand::Bitfield {
                                        bits: verified_bits,
                                    });
                                }
                                if peer_extended {
                                    let meta_size = engine_events
                                        .metadata_raw
                                        .read()
                                        .as_ref()
                                        .map(|r| r.len());
                                    let _ = w.cmd_tx.try_send(WireCommand::ExtendedHandshake {
                                        metadata_size: meta_size,
                                    });
                                }
                                let _ = w.cmd_tx.try_send(WireCommand::Interested);
                                let _ = w.cmd_tx.try_send(WireCommand::Unchoke);
                                Some(w.addr)
                            } else {
                                None
                            }
                        };
                        if let Some(addr) = peer_addr {
                            engine_events.failed_peers.write().remove(&addr);
                        }
                    }
                    WireEvent::ExtendedHandshake {
                        wire_id,
                        ut_metadata_id,
                        metadata_size,
                    } => {
                        engine_events.handle_extended_handshake(
                            wire_id,
                            ut_metadata_id,
                            metadata_size,
                        );
                    }
                    WireEvent::MetadataPieceReceived {
                        wire_id,
                        piece,
                        total_size,
                        data,
                    } => {
                        engine_events.handle_metadata_piece(wire_id, piece, total_size, data);
                    }
                    WireEvent::MetadataRequestReceived {
                        wire_id,
                        piece,
                        ut_metadata_id,
                    } => {
                        engine_events.handle_metadata_request(wire_id, piece, ut_metadata_id);
                    }
                    WireEvent::Unchoke { wire_id } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.peer_choking = false;
                            w.choked_at = None;
                        }
                        engine_events.update_notify.notify_one();
                    }
                    WireEvent::Choke { wire_id } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.peer_choking = true;
                            w.choked_at = Some(Instant::now());
                        }
                        engine_events.handle_peer_choke(wire_id);
                    }
                    WireEvent::Interested { wire_id } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.peer_interested = true;
                        }
                    }
                    WireEvent::NotInterested { wire_id } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.peer_interested = false;
                        }
                    }
                    WireEvent::Have { wire_id, piece_idx } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            if (piece_idx as usize) < w.peer_pieces.len() {
                                w.peer_pieces.set(piece_idx as usize, true);
                            }
                        }
                        engine_events.update_notify.notify_one();
                    }
                    WireEvent::Bitfield { wire_id, bits } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.peer_pieces = bits;
                        }
                        engine_events.update_notify.notify_one();
                    }
                    WireEvent::BlockReceived {
                        wire_id,
                        piece_idx,
                        begin,
                        data,
                    } => {
                        engine_events.handle_block_received(wire_id, piece_idx, begin, data);
                    }
                    WireEvent::BlockPartial {
                        wire_id,
                        piece_idx,
                        begin,
                        data,
                    } => {
                        if let Some(completed) =
                            engine_events.handle_block_partial(wire_id, piece_idx, begin, data)
                        {
                            engine_events.handle_block_received(
                                wire_id, piece_idx, begin, completed,
                            );
                        }
                    }
                    WireEvent::BlockRequestReceived {
                        wire_id,
                        piece_idx,
                        begin,
                        length,
                    } => {
                        engine_events.handle_block_request(wire_id, piece_idx, begin, length);
                    }
                    WireEvent::SpeedUpdate { wire_id, speed } => {
                        if let Some(w) = engine_events.wires.write().get_mut(&wire_id) {
                            w.download_speed = speed;
                            if speed > 0 {
                                w.last_rx_at = Instant::now();
                            }
                        }
                    }
                    WireEvent::PexPeers { peers } => {
                        if engine_events.allow_pex_and_dht() {
                            for addr in peers {
                                if engine_events.is_discovered_peer_allowed(&addr) {
                                    engine_events.add_peer_to_pool(addr);
                                    if !engine_events.is_paused.load(Ordering::Relaxed) {
                                        engine_events.connect_peer(addr);
                                    }
                                }
                            }
                        }
                    }
                    WireEvent::Disconnected { wire_id } => {
                        engine_events.handle_peer_disconnect(wire_id);
                    }
                    WireEvent::Connected { .. } => {}
                }
            }
        });

        // 2. Scheduler Loop
        let engine_sched = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = engine_sched.destroy_notify.notified() => break,
                    _ = engine_sched.update_notify.notified() => {},
                    _ = sleep(Duration::from_millis(50)) => {},
                }
                if engine_sched.is_destroyed.load(Ordering::Relaxed) {
                    break;
                }
                engine_sched.schedule_tick();
            }
        });

        // 3. Tracker Announce Loop
        let engine_trackers = Arc::clone(self);
        tokio::spawn(async move {
            let mut is_first = true;
            loop {
                if engine_trackers.is_destroyed.load(Ordering::Relaxed) {
                    break;
                }
                if !is_first && engine_trackers.is_paused.load(Ordering::Relaxed) {
                    tokio::select! {
                        biased;
                        _ = engine_trackers.destroy_notify.notified() => break,
                        _ = sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                }

                let event = if is_first {
                    is_first = false;
                    TrackerEvent::Started
                } else {
                    TrackerEvent::Interval
                };

                let announces = engine_trackers.announce.read().clone();
                let info_hash = engine_trackers.info_hash;
                let peer_id = engine_trackers.identity.peer_id;
                let user_agent = engine_trackers.identity.user_agent;
                let peer_port = engine_trackers.peer_port;
                let outbound = engine_trackers.outbound;

                for announce_url in announces {
                    let eng = Arc::clone(&engine_trackers);
                    tokio::spawn(async move {
                        let uploaded = eng.uploaded_bytes.load(Ordering::Relaxed);
                        let downloaded = eng.downloaded_bytes.load(Ordering::Relaxed);
                        let total_len = eng.torrent.read().as_ref().map(|t| t.total_length);
                        let left = compute_tracker_left(total_len, downloaded);

                        match TrackerClient::announce(
                            &eng.http_client,
                            outbound,
                            &announce_url,
                            info_hash,
                            peer_id,
                            peer_port,
                            uploaded,
                            downloaded,
                            left,
                            event,
                            user_agent,
                        )
                        .await
                        {
                            Ok(peers) => {
                                for peer in peers {
                                    eng.add_peer_to_pool(peer);
                                    eng.connect_peer(peer);
                                }
                            }
                            Err(e) => {
                                tracing::debug!(
                                    "[Torrent] Tracker announce error ({}): {:?}",
                                    announce_url,
                                    e
                                );
                            }
                        }
                    });
                }

                let unchoked_wires = engine_trackers
                    .wires
                    .read()
                    .values()
                    .filter(|w| !w.peer_choking)
                    .count();
                let reannounce_wait = if unchoked_wires < 5 {
                    Duration::from_secs(45)
                } else if unchoked_wires < 15 {
                    Duration::from_secs(120)
                } else {
                    Duration::from_secs(300)
                };
                let deadline = tokio::time::Instant::now() + reannounce_wait;
                loop {
                    tokio::select! {
                        biased;
                        _ = engine_trackers.destroy_notify.notified() => return,
                        _ = engine_trackers.resume_notify.notified() => {
                            let cur_unchoked = engine_trackers
                                .wires
                                .read()
                                .values()
                                .filter(|w| !w.peer_choking)
                                .count();
                            if cur_unchoked < 10 {
                                break;
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => break,
                    }
                }
            }
        });

        // 4. Peer Replenishment & Choke/Stall Pruning Loop
        let engine_peers = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = engine_peers.destroy_notify.notified() => break,
                    _ = sleep(Duration::from_secs(2)) => {}
                }
                if engine_peers.is_destroyed.load(Ordering::Relaxed) {
                    break;
                }
                if engine_peers.is_paused.load(Ordering::Relaxed) {
                    continue;
                }

                engine_peers.peer_replenish_tick();
            }
        });

        // 5. Tit-For-Tat Rechoke Loop
        let engine_rechoke = Arc::clone(self);
        tokio::spawn(async move {
            let rechoke_slots = 4;
            let mut optimistic_wire_id: Option<usize> = None;
            let mut optimistic_ticks_remaining: usize = 0;

            loop {
                tokio::select! {
                    biased;
                    _ = engine_rechoke.destroy_notify.notified() => break,
                    _ = sleep(Duration::from_secs(10)) => {}
                }
                if engine_rechoke.is_destroyed.load(Ordering::Relaxed) {
                    break;
                }

                if optimistic_ticks_remaining > 0 {
                    optimistic_ticks_remaining -= 1;
                } else {
                    optimistic_wire_id = None;
                }

                let total_pieces = engine_rechoke.verified.read().len();

                struct CandidatePeer {
                    wire_id: usize,
                    down_speed: usize,
                    interested: bool,
                    was_choked: bool,
                    is_choked: bool,
                    salt: u32,
                }

                let mut candidates: Vec<CandidatePeer> = Vec::new();
                {
                    let wires = engine_rechoke.wires.read();
                    for w in wires.values() {
                        let is_seeder = total_pieces > 0
                            && w.peer_pieces.len() == total_pieces
                            && w.peer_pieces.all();
                        if is_seeder {
                            if !w.am_choking {
                                let _ = w.cmd_tx.try_send(WireCommand::Choke);
                            }
                        } else if Some(w.id) != optimistic_wire_id {
                            candidates.push(CandidatePeer {
                                wire_id: w.id,
                                down_speed: w.download_speed,
                                interested: w.peer_interested,
                                was_choked: w.am_choking,
                                is_choked: true,
                                salt: rand::random::<u32>(),
                            });
                        }
                    }
                }

                candidates.sort_by(|a, b| {
                    b.down_speed
                        .cmp(&a.down_speed)
                        .then_with(|| a.was_choked.cmp(&b.was_choked))
                        .then_with(|| a.salt.cmp(&b.salt))
                });

                let mut unchoke_interested = 0;
                let mut last_idx = 0;
                for (i, p) in candidates.iter_mut().enumerate() {
                    last_idx = i;
                    if unchoke_interested < rechoke_slots {
                        p.is_choked = false;
                        if p.interested {
                            unchoke_interested += 1;
                        }
                    } else {
                        break;
                    }
                }

                if optimistic_wire_id.is_none()
                    && last_idx < candidates.len()
                    && rechoke_slots > 0
                {
                    let remaining_interested: Vec<usize> = candidates[last_idx..]
                        .iter()
                        .filter(|p| p.interested)
                        .map(|p| p.wire_id)
                        .collect();
                    if !remaining_interested.is_empty() {
                        let pick = remaining_interested
                            [rand::random::<usize>() % remaining_interested.len()];
                        if let Some(p) = candidates.iter_mut().find(|p| p.wire_id == pick) {
                            p.is_choked = false;
                            optimistic_wire_id = Some(pick);
                            optimistic_ticks_remaining = 2;
                        }
                    }
                }

                let mut wires = engine_rechoke.wires.write();
                for p in candidates {
                    if p.was_choked != p.is_choked {
                        if let Some(w) = wires.get_mut(&p.wire_id) {
                            w.am_choking = p.is_choked;
                            if p.is_choked {
                                let _ = w.cmd_tx.try_send(WireCommand::Choke);
                            } else {
                                let _ = w.cmd_tx.try_send(WireCommand::Unchoke);
                            }
                        }
                    }
                }
            }
        });
    }

    pub async fn destroy(&self) {
        if self.is_destroyed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.destroy_notify.notify_waiters();
        self.ready_notify.notify_waiters();

        let announce_list = self.announce.read().clone();
        if let Some(primary_announce) = announce_list.first() {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                TrackerClient::announce(
                    &self.http_client,
                    self.outbound,
                    primary_announce,
                    self.info_hash,
                    self.identity.peer_id,
                    self.peer_port,
                    self.uploaded_bytes.load(Ordering::Relaxed),
                    self.downloaded_bytes.load(Ordering::Relaxed),
                    0,
                    TrackerEvent::Stopped,
                    self.identity.user_agent,
                ),
            )
            .await;
        }

        self.wires.write().clear();

        let lru_dir = {
            let storage_guard = self.storage.read();
            storage_guard.as_ref().map(|storage| {
                let bits = self.verified.read().clone();
                storage.persist_bitfield(&bits, true);
                storage.cache_dir().map(|dir| dir.to_path_buf())
            })
        };
        if let Some(Some(dir)) = lru_dir {
            cache::touch(&dir);
        }

        if let Some(storage) = self.storage.write().take() {
            storage.clear_cache();
        }
        self.pieces.write().clear();
        self.reservations.write().clear();
        self.selections.write().clear();
        self.critical_pieces.write().clear();
        self.peer_pool.write().clear();
        self.connecting.write().clear();
        self.failed_peers.write().clear();
    }

    pub fn is_public_swarm(&self) -> bool {
        self.allow_pex_and_dht()
    }

    pub fn peer_replenish_tick(self: &Arc<Self>) {
        {
            let mut wires = self.wires.write();
            for w in wires.values_mut() {
                if w.download_speed > 0 && w.last_rx_at.elapsed() >= Duration::from_secs(5) {
                    w.download_speed = 0;
                }
            }
        }

        let now_ms = cache::now_ms();
        let mut candidates: Vec<(u64, SocketAddr)> = {
            let pool = self.peer_pool.read();
            let wires = self.wires.read();
            let connecting = self.connecting.read();
            let failed = self.failed_peers.read();
            let connected_addrs: HashSet<SocketAddr> = wires.values().map(|w| w.addr).collect();
            pool.iter()
                .filter_map(|a| {
                    if connected_addrs.contains(a) || connecting.contains(a) {
                        return None;
                    }
                    let failed_at = failed.get(a).copied().unwrap_or(0);
                    if failed_at > 0 && now_ms.saturating_sub(failed_at) < CONNECT_FAIL_COOLDOWN_MS
                    {
                        return None;
                    }
                    Some((failed_at, *a))
                })
                .collect()
        };
        candidates.sort_unstable_by_key(|(failed_at, _)| *failed_at);

        let to_prune: Vec<usize> = {
            let wires = self.wires.read();
            wires
                .values()
                .filter(|w| {
                    let choked_too_long = w.peer_choking
                        && w.am_interested
                        && w.choked_at
                            .map(|t| t.elapsed() >= Duration::from_secs(5))
                            .unwrap_or(false);
                    let stalled = !w.peer_choking
                        && w.am_interested
                        && w.download_speed == 0
                        && w.last_rx_at.elapsed() >= Duration::from_secs(STALLED_PEER_TIMEOUT_SECS);
                    let empty_leecher = w.am_interested
                        && !w.peer_pieces.is_empty()
                        && w.peer_pieces.not_any()
                        && w.connected_at.elapsed() >= Duration::from_secs(EMPTY_BITFIELD_MAX_AGE_SECS);
                    choked_too_long || stalled || empty_leecher
                })
                .map(|w| w.id)
                .take(15)
                .collect()
        };
        for wire_id in to_prune {
            self.handle_peer_disconnect(wire_id);
        }

        if !candidates.is_empty() {
            // When at connection cap and untried candidates wait, adaptively rotate slow mature peers.
            let max_conn = self.settings.bt_max_connections;
            let slow_to_churn: Vec<usize> = {
                let wires = self.wires.read();
                if wires.len() >= max_conn {
                    let (total_speed, active_peers) = wires.values().fold((0usize, 0usize), |acc, w| {
                        if w.download_speed > 0 {
                            (acc.0.saturating_add(w.download_speed), acc.1 + 1)
                        } else {
                            acc
                        }
                    });
                    let threshold = slow_churn_threshold_bps(total_speed, active_peers);
                    let mut slow: Vec<(usize, Duration, usize)> = wires
                        .values()
                        .filter(|w| {
                            w.connected_at.elapsed()
                                >= Duration::from_secs(SLOW_PEER_MIN_AGE_SECS)
                                && w.download_speed < threshold
                        })
                        .map(|w| (w.download_speed, w.connected_at.elapsed(), w.id))
                        .collect();
                    slow.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
                    slow.into_iter()
                        .take(SLOW_PEER_CHURN_BATCH)
                        .map(|(_, _, id)| id)
                        .collect()
                } else {
                    Vec::new()
                }
            };
            for wire_id in slow_to_churn {
                self.handle_peer_disconnect(wire_id);
            }
        }

        let current_wires = self.wires.read().len();
        let max_conn = self.settings.bt_max_connections;
        if current_wires < max_conn {
            let needed = max_conn - current_wires;
            let dial_batch = needed.saturating_mul(3).max(15);
            for (_, addr) in candidates.into_iter().take(dial_batch) {
                self.connect_peer(addr);
            }
        }
    }
}

/// Select verified real-piece indices to punch on disk to keep usage within `budget_bytes`
/// (preserving active selection windows, backward retention, critical pieces, and file head/tail edges).
fn plan_disk_evictions<F>(
    verified: &BitVec<u8, Msb0>,
    mapper: &PieceMapper,
    files: &[MetainfoFile],
    selections: &[Selection],
    critical_pieces: &HashSet<usize>,
    is_range_locked: F,
    effective_bytes: u64,
    budget_bytes: u64,
    max_evictions: usize,
) -> Vec<usize>
where
    F: Fn(&std::ops::Range<usize>) -> bool,
{
    let real_len = mapper.real_piece_len as u64;
    if real_len == 0 || budget_bytes == 0 || max_evictions == 0 || mapper.num_real_pieces == 0 {
        return Vec::new();
    }
    let self_retained = (verified.count_ones() as u64).saturating_mul(real_len);
    let retained_bytes = effective_bytes.max(self_retained);
    if retained_bytes <= budget_bytes {
        return Vec::new();
    }

    let hysteresis = (budget_bytes / 16).clamp(8 * 1024 * 1024, 32 * 1024 * 1024);
    let target_bytes = budget_bytes.saturating_sub(hysteresis);
    let needed = ((retained_bytes - target_bytes).div_ceil(real_len) as usize).min(max_evictions);
    if needed == 0 {
        return Vec::new();
    }

    let v_len = mapper.virtual_piece_len.max(1) as u64;
    let behind_v = (DISK_RETAINED_BEHIND_BYTES / v_len).max(1) as usize;
    let mut protected_real = vec![false; mapper.num_real_pieces];

    let protect_v_span = |protected: &mut [bool], from_v: usize, to_v: usize| {
        if mapper.num_virtual_pieces == 0 {
            return;
        }
        let start_r = mapper.virtual_to_real(from_v.min(mapper.num_virtual_pieces - 1));
        let end_r = mapper.virtual_to_real(to_v.min(mapper.num_virtual_pieces - 1));
        for r in start_r..=end_r.min(protected.len().saturating_sub(1)) {
            protected[r] = true;
        }
    };

    for &crit_v in critical_pieces {
        if crit_v < mapper.num_virtual_pieces {
            protected_real[mapper.virtual_to_real(crit_v)] = true;
        }
    }

    let mut active_files: Vec<(usize, usize)> = Vec::new();
    let mut active_cursors_r: Vec<usize> = Vec::with_capacity(selections.len());
    for sel in selections {
        if sel.priority == 0 {
            continue;
        }
        let behind_from = sel.read_from.saturating_sub(behind_v);
        protect_v_span(&mut protected_real, behind_from, sel.select_to);
        if mapper.num_virtual_pieces > 0 {
            let cursor_r = mapper.virtual_to_real(sel.read_from.min(mapper.num_virtual_pieces - 1));
            active_cursors_r.push(cursor_r);
        }

        // Preserve container header/index edges (e.g., MP4 ftyp/moov, MKV EBML/Cues) per active file.
        let sel_byte = (sel.from as u64).saturating_mul(v_len);
        if let Some(file) = files
            .iter()
            .find(|f| f.length > 0 && sel_byte >= f.offset && sel_byte < f.offset.saturating_add(f.length))
        {
            let f_start = file.offset;
            let f_end = file.offset.saturating_add(file.length) - 1;
            let file_first_r = (f_start / real_len) as usize;
            let file_last_r = (f_end / real_len) as usize;
            active_files.push((file_first_r, file_last_r));

            let head_last_byte = f_start.saturating_add(DISK_EDGE_RESERVE_BYTES.min(file.length) - 1);
            let tail_first_byte = f_end
                .saturating_sub(DISK_EDGE_RESERVE_BYTES.min(file.length) - 1)
                .max(f_start);
            let head_end_r = (head_last_byte / real_len) as usize;
            let tail_start_r = (tail_first_byte / real_len) as usize;
            for r in file_first_r..=head_end_r.min(protected_real.len().saturating_sub(1)) {
                protected_real[r] = true;
            }
            for r in tail_start_r..=file_last_r.min(protected_real.len().saturating_sub(1)) {
                protected_real[r] = true;
            }
        }
    }

    let mut edge_real = vec![false; mapper.num_real_pieces];
    for file in files {
        if file.length == 0 {
            continue;
        }
        let f_start = file.offset;
        let f_end = file.offset.saturating_add(file.length) - 1;
        let file_first_r = (f_start / real_len) as usize;
        let file_last_r = (f_end / real_len) as usize;
        let head_last_byte = f_start.saturating_add(DISK_EDGE_RESERVE_BYTES.min(file.length) - 1);
        let tail_first_byte = f_end
            .saturating_sub(DISK_EDGE_RESERVE_BYTES.min(file.length) - 1)
            .max(f_start);
        let head_end_r = (head_last_byte / real_len) as usize;
        let tail_start_r = (tail_first_byte / real_len) as usize;
        for r in file_first_r..=head_end_r.min(edge_real.len().saturating_sub(1)) {
            edge_real[r] = true;
        }
        for r in tail_start_r..=file_last_r.min(edge_real.len().saturating_sub(1)) {
            edge_real[r] = true;
        }
    }

    struct EvictCandidate {
        real_idx: usize,
        in_active_file: bool,
        is_edge: bool,
        distance: usize,
        is_behind: bool,
    }

    let mut candidates: Vec<EvictCandidate> = Vec::new();
    for real_idx in 0..verified.len().min(mapper.num_real_pieces) {
        if !verified[real_idx] || protected_real[real_idx] {
            continue;
        }
        let v_range = mapper.real_to_virtual_range(real_idx);
        if is_range_locked(&v_range) {
            continue;
        }
        let in_active_file = active_files
            .is_empty()
            || active_files
                .iter()
                .any(|&(first, last)| real_idx >= first && real_idx <= last);
        let (distance, is_behind) = if !in_active_file || active_cursors_r.is_empty() {
            (usize::MAX, false)
        } else {
            let mut min_dist = usize::MAX;
            let mut behind = false;
            for &cursor_r in &active_cursors_r {
                let d = real_idx.abs_diff(cursor_r);
                if d < min_dist {
                    min_dist = d;
                    behind = real_idx < cursor_r;
                }
            }
            (min_dist, behind)
        };
        candidates.push(EvictCandidate {
            real_idx,
            in_active_file,
            is_edge: edge_real[real_idx],
            distance,
            is_behind,
        });
    }

    // Evict inactive files first, body pieces before header/tail edges, then furthest behind cursor.
    candidates.sort_by(|a, b| {
        a.in_active_file
            .cmp(&b.in_active_file)
            .then_with(|| a.is_edge.cmp(&b.is_edge))
            .then_with(|| b.distance.cmp(&a.distance))
            .then_with(|| b.is_behind.cmp(&a.is_behind))
            .then_with(|| a.real_idx.cmp(&b.real_idx))
    });

    candidates.into_iter().take(needed).map(|c| c.real_idx).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_disk_evictions_protects_edges_behind_and_playhead_windows() {
        // 1 GiB single file with 4 MiB real pieces (256 real pieces, ratio = 8 -> 2048 virtual pieces)
        let real_piece = 4 * 1024 * 1024usize;
        let total_len = 256u64 * real_piece as u64;
        let mapper = PieceMapper::new(total_len, real_piece, true);
        let files = vec![MetainfoFile {
            name: "movie.mkv".into(),
            path: "movie.mkv".into(),
            length: total_len,
            offset: 0,
        }];
        let mut verified = bitvec![u8, Msb0; 1; mapper.num_real_pieces];
        // Cursor at real piece 128 (v_idx 1024), lookahead 32 real pieces (256 v_pieces -> to 1280)
        let mut sel = Selection::new(1, 1024, 2047, 10, Some(256));
        sel.read_from = 1024;
        // Budget 512 MiB (128 real pieces) while 256 real pieces (1 GiB) are retained
        // Also ensure any stale priority-0 selection across the whole file is ignored.
        let bg_sel = Selection::new(2, 0, 2047, 0, None);
        let evictions = plan_disk_evictions(
            &verified,
            &mapper,
            &files,
            &[sel, bg_sel],
            &HashSet::new(),
            |_| false,
            total_len,
            512 * 1024 * 1024,
            256,
        );
        assert!(!evictions.is_empty());
        // Head 8 MiB = pieces 0, 1; Tail 8 MiB = pieces 254, 255
        assert!(!evictions.contains(&0));
        assert!(!evictions.contains(&1));
        assert!(!evictions.contains(&254));
        assert!(!evictions.contains(&255));
        // Behind 64 MiB from 128 = 112..=128 and ahead 32 pieces = 128..=160 must remain protected
        for r in 112..=160 {
            assert!(!evictions.contains(&r), "protected piece {r} was evicted");
        }
        // Verify locked piece is skipped even when outside windows
        verified.set(200, true);
        let lock_test = plan_disk_evictions(
            &verified,
            &mapper,
            &files,
            &[Selection::new(1, 1024, 2047, 10, Some(256))],
            &HashSet::new(),
            |r| r.contains(&(200 * mapper.ratio)),
            total_len,
            512 * 1024 * 1024,
            256,
        );
        assert!(!lock_test.contains(&200));
    }

    #[test]
    fn plan_disk_evictions_prefers_inactive_sample_files_first() {
        let real_piece = 4 * 1024 * 1024usize;
        let total_len = 256u64 * real_piece as u64;
        let mapper = PieceMapper::new(total_len, real_piece, true);
        let files = vec![
            MetainfoFile {
                name: "sample.mkv".into(),
                path: "sample.mkv".into(),
                length: 10 * real_piece as u64,
                offset: 0,
            },
            MetainfoFile {
                name: "feature.mkv".into(),
                path: "feature.mkv".into(),
                length: 246 * real_piece as u64,
                offset: 10 * real_piece as u64,
            },
        ];
        let verified = bitvec![u8, Msb0; 1; mapper.num_real_pieces];
        // Active stream inside feature.mkv starting at real piece 20 (v=160)
        let sel = Selection::new(1, 160, 2047, 10, Some(256));
        let evictions = plan_disk_evictions(
            &verified,
            &mapper,
            &files,
            &[sel],
            &HashSet::new(),
            |_| false,
            total_len,
            900 * 1024 * 1024,
            20,
        );
        // Inactive sample.mkv pieces (0..10) have max distance and should be evicted before feature.mkv
        assert!(evictions.iter().any(|&r| r < 10));
    }

    #[test]
    fn plan_disk_evictions_evicts_inactive_body_before_header_and_tail_edges() {
        let real_piece = 4 * 1024 * 1024usize; // 4 MiB -> 10 MiB edge reserve = 3 pieces on each edge
        let ep1_pieces = 32usize;
        let ep2_pieces = 64usize;
        let total_len = ((ep1_pieces + ep2_pieces) * real_piece) as u64;
        let mapper = PieceMapper::new(total_len, real_piece, true);
        let files = vec![
            MetainfoFile {
                name: "ep1.mkv".into(),
                path: "ep1.mkv".into(),
                length: (ep1_pieces * real_piece) as u64,
                offset: 0,
            },
            MetainfoFile {
                name: "ep2.mkv".into(),
                path: "ep2.mkv".into(),
                length: (ep2_pieces * real_piece) as u64,
                offset: (ep1_pieces * real_piece) as u64,
            },
        ];
        let verified = bitvec![u8, Msb0; 1; mapper.num_real_pieces];
        // Active stream is in ep2.mkv
        let sel = Selection::new(1, ep1_pieces * 8, (ep1_pieces + ep2_pieces) * 8 - 1, 10, Some(64));
        let evictions = plan_disk_evictions(
            &verified,
            &mapper,
            &files,
            &[sel],
            &HashSet::new(),
            |_| false,
            total_len,
            total_len - 40 * 1024 * 1024, // need ~10 pieces evicted
            10,
        );
        assert_eq!(evictions.len(), 10);
        // Every evicted piece should come from ep1's middle body (3..29), keeping head (0..=2) and tail (29..=31) intact
        assert!(evictions.iter().all(|&r| (3..29).contains(&r)), "got {:?}", evictions);
    }

    #[test]
    fn dht_and_pex_respect_private_and_outbound_policy() {
        let mut t = Torrent {
            info_hash: [1u8; 20],
            info_hash_hex: "01".repeat(20),
            name: "pub.bin".into(),
            piece_length: 1024 * 1024,
            pieces: vec![[0u8; 20]],
            total_length: 1024 * 1024,
            files: vec![MetainfoFile {
                name: "pub.bin".into(),
                path: "pub.bin".into(),
                length: 1024 * 1024,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let (pub_engine, _) = SwarmEngine::new_with_torrent(
            t.clone(),
            EngineSettings::default(),
            ClientIdentity::generate(None),
            OutboundPolicy::default(),
            0,
            TrackerClient::build_http_client(),
        );
        assert!(pub_engine.is_public_swarm());
        assert!(pub_engine.is_discovered_peer_allowed(&"8.8.8.8:6881".parse().unwrap()));
        assert!(!pub_engine.is_discovered_peer_allowed(&"127.0.0.1:6881".parse().unwrap()));
        assert!(!pub_engine.is_discovered_peer_allowed(&"192.168.1.5:6881".parse().unwrap()));
        assert!(!pub_engine.is_discovered_peer_allowed(&"0.0.0.0:6881".parse().unwrap()));

        t.is_private = true;
        let (priv_engine, _) = SwarmEngine::new_with_torrent(
            t,
            EngineSettings::default(),
            ClientIdentity::generate(None),
            OutboundPolicy::default(),
            0,
            TrackerClient::build_http_client(),
        );
        assert!(!priv_engine.is_public_swarm());
    }

    #[tokio::test]
    async fn peer_replenish_decays_silent_speed_and_prunes_choked_or_stalled_wires() {
        let t = Torrent {
            info_hash: [2u8; 20],
            info_hash_hex: "02".repeat(20),
            name: "prune.bin".into(),
            piece_length: 1024 * 1024,
            pieces: vec![[0u8; 20]],
            total_length: 1024 * 1024,
            files: vec![MetainfoFile {
                name: "prune.bin".into(),
                path: "prune.bin".into(),
                length: 1024 * 1024,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            EngineSettings::default(),
            ClientIdentity::generate(None),
            OutboundPolicy::default(),
            0,
            TrackerClient::build_http_client(),
        );
        let stale_time = Instant::now() - Duration::from_secs(20);
        let decay_only_time = Instant::now() - Duration::from_secs(6);
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let (tx3, _rx3) = mpsc::channel(4);

        {
            let mut wires = engine.wires.write();
            // Wire 1: silent previously-fast peer (should decay speed to 0 and be pruned after 15s)
            let mut w1 = WireSession::new(1, "8.8.8.1:6881".parse().unwrap(), 1, tx1);
            w1.am_interested = true;
            w1.peer_choking = false;
            w1.download_speed = 2_000_000;
            w1.last_rx_at = stale_time;
            wires.insert(1, w1);

            // Wire 2: choked interested peer > 5s (should be pruned)
            let mut w2 = WireSession::new(2, "8.8.8.2:6881".parse().unwrap(), 1, tx2);
            w2.am_interested = true;
            w2.peer_choking = true;
            w2.choked_at = Some(stale_time);
            wires.insert(2, w2);

            // Wire 3: idle for 6s (< 15s stall timeout) -> speed decays to 0, stays connected
            let mut w3 = WireSession::new(3, "8.8.8.3:6881".parse().unwrap(), 1, tx3);
            w3.am_interested = true;
            w3.peer_choking = false;
            w3.download_speed = 1_500_000;
            w3.last_rx_at = decay_only_time;
            wires.insert(3, w3);
        }
        let replacement: SocketAddr = "127.0.0.1:1".parse().unwrap();
        engine.add_peer_to_pool(replacement);
        engine.failed_peers.write().insert(replacement, cache::now_ms() - CONNECT_FAIL_COOLDOWN_MS - 1000);

        engine.peer_replenish_tick();

        let wires = engine.wires.read();
        assert!(!wires.contains_key(&1), "stalled peer should be pruned");
        assert!(!wires.contains_key(&2), "choked peer should be pruned");
        assert_eq!(wires.get(&3).map(|w| w.download_speed), Some(0));
        drop(wires);
        engine.destroy().await;
    }

    #[tokio::test]
    async fn peer_replenish_churns_slow_and_empty_bitfield_peers_at_capacity() {
        let mut settings = EngineSettings::default();
        settings.bt_max_connections = 3;
        let t = Torrent {
            info_hash: [3u8; 20],
            info_hash_hex: "03".repeat(20),
            name: "churn.bin".into(),
            piece_length: 1024 * 1024,
            pieces: vec![[0u8; 20]],
            total_length: 1024 * 1024,
            files: vec![MetainfoFile {
                name: "churn.bin".into(),
                path: "churn.bin".into(),
                length: 1024 * 1024,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            settings,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
            0,
            TrackerClient::build_http_client(),
        );

        let now = Instant::now();
        let mature = now - Duration::from_secs(22);
        let young = now - Duration::from_secs(1);
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        let (tx3, _rx3) = mpsc::channel(4);
        {
            let mut wires = engine.wires.write();
            // Wire 1: 0%-bitfield leecher connected > 4s -> pruned immediately.
            let mut w1 = WireSession::new(1, "127.0.0.10:6881".parse().unwrap(), 1, tx1);
            w1.am_interested = true;
            w1.peer_choking = false;
            w1.download_speed = 100_000;
            w1.last_rx_at = young;
            w1.connected_at = now - Duration::from_secs(6);
            wires.insert(1, w1);

            // Wire 2: mature slow peer (< 32 KB/s in broadband swarm, connected >= 20s) -> churned at max_conn.
            let mut w2 = WireSession::new(2, "127.0.0.11:6881".parse().unwrap(), 1, tx2);
            w2.am_interested = true;
            w2.peer_choking = false;
            w2.peer_pieces.set(0, true);
            w2.download_speed = 10 * 1024;
            w2.last_rx_at = young;
            w2.connected_at = mature;
            wires.insert(2, w2);

            // Wire 3: fast peer (>= 32 KB/s) -> kept.
            let mut w3 = WireSession::new(3, "127.0.0.12:6881".parse().unwrap(), 1, tx3);
            w3.am_interested = true;
            w3.peer_choking = false;
            w3.peer_pieces.set(0, true);
            w3.download_speed = 600 * 1024;
            w3.last_rx_at = young;
            w3.connected_at = mature;
            wires.insert(3, w3);
        }

        // Put wire 4 in to make total swarm speed > 1 MB/s and keep wires.len() == max_conn (3) after w1 prune.
        let (tx4, _rx4) = mpsc::channel(4);
        {
            let mut w4 = WireSession::new(4, "127.0.0.13:6881".parse().unwrap(), 1, tx4);
            w4.am_interested = true;
            w4.peer_choking = false;
            w4.peer_pieces.set(0, true);
            w4.download_speed = 900 * 1024;
            w4.last_rx_at = young;
            w4.connected_at = mature;
            engine.wires.write().insert(4, w4);
        }

        let replacement: SocketAddr = "127.0.0.20:1".parse().unwrap();
        engine.add_peer_to_pool(replacement);
        engine
            .failed_peers
            .write()
            .insert(replacement, cache::now_ms() - CONNECT_FAIL_COOLDOWN_MS - 1000);

        engine.peer_replenish_tick();

        let wires = engine.wires.read();
        assert!(!wires.contains_key(&1), "0% bitfield leecher should be pruned");
        assert!(!wires.contains_key(&2), "slow peer at max_conn should be churned");
        assert!(wires.contains_key(&3), "fast peer should stay");
        assert!(wires.contains_key(&4), "fast peer should stay");
        assert_eq!(slow_churn_threshold_bps(300 * 1024, 10), SLOW_PEER_TRICKLE_FLOOR_BPS);
        assert_eq!(
            slow_churn_threshold_bps(4 * 1024 * 1024, 8),
            SLOW_PEER_BROADBAND_THRESHOLD_BPS
        );
        drop(wires);
        engine.destroy().await;
    }

    #[test]
    fn fallback_trackers_and_magnet_left_respect_privacy_and_metadata_state() {
        assert_eq!(compute_tracker_left(None, 0), MAGNET_PLACEHOLDER_LEFT_BYTES);
        assert_eq!(compute_tracker_left(Some(500), 120), 380);

        let mut public = vec!["https://one.example/announce".to_string()];
        apply_public_fallback_trackers(&mut public, false, false, OutboundPolicy::default());
        assert!(public.len() >= MIN_PUBLIC_TRACKERS);

        let mut priv_t = vec!["https://priv.example/announce".to_string()];
        apply_public_fallback_trackers(&mut priv_t, true, false, OutboundPolicy::default());
        assert_eq!(priv_t.len(), 1);

        let mut tbd = vec!["https://tbd.example/announce".to_string()];
        apply_public_fallback_trackers(&mut tbd, false, true, OutboundPolicy::default());
        assert_eq!(tbd.len(), 1);

        let mut test_perm = vec!["http://127.0.0.1:9999/announce".to_string()];
        apply_public_fallback_trackers(&mut test_perm, false, false, OutboundPolicy::PERMISSIVE);
        assert_eq!(test_perm.len(), 1);
    }

    #[tokio::test]
    async fn schedule_tick_prioritizes_fastest_wire_and_reclaims_stalled_critical_blocks() {
        let t = Torrent {
            info_hash: [4u8; 20],
            info_hash_hex: "04".repeat(20),
            name: "sched.bin".into(),
            piece_length: 256 * 1024,
            pieces: vec![[0u8; 20]],
            total_length: 256 * 1024,
            files: vec![MetainfoFile {
                name: "sched.bin".into(),
                path: "sched.bin".into(),
                length: 256 * 1024,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            EngineSettings::default(),
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
            0,
            TrackerClient::build_http_client(),
        );
        engine.select(0, 0, 10);
        engine.critical_pieces.write().insert(0);

        let (tx_slow, mut rx_slow) = mpsc::channel(64);
        let (tx_fast, mut rx_fast) = mpsc::channel(64);
        let stale = Instant::now() - Duration::from_millis(CRITICAL_STALL_TIMEOUT_MS + 200);
        {
            let mut wires = engine.wires.write();
            let mut slow = WireSession::new(1, "127.0.0.1:6881".parse().unwrap(), 1, tx_slow);
            slow.peer_choking = false;
            slow.peer_pieces.set(0, true);
            slow.download_speed = 0;
            slow.last_rx_at = stale;
            slow.pending_requests.insert(
                (0, 0),
                super::super::wire_session::PendingBlockRequest {
                    real_piece: 0,
                    real_offset: 0,
                    length: BLOCK_SIZE as u32,
                    v_idx: 0,
                    block_idx: 0,
                    requested_at: stale,
                },
            );
            wires.insert(1, slow);

            let mut fast = WireSession::new(2, "127.0.0.2:6881".parse().unwrap(), 1, tx_fast);
            fast.peer_choking = false;
            fast.peer_pieces.set(0, true);
            fast.download_speed = 6_000_000;
            wires.insert(2, fast);
        }
        {
            let mut reservations = engine.reservations.write();
            reservations[0].resize(16, None);
            reservations[0][0] = Some(1);
        }

        engine.schedule_tick();

        // Stalled critical block 0 should have been cancelled on wire 1 and assigned to fastest wire 2.
        let mut saw_cancel = false;
        while let Ok(cmd) = rx_slow.try_recv() {
            if matches!(cmd, WireCommand::Cancel { index: 0, begin: 0, .. }) {
                saw_cancel = true;
            }
        }
        assert!(saw_cancel, "slow stalled wire should receive Cancel for critical block 0");

        let mut fast_got_block0 = false;
        while let Ok(cmd) = rx_fast.try_recv() {
            if matches!(cmd, WireCommand::Request { index: 0, begin: 0, .. }) {
                fast_got_block0 = true;
            }
        }
        assert!(fast_got_block0, "fastest wire should immediately reclaim critical block 0");
        engine.destroy().await;
    }

    #[tokio::test]
    async fn reopen_heals_evicted_flushed_pieces_and_resumes_scheduling() {
        let piece_len = 512 * 1024usize;
        let t = Torrent {
            info_hash: [5u8; 20],
            info_hash_hex: "05".repeat(20),
            name: "reopen.bin".into(),
            piece_length: piece_len,
            pieces: vec![[0u8; 20], [1u8; 20]],
            total_length: (piece_len * 2) as u64,
            files: vec![MetainfoFile {
                name: "reopen.bin".into(),
                path: "reopen.bin".into(),
                length: (piece_len * 2) as u64,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let mut settings = EngineSettings::default();
        settings.cache_size = 0; // RAM-only mode
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            settings,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
            0,
            TrackerClient::build_http_client(),
        );

        // Simulate piece 0 previously flushed & evicted from CircularStorage before closing,
        // while the swarm was later paused on idle.
        engine.pieces.write()[0].mark_complete();
        engine.pause();

        let (tx, mut rx) = mpsc::channel(64);
        {
            let mut w = WireSession::new(1, "127.0.0.1:6881".parse().unwrap(), 2, tx);
            w.am_interested = true;
            w.peer_choking = false;
            w.peer_pieces.set(0, true);
            w.peer_pieces.set(1, true);
            engine.wires.write().insert(1, w);
        }

        // Re-opening stream & resuming swarm must heal piece 0's flushed flag and request block 0 immediately.
        let _stream = engine.create_read_stream(0, 0, (piece_len * 2 - 1) as u64).unwrap();
        engine.resume();
        engine.schedule_tick();

        let mut requested_piece0 = false;
        while let Ok(cmd) = rx.try_recv() {
            if matches!(cmd, WireCommand::Request { index: 0, begin: 0, .. }) {
                requested_piece0 = true;
            }
        }
        assert!(
            requested_piece0,
            "re-opened stream must clear orphaned flushed state and request piece 0"
        );
        engine.destroy().await;
    }

    #[tokio::test]
    async fn apply_resume_clears_pieces_missing_disk_backing_and_stream_heals_far_pieces() {
        let piece_len = 512 * 1024usize;
        let dir = tempfile::tempdir().unwrap();
        let hash_hex = "06".repeat(20);
        let cache_dir = dir.path().join(&hash_hex);
        std::fs::create_dir_all(&cache_dir).unwrap();
        // Write a bitfield claiming pieces 0..=5 are complete even though no data file `0` exists on disk.
        let bits = bitvec![u8, Msb0; 1; 6];
        std::fs::write(cache_dir.join("bitfield"), bits.as_raw_slice()).unwrap();

        let t = Torrent {
            info_hash: [6u8; 20],
            info_hash_hex: hash_hex,
            name: "resume_missing.bin".into(),
            piece_length: piece_len,
            pieces: vec![[0u8; 20]; 6],
            total_length: (piece_len * 6) as u64,
            files: vec![MetainfoFile {
                name: "resume_missing.bin".into(),
                path: "resume_missing.bin".into(),
                length: (piece_len * 6) as u64,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let mut settings = EngineSettings::default();
        settings.cache_root = dir.path().to_string_lossy().into_owned();
        settings.cache_size = 512 * 1024 * 1024;
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            settings,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
            0,
            TrackerClient::build_http_client(),
        );

        assert_eq!(engine.verified.read().count_ones(), 0);
        assert!(engine.pieces.read().iter().all(|p| !p.flushed));

        // Simulate a stranded piece at v=5 (beyond the +4 critical window) and confirm
        // LocklessFileStream heals it lazily on read attempt instead of hanging.
        engine.pieces.write()[5].mark_complete();
        let mut stream = engine
            .create_read_stream(0, (piece_len * 5) as u64, (piece_len * 6 - 1) as u64)
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(25), stream.next_chunk()).await;
        assert!(!engine.pieces.read()[5].flushed);
        drop(stream);
        engine.destroy().await;
    }

    #[tokio::test]
    async fn peer_replenish_prunes_choked_and_stalled_even_when_pool_is_empty() {
        let t = Torrent {
            info_hash: [7u8; 20],
            info_hash_hex: "07".repeat(20),
            name: "empty_pool.bin".into(),
            piece_length: 512 * 1024,
            pieces: vec![[0u8; 20]],
            total_length: 512 * 1024,
            files: vec![MetainfoFile {
                name: "empty_pool.bin".into(),
                path: "empty_pool.bin".into(),
                length: 512 * 1024,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let (engine, _) = SwarmEngine::new_with_torrent(
            t,
            EngineSettings::default(),
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
            0,
            TrackerClient::build_http_client(),
        );
        let stale = Instant::now() - Duration::from_secs(20);
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);
        {
            let mut wires = engine.wires.write();
            let mut w1 = WireSession::new(1, "8.8.8.1:6881".parse().unwrap(), 1, tx1);
            w1.am_interested = true;
            w1.peer_choking = true;
            w1.choked_at = Some(stale);
            wires.insert(1, w1);

            let mut w2 = WireSession::new(2, "8.8.8.2:6881".parse().unwrap(), 1, tx2);
            w2.am_interested = true;
            w2.peer_choking = false;
            w2.download_speed = 0;
            w2.last_rx_at = stale;
            wires.insert(2, w2);
        }

        // With no peer_pool candidates, choked/stalled peers must still be pruned.
        engine.peer_replenish_tick();
        assert!(engine.wires.read().is_empty());
        engine.destroy().await;
    }
}
