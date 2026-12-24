use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use futures_util::Stream;
use librqbit_utp::UtpSocketUdp;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, OnceCell};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio_stream::wrappers::ReceiverStream;

use crate::database::sqlite::connection::DbManager;
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;
use crate::torrent::session::TorrentStreamSession;
use crate::torrent::settings::{save_engine_settings, EngineSettings, UpdateEngineSettingsDto};
use crate::torrent::store::TorrentStreamStore;
use crate::torrent::swarm::cache;
use crate::torrent::swarm::engine::SwarmEngine;
use crate::torrent::swarm::identity::ClientIdentity;
use crate::torrent::swarm::metainfo::{normalize_info_hash, Torrent, TorrentInput, DEFAULT_TRACKERS};
use crate::torrent::swarm::tracker::TrackerClient;

type SwarmMap = Arc<RwLock<HashMap<String, Arc<SwarmEngine>>>>;
type StreamCountMap = Arc<RwLock<HashMap<String, usize>>>;
type TimerMap = Arc<RwLock<HashMap<String, JoinHandle<()>>>>;

struct PeerListenerState {
    peer_port: u16,
    utp_socket: Option<Arc<UtpSocketUdp>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Clone)]
struct SwarmLifecycle {
    swarms: SwarmMap,
    active_info_hash: Arc<RwLock<Option<String>>>,
    active_streams: StreamCountMap,
    inactive_timers: TimerMap,
    settings: Arc<RwLock<EngineSettings>>,
    disk_budget: Arc<cache::DiskCacheBudget>,
}

impl SwarmLifecycle {
    fn on_stream_start(&self, info_hash: &str) {
        {
            let mut streams = self.active_streams.write();
            let count = streams.entry(info_hash.to_string()).or_insert(0);
            *count += 1;
        }

        if let Some(handle) = self.inactive_timers.write().remove(info_hash) {
            handle.abort();
        }

        if let Some(swarm) = self.swarms.read().get(info_hash).cloned() {
            swarm.resume();
            let cache_dir = swarm
                .storage
                .read()
                .as_ref()
                .and_then(|s| s.cache_dir().map(|p| p.to_path_buf()));
            if let Some(dir) = cache_dir {
                cache::touch(&dir);
            }
        }

        let mut active = self.active_info_hash.write();
        if let Some(ref prev) = *active {
            if prev != info_hash {
                if let Some(prev_swarm) = self.swarms.read().get(prev).cloned() {
                    prev_swarm.pause();
                }
            }
        }
        *active = Some(info_hash.to_string());
    }

    fn on_stream_end(&self, info_hash: &str) {
        let remaining = {
            let mut streams = self.active_streams.write();
            if let Some(count) = streams.get_mut(info_hash) {
                *count = count.saturating_sub(1);
                *count
            } else {
                0
            }
        };

        if remaining > 0 {
            return;
        }

        let swarms = Arc::clone(&self.swarms);
        let active_streams = Arc::clone(&self.active_streams);
        let inactive_timers = Arc::clone(&self.inactive_timers);
        let idle = Duration::from_secs(self.settings.read().engine_idle_timeout_secs.max(1));
        let ih = info_hash.to_string();

        let handle = tokio::spawn(async move {
            sleep(Duration::from_secs(30)).await;
            if active_streams.read().get(&ih).copied().unwrap_or(0) != 0 {
                return;
            }
            if let Some(swarm) = swarms.read().get(&ih).cloned() {
                swarm.pause();
            }

            sleep(idle).await;

            let removed = {
                let mut streams = active_streams.write();
                if streams.get(&ih).copied().unwrap_or(0) != 0 {
                    None
                } else {
                    streams.remove(&ih);
                    swarms.write().remove(&ih)
                }
            };
            inactive_timers.write().remove(&ih);
            if let Some(swarm) = removed {
                swarm.destroy().await;
            }
        });

        if let Some(old) = self.inactive_timers.write().insert(info_hash.to_string(), handle) {
            old.abort();
        }
    }

    /// Destroys loaded swarms with zero active HTTP stream readers so settings updates
    /// and cache clears apply immediately once playback stops.
    async fn destroy_idle_swarms(&self) {
        let (removed, timers) = {
            let mut streams = self.active_streams.write();
            let mut swarms = self.swarms.write();
            let idle_keys: Vec<String> = swarms
                .keys()
                .filter(|ih| streams.get(*ih).copied().unwrap_or(0) == 0)
                .cloned()
                .collect();
            if idle_keys.is_empty() {
                return;
            }
            let mut removed = Vec::with_capacity(idle_keys.len());
            for ih in &idle_keys {
                streams.remove(ih);
                if let Some(swarm) = swarms.remove(ih) {
                    removed.push(swarm);
                }
            }
            let mut timer_map = self.inactive_timers.write();
            let timers: Vec<JoinHandle<()>> = idle_keys
                .iter()
                .filter_map(|ih| timer_map.remove(ih))
                .collect();
            let mut active = self.active_info_hash.write();
            if active.as_ref().is_some_and(|ih| idle_keys.contains(ih)) {
                *active = None;
            }
            (removed, timers)
        };

        for t in timers {
            t.abort();
        }
        for swarm in removed {
            swarm.destroy().await;
        }
    }
}

struct TrackedTorrentStream {
    inner: ReceiverStream<std::result::Result<Bytes, std::io::Error>>,
    store: Arc<TorrentStreamStore>,
    lifecycle: SwarmLifecycle,
    info_hash: String,
    file_idx: u64,
}

impl TrackedTorrentStream {
    fn new_without_lifecycle_start(
        rx: mpsc::Receiver<std::result::Result<Bytes, std::io::Error>>,
        store: Arc<TorrentStreamStore>,
        lifecycle: SwarmLifecycle,
        info_hash: String,
        file_idx: u64,
    ) -> Self {
        Self {
            inner: ReceiverStream::new(rx),
            store,
            lifecycle,
            info_hash,
            file_idx,
        }
    }
}

impl Stream for TrackedTorrentStream {
    type Item = std::result::Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl Drop for TrackedTorrentStream {
    fn drop(&mut self) {
        self.store.on_stream_end(&self.info_hash, self.file_idx);
        self.lifecycle.on_stream_end(&self.info_hash);
    }
}

/// Real-time swarm and streaming statistics for a torrent item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentStats {
    pub info_hash: String,
    pub file_idx: u64,
    /// Swarm state: "idle" | "connecting" | "buffering" | "streaming" | "paused" | "seeding"
    pub status: String,
    /// Number of active connected peers in the swarm.
    pub peers: usize,
    /// Inbound download speed in bytes/sec.
    pub download_speed_bps: u64,
    /// Outbound upload speed in bytes/sec.
    pub upload_speed_bps: u64,
    /// Total bytes downloaded so far.
    pub downloaded_bytes: u64,
    /// Total file size (or torrent total when file_idx omitted) in bytes if metadata is resolved.
    pub total_bytes: Option<u64>,
    /// Buffer/verified progress percentage (0.0 to 100.0).
    pub progress_percent: f64,
}

/// On-demand BitTorrent streaming engine backed by the ported `torrentera` swarm runtime.
#[derive(Clone)]
pub struct TorrentEngine {
    store: Arc<TorrentStreamStore>,
    lifecycle: SwarmLifecycle,
    identity: ClientIdentity,
    outbound: OutboundPolicy,
    http_client: reqwest::Client,
    listener: Arc<OnceCell<PeerListenerState>>,
    dht: Arc<OnceCell<Option<librqbit_dht::Dht>>>,
    load_lock: Arc<Mutex<()>>,
    db: Option<DbManager>,
}

async fn ensure_dht_node(
    cell: &OnceCell<Option<librqbit_dht::Dht>>,
    peer_id: [u8; 20],
    allow_private: bool,
) -> Option<librqbit_dht::Dht> {
    if allow_private {
        return None;
    }
    cell.get_or_init(|| async move {
        let persistence = librqbit_dht::DhtPersistenceConfig {
            dump_interval: Some(Duration::from_secs(30)),
            config_filename: None,
        };
        match librqbit_dht::PersistentDht::create(persistence, None, false, None, None, None).await
        {
            Ok(d) => Some(d),
            Err(persist_err) => {
                tracing::debug!(
                    "[Torrent] Persistent DHT init failed ({persist_err}); falling back to ephemeral DHT"
                );
                let cfg = librqbit_dht::DhtConfig {
                    peer_id: Some(librqbit_dht::Id20::new(peer_id)),
                    ..Default::default()
                };
                match librqbit_dht::DhtBuilder::with_config(cfg).await {
                    Ok(d) => Some(d),
                    Err(e) => {
                        tracing::warn!("[Torrent] Failed to start Mainline DHT node: {e}");
                        None
                    }
                }
            }
        }
    })
    .await
    .clone()
}

impl TorrentEngine {
    /// Ephemeral constructor for isolated unit tests and harnesses.
    pub fn new(store: Arc<TorrentStreamStore>) -> Self {
        Self::new_with_runtime(
            store,
            EngineSettings {
                cache_root: String::new(),
                cache_size: 0,
                ..EngineSettings::default()
            },
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
        )
    }

    /// Production constructor wired with Core's SQLite-backed identity, `EngineSettings`, and `OutboundPolicy`.
    pub fn new_with_runtime(
        store: Arc<TorrentStreamStore>,
        settings: EngineSettings,
        identity: ClientIdentity,
        outbound: OutboundPolicy,
    ) -> Self {
        let disk_budget = Arc::new(cache::DiskCacheBudget::new(0));
        if settings.cache_size > 0 && !settings.cache_root.is_empty() {
            let root = PathBuf::from(&settings.cache_root);
            let target = settings.cache_size;
            let budget = Arc::clone(&disk_budget);
            let boot_trim = move || {
                let report = cache::enforce_boot(&root, target);
                budget.set_bytes(report.after);
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(boot_trim);
            } else {
                boot_trim();
            }
        }

        let dht = Arc::new(OnceCell::new());
        if !outbound.allow_private {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let dht_warm = Arc::clone(&dht);
                let peer_id = identity.peer_id;
                handle.spawn(async move {
                    let _ = ensure_dht_node(&dht_warm, peer_id, false).await;
                });
            }
        }

        Self {
            store,
            lifecycle: SwarmLifecycle {
                swarms: Arc::new(RwLock::new(HashMap::new())),
                active_info_hash: Arc::new(RwLock::new(None)),
                active_streams: Arc::new(RwLock::new(HashMap::new())),
                inactive_timers: Arc::new(RwLock::new(HashMap::new())),
                settings: Arc::new(RwLock::new(settings)),
                disk_budget,
            },
            identity,
            outbound,
            http_client: TrackerClient::build_http_client(),
            listener: Arc::new(OnceCell::new()),
            dht,
            load_lock: Arc::new(Mutex::new(())),
            db: None,
        }
    }

    async fn ensure_dht(&self) -> Option<librqbit_dht::Dht> {
        ensure_dht_node(&self.dht, self.identity.peer_id, self.outbound.allow_private).await
    }

    pub fn with_db(mut self, db: DbManager) -> Self {
        self.db = Some(db);
        self
    }

    pub fn peer_id_str(&self) -> &str {
        &self.identity.peer_id_str
    }

    pub fn settings_snapshot(&self) -> EngineSettings {
        self.lifecycle.settings.read().clone()
    }

    pub fn update_settings(&self, next: EngineSettings) {
        *self.lifecycle.settings.write() = next;
    }

    /// Validates, atomically applies, and persists `EngineSettings` overrides.
    pub async fn patch_settings(&self, patch: UpdateEngineSettingsDto) -> Result<EngineSettings> {
        let next = self.lifecycle.settings.read().apply_patch(patch)?;
        if let Some(ref db) = self.db {
            let db_clone = db.clone();
            let to_save = next.clone();
            tokio::task::spawn_blocking(move || save_engine_settings(&db_clone, &to_save))
                .await
                .map_err(|e| AppError::Database(format!("Join error: {e}")))??;
        }
        self.update_settings(next.clone());
        self.lifecycle.destroy_idle_swarms().await;
        if next.cache_size > 0
            && !next.cache_root.is_empty()
            && self.lifecycle.disk_budget.current_bytes() > next.cache_size
        {
            let root = PathBuf::from(&next.cache_root);
            let target = next.cache_size;
            let active: HashSet<String> = self.lifecycle.swarms.read().keys().cloned().collect();
            let budget = Arc::clone(&self.lifecycle.disk_budget);
            tokio::task::spawn_blocking(move || {
                let report = cache::enforce(&root, target, &active, None);
                budget.set_bytes(report.after);
            });
        }
        Ok(next)
    }

    pub fn peer_port_if_bound(&self) -> Option<u16> {
        self.listener.get().map(|l| l.peer_port)
    }

    /// Binds TCP + uTP peer listeners lazily when the first swarm starts.
    async fn ensure_listener(&self) -> Result<(u16, Option<Arc<UtpSocketUdp>>)> {
        let swarms = Arc::clone(&self.lifecycle.swarms);
        let active_info_hash = Arc::clone(&self.lifecycle.active_info_hash);
        let use_utp = self.lifecycle.settings.read().bt_use_utp;
        let allow_private = self.outbound.allow_private;
        let port_map_http = self.http_client.clone();

        let state = self
            .listener
            .get_or_try_init(|| async move {
                let mut bt_listener_opt = None;
                let mut peer_port = 0u16;
                for port in 6881..=6889 {
                    if let Ok(l) = TcpListener::bind(("0.0.0.0", port)).await {
                        peer_port = port;
                        bt_listener_opt = Some(l);
                        break;
                    }
                }
                let bt_listener = match bt_listener_opt {
                    Some(l) => l,
                    None => {
                        let l = TcpListener::bind(("0.0.0.0", 0)).await?;
                        peer_port = l.local_addr()?.port();
                        l
                    }
                };

                let utp_socket = if use_utp {
                    let bind_addr = SocketAddr::from(([0, 0, 0, 0], peer_port));
                    match UtpSocketUdp::new_udp(bind_addr).await {
                        Ok(sock) => Some(sock),
                        Err(e) => {
                            tracing::warn!(
                                "[Torrent] Failed to bind uTP listener on port {}: {e:#}; using TCP only",
                                peer_port
                            );
                            None
                        }
                    }
                } else {
                    None
                };

                let mut tasks = Vec::new();

                let swarms_tcp = Arc::clone(&swarms);
                let active_tcp = Arc::clone(&active_info_hash);
                tasks.push(tokio::spawn(async move {
                    while let Ok((stream, addr)) = bt_listener.accept().await {
                        if let Some(target) = pick_target_swarm(&swarms_tcp, &active_tcp) {
                            target.handle_incoming_peer(stream, addr);
                        }
                    }
                }));

                if let Some(ref sock) = utp_socket {
                    let sock_accept = Arc::clone(sock);
                    let swarms_utp = Arc::clone(&swarms);
                    let active_utp = Arc::clone(&active_info_hash);
                    tasks.push(tokio::spawn(async move {
                        loop {
                            match sock_accept.accept().await {
                                Ok(stream) => {
                                    let addr = stream.remote_addr();
                                    if let Some(target) = pick_target_swarm(&swarms_utp, &active_utp) {
                                        target.handle_incoming_peer(stream, addr);
                                    }
                                }
                                Err(_) => sleep(Duration::from_millis(50)).await,
                            }
                        }
                    }));
                }

                if !allow_private && peer_port > 0 {
                    tasks.push(tokio::spawn(super::port_map::run_port_mapping_loop(
                        port_map_http,
                        peer_port,
                    )));
                }

                Ok::<_, std::io::Error>(PeerListenerState {
                    peer_port,
                    utp_socket,
                    tasks: Mutex::new(tasks),
                })
            })
            .await?;

        Ok((state.peer_port, state.utp_socket.clone()))
    }

    async fn spawn_swarm_from_input(&self, input: TorrentInput) -> Result<Arc<SwarmEngine>> {
        let clean_hash = match &input {
            TorrentInput::TorrentFile(t) => t.info_hash_hex.to_lowercase(),
            TorrentInput::MagnetOrHash { info_hash_hex, .. } => info_hash_hex.to_lowercase(),
        };

        let _guard = self.load_lock.lock().await;

        if let Some(existing) = self.lifecycle.swarms.read().get(&clean_hash).cloned() {
            if let TorrentInput::MagnetOrHash { trackers, .. } = &input {
                merge_swarm_trackers(&existing, trackers);
            }
            if let Some(timer) = self.lifecycle.inactive_timers.write().remove(&clean_hash) {
                timer.abort();
            }
            existing.resume();
            return Ok(existing);
        }

        let current_settings = self.lifecycle.settings.read().clone();
        if current_settings.cache_size > 0 && !current_settings.cache_root.is_empty() {
            // Reclaim zero-reader idle swarms immediately on torrent switch so `cache::enforce`
            // does not keep old folders protected behind `active` for 150s on low-storage devices.
            self.lifecycle.destroy_idle_swarms().await;
            let root = PathBuf::from(&current_settings.cache_root);
            let target = current_settings.cache_size;
            let budget = Arc::clone(&self.lifecycle.disk_budget);
            let protect = clean_hash.clone();
            let active: HashSet<String> = self.lifecycle.swarms.read().keys().cloned().collect();
            tokio::task::spawn_blocking(move || {
                let report = cache::enforce(&root, target, &active, Some(&protect));
                budget.set_bytes(report.after);
            });
        }

        let (peer_port, utp_socket) = self.ensure_listener().await?;

        let (swarm, event_rx) = SwarmEngine::new_with_input(
            input,
            current_settings,
            self.identity.clone(),
            self.outbound,
            peer_port,
            self.http_client.clone(),
        );
        swarm.attach_disk_budget(
            Arc::clone(&self.lifecycle.disk_budget),
            Arc::clone(&self.lifecycle.swarms),
        );
        *swarm.utp_socket.write() = utp_socket;
        swarm.spawn_loops(event_rx);
        if swarm.is_public_swarm() {
            if let Some(dht) = self.ensure_dht().await {
                swarm.start_dht_lookup(dht);
            }
        }

        {
            let mut active = self.lifecycle.active_info_hash.write();
            if let Some(ref prev) = *active {
                if prev != &clean_hash {
                    if let Some(prev_swarm) = self.lifecycle.swarms.read().get(prev).cloned() {
                        prev_swarm.pause();
                    }
                }
            }
            *active = Some(clean_hash.clone());
        }

        self.lifecycle
            .swarms
            .write()
            .insert(clean_hash.clone(), Arc::clone(&swarm));
        self.lifecycle
            .active_streams
            .write()
            .entry(clean_hash)
            .or_insert(0);

        Ok(swarm)
    }

    async fn get_or_load_swarm(
        &self,
        clean_hash: &str,
        trackers: &[String],
    ) -> Result<Arc<SwarmEngine>> {
        if let Some(existing) = self.lifecycle.swarms.read().get(clean_hash).cloned() {
            merge_swarm_trackers(&existing, trackers);
            if let Some(timer) = self.lifecycle.inactive_timers.write().remove(clean_hash) {
                timer.abort();
            }
            existing.resume();
            return Ok(existing);
        }

        let (info_hash, info_hash_hex) = normalize_info_hash(clean_hash).ok_or_else(|| {
            AppError::Validation(format!(
                "Invalid info_hash '{}': must be a 40-char SHA-1 hex or 32-char Base32 hash",
                clean_hash
            ))
        })?;

        let resolved_trackers = if trackers.is_empty() {
            DEFAULT_TRACKERS.iter().map(|s| s.to_string()).collect()
        } else {
            trackers.to_vec()
        };

        self.spawn_swarm_from_input(TorrentInput::MagnetOrHash {
            info_hash,
            info_hash_hex,
            name: None,
            trackers: resolved_trackers,
        })
        .await
    }

    /// Loads a parsed `.torrent` directly into the swarm pool (internal/test hook).
    pub async fn load_torrent_for_test(&self, torrent: Torrent) -> Result<Arc<SwarmEngine>> {
        self.spawn_swarm_from_input(TorrentInput::TorrentFile(torrent)).await
    }

    /// Gracefully stops all active swarms and listener tasks on Core shutdown.
    pub async fn shutdown(&self) {
        let timers: Vec<JoinHandle<()>> = self
            .lifecycle
            .inactive_timers
            .write()
            .drain()
            .map(|(_, h)| h)
            .collect();
        for t in timers {
            t.abort();
        }

        let swarms: Vec<Arc<SwarmEngine>> = self
            .lifecycle
            .swarms
            .write()
            .drain()
            .map(|(_, s)| s)
            .collect();
        self.lifecycle.active_streams.write().clear();
        *self.lifecycle.active_info_hash.write() = None;

        for swarm in swarms {
            swarm.destroy().await;
        }

        if let Some(listener) = self.listener.get() {
            let mut tasks = listener.tasks.lock().await;
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        if let Some(Some(dht)) = self.dht.get() {
            dht.cancellation_token().cancel();
        }

        let current_settings = self.lifecycle.settings.read().clone();
        if current_settings.cache_size > 0 && !current_settings.cache_root.is_empty() {
            // Reclaim zero-reader idle swarms immediately on torrent switch so `cache::enforce`
            // does not keep old folders protected behind `active` for 150s on low-storage devices.
            self.lifecycle.destroy_idle_swarms().await;
            let root = PathBuf::from(&current_settings.cache_root);
            let target = current_settings.cache_size;
            let budget = Arc::clone(&self.lifecycle.disk_budget);
            let _ = tokio::task::spawn_blocking(move || {
                let report = cache::enforce(&root, target, &HashSet::new(), None);
                budget.set_bytes(report.after);
            })
            .await;
        }
    }

    /// Remove all inactive cached torrent directories on disk.
    pub async fn clear_disk_cache(&self) -> cache::CacheReport {
        self.lifecycle.destroy_idle_swarms().await;
        let root_str = self.lifecycle.settings.read().cache_root.clone();
        if root_str.is_empty() {
            return cache::CacheReport::default();
        }
        let root = PathBuf::from(root_str);
        let active: HashSet<String> = self.lifecycle.swarms.read().keys().cloned().collect();
        let report = tokio::task::spawn_blocking(move || cache::clear_inactive(&root, &active))
            .await
            .unwrap_or_default();
        self.lifecycle.disk_budget.set_bytes(report.after);
        report
    }

    /// Retrieve live swarm stats for a given `info_hash` and optional `file_idx`.
    pub async fn get_stats(&self, info_hash: &str, file_idx: Option<u64>) -> Result<TorrentStats> {
        let clean_hash = normalize_info_hash(info_hash)
            .map(|(_, hex)| hex)
            .unwrap_or_else(|| info_hash.trim().to_lowercase());

        if let Some(swarm) = self.lifecycle.swarms.read().get(&clean_hash).cloned() {
            let peers = swarm.wires.read().len();
            let download_speed_bps = swarm.speedometer.write().speed() as u64;
            let upload_speed_bps = swarm.upload_speedometer.write().speed() as u64;
            let downloaded_bytes = swarm.downloaded_bytes.load(Ordering::Relaxed);
            let is_paused = swarm.is_paused.load(Ordering::Relaxed);
            let is_ready = swarm.is_ready();

            let (resolved_file_idx, total_bytes, progress_percent, verified_all) = {
                let verified = swarm.verified.read();
                let total_pieces = verified.len();
                let done_pieces = verified.count_ones();
                let verified_all = total_pieces > 0 && done_pieces == total_pieces;

                let mapper_guard = swarm.mapper.read();
                let tor = swarm.torrent.read();
                let active_file_idx = file_idx.or_else(|| {
                    if let (Some(ref t), Some(ref m)) = (&*tor, &*mapper_guard) {
                        let sels = swarm.selections.read();
                        if let Some(sel) = sels
                            .iter()
                            .filter(|s| s.priority > 0)
                            .max_by_key(|s| s.priority)
                        {
                            let sel_byte =
                                (sel.from as u64).saturating_mul(m.virtual_piece_len as u64);
                            if let Some(idx) = t.files.iter().position(|f| {
                                f.length > 0
                                    && sel_byte >= f.offset
                                    && sel_byte < f.offset.saturating_add(f.length)
                            }) {
                                return Some(idx as u64);
                            }
                        }
                    }
                    self.store.latest_file_idx_for_hash(&clean_hash)
                });

                let (span_start, total_bytes) = match (&*tor, active_file_idx) {
                    (Some(t), Some(idx)) => match t.files.get(idx as usize) {
                        Some(f) => (f.offset, Some(f.length)),
                        None => (0, Some(t.total_length)),
                    },
                    (Some(t), None) => (0, Some(t.total_length)),
                    (None, _) => (0, None),
                };

                let pct = match (total_bytes, &*mapper_guard) {
                    (Some(span_len), Some(m))
                        if span_len > 0 && m.real_piece_len > 0 && m.num_real_pieces > 0 =>
                    {
                        let span_end = span_start.saturating_add(span_len);
                        let real_len = m.real_piece_len as u64;
                        let first_r = (span_start / real_len) as usize;
                        let last_r = ((span_end - 1) / real_len) as usize;
                        let last_r = last_r.min(m.num_real_pieces.saturating_sub(1));
                        let pieces = swarm.pieces.read();
                        let v_len = m.virtual_piece_len as u64;
                        let mut done_bytes = 0u64;

                        for r in first_r..=last_r {
                            let r_start = (r as u64).saturating_mul(real_len);
                            let r_end = r_start.saturating_add(m.real_piece_len_at(r) as u64);
                            let o_start = span_start.max(r_start);
                            let o_end = span_end.min(r_end);
                            if o_end <= o_start {
                                continue;
                            }
                            if verified.get(r).as_deref().copied().unwrap_or(false) {
                                done_bytes = done_bytes.saturating_add(o_end - o_start);
                            } else {
                                for v in m.real_to_virtual_range(r) {
                                    let v_start = (v as u64).saturating_mul(v_len);
                                    let v_end =
                                        v_start.saturating_add(m.virtual_piece_len_at(v) as u64);
                                    let vo_start = o_start.max(v_start);
                                    let vo_end = o_end.min(v_end);
                                    if vo_end <= vo_start {
                                        continue;
                                    }
                                    let vo_len = vo_end - vo_start;
                                    if let Some(p) = pieces.get(v) {
                                        if p.flushed {
                                            done_bytes = done_bytes.saturating_add(vo_len);
                                        } else if p.stored_bytes > 0 {
                                            done_bytes = done_bytes
                                                .saturating_add((p.stored_bytes as u64).min(vo_len));
                                        }
                                    }
                                }
                            }
                        }

                        ((done_bytes.min(span_len) as f64 / span_len as f64) * 100.0).min(100.0)
                    }
                    _ if total_pieces > 0 => {
                        ((done_pieces as f64 / total_pieces as f64) * 100.0).min(100.0)
                    }
                    _ => match total_bytes.filter(|&b| b > 0) {
                        Some(total) => ((downloaded_bytes as f64 / total as f64) * 100.0).min(100.0),
                        None => 0.0,
                    },
                };
                (active_file_idx.unwrap_or(0), total_bytes, pct, verified_all)
            };

            let active_count = self
                .lifecycle
                .active_streams
                .read()
                .get(&clean_hash)
                .copied()
                .unwrap_or(0);

            let status = if is_paused {
                "paused"
            } else if verified_all && active_count == 0 {
                "seeding"
            } else if is_ready && (active_count > 0 || download_speed_bps > 0) {
                "streaming"
            } else if is_ready {
                "buffering"
            } else {
                "connecting"
            };

            return Ok(TorrentStats {
                info_hash: clean_hash,
                file_idx: resolved_file_idx,
                status: status.to_string(),
                peers,
                download_speed_bps,
                upload_speed_bps,
                downloaded_bytes,
                total_bytes,
                progress_percent,
            });
        }

        let resolved_idle_file = file_idx
            .or_else(|| self.store.latest_file_idx_for_hash(&clean_hash))
            .unwrap_or(0);

        Ok(TorrentStats {
            info_hash: clean_hash,
            file_idx: resolved_idle_file,
            status: "idle".to_string(),
            peers: 0,
            download_speed_bps: 0,
            upload_speed_bps: 0,
            downloaded_bytes: 0,
            total_bytes: None,
            progress_percent: 0.0,
        })
    }

    /// Streams a resolved torrent file over HTTP with RFC-compliant `Range` (`206`) support.
    pub async fn stream_file(
        &self,
        info_hash: &str,
        file_idx: u64,
        headers: &HeaderMap,
        session: Option<&TorrentStreamSession>,
    ) -> Result<Response> {
        let trimmed = info_hash.trim().to_lowercase();

        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::Validation(
                "BitTorrent v2 (64-char SHA-256) info hashes are not supported yet; provide a 40-char v1 or hybrid SHA-1 info_hash".to_string(),
            ));
        }

        let (_, clean_hash) = normalize_info_hash(&trimmed).ok_or_else(|| {
            AppError::Validation(format!(
                "Invalid info_hash '{}': must be 40 hex characters (SHA-1) or 32 Base32 characters",
                trimmed
            ))
        })?;

        let _ = self.store.touch_session(&clean_hash, file_idx).await;

        let trackers = session.map(|s| s.trackers.clone()).unwrap_or_default();
        let swarm = self.get_or_load_swarm(&clean_hash, &trackers).await?;

        // Claim the lifecycle stream slot before `wait_ready` so an expiring idle timer
        // cannot pause or destroy the swarm while reopening or resolving metadata.
        struct PreStreamGuard {
            lifecycle: SwarmLifecycle,
            info_hash: String,
            armed: bool,
        }
        impl Drop for PreStreamGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.lifecycle.on_stream_end(&self.info_hash);
                }
            }
        }
        self.lifecycle.on_stream_start(&clean_hash);
        let mut pre_guard = PreStreamGuard {
            lifecycle: self.lifecycle.clone(),
            info_hash: clean_hash.clone(),
            armed: true,
        };

        if let Err(e) = swarm.wait_ready(Duration::from_secs(30)).await {
            return Err(AppError::Internal(format!(
                "Failed to resolve torrent metadata for {}: {}",
                clean_hash, e
            )));
        }

        let file = {
            let tor_guard = swarm.torrent.read();
            let tor = tor_guard.as_ref().ok_or_else(|| {
                AppError::Internal("Torrent metadata unavailable after readiness".to_string())
            })?;
            tor.files
                .get(file_idx as usize)
                .cloned()
                .ok_or_else(|| {
                    AppError::NotFound(format!(
                        "File index {} not found in torrent {}",
                        file_idx, clean_hash
                    ))
                })?
        };

        let total_size = file.length;
        if total_size == 0 {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime_for_filename(&file.name))
                .header(header::CONTENT_LENGTH, 0)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                .body(Body::empty())
                .unwrap());
        }

        let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
        let (start, end, status, is_range) = match range_header {
            Some(range_str) => match parse_byte_range(range_str, total_size) {
                Some((s, e)) => (s, e, StatusCode::PARTIAL_CONTENT, true),
                None => {
                    return Ok(Response::builder()
                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                        .header(header::CONTENT_RANGE, format!("bytes */{}", total_size))
                        .header(header::CONTENT_LENGTH, 0)
                        .body(Body::empty())
                        .unwrap());
                }
            },
            None => (0, total_size - 1, StatusCode::OK, false),
        };

        let mut read_stream = swarm
            .create_read_stream(file_idx as usize, start, end)
            .map_err(|e| AppError::Internal(format!("Failed to initialize read stream: {e}")))?;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => break,
                    res = read_stream.next_chunk() => match res {
                        Ok(Some(chunk)) => {
                            if tx.send(Ok::<_, std::io::Error>(chunk)).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        });

        let content_len = end - start + 1;
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, mime_for_filename(&file.name))
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CACHE_CONTROL, "max-age=0, no-cache")
            .header(header::CONTENT_LENGTH, content_len.to_string())
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Range, Accept-Encoding, Origin, Content-Type",
            )
            .header(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                "Content-Range, Content-Length, Accept-Ranges",
            );

        if is_range {
            builder = builder.header(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", start, end, total_size),
            );
        }

        self.store.on_stream_start(&clean_hash, file_idx);
        pre_guard.armed = false;
        let tracked = TrackedTorrentStream::new_without_lifecycle_start(
            rx,
            self.store.clone(),
            self.lifecycle.clone(),
            clean_hash,
            file_idx,
        );
        Ok(builder.body(Body::from_stream(tracked)).unwrap())
    }
}

fn pick_target_swarm(
    swarms: &SwarmMap,
    active_info_hash: &Arc<RwLock<Option<String>>>,
) -> Option<Arc<SwarmEngine>> {
    let guard = swarms.read();
    if let Some(ref ih) = *active_info_hash.read() {
        if let Some(s) = guard.get(ih) {
            return Some(Arc::clone(s));
        }
    }
    guard.values().next().cloned()
}

fn merge_swarm_trackers(swarm: &SwarmEngine, extra: &[String]) {
    if extra.is_empty() {
        return;
    }
    let mut list = swarm.announce.write();
    for tr in extra {
        let trimmed = tr.trim();
        if !trimmed.is_empty() && !list.iter().any(|u| u == trimmed) {
            list.push(trimmed.to_string());
        }
    }
}

fn mime_for_filename(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".mkv") {
        "video/x-matroska"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".avi") {
        "video/x-msvideo"
    } else if lower.ends_with(".mov") {
        "video/quicktime"
    } else if lower.ends_with(".ts") {
        "video/mp2t"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".flac") {
        "audio/flac"
    } else if lower.ends_with(".aac") {
        "audio/aac"
    } else if lower.ends_with(".ogg") {
        "audio/ogg"
    } else {
        "application/octet-stream"
    }
}

fn parse_byte_range(range_header: &str, total_size: u64) -> Option<(u64, u64)> {
    let range_val = range_header.strip_prefix("bytes=")?;
    let (start_str, end_str) = range_val.split_once('-')?;

    let (start, end) = if start_str.is_empty() {
        let suffix_len: u64 = end_str.trim().parse().ok()?;
        if suffix_len == 0 {
            return None;
        }
        (total_size.saturating_sub(suffix_len), total_size - 1)
    } else {
        let s: u64 = start_str.trim().parse().ok()?;
        let e: u64 = if end_str.trim().is_empty() {
            total_size - 1
        } else {
            end_str.trim().parse().ok()?
        };
        (s, e)
    };

    if start > end || start >= total_size {
        return None;
    }

    Some((start, end.min(total_size - 1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::swarm::metainfo::{FileInfo, TorrentInfo, TorrentMetaRaw};

    #[tokio::test]
    async fn patch_settings_destroys_idle_swarms_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(TorrentStreamStore::new());
        let mut initial = EngineSettings::default();
        initial.cache_root = dir.path().to_string_lossy().into_owned();
        initial.cache_size = 512 * 1024 * 1024;

        let engine = TorrentEngine::new_with_runtime(
            store,
            initial,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
        );

        let meta_raw = TorrentMetaRaw {
            announce: None,
            announce_list: None,
            info: TorrentInfo {
                name: "idle_test.mp4".to_string(),
                piece_length: 512 * 1024,
                pieces: serde_bytes::ByteBuf::from(vec![0u8; 20]),
                length: Some(512 * 1024),
                files: None::<Vec<FileInfo>>,
                private: None,
            },
        };
        let torrent = Torrent::from_bytes(&serde_bencode::to_bytes(&meta_raw).unwrap()).unwrap();
        let ih = torrent.info_hash_hex.clone();

        let first = engine.load_torrent_for_test(torrent.clone()).await.unwrap();
        assert_eq!(first.settings.cache_size, 512 * 1024 * 1024);
        assert!(engine.lifecycle.swarms.read().contains_key(&ih));

        // Simulate closed player (`active_streams == 0`): patching settings must evict immediately
        let next = engine
            .patch_settings(UpdateEngineSettingsDto {
                cache_size: Some(0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(next.cache_size, 0);
        assert!(!engine.lifecycle.swarms.read().contains_key(&ih));

        let reloaded = engine.load_torrent_for_test(torrent).await.unwrap();
        assert_eq!(reloaded.settings.cache_size, 0);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn stats_progress_percent_scopes_to_target_file_and_active_session() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(TorrentStreamStore::new());
        let mut settings = EngineSettings::default();
        settings.cache_root = dir.path().to_string_lossy().into_owned();
        settings.cache_size = 512 * 1024 * 1024;

        let engine = TorrentEngine::new_with_runtime(
            store.clone(),
            settings,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
        );

        let piece_len = 512 * 1024usize;
        let meta_raw = TorrentMetaRaw {
            announce: None,
            announce_list: None,
            info: TorrentInfo {
                name: "season_pack".to_string(),
                piece_length: piece_len,
                pieces: serde_bytes::ByteBuf::from(vec![0u8; 4 * 20]),
                length: None,
                files: Some(vec![
                    FileInfo {
                        length: (piece_len * 2) as u64,
                        path: vec!["ep1.mkv".to_string()],
                    },
                    FileInfo {
                        length: (piece_len * 2) as u64,
                        path: vec!["ep2.mkv".to_string()],
                    },
                ]),
                private: None,
            },
        };
        let torrent = Torrent::from_bytes(&serde_bencode::to_bytes(&meta_raw).unwrap()).unwrap();
        let ih = torrent.info_hash_hex.clone();

        let swarm = engine.load_torrent_for_test(torrent).await.unwrap();
        {
            let mut verified = swarm.verified.write();
            verified.set(0, true);
            verified.set(1, true);
        }

        let ep1 = engine.get_stats(&ih, Some(0)).await.unwrap();
        assert_eq!(ep1.file_idx, 0);
        assert_eq!(ep1.total_bytes, Some((piece_len * 2) as u64));
        assert!((ep1.progress_percent - 100.0).abs() < 0.01);

        let ep2 = engine.get_stats(&ih, Some(1)).await.unwrap();
        assert_eq!(ep2.file_idx, 1);
        assert!((ep2.progress_percent - 0.0).abs() < 0.01);

        // WebSocket stats pass `file_idx = None`: must scope to latest accessed file session.
        store
            .register_session(TorrentStreamSession {
                info_hash: ih.clone(),
                file_idx: 0,
                title: Some("ep1.mkv".to_string()),
                addon_name: "test".to_string(),
                trackers: vec![],
                created_at: 1,
                last_accessed_at: 10,
            })
            .await
            .unwrap();
        let ws_ep1 = engine.get_stats(&ih, None).await.unwrap();
        assert_eq!(ws_ep1.file_idx, 0);
        assert!((ws_ep1.progress_percent - 100.0).abs() < 0.01);

        engine.shutdown().await;
    }
}
