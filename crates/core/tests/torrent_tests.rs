//! The torrent engine's surface.
//!
//! Real loopback BitTorrent swarm streaming (tracker announce, TCP wire handshake,
//! BEP 9 ut_metadata exchange, SHA-1 clustered piece verification, sparse disk
//! cache LRU stamps) and HTTP Range / capability token enforcement.

mod common;

use axum::routing::get;
use axum::{body::to_bytes, Router};
use bitvec::prelude::*;
use common::prelude::*;
use delulu_core::torrent::settings::load_or_create_peer_id;
use delulu_core::torrent::swarm::identity::ClientIdentity;
use delulu_core::torrent::swarm::metainfo::{FileInfo, Torrent, TorrentInfo, TorrentMetaRaw};
use delulu_core::torrent::{EngineSettings, TorrentEngine, TorrentStreamSession, TorrentStreamStore};
use sha1::{Digest, Sha1};
use std::net::Ipv4Addr;

struct LoopbackSeederFixture {
    _seeder_dir: tempfile::TempDir,
    info_hash_hex: String,
    payload: Vec<u8>,
    tracker_url: String,
    seeder: Arc<TorrentEngine>,
    tracker_handle: tokio::task::JoinHandle<()>,
}

impl LoopbackSeederFixture {
    async fn start() -> Self {
        let seeder_dir = tempfile::tempdir().expect("seeder temp dir");
        let piece_len = 512 * 1024usize;
        let payload_len = 1_200_000usize;
        let mut payload = vec![0u8; payload_len];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8;
        }

        let mut pieces_bytes = Vec::new();
        for chunk in payload.chunks(piece_len) {
            let mut h = Sha1::new();
            h.update(chunk);
            pieces_bytes.extend_from_slice(&h.finalize());
        }
        let num_real = payload.chunks(piece_len).len();

        let meta_raw = TorrentMetaRaw {
            announce: Some("http://127.0.0.1:0/announce".to_string()),
            announce_list: None,
            info: TorrentInfo {
                name: "loopback_fixture.mp4".to_string(),
                piece_length: piece_len,
                pieces: serde_bytes::ByteBuf::from(pieces_bytes),
                length: Some(payload_len as u64),
                files: None::<Vec<FileInfo>>,
                private: None,
            },
        };
        let bencoded = serde_bencode::to_bytes(&meta_raw).expect("bencode fixture");
        let mut torrent = Torrent::from_bytes(&bencoded).expect("parse fixture torrent");
        let info_hash_hex = torrent.info_hash_hex.clone();

        // Populate pre-verified seeder disk cache + bitfield so apply_resume marks all pieces ready.
        let torrent_dir = seeder_dir.path().join(&info_hash_hex);
        std::fs::create_dir_all(&torrent_dir).expect("create seeder torrent dir");
        std::fs::write(torrent_dir.join("0"), &payload).expect("write payload file");
        let bits = bitvec![u8, Msb0; 1; num_real];
        std::fs::write(torrent_dir.join("bitfield"), bits.as_raw_slice()).expect("write bitfield");

        let seeder_store = Arc::new(TorrentStreamStore::new());
        let seeder_settings = EngineSettings {
            cache_root: seeder_dir.path().to_string_lossy().into_owned(),
            cache_size: 64 * 1024 * 1024,
            bt_use_utp: false,
            ..EngineSettings::default()
        };
        let seeder = Arc::new(TorrentEngine::new_with_runtime(
            seeder_store,
            seeder_settings,
            ClientIdentity::generate(None),
            OutboundPolicy::PERMISSIVE,
        ));

        // Load once to bind the peer listener port, then keep it serving on loopback.
        torrent.announce.clear();
        seeder
            .load_torrent_for_test(torrent)
            .await
            .expect("load seeder torrent");
        let seeder_port = seeder.peer_port_if_bound().expect("seeder peer port bound");

        // Minimal local compact HTTP tracker advertising 127.0.0.1:<seeder_port>.
        let mut compact = Vec::with_capacity(6);
        compact.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        compact.extend_from_slice(&seeder_port.to_be_bytes());
        let mut body = b"d8:intervali60e5:peers6:".to_vec();
        body.extend_from_slice(&compact);
        body.push(b'e');

        let tracker_app = Router::new().route(
            "/announce",
            get(move || {
                let resp_bytes = body.clone();
                async move { resp_bytes }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tracker");
        let tracker_addr = listener.local_addr().unwrap();
        let tracker_url = format!("http://{}/announce", tracker_addr);
        let tracker_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, tracker_app).await;
        });

        Self {
            _seeder_dir: seeder_dir,
            info_hash_hex,
            payload,
            tracker_url,
            seeder,
            tracker_handle,
        }
    }

    async fn shutdown(self) {
        self.tracker_handle.abort();
        self.seeder.shutdown().await;
    }
}

#[tokio::test]
async fn test_on_demand_torrent_streaming_pipeline() {
    let fixture = LoopbackSeederFixture::start().await;
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let db_path = temp_dir.path().join("test_torrent.db");
    let db = DbManager::new(&db_path).expect("db init");

    let dl_cache = temp_dir.path().join("torrent_cache");
    let peer_identity = load_or_create_peer_id(&db).expect("sqlite peer id");
    let dl_settings = EngineSettings {
        cache_root: dl_cache.to_string_lossy().into_owned(),
        cache_size: 64 * 1024 * 1024,
        bt_use_utp: false,
        ..EngineSettings::default()
    };

    let storage = FileStorageManager::new(temp_dir.path()).expect("storage init");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let catalog = Arc::new(RwLock::new(AddonCatalogStore::default()));
    let vault = Arc::new(ApiKeyVault::new([0x33; 32]).expect("vault init"));
    let cache = delulu_core::orchestrator::MediaCacheManager::new(db.clone());
    let proxy_store = Arc::new(delulu_core::proxy::StreamProxyStore::new());
    let torrent_store = Arc::new(TorrentStreamStore::new());
    let torrent_engine = Arc::new(TorrentEngine::new_with_runtime(
        torrent_store.clone(),
        dl_settings,
        peer_identity,
        OutboundPolicy::PERMISSIVE,
    ));
    let orchestrator = Arc::new(delulu_core::orchestrator::AddonOrchestrator::new(
        addon_repo.clone(),
        vault.clone(),
        storage.clone(),
        OutboundPolicy::PERMISSIVE,
        cache,
        proxy_store.clone(),
        torrent_store.clone(),
    ));

    let state = AppState {
        account_repo: Arc::new(delulu_core::database::SqliteAccountRepository::new(db.clone())),
        addon_repo: addon_repo.clone(),
        profile_repo: Arc::new(SqliteProfileRepository::new(db.clone(), vault.clone())),
        session_store: Arc::new(InMemoryProfileSessionStore::new(vault.clone())),
        continue_watching_repo: Arc::new(SqliteContinueWatchingRepository::new(db.clone())),
        watchlist_repo: Arc::new(SqliteWatchlistRepository::new(db.clone())),
        favorites_repo: Arc::new(SqliteFavoritesRepository::new(db.clone())),
        watched_repo: Arc::new(SqliteWatchedRepository::new(db.clone())),
        meta_repo: Arc::new(delulu_core::database::SqliteMetaRepository::new(db.clone())),
        storage,
        catalog,
        vault,
        pin_guard: Arc::new(delulu_core::security::PinGuard::new()),
        orchestrator,
        proxy_store: proxy_store.clone(),
        torrent_store: torrent_store.clone(),
        torrent_engine: torrent_engine.clone(),
        realtime_hub: Arc::new(delulu_core::server::RealtimeHub::new()),
        config: Arc::new(delulu_core::config::Config::for_tests()),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };

    let router = build_client_router(state);

    let addon_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Http, "org.delulu.torrentio", None),
        addon_id: "org.delulu.torrentio".to_string(),
        addon_type: AddonType::Http,
        name: "Torrentio".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_direct_stream_capability: false,
        has_torrent_capability: true,
        has_meta_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["torrent".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };

    let hash_v1 = fixture.info_hash_hex.clone();
    let torrent_raw = dad_local_core::StreamItem {
        item_type: dad_local_core::DadStreamType::Torrent,
        title: "Loopback Fixture 1080p.mp4".to_string(),
        stream_url: None,
        info_hash: Some(hash_v1.clone()),
        file_idx: Some(0),
        seeders: Some(150),
        trackers: Some(vec![fixture.tracker_url.clone()]),
        resolution: Some("1080p".to_string()),
        media_format: Some("mp4".to_string()),
        codec: Some("x264".to_string()),
        hdr_format: None,
        audio_format: Some("AAC".to_string()),
        audio_languages: vec!["en".to_string()],
        size_gb: Some(1.0),
        needs_proxy: None,
        headers: None,
        subtitles: None,
    };

    let ui_item = delulu_core::orchestrator::StreamAggregator::transform_to_ui_item(
        &addon_record,
        torrent_raw,
        0,
        &delulu_core::config::ServerEndpoint::default(),
        &proxy_store,
        &torrent_store,
    )
    .await;

    assert_eq!(ui_item.addon_name, "Torrentio");
    assert_eq!(
        ui_item.stream_type,
        delulu_core::orchestrator::StreamKind::Torrent
    );
    let playback_url = ui_item
        .playback_url
        .expect("torrent playback_url must be generated");
    assert!(playback_url.contains(&format!("/api/v1/stream/torrent/{}/0", hash_v1)));

    let session_opt = torrent_store
        .get_session(&hash_v1, 0)
        .await
        .expect("query session");
    assert!(session_opt.is_some());

    // 4a. Unauthenticated -> 401
    let unauth_req = Request::builder()
        .uri(format!("/api/v1/stream/torrent/{}/0", hash_v1))
        .method("GET")
        .header("range", "bytes=0-1023")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(unauth_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 4b. Forged token -> 403
    let forged_req = Request::builder()
        .uri(format!(
            "/api/v1/stream/torrent/{}/0?token=invalid_forged_token",
            hash_v1
        ))
        .method("GET")
        .header("range", "bytes=0-1023")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(forged_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 4c. Real peer-to-peer streaming via playback_url
    let req = Request::builder()
        .uri(&playback_url)
        .method("GET")
        .header("range", "bytes=0-1023")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        format!("bytes 0-1023/{}", fixture.payload.len()).as_str()
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );
    let body_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body_bytes[..], &fixture.payload[0..1024]);
    assert_eq!(torrent_store.active_readers(&hash_v1, 0), 0);

    // 5. Seek mid-file via alias route /stream/{info_hash}/0?token=...
    let query_token = playback_url.split("token=").nth(1).unwrap();
    let req_alias = Request::builder()
        .uri(format!("/stream/{}/0?token={}", hash_v1, query_token))
        .method("GET")
        .header("range", "bytes=600000-602047")
        .body(Body::empty())
        .unwrap();
    let resp_alias = router.clone().oneshot(req_alias).await.unwrap();
    assert_eq!(resp_alias.status(), StatusCode::PARTIAL_CONTENT);
    let alias_bytes = to_bytes(resp_alias.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&alias_bytes[..], &fixture.payload[600_000..602_048]);

    // 6. Stats endpoint & capability-vs-stats token isolation
    let unauth_stats = Request::builder()
        .uri(format!("/api/v1/stream/torrent/{}/stats", hash_v1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(unauth_stats).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let stats_token = torrent_store.mint_stats_token(&hash_v1);
    let req_stats = Request::builder()
        .uri(format!(
            "/api/v1/stream/torrent/{}/stats?token={}",
            hash_v1, stats_token
        ))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp_stats = router.clone().oneshot(req_stats).await.unwrap();
    assert_eq!(resp_stats.status(), StatusCode::OK);
    let stats_val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_stats.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(stats_val["info_hash"], hash_v1);
    assert!(stats_val["peers"].as_u64().unwrap() >= 1);
    assert!(stats_val["downloaded_bytes"].as_u64().unwrap() > 0);
    assert_eq!(stats_val["total_bytes"].as_u64(), Some(fixture.payload.len() as u64));

    let capability_token = torrent_store.mint_capability_token(&hash_v1, 0);
    let req_cap_to_stats = Request::builder()
        .uri(format!(
            "/api/v1/stream/torrent/{}/stats?token={}",
            hash_v1, capability_token
        ))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router
            .clone()
            .oneshot(req_cap_to_stats)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let rebooted_store = TorrentStreamStore::new();
    assert!(!rebooted_store.verify_capability_token(&hash_v1, 0, &capability_token));

    // 7. Invalid & v2 64-char info_hash rejection
    for bad_hash in ["not-a-valid-hash".to_string(), "f".repeat(64)] {
        let tok = torrent_store.mint_capability_token(&bad_hash, 0);
        let req_bad = Request::builder()
            .uri(format!("/api/v1/stream/torrent/{}/0?token={}", bad_hash, tok))
            .method("GET")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(req_bad).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    // 8. Shutdown persists bitfield & LRU marker on disk
    torrent_engine.shutdown().await;
    fixture.shutdown().await;
    assert!(dl_cache.join(&hash_v1).join(".last_access").exists());
}

#[tokio::test]
async fn test_torrent_engine_http_range_handling() {
    use axum::http::{header, HeaderMap, StatusCode};

    let fixture = LoopbackSeederFixture::start().await;
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let dl_settings = EngineSettings {
        cache_root: temp_dir.path().to_string_lossy().into_owned(),
        cache_size: 64 * 1024 * 1024,
        bt_use_utp: false,
        ..EngineSettings::default()
    };

    let torrent_store = Arc::new(TorrentStreamStore::new());
    let torrent_engine = TorrentEngine::new_with_runtime(
        torrent_store.clone(),
        dl_settings,
        ClientIdentity::generate(None),
        OutboundPolicy::PERMISSIVE,
    );

    let hash = fixture.info_hash_hex.clone();
    let session = TorrentStreamSession {
        info_hash: hash.clone(),
        file_idx: 0,
        title: Some("test.mp4".to_string()),
        addon_name: "test".to_string(),
        trackers: vec![fixture.tracker_url.clone()],
        created_at: 100,
        last_accessed_at: 100,
    };
    torrent_store.register_session(session.clone()).await.unwrap();

    // 1. Standard range bytes=0-1023
    let mut h1 = HeaderMap::new();
    h1.insert(header::RANGE, "bytes=0-1023".parse().unwrap());
    let resp1 = torrent_engine
        .stream_file(&hash, 0, &h1, Some(&session))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp1.headers().get(header::CONTENT_LENGTH).unwrap(), "1024");
    assert_eq!(
        resp1.headers().get(header::CONTENT_RANGE).unwrap(),
        format!("bytes 0-1023/{}", fixture.payload.len()).as_str()
    );
    let b1 = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&b1[..], &fixture.payload[0..1024]);

    // 2. Suffix range bytes=-500
    let mut h2 = HeaderMap::new();
    h2.insert(header::RANGE, "bytes=-500".parse().unwrap());
    let resp2 = torrent_engine
        .stream_file(&hash, 0, &h2, Some(&session))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp2.headers().get(header::CONTENT_LENGTH).unwrap(), "500");
    let total = fixture.payload.len();
    assert_eq!(
        resp2.headers().get(header::CONTENT_RANGE).unwrap(),
        format!("bytes {}-{}/{}", total - 500, total - 1, total).as_str()
    );
    let b2 = to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&b2[..], &fixture.payload[total - 500..total]);

    // 3. Inverted range -> 416
    let mut h3 = HeaderMap::new();
    h3.insert(header::RANGE, "bytes=500-100".parse().unwrap());
    let resp3 = torrent_engine
        .stream_file(&hash, 0, &h3, Some(&session))
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp3.headers().get(header::CONTENT_RANGE).unwrap(),
        format!("bytes */{}", total).as_str()
    );

    // 4. Out-of-bounds range -> 416
    let mut h4 = HeaderMap::new();
    h4.insert(header::RANGE, "bytes=200000000-300000000".parse().unwrap());
    let resp4 = torrent_engine
        .stream_file(&hash, 0, &h4, Some(&session))
        .await
        .unwrap();
    assert_eq!(resp4.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // 5. Full stream without Range header -> 200 OK with exact full payload
    let h5 = HeaderMap::new();
    let resp5 = torrent_engine
        .stream_file(&hash, 0, &h5, Some(&session))
        .await
        .unwrap();
    assert_eq!(resp5.status(), StatusCode::OK);
    assert_eq!(
        resp5.headers().get(header::CONTENT_LENGTH).unwrap(),
        total.to_string().as_str()
    );
    let b5 = to_bytes(resp5.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&b5[..], &fixture.payload[..]);

    torrent_engine.shutdown().await;
    fixture.shutdown().await;
}
