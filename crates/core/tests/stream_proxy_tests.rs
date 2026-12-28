//! The stream proxy.
//!
//! HLS playlist rewriting, per-session header forwarding, and URL signing - forged or
//! tampered segment signatures must never reach an upstream.
//!
//! Its upstreams are loopback servers the test starts itself, so it runs under the
//! fixture's loopback-reaching policy. The assertions that something must *not* be
//! reached live in `transport_guard_tests.rs`, which narrows the policy itself.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_stream_proxy_flow_and_hls_rewriting() {
    use std::collections::BTreeMap;

    // 1. Boot mock upstream CDN requiring specific Referer and custom auth headers
    let cdn_app = axum::Router::new()
        .route(
            "/video.mp4",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                let referer = headers
                    .get("referer")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let custom_auth = headers
                    .get("x-custom-auth")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                if referer != "https://secret.cdn.origin/" || custom_auth != "super-auth-123" {
                    return (StatusCode::FORBIDDEN, "Forbidden by CDN").into_response();
                }

                if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok()) {
                    if range == "bytes=0-15" {
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", "bytes 0-15/100"),
                                ("content-length", "16"),
                                ("content-type", "video/mp4"),
                            ],
                            "0123456789abcdef",
                        )
                            .into_response();
                    }
                }

                (
                    StatusCode::OK,
                    [("content-length", "16"), ("content-type", "video/mp4")],
                    "0123456789abcdef",
                )
                    .into_response()
            }),
        )
        .route(
            "/master.m3u8",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                let referer = headers
                    .get("referer")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                if referer != "https://secret.cdn.origin/" {
                    return (StatusCode::FORBIDDEN, "Forbidden playlist").into_response();
                }

                (
                    StatusCode::OK,
                    [("content-type", "application/vnd.apple.mpegurl")],
                    "#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST",
                )
                    .into_response()
            }),
        )
        .route(
            "/seg0.ts",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                let referer = headers
                    .get("referer")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                if referer != "https://secret.cdn.origin/" {
                    return (StatusCode::FORBIDDEN, "Forbidden segment").into_response();
                }

                (
                    StatusCode::OK,
                    [("content-type", "video/MP2T")],
                    "SEGMENT_TS_BYTES",
                )
                    .into_response()
            }),
        );

    let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind cdn listener");
    let cdn_port = cdn_listener.local_addr().unwrap().port();
    let cdn_base_url = format!("http://127.0.0.1:{}", cdn_port);

    tokio::spawn(async move {
        let _ = axum::serve(cdn_listener, cdn_app).await;
    });

    // 2. Initialize Delulu Core
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let temp_dir = tempfile::tempdir().expect("temp storage dir");
    let storage = FileStorageManager::new(temp_dir.path()).expect("storage init");

    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let catalog = Arc::new(RwLock::new(AddonCatalogStore::default()));
    let vault = Arc::new(ApiKeyVault::new([0x33; 32]).expect("vault init"));
    let cache = delulu_core::orchestrator::MediaCacheManager::new(db.clone());
    let proxy_store = Arc::new(delulu_core::proxy::StreamProxyStore::new());
    let torrent_store = Arc::new(delulu_core::torrent::TorrentStreamStore::new());
    let torrent_engine = Arc::new(delulu_core::torrent::TorrentEngine::new(
        torrent_store.clone(),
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
        torrent_engine,
        realtime_hub: Arc::new(delulu_core::server::RealtimeHub::new()),
        config: Arc::new(delulu_core::config::Config::for_tests()),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };

    let router = build_client_router(state);

    let addon_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            "org.delulu.proxystream",
            Some("https://example.com/manifest.json"),
        ),
        addon_id: "org.delulu.proxystream".to_string(),
        addon_type: AddonType::Http,
        name: "Proxy Stream Provider".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some("https://example.com".to_string()),
        installed_from: Some("https://example.com/manifest.json".to_string()),
        manifest_json: r#"{"id":"org.delulu.proxystream","capabilities":["stream"]}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["stream".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };

    // 3. Prepare StreamItem candidates that have needs_proxy: true
    let mut headers_map = BTreeMap::new();
    headers_map.insert(
        "Referer".to_string(),
        "https://secret.cdn.origin/".to_string(),
    );
    headers_map.insert("X-Custom-Auth".to_string(), "super-auth-123".to_string());

    let direct_stream = StreamItem {
        item_type: dad_local_core::DadStreamType::Direct,
        title: "1080p Proxied CDN".to_string(),
        stream_url: Some(format!("{}/video.mp4", cdn_base_url)),
        needs_proxy: Some(true),
        headers: Some(headers_map.clone()),
        media_format: Some("mp4".to_string()),
        audio_languages: vec!["eng".to_string()],
        ..Default::default()
    };

    let hls_stream = StreamItem {
        item_type: dad_local_core::DadStreamType::Direct,
        title: "HLS Adaptive Stream".to_string(),
        stream_url: Some(format!("{}/master.m3u8", cdn_base_url)),
        needs_proxy: Some(true),
        headers: Some(headers_map),
        media_format: Some("hls".to_string()),
        audio_languages: vec!["eng".to_string()],
        ..Default::default()
    };

    // Transform stream candidates: generates 64-char token, stores session in proxy_store, creates playback_url
    let mp4_ui = delulu_core::orchestrator::StreamAggregator::transform_to_ui_item(
        &addon_record,
        direct_stream,
        0,
        &delulu_core::config::ServerEndpoint::default(),
        &proxy_store,
        &torrent_store,
    )
    .await;

    let hls_ui = delulu_core::orchestrator::StreamAggregator::transform_to_ui_item(
        &addon_record,
        hls_stream,
        1,
        &delulu_core::config::ServerEndpoint::default(),
        &proxy_store,
        &torrent_store,
    )
    .await;

    // 4. Validate generated 64-char tokens and UI shelf items
    assert_eq!(mp4_ui.addon_name, "Proxy Stream Provider");
    assert_eq!(
        mp4_ui.stream_type,
        delulu_core::orchestrator::StreamKind::Direct
    );
    let mp4_url = mp4_ui.playback_url.expect("mp4 playback_url");
    assert!(mp4_url.contains("/api/v1/stream/proxy/"));

    let token = mp4_url
        .split("/api/v1/stream/proxy/")
        .nth(1)
        .expect("extract token");
    assert_eq!(
        token.len(),
        64,
        "Proxy token must be exactly 64 hex characters"
    );
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

    // Verify session exists in proxy store (both RAM and SQLite persistence)
    let session_opt = proxy_store.get_session(token).await.expect("get_session");
    assert!(
        session_opt.is_some(),
        "Session must be stored in proxy_store"
    );
    let session = session_opt.unwrap();
    assert_eq!(session.addon_id, "org.delulu.proxystream");
    assert_eq!(
        session.headers.get("Referer").unwrap(),
        "https://secret.cdn.origin/"
    );
    assert_eq!(
        session.headers.get("X-Custom-Auth").unwrap(),
        "super-auth-123"
    );

    // 5. Test Player playing the MP4 stream with Range request (206 Partial Content)
    let proxy_req = Request::builder()
        .uri(format!("/api/v1/stream/proxy/{}", token))
        .method("GET")
        .header("range", "bytes=0-15")
        .body(Body::empty())
        .unwrap();

    let proxy_resp = router.clone().oneshot(proxy_req).await.unwrap();
    assert_eq!(proxy_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        proxy_resp.headers().get("content-range").unwrap(),
        "bytes 0-15/100"
    );
    assert_eq!(
        proxy_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );

    let proxy_body = to_bytes(proxy_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&proxy_body[..], b"0123456789abcdef");

    // 6. Test HLS stream playlist rewriting & segment playback
    assert_eq!(hls_ui.addon_name, "Proxy Stream Provider");
    assert_eq!(
        hls_ui.stream_type,
        delulu_core::orchestrator::StreamKind::Direct
    );
    let hls_url = hls_ui.playback_url.expect("hls playback_url");
    assert!(hls_url.contains("/master.m3u8"));

    let hls_token = hls_url
        .split("/api/v1/stream/proxy/")
        .nth(1)
        .unwrap()
        .split("/master.m3u8")
        .next()
        .unwrap();
    assert_eq!(hls_token.len(), 64);

    let hls_req = Request::builder()
        .uri(format!("/api/v1/stream/proxy/{}/master.m3u8", hls_token))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let hls_resp = router.clone().oneshot(hls_req).await.unwrap();
    assert_eq!(hls_resp.status(), StatusCode::OK);
    assert_eq!(
        hls_resp.headers().get("content-type").unwrap(),
        "application/vnd.apple.mpegurl"
    );

    let hls_body_bytes = to_bytes(hls_resp.into_body(), usize::MAX).await.unwrap();
    let hls_body_str = String::from_utf8(hls_body_bytes.to_vec()).unwrap();
    assert!(hls_body_str.contains(&format!("/api/v1/stream/proxy/{}/seg/", hls_token)));

    // Extract rewritten segment path and request segment
    let seg_line = hls_body_str
        .lines()
        .find(|l| l.contains("/seg/"))
        .expect("rewritten segment line");

    let seg_req = Request::builder()
        .uri(seg_line)
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let seg_resp = router.clone().oneshot(seg_req).await.unwrap();
    assert_eq!(seg_resp.status(), StatusCode::OK);
    let seg_body = to_bytes(seg_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&seg_body[..], b"SEGMENT_TS_BYTES");

    // 7. Test 404 on non-existent token
    let invalid_req = Request::builder()
        .uri(
            "/api/v1/stream/proxy/0000000000000000000000000000000000000000000000000000000000000000",
        )
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let invalid_resp = router.clone().oneshot(invalid_req).await.unwrap();
    assert_eq!(invalid_resp.status(), StatusCode::NOT_FOUND);
    // The proxy fails in the same envelope as the rest of the API, so a client
    // can branch on the code rather than on prose.
    let invalid_body = to_bytes(invalid_resp.into_body(), usize::MAX).await.unwrap();
    let invalid_val: serde_json::Value = serde_json::from_slice(&invalid_body).unwrap();
    assert_eq!(invalid_val["ok"], json!(false));
    assert_eq!(invalid_val["error"]["code"], json!("stream_session_not_found"));
}

#[test]
fn test_phase1_gap_g_proxy_token_hmac_secret_isolation() {
    use delulu_core::server::internal::local_proxy::generate_proxy_token;
    use std::collections::BTreeMap;

    let secret_1 = [0x55u8; 32];
    let secret_2 = [0x66u8; 32];
    let headers = BTreeMap::new();

    let t1 = generate_proxy_token(
        &secret_1,
        "my.addon",
        "https://cdn.example.com/v.mp4",
        &headers,
    );
    let t2 = generate_proxy_token(
        &secret_2,
        "my.addon",
        "https://cdn.example.com/v.mp4",
        &headers,
    );
    let t1_repeat = generate_proxy_token(
        &secret_1,
        "my.addon",
        "https://cdn.example.com/v.mp4",
        &headers,
    );

    assert_eq!(t1.len(), 64);
    assert_eq!(t1, t1_repeat);
    assert_ne!(t1, t2);
}

#[tokio::test]
async fn test_proxy_rejects_forged_and_tampered_segment_signatures() {
    let config = delulu_core::config::Config::for_tests();

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state.clone());

    // Insert a valid session
    let now = chrono::Utc::now().timestamp();
    let session = delulu_core::proxy::StreamProxySession {
        token: "session_token_forged_test_1234567890abcdef1234567890abcdef123456".to_string(),
        addon_id: "org.delulu.test".to_string(),
        stream_url: "https://origin.cdn.com/stream.m3u8".to_string(),
        headers: std::collections::BTreeMap::new(),
        media_format: Some("hls".to_string()),
        created_at: now,
    };
    state
        .proxy_store
        .insert_session(session.clone())
        .await
        .unwrap();

    // 1. Missing signature in segment token -> 403 Forbidden
    let req = Request::builder()
        .uri(format!(
            "/api/v1/stream/proxy/{}/seg/dGVzdF91cmw",
            session.token
        ))
        .method("GET")
        .header("Host", "127.0.0.1:27650")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Tampered signature -> 403 Forbidden
    let valid_signed = delulu_core::proxy::sign_segment_url(
        state.proxy_store.secret(),
        &session.token,
        "https://origin.cdn.com/seg0.ts",
    );
    let tampered = format!("{}bad", valid_signed);
    let req = Request::builder()
        .uri(format!(
            "/api/v1/stream/proxy/{}/seg/{}",
            session.token, tampered
        ))
        .method("GET")
        .header("Host", "127.0.0.1:27650")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ── Over a real socket ──────────────────────────────────────────────────────
//
// The tests above assemble a state and drive the router directly. This one boots
// a real core talking to a real HTTP upstream, so the playlist rewriting, the
// signed URLs and the per-session header forwarding are exercised as a client
// would exercise them.

#[tokio::test]
async fn test_over_http_hls_is_rewritten_and_session_headers_are_forwarded() {
    use axum::http::HeaderMap;
    use axum::routing::get;
    use axum::Router;

    // The core refuses outbound connections to loopback unless told otherwise,
    // and this upstream is a loopback server on purpose. `boot_core` uses the
    // real `net` layer, so the switch has to be on before it serves.

    let received_auth = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let collector = received_auth.clone();

    // An upstream that speaks HLS: a master playlist, a child playlist and a
    // segment, all with relative links for the proxy to rewrite.
    let upstream = Router::new()
        .route(
            "/master.m3u8",
            get(move |headers: HeaderMap| {
                let collector = collector.clone();
                async move {
                    if let Some(value) = headers.get("x-session-auth") {
                        collector
                            .lock()
                            .await
                            .push(value.to_str().unwrap().to_string());
                    }
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1280000\nchild.m3u8\n",
                    )
                }
            }),
        )
        .route(
            "/child.m3u8",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "application/vnd.apple.mpegurl")],
                    "#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXTINF:9.0,\nsegment0.ts\n#EXT-X-ENDLIST\n",
                )
            }),
        )
        .route(
            "/segment0.ts",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "video/MP2T")],
                    "TS_PACKET_CONTENT_BINARY_DATA",
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let (_temp, config) = test_config();
    let (srv_listener, srv_addr) = config.bind_listener().await.unwrap();
    let core_base_url = format!("http://{srv_addr}");
    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, app).await;
    });
    let client = http_client();

    // A proxy session pointing at the upstream, carrying one header the core is
    // supposed to pass through.
    let session_token = "hls_session_token_0123456789abcdef0123456789abcdef0123456789ab";
    let now = chrono::Utc::now().timestamp();
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("x-session-auth".to_string(), "secret_session_token_123".to_string());
    state
        .proxy_store
        .insert_session(delulu_core::proxy::StreamProxySession {
            token: session_token.to_string(),
            addon_id: "test_addon".to_string(),
            stream_url: format!("http://127.0.0.1:{upstream_port}/master.m3u8"),
            headers,
            media_format: Some("hls".to_string()),
            created_at: now,
        })
        .await
        .unwrap();

    // 1. The master playlist comes back rewritten: its child link points at the
    //    proxy, not at the upstream.
    let res = client
        .get(format!("{core_base_url}/api/v1/stream/proxy/{session_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let master = res.text().await.unwrap();
    assert!(
        master.contains("/api/v1/stream/proxy/"),
        "the master playlist must be rewritten with signed child URLs: {master}"
    );
    let child_path = master
        .lines()
        .find(|line| line.contains("/api/v1/stream/proxy/"))
        .expect("a child playlist line");

    // 2. Same for the child playlist's segments.
    let res = client
        .get(format!("{core_base_url}{child_path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let child = res.text().await.unwrap();
    assert!(
        child.contains("/seg/"),
        "the child playlist must be rewritten with signed segment URLs: {child}"
    );
    let segment_path = child
        .lines()
        .find(|line| line.contains("/seg/"))
        .expect("a segment line");

    // 3. And the signed segment is fetchable through the proxy.
    let res = client
        .get(format!("{core_base_url}{segment_path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.text().await.unwrap(),
        "TS_PACKET_CONTENT_BINARY_DATA"
    );

    // 4. The per-session header reached the upstream — which is the point of a
    //    proxy session, and also why session headers are keyed by host.
    let captured = received_auth.lock().await;
    assert!(
        captured.contains(&"secret_session_token_123".to_string()),
        "the upstream must receive the forwarded session header"
    );
}

#[tokio::test]
async fn test_drop_guard_tracks_active_readers_on_proxy_stream() {
    use axum::routing::get;
    use axum::Router;

    let upstream = Router::new().route(
        "/video.mp4",
        get(|| async { ([("content-type", "video/mp4")], "0123456789abcdef") }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let state = create_test_state_with_config(delulu_core::config::Config::for_tests());
    let router = build_client_router(state.clone());
    let token = "drop_guard_session_token_0123456789abcdef0123456789abcdef012345";
    state
        .proxy_store
        .insert_session(delulu_core::proxy::StreamProxySession {
            token: token.to_string(),
            addon_id: "test_addon".to_string(),
            stream_url: format!("http://127.0.0.1:{upstream_port}/video.mp4"),
            headers: std::collections::BTreeMap::new(),
            media_format: Some("mp4".to_string()),
            created_at: chrono::Utc::now().timestamp(),
        })
        .await
        .unwrap();

    assert_eq!(state.proxy_store.active_readers(token), 0);
    let req = Request::builder()
        .uri(format!("/api/v1/stream/proxy/{token}"))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        state.proxy_store.active_readers(token),
        1,
        "opening a proxy body must increment active_readers"
    );

    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"0123456789abcdef");
    assert_eq!(
        state.proxy_store.active_readers(token),
        0,
        "dropping/completing the proxy body must decrement active_readers"
    );
}

#[tokio::test]
async fn test_reboot_purges_cached_streams_and_invalidates_old_tokens() {
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let addon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addon_port = addon_listener.local_addr().unwrap().port();
    let addon_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = addon_hits.clone();
    let hash = "c12fe1c06bba254a9dc9f519b335380dc7420e26";
    let addon_srv = Router::new()
        .route(
            "/manifest.json",
            get(move || async move {
                axum::Json(json!({
                    "id": "org.test.reboot",
                    "name": "Reboot Addon",
                    "version": "1.0.0",
                    "type": "http",
                    "baseUrl": format!("http://127.0.0.1:{addon_port}"),
                    "capabilities": ["direct_stream", "torrent"]
                }))
            }),
        )
        .route(
            "/streams/movie/550",
            get(move || {
                let hits = hits_clone.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut headers = std::collections::BTreeMap::new();
                    headers.insert("Referer".to_string(), "https://cdn.example.com/".to_string());

                    let mut proxied = StreamItem::direct(
                        "Proxied 1080p",
                        "https://cdn.example.com/movie.mp4",
                    );
                    proxied.needs_proxy = Some(true);
                    proxied.headers = Some(headers);
                    proxied.media_format = Some("mp4".to_string());
                    proxied.audio_languages = vec!["en".to_string()];

                    let mut torrent = StreamItem::torrent("Torrent 1080p.mp4", hash, 0);
                    torrent.seeders = Some(25);
                    torrent.audio_languages = vec!["en".to_string()];

                    axum::Json(vec![proxied, torrent])
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(addon_listener, addon_srv).await;
    });

    let temp_dir = tempfile::tempdir().unwrap();
    let shared_path = temp_dir.path().to_path_buf();
    let client = http_client();

    // Boot 1: install addon, resolve streams, verify same-boot cache HIT & playback
    let core1 = boot_core(tempfile::tempdir().unwrap(), config_in(&shared_path)).await;
    let profile1 = provision_profile_session_over_http(&core1).await;
    let install_res = client
        .post(core1.url("/api/v1/addons/custom-install"))
        .header("Authorization", core1.bearer())
        .header("x-profile-token", &profile1)
        .json(&json!({ "manifest_url": format!("http://127.0.0.1:{addon_port}/manifest.json") }))
        .send()
        .await
        .unwrap();
    assert!(install_res.status().is_success(), "install status: {}", install_res.status());

    let sse1_bytes = client
        .get(core1.url("/api/v1/streams/movie/550"))
        .header("Authorization", core1.bearer())
        .header("x-profile-token", &profile1)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let (items1, done1) = sse_items_and_done(&parse_sse_events(&sse1_bytes), "stream");
    assert_eq!(items1.len(), 2, "expected 2 items on boot 1, done={done1}");
    assert_eq!(addon_hits.load(Ordering::SeqCst), 1);

    // Same-boot cache HIT must not re-query addon
    let sse1_cached_bytes = client
        .get(core1.url("/api/v1/streams/movie/550"))
        .header("Authorization", core1.bearer())
        .header("x-profile-token", &profile1)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let (items1_cached, _) = sse_items_and_done(&parse_sse_events(&sse1_cached_bytes), "stream");
    assert_eq!(items1_cached.len(), 2);
    assert_eq!(addon_hits.load(Ordering::SeqCst), 1);

    let old_proxy_url = items1[0]["playback_url"].as_str().unwrap().to_string();
    let old_torrent_url = items1[1]["playback_url"].as_str().unwrap().to_string();
    assert!(old_proxy_url.contains(&format!(":{}", core1.port)));
    assert!(old_torrent_url.contains(&format!(":{}", core1.port)));

    // Reboot into Core 2 on the same data directory (new ephemeral port + new secrets)
    let port1 = core1.port;
    drop(core1);
    let core2 = boot_core(tempfile::tempdir().unwrap(), config_in(&shared_path)).await;
    assert_ne!(core2.port, port1, "ephemeral boot should pick a fresh port");

    // Old proxy/torrent paths sent to Core 2 must fail (no cross-session tokens)
    let old_proxy_path = old_proxy_url.split(&format!(":{port1}")).nth(1).unwrap();
    let old_torrent_path = old_torrent_url.split(&format!(":{port1}")).nth(1).unwrap();
    let dead_proxy = client.get(core2.url(old_proxy_path)).send().await.unwrap();
    assert_eq!(dead_proxy.status(), StatusCode::NOT_FOUND);
    let dead_torrent = client.get(core2.url(old_torrent_path)).send().await.unwrap();
    assert_eq!(dead_torrent.status(), StatusCode::FORBIDDEN);

    // Resolving movie 550 after reboot misses old stream cache, queries addon again,
    // and produces fresh URLs with Core 2's new bound port.
    let profile2 = provision_profile_session_over_http(&core2).await;
    let sse2_bytes = client
        .get(core2.url("/api/v1/streams/movie/550"))
        .header("Authorization", core2.bearer())
        .header("x-profile-token", &profile2)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let (items2, _) = sse_items_and_done(&parse_sse_events(&sse2_bytes), "stream");
    assert_eq!(items2.len(), 2);
    assert_eq!(addon_hits.load(Ordering::SeqCst), 2);

    let new_proxy_url = items2[0]["playback_url"].as_str().unwrap();
    let new_torrent_url = items2[1]["playback_url"].as_str().unwrap();
    assert!(new_proxy_url.contains(&format!(":{}", core2.port)));
    assert!(new_torrent_url.contains(&format!(":{}", core2.port)));
    assert_ne!(
        new_proxy_url.split(&format!(":{}", core2.port)).nth(1).unwrap(),
        old_proxy_path,
        "rebooted core must mint a distinct per-boot proxy token"
    );
    assert_ne!(
        new_torrent_url.split(&format!(":{}", core2.port)).nth(1).unwrap(),
        old_torrent_path,
        "rebooted core must mint a distinct per-boot torrent token"
    );

    let fresh_torrent_stats_url = new_torrent_url.replace("?token=", "/stats?token=");
    let play_torrent = client.get(fresh_torrent_stats_url).send().await.unwrap();
    assert_eq!(play_torrent.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_proxy_rewrites_image_spoofed_extensionless_hls_and_normalizes_fmp4_mime() {
    use axum::routing::get;
    use axum::Router;

    let fmp4_header: &'static [u8] = b"\x00\x00\x00\x1cftypiso5\x00\x00\x02\x00iso5iso6mp41";
    let upstream = Router::new()
        .route(
            "/master.m3u8",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "application/vnd.apple.mpegurl")],
                    "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000000\n/hls/opaque_variant_id\n",
                )
            }),
        )
        .route(
            "/hls/opaque_variant_id",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "image/jpeg")],
                    concat!(
                        "#EXTM3U\n",
                        "#EXT-X-VERSION:7\n",
                        "#EXT-X-MAP:URI=\"/s/fake_image.jpg\",BYTERANGE=\"28@0\"\n",
                        "#EXTINF:4.0,\n",
                        "#EXT-X-BYTERANGE:16@28\n",
                        "/s/fake_image.jpg\n",
                        "#EXT-X-ENDLIST\n"
                    ),
                )
            }),
        )
        .route(
            "/s/fake_image.jpg",
            get(move |headers: axum::http::HeaderMap| async move {
                assert_eq!(
                    headers.get("range").and_then(|v| v.to_str().ok()),
                    Some("bytes=0-27")
                );
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        ("content-type", "image/jpeg"),
                        ("content-range", "bytes 0-27/1024"),
                        ("content-length", "28"),
                    ],
                    fmp4_header,
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let state = create_test_state_with_config(delulu_core::config::Config::for_tests());
    let router = build_client_router(state.clone());
    let token = "disguised_hls_tok_0123456789abcdef0123456789abcdef0123456789abcd";
    state
        .proxy_store
        .insert_session(delulu_core::proxy::StreamProxySession {
            token: token.to_string(),
            addon_id: "test_addon".to_string(),
            stream_url: format!("http://127.0.0.1:{upstream_port}/master.m3u8"),
            headers: std::collections::BTreeMap::new(),
            media_format: Some("hls".to_string()),
            created_at: chrono::Utc::now().timestamp(),
        })
        .await
        .unwrap();

    // 1. Fetch master -> get signed child URI pointing at extensionless `/hls/opaque_variant_id`.
    let master_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/stream/proxy/{token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(master_resp.status(), StatusCode::OK);
    let master_body = String::from_utf8(
        to_bytes(master_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let child_path = master_body
        .lines()
        .find(|l| l.contains("/seg/"))
        .expect("rewritten child path");

    // 2. Fetch extensionless `image/jpeg`-spoofed child playlist with MPV's `Range: bytes=0-` probe -> must rewrite & serve as mpegurl.
    let child_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(child_path)
                .header("range", "bytes=0-")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(child_resp.status(), StatusCode::OK);
    assert_eq!(
        child_resp.headers().get("content-type").unwrap(),
        "application/vnd.apple.mpegurl"
    );
    let child_body = String::from_utf8(
        to_bytes(child_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let map_line = child_body
        .lines()
        .find(|l| l.starts_with("#EXT-X-MAP:"))
        .expect("rewritten EXT-X-MAP");
    assert!(map_line.contains("/seg/") && map_line.contains("BYTERANGE=\"28@0\""));

    let map_path = map_line
        .split("URI=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract EXT-X-MAP URI");

    // 3. Fetch Range on `.jpg`-disguised fMP4 -> must preserve 206, bytes, and normalize Content-Type to video/mp4.
    let seg_resp = router
        .oneshot(
            Request::builder()
                .uri(map_path)
                .header("range", "bytes=0-27")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(seg_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(seg_resp.headers().get("content-type").unwrap(), "video/mp4");
    let seg_bytes = to_bytes(seg_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&seg_bytes[..], fmp4_header);

    // 4. Both open-ended `Range: bytes=0-` AND giant coalesced `Range: bytes=27661-496433579`
    //    hitting upstream 500 on a `.jpg` blob fall back to bounded 2 MiB windows -> 206 video/mp4.
    let open_range_resp =
        router_fallback_check(&state.proxy_store, token, "bytes=0-", fmp4_header).await;
    assert_eq!(open_range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(open_range_resp.headers().get("content-type").unwrap(), "video/mp4");
    let open_bytes = to_bytes(open_range_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&open_bytes[..], fmp4_header);

    let huge_range_resp = router_fallback_check(
        &state.proxy_store,
        token,
        "bytes=27661-496433579",
        fmp4_header,
    )
    .await;
    assert_eq!(huge_range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(huge_range_resp.headers().get("content-type").unwrap(), "video/mp4");
    let huge_bytes = to_bytes(huge_range_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&huge_bytes[..], fmp4_header);
}

async fn router_fallback_check(
    proxy_store: &Arc<delulu_core::proxy::StreamProxyStore>,
    token: &str,
    range_req: &'static str,
    payload: &'static [u8],
) -> axum::response::Response {
    use axum::routing::get;
    let srv = axum::Router::new().route(
        "/open_range.jpg",
        get(move |headers: axum::http::HeaderMap| async move {
            match headers.get("range").and_then(|v| v.to_str().ok()) {
                Some("bytes=0-") | Some("bytes=27661-496433579") => {
                    (StatusCode::INTERNAL_SERVER_ERROR, "range too large").into_response()
                }
                Some("bytes=0-2097151") | Some("bytes=27661-2124812") => (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        ("content-type", "image/jpeg"),
                        ("content-range", "bytes 0-27/1024"),
                        ("content-length", "28"),
                    ],
                    payload,
                )
                    .into_response(),
                _ => StatusCode::BAD_REQUEST.into_response(),
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { let _ = axum::serve(l, srv).await; });
    let url = format!("http://127.0.0.1:{port}/open_range.jpg");
    let mut h = axum::http::HeaderMap::new();
    h.insert(axum::http::header::RANGE, axum::http::HeaderValue::from_static(range_req));
    delulu_core::server::internal::local_proxy::tunnel::tunnel_upstream_with_hls(
        proxy_store.clone(),
        token,
        &url,
        &h,
        None,
        OutboundPolicy::PERMISSIVE,
        Some("/api/v1/stream/proxy"),
        true,
    )
    .await
    .unwrap()
}
