//! The REST surface.
//!
//! The end-to-end facade lifecycle, request validation, and the limits the API places
//! on batch requests.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_rest_api_facade_endpoints_and_lifecycle() {
    // HTTP addons are not signed, so this test installs one from a plain inline
    // manifest and declares no trust root at all.
    let config = Config::for_tests();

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
        proxy_store,
        torrent_store,
        torrent_engine,
        realtime_hub: Arc::new(delulu_core::server::RealtimeHub::new()),
        config: Arc::new(config),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };

    let router = build_client_router(state);

    // Onboarding, exactly as a client would do it: an explicit account, then a
    // profile, then selecting it. The addon and catalog routes below are
    // profile-scoped, so they all present this session token.
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. GET /api/v1/health -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/health")
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Obsolete root /health -> 404 Not Found
    let req = Request::builder()
        .uri("/health")
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "Obsolete duplicate /health route must be removed"
    );

    // 3. GET /api/v1/profiles -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Obsolete /api/v1/users/profiles -> 404 Not Found
    let req = Request::builder()
        .uri("/api/v1/users/profiles")
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "Legacy alias /api/v1/users/profiles must be removed"
    );

    // 5. GET /api/v1/catalog/invalid_type -> 400 Bad Request
    let req = Request::builder()
        .uri("/api/v1/catalog/unsupported_type")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "Invalid addon type in path must return 400 Bad Request"
    );

    // 6. POST /api/v1/addons/http -> 201 Created (Install HTTP addon with inline manifest)
    let mock_http_addon = axum::Router::new().route(
        "/streams/movie/550",
        axum::routing::get(|| async {
            axum::Json(vec![StreamItem::direct(
                "Test Stream",
                "https://example.com/video.mp4",
            )])
        }),
    );
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let _http_server = tokio::spawn(async move {
        axum::serve(http_listener, mock_http_addon).await.unwrap();
    });

    let inner_manifest = json!({
        "id": "org.delulu.test-http",
        "name": "Test HTTP Addon",
        "version": "1.2.3",
        "type": "http",
        "baseUrl": format!("http://127.0.0.1:{http_port}"),
        "capabilities": ["direct_stream"],
        "apiKey": {
            "required": true,
            "pageUrl": format!("http://127.0.0.1:{http_port}/portal")
        }
    });

    let manifest_payload = json!({
        "manifest": inner_manifest
    });

    let req = Request::builder()
        .uri("/api/v1/addons/http")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&manifest_payload).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body_json: serde_json::Value =
        serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
    assert_eq!(
        status,
        StatusCode::CREATED,
        "POST /api/v1/addons/http must return 201 Created, got {status}: {body_json}"
    );
    assert_eq!(body_json["ok"], true);
    assert_eq!(body_json["event"], "addon_installed");
    assert_eq!(body_json["addon"]["addon_id"], "org.delulu.test-http");
    assert_eq!(body_json["addon"]["type"], "http");
    assert_eq!(body_json["addon"]["is_authorized"], false);

    // 7. GET /api/v1/addons/http/org.delulu.test-http -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 8. PATCH /api/v1/addons/http/org.delulu.test-http -> toggle enabled to false
    let toggle_payload = json!({ "is_enabled": false });
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http")
        .method("PATCH")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&toggle_payload).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body_json["addon"]["is_enabled"], false);

    // 9. PUT /api/v1/addons/http/org.delulu.test-http/api-key -> Set API key
    let key_payload = json!({ "api_key": "super_secret_test_key" });
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http/api-key")
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&key_payload).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(status, StatusCode::OK, "body: {body_json}");
    assert_eq!(body_json["is_authorized"], true);

    // Verify authorized status reflected on GET
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let body_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body_json["addon"]["is_authorized"], true);

    // 10. DELETE /api/v1/addons/http/org.delulu.test-http/api-key -> Clear API key
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http/api-key")
        .method("DELETE")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 11. DELETE /api/v1/addons/http/org.delulu.test-http -> Canonical uninstall
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http")
        .method("DELETE")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 12. GET /api/v1/addons/http/org.delulu.test-http -> 404 Not Found after deletion
    let req = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.test-http")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 13. Obsolete single-segment action endpoints are rejected as invalid addon
    //     types. The `{addon_type}` path segment fails to deserialize, which is a
    //     standard envelope, not axum's plain-text rejection.
    let invalid_type_endpoints = vec![
        ("POST", "/api/v1/addons/install"),
        ("POST", "/api/v1/addons/uninstall"),
        ("POST", "/api/v1/addons/health"),
    ];

    for (method, uri) in invalid_type_endpoints {
        let req = Request::builder()
            .uri(uri)
            .method(method)
            .header("Authorization", test_bearer())
            .header("x-profile-token", &profile_token)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "Legacy action {method} {uri} must be rejected as an invalid addon type (400): {body}"
        );
        assert_eq!(
            body["error"]["code"], "validation_error",
            "a bad path param must speak the standard envelope: {body}"
        );
    }

    // 14. Obsolete action methods on resource paths return 405 Method Not Allowed
    let method_not_allowed_endpoints = vec![
        ("POST", "/api/v1/addons/org.delulu.test-http/uninstall"),
        ("POST", "/api/v1/addons/org.delulu.test-http/toggle"),
        ("DELETE", "/api/v1/addons/org.delulu.test-http"),
    ];

    for (method, uri) in method_not_allowed_endpoints {
        let req = Request::builder()
            .uri(uri)
            .method(method)
            .header("Authorization", test_bearer())
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "Disallowed method {method} on {uri} must return 405 Method Not Allowed: {body}"
        );
        assert_eq!(
            body["error"]["code"], "method_not_allowed",
            "a wrong method must speak the standard envelope: {body}"
        );
    }

    // 15. Completely non-existent nested paths return 404 Not Found
    let not_found_endpoints = vec![
        ("GET", "/api/v1/addons/local/sample_id/non_existent_subpath"),
        (
            "POST",
            "/api/v1/addons/local/sample_id/non_existent_subpath",
        ),
    ];

    for (method, uri) in not_found_endpoints {
        let req = Request::builder()
            .uri(uri)
            .method(method)
            .header("Authorization", test_bearer())
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "Non-existent route {method} {uri} must return 404 Not Found"
        );
    }
}

#[tokio::test]
async fn test_media_orchestrator_api_endpoints_and_validation() {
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
        proxy_store,
        torrent_store,
        torrent_engine,
        realtime_hub: Arc::new(delulu_core::server::RealtimeHub::new()),
        config: Arc::new(delulu_core::config::Config::for_tests()),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };

    let router = build_client_router(state);

    // Media resolution is performed *as* a profile, so onboard one and carry its
    // session on every request below.
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. GET /api/v1/streams/movie/550 -> 200 OK (Pure SSE stream with empty result when no addons)
    let (status, content_type, events) =
        send_sse_with_session(&router, "/api/v1/streams/movie/550", &test_bearer(), &session).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let (streams, done) = sse_items_and_done(&events, "stream");
    assert!(streams.is_empty());
    assert_eq!(done["status"], "completed");
    assert_eq!(done["total"], 0);
    assert_eq!(done["degraded"], false);

    // 2. GET /api/v1/streams/movie/550?format=sse -> 200 OK (legacy query param tolerated on Pure SSE)
    let (status, content_type, _) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550?format=sse",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));

    // 3. GET /api/v1/streams/movie/550?s=1 -> 400 Bad Request (SDK rule: movie cannot have season)
    let req = Request::builder()
        .uri("/api/v1/streams/movie/550?s=1")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. GET /api/v1/streams/tv/1399?s=1&e=1 -> 200 OK (SSE event stream)
    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/streams/tv/1399?s=1&e=1",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let (_, tv_done) = sse_items_and_done(&events, "stream");
    assert_eq!(tv_done["status"], "completed");

    // 5. POST /api/v1/meta/trailers & POST /api/v1/meta/ratings -> 200 OK (empty when no addons)
    let body = serde_json::json!({
        "items": [{ "media_type": "movie", "tmdb_id": 550 }]
    });
    let req = Request::builder()
        .uri("/api/v1/meta/trailers")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["results"][0]["tmdb_id"], 550);
    assert_eq!(val["results"][0]["media_type"], "movie");

    let req = Request::builder()
        .uri("/api/v1/meta/ratings")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["results"][0]["tmdb_id"], 550);
    assert_eq!(val["results"][0]["media_type"], "movie");

    // 6. GET /api/v1/subtitles/movie/550 -> 200 OK (Pure SSE event stream)
    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let (subtitles, sub_done) = sse_items_and_done(&events, "subtitle");
    assert!(subtitles.is_empty());
    assert_eq!(sub_done["status"], "completed");
    assert_eq!(sub_done["total"], 0);

    // 7. GET /api/v1/subtitles/movie/550?s=1 -> 400 Bad Request (validation runs before SSE)
    let req = Request::builder()
        .uri("/api/v1/subtitles/movie/550?s=1")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_meta_batch_ids_limit_5() {
    let config = delulu_core::config::Config::for_tests();

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // The batch route is media resolution too, so it is gated behind a profile
    // session; the 5-item Home Hero limit is only observable once past that gate.
    let session = provision_profile_session_over_router(&app, &test_bearer()).await;

    // 5 items == limit of 5 -> 200 OK
    let ok_items: Vec<serde_json::Value> = (1..=5)
        .map(|i| serde_json::json!({ "media_type": "movie", "tmdb_id": i }))
        .collect();
    let ok_req = Request::builder()
        .uri("/api/v1/meta/trailers")
        .method("POST")
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "items": ok_items })).unwrap(),
        ))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 6 items > limit of 5 -> 400 Bad Request on both trailers and ratings
    let over_items: Vec<serde_json::Value> = (1..=6)
        .map(|i| serde_json::json!({ "media_type": "movie", "tmdb_id": i }))
        .collect();
    let over_body = serde_json::to_vec(&serde_json::json!({ "items": over_items })).unwrap();

    for uri in ["/api/v1/meta/trailers", "/api/v1/meta/ratings"] {
        let req = Request::builder()
            .uri(uri)
            .method("POST")
            .header("Host", "127.0.0.1:27650")
            .header("Authorization", test_bearer())
            .header("x-profile-token", &session)
            .header("Content-Type", "application/json")
            .body(Body::from(over_body.clone()))
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri={uri}");
    }
}

#[tokio::test]
async fn test_engine_settings_get_patch_validation_and_persistence() {
    let data_dir = tempfile::tempdir().expect("temp data dir");
    let db = DbManager::new(&data_dir.path().join("delulu.db")).expect("db init");
    let storage = FileStorageManager::new(data_dir.path()).expect("storage init");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let catalog = Arc::new(RwLock::new(AddonCatalogStore::default()));
    let vault = Arc::new(ApiKeyVault::new([0x44; 32]).expect("vault init"));
    let cache = delulu_core::orchestrator::MediaCacheManager::new(db.clone());
    let proxy_store = Arc::new(delulu_core::proxy::StreamProxyStore::new());
    let torrent_store = Arc::new(delulu_core::torrent::TorrentStreamStore::new());
    let identity = delulu_core::torrent::settings::load_or_create_peer_id(&db).unwrap();
    let initial = delulu_core::torrent::settings::load_engine_settings(&db, data_dir.path()).unwrap();
    let torrent_engine = Arc::new(
        delulu_core::torrent::TorrentEngine::new_with_runtime(
            torrent_store.clone(),
            initial,
            identity,
            OutboundPolicy::PERMISSIVE,
        )
        .with_db(db.clone()),
    );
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
        addon_repo,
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
        proxy_store,
        torrent_store,
        torrent_engine: torrent_engine.clone(),
        realtime_hub: Arc::new(delulu_core::server::RealtimeHub::new()),
        config: Arc::new(Config::for_tests()),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };
    let app = build_client_router(state);

    // 1. Unauthenticated -> 401
    let unauth = Request::builder()
        .uri("/api/v1/engine/settings")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(unauth).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let session = provision_profile_session_over_router(&app, &test_bearer()).await;

    // 2. GET defaults
    let get_req = Request::builder()
        .uri("/api/v1/engine/settings")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(get_resp.into_body(), usize::MAX).await.unwrap();
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(val["ok"], true);
    assert!(val["settings"]["cacheRoot"].as_str().unwrap().ends_with("torrent_cache"));

    // 3. Invalid PATCH (sub-512MiB non-zero cacheSize or invalid bounds) -> 400 Bad Request
    for bad in [
        serde_json::json!({ "cacheSize": 1024 }),
        serde_json::json!({ "cacheRoot": "   " }),
        serde_json::json!({ "btMaxConnections": 0 }),
        serde_json::json!({ "btDownloadSpeedSoftLimit": 200000, "btDownloadSpeedHardLimit": 100000 }),
    ] {
        let req = Request::builder()
            .uri("/api/v1/engine/settings")
            .method("PATCH")
            .header("Authorization", test_bearer())
            .header("x-profile-token", &session)
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&bad).unwrap()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "payload={bad}"
        );
    }

    // 4. Valid PATCH -> updates live engine & persists in SQLite
    let custom_dir = data_dir.path().join("custom_torrents");
    let patch_req = Request::builder()
        .uri("/api/v1/engine/settings")
        .method("PATCH")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "cacheRoot": custom_dir.to_string_lossy(),
                "cacheSize": 5_u64 * 1024 * 1024 * 1024,
                "btMaxConnections": 80,
                "btUseUtp": false
            }))
            .unwrap(),
        ))
        .unwrap();
    let patch_resp = app.clone().oneshot(patch_req).await.unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let patch_body = axum::body::to_bytes(patch_resp.into_body(), usize::MAX).await.unwrap();
    let patch_val: serde_json::Value = serde_json::from_slice(&patch_body).unwrap();
    assert_eq!(patch_val["settings"]["isOptimized"], false);

    let snap = torrent_engine.settings_snapshot();
    assert_eq!(snap.bt_max_connections, 80);
    assert!(!snap.bt_use_utp);
    assert_eq!(snap.cache_size, 5 * 1024 * 1024 * 1024);

    let reloaded = delulu_core::torrent::settings::load_engine_settings(&db, data_dir.path()).unwrap();
    assert_eq!(reloaded.bt_max_connections, 80);
    assert!(!reloaded.bt_use_utp);
    assert_eq!(reloaded.cache_root, custom_dir.to_string_lossy());

    // 5. resetBtDefaults restores Core platform defaults while keeping custom cacheRoot/cacheSize
    let reset_req = Request::builder()
        .uri("/api/v1/engine/settings")
        .method("PATCH")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "resetBtDefaults": true })).unwrap(),
        ))
        .unwrap();
    let reset_resp = app.clone().oneshot(reset_req).await.unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    let reset_body = axum::body::to_bytes(reset_resp.into_body(), usize::MAX).await.unwrap();
    let reset_val: serde_json::Value = serde_json::from_slice(&reset_body).unwrap();
    assert_eq!(reset_val["settings"]["isOptimized"], true);
    assert_eq!(reset_val["settings"]["cacheSize"], 5_u64 * 1024 * 1024 * 1024);
}
