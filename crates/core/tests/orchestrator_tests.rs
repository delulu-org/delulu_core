//! Addon orchestration and its caches.
//!
//! Resolving streams and metadata through addons, the media response cache, the
//! aggregation of stream-declared and subtitle-addon links, and the API-key gate
//! that decides whether an addon may be asked anything at all.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_media_orchestrator_cache() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let cache = MediaCacheManager::new(db.clone());

    // 1. Verify cache TTLs and set/get for streams
    assert_eq!(delulu_core::orchestrator::cache::STREAM_RESPONSE_CACHE_TTL_SECS, 20 * 60);
    assert_eq!(delulu_core::orchestrator::cache::SUBTITLES_CACHE_TTL_SECS, 20 * 60);

    let streams_key = MediaCacheManager::streams_key(MediaType::Movie, 550, None, None);
    assert_eq!(streams_key, "streams:movie:550:0:0");

    let sample_items = vec![UiStreamItem {
        title: "Test Stream 1080p".to_string(),
        addon_name: "Mock Addon".to_string(),
        stream_type: delulu_core::orchestrator::StreamKind::Direct,
        playback_url: Some("https://example.com/video.mp4".to_string()),
        info_hash: None,
        file_idx: None,
        seeders: None,
        trackers: None,
        resolution: Some("1080p".to_string()),
        media_format: Some("mp4".to_string()),
        codec: Some("H264".to_string()),
        hdr_format: None,
        audio_format: Some("AAC".to_string()),
        audio_languages: vec!["en".to_string()],
        size_gb: Some(2.5),
        formatted_size: Some("2.50 GB".to_string()),
    }];

    // Before cache set -> None
    let cached_none = cache.get::<Vec<UiStreamItem>>(&streams_key).await.unwrap();
    assert!(cached_none.is_none());

    // Set cache
    cache
        .set(&streams_key, "streams", &sample_items, 86400)
        .await
        .unwrap();

    // After cache set -> Hit
    let cached_hit = cache.get::<Vec<UiStreamItem>>(&streams_key).await.unwrap();
    assert!(cached_hit.is_some());
    let retrieved = cached_hit.unwrap();
    assert_eq!(retrieved.len(), 1);
    assert_eq!(retrieved[0].title, "Test Stream 1080p");
    assert_eq!(retrieved[0].size_gb, Some(2.5));

    // 2. Verify opportunistic deletion and cleanup_expired
    // Set an entry with negative TTL (-10 seconds)
    let expired_key = "streams:movie:999:0:0";
    cache
        .set(expired_key, "streams", &sample_items, -10)
        .await
        .unwrap();

    // Cache get on expired entry must return None and opportunistically delete it
    let expired_res = cache.get::<Vec<UiStreamItem>>(expired_key).await.unwrap();
    assert!(expired_res.is_none(), "Expired entry must return None");

    // Add another expired entry and verify cleanup_expired
    let expired_key2 = "meta:movie:999";
    cache
        .set(expired_key2, "meta", &sample_items, -10)
        .await
        .unwrap();
    let purged = cache.cleanup_expired().await.unwrap();
    assert!(purged >= 1, "cleanup_expired must remove expired rows");

    // 3. Verify purge_capability and purge_all
    let meta_key = "meta:movie:550";
    cache
        .set(meta_key, "meta", &sample_items, 3600)
        .await
        .unwrap();
    assert!(cache.get::<Vec<UiStreamItem>>(meta_key).await.unwrap().is_some());

    // Purge capability "meta"
    cache.purge_capability("meta").await.unwrap();
    assert!(cache.get::<Vec<UiStreamItem>>(meta_key).await.unwrap().is_none());
    // Streams key still remains
    assert!(cache.get::<Vec<UiStreamItem>>(&streams_key).await.unwrap().is_some());

    // Purge all
    cache.purge_all().await.unwrap();
    assert!(cache.get::<Vec<UiStreamItem>>(&streams_key).await.unwrap().is_none());
}

#[tokio::test]
async fn test_orchestrator_fires_addon_and_resolves_streams() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let streams_hits = Arc::new(AtomicUsize::new(0));
    let subtitles_hits = Arc::new(AtomicUsize::new(0));
    let streams_hits_srv = streams_hits.clone();
    let subtitles_hits_srv = subtitles_hits.clone();

    // 1. Spawn a mock HTTP addon server returning a real SDK StreamItem with two
    //    subtitle links (English and English SDH), plus a /subtitles response
    //    that overlaps one of them.
    let mock_app = axum::Router::new()
        .route(
            "/streams/movie/550",
            axum::routing::get(move || {
                let hits = streams_hits_srv.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut stream = StreamItem::direct(
                        "Movie HD Direct [1080p]",
                        "https://cdn.example.com/movies/fightclub.mp4",
                    );
                    stream.resolution = Some("1080p".to_string());
                    stream.media_format = Some("mp4".to_string());
                    stream.codec = Some("H264".to_string());
                    stream.size_gb = Some(2.1);
                    stream.audio_languages = vec!["en".to_string()];
                    stream.subtitles = Some(vec![
                        SubtitleItem {
                            id: "sub_en".to_string(),
                            url: "https://cdn.example.com/subs/en.vtt".to_string(),
                            lang_code: "en".to_string(),
                            language: "English".to_string(),
                            title: "English Full".to_string(),
                            format: SubtitleFormat::Vtt,
                            provider: Some("OpenSubtitles".to_string()),
                        },
                        SubtitleItem {
                            id: "sub_en_sdh".to_string(),
                            url: "https://cdn.example.com/subs/en-sdh.vtt".to_string(),
                            lang_code: "en".to_string(),
                            language: "English".to_string(),
                            title: "English SDH".to_string(),
                            format: SubtitleFormat::Vtt,
                            provider: Some("OpenSubtitles".to_string()),
                        },
                    ]);

                    axum::Json(vec![stream])
                }
            }),
        )
        .route(
            "/subtitles/movie/550",
            axum::routing::get(move || {
                let hits = subtitles_hits_srv.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::Json(vec![
                        SubtitleItem {
                            id: "sub_es".to_string(),
                            url: "https://cdn.example.com/subs/es.srt".to_string(),
                            lang_code: "es".to_string(),
                            language: "Spanish".to_string(),
                            title: "Spanish".to_string(),
                            format: SubtitleFormat::Srt,
                            provider: None,
                        },
                        // Same file the stream item declared: the merged list must
                        // keep one copy, not two.
                        SubtitleItem {
                            id: "sub_en_duplicate".to_string(),
                            url: "https://cdn.example.com/subs/en.vtt".to_string(),
                            lang_code: "en".to_string(),
                            language: "English".to_string(),
                            title: "English duplicate".to_string(),
                            format: SubtitleFormat::Vtt,
                            provider: None,
                        },
                    ])
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server_handle = tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    // 2. Setup Orchestrator environment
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

    // 3. Install the mock HTTP addon into the repository
    let http_addon = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            "org.delulu.mock_streams",
            Some(&format!("http://127.0.0.1:{}/manifest.json", port)),
        ),
        addon_id: "org.delulu.mock_streams".to_string(),
        addon_type: AddonType::Http,
        name: "Mock Streams Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(format!("http://127.0.0.1:{}", port)),
        installed_from: Some(format!("http://127.0.0.1:{}/manifest.json", port)),
        manifest_json: r#"{"id":"org.delulu.mock_streams","capabilities":["direct_stream","subtitles"]}"#
            .to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_meta_capability: false,
        has_subtitle_capability: true,
        capabilities: vec!["direct_stream".to_string(), "subtitles".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };
    addon_repo.upsert_addon(http_addon).await.unwrap();

    let router = build_client_router(state);
    // Media resolution is performed as a profile: onboard, then carry the session.
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 4. Fire GET /api/v1/streams/movie/550 (Pure SSE, streams only; subtitles cached for /subtitles)
    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    assert_eq!(streams_hits.load(Ordering::SeqCst), 1);

    let (streams, done) = sse_items_and_done(&events, "stream");
    assert_eq!(done["status"], "completed");
    assert_eq!(done["total"], 1);
    assert_eq!(done["degraded"], false);
    assert_eq!(
        streams.len(),
        1,
        "Orchestrator must emit 1 stream from the fired addon"
    );

    let stream = &streams[0];
    assert_eq!(stream["addon_name"], "Mock Streams Addon");
    assert_eq!(stream["title"], "Movie HD Direct [1080p]");
    assert_eq!(stream["stream_type"], "direct");
    assert_eq!(
        stream["playback_url"],
        "https://cdn.example.com/movies/fightclub.mp4"
    );
    assert_eq!(stream["resolution"], "1080p");
    assert_eq!(stream["size_gb"], 2.1);
    assert_eq!(stream["formatted_size"], "2.10 GB");
    // Stream payload carries only stream data — attached subtitles live in /subtitles
    assert!(stream.get("subtitles").is_none());
    assert!(stream.get("addon_id").is_none());
    assert!(stream.get("addon_type").is_none());
    assert!(stream.get("id").is_none());
    assert!(stream.get("is_proxied").is_none());

    // 5. /subtitles SSE aggregates both sources: stream-declared English and
    //    English SDH (read from stream_subtitles_key), plus subtitle-addon Spanish,
    //    deduplicating the overlapping English URL.
    let (sub_status, sub_ct, sub_events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(sub_status, StatusCode::OK);
    assert_eq!(sub_ct.as_deref(), Some("text/event-stream"));
    assert_eq!(subtitles_hits.load(Ordering::SeqCst), 1);

    let (subtitles, sub_done) = sse_items_and_done(&sub_events, "subtitle");
    assert_eq!(sub_done["status"], "completed");
    assert_eq!(sub_done["total"], 3);
    assert_eq!(sub_done["degraded"], false);
    assert_eq!(
        subtitles.len(),
        3,
        "English and English SDH survive; the duplicate English URL is dropped"
    );
    let ids: Vec<&str> = subtitles
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["sub_en", "sub_en_sdh", "sub_es"]);
    assert!(subtitles
        .iter()
        .all(|item| item["source"] == "Mock Streams Addon"));
    assert!(subtitles
        .iter()
        .all(|item| item.get("addon_id").is_none()));
    assert!(subtitles.iter().all(|item| item.get("provider").is_none()));
    assert_eq!(
        subtitles
            .iter()
            .filter(|item| item["lang_code"] == "en")
            .count(),
        2
    );

    // 6. Test 20-minute caches: subsequent SSE calls hit caches without re-querying addons
    let (s2_status, _, s2_events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(s2_status, StatusCode::OK);
    let (cached_streams, _) = sse_items_and_done(&s2_events, "stream");
    assert_eq!(cached_streams.len(), 1);
    assert_eq!(streams_hits.load(Ordering::SeqCst), 1);

    let (sub2_status, _, sub2_events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(sub2_status, StatusCode::OK);
    let (cached_subs, cached_sub_done) = sse_items_and_done(&sub2_events, "subtitle");
    assert_eq!(cached_subs.len(), 3);
    assert_eq!(cached_sub_done["total"], 3);
    assert_eq!(subtitles_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_api_key_verification_probe_and_orchestrator_authorization_gate() {
    // 1. Spawn a mock gated HTTP addon server that only accepts "secret_valid_token_123"
    let mock_app = axum::Router::new().route(
        "/subtitles/movie/550",
        axum::routing::get(|headers: axum::http::HeaderMap| async move {
            let auth_header = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");

            if auth_header == "Bearer secret_valid_token_123" {
                axum::Json(vec![SubtitleItem {
                    id: "sub_1".to_string(),
                    url: "https://cdn.example.com/sub.vtt".to_string(),
                    lang_code: "en".to_string(),
                    language: "English".to_string(),
                    title: "English Track".to_string(),
                    format: SubtitleFormat::Vtt,
                    provider: Some("GatedSubtitles".to_string()),
                }])
                .into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "error": {
                            "code": "unauthorized",
                            "message": "Provided API key is invalid or unauthorized"
                        }
                    })),
                )
                    .into_response()
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server_handle = tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    // 2. Setup Orchestrator environment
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

    // 3. Install the gated HTTP addon without key initially
    let gated_addon = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Http, "org.delulu.gated_subs", None),
        addon_id: "org.delulu.gated_subs".to_string(),
        addon_type: AddonType::Http,
        name: "Gated Subtitles Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(format!("http://127.0.0.1:{}", port)),
        installed_from: None,
        manifest_json: r#"{"id":"org.delulu.gated_subs","capabilities":["subtitle"]}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_meta_capability: false,
        has_subtitle_capability: true,
        capabilities: vec!["subtitle".to_string()],
        api_key_required: true,
        api_key_page_url: Some("https://example.com/api-keys".to_string()),
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };
    addon_repo.upsert_addon(gated_addon).await.unwrap();

    let router = build_client_router(state);
    // The addon routes are profile-scoped: onboard, then carry the session.
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // Initial state: addon is NOT authorized
    let record = addon_repo
        .get_addon(AddonType::Http, "org.delulu.gated_subs")
        .await
        .unwrap()
        .unwrap();
    assert!(!record.is_authorized());

    // Orchestrator skips the unauthorized addon -> returns empty list over SSE
    let (status, ct, events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("text/event-stream"));
    let (empty_subs, empty_done) = sse_items_and_done(&events, "subtitle");
    assert!(empty_subs.is_empty());
    assert_eq!(empty_done["total"], 0);

    // 4. Try putting an INVALID API key -> Probe fails and rejects with addon's error message
    let req_bad = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.gated_subs/api-key")
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"api_key": "wrong_invalid_key"}"#))
        .unwrap();
    let resp_bad = router.clone().oneshot(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);

    let bad_bytes = to_bytes(resp_bad.into_body(), usize::MAX).await.unwrap();
    let bad_val: serde_json::Value = serde_json::from_slice(&bad_bytes).unwrap();
    assert_eq!(bad_val["ok"], false);
    let err_msg = bad_val["error"]["message"].as_str().unwrap();
    assert!(
        err_msg.contains("Provided API key is invalid or unauthorized"),
        "Error message must contain addon's rejection: {err_msg}"
    );

    // Verify database record: still NOT authorized and key is NOT saved
    let record_after_bad = addon_repo
        .get_addon(AddonType::Http, "org.delulu.gated_subs")
        .await
        .unwrap()
        .unwrap();
    assert!(!record_after_bad.is_authorized());
    assert!(record_after_bad.api_key_encrypted.is_none());

    // 5. Test dry-run verify endpoint with VALID key
    let req_verify = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.gated_subs/api-key/verify")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"api_key": "secret_valid_token_123"}"#))
        .unwrap();
    let resp_verify = router.clone().oneshot(req_verify).await.unwrap();
    assert_eq!(resp_verify.status(), StatusCode::OK);
    let verify_bytes = to_bytes(resp_verify.into_body(), usize::MAX).await.unwrap();
    let verify_val: serde_json::Value = serde_json::from_slice(&verify_bytes).unwrap();
    assert_eq!(verify_val["ok"], true);
    assert_eq!(verify_val["valid"], true);

    // 6. PUT the VALID key -> Probe succeeds, key is encrypted and saved
    let req_good = Request::builder()
        .uri("/api/v1/addons/http/org.delulu.gated_subs/api-key")
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"api_key": "secret_valid_token_123"}"#))
        .unwrap();
    let resp_good = router.clone().oneshot(req_good).await.unwrap();
    assert_eq!(resp_good.status(), StatusCode::OK);

    let good_bytes = to_bytes(resp_good.into_body(), usize::MAX).await.unwrap();
    let good_val: serde_json::Value = serde_json::from_slice(&good_bytes).unwrap();
    assert_eq!(good_val["ok"], true);
    assert_eq!(good_val["is_authorized"], true);

    // 7. Orchestrator now queries the authorized addon and streams subtitles over SSE!
    let (sub_status, sub_ct, sub_events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(sub_status, StatusCode::OK);
    assert_eq!(sub_ct.as_deref(), Some("text/event-stream"));
    let (subs, sub_done) = sse_items_and_done(&sub_events, "subtitle");
    assert_eq!(sub_done["total"], 1);
    assert_eq!(
        subs.len(),
        1,
        "Must return subtitle from now-authorized addon"
    );
    assert_eq!(subs[0]["id"], "sub_1");
    assert_eq!(subs[0]["source"], "Gated Subtitles Addon");
    assert!(subs[0].get("addon_id").is_none());
    assert!(subs[0].get("provider").is_none());
}

async fn next_sse_event_from_body(
    stream: &mut (impl futures_util::Stream<Item = std::result::Result<axum::body::Bytes, axum::Error>>
              + Unpin),
    buf: &mut String,
) -> Option<SseEvent> {
    use futures_util::StreamExt;

    loop {
        if let Some(pos) = buf.find("\n\n") {
            let block = buf[..pos].to_string();
            buf.drain(..pos + 2);
            let parsed = parse_sse_events(format!("{block}\n\n").as_bytes());
            if let Some(ev) = parsed.into_iter().next() {
                return Some(ev);
            }
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.push_str(&String::from_utf8_lossy(&chunk).replace('\r', ""));
            }
            Ok(Some(Err(e))) => panic!("SSE body stream error: {e}"),
            Ok(None) => {
                if buf.trim().is_empty() {
                    return None;
                }
                let tail = std::mem::take(buf);
                return parse_sse_events(tail.as_bytes()).into_iter().next();
            }
            Err(_) => panic!("timed out waiting for live SSE event (buf={buf:?})"),
        }
    }
}

async fn install_http_addon(
    addon_repo: &Arc<dyn AddonRepository>,
    id: &str,
    name: &str,
    port: u16,
    has_streams: bool,
    has_torrents: bool,
    has_subtitles: bool,
) {
    let mut caps = Vec::new();
    if has_streams {
        caps.push("direct_stream".to_string());
    }
    if has_torrents {
        caps.push("torrent".to_string());
    }
    if has_subtitles {
        caps.push("subtitles".to_string());
    }
    let record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            id,
            Some(&format!("http://127.0.0.1:{port}/manifest.json")),
        ),
        addon_id: id.to_string(),
        addon_type: AddonType::Http,
        name: name.to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(format!("http://127.0.0.1:{port}")),
        installed_from: Some(format!("http://127.0.0.1:{port}/manifest.json")),
        manifest_json: json!({ "id": id, "capabilities": caps }).to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_direct_stream_capability: has_streams,
        has_torrent_capability: has_torrents,
        has_meta_capability: false,
        has_subtitle_capability: has_subtitles,
        capabilities: caps,
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };
    addon_repo.upsert_addon(record).await.unwrap();
}

#[tokio::test]
async fn test_streams_sse_delivers_fast_addon_without_waiting_and_never_dedupes_streams() {
    use tokio::sync::Notify;

    let gate = Arc::new(Notify::new());
    let shared_url = "https://cdn.example.com/shared.mp4";
    let shared_hash = "0123456789abcdef0123456789abcdef01234567";

    let fast_app = axum::Router::new().route(
        "/streams/movie/551",
        axum::routing::get(move || async move {
            let direct = StreamItem::direct("Fast Direct", shared_url);
            let torrent = StreamItem::torrent("Fast Torrent", shared_hash, 0);
            axum::Json(vec![direct, torrent])
        }),
    );

    let gate_srv = gate.clone();
    let slow_app = axum::Router::new().route(
        "/streams/movie/551",
        axum::routing::get(move || {
            let gate = gate_srv.clone();
            async move {
                gate.notified().await;
                let mut direct_proxied = StreamItem::direct("Slow Proxied Direct", shared_url);
                direct_proxied.needs_proxy = Some(true);
                direct_proxied.headers = Some(std::collections::BTreeMap::from([(
                    "Referer".to_string(),
                    "https://ref.example/".to_string(),
                )]));
                let torrent = StreamItem::torrent("Slow Torrent", shared_hash, 0);
                axum::Json(vec![direct_proxied, torrent])
            }
        }),
    );

    let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_port = fast_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(fast_listener, fast_app).await.unwrap() });

    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = slow_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(slow_listener, slow_app).await.unwrap() });

    let state = create_test_state_with_config(Config::for_tests());
    let proxy_store = state.proxy_store.clone();
    let torrent_store = state.torrent_store.clone();
    install_http_addon(
        &state.addon_repo,
        "org.test.fast",
        "Fast Stream Addon",
        fast_port,
        true,
        true,
        false,
    )
    .await;
    install_http_addon(
        &state.addon_repo,
        "org.test.slow",
        "Slow Stream Addon",
        slow_port,
        true,
        true,
        false,
    )
    .await;

    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    let req = Request::builder()
        .uri("/api/v1/streams/movie/551")
        .method("GET")
        .header("Host", "127.0.0.1")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );

    let mut body_stream = resp.into_body().into_data_stream();
    let mut buf = String::new();

    // Fast addon events must arrive immediately while the slow addon is still blocked on `gate`.
    let first = next_sse_event_from_body(&mut body_stream, &mut buf)
        .await
        .expect("first fast stream event before slow addon completes");
    let second = next_sse_event_from_body(&mut body_stream, &mut buf)
        .await
        .expect("second fast stream event before slow addon completes");
    assert_eq!(first.event, "stream");
    assert_eq!(second.event, "stream");
    assert_eq!(first.data["addon_name"], "Fast Stream Addon");
    assert_eq!(second.data["addon_name"], "Fast Stream Addon");
    assert_eq!(first.data["playback_url"], shared_url);

    // Unblock slow addon and consume the rest of the SSE stream.
    gate.notify_one();

    let mut all_streams = vec![first.data, second.data];
    let mut done_ev = None;
    while let Some(ev) = next_sse_event_from_body(&mut body_stream, &mut buf).await {
        match ev.event.as_str() {
            "stream" => all_streams.push(ev.data),
            "done" => {
                done_ev = Some(ev.data);
                break;
            }
            other => panic!("unexpected SSE event: {other}"),
        }
    }

    let done = done_ev.expect("done event");
    assert_eq!(done["status"], "completed");
    assert_eq!(done["total"], 4);
    assert_eq!(done["degraded"], false);
    assert_eq!(all_streams.len(), 4, "no cross-addon dedup on streams");

    // Verify slow addon's proxied direct stream got a local proxy URL + stored session,
    // and both torrents stayed distinct by addon.
    let slow_direct = all_streams
        .iter()
        .find(|s| s["addon_name"] == "Slow Stream Addon" && s["stream_type"] == "direct")
        .expect("slow direct stream");
    let proxy_url = slow_direct["playback_url"].as_str().unwrap();
    assert!(proxy_url.contains("/api/v1/stream/proxy/"), "{proxy_url}");
    let token = proxy_url
        .split("/api/v1/stream/proxy/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    assert!(proxy_store.get_session(token).await.unwrap().is_some());

    let torrent_count = all_streams
        .iter()
        .filter(|s| s["stream_type"] == "torrent" && s["info_hash"] == shared_hash)
        .count();
    assert_eq!(torrent_count, 2);
    assert!(torrent_store.get_session(shared_hash, 0).await.unwrap().is_some());
}

#[tokio::test]
async fn test_subtitles_sse_streams_incrementally_and_dedupes_urls_across_addons() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let gate = Arc::new(Notify::new());
    let fast_hits = Arc::new(AtomicUsize::new(0));
    let slow_hits = Arc::new(AtomicUsize::new(0));

    let stream_addon = axum::Router::new().route(
        "/streams/movie/552",
        axum::routing::get(|| async {
            let mut stream = StreamItem::direct("Direct", "https://cdn.example.com/m552.mp4");
            stream.subtitles = Some(vec![
                SubtitleItem {
                    id: "stream_en".to_string(),
                    url: "https://subs.example.com/en-stream.vtt".to_string(),
                    lang_code: "en".to_string(),
                    language: "English".to_string(),
                    title: "Stream EN".to_string(),
                    format: SubtitleFormat::Vtt,
                    provider: None,
                },
                SubtitleItem {
                    id: "stream_shared".to_string(),
                    url: "https://subs.example.com/shared.vtt".to_string(),
                    lang_code: "en".to_string(),
                    language: "English".to_string(),
                    title: "Stream Shared".to_string(),
                    format: SubtitleFormat::Vtt,
                    provider: None,
                },
            ]);
            axum::Json(vec![stream])
        }),
    );

    let fast_hits_srv = fast_hits.clone();
    let fast_sub_addon = axum::Router::new().route(
        "/subtitles/movie/552",
        axum::routing::get(move || {
            let hits = fast_hits_srv.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                axum::Json(vec![
                    // Overlaps stream-declared subtitle: dropped from SSE emit
                    SubtitleItem {
                        id: "dup_shared".to_string(),
                        url: "https://subs.example.com/shared.vtt".to_string(),
                        lang_code: "en".to_string(),
                        language: "English".to_string(),
                        title: "Shared Dup".to_string(),
                        format: SubtitleFormat::Vtt,
                        provider: None,
                    },
                    SubtitleItem {
                        id: "fast_fr".to_string(),
                        url: "https://subs.example.com/fr.vtt".to_string(),
                        lang_code: "fr".to_string(),
                        language: "French".to_string(),
                        title: "French".to_string(),
                        format: SubtitleFormat::Vtt,
                        provider: None,
                    },
                ])
            }
        }),
    );

    let gate_srv = gate.clone();
    let slow_hits_srv = slow_hits.clone();
    let slow_sub_addon = axum::Router::new().route(
        "/subtitles/movie/552",
        axum::routing::get(move || {
            let gate = gate_srv.clone();
            let hits = slow_hits_srv.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                axum::Json(vec![
                    // Same URL as Fast Sub Addon: must be dropped ("Fast Sub Addon" wins)
                    SubtitleItem {
                        id: "slow_fr_dup".to_string(),
                        url: "https://subs.example.com/fr.vtt".to_string(),
                        lang_code: "fr".to_string(),
                        language: "French".to_string(),
                        title: "French Slow Dup".to_string(),
                        format: SubtitleFormat::Vtt,
                        provider: None,
                    },
                    // Different URL, same lang_code ("en"): must be kept
                    SubtitleItem {
                        id: "slow_en_hi".to_string(),
                        url: "https://subs.example.com/en-hi.vtt".to_string(),
                        lang_code: "en".to_string(),
                        language: "English".to_string(),
                        title: "English HI".to_string(),
                        format: SubtitleFormat::Vtt,
                        provider: None,
                    },
                    SubtitleItem {
                        id: "slow_es".to_string(),
                        url: "https://subs.example.com/es.srt".to_string(),
                        lang_code: "es".to_string(),
                        language: "Spanish".to_string(),
                        title: "Spanish".to_string(),
                        format: SubtitleFormat::Srt,
                        provider: None,
                    },
                ])
            }
        }),
    );

    let stream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_port = stream_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(stream_listener, stream_addon).await.unwrap() });

    let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_port = fast_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(fast_listener, fast_sub_addon).await.unwrap() });

    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = slow_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(slow_listener, slow_sub_addon).await.unwrap() });

    let state = create_test_state_with_config(Config::for_tests());
    install_http_addon(
        &state.addon_repo,
        "org.test.stream552",
        "Stream Provider",
        stream_port,
        true,
        false,
        false,
    )
    .await;
    install_http_addon(
        &state.addon_repo,
        "org.test.subfast",
        "Fast Sub Addon",
        fast_port,
        false,
        false,
        true,
    )
    .await;
    install_http_addon(
        &state.addon_repo,
        "org.test.subslow",
        "Slow Sub Addon",
        slow_port,
        false,
        false,
        true,
    )
    .await;

    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. Prime stream_subtitles_key by resolving streams first.
    let (st_status, _, st_events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/552",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    let (streams, _) = sse_items_and_done(&st_events, "stream");
    assert_eq!(streams.len(), 1);
    assert!(streams[0].get("subtitles").is_none());

    // 2. Open /subtitles SSE and verify stream-cached + fast addon subtitles arrive before `gate` opens.
    let req = Request::builder()
        .uri("/api/v1/subtitles/movie/552")
        .method("GET")
        .header("Host", "127.0.0.1")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &session)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body_stream = resp.into_body().into_data_stream();
    let mut buf = String::new();

    // 2 stream-cached tracks + 1 unique fast addon track ("fr.vtt") arrive before slow addon completes.
    let mut emitted = Vec::new();
    for _ in 0..3 {
        let ev = next_sse_event_from_body(&mut body_stream, &mut buf)
            .await
            .expect("cached/fast subtitle event before slow addon completes");
        assert_eq!(ev.event, "subtitle");
        emitted.push(ev.data);
    }
    assert!(emitted
        .iter()
        .any(|s| s["url"] == "https://subs.example.com/fr.vtt" && s["source"] == "Fast Sub Addon"));

    // Unblock slow subtitle addon and read remaining unique tracks + done.
    gate.notify_one();
    let mut done_ev = None;
    while let Some(ev) = next_sse_event_from_body(&mut body_stream, &mut buf).await {
        match ev.event.as_str() {
            "subtitle" => emitted.push(ev.data),
            "done" => {
                done_ev = Some(ev.data);
                break;
            }
            other => panic!("unexpected SSE event: {other}"),
        }
    }

    let done = done_ev.expect("done event");
    assert_eq!(done["status"], "completed");
    assert_eq!(done["total"], 5);
    assert_eq!(emitted.len(), 5);

    let urls: Vec<&str> = emitted.iter().filter_map(|s| s["url"].as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://subs.example.com/en-stream.vtt",
            "https://subs.example.com/shared.vtt",
            "https://subs.example.com/fr.vtt",
            "https://subs.example.com/en-hi.vtt",
            "https://subs.example.com/es.srt",
        ]
    );
    let fr = emitted
        .iter()
        .find(|s| s["url"] == "https://subs.example.com/fr.vtt")
        .unwrap();
    assert_eq!(fr["source"], "Fast Sub Addon", "first arrived wins on URL collision");

    // 3. Second /subtitles SSE call hits the 20-minute cache without hitting either addon again.
    let (sub2_status, _, sub2_events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/552",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(sub2_status, StatusCode::OK);
    let (cached_subs, cached_done) = sse_items_and_done(&sub2_events, "subtitle");
    assert_eq!(cached_done["total"], 5);
    assert_eq!(cached_subs.len(), 5);
    assert_eq!(fast_hits.load(Ordering::SeqCst), 1);
    assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
}

async fn install_http_meta_addon(
    addon_repo: &Arc<dyn AddonRepository>,
    id: &str,
    name: &str,
    port: u16,
) {
    let record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            id,
            Some(&format!("http://127.0.0.1:{port}/manifest.json")),
        ),
        addon_id: id.to_string(),
        addon_type: AddonType::Http,
        name: name.to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(format!("http://127.0.0.1:{port}")),
        installed_from: Some(format!("http://127.0.0.1:{port}/manifest.json")),
        manifest_json: json!({ "id": id, "capabilities": ["meta"] }).to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_meta_capability: true,
        has_subtitle_capability: false,
        capabilities: vec!["meta".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };
    addon_repo.upsert_addon(record).await.unwrap();
}

#[tokio::test]
async fn test_meta_batch_concurrency_dedupe_cap_and_early_cutoff() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    let barrier = Arc::new(Barrier::new(2));
    let fast_hits_701 = Arc::new(AtomicUsize::new(0));
    let fast_hits_704 = Arc::new(AtomicUsize::new(0));
    let slow_hits_704 = Arc::new(AtomicUsize::new(0));

    let barrier_srv = barrier.clone();
    let hits_701_srv = fast_hits_701.clone();
    let hits_704_srv = fast_hits_704.clone();
    let fast_meta_app = axum::Router::new()
        .route(
            "/meta/movie/{id}",
            axum::routing::get(move |axum::extract::Path(id): axum::extract::Path<u32>| {
                let barrier = barrier_srv.clone();
                let h701 = hits_701_srv.clone();
                let h704 = hits_704_srv.clone();
                async move {
                    match id {
                        701 => {
                            h701.fetch_add(1, Ordering::SeqCst);
                            // Synchronize with 702 to prove batch items execute concurrently.
                            tokio::time::timeout(Duration::from_secs(2), barrier.wait())
                                .await
                                .expect("701 and 702 must run concurrently");
                            axum::Json(json!({
                                "imdb_id": "tt0701",
                                "overall_imdb_rating": 8.1,
                                "tomatometer": { "score": 79, "state": "certified_fresh" },
                                "popcornmeter": { "score": 96, "state": "verified_hot" },
                                "metacritic_score": 67
                            }))
                        }
                        702 => {
                            tokio::time::timeout(Duration::from_secs(2), barrier.wait())
                                .await
                                .expect("701 and 702 must run concurrently");
                            axum::Json(json!({
                                "imdb_id": "tt0702",
                                "overall_imdb_rating": 7.5,
                                "tomatometer": { "score": 82, "state": "fresh" },
                                "popcornmeter": { "score": 85, "state": "full" },
                                "metacritic_score": 74
                            }))
                        }
                        704 => {
                            h704.fetch_add(1, Ordering::SeqCst);
                            axum::Json(json!({
                                "imdb_id": "tt0704",
                                "overall_imdb_rating": 8.4,
                                "tomatometer": { "score": 88, "state": "fresh" },
                                "popcornmeter": { "score": 90, "state": "verified_hot" },
                                "metacritic_score": 80
                            }))
                        }
                        _ => axum::Json(json!({})),
                    }
                }
            }),
        )
        .route(
            "/meta/tv/{id}/{s}",
            axum::routing::get(
                move |axum::extract::Path((id, _s)): axum::extract::Path<(u32, u32)>| async move {
                    if id == 703 {
                        return axum::Json(json!({
                            "imdb_id": "tt0703",
                            "overall_imdb_rating": 9.0,
                            "episode_imdb_ratings": { "1": 9.2 },
                            "tomatometer": { "score": 91, "state": "certified_fresh" },
                            "popcornmeter": { "score": 94, "state": "verified_hot" },
                            "metacritic_score": 86
                        }));
                    }
                    if id == 705 {
                        return axum::Json(json!({
                            "imdb_id": "tt0705",
                            "overall_imdb_rating": 8.9,
                            "episode_imdb_ratings": { "1": 9.1 },
                            "tomatometer": { "score": 89, "state": "fresh" },
                            "popcornmeter": { "score": 91, "state": "verified_hot" },
                            "metacritic_score": 81
                        }));
                    }
                    axum::Json(json!({}))
                },
            ),
        );

    let slow_hits_704_srv = slow_hits_704.clone();
    let slow_meta_app = axum::Router::new()
        .route(
            "/meta/movie/{id}",
            axum::routing::get(move |axum::extract::Path(id): axum::extract::Path<u32>| {
                let h704 = slow_hits_704_srv.clone();
                async move {
                    if id == 704 {
                        h704.fetch_add(1, Ordering::SeqCst);
                    }
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    axum::Json(json!({
                        "overall_imdb_rating": 1.0
                    }))
                }
            }),
        )
        .route(
            "/meta/tv/{id}/{s}",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                axum::Json(json!({}))
            }),
        );

    let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_port = fast_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(fast_listener, fast_meta_app).await.unwrap() });

    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = slow_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(slow_listener, slow_meta_app).await.unwrap() });

    let state = create_test_state_with_config(Config::for_tests());
    install_http_meta_addon(&state.addon_repo, "org.meta.fast", "Fast Meta", fast_port).await;
    install_http_meta_addon(&state.addon_repo, "org.meta.slow", "Slow Meta", slow_port).await;

    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. Concurrent batch + duplicate item dedupe + early cutoff over slow addon
    let started = std::time::Instant::now();
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(json!({
            "items": [
                { "media_type": "movie", "tmdb_id": 701 },
                { "media_type": "movie", "tmdb_id": 702 },
                { "media_type": "movie", "tmdb_id": 701 },
                { "media_type": "tv", "tmdb_id": 703, "s": 1 }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "early cutoff must not wait for 10s slow addon (took {:?})",
        started.elapsed()
    );
    assert_eq!(fast_hits_701.load(Ordering::SeqCst), 1, "duplicate 701 must fetch only once");
    assert_eq!(body["count"], 4);
    let results = body["results"].as_array().unwrap();
    assert_eq!(results[0]["tmdb_id"], 701);
    assert_eq!(results[2]["tmdb_id"], 701);
    assert_eq!(results[0]["overall_imdb_rating"], 8.1);
    assert_eq!(results[0]["tomatometer"], json!({ "score": 79, "state": "certified_fresh" }));
    assert_eq!(results[0]["popcornmeter"], json!({ "score": 96, "state": "verified_hot" }));
    assert_eq!(results[0]["metacritic_score"], 67);
    assert_eq!(results[0], results[2]);
    assert_eq!(results[1]["overall_imdb_rating"], 7.5);
    assert_eq!(results[3]["overall_imdb_rating"], 9.0);

    // 2. Cache hit check on 704: first call fetches, second hits SQLite cache
    let started_704 = std::time::Instant::now();
    let (rat_status, rat_body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(json!({ "items": [{ "media_type": "movie", "tmdb_id": 704 }] })),
    )
    .await;
    assert_eq!(rat_status, StatusCode::OK);
    assert!(started_704.elapsed() < Duration::from_secs(2));
    assert_eq!(rat_body["results"][0]["imdb_id"], "tt0704");
    assert_eq!(rat_body["results"][0]["overall_imdb_rating"], 8.4);
    assert_eq!(rat_body["results"][0]["tomatometer"], json!({ "score": 88, "state": "fresh" }));
    let slow_before = slow_hits_704.load(Ordering::SeqCst);

    let (rat_status2, rat_body2) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(json!({ "items": [{ "media_type": "movie", "tmdb_id": 704 }] })),
    )
    .await;
    assert_eq!(rat_status2, StatusCode::OK);
    assert_eq!(rat_body2["results"][0]["tomatometer"], json!({ "score": 88, "state": "fresh" }));
    assert_eq!(fast_hits_704.load(Ordering::SeqCst), 1, "ratings must hit cache");
    assert_eq!(slow_hits_704.load(Ordering::SeqCst), slow_before);

    // 3. Ratings endpoint early cutoff for TV season (requires imdb_id + overall + episode ratings)
    let started_705 = std::time::Instant::now();
    let (tv_status, tv_body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(json!({ "items": [{ "media_type": "tv", "tmdb_id": 705, "s": 1 }] })),
    )
    .await;
    assert_eq!(tv_status, StatusCode::OK);
    assert!(started_705.elapsed() < Duration::from_secs(2));
    assert_eq!(tv_body["results"][0]["imdb_id"], "tt0705");
    assert_eq!(tv_body["results"][0]["episode_imdb_ratings"]["1"], 9.1);
}

#[tokio::test]
async fn test_global_js_semaphore_caps_at_ten_and_gives_queued_wave_fresh_timeout() {
    use delulu_core::addons::js::JsAddonInstaller;
    use delulu_core::addons::query::{js_addon_semaphore, MAX_CONCURRENT_JS_ADDONS};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FlightGuard(Arc<AtomicUsize>);
    impl Drop for FlightGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let in_flight_srv = in_flight.clone();
    let max_in_flight_srv = max_in_flight.clone();
    let mock_server = axum::Router::new().route(
        "/sub/{idx}",
        axum::routing::get(move |axum::extract::Path(idx): axum::extract::Path<u32>| {
            let cur = in_flight_srv.clone();
            let max = max_in_flight_srv.clone();
            async move {
                let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(active, Ordering::SeqCst);
                let _guard = FlightGuard(cur);

                // 2.1s < 3.5s per-addon timeout, yet 2 waves = ~4.2s (> old 4s global cutoff).
                tokio::time::sleep(Duration::from_millis(2100)).await;
                axum::Json(vec![SubtitleItem {
                    id: format!("sub_{idx}"),
                    url: format!("https://subs.example.com/js-{idx}.vtt"),
                    lang_code: "en".to_string(),
                    language: "English".to_string(),
                    title: format!("JS Sub {idx}"),
                    format: SubtitleFormat::Vtt,
                    provider: None,
                }])
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, mock_server).await.unwrap() });

    let state = create_test_state_with_config(Config::for_tests());
    let total_js_addons = 12u32;
    for idx in 0..total_js_addons {
        let code = format!(
            r#"module.exports = {{
                getSubtitles: async function(req) {{
                    const resp = await fetch("http://127.0.0.1:{port}/sub/{idx}");
                    return await resp.json();
                }}
            }};"#
        );
        let code_bytes = code.into_bytes();
        let sha = hex::encode(Sha256::digest(&code_bytes));
        let manifest = json!({
            "id": format!("org.test.js.sub.{idx}"),
            "name": format!("JS Sub Addon {idx}"),
            "version": "1.0.0",
            "type": "js",
            "bundle": { "url": format!("http://127.0.0.1:{port}/bundle-{idx}.js"), "sha256": sha },
            "capabilities": ["subtitle"]
        });
        JsAddonInstaller::install_from_manifest_with_fetch(
            manifest,
            None,
            |_| {
                let bytes = code_bytes.clone();
                async move { Ok(bytes) }
            },
            &state.storage,
            &state.addon_repo,
            &state.config,
        )
        .await
        .expect("install js subtitle addon");
    }

    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    let (status, ct, events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/560",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("text/event-stream"));

    let (items, done) = sse_items_and_done(&events, "subtitle");
    assert_eq!(done["status"], "completed");
    assert_eq!(done["degraded"], false, "failures: {:?}", done["failures"]);
    assert_eq!(done["total"], total_js_addons as usize);
    assert_eq!(items.len(), total_js_addons as usize);

    let peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        (1..=MAX_CONCURRENT_JS_ADDONS).contains(&peak),
        "peak concurrent JS addons must be capped at 10, got {peak}"
    );
    assert_eq!(
        js_addon_semaphore().available_permits(),
        MAX_CONCURRENT_JS_ADDONS
    );
}

#[tokio::test]
async fn test_global_local_semaphore_caps_at_five_and_releases_permits() {
    use delulu_core::addons::query::{local_addon_semaphore, MAX_CONCURRENT_LOCAL_ADDONS};

    let state = create_test_state_with_config(Config::for_tests());
    let name = fixture_addon_name();
    let bytes = fixture_addon_bytes();

    for idx in 0..7 {
        let addon_id = format!("dev.delulu.localcap.{idx}");
        let path = state
            .storage
            .save_addon_binary(&addon_id, &name, &bytes)
            .await
            .expect("save binary");
        let sha = LocalAddonVerifier::calculate_file_sha256(&path).expect("hash binary");
        state
            .addon_repo
            .upsert_addon(InstalledAddonRecord {
                uid: delulu_core::addons::compute_addon_uid(AddonType::Local, &addon_id, None),
                addon_id,
                addon_type: AddonType::Local,
                name: format!("Local Cap {idx}"),
                version: "1.0.0".to_string(),
                available_version: None,
                last_update_check_at: 0,
                base_url: None,
                installed_from: None,
                manifest_json: "{}".to_string(),
                is_enabled: true,
                is_installed: true,
                binary_name: Some(name.clone()),
                expected_sha256: Some(sha),
                has_meta_capability: false,
                has_direct_stream_capability: true,
                has_torrent_capability: false,
                has_subtitle_capability: false,
                capabilities: vec!["direct_stream".to_string()],
                api_key_required: false,
                api_key_page_url: None,
                api_key_encrypted: None,
                installed_at: 1000,
                updated_at: 1000,
            })
            .await
            .unwrap();
    }

    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    let (status, ct, events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/561",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("text/event-stream"));

    let (streams, done) = sse_items_and_done(&events, "stream");
    assert_eq!(done["status"], "completed");
    assert_eq!(done["degraded"], false, "failures: {:?}", done["failures"]);
    assert_eq!(done["total"], 7);
    assert_eq!(streams.len(), 7);
    assert_eq!(
        local_addon_semaphore().available_permits(),
        MAX_CONCURRENT_LOCAL_ADDONS
    );
}
