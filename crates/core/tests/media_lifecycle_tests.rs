//! Continue-watching and smart resume playback.
//!
//! Progress is written by the REST surface alone and pushed over the realtime channel;
//! these tests pin the lifecycle of a viewing session.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_continue_watching_lifecycle_and_smart_resume_playback() {
    // 1. Mock Addon Server providing streams (1080p, 4k) and subtitles
    let mock_addon_app = axum::Router::new()
        .route(
            "/manifest.json",
            axum::routing::get(|| async {
                axum::Json(json!({
                    "id": "org.delulu.smart_streamer",
                    "name": "Smart Streamer Addon",
                    "version": "1.0.0",
                    "catalogs": [],
                    "resources": ["stream", "subtitles"],
                    "types": ["movie", "tv"]
                }))
            }),
        )
        .route(
            "/streams/movie/550",
            axum::routing::get(|| async {
                let mut s_1080 =
                    StreamItem::direct("Movie 1080p Web-DL", "https://cdn.mock/video_1080p.mp4");
                s_1080.resolution = Some("1080p".to_string());
                s_1080.media_format = Some("mp4".to_string());
                s_1080.codec = Some("H264".to_string());
                s_1080.size_gb = Some(2.1);
                s_1080.audio_languages = vec!["en".to_string()];
                s_1080.subtitles = Some(vec![SubtitleItem {
                    id: "sub_en".to_string(),
                    url: "https://cdn.mock/subtitles/en.vtt".to_string(),
                    lang_code: "en".to_string(),
                    language: "English".to_string(),
                    title: "English Embedded".to_string(),
                    format: SubtitleFormat::Vtt,
                    provider: Some("SmartStreamer".to_string()),
                }]);

                let mut s_4k = StreamItem::direct("Movie 4K UHD", "https://cdn.mock/video_4k.mp4");
                s_4k.resolution = Some("4k".to_string());
                s_4k.media_format = Some("mp4".to_string());
                s_4k.codec = Some("HEVC".to_string());
                s_4k.size_gb = Some(8.5);
                s_4k.audio_languages = vec!["en".to_string()];

                axum::Json(vec![s_1080, s_4k])
            }),
        )
        .route(
            "/subtitles/movie/550",
            axum::routing::get(|| async {
                axum::Json(vec![SubtitleItem {
                    id: "sub_es".to_string(),
                    url: "https://cdn.mock/subtitles/es.srt".to_string(),
                    lang_code: "es".to_string(),
                    language: "Spanish".to_string(),
                    title: "Spanish External".to_string(),
                    format: SubtitleFormat::Srt,
                    provider: Some("SmartStreamer".to_string()),
                }])
            }),
        )
        .route(
            "/streams/tv/1399/1/2",
            axum::routing::get(|| async {
                let mut s_tv =
                    StreamItem::direct("GOT S01E02 1080p", "https://cdn.mock/got_s01e02.mp4");
                s_tv.resolution = Some("1080p".to_string());
                s_tv.media_format = Some("mp4".to_string());
                s_tv.codec = Some("H264".to_string());
                s_tv.size_gb = Some(1.5);
                s_tv.audio_languages = vec!["en".to_string()];
                axum::Json(vec![s_tv])
            }),
        )
        .route(
            "/subtitles/tv/1399/1/2",
            axum::routing::get(|| async {
                let empty: Vec<SubtitleItem> = Vec::new();
                axum::Json(empty)
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{}", port);
    tokio::spawn(async move {
        axum::serve(listener, mock_addon_app).await.unwrap();
    });

    // 2. Setup AppState
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let temp_dir = tempfile::tempdir().expect("temp storage dir");
    let storage = FileStorageManager::new(temp_dir.path()).expect("storage init");

    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let continue_watching_repo: Arc<dyn ContinueWatchingRepository> =
        Arc::new(SqliteContinueWatchingRepository::new(db.clone()));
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
        continue_watching_repo: continue_watching_repo.clone(),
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

    // An account must exist before it can own a profile: profiles are never
    // created implicitly alongside an account.
    state
        .account_repo
        .get_or_create_local_account(Some("Test Account".to_string()))
        .await
        .unwrap();
    let root_prof = state.profile_repo.ensure_root_profile("local", "Test User").await.unwrap();
    let session = state.session_store.create_session(&root_prof.owner_id, &root_prof.id).await.unwrap();
    let ptoken = session.token.clone();

    let router = build_client_router(state);

    // 3. Install Addon
    let addon_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            "org.delulu.smart_streamer",
            Some(&format!("{base_url}/manifest.json")),
        ),
        addon_id: "org.delulu.smart_streamer".to_string(),
        addon_type: AddonType::Http,
        name: "Smart Streamer Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(base_url.clone()),
        installed_from: Some(format!("{base_url}/manifest.json")),
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: true,
        capabilities: vec!["stream".to_string(), "subtitles".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };
    addon_repo.upsert_addon(addon_record).await.unwrap();

    // User discovers streams on shelf. The stream-declared English subtitle is
    // indexed as a subtitle link, alongside the subtitle addon's Spanish track.
    let (streams_status, streams_ct, streams_events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &ptoken,
    )
    .await;
    assert_eq!(streams_status, StatusCode::OK);
    assert_eq!(streams_ct.as_deref(), Some("text/event-stream"));
    let (initial_streams, _) = sse_items_and_done(&streams_events, "stream");
    assert!(!initial_streams.is_empty());
    assert!(initial_streams[0].get("subtitles").is_none());

    // Subtitles arrive via Pure SSE: both the stream-declared en.vtt and the addon's es.srt.
    let (sub_status, sub_ct, sub_events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &ptoken,
    )
    .await;
    assert_eq!(sub_status, StatusCode::OK);
    assert_eq!(sub_ct.as_deref(), Some("text/event-stream"));
    let (subs, _) = sse_items_and_done(&sub_events, "subtitle");
    assert_eq!(subs.len(), 2);

    // 4. Test 1: PUT /api/v1/continue-watching (Heartbeat tick: Movie 550 at 300s of 7200s = ~4.16%)
    let heartbeat_payload = json!({
        "media_type": "movie",
        "tmdb_id": 550,
        "current_time_sec": 300.0,
        "duration_sec": 7200.0
    });

    let put_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&heartbeat_payload).unwrap()))
        .unwrap();

    let put_resp = router.clone().oneshot(put_req).await.unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_body = to_bytes(put_resp.into_body(), usize::MAX).await.unwrap();
    let put_val: serde_json::Value = serde_json::from_slice(&put_body).unwrap();
    let record = &put_val["record"];
    assert_eq!(record["media_type"], "movie");
    assert_eq!(record["tmdb_id"], 550);
    assert_eq!(record["current_time_sec"], 300.0);
    assert_eq!(record["duration_sec"], 7200.0);
    assert!((record["progress_percentage"].as_f64().unwrap() - 4.1666).abs() < 0.1);
    assert!(record.get("playback_url").is_none() || record["playback_url"].is_null());

    // 5. Test 2: GET /api/v1/continue-watching (Shelf list returns data only, not stream items)
    let list_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();

    let list_resp = router.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = to_bytes(list_resp.into_body(), usize::MAX).await.unwrap();
    let list_val: serde_json::Value = serde_json::from_slice(&list_body).unwrap();
    let list_arr = list_val["items"].as_array().unwrap();
    assert_eq!(list_arr.len(), 1);
    assert_eq!(list_arr[0]["tmdb_id"], 550);
    assert_eq!(list_arr[0]["current_time_sec"], 300.0);
    assert!(list_arr[0].get("playback_url").is_none() || list_arr[0]["playback_url"].is_null());

    // 6. Test 3: GET /api/v1/continue-watching/movie/550 (Single item data)
    let get_req = Request::builder()
        .uri("/api/v1/continue-watching/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();

    let get_resp = router.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_body = to_bytes(get_resp.into_body(), usize::MAX).await.unwrap();
    let get_val: serde_json::Value = serde_json::from_slice(&get_body).unwrap();
    assert_eq!(get_val["item"]["tmdb_id"], 550);
    assert_eq!(get_val["item"]["current_time_sec"], 300.0);

    // 7. Test 4: Verify deprecated /playback endpoint is removed (returns 404 NOT FOUND)
    let resume_req = Request::builder()
        .uri("/api/v1/continue-watching/movie/550/playback")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();

    let resume_resp = router.clone().oneshot(resume_req).await.unwrap();
    assert_eq!(resume_resp.status(), StatusCode::NOT_FOUND);

    // 8. Test 5: Standard stream playback pipeline (streams fetched by standard stream endpoint)
    // The player reads the saved progress timestamp (300.0s) from continue-watching,
    // and queries the standard stream endpoint for fresh stream links.
    let (play_status, play_ct, play_events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &ptoken,
    )
    .await;
    assert_eq!(play_status, StatusCode::OK);
    assert_eq!(play_ct.as_deref(), Some("text/event-stream"));
    let (fetched_streams, _) = sse_items_and_done(&play_events, "stream");
    assert!(!fetched_streams.is_empty(), "Must return playable stream items");
    assert!(
        fetched_streams[0]["playback_url"]
            .as_str()
            .unwrap()
            .contains("http"),
        "Stream item contains valid playback_url"
    );

    // 9. Test 6: Additional item progress tracking (Movie 999)
    let movie_999_payload = json!({
        "media_type": "movie",
        "tmdb_id": 999,
        "current_time_sec": 1500.0,
        "duration_sec": 6000.0
    });

    let put_999_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&movie_999_payload).unwrap()))
        .unwrap();

    let put_999_resp = router.clone().oneshot(put_999_req).await.unwrap();
    assert_eq!(put_999_resp.status(), StatusCode::OK);

    // 10. Test 7: TV Show Support with Season & Episode
    let tv_payload = json!({
        "media_type": "tv",
        "tmdb_id": 1399,
        "season_number": 1,
        "episode_number": 2,
        "current_time_sec": 420.0,
        "duration_sec": 3600.0
    });

    let tv_put_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&tv_payload).unwrap()))
        .unwrap();
    let tv_put_resp = router.clone().oneshot(tv_put_req).await.unwrap();
    assert_eq!(tv_put_resp.status(), StatusCode::OK);

    let tv_get_req = Request::builder()
        .uri("/api/v1/continue-watching/tv/1399?s=1&e=2")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let tv_get_resp = router.clone().oneshot(tv_get_req).await.unwrap();
    assert_eq!(tv_get_resp.status(), StatusCode::OK);
    let tv_get_val: serde_json::Value =
        serde_json::from_slice(&to_bytes(tv_get_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(tv_get_val["item"]["current_time_sec"], 420.0);
    assert_eq!(tv_get_val["item"]["season_number"], 1);
    assert_eq!(tv_get_val["item"]["episode_number"], 2);

    // Verify TV playback endpoint is also 404
    let tv_resume_req = Request::builder()
        .uri("/api/v1/continue-watching/tv/1399/playback?s=1&e=2")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let tv_resume_resp = router.clone().oneshot(tv_resume_req).await.unwrap();
    assert_eq!(tv_resume_resp.status(), StatusCode::NOT_FOUND);

    // 11. Test 8: Auto-completion drop-off (> 95% progress)
    // Update Movie 550 to 98% watched
    let completed_payload = json!({
        "media_type": "movie",
        "tmdb_id": 550,
        "current_time_sec": 7100.0,
        "duration_sec": 7200.0
    });

    let comp_put_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&completed_payload).unwrap()))
        .unwrap();
    let comp_put_resp = router.clone().oneshot(comp_put_req).await.unwrap();
    assert_eq!(comp_put_resp.status(), StatusCode::OK);

    // Check shelf list: Movie 550 has dropped off because progress >= 95.0%!
    let shelf_req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let shelf_resp = router.clone().oneshot(shelf_req).await.unwrap();
    let shelf_val: serde_json::Value =
        serde_json::from_slice(&to_bytes(shelf_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let remaining_ids: Vec<u64> = shelf_val["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["tmdb_id"].as_u64().unwrap())
        .collect();
    assert!(
        !remaining_ids.contains(&550),
        "Movie 550 should drop off shelf after 95% completion"
    );
    assert!(
        remaining_ids.contains(&999),
        "Movie 999 should still be on shelf"
    );

    // 12. Test 9: DELETE /api/v1/continue-watching/movie/999
    let del_req = Request::builder()
        .uri("/api/v1/continue-watching/movie/999")
        .header("x-profile-token", &ptoken)
        .method("DELETE")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let del_resp = router.clone().oneshot(del_req).await.unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    // Verify 404 for deleted movie
    let get_deleted_req = Request::builder()
        .uri("/api/v1/continue-watching/movie/999")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let get_deleted_resp = router.clone().oneshot(get_deleted_req).await.unwrap();
    assert_eq!(get_deleted_resp.status(), StatusCode::NOT_FOUND);
}
