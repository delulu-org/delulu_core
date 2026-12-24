//! Tests for the Watched-aligned Watched Hierarchy, Playback Upgrade, and Tolerant Library APIs.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_watched_watched_hierarchy_and_playback_lifecycle() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let temp_dir = tempfile::tempdir().expect("temp storage dir");
    let storage = FileStorageManager::new(temp_dir.path()).expect("storage init");

    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let continue_watching_repo = Arc::new(SqliteContinueWatchingRepository::new(db.clone()));
    let watchlist_repo = Arc::new(SqliteWatchlistRepository::new(db.clone()));
    let favorites_repo = Arc::new(SqliteFavoritesRepository::new(db.clone()));
    let watched_repo = Arc::new(SqliteWatchedRepository::new(db.clone()));

    let catalog = Arc::new(RwLock::new(AddonCatalogStore::default()));
    let vault = Arc::new(ApiKeyVault::new([0x42; 32]).expect("vault init"));
    let cache = MediaCacheManager::new(db.clone());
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
        addon_repo,
        profile_repo: Arc::new(SqliteProfileRepository::new(db.clone(), vault.clone())),
        session_store: Arc::new(InMemoryProfileSessionStore::new(vault.clone())),
        continue_watching_repo,
        watchlist_repo,
        favorites_repo,
        watched_repo,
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

    state
        .account_repo
        .get_or_create_local_account(Some("Watched Test Account".to_string()))
        .await
        .unwrap();

    let created_profile = state
        .profile_repo
        .create_profile(
            "local",
            delulu_core::database::sqlite::traits::CreateProfileDto {
                name: "Mahin".to_string(),
                avatar_seed: Some("avatar_mahin".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();

    let session = state
        .session_store
        .create_session(&created_profile.owner_id, &created_profile.id)
        .await
        .unwrap();
    let ptoken = session.token.clone();
    let router = build_client_router(state.clone());

    // 1. Postel's Law: Add to watchlist with extra season/episode fields (must succeed & save title)
    let add_wl_tolerant = json!({
        "tmdb_id": 550,
        "media_type": "movie",
        "season": 1,
        "episode": 1,
        "extra_junk": "ignored"
    });
    let req = Request::builder()
        .uri("/api/v1/library/watchlist")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_wl_tolerant).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Add to favorites with tolerant title
    let add_fav_tolerant = json!({
        "tmdb_id": 550,
        "media_type": "movie",
    });
    let req = Request::builder()
        .uri("/api/v1/library/favorites")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_fav_tolerant).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Fast Index: GET /api/v1/library/ids
    let req = Request::builder()
        .uri("/api/v1/library/ids")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["watchlist"], json!(["movie:550"]));
    assert_eq!(val["favorites"], json!(["movie:550"]));

    // 4. Batch Watched Mutation: Mark TV 1399 S01E01 and S01E02 as watched
    let batch_mark = json!({
        "media_type": "tv",
        "tmdb_id": 1399,
        "action": "mark",
        "items": [
            { "season": 1, "episode": 1 },
            { "season": 1, "episode": 2 }
        ]
    });
    let req = Request::builder()
        .uri("/api/v1/watched/mutate")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&batch_mark).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["count"], 2);

    // 5. Query Meta Status: GET /api/v1/meta_status/tv/1399
    let req = Request::builder()
        .uri("/api/v1/meta_status/tv/1399")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], false);
    assert_eq!(val["is_favorite"], false);
    assert_eq!(val["watched"]["title_watched"], false);
    assert_eq!(val["watched"]["episodes"]["1"], json!([1, 2]));

    // 6. Continue Watching: In-progress tick (15% progress) creates continue watching record
    let cw_tick = json!({
        "tmdb_id": 550,
        "media_type": "movie",
        "current_time_sec": 150.0,
        "duration_sec": 1000.0,
    });
    let req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cw_tick).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["status"], "in_progress");

    // 7. Continue Watching: Auto-upgrade on >= 90% completion
    let cw_finish = json!({
        "tmdb_id": 550,
        "media_type": "movie",
        "current_time_sec": 950.0,
        "duration_sec": 1000.0,
    });
    let req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cw_finish).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["status"], "completed");
    assert_eq!(val["upgraded_to_watched"], true);

    // Verify movie 550 is now watched
    let req = Request::builder()
        .uri("/api/v1/meta_status/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["watched"]["title_watched"], true);

    // 8. Rewatch Protection: Rewatching movie 550 at 25% does NOT reset watched to false
    let rewatch_tick = json!({
        "tmdb_id": 550,
        "media_type": "movie",
        "current_time_sec": 250.0,
        "duration_sec": 1000.0,
    });
    let req = Request::builder()
        .uri("/api/v1/continue-watching")
        .header("x-profile-token", &ptoken)
        .method("PUT")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&rewatch_tick).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["status"], "in_progress");

    // Movie 550 MUST still be watched!
    let req = Request::builder()
        .uri("/api/v1/meta_status/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["watched"]["title_watched"], true);

    // 9. Batch Meta Status: POST /api/v1/meta_status/batch
    let batch_meta_req = json!({
        "keys": ["movie:550", "tv:1399", "movie:99999"]
    });
    let req = Request::builder()
        .uri("/api/v1/meta_status/batch")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&batch_meta_req).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["statuses"]["movie:550"]["in_watchlist"], true);
    assert_eq!(val["statuses"]["movie:550"]["is_favorite"], true);
    assert_eq!(val["statuses"]["tv:1399"]["in_watchlist"], false);
    assert_eq!(val["statuses"]["movie:99999"]["in_watchlist"], false);
    // Ensure title_watched is NOT in batch response as requested
    assert!(val["statuses"]["movie:550"].get("title_watched").is_none());
}

