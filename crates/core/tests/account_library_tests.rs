//! The per-profile library.
//!
//! Watchlist, favorites and watch history, and the invariant that all of it is scoped
//! to the profile that wrote it.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_account_watchlist_favorites_watched_lifecycle() {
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

    // An account must exist before a profile can be created under it.
    state
        .account_repo
        .get_or_create_local_account(Some("Test Account".to_string()))
        .await
        .unwrap();

    let created_profile = state
        .profile_repo
        .create_profile(
            "local",
            delulu_core::database::sqlite::traits::CreateProfileDto {
                name: "Sparsho's Profile".to_string(),
                avatar_seed: Some("avatar_vip".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();

    let session = state.session_store.create_session(&created_profile.owner_id, &created_profile.id).await.unwrap();
    let ptoken = session.token.clone();
    let profile_user_id = created_profile.id.clone();

    let router = build_client_router(state.clone());

    // 4. Watchlist: Add movie 550 and TV 1396 under active account
    let add_wl_body = json!({
        "tmdb_id": 550,
        "media_type": "movie",
    });
    let req = Request::builder()
        .uri("/api/v1/watchlist")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_wl_body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["item"]["profile_id"], profile_user_id);
    assert_eq!(val["item"]["tmdb_id"], 550);

    let add_wl_tv = json!({
        "tmdb_id": 1396,
        "media_type": "tv",
    });
    let req = Request::builder()
        .uri("/api/v1/watchlist")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_wl_tv).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Watchlist: Check per-title
    let req = Request::builder()
        .uri("/api/v1/watchlist/check/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], true);

    let req = Request::builder()
        .uri("/api/v1/watchlist/check/movie/999")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], false);

    // Watchlist: List items via unified library endpoint
    let req = Request::builder()
        .uri("/api/v1/library")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["watchlist"].as_array().unwrap().len(), 2);

    // Watchlist: Delete single item
    let req = Request::builder()
        .uri("/api/v1/watchlist/movie/550")
        .header("x-profile-token", &ptoken)
        .method("DELETE")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["deleted"], true);

    // Watchlist: Verify deleted
    let req = Request::builder()
        .uri("/api/v1/watchlist/check/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], false);

    // 5. Favorites: Add TV 1396
    let add_fav_body = json!({
        "tmdb_id": 1396,
        "media_type": "tv",
    });
    let req = Request::builder()
        .uri("/api/v1/favorites")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_fav_body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["item"]["profile_id"], profile_user_id);
    assert_eq!(val["item"]["tmdb_id"], 1396);

    // Favorites: Check per-title
    let req = Request::builder()
        .uri("/api/v1/favorites/check/tv/1396")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_favorite"], true);

    let req = Request::builder()
        .uri("/api/v1/favorites/check/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_favorite"], false);

    // Favorites: List via unified library endpoint
    let req = Request::builder()
        .uri("/api/v1/library")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["favorites"].as_array().unwrap().len(), 1);

    // 6. Watched: Mark movie 550 watched
    let mark_watched_movie = json!({
        "tmdb_id": 550,
        "media_type": "movie",
        "completed": true
    });
    let req = Request::builder()
        .uri("/api/v1/watched")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&mark_watched_movie).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["item"]["profile_id"], profile_user_id);
    assert_eq!(val["item"]["completed"], true);

    // Watched: Mark TV 1396 Season 1 Episode 1 watched
    let mark_watched_tv = json!({
        "tmdb_id": 1396,
        "media_type": "tv",
        "season_number": 1,
        "episode_number": 1,
        "completed": true
    });
    let req = Request::builder()
        .uri("/api/v1/watched")
        .header("x-profile-token", &ptoken)
        .method("POST")
        .header("Authorization", test_bearer())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&mark_watched_tv).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["item"]["season_number"], 1);
    assert_eq!(val["item"]["episode_number"], 1);

    // Watched: Check per-title checks
    let req = Request::builder()
        .uri("/api/v1/watched/check/movie/550")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_watched"], true);

    let req = Request::builder()
        .uri("/api/v1/watched/check/tv/1396?s=1&e=1")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_watched"], true);

    let req = Request::builder()
        .uri("/api/v1/watched/check/tv/1396?s=1&e=2")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_watched"], false);

    // Check overall TV show has been watched (any episode)
    let req = Request::builder()
        .uri("/api/v1/watched/check/tv/1396")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_watched"], true);

    // 7. Unified Library Status: Check TV 1396 S01E01
    // in_watchlist: true (from step 4), is_favorite: true (from step 5), is_watched: true (from step 6)
    let req = Request::builder()
        .uri("/api/v1/library/status/tv/1396?s=1&e=1")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["in_watchlist"], true);
    assert_eq!(val["is_favorite"], true);
    assert_eq!(val["is_watched"], true);

    // Check S01E02: in_watchlist: true, is_favorite: true, is_watched: false
    let req = Request::builder()
        .uri("/api/v1/library/status/tv/1396?s=1&e=2")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], true);
    assert_eq!(val["is_favorite"], true);
    assert_eq!(val["is_watched"], false);

    // 8. Delete Watched Episode single deletion:
    let req = Request::builder()
        .uri("/api/v1/watched/tv/1396?s=1&e=1")
        .header("x-profile-token", &ptoken)
        .method("DELETE")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["deleted"], true);

    // Re-check S01E01 watched: now false!
    let req = Request::builder()
        .uri("/api/v1/watched/check/tv/1396?s=1&e=1")
        .header("x-profile-token", &ptoken)
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["is_watched"], false);

    // 9. Profile Isolation: Under a different profile, TV 1396 library status is all false!
    let other_prof = state
        .profile_repo
        .create_profile(
            "local",
            delulu_core::database::sqlite::traits::CreateProfileDto {
                name: "Other User".to_string(),
                avatar_seed: None,
                pin: None,
            },
        )
        .await
        .unwrap();
    let other_session = state.session_store.create_session(&other_prof.owner_id, &other_prof.id).await.unwrap();
    let other_token = other_session.token;

    let req = Request::builder()
        .uri("/api/v1/library/status/tv/1396?s=1&e=1")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &other_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], false);
    assert_eq!(val["is_favorite"], false);
    assert_eq!(val["is_watched"], false);

    // Request without X-Profile-Token header must return 401 Unauthorized
    let req = Request::builder()
        .uri("/api/v1/library/status/tv/1396?s=1&e=1")
        .method("GET")
        .header("Authorization", test_bearer())
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // But passing Sparsho's valid X-Profile-Token retrieves Sparsho's library status!
    let req = Request::builder()
        .uri("/api/v1/library/status/tv/1396?s=1&e=1")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &ptoken)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["in_watchlist"], true);
    assert_eq!(val["is_favorite"], true);

    // 10. Meta Endpoints: Legacy routes are 404
    let req = Request::builder()
        .uri("/api/v1/meta/movie/550")
        .method("GET")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &ptoken)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 11. Trailers via POST /api/v1/meta/trailers
    let trailers_body = serde_json::json!({
        "items": [
            { "media_type": "movie", "tmdb_id": 550 },
            { "media_type": "movie", "tmdb_id": 680 },
            { "media_type": "movie", "tmdb_id": 13 }
        ]
    });
    let req = Request::builder()
        .uri("/api/v1/meta/trailers")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &ptoken)
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&trailers_body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["count"], 3);
    let results = val["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["tmdb_id"], 550);
    assert_eq!(results[0]["trailers"], json!([]));
    assert_eq!(results[1]["tmdb_id"], 680);
    assert_eq!(results[1]["trailers"], json!([]));
    assert_eq!(results[2]["tmdb_id"], 13);
    assert_eq!(results[2]["trailers"], json!([]));

    // 12. Heterogeneous Mixed (Movie + TV) in ratings via POST /api/v1/meta/ratings
    let batch_mixed = serde_json::json!({
        "items": [
            { "media_type": "movie", "tmdb_id": 550 },
            { "media_type": "tv", "tmdb_id": 1396, "s": 1 }
        ]
    });
    let req = Request::builder()
        .uri("/api/v1/meta/ratings")
        .method("POST")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &ptoken)
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&batch_mixed).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["count"], 2);
    let results = val["results"].as_array().unwrap();
    assert_eq!(results[0]["tmdb_id"], 550);
    assert_eq!(results[0]["media_type"], "movie");
    assert_eq!(results[0]["overall_imdb_rating"], json!(null));
    assert_eq!(results[1]["tmdb_id"], 1396);
    assert_eq!(results[1]["media_type"], "tv");
    assert_eq!(results[1]["s"], 1);
    assert_eq!(results[1]["overall_imdb_rating"], json!(null));
}
