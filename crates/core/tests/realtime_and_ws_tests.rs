use std::sync::Arc;
use std::time::Duration;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::Message;

use delulu_core::config::Config;
use delulu_core::database::sqlite::connection::DbManager;
use delulu_core::database::sqlite::repositories::{
    InMemoryProfileSessionStore, SqliteAddonRepository, SqliteContinueWatchingRepository,
    SqliteFavoritesRepository, SqliteProfileRepository, SqliteWatchedRepository,
    SqliteWatchlistRepository,
};
use delulu_core::database::sqlite::traits::{
    AccountRepository, AddonRepository, ProfileRepository, ProfileSessionStore,
};
use delulu_core::database::file_storage::FileStorageManager;
use delulu_core::net::OutboundPolicy;
use delulu_core::orchestrator::AddonOrchestrator;
use delulu_core::security::ApiKeyVault;
use delulu_core::server::{build_app_router, AppState, RealtimeHub};

async fn spawn_test_server() -> (String, String, String, Arc<RealtimeHub>) {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let account_repo = Arc::new(delulu_core::database::SqliteAccountRepository::new(db.clone()));
    let storage_dir = tempfile::tempdir().unwrap();
    let storage = FileStorageManager::new(storage_dir.path()).unwrap();
    let catalog = Arc::new(tokio::sync::RwLock::new(delulu_core::addons::catalog::AddonCatalogStore::default()));
    let vault = Arc::new(ApiKeyVault::new([0x33u8; 32]).unwrap());
    let cache = delulu_core::orchestrator::MediaCacheManager::new(db.clone());
    let proxy_store = Arc::new(delulu_core::proxy::StreamProxyStore::new());
    let torrent_store = Arc::new(delulu_core::torrent::TorrentStreamStore::new());
    let torrent_engine = Arc::new(delulu_core::torrent::TorrentEngine::new(torrent_store.clone()));
    let orchestrator = Arc::new(AddonOrchestrator::new(
        addon_repo.clone(),
        vault.clone(),
        storage.clone(),
        OutboundPolicy::PERMISSIVE,
        cache,
        proxy_store.clone(),
        torrent_store.clone(),
    ));

    let profile_repo: Arc<dyn ProfileRepository> =
        Arc::new(SqliteProfileRepository::new(db.clone(), vault.clone()));
    let session_store: Arc<dyn ProfileSessionStore> =
        Arc::new(InMemoryProfileSessionStore::new(vault.clone()));
    let continue_watching_repo =
        Arc::new(SqliteContinueWatchingRepository::new(db.clone()));
    let watchlist_repo = Arc::new(SqliteWatchlistRepository::new(db.clone()));
    let favorites_repo = Arc::new(SqliteFavoritesRepository::new(db.clone()));
    let watched_repo = Arc::new(SqliteWatchedRepository::new(db.clone()));
    let realtime_hub = Arc::new(RealtimeHub::new());

    let mut config = Config::for_tests();
    config.auth_token = Some("delulu-dev-token-secret-32-chars-long!".to_string());
    let config = Arc::new(config);

    // An account must exist before it can own a profile.
    account_repo
        .get_or_create_local_account(Some("Test Account".to_string()))
        .await
        .unwrap();
    // Create root profile and session
    let root_profile = profile_repo.ensure_root_profile("local", "Test Owner").await.unwrap();
    let session = session_store.create_session(&root_profile.owner_id, &root_profile.id).await.unwrap();

    let state = AppState {
        account_repo,
        addon_repo,
        profile_repo,
        session_store,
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
        realtime_hub: realtime_hub.clone(),
        config: config.clone(),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    };

    let router = build_app_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    config.endpoint.set_bound_port(addr.port());

    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    (
        format!("http://{}", addr),
        "delulu-dev-token-secret-32-chars-long!".to_string(),
        session.token,
        realtime_hub,
    )
}

fn make_ws_request(
    ws_base: &str,
    token: &str,
    profile_token: &str,
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut req = format!("{}/api/v1/ws", ws_base)
        .into_client_request()
        .expect("valid ws request");
    req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
    );
    req.headers_mut().insert(
        HeaderName::from_static("x-profile-token"),
        HeaderValue::from_str(profile_token).unwrap(),
    );
    req
}

#[tokio::test]
async fn test_ws_auth_rejection_missing_or_invalid_tokens() {
    let (base_url, token, profile_token, _hub) = spawn_test_server().await;
    let ws_base = base_url.replace("http://", "ws://");

    // 1. Missing both tokens -> Rejected
    let url = format!("{}/api/v1/ws", ws_base);
    let res = connect_async(&url).await;
    assert!(res.is_err(), "Connecting without tokens must fail");

    // 2. Missing profile token -> Rejected
    let mut req = format!("{}/api/v1/ws", ws_base)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
    );
    let res = connect_async(req).await;
    assert!(res.is_err(), "Connecting without profile token must fail");

    // 3. Forged profile token -> Rejected
    let mut req = format!("{}/api/v1/ws", ws_base)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
    );
    req.headers_mut().insert(
        HeaderName::from_static("x-profile-token"),
        HeaderValue::from_static("forged.token.here"),
    );
    let res = connect_async(req).await;
    assert!(res.is_err(), "Connecting with forged token must fail");

    // 4. Query string authentication must be REJECTED (regression test for Issue 1)
    let query_url = format!("{}/api/v1/ws?token={}&profile_token={}", ws_base, token, profile_token);
    let query_res = connect_async(&query_url).await;
    assert!(
        query_res.is_err(),
        "Connecting with query params only must be rejected after removing query auth"
    );
}

#[tokio::test]
async fn test_ws_subprotocol_auth() {
    let (base_url, token, profile_token, _hub) = spawn_test_server().await;
    let ws_base = base_url.replace("http://", "ws://");
    let mut req = format!("{}/api/v1/ws", ws_base)
        .into_client_request()
        .expect("valid ws request");
    req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_str(&format!("bearer.{}, profile.{}", token, profile_token)).unwrap(),
    );
    let (mut ws_stream, resp) = connect_async(req)
        .await
        .expect("WebSocket connection should succeed with subprotocol auth");

    // Verify subprotocol response header is echoed
    assert!(resp.headers().contains_key(header::SEC_WEBSOCKET_PROTOCOL));

    ws_stream.close(None).await.ok();
}

#[tokio::test]
async fn test_ws_connection_and_ping_pong() {
    let (base_url, token, profile_token, _hub) = spawn_test_server().await;
    let ws_base = base_url.replace("http://", "ws://");

    let (mut ws_stream, _) = connect_async(make_ws_request(&ws_base, &token, &profile_token))
        .await
        .expect("WebSocket connection should succeed with valid tokens");

    // Send Ping
    let ping_msg = json!({ "type": "ping" });
    ws_stream
        .send(Message::Text(ping_msg.to_string().into()))
        .await
        .expect("Send ping");

    // Receive Pong
    let resp = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
        .await
        .expect("Timeout waiting for pong")
        .expect("Some message")
        .expect("Valid WS message");

    match resp {
        Message::Text(text) => {
            let val: Value = serde_json::from_str(&text).expect("Valid JSON");
            assert_eq!(val["type"], "pong");
            assert!(val["timestamp"].is_number());
        }
        other => panic!("Expected text message, got {:?}", other),
    }

    ws_stream.close(None).await.ok();
}

#[tokio::test]
async fn test_ws_push_only_ignores_client_write_frames() {
    let (base_url, token, profile_token, _hub) = spawn_test_server().await;
    let ws_base = base_url.replace("http://", "ws://");

    let (mut client, _) = connect_async(make_ws_request(&ws_base, &token, &profile_token))
        .await
        .unwrap();

    // 1. A playback-write frame is no longer a recognised client message: the
    //    write path is REST-only, so the socket must never act on it.
    let progress_msg = json!({
        "type": "progress",
        "data": {
            "tmdb_id": 550,
            "media_type": "movie",
            "current_time_sec": 450.5,
            "duration_sec": 8400.0,
            "playback_url": "http://127.0.0.1/video.mp4"
        }
    });
    client
        .send(Message::Text(progress_msg.to_string().into()))
        .await
        .unwrap();

    // 2. Ping immediately after: the very next frame must be the pong, which
    //    proves the progress frame produced no broadcast/response of its own.
    client
        .send(Message::Text(json!({ "type": "ping" }).to_string().into()))
        .await
        .unwrap();

    let frame = tokio::time::timeout(Duration::from_secs(3), client.next())
        .await
        .expect("Timeout waiting for pong")
        .expect("Some message")
        .expect("Valid WS frame");

    match frame {
        Message::Text(text) => {
            let val: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(val["type"], "pong", "write frames must not be answered");
        }
        other => panic!("Expected text pong, got {:?}", other),
    }

    // 3. Nothing was persisted — GET must 404 because no WS write ever happened.
    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{}/api/v1/continue-watching/movie/550", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("X-Profile-Token", &profile_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        404,
        "a WS progress frame must never write progress"
    );

    client.close(None).await.ok();
}

#[tokio::test]
async fn test_ws_torrent_stats_subscription_and_push() {
    let (base_url, token, profile_token, hub) = spawn_test_server().await;
    let ws_base = base_url.replace("http://", "ws://");

    let (mut client, _) = connect_async(make_ws_request(&ws_base, &token, &profile_token)).await.unwrap();

    let torrent_hash = "41662580170068800539bb4c46f32e99d497ad3d";

    // Subscribe to torrent
    client
        .send(Message::Text(
            json!({
                "type": "subscribe",
                "topic": format!("torrent:{}", torrent_hash)
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    // Receive initial response / stats
    let mut received_subscribed = false;
    for _ in 0..2 {
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_secs(3), client.next()).await
        {
            let val: Value = serde_json::from_str(&text).unwrap();
            if val["type"] == "subscribed" {
                received_subscribed = true;
            }
        }
    }
    assert!(received_subscribed, "Must receive subscribed ack");

    // Server pushes live telemetry
    hub.broadcast_torrent_stats(
        torrent_hash,
        &delulu_core::torrent::TorrentStats {
            info_hash: torrent_hash.to_string(),
            file_idx: 0,
            status: "streaming".to_string(),
            peers: 24,
            download_speed_bps: 10_500_000,
            upload_speed_bps: 1_200_000,
            downloaded_bytes: 200_000_000,
            total_bytes: Some(1_500_000_000),
            progress_percent: 13.33,
        },
    );

    // Client receives push!
    let stats_frame = tokio::time::timeout(Duration::from_secs(3), client.next())
        .await
        .expect("Timeout waiting for live stats")
        .expect("Some message")
        .expect("Valid frame");

    match stats_frame {
        Message::Text(text) => {
            let val: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(val["type"], "torrent_stats");
            assert_eq!(val["data"]["peers"], 24);
            assert_eq!(val["data"]["download_speed_bps"], 10_500_000);
            assert_eq!(val["data"]["status"], "streaming");
        }
        other => panic!("Expected stats frame, got {:?}", other),
    }

    client.close(None).await.ok();
}

#[tokio::test]
async fn test_continue_watching_put_is_write_through() {
    let (base_url, token, profile_token, _hub) = spawn_test_server().await;
    let http = reqwest::Client::new();

    // 1. The single authoritative write over REST PUT
    let put_resp: Value = http
        .put(format!("{}/api/v1/continue-watching", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("X-Profile-Token", &profile_token)
        .json(&json!({
            "tmdb_id": 777,
            "media_type": "movie",
            "current_time_sec": 3600.0,
            "duration_sec": 10140.0,
            "playback_url": "http://127.0.0.1/interstellar.mp4"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(put_resp["ok"], true);
    assert_eq!(put_resp["record"]["tmdb_id"], 777);

    // 2. No flush step: the write is synchronous, so a read must already see it.
    let get_resp: Value = http
        .get(format!("{}/api/v1/continue-watching/movie/777", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("X-Profile-Token", &profile_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(get_resp["ok"], true);
    assert_eq!(get_resp["item"]["tmdb_id"], 777);
    assert_eq!(get_resp["item"]["current_time_sec"], 3600.0);
}
