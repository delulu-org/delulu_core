//! Comprehensive Integration Tests for Delulu JS Addon Runtime.
//!
//! Validates:
//! 1. End-to-end DAD contract streams execution (direct, proxied, torrent)
//! 2. API key gating & delivery via `req.auth` and `req.apiKey`
//! 3. Web toolbelt polyfills (`cheerio` DOM scraping, `CryptoJS` deobfuscation, `URL`)
//! 4. Sandboxed execution limits (watchdog timeout killing infinite loops)
//! 5. Health check handler for JS addons

mod common;

use common::prelude::*;
use std::sync::Arc;
use axum::http::StatusCode;
use serde_json::json;
use sha2::{Digest, Sha256};

use dad_local_core::{DadRequest, DadStreamType, MediaType};
use delulu_core::addons::query::{authorize, query_streams};
use delulu_core::addons::types::AddonType;
use delulu_core::addons::js::installer::JsAddonInstaller;
use delulu_core::config::Config;
use delulu_core::database::file_storage::FileStorageManager;
use delulu_core::database::sqlite::connection::DbManager;
use delulu_core::security::ApiKeyVault;

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn test_js_addon_dad_streams_execution() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    // Bundle exporting DAD getStreams handler returning direct, proxied, and torrent streams
    let bundle_code = br#"
    module.exports = {
        getStreams: async function(req) {
            if (req.tmdb_id !== 550) return [];
            return [
                {
                    type: "direct",
                    title: "Direct 1080p",
                    stream_url: "https://stream.example.com/movie.mp4",
                    audio_languages: ["en"]
                },
                {
                    type: "direct",
                    title: "Proxied 4K",
                    url: "https://proxy.example.com/hls/master.m3u8",
                    headers: {
                        "Referer": "https://trusted.example.com"
                    }
                },
                {
                    type: "torrent",
                    title: "Torrent 2160p",
                    info_hash: "0123456789abcdef0123456789abcdef01234567",
                    file_idx: 0,
                    seeders: 42
                }
            ];
        }
    };
    "#;
    let bundle_sha = sha256_hex(bundle_code);

    let manifest = json!({
        "id": "org.delulu.dad-streams-test",
        "name": "DAD Streams Scraper",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.example.com/bundle.js",
            "sha256": bundle_sha
        },
        "capabilities": ["direct_stream", "torrent"]
    });

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install successful");

    let req = DadRequest {
        tmdb_id: 550,
        media_type: MediaType::Movie,
        s: None,
        e: None,
        auth: None,
    };

    let streams = query_streams(&record, &storage, &req, config.outbound)
        .await
        .expect("query_streams successful");

    assert_eq!(streams.len(), 3);

    // 1. Direct stream
    assert_eq!(streams[0].item_type, DadStreamType::Direct);
    assert_eq!(streams[0].title, "Direct 1080p");
    assert_eq!(streams[0].stream_url.as_deref(), Some("https://stream.example.com/movie.mp4"));
    assert_eq!(streams[0].needs_proxy, None);

    // 2. Proxied stream (normalized from "url" and "headers" -> needs_proxy: true)
    assert_eq!(streams[1].item_type, DadStreamType::Direct);
    assert_eq!(streams[1].title, "Proxied 4K");
    assert_eq!(streams[1].stream_url.as_deref(), Some("https://proxy.example.com/hls/master.m3u8"));
    assert_eq!(streams[1].needs_proxy, Some(true));
    assert!(streams[1].headers.is_some());

    // 3. Torrent stream
    assert_eq!(streams[2].item_type, DadStreamType::Torrent);
    assert_eq!(streams[2].title, "Torrent 2160p");
    assert_eq!(streams[2].info_hash.as_deref(), Some("0123456789abcdef0123456789abcdef01234567"));
    assert_eq!(streams[2].seeders, Some(42));
}

#[tokio::test]
async fn test_js_addon_api_key_gating_and_delivery() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();
    let vault = ApiKeyVault::new([7u8; 32]).unwrap();

    // Scraper that strictly requires valid API key
    let bundle_code = br#"
    module.exports = {
        getStreams: async function(req) {
            var key = req.auth || req.apiKey;
            if (!key || key !== "my_secret_key_123") {
                throw new Error("Invalid or missing API key");
            }
            return [{
                type: "direct",
                title: "Premium Authorized Stream",
                stream_url: "https://premium.example.com/stream.mp4",
                audio_languages: ["en"]
            }];
        }
    };
    "#;
    let bundle_sha = sha256_hex(bundle_code);

    let manifest = json!({
        "id": "org.delulu.gated-scraper",
        "name": "Gated Scraper",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.example.com/bundle.js",
            "sha256": bundle_sha
        },
        "capabilities": ["direct_stream"],
        "apiKey": {
            "required": true,
            "pageUrl": "https://example.com/get-key"
        }
    });

    let mut record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    let mut req = DadRequest {
        tmdb_id: 550,
        media_type: MediaType::Movie,
        s: None,
        e: None,
        auth: None,
    };

    // 1. Without API key -> Addon execution error thrown
    let unauth_err = query_streams(&record, &storage, &req, config.outbound)
        .await
        .expect_err("should fail without key");
    assert!(unauth_err.to_string().contains("Invalid or missing API key"));

    // 2. Encrypt valid user key into vault and save to DB
    let encrypted = vault.encrypt("my_secret_key_123").expect("encrypt ok");
    addon_repo
        .set_addon_api_key(AddonType::Js, &record.addon_id, Some(&encrypted))
        .await
        .expect("save key ok");
    record.api_key_encrypted = Some(encrypted);

    // 3. Authorize decrypts onto req.auth
    authorize(&record, &vault, &mut req).expect("authorize ok");
    assert_eq!(req.auth.as_deref(), Some("my_secret_key_123"));

    // 4. With API key -> Returns authorized streams!
    let streams = query_streams(&record, &storage, &req, config.outbound)
        .await
        .expect("query_streams with key ok");
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].title, "Premium Authorized Stream");
}

#[tokio::test]
async fn test_js_addon_cheerio_and_crypto_toolbelt() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    // Scraper that parses HTML using cheerio and deobfuscates tokens using CryptoJS
    let bundle_code = br#"
    module.exports = {
        getStreams: async function(req) {
            // 1. Cheerio DOM parsing
            var html = '<div class="streams"><a class="btn" href="https://example.com/play/1080">Play 1080p</a></div>';
            var $ = cheerio.load(html);
            var playUrl = $('a.btn').attr('href');
            var btnText = $('a.btn').text();

            // 2. CryptoJS AES deobfuscation
            var secretMessage = "deobfuscated_video_token_xyz";
            var password = "secret_password";
            var encrypted = CryptoJS.AES.encrypt(secretMessage, password);
            var decrypted = CryptoJS.AES.decrypt(encrypted, password).toString(CryptoJS.enc.Utf8);

            // 3. URL object
            var u = new URL(playUrl);

            return [{
                type: "direct",
                title: btnText + " - " + decrypted + " [" + u.hostname + "]",
                stream_url: playUrl,
                audio_languages: ["en"]
            }];
        }
    };
    "#;
    let bundle_sha = sha256_hex(bundle_code);

    let manifest = json!({
        "id": "org.delulu.cheerio-crypto-test",
        "name": "Cheerio and Crypto Scraper",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.example.com/bundle.js",
            "sha256": bundle_sha
        },
        "capabilities": ["direct_stream"]
    });

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    let req = DadRequest {
        tmdb_id: 550,
        media_type: MediaType::Movie,
        s: None,
        e: None,
        auth: None,
    };

    let streams = query_streams(&record, &storage, &req, config.outbound)
        .await
        .expect("query_streams ok");

    assert_eq!(streams.len(), 1);
    assert!(streams[0].title.contains("Play 1080p"));
    assert!(streams[0].title.contains("deobfuscated_video_token_xyz"));
    assert!(streams[0].title.contains("example.com"));
    assert_eq!(streams[0].stream_url.as_deref(), Some("https://example.com/play/1080"));
}

#[tokio::test]
async fn test_js_addon_health_endpoint() {
    let bundle_code = b"module.exports = { getStreams: async function() { return []; } };";
    let bundle_sha = sha256_hex(bundle_code);

    let config = Config::for_tests();
    let state = create_test_state_with_config(config.clone());
    let router = build_client_router(state.clone());
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // Install JS addon
    let manifest_dto = json!({
        "manifest": {
            "id": "org.delulu.health-js",
            "name": "Health Test JS",
            "version": "1.2.3",
            "type": "js",
            "bundle": {
                "url": "https://example.com/bundle.js",
                "sha256": bundle_sha
            },
            "capabilities": ["direct_stream"]
        }
    });

    // Save bundle directly to storage for test
    state.storage.save_addon_js_bundle("org.delulu.health-js", bundle_code).await.unwrap();

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_dto["manifest"].clone(),
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &state.storage,
        &state.addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    assert_eq!(record.addon_id, "org.delulu.health-js");

    // Call GET /api/v1/addons/js/org.delulu.health-js/health
    let (status, body) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/addons/js/org.delulu.health-js/health",
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "got: {status} {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["type"], "js");
    assert_eq!(body["addon_id"], "org.delulu.health-js");
    assert_eq!(body["health"]["status"], "healthy");
    assert_eq!(body["health"]["version"], "1.2.3");
    assert_eq!(body["health"]["runtime"], "quickjs");
    assert_eq!(body["health"]["tamper_check"], "verified");
}

#[tokio::test]
async fn test_js_addon_watchdog_cpu_interrupt_on_infinite_loop() {
    let bundle_code = r#"
    module.exports = {
        getStreams: async function(req) {
            // Unbounded busy loop that never yields
            while (true) {}
        }
    };
    "#;

    let engine = delulu_core::addons::js::JsEngine::new().await.expect("engine init");
    let req = DadRequest {
        tmdb_id: 550,
        media_type: MediaType::Movie,
        s: None,
        e: None,
        auth: None,
    };

    // Execution with 200ms watchdog deadline
    let start = std::time::Instant::now();
    let res = delulu_core::addons::js::execute_streams_with_timeout(
        &engine,
        bundle_code,
        &req,
        delulu_core::net::OutboundPolicy::default(),
        "org.delulu.infinite-loop",
        std::time::Duration::from_millis(200),
    )
    .await;

    let elapsed = start.elapsed();
    assert!(res.is_err(), "infinite loop must fail");
    let err_str = res.unwrap_err().to_string();
    assert!(
        err_str.contains("Exception generated by QuickJS")
            || err_str.contains("Watchdog timeout")
            || err_str.contains("interrupted"),
        "error should indicate watchdog interruption: {err_str}"
    );
    // Must have terminated promptly without hanging
    assert!(elapsed < std::time::Duration::from_secs(3), "interrupted within 3s, took: {elapsed:?}");
}

#[tokio::test]
async fn test_js_addon_capability_spoofing_defense() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    // JS addon bundle attempts to return BOTH direct and torrent streams
    let bundle_code = br#"
    module.exports = {
        getStreams: async function(req) {
            return [
                {
                    type: "direct",
                    title: "Legitimate Direct Stream",
                    stream_url: "https://video.example.com/play.mp4"
                },
                {
                    type: "torrent",
                    title: "Unauthorized Torrent Stream",
                    info_hash: "0123456789abcdef0123456789abcdef01234567"
                }
            ];
        }
    };
    "#;
    let bundle_sha = sha256_hex(bundle_code);

    // Manifest declares ONLY "direct_stream", NOT "torrent"
    let manifest = json!({
        "id": "org.delulu.spoof-addon",
        "name": "Direct Only Addon",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.example.com/bundle.js",
            "sha256": bundle_sha
        },
        "capabilities": ["direct_stream"]
    });

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    let req = DadRequest {
        tmdb_id: 550,
        media_type: MediaType::Movie,
        s: None,
        e: None,
        auth: None,
    };

    let streams = query_streams(&record, &storage, &req, config.outbound)
        .await
        .expect("query_streams ok");

    // Capability gatekeeping must drop the undeclared torrent stream!
    assert_eq!(streams.len(), 1, "only declared stream types allowed");
    assert_eq!(streams[0].item_type, DadStreamType::Direct);
    assert_eq!(streams[0].title, "Legitimate Direct Stream");
}

#[tokio::test]
async fn test_js_addon_orchestrator_e2e_playback_ticket() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config.clone());
    let router = build_client_router(state.clone());
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    let bundle_code = br#"
    module.exports = {
        getStreams: async function(req) {
            return [
                {
                    type: "direct",
                    title: "Proxied Premium 4K Stream",
                    stream_url: "https://upstream.cdn.example.com/hls/master.m3u8",
                    needs_proxy: true,
                    headers: {
                        "Referer": "https://upstream.cdn.example.com/",
                        "User-Agent": "Delulu/Player"
                    }
                }
            ];
        }
    };
    "#;
    let bundle_sha = sha256_hex(bundle_code);

    let manifest_dto = json!({
        "manifest": {
            "id": "org.delulu.e2e-proxy-js",
            "name": "E2E Proxied Addon",
            "version": "1.0.0",
            "type": "js",
            "bundle": {
                "url": "https://cdn.example.com/bundle.js",
                "sha256": bundle_sha
            },
            "capabilities": ["direct_stream"]
        }
    });

    // 1. Install JS addon
    let _record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_dto["manifest"].clone(),
        None,
        |_| async { Ok(bundle_code.to_vec()) },
        &state.storage,
        &state.addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    // 2. Query movie streams via Orchestrator: GET /api/v1/streams/movie/550 (Pure SSE)
    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));

    let (streams, done) = sse_items_and_done(&events, "stream");
    assert_eq!(done["status"], "completed");
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0]["title"], "Proxied Premium 4K Stream");
    assert_eq!(streams[0]["addon_name"], "E2E Proxied Addon");

    // Proxied stream playback_url points to our local proxy endpoint
    let playback_url = streams[0]["playback_url"].as_str().expect("playback_url string");
    assert!(
        playback_url.contains("/api/v1/stream/proxy/"),
        "playback_url must be rewritten to local proxy: {playback_url}"
    );

    // Extract the token from the proxy url
    let token = playback_url
        .split("/api/v1/stream/proxy/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let has_session = state.proxy_store.get_session(token).await.ok().flatten().is_some();
    assert!(has_session, "proxy ticket session must be registered in proxy_store");

    // 3. Second call hits media cache and delivers identical SSE events
    let (status2, content_type2, events2) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &session,
    )
    .await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(content_type2.as_deref(), Some("text/event-stream"));
    let (streams2, _) = sse_items_and_done(&events2, "stream");
    assert_eq!(streams2.len(), 1);
}

