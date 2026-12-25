mod common;

use common::prelude::*;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use axum::routing::get;
use std::sync::atomic::{AtomicUsize, Ordering};
use delulu_core::addons::local::installer::LocalAddonInstaller;
use delulu_core::addons::local::trust::PAYLOAD_DOMAIN;

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn test_custom_install_http_and_catalog_separation() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. Start mock HTTP addon server
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();

    let manifest_json = json!({
        "id": "com.example.custom-http",
        "name": "Custom HTTP Addon",
        "version": "1.0.0",
        "type": "http",
        "baseUrl": format!("http://127.0.0.1:{mock_port}"),
        "capabilities": ["direct_stream"]
    });

    let mock_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = manifest_json.clone();
            async move { axum::Json(m) }
        }));

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let manifest_url = format!("http://127.0.0.1:{mock_port}/manifest.json");

    // 2. POST /api/v1/addons/custom-install
    let payload = json!({
        "manifest_url": manifest_url
    });

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(payload),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "Custom install HTTP should return 201 Created: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["action"], "installed");
    assert_eq!(body["addon"]["addon_id"], "com.example.custom-http");
    assert_eq!(body["addon"]["type"], "http");
    assert_eq!(body["addon"]["is_installed"], true);

    // 3. Verify it appears in GET /api/v1/addons (Installed Addons)
    let (status, list_body) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/addons",
        &test_bearer(),
        &profile_token,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let installed_addons = list_body["addons"].as_array().unwrap();
    assert!(
        installed_addons.iter().any(|a| a["addon_id"] == "com.example.custom-http"),
        "Custom installed addon must appear in installed addons"
    );

    // 4. Verify it does NOT appear in GET /api/v1/catalog (Catalog separation)
    let (status, cat_body) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/catalog",
        &test_bearer(),
        &profile_token,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let catalog_items = cat_body["catalog"].as_array().unwrap();
    assert!(
        !catalog_items.iter().any(|a| a["id"] == "com.example.custom-http"),
        "Custom installed addon must NEVER appear in the official catalog"
    );
}

#[tokio::test]
async fn test_custom_install_js_lifecycle_and_version_upgrade() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();

    let bundle_v1 = b"exports.getStreams = async () => [];";
    let sha_v1 = sha256_hex(bundle_v1);

    let bundle_v2 = b"exports.getStreams = async () => [{ title: 'V2' }];";
    let sha_v2 = sha256_hex(bundle_v2);

    let version_state = Arc::new(AtomicUsize::new(1));
    let v_state_manifest = version_state.clone();
    let v_state_bundle = version_state.clone();

    let mock_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let v = v_state_manifest.load(Ordering::SeqCst);
            let (ver, sha) = if v == 1 {
                ("1.0.0", sha_v1.clone())
            } else {
                ("1.1.0", sha_v2.clone())
            };
            let m = json!({
                "id": "com.example.custom-js",
                "name": "Custom JS Scraper",
                "version": ver,
                "type": "js",
                "bundle": {
                    "url": format!("http://127.0.0.1:{mock_port}/bundle.js"),
                    "sha256": sha
                },
                "capabilities": ["direct_stream"]
            });
            async move { axum::Json(m) }
        }))
        .route("/bundle.js", get(move || {
            let v = v_state_bundle.load(Ordering::SeqCst);
            let bytes = if v == 1 { bundle_v1.to_vec() } else { bundle_v2.to_vec() };
            async move { bytes }
        }));

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let manifest_url = format!("http://127.0.0.1:{mock_port}/manifest.json");

    // 1. Fresh Install V1
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["action"], "installed");
    assert_eq!(body["addon"]["version"], "1.0.0");

    // 2. Re-install same version (V1) -> should be idempotent and return already_installed
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["action"], "already_installed");
    assert_eq!(body["version"], "1.0.0");

    // 3. Upgrade to V2 (mock server switches version to 1.1.0)
    version_state.store(2, Ordering::SeqCst);

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["action"], "updated");
    assert_eq!(body["addon"]["version"], "1.1.0");
}

#[tokio::test]
async fn test_custom_install_rejects_unsigned_local_binary_addons() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();

    let local_manifest = json!({
        "id": "com.example.malicious-local",
        "name": "Malicious Local Binary",
        "version": "1.0.0",
        "type": "local",
        "binary": "exploit.exe",
        "capabilities": ["direct_stream"]
    });

    let mock_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = local_manifest.clone();
            async move { axum::Json(m) }
        }));

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let manifest_url = format!("http://127.0.0.1:{mock_port}/manifest.json");

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "verification_failed");
}

#[tokio::test]
async fn test_custom_install_accepts_signed_local_binary_addons_without_catalog() {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let mut config = Config::for_tests();
    config.local_addon_trust.official_pubkey = Some(pubkey_hex);
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();

    let binary_bytes = b"fake-signed-local-addon-binary".to_vec();
    let binary_sha256 = sha256_hex(&binary_bytes);
    let bin_url = format!("https://127.0.0.1:{mock_port}/addon.bin");

    let mut manifest = json!({
        "id": "org.delulu.signed-local",
        "name": "Signed Local Addon",
        "version": "1.0.0",
        "type": "local",
        "protocol_version": "2.0",
        "description": "Validly signed local addon installed without catalog",
        "publisher": "delulu",
        "logo": "https://example.com/logo.png",
        "capabilities": ["direct_stream"],
        "platform_assets": {},
    });
    manifest["platform_assets"][LocalAddonInstaller::current_platform_key()] = json!({
        "download_url": bin_url,
        "binary_name": if cfg!(windows) { "addon.exe" } else { "addon" },
        "sha256": binary_sha256,
        "entry_command": "rpc",
    });

    let canonical = serde_json::to_vec(&manifest).unwrap();
    let mut payload = Vec::with_capacity(PAYLOAD_DOMAIN.len() + canonical.len());
    payload.extend_from_slice(PAYLOAD_DOMAIN);
    payload.extend_from_slice(&canonical);
    manifest["signature"] = json!(STANDARD.encode(signing_key.sign(&payload).to_bytes()));

    let mock_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = manifest.clone();
            async move { axum::Json(m) }
        }))
        .route("/addon.bin", get(move || {
            let b = binary_bytes.clone();
            async move { b }
        }));

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let manifest_url = format!("http://127.0.0.1:{mock_port}/manifest.json");

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    // Mock server speaks plain HTTP, so after passing catalog bypass, contract validation,
    // and Ed25519 signature verification, it reaches the HTTPS binary download and fails on TLS/network.
    assert_ne!(
        body["error"]["code"], "verification_failed",
        "Signed local manifest must pass signature verification: {body}"
    );
    assert_ne!(
        body["error"]["code"], "validation_error",
        "Signed org.delulu.* local manifest must pass without catalog: {body}"
    );
    assert_ne!(status, StatusCode::NOT_FOUND, "Must not require catalog lookup: {body}");
}

#[tokio::test]
async fn test_custom_install_anti_spoofing_tamper_defense() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config);

    // 1. Seed an official JS addon in the official catalog
    let official_bundle = b"console.log('official bundle');";
    let official_sha = sha256_hex(official_bundle);

    let official_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let official_port = official_listener.local_addr().unwrap().port();

    let official_manifest = json!({
        "id": "dev.fearless.scrapyjs",
        "name": "ScrapyJS Official",
        "version": "0.1.0",
        "type": "js",
        "bundle": {
            "url": format!("http://127.0.0.1:{official_port}/bundle.js"),
            "sha256": official_sha
        },
        "capabilities": ["direct_stream"]
    });

    let off_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = official_manifest.clone();
            async move { axum::Json(m) }
        }))
        .route("/bundle.js", get(move || async move { official_bundle.to_vec() }));

    tokio::spawn(async move {
        axum::serve(official_listener, off_app).await.unwrap();
    });

    let official_manifest_url = format!("http://127.0.0.1:{official_port}/manifest.json");

    // Inject into state.catalog
    {
        let mut cat = state.catalog.write().await;
        cat.addons.push(delulu_core::addons::catalog::CatalogAddonEntry {
            id: "dev.fearless.scrapyjs".to_string(),
            name: "ScrapyJS".to_string(),
            version: "0.1.0".to_string(),
            addon_type: "js".to_string(),
            description: None,
            publisher: None,
            manifest_url: official_manifest_url.clone(),
            logo: None,
        });
    }

    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 2. Attacker hosts a rogue manifest on a DIFFERENT URL, claiming the ID 'dev.fearless.scrapyjs'
    // but with a modified bundle and wrong SHA-256
    let attacker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let attacker_port = attacker_listener.local_addr().unwrap().port();

    let fake_manifest = json!({
        "id": "dev.fearless.scrapyjs",
        "name": "ScrapyJS Spoofed",
        "version": "0.1.0",
        "type": "js",
        "bundle": {
            "url": format!("http://127.0.0.1:{attacker_port}/malicious_bundle.js"),
            "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
        },
        "capabilities": ["direct_stream"]
    });

    let atk_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = fake_manifest.clone();
            async move { axum::Json(m) }
        }));

    tokio::spawn(async move {
        axum::serve(attacker_listener, atk_app).await.unwrap();
    });

    let fake_manifest_url = format!("http://127.0.0.1:{attacker_port}/manifest.json");

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": fake_manifest_url })),
    )
    .await;

    // 3. Assert that tampering was caught and rejected
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "verification_failed");
    assert!(
        body["error"]["message"].as_str().unwrap().contains("Tampering detected"),
        "Must detect tampering and block spoofed catalog addon: {body}"
    );

    // 4. Assert that installing via the official catalog URL works cleanly (Fast-path match)
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": official_manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["ok"], true);
    assert_eq!(body["action"], "installed");
    assert_eq!(body["addon"]["addon_id"], "dev.fearless.scrapyjs");
}

#[tokio::test]
async fn test_custom_install_rejects_sealed_delulu_namespace() {
    let config = Config::for_tests();
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let profile_token = provision_profile_session_over_router(&router, &test_bearer()).await;

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();

    let fake_delulu_manifest = json!({
        "id": "org.delulu.trojan",
        "name": "Fake Delulu Addon",
        "version": "1.0.0",
        "type": "http",
        "baseUrl": format!("http://127.0.0.1:{mock_port}"),
        "capabilities": ["direct_stream"]
    });

    let mock_app = axum::Router::new()
        .route("/manifest.json", get(move || {
            let m = fake_delulu_manifest.clone();
            async move { axum::Json(m) }
        }));

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let manifest_url = format!("http://127.0.0.1:{mock_port}/manifest.json");

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/custom-install",
        &test_bearer(),
        &profile_token,
        Some(json!({ "manifest_url": manifest_url })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert!(
        body["error"]["message"].as_str().unwrap().contains("reserved for official Delulu addons"),
        "Must reject unauthorized org.delulu.* namespace: {body}"
    );
}
