//! Integration tests for JavaScript Addon Lifecycle (Phase 2):
//! - Atomic installation from manifest
//! - Author SHA-256 verification and corruption refusal
//! - Path resolution & pre-flight anti-tampering guard
//! - Ghost uninstall recovery and boot reconciliation
//! - Clean storage uninstallation

mod common;

use common::prelude::*;
use delulu_core::addons::js::{
    reconcile_installed_js_addons, resolve_bundle, JsAddonInstaller,
};
use sha2::Digest;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn test_atomic_install_with_author_sha256_verification() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    let bundle_code = b"console.log('Hello Delulu Scraper'); export default {};";
    let valid_sha = sha256_hex(bundle_code);

    let manifest_val = json!({
        "id": "org.delulu.stream-scraper",
        "name": "Stream Scraper JS",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.delulu.org/addons/scraper/bundle.js",
            "sha256": valid_sha
        },
        "capabilities": ["direct_stream", "torrent"]
    });

    // 1. Install using mock network fetch returning matching bytes
    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_val.clone(),
        Some("https://cdn.delulu.org/addons/scraper/manifest.json".to_string()),
        |_url| async { Ok(bundle_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install should succeed");

    assert_eq!(record.addon_id, "org.delulu.stream-scraper");
    assert_eq!(record.addon_type, AddonType::Js);
    assert_eq!(record.binary_name.as_deref(), Some("bundle.js"));
    assert_eq!(record.expected_sha256.as_deref(), Some(valid_sha.as_str()));
    assert!(record.has_direct_stream_capability);
    assert!(record.has_torrent_capability);
    assert!(!record.has_meta_capability);
    assert!(record.is_installed);
    assert!(record.is_enabled);

    // 2. Verify file exists on disk under storage/addons/js/org.delulu.stream-scraper/bundle.js
    let bundle_path = storage
        .js_addon_bundle_path("org.delulu.stream-scraper")
        .expect("bundle path");
    assert!(bundle_path.is_file());
    let saved_bytes = tokio::fs::read(&bundle_path).await.expect("read saved bundle");
    assert_eq!(saved_bytes, bundle_code);

    // 3. Verify record in database
    let fetched = addon_repo
        .get_addon(AddonType::Js, "org.delulu.stream-scraper")
        .await
        .unwrap()
        .expect("addon in repo");
    assert_eq!(fetched.addon_id, "org.delulu.stream-scraper");
    assert_eq!(fetched.expected_sha256.as_deref(), Some(valid_sha.as_str()));
}

#[tokio::test]
async fn test_refuses_corrupted_bundle_and_leaves_no_disk_or_db_state() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    let genuine_code = b"// Genuine author code";
    let genuine_sha = sha256_hex(genuine_code);

    let tampered_code = b"// Malicious tampered code injected over network";

    let manifest_val = json!({
        "id": "org.delulu.tampered-scraper",
        "name": "Tampered Scraper",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.delulu.org/addons/tampered/bundle.js",
            "sha256": genuine_sha
        },
        "capabilities": ["meta"]
    });

    // Attempt install with network returning mismatched bytes
    let err = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_val,
        Some("https://cdn.delulu.org/addons/tampered/manifest.json".to_string()),
        |_url| async { Ok(tampered_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect_err("install must fail due to SHA-256 mismatch");

    assert!(
        err.to_string().contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {err}"
    );

    // Verify NO file on disk
    let bundle_path = storage
        .js_addon_bundle_path("org.delulu.tampered-scraper")
        .expect("bundle path");
    assert!(!bundle_path.exists(), "no file should be saved on disk");

    // Verify NO row in database
    let in_db = addon_repo
        .get_addon(AddonType::Js, "org.delulu.tampered-scraper")
        .await
        .unwrap();
    assert!(in_db.is_none(), "no database record should be created");
}

#[tokio::test]
async fn test_resolve_bundle_and_preflight_anti_tamper_guard() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    let original_code = b"export default { name: 'MyScraper' };";
    let original_sha = sha256_hex(original_code);

    let manifest_val = json!({
        "id": "org.delulu.verified-scraper",
        "name": "Verified Scraper",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.delulu.org/bundle.js",
            "sha256": original_sha
        },
        "capabilities": ["subtitle"]
    });

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_val,
        None,
        |_| async { Ok(original_code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .expect("install ok");

    // 1. Resolve bundle and verify integrity -> succeeds
    let resolved = resolve_bundle(&record, &storage).expect("resolve bundle ok");
    let verified_code = resolved
        .read_and_verify()
        .await
        .expect("preflight check ok");
    assert_eq!(verified_code, "export default { name: 'MyScraper' };");

    // 2. Simulate offline tampering on disk (attacker alters 1 byte in bundle.js)
    let bundle_path = storage
        .js_addon_bundle_path(&record.addon_id)
        .expect("path");
    tokio::fs::write(&bundle_path, b"export default { name: 'HackedScraper' };")
        .await
        .expect("tamper file");

    // 3. Pre-flight check MUST refuse to execute tampered code
    let tamper_err = resolved
        .read_and_verify()
        .await
        .expect_err("preflight anti-tamper must trigger");

    match tamper_err {
        AppError::TamperedBinary { addon_id, expected, actual } => {
            assert_eq!(addon_id, "org.delulu.verified-scraper");
            assert_eq!(expected, original_sha);
            assert_ne!(actual, original_sha);
        }
        other => panic!("expected AppError::TamperedBinary, got: {other}"),
    }
}

#[tokio::test]
async fn test_ghost_uninstall_reconciliation_and_restoration() {
    let db = DbManager::new_in_memory().expect("in-memory db");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let temp_storage = tempfile::tempdir().expect("tempdir");
    let storage = FileStorageManager::new(temp_storage.path()).expect("storage init");
    let config = Config::for_tests();

    let code = b"// Normal JS Code";
    let sha = sha256_hex(code);

    let manifest_val = json!({
        "id": "org.delulu.ghost-target",
        "name": "Ghost Target",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.delulu.org/bundle.js",
            "sha256": sha
        },
        "capabilities": ["meta"],
        "apiKey": {
            "required": true,
            "pageUrl": "https://example.com/api-key"
        }
    });

    let record = JsAddonInstaller::install_from_manifest_with_fetch(
        manifest_val,
        None,
        |_| async { Ok(code.to_vec()) },
        &storage,
        &addon_repo,
        &config,
    )
    .await
    .unwrap();

    // Set an encrypted API key
    addon_repo
        .set_addon_api_key(AddonType::Js, &record.addon_id, Some("encrypted_secret_123"))
        .await
        .unwrap();

    // Initial state: installed = true
    let before = addon_repo
        .get_addon(AddonType::Js, &record.addon_id)
        .await
        .unwrap()
        .unwrap();
    assert!(before.is_installed);
    assert_eq!(
        before.api_key_encrypted.as_deref(),
        Some("encrypted_secret_123")
    );

    // 1. Ghost uninstall: delete bundle.js from disk (simulates user or antivirus deletion)
    let bundle_path = storage.js_addon_bundle_path(&record.addon_id).unwrap();
    tokio::fs::remove_file(&bundle_path).await.unwrap();
    assert!(!bundle_path.exists());

    // 2. Reconcile on boot
    let demoted = reconcile_installed_js_addons(&addon_repo, &storage)
        .await
        .unwrap();
    assert_eq!(demoted, vec!["org.delulu.ghost-target"]);

    // 3. Database state must be demoted, but settings & API keys survive!
    let after_reconcile = addon_repo
        .get_addon(AddonType::Js, &record.addon_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !after_reconcile.is_installed,
        "is_installed must be false after ghost deletion"
    );
    assert_eq!(
        after_reconcile.api_key_encrypted.as_deref(),
        Some("encrypted_secret_123"),
        "API key must be preserved for easy reinstall"
    );

    // 4. Reconcile again: idempotent
    let demoted_again = reconcile_installed_js_addons(&addon_repo, &storage)
        .await
        .unwrap();
    assert!(demoted_again.is_empty(), "idempotent reconciliation");

    // 5. Clean storage deletion: folder was left behind, so deleting it removes it
    let cleaned = storage.delete_addon_js_dir(&record.addon_id).await.unwrap();
    assert!(cleaned, "directory should be removed");
    assert!(!storage.js_addon_dir(&record.addon_id).unwrap().exists());

    // Calling delete again should return false since directory is already gone
    let cleaned_again = storage.delete_addon_js_dir(&record.addon_id).await.unwrap();
    assert!(!cleaned_again, "already deleted directory returns false");
}

#[tokio::test]
async fn test_rest_api_js_addon_install_and_uninstall() {
    let bundle_code = b"console.log('Rest API JS bundle test');";
    let bundle_sha = sha256_hex(bundle_code);

    let mock_cdn = axum::Router::new().route(
        "/bundle.js",
        axum::routing::get(|| async {
            (
                [("content-type", "application/javascript")],
                bundle_code.to_vec(),
            )
        }),
    );
    let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_port = cdn_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(cdn_listener, mock_cdn).await.unwrap();
    });

    let config = Config::for_tests();
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;

    // 1. POST /api/v1/addons/js -> 201 Created
    let manifest_dto = json!({
        "manifest": {
            "id": "org.delulu.rest-js",
            "name": "REST JS Addon",
            "version": "1.0.0",
            "type": "js",
            "bundle": {
                "url": format!("http://127.0.0.1:{cdn_port}/bundle.js"),
                "sha256": bundle_sha
            },
            "capabilities": ["meta", "direct_stream"]
        }
    });

    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/addons/js",
        &test_bearer(),
        &session,
        Some(manifest_dto),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "got: {status} {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["event"], "addon_installed");
    assert_eq!(body["addon"]["addon_id"], "org.delulu.rest-js");
    assert_eq!(body["addon"]["type"], "js");

    // 2. GET /api/v1/addons/js/org.delulu.rest-js -> 200 OK
    let (status, body) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/addons/js/org.delulu.rest-js",
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["addon"]["addon_id"], "org.delulu.rest-js");
    assert_eq!(body["addon"]["is_installed"], true);

    // 3. DELETE /api/v1/addons/js/org.delulu.rest-js -> 200 OK (Uninstall)
    let (status, body) = send_json_with_session(
        &router,
        "DELETE",
        "/api/v1/addons/js/org.delulu.rest-js",
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "got: {status} {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["event"], "addon_uninstalled");
    assert_eq!(body["binary_deleted"], true);

    // 4. GET /api/v1/addons/js/org.delulu.rest-js -> 404 Not Found after deletion
    let (status, _) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/addons/js/org.delulu.rest-js",
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

