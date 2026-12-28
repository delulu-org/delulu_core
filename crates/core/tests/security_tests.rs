//! Anti-tamper verification, the API-key vault, and vault key identity.
//!
//! The master key does triple duty - vault encryption, PIN peppering and session-token
//! signing - so how the core reacts to a changed or unreadable key is security-relevant
//! behaviour, not an edge case.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_anti_tamper_guard_rejects_modified_binary() {
    let mut file = NamedTempFile::new().expect("create temp file");
    file.write_all(b"original legit binary content")
        .expect("write bytes");
    file.flush().expect("flush");

    let legitimate_hash =
        LocalAddonVerifier::calculate_file_sha256(file.path()).expect("calculate sha256");

    file.write_all(b" - MALICIOUS INJECTION")
        .expect("tamper with binary");
    file.flush().expect("flush");

    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "protocol_version": "2.0",
        "method": "healthCheck",
        "params": {}
    });

    let result = AddonProcessRunner::execute(
        file.path(),
        &legitimate_hash,
        "dev.fearless.traileroo",
        &payload,
        Duration::from_secs(1),
    )
    .await;

    match result {
        Err(AppError::TamperedBinary {
            addon_id,
            expected,
            actual,
        }) => {
            assert_eq!(addon_id, "dev.fearless.traileroo");
            assert_eq!(expected, legitimate_hash);
            assert_ne!(actual, legitimate_hash);
        }
        other => panic!("Expected AppError::TamperedBinary, got {:?}", other),
    }
}

#[tokio::test]
async fn test_api_key_vault_and_repository_persistence() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAddonRepository::new(db);
    let vault = ApiKeyVault::new([0x42; 32]).expect("vault init");

    let gated_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, "dev.fearless.rosseta", None),
        addon_id: "dev.fearless.rosseta".to_string(),
        addon_type: AddonType::Local,
        name: "Rosseta".to_string(),
        version: "0.2.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: r#"{"id":"dev.fearless.rosseta","api_key":{"required":true,"page_url":"https://example.com/keys"}}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_subtitle_capability: true,
        capabilities: vec!["subtitle".to_string()],
        api_key_required: true,
        api_key_page_url: Some("https://example.com/keys".to_string()),
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };

    assert!(
        !gated_record.is_authorized(),
        "Gated addon without key must not be authorized"
    );
    repo.upsert_addon(gated_record.clone())
        .await
        .expect("upsert gated record");

    let original_raw_key = "hLsOm4k8gIB6cDk7dFYpnBF1njnCtZZJ";
    let encrypted_ciphertext = vault
        .encrypt(original_raw_key)
        .expect("encryption succeeds");
    assert_ne!(encrypted_ciphertext, original_raw_key);

    repo.set_addon_api_key(
        AddonType::Local,
        "dev.fearless.rosseta",
        Some(&encrypted_ciphertext),
    )
    .await
    .expect("set api key");

    let fetched = repo
        .get_addon(AddonType::Local, "dev.fearless.rosseta")
        .await
        .expect("fetch addon")
        .unwrap();
    assert!(
        fetched.is_authorized(),
        "Gated addon with encrypted key must be authorized"
    );
    assert_eq!(
        fetched.api_key_encrypted,
        Some(encrypted_ciphertext.clone())
    );

    // Decrypt key
    let decrypted = vault
        .decrypt(&fetched.api_key_encrypted.unwrap())
        .expect("decryption succeeds");
    assert_eq!(decrypted, original_raw_key);

    // Re-upserting addon must preserve existing encrypted key (not overwrite with None)
    repo.upsert_addon(gated_record)
        .await
        .expect("re-upsert record");
    let fetched_again = repo
        .get_addon(AddonType::Local, "dev.fearless.rosseta")
        .await
        .expect("fetch again")
        .unwrap();
    assert!(fetched_again.is_authorized());
    assert_eq!(fetched_again.api_key_encrypted, Some(encrypted_ciphertext));
}

#[test]
fn test_in_memory_keystore_is_stable_within_a_process() {
    use delulu_core::security::keyring::{InMemoryKeyStore, KeyStore};

    let store = InMemoryKeyStore::new();
    let first = store.get_or_create_key().unwrap();
    assert_eq!(store.get_or_create_key().unwrap(), first);

    let fixed = [7u8; 32];
    assert_eq!(
        InMemoryKeyStore::with_key(fixed)
            .get_or_create_key()
            .unwrap(),
        fixed
    );

    // Two fresh stores must not share key material.
    assert_ne!(
        InMemoryKeyStore::new().get_or_create_key().unwrap(),
        InMemoryKeyStore::new().get_or_create_key().unwrap()
    );
}

#[tokio::test]
async fn test_phase1_gap_f_vault_key_regeneration_flags_reenter() {
    use delulu_core::addons::AddonType;
    use delulu_core::database::sqlite::traits::InstalledAddonRecord;
    use delulu_core::security::ApiKeyVault;

    let config = delulu_core::config::Config::for_tests();

    let state = create_test_state_with_config(config);

    // Encrypt an API key with Vault 1 (Key A)
    let key_a = [0x11u8; 32];
    let vault_a = ApiKeyVault::new(key_a).unwrap();
    let encrypted_val = vault_a.encrypt("my-secret-tmdb-key").unwrap();

    // Store record in repo
    let record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, "test.addon.vault", None),
        addon_id: "test.addon.vault".to_string(),
        addon_type: AddonType::Local,
        name: "Test Vault Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: true,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["meta".to_string()],
        api_key_required: true,
        api_key_page_url: None,
        api_key_encrypted: Some(encrypted_val),
        installed_at: 1000,
        updated_at: 1000,
    };
    state.addon_repo.upsert_addon(record).await.unwrap();

    // Now test with state.vault which has Key B (freshly generated key)
    // The server must not panic and must flag the addon as "API key must be re-entered"
    let app = delulu_core::server::build_app_router(state);

    // The addon surface is profile-scoped, so onboard first and carry the
    // session on the request below.
    let profile_token = provision_profile_session_over_router(&app, &test_bearer()).await;

    let req = Request::builder()
        .uri("/api/v1/addons")
        .method("GET")
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json_val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let addons = json_val["addons"].as_array().unwrap();
    let target = addons
        .iter()
        .find(|a| a["addon_id"] == "test.addon.vault")
        .unwrap();
    assert_eq!(target["is_authorized"], false);
    assert_eq!(target["api_key_status"], "API key must be re-entered");
}

// ── Over a real socket ──────────────────────────────────────────────────────
//
// The test above assembles a state by hand. This one boots a real core, seeds a
// row the way an older installation would have left it, and asks the API what
// it makes of it.

#[tokio::test]
async fn test_over_http_an_unreadable_stored_key_is_reported_not_fatal() {
    let (temp, config) = test_config();
    let core = boot_core(temp, config).await;

    // A key encrypted under a key this installation no longer has: the shape of
    // an addon that was configured before the master key changed.
    let conn = core.open_db();
    let uid = delulu_core::addons::compute_addon_uid(
        delulu_core::addons::AddonType::Local,
        "test.vault.reenter",
        None,
    );
    conn.execute(
        r#"
        INSERT OR REPLACE INTO addon_states (
            uid, addon_id, addon_type, name, version, manifest_json, is_enabled, is_installed,
            api_key_required, api_key_encrypted, installed_at, updated_at
        ) VALUES (
            ?1, 'test.vault.reenter', 'local', 'Vault Test Addon', '1.0.0', '{}', 1, 1,
            1, 'v1:deadbeefdeadbeefdeadbeefdeadbeef00000000000000000000000000000000', 100, 100
        );
        "#,
        [&uid],
    )
    .unwrap();
    drop(conn);

    let client = http_client();
    // The addon surface is profile-scoped, so onboard before asking about addons.
    let profile_token = provision_profile_session_over_http(&core).await;
    let res = client
        .get(core.url("/api/v1/addons"))
        .bearer_auth(&core.token)
        .header("x-profile-token", profile_token)
        .send()
        .await
        .unwrap();

    // The boot survives an undecryptable row, and the API says what is wrong
    // with it rather than hiding it or refusing to answer at all.
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value = res.json().await.unwrap();
    let addons = body["addons"].as_array().expect("addons list");
    let target = addons
        .iter()
        .find(|a| a["addon_id"] == "test.vault.reenter")
        .expect("the addon with the unreadable key must still be listed");

    assert_eq!(target["api_key_status"], "API key must be re-entered");
    assert_eq!(target["is_authorized"], false);
}
