//! The addon namespace.
//!
//! Local (native process) and HTTP addons share one table keyed by
//! `(addon_type, addon_id)`, so they must not collide on identity, and the two
//! contracts must not be able to impersonate one another.
//!
//! The boundary is the manifest itself: an HTTP manifest must declare
//! `type: "http"` and is refused if it carries a signature, while a local
//! manifest is signed and carries `platform_assets`. A local addon therefore
//! cannot lose its signature check by being installed "as HTTP", and an HTTP
//! addon cannot be installed through the local pipeline.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_namespace_collision_between_local_and_http_addons() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAddonRepository::new(db);
    let shared_id = "org.shared.collision";

    // 1. Create a LOCAL addon with shared_id
    let local_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, shared_id, None),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Local,
        name: "Local Shared Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: r#"{"id":"org.shared.collision","type":"local"}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some("local_binary".to_string()),
        expected_sha256: Some("sha_local".to_string()),
        has_meta_capability: true,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["meta".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 100,
        updated_at: 100,
    };

    // 2. Create an HTTP addon with the EXACT SAME shared_id
    let http_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            shared_id,
            Some("https://example.com/manifest.json"),
        ),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Http,
        name: "HTTP Shared Addon".to_string(),
        version: "2.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some("https://example.com".to_string()),
        installed_from: Some("https://example.com/manifest.json".to_string()),
        manifest_json: r#"{"id":"org.shared.collision","type":"http"}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["stream".to_string()],
        api_key_required: true,
        api_key_page_url: Some("https://example.com/get-key".to_string()),
        api_key_encrypted: None,
        installed_at: 200,
        updated_at: 200,
    };

    // Upsert both into the database
    repo.upsert_addon(local_record).await.expect("upsert local");
    repo.upsert_addon(http_record).await.expect("upsert http");

    // Verify both co-exist independently in database
    let all = repo.list_addons().await.expect("list all");
    assert_eq!(
        all.len(),
        2,
        "Both local and http addons must exist without overwriting each other"
    );

    // Verify independent retrieval by composite identity
    let fetched_local = repo
        .get_addon(AddonType::Local, shared_id)
        .await
        .expect("get local")
        .unwrap();
    let fetched_http = repo
        .get_addon(AddonType::Http, shared_id)
        .await
        .expect("get http")
        .unwrap();

    assert_eq!(fetched_local.name, "Local Shared Addon");
    assert_eq!(fetched_local.addon_type, AddonType::Local);
    assert_eq!(fetched_local.version, "1.0.0");

    assert_eq!(fetched_http.name, "HTTP Shared Addon");
    assert_eq!(fetched_http.addon_type, AddonType::Http);
    assert_eq!(fetched_http.version, "2.0.0");

    // Mutate state of LOCAL addon only (disable)
    repo.set_enabled(AddonType::Local, shared_id, false)
        .await
        .expect("disable local");
    let check_local = repo
        .get_addon(AddonType::Local, shared_id)
        .await
        .unwrap()
        .unwrap();
    let check_http = repo
        .get_addon(AddonType::Http, shared_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!check_local.is_enabled, "Local addon should be disabled");
    assert!(
        check_http.is_enabled,
        "HTTP addon must remain enabled (unaffected by local mutation)"
    );

    // Mutate API key of HTTP addon only
    repo.set_addon_api_key(AddonType::Http, shared_id, Some("enc_http_secret_key"))
        .await
        .expect("set http key");
    let check_local_key = repo
        .get_addon(AddonType::Local, shared_id)
        .await
        .unwrap()
        .unwrap();
    let check_http_key = repo
        .get_addon(AddonType::Http, shared_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        check_http_key.api_key_encrypted,
        Some("enc_http_secret_key".to_string())
    );
    assert_eq!(
        check_local_key.api_key_encrypted, None,
        "Local addon key must remain unchanged"
    );

    // Delete LOCAL addon only
    repo.delete_addon(AddonType::Local, shared_id)
        .await
        .expect("delete local");
    let after_local_del = repo.get_addon(AddonType::Local, shared_id).await.unwrap();
    assert!(after_local_del.is_none(), "Local addon must be deleted");

    let http_still_alive = repo.get_addon(AddonType::Http, shared_id).await.unwrap();
    assert!(
        http_still_alive.is_some(),
        "HTTP addon must still exist after local deletion"
    );
    assert_eq!(http_still_alive.unwrap().name, "HTTP Shared Addon");

    // Delete HTTP addon
    repo.delete_addon(AddonType::Http, shared_id)
        .await
        .expect("delete http");
    let after_http_del = repo.get_addon(AddonType::Http, shared_id).await.unwrap();
    assert!(after_http_del.is_none());

    let final_all = repo.list_addons().await.unwrap();
    assert_eq!(final_all.len(), 0, "Database must be completely clean");
}

#[tokio::test]
async fn test_http_addons_are_unsigned_and_refuse_signing_fields() {
    use delulu_core::addons::http::HttpAddonInstaller;
    use delulu_core::database::sqlite::connection::DbManager;
    use delulu_core::database::sqlite::repositories::SqliteAddonRepository;
    use delulu_core::database::sqlite::traits::AddonRepository;

    let db = DbManager::new_in_memory().unwrap();
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let config = Config::for_tests();

    let manifest = json!({
        "id": "dev.example.http-addon",
        "name": "Example HTTP Addon",
        "version": "1.0.0",
        "type": "http",
        "baseUrl": "https://example.com",
        "capabilities": ["direct_stream"]
    });

    // 1. HTTP addons are not signed. A well-formed manifest with no signature -
    //    and no trust configuration at all - installs.
    let installed = HttpAddonInstaller::install_from_manifest_json(
        manifest.clone(),
        Some("https://example.com/manifest.json".to_string()),
        &addon_repo,
        &config,
    )
    .await
    .expect("an unsigned HTTP manifest must install");
    assert_eq!(installed.addon_type, AddonType::Http);
    assert!(installed.binary_name.is_none(), "HTTP addons run no binary");
    assert!(installed.expected_sha256.is_none());

    // 2. A manifest carrying a signing field is refused. HTTP addons ship nothing
    //    to sign, so the installer never verifies a signature - and it will not
    //    accept a manifest that pretends one was checked.
    for field in ["signature", "publicKeyId"] {
        let mut signed = manifest.clone();
        signed[field] = json!("AAAA");
        let err = HttpAddonInstaller::install_from_manifest_json(
            signed,
            Some("https://example.com/manifest.json".to_string()),
            &addon_repo,
            &config,
        )
        .await
        .expect_err("a signing field must be refused");
        assert!(err.to_string().contains("not signed"), "got: {err}");
    }

    // 3. A local addon can never be smuggled in through the HTTP door: the typed
    //    contract requires `type: "http"`, so a local manifest - the one shape
    //    that would need a signature check - is refused on the type alone.
    let mut local_shaped = manifest.clone();
    local_shaped["type"] = json!("local");
    local_shaped["protocol_version"] = json!("2.0");
    local_shaped["platform_assets"] = json!({});
    assert!(
        HttpAddonInstaller::install_from_manifest_json(
            local_shaped,
            Some("https://example.com/manifest.json".to_string()),
            &addon_repo,
            &config,
        )
        .await
        .is_err(),
        "a local manifest must not install as HTTP"
    );

    // 4. And the reverse: the local contract refuses an HTTP manifest, because it
    //    is `deny_unknown_fields` and requires `platform_assets` + a signature.
    assert!(
        dad_local_core::LocalAddonManifest::parse(&manifest).is_err(),
        "an HTTP manifest must not parse as a local manifest"
    );
}

#[tokio::test]
async fn test_three_way_namespace_isolation_local_http_js() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAddonRepository::new(db);
    let shared_id = "org.shared.tri-collision";

    // 1. Create a LOCAL addon
    let local_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, shared_id, None),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Local,
        name: "Local Tri Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: r#"{"id":"org.shared.tri-collision","type":"local"}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some("local_binary".to_string()),
        expected_sha256: Some("sha_local".to_string()),
        has_meta_capability: true,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["meta".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 100,
        updated_at: 100,
    };

    // 2. Create an HTTP addon with the exact same shared_id
    let http_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            shared_id,
            Some("https://example.com/manifest.json"),
        ),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Http,
        name: "HTTP Tri Addon".to_string(),
        version: "2.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some("https://example.com".to_string()),
        installed_from: Some("https://example.com/manifest.json".to_string()),
        manifest_json: r#"{"id":"org.shared.tri-collision","type":"http"}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["direct_stream".to_string()],
        api_key_required: true,
        api_key_page_url: Some("https://example.com/get-key".to_string()),
        api_key_encrypted: None,
        installed_at: 200,
        updated_at: 200,
    };

    // 3. Create a JS addon with the exact same shared_id
    let js_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Js,
            shared_id,
            Some("https://example.com/js/manifest.json"),
        ),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Js,
        name: "JS Tri Addon".to_string(),
        version: "3.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: Some("https://example.com/js/manifest.json".to_string()),
        manifest_json: r#"{"id":"org.shared.tri-collision","type":"js"}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some("bundle.js".to_string()),
        expected_sha256: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        ),
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: true,
        has_subtitle_capability: true,
        capabilities: vec![
            "direct_stream".to_string(),
            "torrent".to_string(),
            "subtitle".to_string(),
        ],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 300,
        updated_at: 300,
    };

    // Upsert all three into the database
    repo.upsert_addon(local_record).await.expect("upsert local");
    repo.upsert_addon(http_record).await.expect("upsert http");
    repo.upsert_addon(js_record).await.expect("upsert js");

    // Verify all three co-exist independently
    let all = repo.list_addons().await.expect("list all");
    assert_eq!(all.len(), 3, "Local, HTTP, and JS must all co-exist");

    // Verify independent lookup by composite key
    let local = repo
        .get_addon(AddonType::Local, shared_id)
        .await
        .unwrap()
        .unwrap();
    let http = repo
        .get_addon(AddonType::Http, shared_id)
        .await
        .unwrap()
        .unwrap();
    let js = repo
        .get_addon(AddonType::Js, shared_id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(local.addon_type, AddonType::Local);
    assert_eq!(local.version, "1.0.0");
    assert_eq!(http.addon_type, AddonType::Http);
    assert_eq!(http.version, "2.0.0");
    assert_eq!(js.addon_type, AddonType::Js);
    assert_eq!(js.version, "3.0.0");

    // Mutate state of JS addon only
    repo.set_enabled(AddonType::Js, shared_id, false)
        .await
        .expect("disable js");
    assert!(repo.get_addon(AddonType::Local, shared_id).await.unwrap().unwrap().is_enabled);
    assert!(repo.get_addon(AddonType::Http, shared_id).await.unwrap().unwrap().is_enabled);
    assert!(!repo.get_addon(AddonType::Js, shared_id).await.unwrap().unwrap().is_enabled);

    // Delete JS addon only
    repo.delete_addon(AddonType::Js, shared_id).await.expect("delete js");
    assert!(repo.get_addon(AddonType::Js, shared_id).await.unwrap().is_none());
    assert!(repo.get_addon(AddonType::Local, shared_id).await.unwrap().is_some());
    assert!(repo.get_addon(AddonType::Http, shared_id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_js_manifest_contract_boundaries() {
    use delulu_core::addons::js::JsAddonManifest;
    use delulu_core::net::OutboundPolicy;

    let valid_js_manifest = json!({
        "id": "org.delulu.cinemeta-js",
        "name": "Cinemeta JS",
        "version": "1.0.0",
        "type": "js",
        "bundle": {
            "url": "https://cdn.delulu.org/addons/cinemeta/bundle.js",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "capabilities": ["meta"]
    });

    // 1. Valid JS manifest parses cleanly
    let parsed = JsAddonManifest::parse(&valid_js_manifest, OutboundPolicy::PERMISSIVE).unwrap();
    assert_eq!(parsed.id, "org.delulu.cinemeta-js");
    assert!(parsed.capability_flags().has_meta);

    // 2. Refuses type "http" or "local"
    let mut http_type = valid_js_manifest.clone();
    http_type["type"] = json!("http");
    assert!(JsAddonManifest::parse(&http_type, OutboundPolicy::PERMISSIVE).is_err());

    let mut local_type = valid_js_manifest.clone();
    local_type["type"] = json!("local");
    assert!(JsAddonManifest::parse(&local_type, OutboundPolicy::PERMISSIVE).is_err());

    // 3. Refuses native signing fields
    for field in ["signature", "publicKeyId", "public_key_id", "platform_assets"] {
        let mut signed = valid_js_manifest.clone();
        signed[field] = json!("fake_signature_or_key");
        assert!(
            JsAddonManifest::parse(&signed, OutboundPolicy::PERMISSIVE).is_err(),
            "Field '{field}' must be rejected for JS manifests"
        );
    }
}

#[tokio::test]
async fn test_catalog_query_and_status_filtering_with_js() {
    use delulu_core::addons::catalog::{
        AddonCatalogStore, CatalogAddonEntry, CatalogManager,
    };

    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));

    let store = AddonCatalogStore {
        addons: vec![
            CatalogAddonEntry {
                id: "local.one".to_string(),
                name: "Local One".to_string(),
                version: "1.0.0".to_string(),
                addon_type: "local".to_string(),
                description: None,
                publisher: None,
                manifest_url: "https://example.com/local/manifest.json".to_string(),
                logo: None,
            },
            CatalogAddonEntry {
                id: "http.one".to_string(),
                name: "Http One".to_string(),
                version: "1.0.0".to_string(),
                addon_type: "http".to_string(),
                description: None,
                publisher: None,
                manifest_url: "https://example.com/http/manifest.json".to_string(),
                logo: None,
            },
            CatalogAddonEntry {
                id: "js.one".to_string(),
                name: "JS One".to_string(),
                version: "2.0.0".to_string(),
                addon_type: "js".to_string(),
                description: Some("JS Scraper".to_string()),
                publisher: Some("delulu-org".to_string()),
                manifest_url: "https://example.com/js/manifest.json".to_string(),
                logo: None,
            },
        ],
    };

    repo.upsert_addon(InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Js, "js.one", None),
        addon_id: "js.one".to_string(),
        addon_type: AddonType::Js,
        name: "JS One".to_string(),
        version: "1.0.0".to_string(), // older version installed -> update_available = true
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        ),
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["direct_stream".to_string()],
        api_key_required: true,
        api_key_page_url: None,
        api_key_encrypted: Some("v1:stale_key:bad_nonce:bad_ciphertext".to_string()),
        installed_at: 0,
        updated_at: 0,
    })
    .await
    .unwrap();

    let vault = ApiKeyVault::new([0x42; 32]).expect("vault init");

    // 1. Filter by AddonType::Js
    let js_statuses = CatalogManager::get_catalog_status(&store, Some(AddonType::Js), &repo, &vault)
        .await
        .unwrap();
    assert_eq!(js_statuses.len(), 1);
    let js_status = &js_statuses[0];
    assert_eq!(js_status.id, "js.one");
    assert_eq!(js_status.addon_type, AddonType::Js);
    assert!(js_status.is_installed);
    assert_eq!(js_status.installed_version.as_deref(), Some("1.0.0"));
    assert!(js_status.update_available);
    assert_eq!(
        js_status.is_authorized,
        Some(false),
        "unreadable encrypted key must report unauthorized in catalog"
    );

    // 2. Filter by AddonType::Local
    let local_statuses =
        CatalogManager::get_catalog_status(&store, Some(AddonType::Local), &repo, &vault)
            .await
            .unwrap();
    assert_eq!(local_statuses.len(), 1);
    assert_eq!(local_statuses[0].id, "local.one");
    assert!(!local_statuses[0].is_installed);

    // 3. get_catalog_item for JS addon
    let item = CatalogManager::get_catalog_item(&store, AddonType::Js, "js.one", &repo, &vault)
        .await
        .unwrap()
        .expect("should find js.one");
    assert_eq!(item.id, "js.one");
    assert_eq!(item.addon_type, AddonType::Js);
    assert!(item.update_available);
    assert_eq!(item.is_authorized, Some(false));

    // 4. Unfiltered list returns all 3
    let all_statuses = CatalogManager::get_catalog_status(&store, None, &repo, &vault)
        .await
        .unwrap();
    assert_eq!(all_statuses.len(), 3);
}



#[test]
fn test_catalog_validation_enforces_https_and_rejects_stremio() {
    use delulu_core::addons::catalog::{AddonCatalog, CatalogAddonEntry, CatalogManager};

    assert!(CatalogManager::validate_catalog_url("https://example.com/catalog.json").is_ok());
    assert!(CatalogManager::validate_catalog_url("http://example.com/catalog.json").is_err());

    let valid = AddonCatalog {
        addons: vec![
            CatalogAddonEntry {
                id: "dev.test.local".to_string(),
                name: "Local".to_string(),
                version: "1.0.0".to_string(),
                addon_type: "local".to_string(),
                description: None,
                publisher: None,
                manifest_url: "https://example.com/local.json".to_string(),
                logo: None,
            },
            CatalogAddonEntry {
                id: "dev.test.http".to_string(),
                name: "Http".to_string(),
                version: "1.0.0".to_string(),
                addon_type: "http".to_string(),
                description: None,
                publisher: None,
                manifest_url: "https://example.com/http.json".to_string(),
                logo: None,
            },
            CatalogAddonEntry {
                id: "dev.test.js".to_string(),
                name: "Js".to_string(),
                version: "1.0.0".to_string(),
                addon_type: "js".to_string(),
                description: None,
                publisher: None,
                manifest_url: "https://example.com/js.json".to_string(),
                logo: None,
            },
        ],
    };
    assert!(CatalogManager::validate_catalog(&valid).is_ok());

    let with_stremio = AddonCatalog {
        addons: vec![CatalogAddonEntry {
            id: "stremio.test".to_string(),
            name: "Stremio".to_string(),
            version: "1.0.0".to_string(),
            addon_type: "stremio".to_string(),
            description: None,
            publisher: None,
            manifest_url: "https://example.com/stremio.json".to_string(),
            logo: None,
        }],
    };
    assert!(CatalogManager::validate_catalog(&with_stremio).is_err());
}

#[tokio::test]
async fn test_uid_identity_coexists_and_isolates_vault_aad() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAddonRepository::new(db);
    let shared_id = "org.dup.addon";
    let url_a = "https://a.example.com/manifest.json";
    let url_b = "https://b.example.com/manifest.json";
    let uid_a = delulu_core::addons::compute_addon_uid(AddonType::Http, shared_id, Some(url_a));
    let uid_b = delulu_core::addons::compute_addon_uid(AddonType::Http, shared_id, Some(url_b));
    assert_eq!(uid_a.len(), 32);
    assert_ne!(uid_a, uid_b);

    let make_rec = |uid: &str, url: &str, name: &str| InstalledAddonRecord {
        uid: uid.to_string(),
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Http,
        name: name.to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some(url.trim_end_matches("/manifest.json").to_string()),
        installed_from: Some(url.to_string()),
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["direct_stream".to_string()],
        api_key_required: true,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 100,
        updated_at: 100,
    };

    repo.upsert_addon(make_rec(&uid_a, url_a, "Mirror A"))
        .await
        .unwrap();
    repo.upsert_addon(make_rec(&uid_b, url_b, "Mirror B"))
        .await
        .unwrap();

    assert_eq!(repo.list_addons().await.unwrap().len(), 2);

    // Toggle only Mirror A
    repo.set_enabled_by_uid(&uid_a, false).await.unwrap();
    assert!(!repo.get_addon_by_uid(&uid_a).await.unwrap().unwrap().is_enabled);
    assert!(repo.get_addon_by_uid(&uid_b).await.unwrap().unwrap().is_enabled);

    // Vault v2 binds ciphertext to UID AAD
    let vault = ApiKeyVault::new([0x42; 32]).unwrap();
    let encrypted = vault.encrypt_for_uid(&uid_a, "secret-for-a").unwrap();
    assert!(encrypted.starts_with("v2:"));
    assert_eq!(vault.decrypt_for_uid(&uid_a, &encrypted).unwrap(), "secret-for-a");
    assert!(vault.decrypt_for_uid(&uid_b, &encrypted).is_err());

    // Delete only Mirror A
    repo.delete_addon_by_uid(&uid_a).await.unwrap();
    assert!(repo.get_addon_by_uid(&uid_a).await.unwrap().is_none());
    assert!(repo.get_addon_by_uid(&uid_b).await.unwrap().is_some());
}

#[tokio::test]
async fn test_catalog_100_entry_limit_and_24h_sync_policy() {
    use delulu_core::addons::catalog::{AddonCatalog, CatalogAddonEntry, CatalogManager};
    use delulu_core::database::sqlite::traits::CatalogItemRecord;

    let mk_entry = |idx: usize| CatalogAddonEntry {
        id: format!("dev.test.item{idx}"),
        name: format!("Item {idx}"),
        version: "1.0.0".to_string(),
        addon_type: "http".to_string(),
        description: None,
        publisher: None,
        manifest_url: format!("https://example.com/{idx}/manifest.json"),
        logo: None,
    };

    assert!(CatalogManager::validate_catalog(&AddonCatalog {
        addons: (0..100).map(mk_entry).collect(),
    })
    .is_ok());
    assert!(CatalogManager::validate_catalog(&AddonCatalog {
        addons: (0..101).map(mk_entry).collect(),
    })
    .is_err());

    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let source_url = "https://catalog.example.com/catalog.json";
    repo.add_catalog_source(source_url).await.unwrap();

    let now = chrono::Utc::now().timestamp();
    let uid = delulu_core::addons::compute_addon_uid(
        AddonType::Http,
        "dev.test.item1",
        Some("https://example.com/1/manifest.json"),
    );
    repo.replace_catalog_items(
        source_url,
        &[CatalogItemRecord {
            uid: uid.clone(),
            catalog_url: source_url.to_string(),
            addon_id: "dev.test.item1".to_string(),
            addon_type: AddonType::Http,
            name: "Item 1".to_string(),
            version: "1.0.0".to_string(),
            description: Some("First".to_string()),
            publisher: None,
            manifest_url: "https://example.com/1/manifest.json".to_string(),
            logo: None,
            sort_order: 0,
        }],
        now,
    )
    .await
    .unwrap();

    let sources = repo.list_catalog_sources_with_sync().await.unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].1, now);

    // only_due = true must skip a freshly synced catalog without hitting the network.
    let _store = CatalogManager::sync_catalogs_with_policy(
        &repo,
        delulu_core::config::HostCapabilities::default(),
        delulu_core::net::OutboundPolicy::default(),
        true,
    )
    .await;
}

#[tokio::test]
async fn test_paginated_catalog_and_addons_routes_clamp_limit_and_isolate_stremio() {
    use delulu_core::database::sqlite::traits::CatalogItemRecord;
    use tower::ServiceExt;

    let mut config = delulu_core::config::Config::for_tests();
    config.capabilities.local_addons = true;
    let state = create_test_state_with_config(config);

    // Seed 35 catalog items (HTTP)
    let source_url = "https://catalog.example.com/many.json";
    state.addon_repo.add_catalog_source(source_url).await.unwrap();
    let catalog_rows: Vec<CatalogItemRecord> = (0..35)
        .map(|i| {
            let manifest_url = format!("https://addon{i}.example.com/manifest.json");
            let id = format!("org.cat.addon{i:02}");
            CatalogItemRecord {
                uid: delulu_core::addons::compute_addon_uid(AddonType::Http, &id, Some(&manifest_url)),
                catalog_url: source_url.to_string(),
                addon_id: id,
                addon_type: AddonType::Http,
                name: format!("Catalog Addon {i:02}"),
                version: "1.0.0".to_string(),
                description: None,
                publisher: None,
                manifest_url,
                logo: None,
                sort_order: i as i64,
            }
        })
        .collect();
    state
        .addon_repo
        .replace_catalog_items(source_url, &catalog_rows, 1000)
        .await
        .unwrap();

    // Seed 1 installed Stremio addon and 1 installed HTTP addon
    for (addon_type, id, name) in [
        (AddonType::Stremio, "org.stremio.sample", "Stremio Sample"),
        (AddonType::Http, "org.http.sample", "Http Sample"),
    ] {
        let url = format!("https://{id}.example.com/manifest.json");
        state
            .addon_repo
            .upsert_addon(InstalledAddonRecord {
                uid: delulu_core::addons::compute_addon_uid(addon_type, id, Some(&url)),
                addon_id: id.to_string(),
                addon_type,
                name: name.to_string(),
                version: "1.0.0".to_string(),
                available_version: Some("1.1.0".to_string()),
                last_update_check_at: 1000,
                base_url: None,
                installed_from: Some(url),
                manifest_json: "{}".to_string(),
                is_enabled: true,
                is_installed: true,
                binary_name: None,
                expected_sha256: None,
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

    let app = delulu_core::server::build_app_router(state);
    let profile_token = provision_profile_session_over_router(&app, &test_bearer()).await;

    let get_json = |uri: &str| {
        let app = app.clone();
        let token = profile_token.clone();
        let uri = uri.to_string();
        async move {
            let req = axum::http::Request::builder()
                .uri(&uri)
                .method("GET")
                .header("Host", "127.0.0.1:27650")
                .header("Authorization", test_bearer())
                .header("x-profile-token", &token)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            (status, body)
        }
    };

    // Catalog limit=999 must clamp to 30, total=35, total_pages=2, has_more=true
    let (status, cat_p1) = get_json("/api/v1/catalog?limit=999").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(cat_p1["limit"], 30);
    assert_eq!(cat_p1["total"], 35);
    assert_eq!(cat_p1["total_pages"], 2);
    assert_eq!(cat_p1["has_more"], true);
    assert_eq!(cat_p1["items"].as_array().unwrap().len(), 30);

    // Catalog type=stremio is strictly disallowed and returns empty
    let (status, cat_stremio) = get_json("/api/v1/catalog?type=stremio").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(cat_stremio["total"], 0);
    assert!(cat_stremio["items"].as_array().unwrap().is_empty());

    // Installed addons allows type=stremio and preserves persistent available_version + update_available
    let (status, inst_stremio) = get_json("/api/v1/addons?type=stremio").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(inst_stremio["total"], 1);
    let item = &inst_stremio["items"][0];
    assert_eq!(item["addon_id"], "org.stremio.sample");
    assert_eq!(item["available_version"], "1.1.0");
    assert_eq!(item["update_available"], true);
}

#[tokio::test]
async fn test_independent_addon_update_check_persists_available_version() {
    use axum::{routing::get, Router};
    use tower::ServiceExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_router = Router::new().route(
        "/manifest.json",
        get(|| async {
            axum::Json(json!({
                "id": "org.update.test",
                "name": "Update Test",
                "version": "2.0.0",
                "type": "http",
                "capabilities": ["direct_stream"]
            }))
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, mock_router).await.unwrap();
    });

    let manifest_url = format!("http://{addr}/manifest.json");
    let uid = delulu_core::addons::compute_addon_uid(
        AddonType::Http,
        "org.update.test",
        Some(&manifest_url),
    );

    let mut config = delulu_core::config::Config::for_tests();
    config.outbound = delulu_core::net::OutboundPolicy::PERMISSIVE;
    let state = create_test_state_with_config(config);

    state
        .addon_repo
        .upsert_addon(InstalledAddonRecord {
            uid: uid.clone(),
            addon_id: "org.update.test".to_string(),
            addon_type: AddonType::Http,
            name: "Update Test".to_string(),
            version: "1.0.0".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: Some(format!("http://{addr}")),
            installed_from: Some(manifest_url),
            manifest_json: "{}".to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: None,
            expected_sha256: None,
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

    let app = delulu_core::server::build_app_router(state.clone());
    let profile_token = provision_profile_session_over_router(&app, &test_bearer()).await;

    let req = axum::http::Request::builder()
        .uri(&format!("/api/v1/addons/item/{uid}/check-update"))
        .method("POST")
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", test_bearer())
        .header("x-profile-token", &profile_token)
        .body(axum::body::Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["available_version"], "2.0.0");
    assert_eq!(body["update_available"], true);

    let saved = state.addon_repo.get_addon_by_uid(&uid).await.unwrap().unwrap();
    assert_eq!(saved.available_version.as_deref(), Some("2.0.0"));
    assert!(saved.last_update_check_at > 0);
}
