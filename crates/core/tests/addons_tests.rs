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
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Local,
        name: "Local Shared Addon".to_string(),
        version: "1.0.0".to_string(),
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
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Http,
        name: "HTTP Shared Addon".to_string(),
        version: "2.0.0".to_string(),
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
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Local,
        name: "Local Tri Addon".to_string(),
        version: "1.0.0".to_string(),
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
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Http,
        name: "HTTP Tri Addon".to_string(),
        version: "2.0.0".to_string(),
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
        addon_id: shared_id.to_string(),
        addon_type: AddonType::Js,
        name: "JS Tri Addon".to_string(),
        version: "3.0.0".to_string(),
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
        addon_id: "js.one".to_string(),
        addon_type: AddonType::Js,
        name: "JS One".to_string(),
        version: "1.0.0".to_string(), // older version installed -> update_available = true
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
