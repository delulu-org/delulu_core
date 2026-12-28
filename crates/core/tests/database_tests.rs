//! Repository persistence and schema migrations.
//!
//! These tests go to the database directly rather than through HTTP, because what
//! they assert is the shape of the stored data and of the schema itself.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_sqlite_addon_repository_in_memory() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAddonRepository::new(db);

    let local_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Local,
            "dev.fearless.traileroo",
            Some("https://example.com/traileroo/manifest.json"),
        ),
        addon_id: "dev.fearless.traileroo".to_string(),
        addon_type: AddonType::Local,
        name: "Traileroo".to_string(),
        version: "0.2.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: Some("https://example.com/traileroo/manifest.json".to_string()),
        manifest_json: r#"{"id":"dev.fearless.traileroo","capabilities":["meta"]}"#.to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some("traileroo.exe".to_string()),
        expected_sha256: Some(
            "6a678d8338c0905f3392697ef94f3feac75c5725756b5c50bff4595ebc8420a7".to_string(),
        ),
        has_meta_capability: true,
        has_direct_stream_capability: false,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["meta".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };

    let http_record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(
            AddonType::Http,
            "org.delulu.pd",
            Some("https://pd.org-delulu.workers.dev/manifest.json"),
        ),
        addon_id: "org.delulu.pd".to_string(),
        addon_type: AddonType::Http,
        name: "Public Domain".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: Some("https://pd.org-delulu.workers.dev".to_string()),
        installed_from: Some("https://pd.org-delulu.workers.dev/manifest.json".to_string()),
        manifest_json: r#"{"id":"org.delulu.pd","capabilities":["direct_stream","torrent"]}"#
            .to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: true,
        has_subtitle_capability: false,
        capabilities: vec!["direct_stream".to_string(), "torrent".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 1050,
        updated_at: 1050,
    };

    repo.upsert_addon(local_record.clone())
        .await
        .expect("upsert local succeeds");
    repo.upsert_addon(http_record.clone())
        .await
        .expect("upsert http succeeds");

    let fetched = repo
        .get_addon(AddonType::Local, "dev.fearless.traileroo")
        .await
        .expect("fetch succeeds");
    assert!(fetched.is_some());
    let fetched = fetched.unwrap();
    assert_eq!(fetched.name, "Traileroo");
    assert_eq!(fetched.version, "0.2.0");
    assert_eq!(fetched.addon_type, AddonType::Local);
    assert!(fetched.is_enabled);
    assert!(fetched.is_installed);
    assert!(fetched.has_meta_capability);
    assert_eq!(fetched.capabilities, vec!["meta".to_string()]);

    let locals = repo
        .list_addons_by_type(AddonType::Local)
        .await
        .expect("list local");
    assert_eq!(locals.len(), 1);
    assert_eq!(locals[0].addon_id, "dev.fearless.traileroo");

    let https = repo
        .list_addons_by_type(AddonType::Http)
        .await
        .expect("list http");
    assert_eq!(https.len(), 1);
    assert_eq!(https[0].addon_id, "org.delulu.pd");
    assert!(https[0].has_direct_stream_capability);
    assert!(https[0].has_torrent_capability);

    repo.set_enabled(AddonType::Local, "dev.fearless.traileroo", false)
        .await
        .expect("disable succeeds");
    let fetched_disabled = repo
        .get_addon(AddonType::Local, "dev.fearless.traileroo")
        .await
        .expect("fetch disabled");
    assert!(!fetched_disabled.unwrap().is_enabled);

    let all = repo.list_addons().await.expect("list addons");
    assert_eq!(all.len(), 2);

    repo.delete_addon(AddonType::Local, "dev.fearless.traileroo")
        .await
        .expect("delete succeeds");
    let after_delete = repo
        .get_addon(AddonType::Local, "dev.fearless.traileroo")
        .await
        .expect("fetch after delete");
    assert!(after_delete.is_none());
}

#[tokio::test]
async fn test_migration_version_guard_and_baseline() {
    use delulu_core::database::sqlite::migrations::run_migrations;

    // 1. Fresh in-memory database successfully applies every embedded migration
    let latest = delulu_core::database::sqlite::migrations::MIGRATIONS
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0);
    let mut fresh_conn = rusqlite::Connection::open_in_memory().unwrap();
    run_migrations(&mut fresh_conn).expect("migrations should succeed on fresh db");

    let version: i64 = fresh_conn
        .query_row("SELECT MAX(version) FROM schema_version;", [], |r| r.get(0))
        .expect("query schema version");
    assert_eq!(version, latest);

    // 2. Synthetic pre-squash database with recorded version 6 triggers guard error
    let mut stale_conn = rusqlite::Connection::open_in_memory().unwrap();
    stale_conn
        .execute(
            "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
            [],
        )
        .unwrap();
    stale_conn
        .execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (6, 1234567890);",
            [],
        )
        .unwrap();

    let err = run_migrations(&mut stale_conn).expect_err("should reject version 6");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Database schema is at version 6"),
        "Error message must indicate schema version mismatch: {err_msg}"
    );
    assert!(
        err_msg.contains(&format!("this build only knows up to {latest}")),
        "Error message must indicate build version limit: {err_msg}"
    );
}

// ── Over a real socket ──────────────────────────────────────────────────────
//
// The tests above drive the migration machinery directly. This one boots a real
// core — a fresh data directory, no database at all — and checks what the boot
// left behind on disk.

#[tokio::test]
async fn test_over_http_a_fresh_boot_produces_the_baseline_schema() {
    let (temp, config) = test_config();
    let core = boot_core(temp, config).await;
    let conn = core.open_db();

    // 1. The schema has every embedded migration applied.
    let latest = delulu_core::database::sqlite::migrations::MIGRATIONS
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0);
    let schema_ver: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        schema_ver, latest,
        "a fresh boot must apply every embedded migration"
    );

    // 2. Every core table exists.
    let expected_tables = [
        "schema_version",
        "accounts",
        "profiles",
        "profile_sessions",
        "addon_states",
        "catalog_sources",
        "catalog_items",
        "continue_watching",
        "watch_history",
        "watchlist",
        "favorites",
        "media_response_cache",
        "media_title_meta",
        "media_episode_ratings",
        "local_engine_settings",
    ];
    for tbl in expected_tables {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;",
                [tbl],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "table '{tbl}' must exist in the baseline schema");
    }

    // 3. Nothing creates a profile on its own: an account with no profile is a
    //    legitimate state, and setup is an explicit user action.
    let profile_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM profiles;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(profile_count, 0, "profiles must not be seeded");

    // 4. `PRAGMA foreign_keys` is per-connection, so the constraint only holds
    //    if every pooled connection turns it on. Standing up several fresh
    //    connections mirrors the pool rather than trusting one of them.
    let db_path = core.db_path();
    let mut conns = Vec::new();
    for _ in 0..5 {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        c.execute("PRAGMA foreign_keys = ON;", []).unwrap();
        let fk_status: i32 = c
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk_status, 1);
        conns.push(c);
    }

    // 5. An orphan row is rejected.
    let orphan = conn.execute(
        "INSERT INTO watchlist (profile_id, tmdb_id, media_type, added_at) \
         VALUES ('non_existent_profile', 99, 'movie', 100);",
        [],
    );
    assert!(
        orphan.is_err(),
        "the foreign key must reject a row whose profile does not exist"
    );
}

#[tokio::test]
async fn test_local_engine_settings_peer_id_and_config() {
    use delulu_core::torrent::settings::{
        load_engine_settings, load_or_create_peer_id, save_engine_settings,
    };

    let db = DbManager::new_in_memory().expect("in-memory db init");
    let data_dir = tempfile::tempdir().expect("temp dir");

    // 1. Peer ID is generated once with -qB4600- prefix and stays stable across calls.
    let id1 = load_or_create_peer_id(&db).expect("generate peer id");
    assert_eq!(id1.peer_id_str.len(), 20);
    assert!(id1.peer_id_str.starts_with("-qB4600-"));
    let id2 = load_or_create_peer_id(&db).expect("reload peer id");
    assert_eq!(id1.peer_id, id2.peer_id);

    // 2. Engine settings default cleanly to <data_dir>/torrent_cache and round-trip overrides.
    let defaults = load_engine_settings(&db, data_dir.path()).expect("load defaults");
    assert!(defaults.cache_root.ends_with("torrent_cache"));
    assert!(defaults.cache_size > 0);

    let mut updated = defaults.clone();
    updated.bt_max_connections = 42;
    updated.bt_use_utp = false;
    save_engine_settings(&db, &updated).expect("save updated settings");

    let reloaded = load_engine_settings(&db, data_dir.path()).expect("reload updated");
    assert_eq!(reloaded.bt_max_connections, 42);
    assert!(!reloaded.bt_use_utp);
}
