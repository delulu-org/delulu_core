//! What a host declares it can run decides what the core even *has*.
//!
//! A host that cannot spawn local addon processes does not get local addons with
//! a flag switched off - it gets a core in which the type does not exist. These
//! tests boot the **real** composition root ([`boot_core`], which goes through
//! `Core::bind` and the private `build_state`) rather than hand-assembling a
//! state, because the rule lives in that composition; hand-assembly would only
//! test the test.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

use std::path::Path;

use delulu_core::config::HostCapabilities;

const SEEDED_ID: &str = "local.seeded";
const SEEDED_BINARY: &str = "local-seeded";

/// A local (native process) addon record, as an installer would have left it.
fn local_addon(addon_id: &str) -> InstalledAddonRecord {
    InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, addon_id, None),
        addon_id: addon_id.to_string(),
        addon_type: AddonType::Local,
        name: addon_id.to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some(SEEDED_BINARY.to_string()),
        expected_sha256: Some("00".repeat(32)),
        has_meta_capability: false,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: false,
        capabilities: vec!["streams".to_string()],
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        installed_at: 0,
        updated_at: 0,
    }
}

/// Write a local addon *row* straight into the boot database, before the core
/// opens it. The row being genuinely there is the whole point of these tests.
async fn seed_local_addon_row(data_dir: &Path) {
    let db = DbManager::new(data_dir.join("delulu.db")).expect("open boot database");
    let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    repo.upsert_addon(local_addon(SEEDED_ID))
        .await
        .expect("seed local addon");

    assert!(
        repo.get_addon(AddonType::Local, SEEDED_ID)
            .await
            .unwrap()
            .is_some(),
        "the seeded local addon must exist before the core boots"
    );
}

/// A seeded local addon whose executable is on disk, as a completed install
/// leaves it. Boot reconciles the row against the payload, so a test that means
/// "this host has a working addon" has to seed both halves.
async fn seed_installed_local_addon(data_dir: &Path) {
    seed_local_addon_row(data_dir).await;

    let storage = FileStorageManager::new(data_dir).expect("open storage root");
    let binary = storage
        .addon_binary_path(SEEDED_ID, SEEDED_BINARY)
        .expect("addon binary path");
    std::fs::create_dir_all(binary.parent().unwrap()).expect("create addon directory");
    std::fs::write(&binary, b"seeded addon binary").expect("write seeded addon binary");
}

fn config_for(data_dir: &Path, capabilities: HostCapabilities) -> Config {
    let mut config = config_in(data_dir);
    config.capabilities = capabilities;
    config
}

/// A booted core plus the profile session that the addon and catalog routes
/// require.
///
/// Onboarding is orthogonal to what these tests are about, so it happens once in
/// [`HostUnderTest::boot`] and the resulting session is carried on every request,
/// keeping the assertions focused on host capabilities.
struct HostUnderTest {
    client: reqwest::Client,
    core: TestCore,
    profile_token: String,
}

impl HostUnderTest {
    async fn boot(temp: tempfile::TempDir, config: Config) -> Self {
        let core = boot_core(temp, config).await;
        let profile_token = provision_profile_session_over_http(&core).await;
        Self {
            client: reqwest::Client::new(),
            core,
            profile_token,
        }
    }

    /// A request already carrying the bearer token and the profile session.
    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.core.url(path))
            .bearer_auth(&self.core.token)
            .header("x-profile-token", &self.profile_token)
    }

    /// GET a path, expecting 200, parsed as JSON.
    async fn get_json(&self, path: &str) -> serde_json::Value {
        let res = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "GET {path}");
        res.json().await.unwrap()
    }

    /// The installed addon ids the API reports.
    async fn installed_addon_ids(&self) -> Vec<String> {
        self.get_json("/api/v1/addons").await["addons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|addon| addon["addon_id"].as_str().unwrap().to_string())
            .collect()
    }
}

#[tokio::test]
async fn test_host_without_local_addons_has_no_local_addon_type() {
    let temp = tempfile::tempdir().unwrap();
    seed_installed_local_addon(temp.path()).await;

    let config = config_for(temp.path(), HostCapabilities::HTTP_ADDONS_ONLY);
    let host = HostUnderTest::boot(temp, config).await;

    // The row is on disk, and this host has no way to see it.
    assert!(host.installed_addon_ids().await.is_empty());

    let by_type = host.get_json("/api/v1/addons/local").await;
    assert!(by_type["addons"].as_array().unwrap().is_empty());

    // Targeting the seeded id behaves exactly like an addon that was never
    // installed - which is what stops every route from reaching a process spawn.
    for path in [
        "/api/v1/addons/local/local.seeded",
        "/api/v1/addons/local/local.seeded/health",
    ] {
        assert_eq!(
            host.request(reqwest::Method::GET, path)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "GET {path} must behave as if the addon does not exist"
        );
    }

    // Installing one is refused before any download or execution. This is the
    // only entry point that does not resolve an existing record first, because
    // it accepts a manifest URL or inline JSON.
    let res = host
        .request(reqwest::Method::POST, "/api/v1/addons/local")
        .json(&serde_json::json!({ "manifest_url": "http://127.0.0.1:1/manifest.json" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "not_found");

    // The refused install wrote nothing.
    assert!(host.installed_addon_ids().await.is_empty());

    // The host's own declaration is reported, so a client never has to guess
    // whether an empty addon list means "none installed" or "not served here".
    let health = host.get_json("/api/v1/health").await;
    assert_eq!(health["capabilities"]["local_addons"], false);
}

#[tokio::test]
async fn test_host_with_local_addons_sees_the_same_seeded_row() {
    // Same fixture, one capability bit flipped: the row that was invisible to
    // the HTTP-only host is simply a normal installed addon here. Without this
    // control the first test would pass even if nothing were being seeded.
    let temp = tempfile::tempdir().unwrap();
    seed_installed_local_addon(temp.path()).await;

    let config = config_for(temp.path(), HostCapabilities::ALL);
    let host = HostUnderTest::boot(temp, config).await;

    assert_eq!(host.installed_addon_ids().await, vec![SEEDED_ID.to_string()]);

    // And it is a *working* addon, because its payload is where the row says it
    // is - boot reconciliation leaves it alone.
    let seeded = host.get_json("/api/v1/addons/local/local.seeded").await;
    assert_eq!(seeded["addon"]["is_installed"], true);

    let health = host.get_json("/api/v1/health").await;
    assert_eq!(health["capabilities"]["local_addons"], true);
}

#[tokio::test]
async fn test_local_addon_whose_payload_is_gone_is_not_reported_as_installed() {
    // The row a deleted, quarantined or never-restored payload leaves behind.
    // It used to read as installed everywhere except the health probe.
    let temp = tempfile::tempdir().unwrap();
    seed_local_addon_row(temp.path()).await;

    let config = config_for(temp.path(), HostCapabilities::ALL);
    let host = HostUnderTest::boot(temp, config).await;

    let seeded = host.get_json("/api/v1/addons/local/local.seeded").await;
    assert_eq!(
        seeded["addon"]["is_installed"], false,
        "a local addon with no payload on disk must not be reported as installed"
    );

    // Reporting is one thing, losing the addon is another: the row survives, so
    // a reinstall reuses its identity, settings and API key.
    assert_eq!(host.installed_addon_ids().await, vec![SEEDED_ID.to_string()]);
}

#[tokio::test]
async fn test_host_without_local_addons_keeps_the_rows() {
    // Hiding is not deleting: the row must survive, so a host that regains the
    // capability finds its addons instead of a hole where they used to be.
    let temp = tempfile::tempdir().unwrap();
    seed_installed_local_addon(temp.path()).await;

    let config = config_for(temp.path(), HostCapabilities::HTTP_ADDONS_ONLY);
    let host = HostUnderTest::boot(temp, config).await;

    // Every local-addon write route must report the addon as missing rather
    // than mutating or removing it.
    let writes = [
        (
            reqwest::Method::PATCH,
            "/api/v1/addons/local/local.seeded",
            Some(serde_json::json!({ "is_enabled": false })),
        ),
        (
            reqwest::Method::DELETE,
            "/api/v1/addons/local/local.seeded",
            None,
        ),
        (
            reqwest::Method::DELETE,
            "/api/v1/addons/local/local.seeded/api-key",
            None,
        ),
    ];

    for (method, path, body) in writes {
        let mut req = host.request(method.clone(), path);
        if let Some(body) = body {
            req = req.json(&body);
        }
        assert_eq!(
            req.send().await.unwrap().status(),
            StatusCode::NOT_FOUND,
            "{method} {path} must report not_found"
        );
    }

    let db = DbManager::new(host.core.db_path()).expect("reopen boot database");
    let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
    let kept = repo
        .get_addon(AddonType::Local, SEEDED_ID)
        .await
        .unwrap()
        .expect("the hidden local addon must still exist");
    assert!(kept.is_enabled, "a hidden local addon must not be disabled");
}
