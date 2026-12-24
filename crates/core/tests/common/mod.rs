//! Shared fixtures for the Delulu Core test suites.
//!
//! Every integration test file in this directory begins with
//!
//! ```ignore
//! mod common;
//! use common::prelude::*;
//! ```
//!
//! The prelude is a glob import, and glob imports are exempt from the
//! `unused_imports` lint, so a file may take the whole set and use only the part
//! it needs. That keeps these suites free of per-file import bookkeeping while
//! still letting each file spell out its own section headers and helpers.
//!
//! # Why the suites are split the way they are
//!
//! They are split by concern: one file per thing that can break, so a failure
//! names the domain rather than a line in a wall of tests.
//!
//! # Outbound policy in these suites
//!
//! `Config::for_tests()` reaches loopback, because a suite's upstreams are mock
//! servers the suite started on this machine. That is a deliberate property of
//! the *fixture*, not of the core: `OutboundPolicy::default()` — the posture
//! production runs — still refuses private destinations, and the accessor that
//! production reads is not the test constructor. The restrictive default is
//! pinned by its own unit tests in `net::outbound` and, over a real socket, by
//! `transport_guard_tests.rs`, which narrows its `Config` on purpose.
//!
//! # `TestCore`
//!
//! [`boot_core`] boots a **real** core: the real object graph, a real loopback
//! listener, real HTTP. It is what a host does, minus the host. The core gets its
//! own runtime on its own thread, exactly as a mobile host embedding the library
//! would, and [`TestCore`] owns that thread so dropping it shuts the core down
//! and releases the data directory.

// `common` is a private module of each test binary, so nothing here is ever
// reachable from outside the crate. That makes every re-export in `prelude`
// technically unused, which is precisely the point: the prelude exists to be
// glob-imported, and a glob import is invisible to the `unused_imports` lint.
#![allow(unused_imports)]
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tokio::sync::RwLock;
use tower::ServiceExt;

use delulu_core::addons::catalog::AddonCatalogStore;
use delulu_core::config::{BindSpec, Config};
use delulu_core::database::file_storage::FileStorageManager;
use delulu_core::database::sqlite::connection::DbManager;
use delulu_core::database::sqlite::repositories::{
    InMemoryProfileSessionStore, SqliteAddonRepository, SqliteContinueWatchingRepository,
    SqliteFavoritesRepository, SqliteProfileRepository, SqliteWatchedRepository,
    SqliteWatchlistRepository,
};
use delulu_core::database::sqlite::traits::AddonRepository;
use delulu_core::orchestrator::MediaCacheManager;
use delulu_core::runtime::{Core, ReadyInfo};
use delulu_core::security::ApiKeyVault;
use delulu_core::server::AppState;

/// Everything a test file needs in scope, taken as `use common::prelude::*;`.
pub mod prelude {
    pub use axum::body::{to_bytes, Body};
    pub use axum::http::{Request, StatusCode};
    pub use axum::response::IntoResponse;
    pub use serde_json::json;
    pub use std::io::Write;
    pub use std::sync::Arc;
    pub use std::time::Duration;
    pub use tempfile::NamedTempFile;
    pub use tokio::sync::RwLock;
    pub use tower::ServiceExt;

    pub use dad_local_core::{MediaType, StreamItem, SubtitleFormat, SubtitleItem};
    pub use delulu_core::addons::catalog::AddonCatalogStore;
    pub use delulu_core::addons::local::process::AddonProcessRunner;
    pub use delulu_core::addons::local::trust::LocalAddonVerifier;
    pub use delulu_core::addons::AddonType;
    pub use delulu_core::config::{Config, LocalAddonTrust};
    pub use delulu_core::database::file_storage::FileStorageManager;
    pub use delulu_core::database::sqlite::connection::DbManager;
    pub use delulu_core::database::sqlite::repositories::{
        InMemoryProfileSessionStore, SqliteAccountRepository, SqliteAddonRepository,
        SqliteContinueWatchingRepository, SqliteFavoritesRepository, SqliteMetaRepository, SqliteProfileRepository,
        SqliteWatchedRepository, SqliteWatchlistRepository,
    };
    pub use delulu_core::database::sqlite::traits::{
        AccountRepository, AddonRepository, ContinueWatchingRepository, CreateAccountDto,
        InstalledAddonRecord,
    };
    pub use delulu_core::error::AppError;
    pub use delulu_core::net::OutboundPolicy;
    pub use delulu_core::orchestrator::{MediaCacheManager, UiStreamItem};
    pub use delulu_core::security::ApiKeyVault;
    pub use delulu_core::server::{build_client_router, AppState};

    pub use super::{
        boot_core, config_in, create_test_state_with_config, fixture_addon_bytes,
        fixture_addon_name, fixture_addon_path, http_client, parse_sse_events,
        provision_profile_session_over_http, provision_profile_session_over_router, send_json,
        send_json_with_session, send_sse_with_session, sse_items_and_done, test_bearer,
        test_config, SseEvent, TestCore, UNREACHABLE_CATALOG,
    };
}

/// A catalog URL that can never be reached.
///
/// Nothing listens on port 1, so a booted test core never pulls real catalog data
/// on startup or in its hourly background re-sync. The connection is refused
/// immediately, which keeps boot fast and the log quiet.
pub const UNREACHABLE_CATALOG: &str = "http://127.0.0.1:1/catalog.json";

/// The path cargo built the fixture addon binary to.
///
/// `src/bin/delulu_fake_addon.rs` is a real local addon: the core spawns it and
/// speaks JSON-RPC 2.0 to it over stdio, and it echoes back the `tmdb_id` it was
/// asked for, which is what lets a test assert that a request reached *that*
/// process rather than merely that a call succeeded.
pub fn fixture_addon_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_delulu_fake_addon"))
}

/// The fixture addon's file name, taken from the built path rather than
/// reconstructed, so no suite has to know when the platform appends `.exe`.
pub fn fixture_addon_name() -> String {
    fixture_addon_path()
        .file_name()
        .expect("the fixture binary has a file name")
        .to_string_lossy()
        .to_string()
}

/// The fixture addon's bytes, as an installer would have fetched them.
pub fn fixture_addon_bytes() -> Vec<u8> {
    std::fs::read(fixture_addon_path()).expect("read the fixture addon")
}

/// Bearer header value for the shared test token.
///
/// Handlers resolve the account owner from the bearer token, so every request in
/// these suites has to carry it — there is no unauthenticated path.
pub fn test_bearer() -> String {
    format!("Bearer {}", Config::TEST_AUTH_TOKEN)
}

/// Assemble a full [`AppState`] over an in-memory database.
///
/// This is the router-level fixture: no listener, no HTTP, no data directory.
/// Tests that need to exercise the middleware chain or a real socket use
/// [`boot_core`] instead.
pub fn create_test_state_with_config(config: delulu_core::config::Config) -> AppState {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    let storage_dir = tempfile::tempdir().unwrap();
    let storage = FileStorageManager::new(storage_dir.path()).unwrap();
    let outbound = config.outbound;
    let catalog = Arc::new(RwLock::new(AddonCatalogStore::default()));
    let test_key = [0x42u8; 32];
    let vault = Arc::new(ApiKeyVault::new(test_key).unwrap());
    let cache = MediaCacheManager::new(db.clone());
    let proxy_secret = vault.derive_capability_secret(b"delulu:stream:proxy:v1");
    let torrent_secret = vault.derive_capability_secret(b"delulu:stream:torrent:v1");
    let proxy_store = Arc::new(delulu_core::proxy::StreamProxyStore::with_secret(proxy_secret));
    let torrent_store = Arc::new(delulu_core::torrent::TorrentStreamStore::with_secret(torrent_secret));
    let torrent_engine = Arc::new(delulu_core::torrent::TorrentEngine::new(
        torrent_store.clone(),
    ));
    let orchestrator = Arc::new(delulu_core::orchestrator::AddonOrchestrator::new(
        addon_repo.clone(),
        vault.clone(),
        storage.clone(),
        outbound,
        cache,
        proxy_store.clone(),
        torrent_store.clone(),
    ));

    AppState {
        account_repo: Arc::new(delulu_core::database::SqliteAccountRepository::new(
            db.clone(),
        )),
        addon_repo,
        profile_repo: Arc::new(SqliteProfileRepository::new(db.clone(), vault.clone())),
        session_store: Arc::new(InMemoryProfileSessionStore::new(vault.clone())),
        continue_watching_repo: Arc::new(SqliteContinueWatchingRepository::new(db.clone())),
        watchlist_repo: Arc::new(SqliteWatchlistRepository::new(db.clone())),
        favorites_repo: Arc::new(SqliteFavoritesRepository::new(db.clone())),
        watched_repo: Arc::new(SqliteWatchedRepository::new(db.clone())),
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
        config: Arc::new(config),
        supabase: Arc::new(None),
        cloud_auth_store: Arc::new(delulu_core::auth::CloudAuthStore::new()),
    }
}

/// Small authenticated JSON helper mirroring the inline request style used
/// throughout the router-level suites.
///
/// The request carries a port-less loopback `Host`. Suites that exercise the
/// full app router (which enforces the DNS-rebinding guard) would otherwise have
/// to repeat the bound port on every call, and suites that use the bare client
/// router simply ignore the header.
pub async fn send_json(
    router: &axum::Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .uri(uri)
        .method(method)
        .header("Host", "127.0.0.1")
        .header("Authorization", auth);
    let body = match body {
        Some(v) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

/// Like [`send_json`], but also carrying the profile session header.
///
/// Every addon-management and catalog route is profile-scoped, so a suite that
/// touches one has to present the session it got from
/// [`provision_profile_session_over_router`].
pub async fn send_json_with_session(
    router: &axum::Router,
    method: &str,
    uri: &str,
    auth: &str,
    profile_token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .uri(uri)
        .method(method)
        .header("Host", "127.0.0.1")
        .header("Authorization", auth)
        .header("x-profile-token", profile_token);
    let body = match body {
        Some(v) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

#[derive(Debug, Clone)]
pub struct SseEvent {
    pub event: String,
    pub data: serde_json::Value,
}

/// Parse an `axum::response::sse::Sse` response body into typed event blocks.
pub fn parse_sse_events(bytes: &[u8]) -> Vec<SseEvent> {
    let text = String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let mut events = Vec::new();

    for block in text.split("\n\n") {
        let mut event_name = String::from("message");
        let mut data_lines = Vec::new();

        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("event:") {
                event_name = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.trim_start().to_string());
            }
        }

        if data_lines.is_empty() {
            continue;
        }

        let raw_data = data_lines.join("\n");
        let data = serde_json::from_str(&raw_data).unwrap_or(serde_json::Value::String(raw_data));
        events.push(SseEvent {
            event: event_name,
            data,
        });
    }

    events
}

/// Issue a GET SSE request carrying Bearer + profile session headers and collect all SSE events.
pub async fn send_sse_with_session(
    router: &axum::Router,
    uri: &str,
    auth: &str,
    profile_token: &str,
) -> (StatusCode, Option<String>, Vec<SseEvent>) {
    let req = Request::builder()
        .uri(uri)
        .method("GET")
        .header("Host", "127.0.0.1")
        .header("Authorization", auth)
        .header("x-profile-token", profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let events = parse_sse_events(&bytes);
    (status, content_type, events)
}

/// Split parsed SSE events into item payloads matching `item_event` plus the terminal `done` payload.
pub fn sse_items_and_done(
    events: &[SseEvent],
    item_event: &str,
) -> (Vec<serde_json::Value>, serde_json::Value) {
    let items = events
        .iter()
        .filter(|e| e.event == item_event)
        .map(|e| e.data.clone())
        .collect();
    let done = events
        .iter()
        .find(|e| e.event == "done")
        .map(|e| e.data.clone())
        .expect("SSE stream must terminate with a 'done' event");
    (items, done)
}

/// Create an account, add one profile and select it — the three explicit actions
/// onboarding performs — and return the profile session token.
///
/// Returning the token rather than a struct keeps the call sites short and makes
/// the ordering (account, then profile, then session) live in exactly one place.
pub async fn provision_profile_session_over_router(router: &axum::Router, auth: &str) -> String {
    let (status, body) = send_json(
        router,
        "POST",
        "/api/v1/auth/local",
        auth,
        Some(serde_json::json!({ "display_name": "Test Account" })),
    )
    .await;
    assert!(status.is_success(), "create local account: {status} {body}");

    let (status, body) = send_json(
        router,
        "POST",
        "/api/v1/profiles",
        auth,
        Some(serde_json::json!({ "name": "Test Profile" })),
    )
    .await;
    assert!(status.is_success(), "create profile: {status} {body}");
    let profile_id = body["profile"]["id"]
        .as_str()
        .expect("created profile carries an id")
        .to_string();

    let (status, body) = send_json(
        router,
        "POST",
        &format!("/api/v1/profiles/{profile_id}/select"),
        auth,
        Some(serde_json::json!({})),
    )
    .await;
    assert!(status.is_success(), "select profile: {status} {body}");

    body["profile_token"]
        .as_str()
        .expect("selecting a profile returns a session token")
        .to_string()
}

/// The same onboarding sequence as [`provision_profile_session_over_router`], but
/// spoken over a booted core's socket.
pub async fn provision_profile_session_over_http(core: &TestCore) -> String {
    let client = http_client();

    let res = client
        .post(core.url("/api/v1/auth/local"))
        .bearer_auth(&core.token)
        .json(&serde_json::json!({ "display_name": "Test Account" }))
        .send()
        .await
        .expect("create local account");
    assert!(res.status().is_success(), "create local account: {}", res.status());

    let res = client
        .post(core.url("/api/v1/profiles"))
        .bearer_auth(&core.token)
        .json(&serde_json::json!({ "name": "Test Profile" }))
        .send()
        .await
        .expect("create profile");
    assert!(res.status().is_success(), "create profile: {}", res.status());
    let body: serde_json::Value = res.json().await.expect("profile body");
    let profile_id = body["profile"]["id"]
        .as_str()
        .expect("created profile carries an id")
        .to_string();

    let res = client
        .post(core.url(&format!("/api/v1/profiles/{profile_id}/select")))
        .bearer_auth(&core.token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("select profile");
    assert!(res.status().is_success(), "select profile: {}", res.status());
    let body: serde_json::Value = res.json().await.expect("select body");

    body["profile_token"]
        .as_str()
        .expect("selecting a profile returns a session token")
        .to_string()
}

/// A [`Config`] pointed at a caller-owned directory.
///
/// Use this when the test needs to prepare the data directory before the core
/// opens it — seeding the database, for instance.
pub fn config_in(data_dir: &Path) -> Config {
    let mut config = Config::for_tests();
    config.bind = BindSpec::Ephemeral;
    config.data_dir = data_dir.to_path_buf();
    config
}

/// A fresh temporary data directory plus a [`Config`] pointed at it.
///
/// Keep the returned [`TempDir`] alive for as long as the core runs; dropping it
/// deletes the database.
pub fn test_config() -> (TempDir, Config) {
    let temp = tempfile::tempdir().expect("create temp data dir");
    let config = config_in(temp.path());
    (temp, config)
}

/// A real core, served over loopback, with its runtime on its own thread.
///
/// Dropping this shuts the core down and removes the data directory: the field
/// order in [`TestCore::drop`] matters, because the SQLite file handles must be
/// released before the directory can be deleted on Windows.
pub struct TestCore {
    /// e.g. `http://127.0.0.1:53124`
    pub base_url: String,
    /// The port actually bound — never the requested one when it was busy.
    pub port: u16,
    /// The bearer token the core was configured with.
    pub token: String,
    /// The directory the core is using as its data directory.
    pub data_dir: PathBuf,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    _temp: TempDir,
}

impl TestCore {
    /// Absolute URL for an API path.
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// The `Authorization` header value this core expects.
    pub fn bearer(&self) -> String {
        format!("Bearer {}", self.token)
    }

    /// Path to the core's SQLite database, for tests that inspect it directly.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("delulu.db")
    }

    /// Open a second connection to the core's database.
    ///
    /// Used to seed or inspect rows that the public API deliberately does not
    /// expose. SQLite handles the concurrent writer; the core reads committed
    /// rows on its next query.
    pub fn open_db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.db_path()).expect("open the core's database")
    }
}

impl Drop for TestCore {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // `_temp` is dropped once this method returns, by which point the core's
        // thread has ended and let go of its SQLite handles.
    }
}

/// Boot a real core and serve it over loopback until the returned value drops.
///
/// The core owns a runtime on a dedicated thread — the shape a mobile host will
/// use — so nothing here depends on the test's own runtime.
pub async fn boot_core(temp: TempDir, config: Config) -> TestCore {
    let data_dir = config.data_dir.clone();
    let (ready_tx, ready_rx) =
        tokio::sync::oneshot::channel::<std::result::Result<ReadyInfo, String>>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let thread = std::thread::Builder::new()
        .name("delulu-core-test".to_string())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("build the core's runtime");

            runtime.block_on(async move {
                match Core::bind(Arc::new(config)).await {
                    Ok(core) => {
                        let ready = core.ready().clone();
                        let _ = ready_tx.send(Ok(ready));
                        let _ = core
                            .serve(async move {
                                let _ = shutdown_rx.await;
                            })
                            .await;
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err.to_string()));
                    }
                }
            });

            // The runtime is dropped here, on this thread and outside any async
            // context, which is what releases the core's SQLite handles.
        })
        .expect("spawn the core's thread");

    let ready = match ready_rx.await {
        Ok(Ok(ready)) => ready,
        Ok(Err(err)) => panic!("the core failed to bind: {err}"),
        Err(_) => panic!("the core's boot task ended before reporting readiness"),
    };

    let token = ready
        .token
        .clone()
        .expect("boot_core needs a configured auth token; every test sets one");

    TestCore {
        base_url: format!("http://{}", ready.addr),
        port: ready.addr.port(),
        token,
        data_dir,
        shutdown: Some(shutdown_tx),
        thread: Some(thread),
        _temp: temp,
    }
}

/// A cheap client for talking to a [`TestCore`].
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("build http client")
}
