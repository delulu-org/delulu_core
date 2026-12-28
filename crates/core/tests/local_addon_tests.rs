//! Local addons: the executable an addon ships as, and the single path the core
//! takes to run it.
//!
//! A local addon is a native binary the core spawns and speaks JSON-RPC 2.0 to,
//! so these are the only tests in the suite that exercise a real child process:
//! resolution, the anti-tamper hash, the stdio framing, the contract validators,
//! and all three callers (the orchestrator, the health probe, the API-key probe)
//! that used to locate the binary their own way.
//!
//! The binary is `src/bin/delulu_fake_addon.rs`, built by cargo and found
//! through the shared `fixture_addon_path` helper, which reads
//! `CARGO_BIN_EXE_delulu_fake_addon`. It answers with the request's `tmdb_id`
//! echoed back, which is what lets a test assert that the request reached *that*
//! process rather than merely that a call succeeded.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

/// The id every addon in this suite is installed under.
const ADDON_ID: &str = "dev.delulu.fakeaddon";

fn fresh_state() -> AppState {
    create_test_state_with_config(Config::for_tests())
}

/// Install the fixture as a local addon, the way [`delulu_core::addons::local`]
/// does it: write the bytes into the addon's own directory, then record the file
/// **name** and the checksum of what is now on disk.
async fn install_fixture_addon(state: &AppState, gated: bool) -> InstalledAddonRecord {
    let name = fixture_addon_name();
    let bytes = fixture_addon_bytes();
    let path = state
        .storage
        .save_addon_binary(ADDON_ID, &name, &bytes)
        .await
        .expect("save the addon binary");

    let record = InstalledAddonRecord {
        uid: delulu_core::addons::compute_addon_uid(AddonType::Local, ADDON_ID, None),
        addon_id: ADDON_ID.to_string(),
        addon_type: AddonType::Local,
        name: "Fake Addon".to_string(),
        version: "1.0.0".to_string(),
        available_version: None,
        last_update_check_at: 0,
        base_url: None,
        installed_from: None,
        manifest_json: "{}".to_string(),
        is_enabled: true,
        is_installed: true,
        binary_name: Some(name),
        expected_sha256: Some(
            LocalAddonVerifier::calculate_file_sha256(&path).expect("hash the saved binary"),
        ),
        has_meta_capability: true,
        has_direct_stream_capability: true,
        has_torrent_capability: false,
        has_subtitle_capability: true,
        capabilities: vec![
            "meta".to_string(),
            "stream".to_string(),
            "subtitle".to_string(),
        ],
        api_key_required: gated,
        api_key_page_url: gated.then(|| "https://example.com/keys".to_string()),
        api_key_encrypted: None,
        installed_at: 1000,
        updated_at: 1000,
    };

    state
        .addon_repo
        .upsert_addon(record.clone())
        .await
        .expect("record the addon");

    record
}

/// The absolute path the addon's executable is expected at.
fn installed_binary_path(state: &AppState) -> std::path::PathBuf {
    state
        .storage
        .addon_binary_path(ADDON_ID, &fixture_addon_name())
        .expect("addon binary path")
}

/// A router over `state`, plus the profile session that every addon, catalog and
/// media route requires.
///
/// Onboarding is orthogonal to what this suite is about, so it happens here once
/// and the session is carried on every request. A media request without one is a
/// profile-less ghost talking to the core, and is refused the same way a
/// session-less addon call is.
async fn router_with_session(state: AppState) -> (axum::Router, String) {
    let router = build_client_router(state);
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;
    (router, session)
}

// ============================================================================
// The capability path, end to end, through a real child process
// ============================================================================

#[tokio::test]
async fn streams_are_answered_by_the_installed_binary() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let (router, session) = router_with_session(state).await;

    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/streams/movie/550",
        &test_bearer(),
        &session,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let (streams, _) = sse_items_and_done(&events, "stream");
    assert_eq!(streams.len(), 1);
    // The title carries the tmdb_id the core sent: this response came from the
    // binary that was asked, not from a cache or a default.
    assert_eq!(streams[0]["title"], json!("Fake Stream 550"));
    assert_eq!(streams[0]["addon_name"], json!("Fake Addon"));
    assert_eq!(
        streams[0]["playback_url"],
        json!("https://example.com/video.mp4")
    );
    assert!(streams[0].get("subtitles").is_none());
}

#[tokio::test]
async fn meta_is_enriched_by_the_installed_binary() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let (router, session) = router_with_session(state).await;

    let rating_req = json!({
        "items": [{ "media_type": "movie", "tmdb_id": 550 }]
    });
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(rating_req.clone()),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["results"][0]["imdb_id"], json!("tt0000550"));
    assert_eq!(body["results"][0]["overall_imdb_rating"], json!(8.8));
    assert_eq!(
        body["results"][0]["tomatometer"],
        json!({ "score": 82, "state": "certified_fresh" })
    );
    assert_eq!(
        body["results"][0]["popcornmeter"],
        json!({ "score": 91, "state": "verified_hot" })
    );
    assert_eq!(body["results"][0]["metacritic_score"], json!(74));

    // Cache hit check on second ratings request
    let (status, body) = send_json_with_session(
        &router,
        "POST",
        "/api/v1/meta/ratings",
        &test_bearer(),
        &session,
        Some(rating_req),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["results"][0]["imdb_id"], json!("tt0000550"));
    assert_eq!(body["results"][0]["overall_imdb_rating"], json!(8.8));
}

#[tokio::test]
async fn subtitles_are_answered_by_the_installed_binary() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let (router, session) = router_with_session(state).await;

    let (status, content_type, events) = send_sse_with_session(
        &router,
        "/api/v1/subtitles/movie/550",
        &test_bearer(),
        &session,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let (subtitles, _) = sse_items_and_done(&events, "subtitle");
    assert_eq!(subtitles.len(), 1);
    assert_eq!(subtitles[0]["id"], json!("fake-550"));
    assert_eq!(subtitles[0]["source"], json!("Fake Addon"));
    assert_eq!(subtitles[0]["url"], json!("https://example.com/subtitles/en.vtt"));
    assert_eq!(subtitles[0]["lang_code"], json!("en"));
    assert_eq!(subtitles[0]["format"], json!("vtt"));
    assert!(subtitles[0].get("addon_id").is_none());
    assert!(subtitles[0].get("provider").is_none());
}

#[tokio::test]
async fn health_pings_the_installed_binary() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let (router, session) = router_with_session(state).await;

    let (status, body) = send_json_with_session(
        &router,
        "GET",
        &format!("/api/v1/addons/local/{ADDON_ID}/health"),
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    // The addon's own identity comes back from the addon; the record's id comes
    // back from the row. Both being present is what proves a real pong.
    assert_eq!(body["addon_id"], json!(ADDON_ID));
    assert_eq!(body["health"]["addon_id"], json!(ADDON_ID));
    assert_eq!(body["health"]["name"], json!("Delulu Fake Addon"));
    assert_eq!(body["health"]["ok"], json!(true));
}

// ============================================================================
// The API-key probe
// ============================================================================

/// The probe is a dry run: it asks the addon once with the candidate key and
/// reports what the addon made of it.
async fn probe_key(
    router: &axum::Router,
    session: &str,
    key: &str,
) -> (StatusCode, serde_json::Value) {
    send_json_with_session(
        router,
        "POST",
        &format!("/api/v1/addons/local/{ADDON_ID}/api-key/verify"),
        &test_bearer(),
        session,
        Some(json!({ "api_key": key })),
    )
    .await
}

#[tokio::test]
async fn the_probe_reports_a_key_the_addon_accepts() {
    let state = fresh_state();
    install_fixture_addon(&state, true).await;
    let (router, session) = router_with_session(state).await;

    let (status, body) = probe_key(&router, &session, "a-good-key").await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["valid"], json!(true));
}

#[tokio::test]
async fn a_key_is_refused_for_an_addon_that_declares_no_gate() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let (router, session) = router_with_session(state.clone()).await;

    // The dry-run route refuses a key for an addon with no gate: there is
    // nothing to verify.
    let (status, body) = probe_key(&router, &session, "any-key").await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["error"]["code"], json!("conflict"));

    // The store route refuses it too.
    let (status, body) = send_json_with_session(
        &router,
        "PUT",
        &format!("/api/v1/addons/local/{ADDON_ID}/api-key"),
        &test_bearer(),
        &session,
        Some(json!({ "api_key": "any-key" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["error"]["code"], json!("conflict"));

    // The removal route refuses it as well: an addon that never declared a gate
    // has no key to remove, so a `200` there would be a ghost success.
    let (status, body) = send_json_with_session(
        &router,
        "DELETE",
        &format!("/api/v1/addons/local/{ADDON_ID}/api-key"),
        &test_bearer(),
        &session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["error"]["code"], json!("conflict"));

    // Nothing was written: no ciphertext may exist on a record whose contract
    // declares no key.
    let record = state
        .addon_repo
        .get_addon(AddonType::Local, ADDON_ID)
        .await
        .unwrap()
        .expect("the addon row");
    assert!(
        record.api_key_encrypted.is_none(),
        "an ungated addon must store no key"
    );
}

#[tokio::test]
async fn the_probe_reports_a_key_the_addon_rejects() {
    let state = fresh_state();
    install_fixture_addon(&state, true).await;
    let (router, session) = router_with_session(state).await;

    let (status, body) = probe_key(&router, &session, "invalid").await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"]["code"], json!("validation_error"));
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("rejected API key"),
        "body: {body}"
    );
}

#[tokio::test]
async fn the_probe_rejects_a_response_that_violates_the_contract() {
    let state = fresh_state();
    install_fixture_addon(&state, true).await;
    let (router, session) = router_with_session(state).await;

    // The fixture answers this sentinel with a `result` of the wrong shape. The
    // probe must treat that as failure: an addon that cannot honour the contract
    // cannot be said to have accepted the key.
    let (status, body) = probe_key(&router, &session, "malformed").await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(msg.contains("contract violation"), "body: {body}");
    assert!(
        !msg.contains("rejected API key"),
        "non-auth probe failure must not be mislabeled as rejected API key: {body}"
    );
}

// ============================================================================
// One rule for a binary that is not there
// ============================================================================

/// The regression this suite exists for.
///
/// Resolution used to live in three places and disagreed three ways: the
/// orchestrator walked a fallback ladder ending in "the first file in the addon
/// directory", the API-key probe handed the **directory** to the process
/// spawner, and health refused with its own message. Deleting the executable now
/// has to produce one identifiable cause, named the same way, at every caller.
#[tokio::test]
async fn a_missing_binary_is_reported_by_the_same_rule_to_every_caller() {
    let state = fresh_state();
    install_fixture_addon(&state, true).await;
    std::fs::remove_file(installed_binary_path(&state)).expect("delete the installed binary");
    let (router, session) = router_with_session(state.clone()).await;

    // Health refuses, and says why.
    let (status, health_body) = send_json_with_session(
        &router,
        "GET",
        &format!("/api/v1/addons/local/{ADDON_ID}/health"),
        &test_bearer(),
        &session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "body: {health_body}");
    assert_eq!(health_body["error"]["code"], json!("not_found"));
    let cause = health_body["error"]["message"]
        .as_str()
        .expect("a message");
    assert!(cause.contains("binary is missing"), "body: {health_body}");
    assert!(cause.contains(ADDON_ID), "body: {health_body}");

    // The probe refuses too - and no longer by handing a directory to the
    // spawner, which is what made this case unreadable before.
    let (status, probe_body) = probe_key(&router, &session, "a-good-key").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {probe_body}");
    assert!(
        probe_body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(cause),
        "the probe must name the same cause: {probe_body}"
    );

    // The orchestrator never asks it, because the addon is also key-gated and no
    // key was ever stored: an addon that is not authorized is not a failure, it
    // is simply not consulted. The health probe above is the channel that says
    // which addon broke.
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
    assert!(streams.is_empty());
    assert_eq!(
        done["degraded"],
        json!(false),
        "an addon that was never consulted is not degradation: {done}"
    );
}

// ============================================================================
// A broken addon is reported, not swallowed
// ============================================================================

/// The regression this section exists for.
///
/// The fan-out keeps whatever answers, so before the failure channel "the addon
/// is broken" and "the addon found nothing" produced byte-identical responses:
/// an empty shelf either way.
#[tokio::test]
async fn a_broken_addon_is_reported_as_degraded_not_silently_skipped() {
    let state = fresh_state();
    // Not key-gated, so the orchestrator really does consult it.
    install_fixture_addon(&state, false).await;
    std::fs::remove_file(installed_binary_path(&state)).expect("delete the installed binary");
    let (router, session) = router_with_session(state).await;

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
    assert!(streams.is_empty());
    assert_eq!(
        done["degraded"],
        json!(true),
        "a consulted addon that failed must show as degradation: {done}"
    );

    let failures = done["failures"].as_array().expect("a failures array");
    assert_eq!(failures.len(), 1, "done: {done}");
    assert_eq!(failures[0]["addon_id"], json!(ADDON_ID));
    assert_eq!(failures[0]["addon_name"], json!("Fake Addon"));
    assert_eq!(failures[0]["capability"], json!("streams"));
    assert!(
        failures[0]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("binary is missing"),
        "the failure must carry the same cause the other callers report: {done}"
    );
}

#[tokio::test]
async fn a_tampered_binary_is_refused_before_it_runs() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let path = installed_binary_path(&state);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open the installed binary");
    file.write_all(b" - tampered after install")
        .expect("tamper with the binary");
    file.flush().expect("flush");
    let (router, session) = router_with_session(state).await;

    let (status, body) = send_json_with_session(
        &router,
        "GET",
        &format!("/api/v1/addons/local/{ADDON_ID}/health"),
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], json!("tampered_binary"));
}

// ============================================================================
// Uninstall
// ============================================================================

#[tokio::test]
async fn uninstalling_removes_the_addons_files() {
    let state = fresh_state();
    install_fixture_addon(&state, false).await;
    let binary_dir = state
        .storage
        .local_addon_dir(ADDON_ID)
        .expect("addon directory");
    assert!(binary_dir.exists(), "the install wrote a directory");
    let (router, session) = router_with_session(state.clone()).await;

    let (status, body) = send_json_with_session(
        &router,
        "DELETE",
        &format!("/api/v1/addons/local/{ADDON_ID}"),
        &test_bearer(),
        &session,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(
        !binary_dir.exists(),
        "the addon's files must not outlive the addon"
    );
    assert!(
        state
            .addon_repo
            .get_addon(AddonType::Local, ADDON_ID)
            .await
            .expect("read back the addon")
            .is_none(),
        "the record must be gone too"
    );
}
