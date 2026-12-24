//! Installing a local addon: a signed manifest in, a runnable executable and a
//! row out.
//!
//! Two different things are pinned here, and they fail for different reasons.
//!
//! **The contract.** The manifests the real catalog publishes today are frozen
//! under `tests/fixtures/local_addons/` and verified against the official public
//! key. The publisher signed them with a private key this repository has never
//! held, so these tests cannot be satisfied by the core agreeing with itself:
//! they fail the day the core's canonicalisation, its domain separator, or its
//! pinned key drifts away from what the catalog signs. (The fixtures were
//! verified independently, with PyNaCl, before being frozen.)
//!
//! **The pipeline.** manifest -> contract validation -> signature -> this
//! platform's asset -> checksum -> file -> row, driven with a manifest this suite
//! signs itself and bytes it already holds. The one step that needs the network
//! is a parameter of the pipeline, which is what lets the ordering that matters
//! be asserted rather than assumed: a manifest that fails validation, the
//! signature, or the platform lookup must leave the fetcher untouched, so nothing
//! is downloaded before the manifest is trusted.
//!
//! The installs here cannot use a loopback mock the way the addon *query* suites
//! do, because the guarded outbound path requires HTTPS for a manifest and for a
//! binary alike — a mock server would need a certificate the core has no reason
//! to trust. Supplying the fetch as a value is what the pipeline needs instead;
//! the guarded downloader itself is covered by `net::outbound`'s own tests and by
//! `transport_guard_tests.rs`.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

use std::sync::atomic::{AtomicBool, Ordering};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dad_local_core::LocalAddonManifest;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use serde_json::{json, Value};

use delulu_core::addons::capabilities::{extract_api_key_gate, extract_capabilities};
use delulu_core::addons::catalog::AddonCatalog;
use delulu_core::addons::local::resolve_binary;
use delulu_core::addons::local::installer::LocalAddonInstaller;
use delulu_core::addons::local::trust::PAYLOAD_DOMAIN;

/// The official Delulu Ed25519 **verifying** key: the public half the publisher
/// signs with, and the value `build.rs` embeds as `DELULU_PINNED_PUBKEY` in a
/// release build. A verifying key is public by design — freezing it here exposes
/// nothing, and it is what makes the tests below a contract rather than a
/// tautology.
const OFFICIAL_PUBKEY: &str = "1be8d79fd4c72411409091f1cfddd8180910b91c21c2aa32c26113c6ad721f6f";

/// The published Traileroo manifest, frozen at v0.2.0.
const TRAILEROO_MANIFEST: &str =
    include_str!("fixtures/local_addons/traileroo-0.2.0.manifest.json");

/// The published Rosseta manifest, frozen at v0.2.0. It is the catalog's gated
/// entry, so it is also what pins the shape of the key gate.
const ROSSETA_MANIFEST: &str = include_str!("fixtures/local_addons/rosseta-0.2.0.manifest.json");

/// The id every install in this suite is recorded under. Reverse-DNS, which the
/// manifest contract enforces: lower case, dots, and dashes only.
const ADDON_ID: &str = "dev.delulu.install-test";

/// The URL the pipeline hands to the fetcher. Nothing is required to serve it:
/// the fetch is supplied by the test.
const FIXTURE_URL: &str = "https://addons.example.com/fixture.bin";

// ============================================================================
// The contract: what the catalog publishes, the core must accept
// ============================================================================

fn parse(fixture: &str) -> LocalAddonManifest {
    let value: Value = serde_json::from_str(fixture).expect("the fixture is JSON");
    LocalAddonManifest::parse(&value).expect("the published manifest satisfies the contract")
}

#[test]
fn the_published_catalog_manifests_verify_against_the_official_key() {
    for fixture in [TRAILEROO_MANIFEST, ROSSETA_MANIFEST] {
        let manifest = parse(fixture);

        LocalAddonVerifier::verify_manifest_signature(&manifest, OFFICIAL_PUBKEY).unwrap_or_else(|e| {
            panic!(
                "the published signature for {} {} must verify against the official key: {e}",
                manifest.id, manifest.version
            )
        });
    }
}

#[test]
fn the_published_manifest_names_the_asset_this_core_would_run() {
    let manifest = parse(TRAILEROO_MANIFEST);

    assert_eq!(manifest.id, "dev.fearless.traileroo");
    assert_eq!(manifest.version, "0.2.0");
    assert_eq!(manifest.protocol_version, "2.0");

    let asset = manifest
        .platform_assets
        .get("windows-x64")
        .expect("the published windows-x64 asset");
    // What the installer writes into the row, and therefore what
    // `resolve_binary` will look for on disk later: the *name* from the manifest,
    // never a path.
    assert_eq!(asset.binary_name, "traileroo.exe");
    assert!(
        !asset.binary_name.contains(['/', '\\']),
        "the name is joined to the addon's own directory, so it must not be a path"
    );
    assert_eq!(asset.entry_command, "rpc");
    assert_eq!(
        asset.sha256,
        "6a678d8338c0905f3392697ef94f3feac75c5725756b5c50bff4595ebc8420a7"
    );

    // The rest of the plan the core derives from the published document.
    let value: Value = serde_json::from_str(TRAILEROO_MANIFEST).unwrap();
    let caps = extract_capabilities(&value);
    assert!(
        caps.has_meta,
        "the published manifest asks to enrich metadata"
    );
    assert!(!caps.has_direct_stream && !caps.has_subtitle);
    assert!(
        !extract_api_key_gate(&value).required,
        "the published manifest declares no key gate"
    );
}

#[test]
fn the_published_gated_manifest_carries_the_key_page_the_core_reads() {
    let value: Value = serde_json::from_str(ROSSETA_MANIFEST).unwrap();
    let manifest = parse(ROSSETA_MANIFEST);

    // The gate is read from the document by the production extractor, because
    // that - not the typed struct - is what ends up in the row.
    let gate = extract_api_key_gate(&value);
    assert!(gate.required, "the published manifest gates the addon");
    assert_eq!(
        gate.page_url.as_deref(),
        Some("https://www.opensubtitles.com/en/consumers")
    );
    assert_eq!(extract_capabilities(&value).capabilities, vec!["subtitle"]);
    assert_eq!(manifest.platform_assets.len(), 1);
}

#[test]
fn a_manifest_altered_after_signing_is_refused() {
    // The checksum is the field that decides which bytes are allowed to run, so
    // it is the field an attacker would move - and the one the signature exists
    // to protect. The altered document is still perfectly contract-valid.
    let platform = LocalAddonInstaller::current_platform_key();
    let mut value: Value = serde_json::from_str(TRAILEROO_MANIFEST).unwrap();
    value["platform_assets"][platform]["sha256"] = json!("0".repeat(64));

    let manifest = LocalAddonManifest::parse(&value).expect("still contract-valid");

    let err = LocalAddonVerifier::verify_manifest_signature(&manifest, OFFICIAL_PUBKEY)
        .expect_err("an altered manifest must not verify");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    assert!(
        err.to_string().contains("signature"),
        "the refusal must name the signature: {err}"
    );
}

#[test]
fn a_manifest_is_refused_when_the_key_is_not_the_official_one() {
    let manifest = parse(TRAILEROO_MANIFEST);
    // A perfectly valid Ed25519 key. Just not the one the catalog signs with.
    let other = Publisher::new();

    let err = LocalAddonVerifier::verify_manifest_signature(&manifest, &other.pubkey_hex)
        .expect_err("a manifest must not verify under an unrelated key");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
}

/// Guards key rotation.
///
/// A release build pins the key `build.rs` was given, and the catalog signs with
/// one specific key. If the two ever disagree, every install fails closed at the
/// signature step and the only symptom is an addon store that refuses
/// everything - so the disagreement is made to fail here instead, while the two
/// facts are still visible together.
#[test]
#[cfg(not(debug_assertions))]
fn a_release_build_pins_the_key_the_catalog_signs_with() {
    let pinned = LocalAddonVerifier::get_official_public_key(&LocalAddonTrust::default())
        .expect("a release build pins a public key");

    assert_eq!(
        pinned.to_lowercase(),
        OFFICIAL_PUBKEY,
        "DELULU_OFFICIAL_PUBKEY and the published manifests disagree"
    );
}

// ============================================================================
// The pipeline: a signed manifest in, an executable and a row out
// ============================================================================

/// A signing identity that exists only in this process: the same construction a
/// publisher uses, from a private key no fixture anywhere holds.
///
/// A test cannot sign with the official key, and must not want to: a debug build
/// carries an override for exactly this reason, and it is dead code in a release
/// build.
struct Publisher {
    key: SigningKey,
    /// The public half, hex - what the core is told to trust.
    pubkey_hex: String,
}

impl Publisher {
    fn new() -> Self {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let key = SigningKey::from_bytes(&secret);
        let pubkey_hex = hex::encode(key.verifying_key().to_bytes());
        Self { key, pubkey_hex }
    }

    /// Sign `manifest` in place and return it.
    ///
    /// The payload is built here rather than through
    /// [`LocalAddonVerifier::signing_payload`], because signing with the function under
    /// test would make every pipeline test agree with the verifier by
    /// construction. This is the documented rule implemented a second time; the
    /// published manifests above are the real guard on the rule itself.
    fn sign(&self, mut manifest: Value) -> Value {
        let mut unsigned = manifest.clone();
        unsigned
            .as_object_mut()
            .expect("a manifest is a JSON object")
            .remove("signature");

        let canonical = serde_json::to_vec(&unsigned).expect("canonical json");
        let mut payload = Vec::with_capacity(PAYLOAD_DOMAIN.len() + canonical.len());
        payload.extend_from_slice(PAYLOAD_DOMAIN);
        payload.extend_from_slice(&canonical);

        manifest["signature"] = json!(STANDARD.encode(self.key.sign(&payload).to_bytes()));
        manifest
    }
}

/// A contract-valid manifest that installs the fixture binary, before signing.
///
/// Every field is spelled out, including the ones that have a default. The typed
/// form the verifier hashes *materialises* those defaults, so a field left out of
/// the document would appear in the payload the core builds and not in the one
/// this suite signs - a difference that has nothing to do with the property under
/// test.
fn unsigned_fixture_manifest(sha256: &str) -> Value {
    let mut manifest = json!({
        "id": ADDON_ID,
        "name": "Install Test Addon",
        "version": "1.0.0",
        "type": "local",
        "protocol_version": "2.0",
        "description": "A manifest signed by the install suite.",
        "publisher": "delulu-tests",
        "logo": "https://example.com/logo.png",
        "capabilities": ["meta", "direct_stream", "subtitle"],
        "platform_assets": {},
    });

    manifest["platform_assets"][LocalAddonInstaller::current_platform_key()] = json!({
        "download_url": FIXTURE_URL,
        "binary_name": fixture_addon_name(),
        "sha256": sha256,
        "entry_command": "rpc",
    });

    manifest
}

fn fixture_manifest(publisher: &Publisher, sha256: &str) -> Value {
    publisher.sign(unsigned_fixture_manifest(sha256))
}

/// The checksum of the bytes an install of the fixture will be handed.
fn fixture_sha256() -> String {
    LocalAddonVerifier::calculate_file_sha256(fixture_addon_path()).expect("hash the fixture addon")
}

/// A state whose config trusts a publisher this suite generated.
///
/// `Config::for_tests()` verifies against the compiled-in key, which is a
/// placeholder in a debug build, so naming a trust root is the only way a debug
/// test can install anything at all. Production cannot do this:
/// [`LocalAddonTrust::official_pubkey_override`] returns `None` in a release build, so
/// the trust root is never a runtime value there.
fn state_trusting(publisher: &Publisher) -> AppState {
    let mut config = Config::for_tests();
    config.local_addon_trust.official_pubkey = Some(publisher.pubkey_hex.clone());
    create_test_state_with_config(config)
}

/// Drive the pipeline with a fetch that hands back the fixture's own bytes, and
/// record that the fetch was reached at all.
async fn install_with_fixture_bytes(
    state: &AppState,
    manifest: Value,
    fetched: &AtomicBool,
    manifest_url: Option<String>,
) -> std::result::Result<InstalledAddonRecord, AppError> {
    LocalAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        manifest_url,
        |download_url| {
            assert_eq!(
                download_url, FIXTURE_URL,
                "the fetch must be handed the URL the signed manifest names"
            );
            fetched.store(true, Ordering::SeqCst);
            let bytes = fixture_addon_bytes();
            async move { Ok(bytes) }
        },
        &state.storage,
        &state.addon_repo,
        &state.config,
    )
    .await
}

#[tokio::test]
async fn a_signed_manifest_installs_an_addon_that_answers_a_query() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);
    let sha256 = fixture_sha256();
    let manifest = fixture_manifest(&publisher, &sha256);

    let fetched = AtomicBool::new(false);
    let record = install_with_fixture_bytes(
        &state,
        manifest,
        &fetched,
        Some("https://addons.example.com/manifest.json".to_string()),
    )
    .await
    .expect("a signed manifest must install");
    assert!(fetched.load(Ordering::SeqCst), "the install must fetch");

    // What the row carries. The name in particular: nothing else remembers where
    // the executable went, so a wrong name here is an addon that installs and can
    // never be run.
    assert_eq!(record.addon_id, ADDON_ID);
    assert_eq!(record.addon_type, AddonType::Local);
    assert_eq!(record.name, "Install Test Addon");
    assert_eq!(record.version, "1.0.0");
    assert_eq!(
        record.binary_name.as_deref(),
        Some(fixture_addon_name().as_str())
    );
    assert_eq!(record.expected_sha256.as_deref(), Some(sha256.as_str()));
    assert!(record.is_installed && record.is_enabled);
    assert!(
        record.has_meta_capability
            && record.has_direct_stream_capability
            && record.has_subtitle_capability,
        "the capabilities the manifest declares must reach the row: {record:?}"
    );
    assert!(!record.has_torrent_capability);
    assert!(
        !record.api_key_required,
        "the manifest declares no key gate"
    );
    assert_eq!(
        record.installed_from.as_deref(),
        Some("https://addons.example.com/manifest.json")
    );

    // The row and the disk agree, through the one rule that answers "which file
    // do I run" - the same rule every caller uses at query time.
    let binary = resolve_binary(&record, &state.storage).expect("the installed addon must resolve");
    assert_eq!(binary.sha256, sha256);
    assert!(binary.path.is_file(), "the executable must be on disk");

    // And the record is usable: the orchestrator picks up exactly what the
    // install wrote, so a stream request reaches the child process and comes back
    // carrying the id that was asked for.
    let router = build_client_router(state);
    // Media resolution runs as a profile; onboarding is orthogonal to the install
    // pipeline, so it happens here once and the session is carried on the query.
    let session = provision_profile_session_over_router(&router, &test_bearer()).await;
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
    assert_eq!(streams[0]["title"], json!("Fake Stream 550"));
}

#[tokio::test]
async fn an_installed_addon_records_the_key_gate_the_manifest_declares() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);
    let mut manifest = unsigned_fixture_manifest(&fixture_sha256());
    manifest["api_key"] = json!({
        "required": true,
        "page_url": "https://example.com/keys",
    });
    // Signed with the gate in place, so the gate is part of what the signature
    // covers rather than something bolted on afterwards.
    let manifest = publisher.sign(manifest);

    let record = install_with_fixture_bytes(&state, manifest, &AtomicBool::new(false), None)
        .await
        .expect("a gated manifest must install");

    assert!(record.api_key_required);
    assert_eq!(
        record.api_key_page_url.as_deref(),
        Some("https://example.com/keys")
    );
    assert!(!record.is_authorized(), "a gated addon needs a key first");
}

#[tokio::test]
async fn a_manifest_that_fails_verification_downloads_nothing() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);
    let platform = LocalAddonInstaller::current_platform_key();

    // Signed, then altered: the document is still contract-valid, and the
    // checksum no longer describes the bytes the publisher put its name to.
    let mut manifest = fixture_manifest(&publisher, &fixture_sha256());
    manifest["platform_assets"][platform]["sha256"] = json!("0".repeat(64));

    let fetched = AtomicBool::new(false);
    let err = install_with_fixture_bytes(&state, manifest, &fetched, None)
        .await
        .expect_err("an altered manifest must not install");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    assert!(
        err.to_string().contains("signature"),
        "the document is contract-valid, so the refusal must be the signature: {err}"
    );
    assert!(
        !fetched.load(Ordering::SeqCst),
        "nothing may be fetched before the manifest is trusted"
    );
    assert!(
        state
            .addon_repo
            .get_addon(AddonType::Local, ADDON_ID)
            .await
            .expect("read the addon")
            .is_none(),
        "a refused manifest must not leave a row"
    );
}

#[tokio::test]
async fn a_manifest_with_no_signature_downloads_nothing() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);

    let mut manifest = fixture_manifest(&publisher, &fixture_sha256());
    manifest
        .as_object_mut()
        .expect("a manifest is a JSON object")
        .remove("signature");

    let fetched = AtomicBool::new(false);
    let err = install_with_fixture_bytes(&state, manifest, &fetched, None)
        .await
        .expect_err("an unsigned manifest must not install");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    assert!(
        err.to_string().to_lowercase().contains("signature"),
        "an unsigned manifest must be refused as a signature, not as a field: {err}"
    );
    assert!(
        !fetched.load(Ordering::SeqCst),
        "nothing may be fetched before the manifest is trusted"
    );
}

#[tokio::test]
async fn a_manifest_without_this_platforms_binary_downloads_nothing() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);

    // A well-formed platform key that is not this host's, so the manifest is
    // perfectly valid and simply not for us.
    let other = ["linux-x64", "windows-x64", "darwin-arm64", "darwin-x64"]
        .into_iter()
        .find(|key| *key != LocalAddonInstaller::current_platform_key())
        .expect("some platform is not this one");
    let mut manifest = unsigned_fixture_manifest(&fixture_sha256());
    let asset = manifest["platform_assets"][LocalAddonInstaller::current_platform_key()].clone();
    let mut assets = serde_json::Map::new();
    assets.insert(other.to_string(), asset);
    manifest["platform_assets"] = Value::Object(assets);
    let manifest = publisher.sign(manifest);

    let fetched = AtomicBool::new(false);
    let err = install_with_fixture_bytes(&state, manifest, &fetched, None)
        .await
        .expect_err("an addon with no binary for this platform must not install");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    assert!(
        !fetched.load(Ordering::SeqCst),
        "a missing platform is not a download that fails later"
    );
}

#[tokio::test]
async fn bytes_that_do_not_match_the_signed_checksum_are_refused_and_not_kept() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);
    let manifest = fixture_manifest(&publisher, &fixture_sha256());

    // What the checksum is for: the URL resolves, the transport succeeds, and the
    // bytes are not the ones the publisher signed - a mirror serving a different
    // build is the benign version of this.
    let err = LocalAddonInstaller::install_from_manifest_with_fetch(
        manifest,
        None,
        |_download_url| async { Ok(b"not the binary the manifest signed".to_vec()) },
        &state.storage,
        &state.addon_repo,
        &state.config,
    )
    .await
    .expect_err("bytes that do not match the checksum must not install");

    assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    assert!(
        err.to_string().contains("SHA-256 mismatch"),
        "the refusal must name the checksum: {err}"
    );
    assert!(
        !state
            .storage
            .addon_binary_path(ADDON_ID, &fixture_addon_name())
            .expect("addon binary path")
            .exists(),
        "a failed install must not leave a file"
    );
    assert!(
        state
            .addon_repo
            .get_addon(AddonType::Local, ADDON_ID)
            .await
            .expect("read the addon")
            .is_none(),
        "a failed install must not leave a row"
    );
}

#[tokio::test]
async fn installing_by_catalog_id_hands_the_listed_manifest_url_to_the_guarded_fetcher() {
    let publisher = Publisher::new();
    let mut config = Config::for_tests();
    config.local_addon_trust.official_pubkey = Some(publisher.pubkey_hex.clone());
    config.outbound = delulu_core::net::OutboundPolicy::default();
    let state = create_test_state_with_config(config);

    // The catalog the route installs from: an entry the shell would have shown,
    // with its manifest URL. Plain HTTP on a dead port, because what is under
    // test is that the URL the catalog lists is the one the core validates and
    // fetches - and that the guarded fetcher still refuses it for not being
    // HTTPS, even though the catalog offered it.
    let catalog = delulu_core::addons::catalog::AddonCatalogStore {
        addons: vec![delulu_core::addons::catalog::CatalogAddonEntry {
            id: ADDON_ID.to_string(),
            name: "Install Test Addon".to_string(),
            version: "1.0.0".to_string(),
            addon_type: "local".to_string(),
            description: Some("Listed by the install suite.".to_string()),
            publisher: Some("delulu-tests".to_string()),
            manifest_url: "http://127.0.0.1:1/manifest.json".to_string(),
            logo: None,
        }],
    };

    let err = LocalAddonInstaller::install_by_id(
        ADDON_ID,
        &catalog,
        &state.storage,
        &state.addon_repo,
        &state.config,
    )
    .await
    .expect_err("a plain-HTTP manifest must not be fetched");

    assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    assert!(
        err.to_string().contains("HTTPS"),
        "the refusal must name the transport rule: {err}"
    );
}

#[tokio::test]
async fn installing_by_catalog_id_fails_when_the_catalog_does_not_list_the_addon() {
    let publisher = Publisher::new();
    let state = state_trusting(&publisher);
    let catalog = delulu_core::addons::catalog::AddonCatalogStore::default();

    let err = LocalAddonInstaller::install_by_id(
        ADDON_ID,
        &catalog,
        &state.storage,
        &state.addon_repo,
        &state.config,
    )
    .await
    .expect_err("an addon the catalog does not list cannot be installed");

    assert!(matches!(err, AppError::AddonNotFound(_)), "got {err:?}");
    assert!(
        err.to_string().contains(ADDON_ID),
        "the refusal must name the addon: {err}"
    );
}
