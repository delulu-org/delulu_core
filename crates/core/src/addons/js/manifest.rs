//! The JavaScript addon manifest contract.
//!
//! A sandboxed JavaScript add-on (`type: "js"`) executes inside Delulu Core's
//! QuickJS engine. Unlike native local add-ons (which are native executables signed
//! by Delulu's root Ed25519 key), JS add-ons are sandboxed and rely on the author's
//! cryptographically declared SHA-256 hash (`bundle.sha256`) for code integrity.
//!
//! # Enforced Invariants:
//! 1. `type` must strictly be `"js"`.
//! 2. Manifest must declare a single monolithic bundle: `bundle: { url, sha256 }`.
//! 3. `bundle.sha256` must be exactly 64 lowercase hexadecimal characters.
//! 4. Capabilities are restricted to the 4 canonical DAD capabilities:
//!    `meta`, `direct_stream`, `torrent`, `subtitle`.
//! 5. Signing fields (`signature`, `platform_assets`, `publicKeyId`) are rejected.

use std::collections::HashSet;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::addons::capabilities::{ExtractedApiKeyGate, ExtractedCapabilities};
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

/// The capability identifiers a JavaScript manifest may declare.
///
/// Mirrors the canonical `DAD_CAPABILITIES` union: these four and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsCapability {
    /// Metadata enrichment (IMDb id/rating, trailers).
    Meta,
    /// Directly-playable or proxied stream URLs.
    DirectStream,
    /// Torrent candidates for the host's torrent engine.
    Torrent,
    /// Subtitle tracks.
    Subtitle,
}

impl JsCapability {
    /// Canonical wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            JsCapability::Meta => "meta",
            JsCapability::DirectStream => "direct_stream",
            JsCapability::Torrent => "torrent",
            JsCapability::Subtitle => "subtitle",
        }
    }
}

/// The only value a JS manifest's `type` field may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsManifestKind {
    Js,
}

/// Specification of the single bundled JavaScript payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsBundle {
    /// URL where the single monolithic `.js` bundle file is hosted.
    pub url: String,
    /// Expected SHA-256 hash (64 hex characters) declared by the author.
    #[serde(alias = "sha_256")]
    pub sha256: String,
}

/// The optional API-key gate (`apiKey` in the SDK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsApiKeyGate {
    pub required: bool,
    #[serde(alias = "page_url")]
    pub page_url: String,
}

/// A validated JavaScript add-on manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsAddonManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub kind: JsManifestKind,
    pub bundle: JsBundle,
    pub capabilities: Vec<JsCapability>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
    #[serde(default, alias = "api_key")]
    pub api_key: Option<JsApiKeyGate>,
}

impl JsAddonManifest {
    /// Parse and validate a raw manifest JSON value.
    pub fn parse(raw: &Value, policy: OutboundPolicy) -> Result<Self> {
        reject_signing_fields(raw)?;

        let mut manifest: Self = serde_json::from_value(raw.clone()).map_err(|e| {
            tracing::warn!("[JsManifest] Invalid manifest JSON: {e}");
            AppError::Verification("Invalid JS addon manifest format.".to_string())
        })?;

        // Normalize author hash to lowercase
        manifest.bundle.sha256 = manifest.bundle.sha256.trim().to_ascii_lowercase();

        manifest.validate(policy)?;
        Ok(manifest)
    }

    /// Derive standardized capability flags for SQLite storage.
    pub fn capability_flags(&self) -> ExtractedCapabilities {
        let capabilities = self
            .capabilities
            .iter()
            .map(|c| c.as_str().to_string())
            .collect();
        ExtractedCapabilities {
            has_meta: self.capabilities.contains(&JsCapability::Meta),
            has_direct_stream: self.capabilities.contains(&JsCapability::DirectStream),
            has_torrent: self.capabilities.contains(&JsCapability::Torrent),
            has_subtitle: self.capabilities.contains(&JsCapability::Subtitle),
            capabilities,
        }
    }

    /// Derive standardized API-key gate for SQLite storage.
    pub fn api_key_gate(&self) -> ExtractedApiKeyGate {
        match &self.api_key {
            Some(gate) => ExtractedApiKeyGate {
                required: gate.required,
                page_url: Some(gate.page_url.trim().to_string()).filter(|u| !u.is_empty()),
            },
            None => ExtractedApiKeyGate {
                required: false,
                page_url: None,
            },
        }
    }

    fn validate(&self, policy: OutboundPolicy) -> Result<()> {
        if !is_reverse_dns_id(&self.id) {
            return Err(AppError::Verification(format!(
                "JS addon 'id' must be a reverse-DNS id (e.g. 'org.delulu.my-scraper') - got '{}'",
                self.id
            )));
        }

        if self.name.trim().is_empty() {
            return Err(AppError::Verification(
                "JS addon 'name' must not be empty".to_string(),
            ));
        }

        if !is_strict_semver(&self.version) {
            return Err(AppError::Verification(format!(
                "JS addon 'version' must be a strict 'major.minor.patch' version - got '{}'",
                self.version
            )));
        }

        validate_bundle(&self.bundle, policy)?;

        if self.capabilities.is_empty() {
            return Err(AppError::Verification(
                "JS addon 'capabilities' must declare at least one capability".to_string(),
            ));
        }

        let mut seen = HashSet::new();
        for capability in &self.capabilities {
            if !seen.insert(*capability) {
                return Err(AppError::Verification(format!(
                    "JS addon 'capabilities' declares '{}' more than once",
                    capability.as_str()
                )));
            }
        }

        if let Some(gate) = &self.api_key {
            if !is_reachable_url(&gate.page_url, policy) {
                return Err(AppError::Verification(
                    "JS addon 'apiKey.pageUrl' must be a valid HTTP(S) URL".to_string(),
                ));
            }
        }

        if let Some(logo) = &self.logo {
            if !logo.trim().is_empty() && !is_reachable_url(logo, policy) {
                return Err(AppError::Verification(
                    "JS addon 'logo' must be an HTTP(S) URL when set".to_string(),
                ));
            }
        }

        Ok(())
    }
}

/// Refuse native local add-on signing and asset fields.
fn reject_signing_fields(raw: &Value) -> Result<()> {
    let Some(obj) = raw.as_object() else {
        return Ok(());
    };
    for field in [
        "signature",
        "publicKeyId",
        "public_key_id",
        "platform_assets",
        "platformAssets",
    ] {
        if obj.contains_key(field) {
            return Err(AppError::Verification(format!(
                "JS addons are not signed with root keys - remove '{field}'. JS addons use sandboxed \
                 execution and author SHA-256 verification; native signing fields are prohibited."
            )));
        }
    }
    Ok(())
}

/// Validate the bundle URL and expected SHA-256 hash.
fn validate_bundle(bundle: &JsBundle, policy: OutboundPolicy) -> Result<()> {
    if !is_reachable_url(&bundle.url, policy) {
        return Err(AppError::Verification(format!(
            "JS addon bundle URL must be a valid HTTP(S) URL - got '{}'",
            bundle.url
        )));
    }

    if bundle.sha256.len() != 64 || !bundle.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Verification(format!(
            "JS addon 'bundle.sha256' must be exactly 64 hexadecimal characters - got '{}' (len: {})",
            bundle.sha256,
            bundle.sha256.len()
        )));
    }

    Ok(())
}

/// True for reverse-DNS lowercase alphanumeric segments (`^[a-z0-9]+(\.[a-z0-9-]+)+$`).
fn is_reverse_dns_id(id: &str) -> bool {
    let is_head = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let is_tail = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };

    let mut segments = id.split('.');
    let Some(head) = segments.next() else {
        return false;
    };
    if !is_head(head) {
        return false;
    }

    let mut tails = 0usize;
    for tail in segments {
        if !is_tail(tail) {
            return false;
        }
        tails += 1;
    }
    tails >= 1
}

/// Strict major.minor.patch version check.
fn is_strict_semver(version: &str) -> bool {
    let mut segments = version.split('.');
    let (Some(major), Some(minor), Some(patch), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    [major, minor, patch].iter().all(|s| is_version_segment(s))
}

fn is_version_segment(segment: &str) -> bool {
    match segment.as_bytes() {
        [b'0'] => true,
        [first, rest @ ..] => {
            first.is_ascii_digit() && *first != b'0' && rest.iter().all(u8::is_ascii_digit)
        }
        [] => false,
    }
}

fn is_reachable_url(value: &str, policy: OutboundPolicy) -> bool {
    match Url::parse(value) {
        Ok(url) => {
            let secure =
                url.scheme() == "https" || (url.scheme() == "http" && policy.allow_private);
            secure && url.host().is_some()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_manifest() -> Value {
        json!({
            "id": "org.delulu.test-scraper",
            "name": "Test Scraper",
            "version": "1.0.0",
            "type": "js",
            "description": "High performance stream scraper",
            "capabilities": ["direct_stream", "torrent", "subtitle"],
            "bundle": {
                "url": "https://cdn.example.com/addons/test/bundle.js",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            },
            "apiKey": {
                "required": true,
                "pageUrl": "https://example.com/api-key"
            }
        })
    }

    #[test]
    fn parses_valid_manifest_and_extracts_capabilities() {
        let raw = sample_manifest();
        let manifest = JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).unwrap();

        assert_eq!(manifest.id, "org.delulu.test-scraper");
        assert_eq!(manifest.name, "Test Scraper");
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(manifest.kind, JsManifestKind::Js);
        assert_eq!(
            manifest.bundle.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let caps = manifest.capability_flags();
        assert!(!caps.has_meta);
        assert!(caps.has_direct_stream);
        assert!(caps.has_torrent);
        assert!(caps.has_subtitle);

        let gate = manifest.api_key_gate();
        assert!(gate.required);
        assert_eq!(
            gate.page_url.as_deref(),
            Some("https://example.com/api-key")
        );
    }

    #[test]
    fn rejects_invalid_kind() {
        let mut raw = sample_manifest();
        raw["type"] = json!("http");
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());

        raw["type"] = json!("local");
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());
    }

    #[test]
    fn rejects_signing_fields() {
        let mut raw = sample_manifest();
        raw["signature"] = json!("deadbeef");
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());
    }

    #[test]
    fn rejects_invalid_sha256() {
        let mut raw = sample_manifest();
        raw["bundle"]["sha256"] = json!("too_short");
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());

        raw["bundle"]["sha256"] =
            json!("zzzzc44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());
    }

    #[test]
    fn rejects_duplicate_capabilities() {
        let mut raw = sample_manifest();
        raw["capabilities"] = json!(["direct_stream", "direct_stream"]);
        assert!(JsAddonManifest::parse(&raw, OutboundPolicy::PERMISSIVE).is_err());
    }
}
