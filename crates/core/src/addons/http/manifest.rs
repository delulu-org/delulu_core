//! The HTTP addon manifest contract - the host-side mirror of the TypeScript
//! DAD SDK's `HttpDadManifest` and its `validateManifest` rules
//! (`@delulu-addon/dad-sdk`, `src/manifest.ts`).
//!
//! # HTTP addons are not signed
//!
//! A local addon ships a native binary the host executes, so the manifest that
//! names that binary is signed and verified before anything is downloaded. An
//! HTTP addon ships no artifact at all: it is a live HTTPS service the author
//! controls, and the client only ever fetches JSON from it. There is nothing to
//! bind a signature to, and the server's behaviour can change the moment it is
//! deployed - which is exactly why the SDK *rejects* a manifest that carries
//! `signature`/`publicKeyId`. This type refuses the same fields for the same
//! reason: the controls here are the transport requirement and the curated
//! catalog ([`crate::net::OutboundPolicy`], [`crate::addons::catalog`]), never a
//! signature.
//!
//! # Why this is the anti-spoof boundary
//!
//! Contract identity is asserted by the manifest itself, not by the route that
//! received it. `type` must be the literal `"http"`, and the shape that follows
//! (`baseUrl`, no `platform_assets`, no `signature`) is disjoint from a local
//! manifest's. A local manifest posted to the HTTP installer therefore fails on
//! `type` and on `baseUrl`; an HTTP manifest posted to the local installer fails
//! the same way in reverse (the local SDK's manifest is `deny_unknown_fields`
//! and requires `platform_assets` + a signature). Neither contract can be
//! smuggled through the other's door, so a local addon can never lose its
//! signature check by being installed "as HTTP".

use std::collections::HashSet;

use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;

use crate::addons::capabilities::{ExtractedApiKeyGate, ExtractedCapabilities};
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

/// The capability identifiers an HTTP manifest may declare.
///
/// Mirrors the TypeScript `DadCapability` union exactly: these four canonical
/// spellings and nothing else. (The stored record still keeps capabilities as
/// strings; [`HttpCapability::as_str`] is the wire spelling.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpCapability {
    /// Metadata enrichment (IMDb id/rating, trailers).
    Meta,
    /// Directly-playable or proxied stream URLs.
    DirectStream,
    /// Torrent candidates for the host's torrent engine.
    Torrent,
    /// Subtitle tracks.
    Subtitle,
}

impl HttpCapability {
    /// Wire spelling (same as the serde form).
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpCapability::Meta => "meta",
            HttpCapability::DirectStream => "direct_stream",
            HttpCapability::Torrent => "torrent",
            HttpCapability::Subtitle => "subtitle",
        }
    }
}

/// The only value an HTTP manifest's `type` may carry.
///
/// Deserializing anything else fails, which is the first wall against a local
/// (`type: "local"`) manifest being accepted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpManifestKind {
    Http,
}

/// The optional API-key gate (`apiKey` in the SDK).
///
/// A required key does not block installation: the addon installs inert until
/// the user supplies a key, and the record carries the gate for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpApiKeyGate {
    pub required: bool,
    #[serde(alias = "page_url")]
    pub page_url: String,
}

/// A validated HTTP addon manifest - `HttpDadManifest`, typed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpAddonManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub kind: HttpManifestKind,
    /// Bare HTTPS origin the addon is queried at (no path, query or fragment).
    #[serde(alias = "base_url")]
    pub base_url: String,
    pub capabilities: Vec<HttpCapability>,
    #[serde(default, alias = "api_key")]
    pub api_key: Option<HttpApiKeyGate>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
}

impl HttpAddonManifest {
    /// Parse and validate a raw manifest JSON value.
    ///
    /// `policy` decides whether a plain-HTTP `baseUrl` is acceptable: it is only
    /// where the host already permits plaintext destinations at all (loopback
    /// and private hosts in development and in the test suites). A production
    /// core keeps `policy.allow_private == false` and so enforces the SDK's
    /// HTTPS-only rule.
    pub fn parse(raw: &Value, policy: OutboundPolicy) -> Result<Self> {
        reject_signing_fields(raw)?;

        let manifest: Self = serde_json::from_value(raw.clone()).map_err(|e| {
            tracing::warn!("[HttpManifest] Invalid manifest JSON: {e}");
            AppError::Verification("Invalid HTTP addon manifest format.".to_string())
        })?;

        manifest.validate(policy)?;
        Ok(manifest)
    }

    /// The record's capability flags, derived from the typed manifest.
    pub fn capability_flags(&self) -> ExtractedCapabilities {
        let capabilities = self
            .capabilities
            .iter()
            .map(|c| c.as_str().to_string())
            .collect();
        ExtractedCapabilities {
            has_meta: self.capabilities.contains(&HttpCapability::Meta),
            has_direct_stream: self.capabilities.contains(&HttpCapability::DirectStream),
            has_torrent: self.capabilities.contains(&HttpCapability::Torrent),
            has_subtitle: self.capabilities.contains(&HttpCapability::Subtitle),
            capabilities,
        }
    }

    /// The record's API-key gate, derived from the typed manifest.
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
                "HTTP addon 'id' must be a reverse-DNS id (e.g. 'com.yourname.my-addon') - got '{}'",
                self.id
            )));
        }

        if self.name.trim().is_empty() {
            return Err(AppError::Verification(
                "HTTP addon 'name' must not be empty".to_string(),
            ));
        }

        if !is_strict_semver(&self.version) {
            return Err(AppError::Verification(format!(
                "HTTP addon 'version' must be a strict 'major.minor.patch' version - got '{}'",
                self.version
            )));
        }

        validate_base_url(&self.base_url, policy)?;

        if self.capabilities.is_empty() {
            return Err(AppError::Verification(
                "HTTP addon 'capabilities' must declare at least one capability".to_string(),
            ));
        }

        let mut seen = HashSet::new();
        for capability in &self.capabilities {
            if !seen.insert(*capability) {
                return Err(AppError::Verification(format!(
                    "HTTP addon 'capabilities' declares '{}' more than once",
                    capability.as_str()
                )));
            }
        }

        if let Some(gate) = &self.api_key {
            if !is_reachable_url(&gate.page_url, policy) {
                return Err(AppError::Verification(
                    "HTTP addon 'apiKey.pageUrl' must be an HTTPS URL".to_string(),
                ));
            }
        }

        if let Some(logo) = &self.logo {
            if !logo.trim().is_empty() && !is_reachable_url(logo, policy) {
                return Err(AppError::Verification(
                    "HTTP addon 'logo' must be an HTTPS URL when set".to_string(),
                ));
            }
        }

        Ok(())
    }
}

/// Refuse the v1 signing fields, mirroring the SDK's `validateManifest`.
///
/// Both spellings are checked: the SDK names them `signature`/`publicKeyId`, but
/// a manifest hand-written against the local (snake_case) contract would use
/// `public_key_id`, and it must not slip through either.
fn reject_signing_fields(raw: &Value) -> Result<()> {
    let Some(obj) = raw.as_object() else {
        return Ok(());
    };
    for field in ["signature", "publicKeyId", "public_key_id"] {
        if obj.contains_key(field) {
            return Err(AppError::Verification(format!(
                "HTTP addons are not signed - remove '{field}'. An HTTP addon ships no artifact to \
                 sign; only local addons carry a signature, and this installer will not verify one."
            )));
        }
    }
    Ok(())
}

/// The SDK's `baseUrl` shape: a bare origin, with no path, query, fragment or
/// credentials. HTTPS is required unless the host already permits plaintext
/// destinations (`policy.allow_private`).
fn validate_base_url(value: &str, policy: OutboundPolicy) -> Result<()> {
    let parsed = Url::parse(value).map_err(|_| {
        AppError::Verification(format!(
            "HTTP addon 'baseUrl' must be an absolute URL - got '{value}'"
        ))
    })?;

    let scheme_ok =
        parsed.scheme() == "https" || (parsed.scheme() == "http" && policy.allow_private);
    if !scheme_ok {
        return Err(AppError::Verification(format!(
            "HTTP addon 'baseUrl' must be an HTTPS origin - got '{value}'"
        )));
    }

    let bare = parsed.host().is_some()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none();

    if !bare {
        return Err(AppError::Verification(format!(
            "HTTP addon 'baseUrl' must be a bare origin (no path, query, fragment or credentials) - got '{value}'"
        )));
    }

    Ok(())
}

/// True for the SDK's `id` grammar: a reverse-DNS id, lowercase, at least two
/// segments (`^[a-z0-9]+(\.[a-z0-9-]+)+$`).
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

/// True for the SDK's `VERSION_RE`: strict `major.minor.patch`, no leading
/// zeros and nothing after the patch.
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

/// A single version segment: `0` or a non-zero digit followed by digits.
fn is_version_segment(segment: &str) -> bool {
    match segment.as_bytes() {
        [b'0'] => true,
        [first, rest @ ..] => {
            first.is_ascii_digit() && *first != b'0' && rest.iter().all(u8::is_ascii_digit)
        }
        [] => false,
    }
}

/// True for an absolute link (`logo`, `apiKey.pageUrl`) that is HTTPS, or plain
/// HTTP where the host already permits plaintext destinations. Unlike `baseUrl`
/// these may carry a path, but they must still have a host.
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

    fn manifest() -> Value {
        json!({
            "id": "dev.example.addon",
            "name": "Example",
            "version": "1.2.3",
            "type": "http",
            "baseUrl": "https://addon.example.com",
            "capabilities": ["meta", "direct_stream"]
        })
    }

    fn permissive() -> OutboundPolicy {
        OutboundPolicy {
            allow_private: true,
            ..OutboundPolicy::default()
        }
    }

    #[test]
    fn accepts_a_canonical_manifest() {
        let parsed = HttpAddonManifest::parse(&manifest(), OutboundPolicy::default()).unwrap();
        assert_eq!(parsed.id, "dev.example.addon");
        assert_eq!(
            parsed.capability_flags().capabilities,
            ["meta", "direct_stream"]
        );
    }

    #[test]
    fn refuses_signing_fields() {
        for field in ["signature", "publicKeyId", "public_key_id"] {
            let mut raw = manifest();
            raw[field] = json!("AAAA");
            let err = HttpAddonManifest::parse(&raw, OutboundPolicy::default()).unwrap_err();
            assert!(
                err.to_string().contains("not signed"),
                "field {field} must be refused: {err}"
            );
        }
    }

    #[test]
    fn refuses_a_local_manifest() {
        let local = json!({
            "id": "dev.example.addon",
            "name": "Example",
            "version": "1.2.3",
            "type": "local",
            "protocol_version": "2.0",
            "platform_assets": {},
            "signature": "AAAA"
        });
        assert!(HttpAddonManifest::parse(&local, OutboundPolicy::default()).is_err());
    }

    #[test]
    fn refuses_http_base_url_in_production() {
        let mut raw = manifest();
        raw["baseUrl"] = json!("http://addon.example.com");
        assert!(HttpAddonManifest::parse(&raw, OutboundPolicy::default()).is_err());
        assert!(HttpAddonManifest::parse(&raw, permissive()).is_ok());
    }

    #[test]
    fn accepts_a_plaintext_page_url_only_where_plaintext_is_allowed() {
        let mut raw = manifest();
        raw["apiKey"] = json!({ "required": true, "pageUrl": "http://addon.example.com/portal" });
        assert!(HttpAddonManifest::parse(&raw, OutboundPolicy::default()).is_err());
        assert!(HttpAddonManifest::parse(&raw, permissive()).is_ok());
    }

    #[test]
    fn refuses_a_base_url_with_a_path() {
        let mut raw = manifest();
        raw["baseUrl"] = json!("https://addon.example.com/api");
        assert!(HttpAddonManifest::parse(&raw, OutboundPolicy::default()).is_err());
    }

    #[test]
    fn refuses_bad_ids_versions_and_empty_capabilities() {
        let cases = [
            ("id", json!("Bad.ID")),
            ("id", json!("nodot")),
            ("version", json!("1.2")),
            ("version", json!("01.2.3")),
            ("capabilities", json!([])),
            ("capabilities", json!(["meta", "meta"])),
            ("capabilities", json!(["stream"])),
        ];
        for (field, value) in cases {
            let mut raw = manifest();
            raw[field] = value.clone();
            assert!(
                HttpAddonManifest::parse(&raw, OutboundPolicy::default()).is_err(),
                "{field} = {value} must be refused"
            );
        }
    }
}
