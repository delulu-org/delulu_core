//! The Stremio addon manifest contract.
//!
//! Stremio manifests are not Delulu manifests: they have `resources` + `types`
//! and no Delulu `type` field. This module is the anti-spoof boundary for the
//! Stremio path - it accepts only the resources Delulu can serve (streams and
//! subtitles), only IMDb-addressed titles, and refuses addons that declare they
//! still need configuration.

use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::addons::capabilities::ExtractedCapabilities;
use crate::error::{AppError, Result};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StremioManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
    pub resources: Vec<StremioResource>,
    pub types: Vec<String>,
    #[serde(default)]
    pub behavior_hints: Option<StremioBehaviorHints>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StremioResource {
    Name(String),
    Detailed {
        name: String,
        #[serde(default)]
        types: Option<Vec<String>>,
        #[serde(default, rename = "idPrefixes")]
        id_prefixes: Option<Vec<String>>,
    },
}

impl StremioResource {
    fn supports(&self, top_types: &[String], wanted: &str) -> bool {
        let (name, types, prefixes) = match self {
            StremioResource::Name(name) => (name.as_str(), top_types, None),
            StremioResource::Detailed {
                name,
                types,
                id_prefixes,
            } => (
                name.as_str(),
                types.as_deref().unwrap_or(top_types),
                id_prefixes.as_deref(),
            ),
        };

        name.eq_ignore_ascii_case(wanted)
            && types
                .iter()
                .any(|t| t.eq_ignore_ascii_case("movie") || t.eq_ignore_ascii_case("series"))
            && prefixes.map_or(true, |p| p.iter().any(|x| x.eq_ignore_ascii_case("tt")))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StremioBehaviorHints {
    #[serde(default)]
    pub configurable: Option<bool>,
    #[serde(default)]
    pub configuration_required: Option<bool>,
}

impl StremioManifest {
    pub fn parse(raw: &Value) -> Result<Self> {
        let mut manifest: Self = serde_json::from_value(raw.clone()).map_err(|e| {
            tracing::warn!("[StremioManifest] Invalid manifest JSON: {e}");
            AppError::Verification("Invalid Stremio addon manifest format.".to_string())
        })?;

        // A bad logo is cosmetic; it must not block an otherwise valid addon.
        if let Some(logo) = manifest.logo.as_deref() {
            if !is_http_url(logo) {
                manifest.logo = None;
            }
        }

        manifest.validate()?;
        Ok(manifest)
    }

    pub fn capability_flags(&self) -> ExtractedCapabilities {
        let has_stream = self
            .resources
            .iter()
            .any(|r| r.supports(&self.types, "stream"));
        let has_subtitles = self
            .resources
            .iter()
            .any(|r| r.supports(&self.types, "subtitles"));

        let mut capabilities = Vec::new();
        if has_stream {
            capabilities.push("direct_stream".to_string());
            capabilities.push("torrent".to_string());
        }
        if has_subtitles {
            capabilities.push("subtitle".to_string());
        }

        ExtractedCapabilities {
            has_meta: false,
            has_direct_stream: has_stream,
            has_torrent: has_stream,
            has_subtitle: has_subtitles,
            capabilities,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(AppError::Verification(
                "Stremio addon 'id' must not be empty".to_string(),
            ));
        }
        if self.name.trim().is_empty() {
            return Err(AppError::Verification(
                "Stremio addon 'name' must not be empty".to_string(),
            ));
        }
        if self.version.trim().is_empty() {
            return Err(AppError::Verification(
                "Stremio addon 'version' must not be empty".to_string(),
            ));
        }

        if !self
            .types
            .iter()
            .any(|t| t.eq_ignore_ascii_case("movie") || t.eq_ignore_ascii_case("series"))
        {
            return Err(AppError::Verification(
                "Stremio addon must support 'movie' or 'series' types".to_string(),
            ));
        }

        if self
            .behavior_hints
            .as_ref()
            .and_then(|h| h.configuration_required)
            .unwrap_or(false)
        {
            return Err(AppError::Verification(format!(
                "This Stremio addon requires configuration before it can be installed. \
                 Open the addon's configuration page, configure it, then paste the resulting \
                 manifest URL. (addon: '{}')",
                self.name
            )));
        }

        let flags = self.capability_flags();
        if !flags.has_direct_stream && !flags.has_subtitle {
            return Err(AppError::Verification(format!(
                "Stremio addon '{}' provides no supported resources. Only 'stream' and \
                 'subtitles' resources addressed by IMDb ('tt') ids are supported.",
                self.name
            )));
        }

        Ok(())
    }
}

/// The Stremio install URL minus `/manifest.json`, keeping the path prefix.
///
/// This is deliberately the opposite of the Delulu HTTP addon rule: Stremio
/// addons carry their configuration in the URL path, so the install URL is the
/// address. Stripping to the bare origin would lose the configuration.
pub fn derive_base_url(install_url: &str) -> Result<String> {
    let mut url = Url::parse(install_url).map_err(|e| {
        AppError::Verification(format!("Invalid Stremio manifest URL '{install_url}': {e}"))
    })?;

    let path = url.path().to_string();
    let lower = path.to_ascii_lowercase();
    if !lower.ends_with("/manifest.json") {
        return Err(AppError::Verification(format!(
            "Stremio install URL must end with '/manifest.json' - got '{install_url}'"
        )));
    }

    let base_path = path[..path.len() - "/manifest.json".len()].to_string();
    url.set_path(&base_path);
    url.set_query(None);
    url.set_fragment(None);

    Ok(url.to_string().trim_end_matches('/').to_string())
}

/// True when a fetched manifest is Stremio-shaped rather than Delulu-shaped.
pub fn is_stremio_manifest(raw: &Value) -> bool {
    raw.get("resources").is_some_and(Value::is_array)
        && raw.get("types").is_some_and(Value::is_array)
        && raw.get("id").and_then(Value::as_str).is_some()
}

fn is_http_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn torrentio() -> Value {
        json!({
            "id": "com.stremio.torrentio.addon",
            "version": "0.0.15",
            "name": "Torrentio",
            "description": "Torrent streams",
            "resources": [{
                "name": "stream",
                "types": ["movie", "series"],
                "idPrefixes": ["tt", "kitsu"]
            }],
            "types": ["movie", "series", "anime", "other"],
            "logo": "https://torrentio.strem.fun/logo.png",
            "behaviorHints": { "configurable": true, "configurationRequired": false }
        })
    }

    #[test]
    fn accepts_a_torrentio_shaped_manifest() {
        let manifest = StremioManifest::parse(&torrentio()).unwrap();
        let flags = manifest.capability_flags();
        assert!(flags.has_direct_stream);
        assert!(flags.has_torrent);
        assert!(!flags.has_subtitle);
        assert!(!flags.has_meta);
        assert_eq!(flags.capabilities, ["direct_stream", "torrent"]);
    }

    #[test]
    fn refuses_an_addon_that_still_needs_configuration() {
        let mut raw = torrentio();
        raw["behaviorHints"]["configurationRequired"] = json!(true);
        let err = StremioManifest::parse(&raw).unwrap_err();
        assert!(err.to_string().contains("requires configuration"), "{err}");
    }

    #[test]
    fn allows_configurable_without_configuration_required() {
        let mut raw = torrentio();
        raw["behaviorHints"]["configurable"] = json!(true);
        raw["behaviorHints"]
            .as_object_mut()
            .unwrap()
            .remove("configurationRequired");
        assert!(StremioManifest::parse(&raw).is_ok());
    }

    #[test]
    fn refuses_meta_only_addons() {
        let raw = json!({
            "id": "com.example.meta",
            "name": "Meta",
            "version": "1.0.0",
            "resources": ["meta"],
            "types": ["movie", "series"]
        });
        let err = StremioManifest::parse(&raw).unwrap_err();
        assert!(err.to_string().contains("no supported resources"), "{err}");
    }

    #[test]
    fn refuses_a_stream_resource_that_cannot_address_imdb() {
        let raw = json!({
            "id": "com.example.kitsu",
            "name": "Kitsu",
            "version": "1.0.0",
            "resources": [{
                "name": "stream",
                "types": ["movie", "series"],
                "idPrefixes": ["kitsu"]
            }],
            "types": ["movie", "series"]
        });
        let err = StremioManifest::parse(&raw).unwrap_err();
        assert!(err.to_string().contains("no supported resources"), "{err}");
    }

    #[test]
    fn accepts_string_and_object_resources() {
        let raw = json!({
            "id": "com.example.subs",
            "name": "Subs",
            "version": "1.0.0",
            "resources": ["subtitles", { "name": "stream", "types": ["movie"] }],
            "types": ["movie", "series"]
        });
        let flags = StremioManifest::parse(&raw).unwrap().capability_flags();
        assert!(flags.has_subtitle);
        assert!(flags.has_direct_stream);
    }

    #[test]
    fn base_url_keeps_the_configuration_path() {
        assert_eq!(
            derive_base_url("https://torrentio.strem.fun/abc/manifest.json").unwrap(),
            "https://torrentio.strem.fun/abc"
        );
        assert_eq!(
            derive_base_url("https://torrentio.strem.fun/manifest.json").unwrap(),
            "https://torrentio.strem.fun"
        );
    }

    #[test]
    fn base_url_requires_the_manifest_suffix() {
        assert!(derive_base_url("https://torrentio.strem.fun/abc").is_err());
    }

    #[test]
    fn detection_is_resources_plus_types_plus_id() {
        assert!(is_stremio_manifest(&torrentio()));
        assert!(!is_stremio_manifest(&json!({
            "id": "x", "name": "x", "version": "1.0.0", "type": "http"
        })));
    }
}
