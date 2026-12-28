//! Installing a Stremio addon: fetch, validate the manifest, and record it.
//!
//! Unlike the Delulu HTTP installer, the install URL *is* the addon address -
//! Stremio puts configuration in the path, so it is kept below `/manifest.json`
//! (see [`derive_base_url`]). Nothing is downloaded and no trust root is read:
//! a Stremio addon is a remote service described by its manifest.

use std::sync::Arc;

use serde_json::Value;

use crate::addons::stremio::manifest::{derive_base_url, StremioManifest};
use crate::addons::AddonType;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

pub struct StremioAddonInstaller;

impl StremioAddonInstaller {
    /// Install a Stremio addon from a plain manifest URL.
    pub async fn install_from_manifest_url(
        raw_url: &str,
        addon_repo: &Arc<dyn AddonRepository>,
        policy: OutboundPolicy,
    ) -> Result<InstalledAddonRecord> {
        let manifest_url = raw_url.trim();
        if manifest_url.is_empty() {
            return Err(AppError::Validation(
                "Manifest URL must not be empty".to_string(),
            ));
        }
        let manifest_str = crate::net::safe_fetch_manifest(manifest_url, policy).await?;
        let manifest_val: Value = serde_json::from_str(&manifest_str)?;

        Self::install_from_manifest_json(manifest_val, manifest_url, addon_repo).await
    }

    /// Install from an already-fetched manifest. `manifest_url` must be the
    /// normalised install URL (it is the base for every later query).
    pub async fn install_from_manifest_json(
        manifest_val: Value,
        manifest_url: &str,
        addon_repo: &Arc<dyn AddonRepository>,
    ) -> Result<InstalledAddonRecord> {
        let manifest = StremioManifest::parse(&manifest_val)?;
        let record = build_record(&manifest, &manifest_val, manifest_url)?;

        addon_repo.upsert_addon(record.clone()).await?;
        Ok(record)
    }
}

fn build_record(
    manifest: &StremioManifest,
    manifest_val: &Value,
    manifest_url: &str,
) -> Result<InstalledAddonRecord> {
    let base_url = derive_base_url(manifest_url)?;
    let caps = manifest.capability_flags();
    let now = chrono::Utc::now().timestamp();

    let uid = crate::addons::types::compute_addon_uid(
        AddonType::Stremio,
        &manifest.id,
        Some(manifest_url),
    );

    Ok(InstalledAddonRecord {
        uid,
        addon_id: manifest.id.clone(),
        addon_type: AddonType::Stremio,
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        base_url: Some(base_url),
        installed_from: Some(manifest_url.to_string()),
        manifest_json: serde_json::to_string(manifest_val)?,
        is_enabled: true,
        is_installed: true,
        binary_name: None,
        expected_sha256: None,
        has_meta_capability: caps.has_meta,
        has_direct_stream_capability: caps.has_direct_stream,
        has_torrent_capability: caps.has_torrent,
        has_subtitle_capability: caps.has_subtitle,
        capabilities: caps.capabilities,
        api_key_required: false,
        api_key_page_url: None,
        api_key_encrypted: None,
        available_version: None,
        last_update_check_at: 0,
        installed_at: now,
        updated_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest() -> Value {
        json!({
            "id": "com.stremio.torrentio.addon",
            "name": "Torrentio",
            "version": "0.0.15",
            "resources": [{
                "name": "stream",
                "types": ["movie", "series"],
                "idPrefixes": ["tt"]
            }],
            "types": ["movie", "series"]
        })
    }

    #[test]
    fn record_flags_follow_the_resources() {
        let parsed = StremioManifest::parse(&manifest()).unwrap();
        let record = build_record(
            &parsed,
            &manifest(),
            "https://torrentio.strem.fun/abc/manifest.json",
        )
        .unwrap();

        assert_eq!(record.addon_type, AddonType::Stremio);
        assert_eq!(
            record.base_url.as_deref(),
            Some("https://torrentio.strem.fun/abc")
        );
        assert!(record.has_direct_stream_capability);
        assert!(record.has_torrent_capability);
        assert!(!record.has_subtitle_capability);
        assert!(!record.has_meta_capability);
        assert!(!record.api_key_required);
    }
}
