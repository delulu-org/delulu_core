//! Installing an HTTP addon: fetch (or receive) a manifest, validate it against
//! the HTTP contract, record it.
//!
//! There is no code step and no trust step here. An HTTP addon runs no process
//! on this machine and is never signature-verified - the manifest is the whole
//! contract, and [`HttpAddonManifest`] is where it is enforced. A local addon
//! can never arrive through this path: the typed manifest requires
//! `type: "http"` and refuses `signature`, so the record this produces can only
//! ever be an unsigned, process-less HTTP addon.

use std::sync::Arc;

use serde_json::Value;

use crate::addons::catalog::AddonCatalogStore;
use crate::addons::http::manifest::HttpAddonManifest;
use crate::addons::AddonType;
use crate::config::Config;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};

pub struct HttpAddonInstaller;

impl HttpAddonInstaller {
    /// Install an HTTP addon by resolving its manifest from the unified catalog.
    pub async fn install_by_id(
        addon_id: &str,
        catalog: &AddonCatalogStore,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let entry = catalog
            .addons
            .iter()
            .find(|a| a.id == addon_id && a.addon_type.eq_ignore_ascii_case("http"))
            .ok_or_else(|| {
                AppError::AddonNotFound(format!("HTTP Addon '{addon_id}' not found in catalog"))
            })?;

        Self::install_from_manifest_url(&entry.manifest_url, addon_repo, config).await
    }

    /// Install an HTTP addon directly from its manifest URL.
    ///
    /// The fetch goes through [`crate::net::safe_fetch_manifest`], which requires
    /// HTTPS at every hop, so the manifest arrives intact before it is parsed.
    pub async fn install_from_manifest_url(
        manifest_url: &str,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let manifest_str = crate::net::safe_fetch_manifest(manifest_url, config.outbound).await?;
        let manifest_val: Value = serde_json::from_str(&manifest_str)?;

        Self::install_from_manifest_json(
            manifest_val,
            Some(manifest_url.to_string()),
            addon_repo,
            config,
        )
        .await
    }

    /// Install an HTTP addon from a manifest JSON value.
    ///
    /// `config` is consulted only for the outbound policy the manifest validator
    /// uses to decide whether a plain-HTTP `baseUrl` is acceptable; no trust
    /// root is read, because HTTP addons are not signed.
    pub async fn install_from_manifest_json(
        manifest_val: Value,
        manifest_url: Option<String>,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let manifest = HttpAddonManifest::parse(&manifest_val, config.outbound)?;

        let caps = manifest.capability_flags();
        let api_key_gate = manifest.api_key_gate();
        let now = chrono::Utc::now().timestamp();
        let uid = crate::addons::types::compute_addon_uid(
            AddonType::Http,
            &manifest.id,
            manifest_url.as_deref(),
        );

        let record = InstalledAddonRecord {
            uid,
            addon_id: manifest.id.clone(),
            addon_type: AddonType::Http,
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            base_url: Some(manifest.base_url.clone()),
            installed_from: manifest_url,
            manifest_json: serde_json::to_string(&manifest_val)?,
            is_enabled: true,
            is_installed: true,
            // An HTTP addon has neither of these - it runs no local binary.
            binary_name: None,
            expected_sha256: None,
            has_meta_capability: caps.has_meta,
            has_direct_stream_capability: caps.has_direct_stream,
            has_torrent_capability: caps.has_torrent,
            has_subtitle_capability: caps.has_subtitle,
            capabilities: caps.capabilities,
            api_key_required: api_key_gate.required,
            api_key_page_url: api_key_gate.page_url,
            api_key_encrypted: None,
            available_version: None,
            last_update_check_at: 0,
            installed_at: now,
            updated_at: now,
        };

        addon_repo.upsert_addon(record.clone()).await?;
        Ok(record)
    }
}
