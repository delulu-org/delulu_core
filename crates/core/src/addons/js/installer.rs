//! Installing a JavaScript addon: fetch manifest, validate schema,
//! download bundle, verify author SHA-256, store bundle.js, and record state.
//!
//! # Security Pipeline:
//! 1. Parse and contract-validate manifest against `JsAddonManifest`.
//! 2. Download the bundle over the guarded outbound network.
//! 3. Verify SHA-256 hash strictly matches the manifest's `bundle.sha256`.
//! 4. Save the single bundle file into protected storage (`storage/addons/js/{id}/bundle.js`).
//! 5. Record `InstalledAddonRecord` with `addon_type = AddonType::Js` in SQLite.
//! 6. If any step fails, rollback disk assets.

use std::sync::Arc;

use serde_json::Value;
use sha2::Digest;

use crate::addons::catalog::AddonCatalogStore;
use crate::addons::js::manifest::JsAddonManifest;
use crate::addons::AddonType;
use crate::config::Config;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};

pub struct JsAddonInstaller;

impl JsAddonInstaller {
    /// Install an addon by resolving its manifest URL from the unified catalog.
    pub async fn install_by_id(
        addon_id: &str,
        catalog: &AddonCatalogStore,
        storage: &FileStorageManager,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let entry = catalog
            .addons
            .iter()
            .find(|a| a.id == addon_id && a.addon_type.eq_ignore_ascii_case("js"))
            .ok_or_else(|| {
                AppError::AddonNotFound(format!("JS addon '{addon_id}' not found in catalog"))
            })?;

        Self::install_from_manifest_url(&entry.manifest_url, storage, addon_repo, config).await
    }

    /// Install an addon directly by downloading its manifest from a URL.
    pub async fn install_from_manifest_url(
        manifest_url: &str,
        storage: &FileStorageManager,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let manifest_str = crate::net::safe_fetch_manifest(manifest_url, config.outbound).await?;
        let manifest_val: Value = serde_json::from_str(&manifest_str)?;

        Self::install_from_manifest_json(
            manifest_val,
            Some(manifest_url.to_string()),
            storage,
            addon_repo,
            config,
        )
        .await
    }

    /// Install a JS addon from a manifest JSON value, fetching the bundle
    /// over the guarded outbound network.
    pub async fn install_from_manifest_json(
        manifest_val: Value,
        manifest_url: Option<String>,
        storage: &FileStorageManager,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord> {
        let outbound = config.outbound;
        Self::install_from_manifest_with_fetch(
            manifest_val,
            manifest_url,
            |download_url| {
                let download_url = download_url.to_string();
                async move { crate::net::safe_download_binary(&download_url, outbound).await }
            },
            storage,
            addon_repo,
            config,
        )
        .await
    }

    /// Install a JS addon with the bundle fetch step supplied by the caller.
    ///
    /// Providing the fetch callback allows unit/integration testing without
    /// relying on external HTTP endpoints.
    pub async fn install_from_manifest_with_fetch<F, Fut>(
        manifest_val: Value,
        manifest_url: Option<String>,
        fetch: F,
        storage: &FileStorageManager,
        addon_repo: &Arc<dyn AddonRepository>,
        config: &Config,
    ) -> Result<InstalledAddonRecord>
    where
        F: FnOnce(&str) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>>>,
    {
        // 1. Parse and contract-validate the manifest.
        let manifest = JsAddonManifest::parse(&manifest_val, config.outbound)?;

        // 2. Fetch the bundle code.
        let bundle_bytes = fetch(&manifest.bundle.url).await?;

        // 3. Verify SHA-256 checksum strictly matches the author's declared hash.
        let mut hasher = sha2::Sha256::new();
        hasher.update(&bundle_bytes);
        let actual_sha = hex::encode(hasher.finalize());

        if !actual_sha.eq_ignore_ascii_case(manifest.bundle.sha256.trim()) {
            return Err(AppError::Verification(format!(
                "Downloaded JS bundle SHA-256 mismatch for addon '{}': expected {}, got {}",
                manifest.id, manifest.bundle.sha256, actual_sha
            )));
        }

        // Verify UTF-8 encoding
        if std::str::from_utf8(&bundle_bytes).is_err() {
            return Err(AppError::Verification(format!(
                "JS bundle for addon '{}' is not valid UTF-8 text",
                manifest.id
            )));
        }

        let uid = crate::addons::types::compute_addon_uid(
            AddonType::Js,
            &manifest.id,
            manifest_url.as_deref(),
        );

        // 4. Save the bundle to protected storage under UID.
        if let Err(e) = storage.save_addon_js_bundle(&uid, &bundle_bytes).await {
            return Err(e);
        }

        // 5. Extract capability flags and API key gate.
        let caps = manifest.capability_flags();
        let api_key_gate = manifest.api_key_gate();
        let now = chrono::Utc::now().timestamp();

        let record = InstalledAddonRecord {
            uid: uid.clone(),
            addon_id: manifest.id.clone(),
            addon_type: AddonType::Js,
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            base_url: None,
            installed_from: manifest_url,
            manifest_json: serde_json::to_string(&manifest_val)?,
            is_enabled: true,
            is_installed: true,
            binary_name: Some("bundle.js".to_string()),
            expected_sha256: Some(manifest.bundle.sha256.clone()),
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

        // 6. Persist addon metadata into database. Roll back storage if upsert fails.
        if let Err(e) = addon_repo.upsert_addon(record.clone()).await {
            let _ = storage.delete_addon_js_dir(&uid).await;
            return Err(e);
        }

        Ok(record)
    }
}
