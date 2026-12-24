use dad_local_core::LocalAddonManifest;
use serde_json::Value;
use sha2::Digest;
use std::sync::Arc;

use crate::addons::capabilities::{extract_api_key_gate, extract_capabilities};
use crate::addons::catalog::AddonCatalogStore;
use crate::addons::local::trust::LocalAddonVerifier;
use crate::config::Config;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};

pub struct LocalAddonInstaller;

impl LocalAddonInstaller {
    /// Detect the platform asset identifier for the current OS and CPU architecture.
    pub fn current_platform_key() -> &'static str {
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        return "windows-x64";

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        return "linux-x64";

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        return "darwin-arm64";

        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        return "darwin-x64";

        #[allow(unreachable_code)]
        "unsupported"
    }

    /// Install an addon by resolving its manifest from the unified catalog.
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
            .find(|a| a.id == addon_id && a.addon_type.eq_ignore_ascii_case("local"))
            .ok_or_else(|| {
                AppError::AddonNotFound(format!("Addon '{addon_id}' not found in catalog"))
            })?;

        Self::install_from_manifest_url(&entry.manifest_url, storage, addon_repo, config).await
    }

    /// Install an addon directly by downloading and verifying its manifest from a URL.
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

    /// Install a local addon from a signed manifest JSON value, fetching the
    /// platform binary over the guarded outbound path.
    ///
    /// See [`Self::install_from_manifest_with_fetch`] for the pipeline itself.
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

    /// Install a local addon from a signed manifest JSON value, with the one
    /// networked step supplied by the caller: fetching the asset the manifest
    /// names.
    ///
    /// Security Pipeline:
    /// 1. Parse and contract-validate manifest against dad-local-core.
    /// 2. Verify Ed25519 digital signature BEFORE downloading the binary.
    /// 3. Select the binary asset for the current host platform.
    /// 4. Fetch it - the only step that reaches the network.
    /// 5. Verify SHA-256 checksum of the fetched file.
    /// 6. Save binary into protected file storage.
    /// 7. Extract capabilities and persist addon metadata into database.
    ///
    /// Supplying the fetch as a value is what makes every step around it runnable
    /// without a network: a test drives the whole pipeline with a manifest it
    /// signed itself and bytes it already holds, and - because the fetch is a
    /// callback rather than a call in the middle of the body - asserts that it is
    /// never reached when an earlier step refuses the manifest. A production
    /// caller should be [`Self::install_from_manifest_json`], which passes the
    /// guarded outbound downloader.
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
        let manifest = LocalAddonManifest::parse(&manifest_val).map_err(|errs| {
            AppError::Verification(format!(
                "Manifest contract validation errors: {}",
                errs.join(", ")
            ))
        })?;

        let official_pubkey =
            LocalAddonVerifier::get_official_public_key(&config.local_addon_trust)?;

        // 2. Verify the manifest's signature BEFORE anything is fetched.
        LocalAddonVerifier::verify_manifest_signature(&manifest, &official_pubkey)?;

        // 3. Select this host's asset. A manifest that does not name one is
        //    refused here, so a platform it does not support is not a download
        //    that fails later.
        let platform = Self::current_platform_key();
        let asset = manifest.platform_assets.get(platform).ok_or_else(|| {
            AppError::Verification(format!(
                "Addon does not provide binaries for platform '{platform}'"
            ))
        })?;

        // 4. Fetch it. The manifest is verified by now, so a caller that follows
        //    a URL the manifest names is trusting the publisher, not the URL.
        let binary_bytes = fetch(&asset.download_url).await?;

        // 5. Verify the checksum the signature covers, which is what ties these
        //    bytes to that manifest.
        let mut hasher = sha2::Sha256::new();
        hasher.update(&binary_bytes);
        let actual_sha = hex::encode(hasher.finalize());

        if !actual_sha.eq_ignore_ascii_case(asset.sha256.trim()) {
            return Err(AppError::Verification(format!(
                "Downloaded binary SHA-256 mismatch: expected {}, got {}",
                asset.sha256, actual_sha
            )));
        }

        // 6. Save the binary under the addon's own directory. The record keeps
        //    the *name*; the path is derived from the storage root on every use,
        //    so the executable survives a data directory that moves.
        storage
            .save_addon_binary(&manifest.id, &asset.binary_name, &binary_bytes)
            .await?;

        // 7. Extract the capability flags and the key gate, then record the row.
        //    The row is what every later caller resolves the executable from, so
        //    it is written last: a run that failed earlier left neither.
        let caps = extract_capabilities(&manifest_val);
        let api_key_gate = extract_api_key_gate(&manifest_val);

        let now = chrono::Utc::now().timestamp();
        let record = InstalledAddonRecord {
            addon_id: manifest.id.clone(),
            addon_type: crate::addons::AddonType::Local,
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            base_url: None,
            installed_from: manifest_url,
            manifest_json: serde_json::to_string(&manifest_val)?,
            is_enabled: true,
            is_installed: true,
            binary_name: Some(asset.binary_name.clone()),
            expected_sha256: Some(asset.sha256.clone()),
            has_meta_capability: caps.has_meta,
            has_direct_stream_capability: caps.has_direct_stream,
            has_torrent_capability: caps.has_torrent,
            has_subtitle_capability: caps.has_subtitle,
            capabilities: caps.capabilities,
            api_key_required: api_key_gate.required,
            api_key_page_url: api_key_gate.page_url,
            api_key_encrypted: None,
            installed_at: now,
            updated_at: now,
        };

        addon_repo.upsert_addon(record.clone()).await?;

        Ok(record)
    }
}
