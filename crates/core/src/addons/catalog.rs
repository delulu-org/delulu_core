use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

use crate::addons::types::compute_addon_uid;
use crate::addons::AddonType;
use crate::config::HostCapabilities;
use crate::database::sqlite::traits::{AddonRepository, CatalogItemRecord};
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

const MAX_CATALOG_ENTRIES: usize = 100;
pub const CATALOG_SYNC_INTERVAL_SECS: i64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogAddonEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub addon_type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(alias = "manifestUrl", alias = "manifest_url")]
    pub manifest_url: String,
    #[serde(default)]
    pub logo: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddonCatalog {
    pub addons: Vec<CatalogAddonEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct AddonCatalogStore {
    pub addons: Vec<CatalogAddonEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItemStatus {
    pub uid: String,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub addon_type: AddonType,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub manifest_url: String,
    pub logo: Option<String>,
    pub is_installed: bool,
    pub installed_version: Option<String>,
    pub update_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_authorized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_page_url: Option<String>,
}

pub struct CatalogManager;

impl CatalogManager {
    /// Enforce HTTPS for user-supplied catalog URLs.
    pub fn validate_catalog_url(url: &str) -> Result<String> {
        let trimmed = url.trim();
        if !trimmed.starts_with("https://") {
            return Err(AppError::Validation(
                "Catalog URL must use https://".to_string(),
            ));
        }
        Ok(trimmed.to_string())
    }

    /// Validate catalog JSON schema: non-empty, bounded, valid types (`local`, `http`, `js` only),
    /// and HTTPS manifest URLs. Rejects `stremio` entries.
    pub fn validate_catalog(catalog: &AddonCatalog) -> Result<()> {
        if catalog.addons.is_empty() {
            return Err(AppError::Validation(
                "Catalog contains no addons".to_string(),
            ));
        }
        if catalog.addons.len() > MAX_CATALOG_ENTRIES {
            return Err(AppError::Validation(format!(
                "Catalog exceeds maximum of {MAX_CATALOG_ENTRIES} entries"
            )));
        }

        for entry in &catalog.addons {
            if entry.id.trim().is_empty()
                || entry.name.trim().is_empty()
                || entry.version.trim().is_empty()
            {
                return Err(AppError::Validation(
                    "Every catalog addon must have non-empty id, name, and version".to_string(),
                ));
            }

            if !entry.manifest_url.trim().starts_with("https://") {
                return Err(AppError::Validation(format!(
                    "Addon '{}' manifestUrl must use https://",
                    entry.id
                )));
            }

            match entry.addon_type.trim().to_ascii_lowercase().as_str() {
                "local" | "http" | "js" => {}
                "stremio" => {
                    return Err(AppError::Validation(
                        "Stremio addons are not allowed in catalogs; use Add External Addon instead"
                            .to_string(),
                    ));
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Unsupported catalog addon type '{other}'"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Fetch and validate an addon catalog from a remote URL (capped at 2 MB).
    pub async fn fetch_catalog(url: &str, policy: OutboundPolicy) -> Result<AddonCatalog> {
        const MAX_CATALOG_BYTES: usize = 2 * 1024 * 1024;
        let mut resp = crate::net::safe_get_or_post(
            reqwest::Method::GET,
            url,
            None,
            None,
            Some(std::time::Duration::from_secs(30)),
            policy,
        )
        .await?
        .error_for_status()
        .map_err(AppError::Http)?;

        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(AppError::Http)? {
            if buf.len() + chunk.len() > MAX_CATALOG_BYTES {
                return Err(AppError::Validation(
                    "Catalog JSON exceeds 2 MB size limit".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        let catalog: AddonCatalog = serde_json::from_slice(&buf)
            .map_err(|e| AppError::Validation(format!("Invalid catalog JSON: {e}")))?;
        Self::validate_catalog(&catalog)?;
        Ok(catalog)
    }

    /// Sync a single catalog URL into SQLite `catalog_items` with pre-computed UIDs.
    pub async fn sync_single_catalog(
        catalog_url: &str,
        addon_repo: &Arc<dyn AddonRepository>,
        outbound: OutboundPolicy,
    ) -> Result<()> {
        let cat = Self::fetch_catalog(catalog_url, outbound).await?;
        let now = chrono::Utc::now().timestamp();
        let mut records = Vec::with_capacity(cat.addons.len());
        for (idx, entry) in cat.addons.into_iter().enumerate() {
            let Ok(addon_type) = entry.addon_type.parse::<AddonType>() else {
                continue;
            };
            if addon_type == AddonType::Stremio {
                continue;
            }
            let manifest_url = entry.manifest_url.trim().to_string();
            let uid = compute_addon_uid(addon_type, &entry.id, Some(&manifest_url));
            records.push(CatalogItemRecord {
                catalog_url: catalog_url.to_string(),
                uid,
                addon_id: entry.id,
                addon_type,
                name: entry.name,
                version: entry.version,
                description: entry.description,
                publisher: entry.publisher,
                manifest_url,
                logo: entry.logo,
                sort_order: idx as i64,
            });
        }
        addon_repo
            .replace_catalog_items(catalog_url, &records, now)
            .await
    }

    /// Sync all catalog sources (or only those past the 24h TTL when `only_due` is true),
    /// persist to SQLite `catalog_items`, and return the in-memory snapshot.
    pub async fn sync_catalogs_with_policy(
        addon_repo: &Arc<dyn AddonRepository>,
        capabilities: HostCapabilities,
        outbound: OutboundPolicy,
        only_due: bool,
    ) -> AddonCatalogStore {
        let sources = match addon_repo.list_catalog_sources_with_sync().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("[Catalog] Failed to list catalog sources: {e}");
                return AddonCatalogStore::default();
            }
        };

        if sources.is_empty() {
            return AddonCatalogStore::default();
        }

        let now = chrono::Utc::now().timestamp();
        let mut join_set = tokio::task::JoinSet::new();
        for (url, last_synced_at) in sources {
            if only_due && last_synced_at > 0 && now.saturating_sub(last_synced_at) < CATALOG_SYNC_INTERVAL_SECS {
                continue;
            }
            let repo = addon_repo.clone();
            join_set.spawn(async move {
                tracing::info!("[Catalog] Syncing catalog from {}", url);
                if let Err(e) = Self::sync_single_catalog(&url, &repo, outbound).await {
                    tracing::warn!("[Catalog] Failed to sync catalog '{}': {e}", url);
                }
            });
        }
        while join_set.join_next().await.is_some() {}

        // Hydrate merged in-memory snapshot from SQLite cache (up to 1000 entries for fast anti-spoofing lookup).
        let mut merged = Vec::new();
        let mut seen: HashSet<(AddonType, String, String)> = HashSet::new();
        if let Ok((items, _)) = addon_repo
            .list_catalog_items_paginated(None, None, 1000, 0, capabilities.local_addons)
            .await
        {
            for item in items {
                if seen.insert((item.addon_type, item.addon_id.clone(), item.manifest_url.clone())) {
                    merged.push(CatalogAddonEntry {
                        id: item.addon_id,
                        name: item.name,
                        version: item.version,
                        addon_type: item.addon_type.as_str().to_string(),
                        description: item.description,
                        publisher: item.publisher,
                        manifest_url: item.manifest_url,
                        logo: item.logo,
                    });
                }
            }
        }

        AddonCatalogStore { addons: merged }
    }

    /// Force-sync all user-installed catalog sources and persist to SQLite.
    pub async fn sync_all_catalogs(
        addon_repo: &Arc<dyn AddonRepository>,
        capabilities: HostCapabilities,
        outbound: OutboundPolicy,
    ) -> AddonCatalogStore {
        Self::sync_catalogs_with_policy(addon_repo, capabilities, outbound, false).await
    }

    /// Query paginated catalog items from SQLite joined with installed addon status by UID.
    pub async fn get_catalog_page(
        type_filter: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
        include_local: bool,
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &crate::security::ApiKeyVault,
    ) -> Result<(Vec<CatalogItemStatus>, usize)> {
        let (rows, total) = addon_repo
            .list_catalog_items_paginated(type_filter, q, limit, offset, include_local)
            .await?;

        let installed = addon_repo.list_addons().await?;
        let installed_by_uid: std::collections::HashMap<String, _> = installed
            .into_iter()
            .map(|rec| (rec.effective_uid(), rec))
            .collect();

        let statuses = rows
            .into_iter()
            .map(|row| {
                let installed_addon = installed_by_uid.get(&row.uid);
                let (
                    is_installed,
                    installed_version,
                    update_available,
                    is_authorized,
                    api_key_required,
                    api_key_page_url,
                ) = match installed_addon {
                    Some(inst) => (
                        true,
                        Some(inst.version.clone()),
                        inst.version != row.version,
                        Some(inst.is_authorized_with_vault(vault).0),
                        Some(inst.api_key_required),
                        inst.api_key_page_url.clone(),
                    ),
                    None => (false, None, false, None, None, None),
                };

                CatalogItemStatus {
                    uid: row.uid,
                    id: row.addon_id,
                    name: row.name,
                    version: row.version,
                    addon_type: row.addon_type,
                    description: row.description,
                    publisher: row.publisher,
                    manifest_url: row.manifest_url,
                    logo: row.logo,
                    is_installed,
                    installed_version,
                    update_available,
                    is_authorized,
                    api_key_required,
                    api_key_page_url,
                }
            })
            .collect();

        Ok((statuses, total))
    }

    /// Get catalog statuses filtered optionally by AddonType.
    pub async fn get_catalog_status(
        store: &AddonCatalogStore,
        type_filter: Option<AddonType>,
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &crate::security::ApiKeyVault,
    ) -> Result<Vec<CatalogItemStatus>> {
        if type_filter == Some(AddonType::Stremio) {
            return Ok(Vec::new());
        }

        let installed = addon_repo.list_addons().await?;
        let mut statuses = Vec::new();

        for entry in &store.addons {
            let Ok(entry_type) = entry.addon_type.parse::<AddonType>() else {
                continue;
            };
            if entry_type == AddonType::Stremio {
                continue;
            }
            if let Some(filter) = type_filter {
                if entry_type != filter {
                    continue;
                }
            }

            let installed_addon = installed
                .iter()
                .find(|a| a.addon_type == entry_type && a.addon_id == entry.id);

            let (
                is_installed,
                installed_version,
                update_available,
                is_authorized,
                api_key_required,
                api_key_page_url,
            ) = match installed_addon {
                Some(inst) => (
                    true,
                    Some(inst.version.clone()),
                    inst.version != entry.version,
                    Some(inst.is_authorized_with_vault(vault).0),
                    Some(inst.api_key_required),
                    inst.api_key_page_url.clone(),
                ),
                None => (false, None, false, None, None, None),
            };

            statuses.push(CatalogItemStatus {
                uid: compute_addon_uid(entry_type, &entry.id, Some(&entry.manifest_url)),
                id: entry.id.clone(),
                name: entry.name.clone(),
                version: entry.version.clone(),
                addon_type: entry_type,
                description: entry.description.clone(),
                publisher: entry.publisher.clone(),
                manifest_url: entry.manifest_url.clone(),
                logo: entry.logo.clone(),
                is_installed,
                installed_version,
                update_available,
                is_authorized,
                api_key_required,
                api_key_page_url,
            });
        }

        Ok(statuses)
    }

    /// Retrieve a single catalog item by composite identity (addon_type, addon_id).
    pub async fn get_catalog_item(
        store: &AddonCatalogStore,
        addon_type: AddonType,
        addon_id: &str,
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &crate::security::ApiKeyVault,
    ) -> Result<Option<CatalogItemStatus>> {
        if addon_type == AddonType::Stremio {
            return Ok(None);
        }

        let entry = store.addons.iter().find(|e| {
            e.id == addon_id
                && e.addon_type
                    .parse::<AddonType>()
                    .map(|t| t == addon_type)
                    .unwrap_or(false)
        });

        let entry = match entry {
            Some(e) => e,
            None => return Ok(None),
        };

        let installed = addon_repo.get_addon(addon_type, addon_id).await?;
        let (
            is_installed,
            installed_version,
            update_available,
            is_authorized,
            api_key_required,
            api_key_page_url,
        ) = match installed {
            Some(inst) => (
                true,
                Some(inst.version.clone()),
                inst.version != entry.version,
                Some(inst.is_authorized_with_vault(vault).0),
                Some(inst.api_key_required),
                inst.api_key_page_url,
            ),
            None => (false, None, false, None, None, None),
        };

        Ok(Some(CatalogItemStatus {
            uid: compute_addon_uid(addon_type, &entry.id, Some(&entry.manifest_url)),
            id: entry.id.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            addon_type,
            description: entry.description.clone(),
            publisher: entry.publisher.clone(),
            manifest_url: entry.manifest_url.clone(),
            logo: entry.logo.clone(),
            is_installed,
            installed_version,
            update_available,
            is_authorized,
            api_key_required,
            api_key_page_url,
        }))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddonUpdateStatus {
    pub uid: String,
    pub addon_id: String,
    #[serde(rename = "type")]
    pub addon_type: AddonType,
    pub current_version: String,
    pub available_version: Option<String>,
    pub update_available: bool,
}

/// Check a single installed addon's `installed_from` URL for a newer version and persist in SQLite.
pub async fn check_single_addon_update(
    record: &crate::database::sqlite::traits::InstalledAddonRecord,
    addon_repo: &Arc<dyn AddonRepository>,
    outbound: OutboundPolicy,
) -> Result<AddonUpdateStatus> {
    let uid = record.effective_uid();
    let now = chrono::Utc::now().timestamp();

    let Some(manifest_url) = record
        .installed_from
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    else {
        let _ = addon_repo.set_addon_update_info_by_uid(&uid, None, now).await;
        return Ok(AddonUpdateStatus {
            uid,
            addon_id: record.addon_id.clone(),
            addon_type: record.addon_type,
            current_version: record.version.clone(),
            available_version: None,
            update_available: false,
        });
    };

    let manifest_str = crate::net::safe_fetch_manifest(manifest_url, outbound).await?;
    let val: serde_json::Value = serde_json::from_str(&manifest_str).map_err(|e| {
        tracing::warn!("[Catalog] Invalid manifest JSON during update check: {e}");
        AppError::Validation("Could not parse addon manifest JSON.".to_string())
    })?;
    let remote_version = val
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            AppError::Validation("Manifest is missing 'version' field".to_string())
        })?;

    let available_version = if remote_version != record.version.trim() {
        Some(remote_version.to_string())
    } else {
        None
    };

    addon_repo
        .set_addon_update_info_by_uid(&uid, available_version.as_deref(), now)
        .await?;

    Ok(AddonUpdateStatus {
        update_available: available_version.is_some(),
        uid,
        addon_id: record.addon_id.clone(),
        addon_type: record.addon_type,
        current_version: record.version.clone(),
        available_version,
    })
}

/// Concurrently check installed addons (or only those past the 24h TTL when `only_due` is true).
pub async fn check_all_addon_updates(
    addon_repo: &Arc<dyn AddonRepository>,
    outbound: OutboundPolicy,
    only_due: bool,
) -> Result<Vec<AddonUpdateStatus>> {
    let installed = addon_repo.list_addons().await?;
    let now = chrono::Utc::now().timestamp();
    let mut join_set = tokio::task::JoinSet::new();

    for rec in installed {
        if only_due
            && rec.last_update_check_at > 0
            && now.saturating_sub(rec.last_update_check_at) < CATALOG_SYNC_INTERVAL_SECS
        {
            continue;
        }
        if rec
            .installed_from
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            continue;
        }
        let repo = addon_repo.clone();
        join_set.spawn(async move { check_single_addon_update(&rec, &repo, outbound).await });
    }

    let mut results = Vec::new();
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(status)) => results.push(status),
            Ok(Err(e)) => tracing::warn!("[AddonUpdates] Update check failed: {e}"),
            Err(e) => tracing::warn!("[AddonUpdates] Task join error: {e}"),
        }
    }
    Ok(results)
}
