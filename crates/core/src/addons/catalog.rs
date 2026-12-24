use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

use crate::addons::AddonType;
use crate::config::HostCapabilities;
use crate::database::sqlite::traits::AddonRepository;
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

const MAX_CATALOG_ENTRIES: usize = 200;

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

    /// Fetch and validate an addon catalog from a remote URL.
    pub async fn fetch_catalog(url: &str, policy: OutboundPolicy) -> Result<AddonCatalog> {
        let resp = crate::net::safe_get_or_post(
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

        let catalog: AddonCatalog = resp.json().await.map_err(AppError::Http)?;
        Self::validate_catalog(&catalog)?;
        Ok(catalog)
    }

    /// Sync all user-installed catalog sources on boot/refresh and merge into one unified store.
    pub async fn sync_all_catalogs(
        addon_repo: &Arc<dyn AddonRepository>,
        capabilities: HostCapabilities,
        outbound: OutboundPolicy,
    ) -> AddonCatalogStore {
        let urls = match addon_repo.list_catalog_sources().await {
            Ok(urls) => urls,
            Err(e) => {
                tracing::warn!("[Catalog] Failed to list catalog sources: {e}");
                return AddonCatalogStore::default();
            }
        };

        if urls.is_empty() {
            return AddonCatalogStore::default();
        }

        let mut join_set = tokio::task::JoinSet::new();
        for (idx, url) in urls.into_iter().enumerate() {
            join_set.spawn(async move {
                tracing::info!("[Catalog] Syncing catalog from {}", url);
                let cat = match Self::fetch_catalog(&url, outbound).await {
                    Ok(cat) => Some(cat),
                    Err(e) => {
                        tracing::warn!("[Catalog] Failed to fetch catalog '{}': {e}", url);
                        None
                    }
                };
                (idx, cat)
            });
        }

        let mut indexed = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok((idx, Some(cat))) = res {
                indexed.push((idx, cat));
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        let results: Vec<Option<AddonCatalog>> = indexed.into_iter().map(|(_, c)| Some(c)).collect();

        let mut merged = Vec::new();
        let mut seen: HashSet<(AddonType, String)> = HashSet::new();

        for catalog in results.into_iter().flatten() {
            for entry in catalog.addons {
                let Ok(addon_type) = entry.addon_type.parse::<AddonType>() else {
                    continue;
                };
                if addon_type == AddonType::Stremio {
                    continue;
                }
                if addon_type == AddonType::Local && !capabilities.local_addons {
                    continue;
                }
                if seen.insert((addon_type, entry.id.clone())) {
                    merged.push(entry);
                }
            }
        }

        if let Ok(installed) = addon_repo.list_addons().await {
            for entry in &merged {
                let Ok(entry_type) = entry.addon_type.parse::<AddonType>() else {
                    continue;
                };
                if let Some(inst) = installed
                    .iter()
                    .find(|a| a.addon_type == entry_type && a.addon_id == entry.id)
                {
                    if inst.version != entry.version {
                        tracing::info!(
                            "[Catalog] Update available for {} addon '{}': installed {}, available {}",
                            entry_type, entry.id, inst.version, entry.version
                        );
                    }
                }
            }
        }

        AddonCatalogStore { addons: merged }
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
