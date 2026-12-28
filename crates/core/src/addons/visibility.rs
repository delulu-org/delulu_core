//! Views over the addon repository, shaped by what the host can actually run.
//!
//! A host that cannot spawn local addon processes has no local addon type at
//! all. Instead of teaching every consumer to check a capability flag, the rule
//! lives in one decorator applied at the composition root: wrap the repository
//! once and the catalog, the orchestrator, the REST handlers and the health
//! probes all become structurally incapable of seeing, resolving or running a
//! local addon.
//!
//! Rows are left in the database rather than deleted. They cost nothing while
//! hidden, and a host that gains the capability back should find its addons
//! again rather than a hole where they used to be.

use std::sync::Arc;

use async_trait::async_trait;

use crate::addons::AddonType;
use crate::database::sqlite::traits::CatalogItemRecord;
use crate::database::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};

/// An [`AddonRepository`] in which local addons do not exist.
///
/// Every local-addon operation reports the addon as missing, so callers behave
/// exactly as they would for an addon that was never installed. That matters
/// more than it looks: every route that could spawn a local addon process
/// resolves the record through [`Self::get_addon`] first, so `None` is what
/// stops the spawn, and the two remaining entry points (install, and the
/// health probe's own resolution) are guarded explicitly.
pub struct HiddenLocalAddons {
    inner: Arc<dyn AddonRepository>,
}

impl HiddenLocalAddons {
    pub fn new(inner: Arc<dyn AddonRepository>) -> Self {
        Self { inner }
    }

    /// The answer every local-addon operation gets.
    ///
    /// This is not a refusal: to this host the type does not exist, so "not
    /// found" is the truthful report, and it keeps every handler's behaviour
    /// identical to the never-installed case.
    fn hidden() -> AppError {
        AppError::AddonNotFound("Local addons are not available on this host".to_string())
    }
}

#[async_trait]
impl AddonRepository for HiddenLocalAddons {
    async fn get_addon_by_uid(&self, uid: &str) -> Result<Option<InstalledAddonRecord>> {
        match self.inner.get_addon_by_uid(uid).await? {
            Some(rec) if rec.addon_type == AddonType::Local => Ok(None),
            other => Ok(other),
        }
    }

    async fn get_addon(
        &self,
        addon_type: AddonType,
        addon_id: &str,
    ) -> Result<Option<InstalledAddonRecord>> {
        if addon_type == AddonType::Local {
            return Ok(None);
        }
        self.inner.get_addon(addon_type, addon_id).await
    }

    async fn list_addons(&self) -> Result<Vec<InstalledAddonRecord>> {
        let mut addons = self.inner.list_addons().await?;
        addons.retain(|addon| addon.addon_type != AddonType::Local);
        Ok(addons)
    }

    async fn list_addons_by_type(
        &self,
        addon_type: AddonType,
    ) -> Result<Vec<InstalledAddonRecord>> {
        if addon_type == AddonType::Local {
            return Ok(Vec::new());
        }
        self.inner.list_addons_by_type(addon_type).await
    }

    async fn list_addons_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<InstalledAddonRecord>, usize)> {
        if addon_type == Some(AddonType::Local) {
            return Ok((Vec::new(), 0));
        }
        let (mut items, total) = self
            .inner
            .list_addons_paginated(addon_type, q, limit, offset)
            .await?;
        let removed = items.len();
        items.retain(|a| a.addon_type != AddonType::Local);
        let adjusted_total = total.saturating_sub(removed - items.len());
        Ok((items, adjusted_total))
    }

    async fn upsert_addon(&self, record: InstalledAddonRecord) -> Result<()> {
        if record.addon_type == AddonType::Local {
            return Err(Self::hidden());
        }
        self.inner.upsert_addon(record).await
    }

    async fn delete_addon_by_uid(&self, uid: &str) -> Result<()> {
        if let Some(rec) = self.inner.get_addon_by_uid(uid).await? {
            if rec.addon_type == AddonType::Local {
                return Err(Self::hidden());
            }
        }
        self.inner.delete_addon_by_uid(uid).await
    }

    async fn delete_addon(&self, addon_type: AddonType, addon_id: &str) -> Result<()> {
        if addon_type == AddonType::Local {
            return Err(Self::hidden());
        }
        self.inner.delete_addon(addon_type, addon_id).await
    }

    async fn set_enabled_by_uid(&self, uid: &str, enabled: bool) -> Result<()> {
        if let Some(rec) = self.inner.get_addon_by_uid(uid).await? {
            if rec.addon_type == AddonType::Local {
                return Err(Self::hidden());
            }
        }
        self.inner.set_enabled_by_uid(uid, enabled).await
    }

    async fn set_enabled(
        &self,
        addon_type: AddonType,
        addon_id: &str,
        enabled: bool,
    ) -> Result<()> {
        if addon_type == AddonType::Local {
            return Err(Self::hidden());
        }
        self.inner.set_enabled(addon_type, addon_id, enabled).await
    }

    async fn set_addon_api_key_by_uid(
        &self,
        uid: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()> {
        if let Some(rec) = self.inner.get_addon_by_uid(uid).await? {
            if rec.addon_type == AddonType::Local {
                return Err(Self::hidden());
            }
        }
        self.inner.set_addon_api_key_by_uid(uid, encrypted_key).await
    }

    async fn set_addon_api_key(
        &self,
        addon_type: AddonType,
        addon_id: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()> {
        if addon_type == AddonType::Local {
            return Err(Self::hidden());
        }
        self.inner
            .set_addon_api_key(addon_type, addon_id, encrypted_key)
            .await
    }

    async fn set_addon_update_info_by_uid(
        &self,
        uid: &str,
        available_version: Option<&str>,
        checked_at: i64,
    ) -> Result<()> {
        if let Some(rec) = self.inner.get_addon_by_uid(uid).await? {
            if rec.addon_type == AddonType::Local {
                return Err(Self::hidden());
            }
        }
        self.inner
            .set_addon_update_info_by_uid(uid, available_version, checked_at)
            .await
    }

    async fn list_catalog_sources(&self) -> Result<Vec<String>> {
        self.inner.list_catalog_sources().await
    }

    async fn list_catalog_sources_with_sync(&self) -> Result<Vec<(String, i64)>> {
        self.inner.list_catalog_sources_with_sync().await
    }

    async fn add_catalog_source(&self, url: &str) -> Result<()> {
        self.inner.add_catalog_source(url).await
    }

    async fn remove_catalog_source(&self, url: &str) -> Result<()> {
        self.inner.remove_catalog_source(url).await
    }

    async fn replace_catalog_items(
        &self,
        catalog_url: &str,
        items: &[CatalogItemRecord],
        synced_at: i64,
    ) -> Result<()> {
        self.inner
            .replace_catalog_items(catalog_url, items, synced_at)
            .await
    }

    async fn list_catalog_items_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
        _include_local: bool,
    ) -> Result<(Vec<CatalogItemRecord>, usize)> {
        self.inner
            .list_catalog_items_paginated(addon_type, q, limit, offset, false)
            .await
    }

    async fn get_catalog_item_by_uid(&self, uid: &str) -> Result<Option<CatalogItemRecord>> {
        match self.inner.get_catalog_item_by_uid(uid).await? {
            Some(item) if item.addon_type == AddonType::Local => Ok(None),
            other => Ok(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::sqlite::repositories::SqliteAddonRepository;
    use crate::database::DbManager;

    fn record(addon_type: AddonType, addon_id: &str) -> InstalledAddonRecord {
        InstalledAddonRecord {
            uid: crate::addons::compute_addon_uid(addon_type, addon_id, None),
            addon_id: addon_id.to_string(),
            addon_type,
            name: addon_id.to_string(),
            version: "1.0.0".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: None,
            installed_from: None,
            manifest_json: "{}".to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: None,
            expected_sha256: None,
            has_meta_capability: false,
            has_direct_stream_capability: false,
            has_torrent_capability: false,
            has_subtitle_capability: false,
            capabilities: Vec::new(),
            api_key_required: false,
            api_key_page_url: None,
            api_key_encrypted: None,
            installed_at: 0,
            updated_at: 0,
        }
    }

    async fn populated_repo() -> Arc<dyn AddonRepository> {
        let db = DbManager::new_in_memory().expect("in-memory db");
        let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));
        repo.upsert_addon(record(AddonType::Local, "local.one"))
            .await
            .unwrap();
        repo.upsert_addon(record(AddonType::Http, "http.one"))
            .await
            .unwrap();
        repo
    }

    #[tokio::test]
    async fn test_local_addons_are_invisible() {
        let view = HiddenLocalAddons::new(populated_repo().await);

        assert!(view
            .get_addon(AddonType::Local, "local.one")
            .await
            .unwrap()
            .is_none());
        assert!(view
            .get_addon(AddonType::Http, "http.one")
            .await
            .unwrap()
            .is_some());

        let all = view.list_addons().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].addon_id, "http.one");

        assert!(view
            .list_addons_by_type(AddonType::Local)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_local_addons_are_not_writable_and_rows_survive() {
        let inner = populated_repo().await;
        let view = HiddenLocalAddons::new(inner.clone());

        assert!(view
            .upsert_addon(record(AddonType::Local, "local.two"))
            .await
            .is_err());
        assert!(view
            .set_enabled(AddonType::Local, "local.one", false)
            .await
            .is_err());
        assert!(view
            .delete_addon(AddonType::Local, "local.one")
            .await
            .is_err());
        assert!(view
            .set_addon_api_key(AddonType::Local, "local.one", None)
            .await
            .is_err());

        // Hidden, not destroyed: the underlying repository is unchanged, so a
        // host that regains the capability sees its addons again.
        assert!(inner
            .get_addon(AddonType::Local, "local.two")
            .await
            .unwrap()
            .is_none());
        let kept = inner
            .get_addon(AddonType::Local, "local.one")
            .await
            .unwrap()
            .expect("local addon row must survive hiding");
        assert!(kept.is_enabled);
    }

    #[tokio::test]
    async fn test_http_addons_pass_through_untouched() {
        let view = HiddenLocalAddons::new(populated_repo().await);

        view.set_enabled(AddonType::Http, "http.one", false)
            .await
            .unwrap();

        let http = view
            .get_addon(AddonType::Http, "http.one")
            .await
            .unwrap()
            .expect("http addon still resolves");
        assert!(!http.is_enabled);

        view.delete_addon(AddonType::Http, "http.one")
            .await
            .unwrap();
        assert!(view
            .get_addon(AddonType::Http, "http.one")
            .await
            .unwrap()
            .is_none());
    }
}
