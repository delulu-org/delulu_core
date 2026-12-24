//! Keeping "installed" honest when a JS addon's bundle has gone.
//!
//! If a user or an external process (e.g. disk cleanup, antivirus) deletes
//! `storage/addons/js/{id}/bundle.js` while the database row remains, the addon
//! becomes a "ghost": the catalog and UI would report it as installed, but queries
//! would fail with missing file errors.
//!
//! On boot, `reconcile_installed_js_addons` re-checks each recorded JS addon against
//! its file on disk. If the bundle is missing, `is_installed` is set to `false`.
//! The row itself is kept to preserve custom settings and encrypted API keys.

use std::sync::Arc;

use crate::addons::AddonType;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::AddonRepository;
use crate::error::Result;

use super::resolve::resolve_bundle;

/// Reconcile every recorded JS addon against the bundle file on disk.
///
/// Returns the list of `addon_id`s that were demoted to `is_installed = false`.
pub async fn reconcile_installed_js_addons(
    addon_repo: &Arc<dyn AddonRepository>,
    storage: &FileStorageManager,
) -> Result<Vec<String>> {
    let mut demoted = Vec::new();

    for mut record in addon_repo.list_addons_by_type(AddonType::Js).await? {
        if !record.is_installed {
            continue;
        }

        // If resolve_bundle succeeds, the file exists and is intact
        if resolve_bundle(&record, storage).is_ok() {
            continue;
        }

        record.is_installed = false;
        record.updated_at = chrono::Utc::now().timestamp();

        if let Err(e) = addon_repo.upsert_addon(record.clone()).await {
            tracing::warn!(
                "[Reconcile] Could not mark JS addon '{}' as not installed: {e}",
                record.addon_id
            );
            continue;
        }

        demoted.push(record.addon_id);
    }

    Ok(demoted)
}
