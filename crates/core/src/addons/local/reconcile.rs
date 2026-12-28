//! Keeping "installed" honest when a local addon's payload has gone.
//!
//! Install and uninstall are not the only things that happen to a local addon's
//! executable. It can be deleted out from under the app — a user tidying up, a
//! backup restore that missed it, antivirus quarantine. The database row
//! survives, so every read still reports the addon as installed while nothing
//! can run it: the health route was the only surface that noticed, and the addon
//! list, the catalog and the orchestrator all presented a ghost.
//!
//! On boot the core re-checks each recorded local addon against the file it
//! names and clears `is_installed` for any whose payload is gone. The row itself
//! is kept, because it still carries the addon's identity, its settings and its
//! API key: a reinstall reuses all three, and the catalog offers the addon again
//! instead of listing something that cannot start.

use std::sync::Arc;

use crate::addons::AddonType;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::AddonRepository;
use crate::error::Result;

use super::resolve::resolve_binary;

/// Reconcile every recorded local addon against the payload it points at.
///
/// Returns the ids that were demoted, so the caller can log what changed. A row
/// whose executable is present (or which is already marked not installed) is
/// left untouched.
///
/// Only *existence* is checked here. Tampering with a present binary is a
/// different question, answered where it matters — immediately before every
/// spawn, by the SHA-256 pre-flight in [`super::process`].
pub async fn reconcile_installed_local_addons(
    addon_repo: &Arc<dyn AddonRepository>,
    storage: &FileStorageManager,
) -> Result<Vec<String>> {
    let mut demoted = Vec::new();

    for mut record in addon_repo.list_addons_by_type(AddonType::Local).await? {
        if !record.is_installed {
            continue;
        }
        if resolve_binary(&record, storage).is_ok() {
            continue;
        }

        record.is_installed = false;
        record.updated_at = chrono::Utc::now().timestamp();

        if let Err(e) = addon_repo.upsert_addon(record.clone()).await {
            // A row that cannot be corrected is worth reporting, but not worth
            // failing boot over: the orchestrator refuses to run an addon whose
            // payload is missing regardless of what the row claims.
            tracing::warn!(
                "[Reconcile] Could not mark local addon '{}' as not installed: {e}",
                record.addon_id
            );
            continue;
        }

        demoted.push(record.addon_id);
    }

    Ok(demoted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::sqlite::repositories::SqliteAddonRepository;
    use crate::database::sqlite::traits::InstalledAddonRecord;
    use crate::database::DbManager;

    const PRESENT: &str = "local.present";
    const MISSING: &str = "local.missing";
    const BINARY_NAME: &str = "addon.exe";

    fn local_record(addon_id: &str) -> InstalledAddonRecord {
        InstalledAddonRecord {
            uid: crate::addons::compute_addon_uid(AddonType::Local, addon_id, None),
            addon_id: addon_id.to_string(),
            addon_type: AddonType::Local,
            name: addon_id.to_string(),
            version: "1.0.0".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: None,
            installed_from: None,
            manifest_json: "{}".to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: Some(BINARY_NAME.to_string()),
            expected_sha256: Some("11".repeat(32)),
            has_meta_capability: false,
            has_direct_stream_capability: true,
            has_torrent_capability: false,
            has_subtitle_capability: false,
            capabilities: vec!["direct_stream".to_string()],
            api_key_required: false,
            api_key_page_url: None,
            api_key_encrypted: None,
            installed_at: 1,
            updated_at: 1,
        }
    }

    #[tokio::test]
    async fn a_local_addon_whose_payload_is_gone_is_demoted_but_kept() {
        let temp = tempfile::tempdir().expect("storage root");
        let storage = FileStorageManager::new(temp.path()).expect("storage");
        let db = DbManager::new_in_memory().expect("in-memory db");
        let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));

        repo.upsert_addon(local_record(PRESENT)).await.unwrap();
        repo.upsert_addon(local_record(MISSING)).await.unwrap();

        // Only the addon that should survive has a file on disk.
        let dir = storage.local_addon_dir(PRESENT).expect("addon dir");
        std::fs::create_dir_all(&dir).expect("create addon dir");
        std::fs::write(dir.join(BINARY_NAME), b"binary").expect("write binary");

        let demoted = reconcile_installed_local_addons(&repo, &storage)
            .await
            .expect("reconcile");
        assert_eq!(demoted, vec![MISSING.to_string()]);

        let present = repo
            .get_addon(AddonType::Local, PRESENT)
            .await
            .unwrap()
            .expect("present addon survives");
        assert!(
            present.is_installed,
            "a payload that is there stays installed"
        );

        let missing = repo
            .get_addon(AddonType::Local, MISSING)
            .await
            .unwrap()
            .expect("the row is demoted, not deleted");
        assert!(
            !missing.is_installed,
            "a gone payload must not read as installed"
        );
        assert!(missing.is_enabled, "reconciling must not disable the addon");
        assert_eq!(
            missing.binary_name.as_deref(),
            Some(BINARY_NAME),
            "the reinstall hint must survive"
        );
    }

    #[tokio::test]
    async fn reconciling_is_idempotent() {
        let temp = tempfile::tempdir().expect("storage root");
        let storage = FileStorageManager::new(temp.path()).expect("storage");
        let db = DbManager::new_in_memory().expect("in-memory db");
        let repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db));

        repo.upsert_addon(local_record(MISSING)).await.unwrap();

        assert_eq!(
            reconcile_installed_local_addons(&repo, &storage)
                .await
                .unwrap(),
            vec![MISSING.to_string()]
        );
        // Nothing left to correct the second time round.
        assert!(reconcile_installed_local_addons(&repo, &storage)
            .await
            .unwrap()
            .is_empty());
    }
}
