//! Where an installed local addon's executable is, and what it must hash to.
//!
//! A local addon row records the binary's **name**, never its path. The path is
//! derived from the storage root on every use, which is what lets a data
//! directory move without orphaning every installed addon.
//!
//! This is the only place allowed to answer "which file do I run". The three
//! callers that used to answer it themselves disagreed: the orchestrator walked
//! a four-step fallback ending in "the first file in the addon directory", the
//! API-key probe handed the *directory itself* to the process spawner, and the
//! health handler refused outright. One rule, in one place, means they cannot
//! disagree again.

use std::path::PathBuf;

use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::InstalledAddonRecord;
use crate::error::{AppError, Result};

/// An installed local addon's executable, located and integrity-pinned.
///
/// The checksum travels with the path so the two halves of "this is the binary
/// we installed" are never looked up separately and cannot drift apart.
#[derive(Debug, Clone)]
pub struct AddonBinary {
    /// Absolute path to the executable.
    pub path: PathBuf,
    /// The SHA-256 the executable must have before it is allowed to run.
    pub sha256: String,
}

/// Resolve a local addon's executable from its record and the storage root.
///
/// Fails, naming the addon, when the record carries no binary name or checksum,
/// or when the name resolves to nothing. It deliberately does **not** search the
/// addon's directory for a candidate: the previous implementation returned the
/// first file it found there, which silently picked the wrong file whenever the
/// directory held more than the executable, and then failed the checksum guard -
/// surfacing as "the addon stopped working" with no cause anywhere in the logs.
pub fn resolve_binary(
    record: &InstalledAddonRecord,
    storage: &FileStorageManager,
) -> Result<AddonBinary> {
    let name = record
        .binary_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Local addon '{}' has no recorded binary name; reinstall it",
                record.addon_id
            ))
        })?;

    let sha256 = record
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|sha| !sha.is_empty())
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Local addon '{}' has no recorded checksum; reinstall it",
                record.addon_id
            ))
        })?;

    let uid = record.effective_uid();
    let uid_path = storage.addon_binary_path(&uid, name)?;
    let path = if uid_path.is_file() {
        uid_path
    } else {
        storage.addon_binary_path(&record.addon_id, name)?
    };
    if !path.is_file() {
        return Err(AppError::AddonNotFound(format!(
            "Local addon '{}' binary is missing at {}; reinstall it",
            record.addon_id,
            path.display()
        )));
    }

    Ok(AddonBinary {
        path,
        sha256: sha256.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addons::AddonType;

    const ADDON_ID: &str = "dev.delulu.fake";
    const BINARY_NAME: &str = "fake.exe";
    const SHA: &str = "9f2c1d";

    fn record(binary_name: Option<&str>, sha256: Option<&str>) -> InstalledAddonRecord {
        InstalledAddonRecord {
            uid: crate::addons::compute_addon_uid(AddonType::Local, ADDON_ID, None),
            addon_id: ADDON_ID.to_string(),
            addon_type: AddonType::Local,
            name: "Fake".to_string(),
            version: "1.0.0".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: None,
            installed_from: None,
            manifest_json: "{}".to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: binary_name.map(str::to_string),
            expected_sha256: sha256.map(str::to_string),
            has_meta_capability: false,
            has_direct_stream_capability: true,
            has_torrent_capability: false,
            has_subtitle_capability: false,
            capabilities: vec!["stream".to_string()],
            api_key_required: false,
            api_key_page_url: None,
            api_key_encrypted: None,
            installed_at: 0,
            updated_at: 0,
        }
    }

    /// A storage root holding the addon's directory, with `files` written into it.
    fn storage_with(files: &[&str]) -> (tempfile::TempDir, FileStorageManager) {
        let temp = tempfile::tempdir().expect("create storage root");
        let storage = FileStorageManager::new(temp.path()).expect("create storage");
        let dir = storage.local_addon_dir(ADDON_ID).expect("addon dir");
        std::fs::create_dir_all(&dir).expect("create addon dir");
        for file in files {
            std::fs::write(dir.join(file), b"binary").expect("write file");
        }
        (temp, storage)
    }

    #[test]
    fn resolves_the_recorded_name_under_the_storage_root() {
        let (_temp, storage) = storage_with(&[BINARY_NAME]);

        let binary = resolve_binary(&record(Some(BINARY_NAME), Some(SHA)), &storage)
            .expect("the recorded name must resolve");

        assert_eq!(binary.sha256, SHA);
        assert_eq!(
            binary.path,
            storage
                .addon_binary_path(ADDON_ID, BINARY_NAME)
                .expect("addon binary path")
        );
        // The property that makes a moved data directory survivable: the path is
        // derived from the root in use, not remembered from install time.
        assert!(binary.path.starts_with(storage.root_dir()));
    }

    #[test]
    fn refuses_to_pick_a_file_when_the_recorded_name_is_gone() {
        // The directory is not empty - it holds a file the record does not name.
        // An implementation that scans would happily run it.
        let (_temp, storage) = storage_with(&["something-else.dat"]);

        let err = resolve_binary(&record(Some(BINARY_NAME), Some(SHA)), &storage)
            .expect_err("a missing binary must not be substituted with a found one");

        assert!(
            matches!(err, AppError::AddonNotFound(_)),
            "expected AddonNotFound, got {err:?}"
        );
        assert!(
            err.to_string().contains(ADDON_ID),
            "the error must name the addon: {err}"
        );
    }

    #[test]
    fn refuses_a_record_without_a_binary_name() {
        let (_temp, storage) = storage_with(&[BINARY_NAME]);

        let err =
            resolve_binary(&record(None, Some(SHA)), &storage).expect_err("no name, no query");

        assert!(matches!(err, AppError::AddonNotFound(_)), "got {err:?}");
    }

    #[test]
    fn refuses_a_record_without_a_checksum() {
        let (_temp, storage) = storage_with(&[BINARY_NAME]);

        // An absent checksum used to travel as an empty string all the way to
        // the anti-tamper guard, which rejects every file against it - so the
        // addon failed with a hash mismatch that never mentioned the real cause.
        let err = resolve_binary(&record(Some(BINARY_NAME), None), &storage)
            .expect_err("no checksum, no query");

        assert!(matches!(err, AppError::AddonNotFound(_)), "got {err:?}");
        assert!(
            err.to_string().contains("checksum"),
            "the error must name the missing piece: {err}"
        );
    }
}
