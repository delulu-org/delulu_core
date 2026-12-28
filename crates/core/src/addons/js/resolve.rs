//! Where an installed JavaScript addon's bundle is, and its integrity check.
//!
//! A JS addon row records `binary_name: "bundle.js"`. The absolute path is derived
//! dynamically from the storage root on every query.
//!
//! # Enforced Invariants:
//! 1. Resolves `bundle.js` under `storage.js_addon_bundle_path(addon_id)`.
//! 2. Ensures the bundle exists on disk.
//! 3. Carries the recorded author SHA-256 hash.
//! 4. Pre-flight verification: `read_and_verify` calculates the actual SHA-256 of
//!    `bundle.js` on disk before execution. If mismatched, returns `AppError::TamperedBinary`.

use std::path::PathBuf;

use sha2::Digest;

use crate::addons::AddonType;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::InstalledAddonRecord;
use crate::error::{AppError, Result};

/// An installed JS addon's bundle, located and integrity-pinned.
#[derive(Debug, Clone)]
pub struct ResolvedJsBundle {
    pub addon_id: String,
    pub path: PathBuf,
    pub expected_sha256: String,
}

impl ResolvedJsBundle {
    /// Pre-flight Anti-Tamper check: reads the file from disk asynchronously,
    /// computes its SHA-256, and verifies it matches `expected_sha256`.
    /// Returns the verified JavaScript source code string.
    pub async fn read_and_verify(&self) -> Result<String> {
        if !self.path.is_file() {
            return Err(AppError::AddonNotFound(format!(
                "JS addon '{}' bundle is missing at {}; reinstall it",
                self.addon_id,
                self.path.display()
            )));
        }

        let bytes = tokio::fs::read(&self.path).await?;

        let mut hasher = sha2::Sha256::new();
        hasher.update(&bytes);
        let actual_sha = hex::encode(hasher.finalize());

        if !actual_sha.eq_ignore_ascii_case(self.expected_sha256.trim()) {
            return Err(AppError::TamperedBinary {
                addon_id: self.addon_id.clone(),
                expected: self.expected_sha256.clone(),
                actual: actual_sha,
            });
        }

        let code = String::from_utf8(bytes).map_err(|e| {
            AppError::Validation(format!(
                "JS addon '{}' bundle contains invalid UTF-8: {e}",
                self.addon_id
            ))
        })?;

        Ok(code)
    }
}

/// Resolve a JS addon's bundle from its record and the storage root.
pub fn resolve_bundle(
    record: &InstalledAddonRecord,
    storage: &FileStorageManager,
) -> Result<ResolvedJsBundle> {
    if record.addon_type != AddonType::Js {
        return Err(AppError::Validation(format!(
            "Cannot resolve JS bundle for non-JS addon '{}' (type: {})",
            record.addon_id, record.addon_type
        )));
    }

    let sha256 = record
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|sha| !sha.is_empty())
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "JS addon '{}' has no recorded checksum; reinstall it",
                record.addon_id
            ))
        })?;

    let uid = record.effective_uid();
    let uid_path = storage.js_addon_bundle_path(&uid)?;
    let path = if uid_path.is_file() {
        uid_path
    } else {
        storage.js_addon_bundle_path(&record.addon_id)?
    };
    if !path.is_file() {
        return Err(AppError::AddonNotFound(format!(
            "JS addon '{}' bundle is missing at {}; reinstall it",
            record.addon_id,
            path.display()
        )));
    }

    Ok(ResolvedJsBundle {
        addon_id: record.addon_id.clone(),
        path,
        expected_sha256: sha256.to_string(),
    })
}
