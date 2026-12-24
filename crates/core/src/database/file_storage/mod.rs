use crate::error::{AppError, Result};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct FileStorageManager {
    root_dir: PathBuf,
}

impl FileStorageManager {
    pub fn new<P: AsRef<Path>>(root_dir: P) -> Result<Self> {
        let path = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&path)?;
        std::fs::create_dir_all(path.join("addons"))?;
        std::fs::create_dir_all(path.join("addons/bin"))?;
        std::fs::create_dir_all(path.join("addons/bin/local"))?;
        std::fs::create_dir_all(path.join("addons/js"))?;
        Ok(Self { root_dir: path })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn addons_bin_dir(&self) -> PathBuf {
        self.root_dir.join("addons/bin")
    }

    pub fn addons_js_dir(&self) -> PathBuf {
        self.root_dir.join("addons/js")
    }

    /// Isolated directory for a local native addon's binary assets.
    pub fn local_addon_dir(&self, addon_id: &str) -> Result<PathBuf> {
        let clean_id = Self::validate_and_clean_segment(addon_id)?;
        Ok(self.addons_bin_dir().join("local").join(clean_id))
    }

    /// Isolated directory for a sandboxed JS addon's assets.
    pub fn js_addon_dir(&self, addon_id: &str) -> Result<PathBuf> {
        let clean_id = Self::validate_and_clean_segment(addon_id)?;
        Ok(self.addons_js_dir().join(clean_id))
    }

    /// Full canonical filesystem path to a JS addon's single-file bundle.
    pub fn js_addon_bundle_path(&self, addon_id: &str) -> Result<PathBuf> {
        let dir = self.js_addon_dir(addon_id)?;
        Ok(dir.join("bundle.js"))
    }

    /// Save a JS addon's single monolithic bundle file.
    pub async fn save_addon_js_bundle(
        &self,
        addon_id: &str,
        data: &[u8],
    ) -> Result<PathBuf> {
        let target_path = self.js_addon_bundle_path(addon_id)?;
        if let Some(parent) = target_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&target_path, data).await?;
        Ok(target_path)
    }

    /// Delete all stored assets for the given JS addon_id.
    pub async fn delete_addon_js_dir(&self, addon_id: &str) -> Result<bool> {
        if let Ok(addon_dir) = self.js_addon_dir(addon_id) {
            if addon_dir.exists() {
                if let Ok(()) = tokio::fs::remove_dir_all(&addon_dir).await {
                    tracing::info!("[Storage] Removed JS addon directory at {:?}", addon_dir);
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Full canonical filesystem path to an addon binary executable.
    pub fn addon_binary_path(&self, addon_id: &str, binary_name: &str) -> Result<PathBuf> {
        let dir = self.local_addon_dir(addon_id)?;
        let clean_bin = Self::validate_and_clean_segment(binary_name)?;
        Ok(dir.join(clean_bin))
    }

    pub async fn save_addon_binary(
        &self,
        addon_id: &str,
        binary_name: &str,
        data: &[u8],
    ) -> Result<PathBuf> {
        let target_path = self.addon_binary_path(addon_id, binary_name)?;
        if let Some(parent) = target_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&target_path, data).await?;
        Ok(target_path)
    }

    /// Delete all stored binaries matching the given addon_id from disk.
    pub async fn delete_addon_binary(&self, addon_id: &str) -> Result<bool> {
        let mut deleted_any = false;

        // 1. Remove namespaced folder under addons/bin/local/{addon_id}
        if let Ok(addon_dir) = self.local_addon_dir(addon_id) {
            if addon_dir.exists() {
                if let Ok(()) = tokio::fs::remove_dir_all(&addon_dir).await {
                    tracing::info!("[Storage] Removed namespaced directory at {:?}", addon_dir);
                    deleted_any = true;
                }
            }
        }

        // 2. Also check and clean up any legacy flat pattern files: addons/bin/{addon_id}_*
        let bin_dir = self.addons_bin_dir();
        let pattern = format!("{}_", addon_id);
        if let Ok(mut entries) = tokio::fs::read_dir(&bin_dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(&pattern) {
                    let path = entry.path();
                    if let Ok(()) = tokio::fs::remove_file(&path).await {
                        tracing::info!("[Storage] Deleted legacy addon binary at {:?}", path);
                        deleted_any = true;
                    }
                }
            }
        }

        Ok(deleted_any)
    }

    /// Guard against path traversal attacks (e.g. `../../etc/passwd`).
    fn validate_and_clean_segment(segment: &str) -> Result<&str> {
        let trimmed = segment.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.starts_with('.')
        {
            return Err(AppError::Validation(format!(
                "Invalid identifier segment '{segment}': path traversal or illegal characters detected"
            )));
        }
        Ok(trimmed)
    }
}
