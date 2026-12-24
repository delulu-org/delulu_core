use async_trait::async_trait;
use rusqlite::params;
use std::str::FromStr;

use crate::addons::AddonType;
use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord};
use crate::error::{AppError, Result};

#[derive(Clone)]
pub struct SqliteAddonRepository {
    db: DbManager,
}

impl SqliteAddonRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }

    fn row_to_record(row: &rusqlite::Row) -> rusqlite::Result<InstalledAddonRecord> {
        let addon_id: String = row.get(0)?;
        let addon_type_str: String = row.get(1)?;
        // A persisted type is either "local" or "http"; anything else is
        // corruption, not a local addon. Coercing it to `Local` would hand a
        // spawnable contract to a row that never passed an installer.
        let addon_type = AddonType::from_str(&addon_type_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?;

        let name: String = row.get(2)?;
        let version: String = row.get(3)?;
        let base_url: Option<String> = row.get(4)?;
        let installed_from: Option<String> = row.get(5)?;
        let manifest_json: String = row.get(6)?;
        let is_enabled_int: i32 = row.get(7)?;
        let is_installed_int: i32 = row.get(8)?;
        let binary_name: Option<String> = row.get(9)?;
        let expected_sha256: Option<String> = row.get(10)?;
        let has_meta_int: i32 = row.get(11)?;
        let has_direct_stream_int: i32 = row.get(12)?;
        let has_torrent_int: i32 = row.get(13)?;
        let has_subtitle_int: i32 = row.get(14)?;
        let caps_json: String = row.get(15)?;
        let capabilities: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
        let api_key_req_int: i32 = row.get(16)?;
        let api_key_page_url: Option<String> = row.get(17)?;
        let api_key_encrypted: Option<String> = row.get(18)?;
        let installed_at: i64 = row.get(19)?;
        let updated_at: i64 = row.get(20)?;

        Ok(InstalledAddonRecord {
            addon_id,
            addon_type,
            name,
            version,
            base_url,
            installed_from,
            manifest_json,
            is_enabled: is_enabled_int == 1,
            is_installed: is_installed_int == 1,
            binary_name,
            expected_sha256,
            has_meta_capability: has_meta_int == 1,
            has_direct_stream_capability: has_direct_stream_int == 1,
            has_torrent_capability: has_torrent_int == 1,
            has_subtitle_capability: has_subtitle_int == 1,
            capabilities,
            api_key_required: api_key_req_int == 1,
            api_key_page_url,
            api_key_encrypted,
            installed_at,
            updated_at,
        })
    }
}

const SELECT_FIELDS: &str = r#"
    addon_id, addon_type, name, version, base_url, installed_from, manifest_json,
    is_enabled, is_installed, binary_name, expected_sha256,
    has_meta_capability, has_direct_stream_capability, has_torrent_capability,
    has_subtitle_capability, capabilities_json, api_key_required,
    api_key_page_url, api_key_encrypted, installed_at, updated_at
"#;

#[async_trait]
impl AddonRepository for SqliteAddonRepository {
    async fn get_addon(
        &self,
        addon_type: AddonType,
        addon_id: &str,
    ) -> Result<Option<InstalledAddonRecord>> {
        let db = self.db.clone();
        let a_type = addon_type.to_string();
        let id = addon_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let query = format!(
                "SELECT {} FROM addon_states WHERE addon_type = ?1 AND addon_id = ?2",
                SELECT_FIELDS
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![a_type, id])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let rec =
                    Self::row_to_record(row).map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(rec))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn list_addons(&self) -> Result<Vec<InstalledAddonRecord>> {
        let db = self.db.clone();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let query = format!(
                "SELECT {} FROM addon_states ORDER BY updated_at DESC",
                SELECT_FIELDS
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map([], Self::row_to_record)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for item in rows {
                list.push(item.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(list)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn list_addons_by_type(
        &self,
        addon_type: AddonType,
    ) -> Result<Vec<InstalledAddonRecord>> {
        let db = self.db.clone();
        let a_type = addon_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let query = format!(
                "SELECT {} FROM addon_states WHERE addon_type = ?1 ORDER BY updated_at DESC",
                SELECT_FIELDS
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![a_type], Self::row_to_record)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for item in rows {
                list.push(item.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(list)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn upsert_addon(&self, record: InstalledAddonRecord) -> Result<()> {
        let db = self.db.clone();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let type_str = record.addon_type.to_string();
            let enabled_int = if record.is_enabled { 1 } else { 0 };
            let installed_int = if record.is_installed { 1 } else { 0 };
            let meta_int = if record.has_meta_capability { 1 } else { 0 };
            let direct_stream_int = if record.has_direct_stream_capability { 1 } else { 0 };
            let torrent_int = if record.has_torrent_capability { 1 } else { 0 };
            let sub_int = if record.has_subtitle_capability { 1 } else { 0 };
            let caps_json = serde_json::to_string(&record.capabilities).unwrap_or_else(|_| "[]".to_string());
            let api_key_req_int = if record.api_key_required { 1 } else { 0 };

            conn.execute(
                r#"
                INSERT INTO addon_states (
                    addon_id, addon_type, name, version, base_url, installed_from, manifest_json,
                    is_enabled, is_installed, binary_name, expected_sha256,
                    has_meta_capability, has_direct_stream_capability, has_torrent_capability,
                    has_subtitle_capability, capabilities_json, api_key_required,
                    api_key_page_url, api_key_encrypted, installed_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
                ON CONFLICT(addon_type, addon_id) DO UPDATE SET
                    name = excluded.name,
                    version = excluded.version,
                    base_url = excluded.base_url,
                    installed_from = excluded.installed_from,
                    manifest_json = excluded.manifest_json,
                    is_enabled = excluded.is_enabled,
                    is_installed = excluded.is_installed,
                    binary_name = excluded.binary_name,
                    expected_sha256 = excluded.expected_sha256,
                    has_meta_capability = excluded.has_meta_capability,
                    has_direct_stream_capability = excluded.has_direct_stream_capability,
                    has_torrent_capability = excluded.has_torrent_capability,
                    has_subtitle_capability = excluded.has_subtitle_capability,
                    capabilities_json = excluded.capabilities_json,
                    api_key_required = excluded.api_key_required,
                    api_key_page_url = excluded.api_key_page_url,
                    api_key_encrypted = CASE 
                        WHEN (addon_states.base_url IS NULL AND excluded.base_url IS NULL) 
                             OR (addon_states.base_url = excluded.base_url) 
                        THEN COALESCE(excluded.api_key_encrypted, addon_states.api_key_encrypted) 
                        ELSE excluded.api_key_encrypted 
                    END,
                    updated_at = excluded.updated_at
                "#,
                params![
                    record.addon_id,
                    type_str,
                    record.name,
                    record.version,
                    record.base_url,
                    record.installed_from,
                    record.manifest_json,
                    enabled_int,
                    installed_int,
                    record.binary_name,
                    record.expected_sha256,
                    meta_int,
                    direct_stream_int,
                    torrent_int,
                    sub_int,
                    caps_json,
                    api_key_req_int,
                    record.api_key_page_url,
                    record.api_key_encrypted,
                    record.installed_at,
                    record.updated_at
                ],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn delete_addon(&self, addon_type: AddonType, addon_id: &str) -> Result<()> {
        let db = self.db.clone();
        let a_type = addon_type.to_string();
        let id = addon_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "DELETE FROM addon_states WHERE addon_type = ?1 AND addon_id = ?2",
                    params![a_type, id],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!(
                    "Addon '{id}' of type '{a_type}' not found"
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn set_enabled(
        &self,
        addon_type: AddonType,
        addon_id: &str,
        enabled: bool,
    ) -> Result<()> {
        let db = self.db.clone();
        let a_type = addon_type.to_string();
        let id = addon_id.to_string();
        let enabled_int = if enabled { 1 } else { 0 };
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn.execute(
                "UPDATE addon_states SET is_enabled = ?1, updated_at = ?2 WHERE addon_type = ?3 AND addon_id = ?4",
                params![enabled_int, now, a_type, id],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!(
                    "Addon '{id}' of type '{a_type}' not found"
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn set_addon_api_key(
        &self,
        addon_type: AddonType,
        addon_id: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()> {
        let db = self.db.clone();
        let a_type = addon_type.to_string();
        let id = addon_id.to_string();
        let enc_key = encrypted_key.map(|s| s.to_string());
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn.execute(
                "UPDATE addon_states SET api_key_encrypted = ?1, updated_at = ?2 WHERE addon_type = ?3 AND addon_id = ?4",
                params![enc_key, now, a_type, id],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!(
                    "Addon '{id}' of type '{a_type}' not found"
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn list_catalog_sources(&self) -> Result<Vec<String>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare("SELECT url FROM catalog_sources ORDER BY added_at ASC")
                .map_err(|e| AppError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut urls = Vec::new();
            for r in rows {
                urls.push(r.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(urls)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn add_catalog_source(&self, url: &str) -> Result<()> {
        let db = self.db.clone();
        let url = url.to_string();
        let now = chrono::Utc::now().timestamp();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                "INSERT OR IGNORE INTO catalog_sources (url, added_at) VALUES (?1, ?2)",
                params![url, now],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn remove_catalog_source(&self, url: &str) -> Result<()> {
        let db = self.db.clone();
        let url = url.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute("DELETE FROM catalog_sources WHERE url = ?1", params![url])
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
