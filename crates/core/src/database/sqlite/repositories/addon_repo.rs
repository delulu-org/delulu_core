use async_trait::async_trait;
use rusqlite::{params, types::Value as SqlValue};
use std::str::FromStr;

use crate::addons::types::compute_addon_uid;
use crate::addons::AddonType;
use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{AddonRepository, CatalogItemRecord, InstalledAddonRecord};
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
        let uid: String = row.get(0)?;
        let addon_id: String = row.get(1)?;
        let addon_type_str: String = row.get(2)?;
        let addon_type = AddonType::from_str(&addon_type_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?;

        let name: String = row.get(3)?;
        let version: String = row.get(4)?;
        let base_url: Option<String> = row.get(5)?;
        let installed_from_raw: String = row.get(6)?;
        let installed_from = if installed_from_raw.is_empty() {
            None
        } else {
            Some(installed_from_raw)
        };
        let manifest_json: String = row.get(7)?;
        let is_enabled_int: i32 = row.get(8)?;
        let is_installed_int: i32 = row.get(9)?;
        let binary_name: Option<String> = row.get(10)?;
        let expected_sha256: Option<String> = row.get(11)?;
        let has_meta_int: i32 = row.get(12)?;
        let has_direct_stream_int: i32 = row.get(13)?;
        let has_torrent_int: i32 = row.get(14)?;
        let has_subtitle_int: i32 = row.get(15)?;
        let caps_json: String = row.get(16)?;
        let capabilities: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
        let api_key_req_int: i32 = row.get(17)?;
        let api_key_page_url: Option<String> = row.get(18)?;
        let api_key_encrypted: Option<String> = row.get(19)?;
        let available_version: Option<String> = row.get(20)?;
        let last_update_check_at: i64 = row.get(21)?;
        let installed_at: i64 = row.get(22)?;
        let updated_at: i64 = row.get(23)?;

        Ok(InstalledAddonRecord {
            uid,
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
            available_version,
            last_update_check_at,
            installed_at,
            updated_at,
        })
    }

    fn row_to_catalog_item(row: &rusqlite::Row) -> rusqlite::Result<CatalogItemRecord> {
        let addon_type_str: String = row.get(3)?;
        let addon_type = AddonType::from_str(&addon_type_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok(CatalogItemRecord {
            catalog_url: row.get(0)?,
            uid: row.get(1)?,
            addon_id: row.get(2)?,
            addon_type,
            name: row.get(4)?,
            version: row.get(5)?,
            description: row.get(6)?,
            publisher: row.get(7)?,
            manifest_url: row.get(8)?,
            logo: row.get(9)?,
            sort_order: row.get(10)?,
        })
    }
}

const SELECT_FIELDS: &str = r#"
    uid, addon_id, addon_type, name, version, base_url, installed_from, manifest_json,
    is_enabled, is_installed, binary_name, expected_sha256,
    has_meta_capability, has_direct_stream_capability, has_torrent_capability,
    has_subtitle_capability, capabilities_json, api_key_required,
    api_key_page_url, api_key_encrypted, available_version, last_update_check_at,
    installed_at, updated_at
"#;

const SELECT_CATALOG_FIELDS: &str = r#"
    catalog_url, uid, addon_id, addon_type, name, version, description,
    publisher, manifest_url, logo, sort_order
"#;

#[async_trait]
impl AddonRepository for SqliteAddonRepository {
    async fn get_addon_by_uid(&self, uid: &str) -> Result<Option<InstalledAddonRecord>> {
        let db = self.db.clone();
        let uid = uid.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let query = format!("SELECT {} FROM addon_states WHERE uid = ?1", SELECT_FIELDS);
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut rows = stmt
                .query(params![uid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                Ok(Some(
                    Self::row_to_record(row).map_err(|e| AppError::Database(e.to_string()))?,
                ))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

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
                "SELECT {} FROM addon_states WHERE addon_type = ?1 AND addon_id = ?2 ORDER BY updated_at DESC LIMIT 1",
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

    async fn list_addons_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<InstalledAddonRecord>, usize)> {
        let db = self.db.clone();
        let a_type = addon_type.map(|t| t.to_string());
        let search = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut clauses: Vec<&str> = Vec::new();
            let mut filter_params: Vec<SqlValue> = Vec::new();

            if let Some(t) = a_type {
                clauses.push("addon_type = ?");
                filter_params.push(SqlValue::Text(t));
            }
            if let Some(pattern) = search {
                clauses.push("(LOWER(name) LIKE ? OR LOWER(addon_id) LIKE ? OR LOWER(manifest_json) LIKE ?)");
                filter_params.push(SqlValue::Text(pattern.clone()));
                filter_params.push(SqlValue::Text(pattern.clone()));
                filter_params.push(SqlValue::Text(pattern));
            }

            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", clauses.join(" AND "))
            };

            let count_sql = format!("SELECT COUNT(*) FROM addon_states {}", where_sql);
            let total: i64 = conn
                .query_row(
                    &count_sql,
                    rusqlite::params_from_iter(filter_params.iter()),
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut page_params = filter_params;
            page_params.push(SqlValue::Integer(limit as i64));
            page_params.push(SqlValue::Integer(offset as i64));

            let query = format!(
                "SELECT {} FROM addon_states {} ORDER BY updated_at DESC LIMIT ? OFFSET ?",
                SELECT_FIELDS, where_sql
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(page_params.iter()),
                    Self::row_to_record,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for item in rows {
                list.push(item.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok((list, total.max(0) as usize))
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn upsert_addon(&self, record: InstalledAddonRecord) -> Result<()> {
        let db = self.db.clone();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let uid = if record.uid.trim().is_empty() {
                compute_addon_uid(
                    record.addon_type,
                    &record.addon_id,
                    record.installed_from.as_deref(),
                )
            } else {
                record.uid.clone()
            };
            let installed_from = record.installed_from.unwrap_or_default();
            let type_str = record.addon_type.to_string();
            let enabled_int = if record.is_enabled { 1 } else { 0 };
            let installed_int = if record.is_installed { 1 } else { 0 };
            let meta_int = if record.has_meta_capability { 1 } else { 0 };
            let direct_stream_int = if record.has_direct_stream_capability { 1 } else { 0 };
            let torrent_int = if record.has_torrent_capability { 1 } else { 0 };
            let sub_int = if record.has_subtitle_capability { 1 } else { 0 };
            let caps_json =
                serde_json::to_string(&record.capabilities).unwrap_or_else(|_| "[]".to_string());
            let api_key_req_int = if record.api_key_required { 1 } else { 0 };

            conn.execute(
                r#"
                INSERT INTO addon_states (
                    uid, addon_id, addon_type, name, version, base_url, installed_from, manifest_json,
                    is_enabled, is_installed, binary_name, expected_sha256,
                    has_meta_capability, has_direct_stream_capability, has_torrent_capability,
                    has_subtitle_capability, capabilities_json, api_key_required,
                    api_key_page_url, api_key_encrypted, available_version, last_update_check_at,
                    installed_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
                ON CONFLICT(uid) DO UPDATE SET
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
                    available_version = excluded.available_version,
                    last_update_check_at = excluded.last_update_check_at,
                    updated_at = excluded.updated_at
                "#,
                params![
                    uid,
                    record.addon_id,
                    type_str,
                    record.name,
                    record.version,
                    record.base_url,
                    installed_from,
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
                    record.available_version,
                    record.last_update_check_at,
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

    async fn delete_addon_by_uid(&self, uid: &str) -> Result<()> {
        let db = self.db.clone();
        let uid = uid.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute("DELETE FROM addon_states WHERE uid = ?1", params![uid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!("Addon '{uid}' not found")));
            }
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

    async fn set_enabled_by_uid(&self, uid: &str, enabled: bool) -> Result<()> {
        let db = self.db.clone();
        let uid = uid.to_string();
        let enabled_int = if enabled { 1 } else { 0 };
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE addon_states SET is_enabled = ?1, updated_at = ?2 WHERE uid = ?3",
                    params![enabled_int, now, uid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!("Addon '{uid}' not found")));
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
            let rows = conn
                .execute(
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

    async fn set_addon_api_key_by_uid(
        &self,
        uid: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()> {
        let db = self.db.clone();
        let uid = uid.to_string();
        let enc_key = encrypted_key.map(|s| s.to_string());
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE addon_states SET api_key_encrypted = ?1, updated_at = ?2 WHERE uid = ?3",
                    params![enc_key, now, uid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::AddonNotFound(format!("Addon '{uid}' not found")));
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
            let rows = conn
                .execute(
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

    async fn set_addon_update_info_by_uid(
        &self,
        uid: &str,
        available_version: Option<&str>,
        checked_at: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let uid = uid.to_string();
        let ver = available_version.map(|s| s.to_string());

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                "UPDATE addon_states SET available_version = ?1, last_update_check_at = ?2 WHERE uid = ?3",
                params![ver, checked_at, uid],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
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

    async fn list_catalog_sources_with_sync(&self) -> Result<Vec<(String, i64)>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare("SELECT url, last_synced_at FROM catalog_sources ORDER BY added_at ASC")
                .map_err(|e| AppError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(out)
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
                "INSERT OR IGNORE INTO catalog_sources (url, added_at, last_synced_at) VALUES (?1, ?2, 0)",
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
            conn.execute("DELETE FROM catalog_items WHERE catalog_url = ?1", params![url])
                .map_err(|e| AppError::Database(e.to_string()))?;
            conn.execute("DELETE FROM catalog_sources WHERE url = ?1", params![url])
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn replace_catalog_items(
        &self,
        catalog_url: &str,
        items: &[CatalogItemRecord],
        synced_at: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let catalog_url = catalog_url.to_string();
        let items = items.to_vec();

        tokio::task::spawn_blocking(move || {
            let mut conn = db.get_conn()?;
            let tx = conn
                .transaction()
                .map_err(|e| AppError::Database(e.to_string()))?;

            tx.execute(
                "DELETE FROM catalog_items WHERE catalog_url = ?1",
                params![catalog_url],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            {
                let mut stmt = tx
                    .prepare(
                        "INSERT OR IGNORE INTO catalog_items (
                            catalog_url, uid, addon_id, addon_type, name, version,
                            description, publisher, manifest_url, logo, sort_order
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;

                for item in &items {
                    stmt.execute(params![
                        catalog_url,
                        item.uid,
                        item.addon_id,
                        item.addon_type.as_str(),
                        item.name,
                        item.version,
                        item.description,
                        item.publisher,
                        item.manifest_url,
                        item.logo,
                        item.sort_order,
                    ])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                }
            }

            tx.execute(
                "UPDATE catalog_sources SET last_synced_at = ?1 WHERE url = ?2",
                params![synced_at, catalog_url],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            tx.commit().map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn list_catalog_items_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
        include_local: bool,
    ) -> Result<(Vec<CatalogItemRecord>, usize)> {
        if addon_type == Some(AddonType::Stremio)
            || (!include_local && addon_type == Some(AddonType::Local))
        {
            return Ok((Vec::new(), 0));
        }

        let db = self.db.clone();
        let a_type = addon_type.map(|t| t.to_string());
        let search = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut clauses: Vec<&str> = vec!["addon_type != 'stremio'"];
            let mut filter_params: Vec<SqlValue> = Vec::new();

            if !include_local {
                clauses.push("addon_type != 'local'");
            }
            if let Some(t) = a_type {
                clauses.push("addon_type = ?");
                filter_params.push(SqlValue::Text(t));
            }
            if let Some(pattern) = search {
                clauses.push(
                    "(LOWER(name) LIKE ? OR LOWER(addon_id) LIKE ? OR LOWER(COALESCE(description, '')) LIKE ?)",
                );
                filter_params.push(SqlValue::Text(pattern.clone()));
                filter_params.push(SqlValue::Text(pattern.clone()));
                filter_params.push(SqlValue::Text(pattern));
            }

            let where_sql = format!("WHERE {}", clauses.join(" AND "));

            // Deduplicate across multiple catalog sources by UID while keeping catalog ordering.
            let count_sql = format!("SELECT COUNT(DISTINCT uid) FROM catalog_items {}", where_sql);
            let total: i64 = conn
                .query_row(
                    &count_sql,
                    rusqlite::params_from_iter(filter_params.iter()),
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut page_params = filter_params;
            page_params.push(SqlValue::Integer(limit as i64));
            page_params.push(SqlValue::Integer(offset as i64));

            let query = format!(
                "SELECT {} FROM catalog_items {} GROUP BY uid ORDER BY MIN(sort_order) ASC, LOWER(name) ASC LIMIT ? OFFSET ?",
                SELECT_CATALOG_FIELDS, where_sql
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(page_params.iter()),
                    Self::row_to_catalog_item,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for item in rows {
                list.push(item.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok((list, total.max(0) as usize))
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_catalog_item_by_uid(&self, uid: &str) -> Result<Option<CatalogItemRecord>> {
        let db = self.db.clone();
        let uid = uid.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let query = format!(
                "SELECT {} FROM catalog_items WHERE uid = ?1 LIMIT 1",
                SELECT_CATALOG_FIELDS
            );
            let mut stmt = conn
                .prepare(&query)
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut rows = stmt
                .query(params![uid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                Ok(Some(
                    Self::row_to_catalog_item(row).map_err(|e| AppError::Database(e.to_string()))?,
                ))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
