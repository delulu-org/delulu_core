use async_trait::async_trait;
use rusqlite::params;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{AddWatchlistItemDto, WatchlistItem, WatchlistRepository};
use crate::error::{AppError, Result};

#[derive(Clone)]
pub struct SqliteWatchlistRepository {
    db: DbManager,
}

impl SqliteWatchlistRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }
}

#[async_trait]
impl WatchlistRepository for SqliteWatchlistRepository {
    async fn add_item(&self, dto: AddWatchlistItemDto) -> Result<WatchlistItem> {
        let db = self.db.clone();
        let profile_id = dto.profile_id.ok_or_else(|| AppError::Validation("profile_id is required".to_string()))?;
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;

            let id: i64 = conn
                .query_row(
                    r#"
                INSERT INTO watchlist (
                    profile_id, tmdb_id, media_type, added_at
                ) VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(profile_id, tmdb_id, media_type)
                DO UPDATE SET
                    added_at = ?4
                RETURNING id;
                "#,
                    params![
                        profile_id,
                        dto.tmdb_id as i64,
                        dto.media_type,
                        now
                    ],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(format!("Failed to insert into watchlist: {e}")))?;

            Ok(WatchlistItem {
                id,
                profile_id,
                tmdb_id: dto.tmdb_id,
                media_type: dto.media_type,
                added_at: now,
            })
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn remove_item(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "DELETE FROM watchlist WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3",
                    params![uid, mtype, tmdb_id as i64],
                )
                .map_err(|e| AppError::Database(format!("Failed to delete from watchlist: {e}")))?;

            Ok(rows > 0)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn is_in_watchlist(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT 1 FROM watchlist WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3 LIMIT 1",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let exists = stmt
                .exists(params![uid, mtype, tmdb_id as i64])
                .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(exists)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_watchlist(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WatchlistItem>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, profile_id, tmdb_id, media_type, added_at
                    FROM watchlist
                    WHERE profile_id = ?1
                    ORDER BY added_at DESC
                    LIMIT ?2 OFFSET ?3
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid, limit, offset], |row| {
                    let tmdb_i64: i64 = row.get(2)?;
                    Ok(WatchlistItem {
                        id: row.get(0)?,
                        profile_id: row.get(1)?,
                        tmdb_id: tmdb_i64.max(0) as u32,
                        media_type: row.get(3)?,
                        added_at: row.get(4)?,
                    })
                })
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for r in rows {
                list.push(r.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(list)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_all_ids(&self, profile_id: &str) -> Result<Vec<String>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare("SELECT media_type, tmdb_id FROM watchlist WHERE profile_id = ?1")
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid], |row| {
                    let m: String = row.get(0)?;
                    let id: i64 = row.get(1)?;
                    Ok(format!("{}:{}", m, id))
                })
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for r in rows {
                list.push(r.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(list)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
