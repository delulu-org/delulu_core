use async_trait::async_trait;
use rusqlite::params;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{
    ContinueWatchingRecord, ContinueWatchingRepository, UpsertContinueWatchingDto,
};
use crate::error::{AppError, Result};

/// SQLite-backed ContinueWatching repository.
///
/// Writes are **synchronous and direct** (write-through): `upsert_progress` only
/// returns after the row is committed, so a successful response is a durability
/// guarantee. There is deliberately no in-memory write-behind buffer — the
/// producer coalesces ticks (trailing debounce + periodic force-send + immediate
/// flush on pause/seek/stop/completed) and this repository simply stores the result.
#[derive(Clone)]
pub struct SqliteContinueWatchingRepository {
    db: DbManager,
}

impl SqliteContinueWatchingRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }

    fn row_to_record(row: &rusqlite::Row) -> rusqlite::Result<ContinueWatchingRecord> {
        let tmdb_id_i64: i64 = row.get(2)?;
        Ok(ContinueWatchingRecord {
            id: row.get(0)?,
            profile_id: row.get(1)?,
            tmdb_id: tmdb_id_i64.max(0) as u32,
            media_type: row.get(3)?,
            season_number: row.get(4)?,
            episode_number: row.get(5)?,
            current_time_sec: row.get(6)?,
            duration_sec: row.get(7)?,
            progress_percentage: row.get(8)?,
            updated_at: row.get(9)?,
        })
    }
}

#[async_trait]
impl ContinueWatchingRepository for SqliteContinueWatchingRepository {
    async fn upsert_progress(
        &self,
        dto: UpsertContinueWatchingDto,
    ) -> Result<ContinueWatchingRecord> {
        let db = self.db.clone();
        let profile_id = dto.profile_id.ok_or_else(|| AppError::Validation("profile_id is required".to_string()))?;
        let now = chrono::Utc::now().timestamp();
        let s_val = dto.season_number.unwrap_or(-1);
        let e_val = dto.episode_number.unwrap_or(-1);
        let progress_percentage = dto.progress_percentage.unwrap_or_else(|| {
            if dto.duration_sec > 0.0 {
                (dto.current_time_sec / dto.duration_sec * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            }
        });

        let record = tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;

            let rec = conn.query_row(
                r#"
                INSERT INTO continue_watching (
                    profile_id, tmdb_id, media_type, season_number, episode_number,
                    current_time_sec, duration_sec, progress_percentage, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(profile_id, tmdb_id, media_type)
                DO UPDATE SET
                    season_number = excluded.season_number,
                    episode_number = excluded.episode_number,
                    current_time_sec = excluded.current_time_sec,
                    duration_sec = excluded.duration_sec,
                    progress_percentage = excluded.progress_percentage,
                    updated_at = excluded.updated_at
                RETURNING id, profile_id, tmdb_id, media_type, season_number, episode_number,
                          current_time_sec, duration_sec, progress_percentage, updated_at;
                "#,
                params![
                    profile_id,
                    dto.tmdb_id as i64,
                    dto.media_type,
                    s_val,
                    e_val,
                    dto.current_time_sec,
                    dto.duration_sec,
                    progress_percentage,
                    now,
                ],
                Self::row_to_record,
            )
            .map_err(|e| AppError::Database(format!("Failed to upsert continue_watching: {e}")))?;

            Ok::<ContinueWatchingRecord, AppError>(rec)
        })
        .await
        .map_err(|e| AppError::Internal(format!("Spawn blocking error: {e}")))??;

        Ok(record)
    }

    async fn get_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<Option<ContinueWatchingRecord>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();
        let s_val = season.unwrap_or(-1);
        let e_val = episode.unwrap_or(-1);

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, profile_id, tmdb_id, media_type, season_number, episode_number,
                           current_time_sec, duration_sec, progress_percentage, updated_at
                    FROM continue_watching
                    WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                      AND season_number = ?4 AND episode_number = ?5
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![uid, mtype, tmdb_id as i64, s_val, e_val])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let rec = Self::row_to_record(row).map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(rec))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Internal(format!("Spawn blocking error: {e}")))?
    }

    async fn list_continue_watching(
        &self,
        profile_id: &str,
        limit: u32,
    ) -> Result<Vec<ContinueWatchingRecord>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        let list = tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, profile_id, tmdb_id, media_type, season_number, episode_number,
                           current_time_sec, duration_sec, progress_percentage, updated_at
                    FROM continue_watching
                    WHERE profile_id = ?1 AND progress_percentage < 95.0
                    ORDER BY updated_at DESC
                    LIMIT ?2
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid, limit as i64], Self::row_to_record)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut list = Vec::new();
            for r in rows {
                let item = r.map_err(|e| AppError::Database(e.to_string()))?;
                list.push(item);
            }
            Ok::<Vec<ContinueWatchingRecord>, AppError>(list)
        })
        .await
        .map_err(|e| AppError::Internal(format!("Spawn blocking error: {e}")))??;

        Ok(list)
    }

    async fn delete_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        _season: Option<i32>,
        _episode: Option<i32>,
    ) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let count = conn
                .execute(
                    r#"
                    DELETE FROM continue_watching
                    WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                    "#,
                    params![uid, mtype, tmdb_id as i64],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(count > 0)
        })
        .await
        .map_err(|e| AppError::Internal(format!("Spawn blocking error: {e}")))?
    }
}
