use async_trait::async_trait;
use rusqlite::params;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{
    MarkWatchedDto, WatchedItem, WatchedItemKey, WatchedMetaStatus, WatchedRepository,
};
use crate::error::{AppError, Result};

#[derive(Clone)]
pub struct SqliteWatchedRepository {
    db: DbManager,
}

impl SqliteWatchedRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }
}

#[async_trait]
impl WatchedRepository for SqliteWatchedRepository {
    async fn record_watched(&self, dto: MarkWatchedDto) -> Result<WatchedItem> {
        let db = self.db.clone();
        let profile_id = dto.profile_id.ok_or_else(|| AppError::Validation("profile_id is required".to_string()))?;
        let now = chrono::Utc::now().timestamp();
        let season_val = dto.season_number.unwrap_or(-1);
        let episode_val = dto.episode_number.unwrap_or(-1);
        let completed_int = if dto.completed { 1 } else { 0 };

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;

            let id: i64 = conn.query_row(
                r#"
                INSERT INTO watch_history (
                    profile_id, tmdb_id, media_type, season_number, episode_number,
                    completed, up_next_dismissed, watched_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)
                ON CONFLICT(profile_id, tmdb_id, media_type, COALESCE(season_number, -1), COALESCE(episode_number, -1))
                DO UPDATE SET
                    completed = ?6,
                    up_next_dismissed = 0,
                    watched_at = ?7
                RETURNING id;
                "#,
                params![
                    profile_id,
                    dto.tmdb_id as i64,
                    dto.media_type,
                    season_val,
                    episode_val,
                    completed_int,
                    now
                ],
                |row| row.get(0),
            )
            .map_err(|e| AppError::Database(format!("Failed to record watch history: {e}")))?;

            Ok(WatchedItem {
                id,
                profile_id,
                tmdb_id: dto.tmdb_id,
                media_type: dto.media_type,
                season_number: if season_val >= 0 {
                    Some(season_val)
                } else {
                    None
                },
                episode_number: if episode_val >= 0 {
                    Some(episode_val)
                } else {
                    None
                },
                completed: dto.completed,
                up_next_dismissed: false,
                watched_at: now,
            })
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn is_watched(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;

            if mtype == "movie" {
                let mut stmt = conn
                    .prepare(
                        r#"
                        SELECT 1 FROM watch_history
                        WHERE profile_id = ?1 AND media_type = 'movie' AND tmdb_id = ?2 AND completed = 1
                        LIMIT 1
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let exists = stmt
                    .exists(params![uid, tmdb_id as i64])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(exists)
            } else if let (Some(s), Some(e)) = (season, episode) {
                let mut stmt = conn
                    .prepare(
                        r#"
                        SELECT 1 FROM watch_history
                        WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2
                          AND COALESCE(season_number, -1) = ?3 AND COALESCE(episode_number, -1) = ?4 AND completed = 1
                        LIMIT 1
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let exists = stmt
                    .exists(params![uid, tmdb_id as i64, s, e])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(exists)
            } else if let Some(s) = season {
                let mut stmt = conn
                    .prepare(
                        r#"
                        SELECT 1 FROM watch_history
                        WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2
                          AND season_number = ?3 AND completed = 1
                        LIMIT 1
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let exists = stmt
                    .exists(params![uid, tmdb_id as i64, s])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(exists)
            } else {
                let mut stmt = conn
                    .prepare(
                        r#"
                        SELECT 1 FROM watch_history
                        WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2 AND completed = 1
                        LIMIT 1
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let exists = stmt
                    .exists(params![uid, tmdb_id as i64])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(exists)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_history(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WatchedItem>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, profile_id, tmdb_id, media_type, season_number, episode_number,
                           completed, COALESCE(up_next_dismissed, 0), watched_at
                    FROM watch_history
                    WHERE profile_id = ?1
                    ORDER BY watched_at DESC
                    LIMIT ?2 OFFSET ?3
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid, limit, offset], |row| {
                    let tmdb_i64: i64 = row.get(2)?;
                    let s_raw: Option<i32> = row.get(4)?;
                    let e_raw: Option<i32> = row.get(5)?;
                    let comp_raw: i32 = row.get(6)?;
                    let dismissed_raw: i32 = row.get(7)?;

                    Ok(WatchedItem {
                        id: row.get(0)?,
                        profile_id: row.get(1)?,
                        tmdb_id: tmdb_i64.max(0) as u32,
                        media_type: row.get(3)?,
                        season_number: s_raw.filter(|&s| s >= 0),
                        episode_number: e_raw.filter(|&e| e >= 0),
                        completed: comp_raw != 0,
                        up_next_dismissed: dismissed_raw != 0,
                        watched_at: row.get(8)?,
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

    async fn remove_watched_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = if let (Some(s), Some(e)) = (season, episode) {
                conn.execute(
                    r#"
                    DELETE FROM watch_history
                    WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                      AND season_number = ?4 AND episode_number = ?5
                    "#,
                    params![uid, mtype, tmdb_id as i64, s, e],
                )
                .map_err(|e| AppError::Database(format!("Failed to delete watched record: {e}")))?
            } else {
                conn.execute(
                    r#"
                    DELETE FROM watch_history
                    WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                    "#,
                    params![uid, mtype, tmdb_id as i64],
                )
                .map_err(|e| AppError::Database(format!("Failed to delete watched record: {e}")))?
            };

            Ok(rows > 0)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn remove_by_id(&self, profile_id: &str, id: i64) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "DELETE FROM watch_history WHERE id = ?1 AND profile_id = ?2",
                    params![id, uid],
                )
                .map_err(|e| {
                    AppError::Database(format!("Failed to delete watched record by ID: {e}"))
                })?;

            Ok(rows > 0)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn batch_mutate(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        action: &str,
        items: &[WatchedItemKey],
    ) -> Result<usize> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();
        let act = action.to_string();
        let items_vec = items.to_vec();
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let mut conn = db.get_conn()?;
            let tx = conn.transaction().map_err(|e| AppError::Database(e.to_string()))?;
            let mut count = 0;

            if act == "mark" {
                let mut stmt = tx
                    .prepare(
                        r#"
                        INSERT INTO watch_history (
                            profile_id, tmdb_id, media_type, season_number, episode_number,
                            completed, up_next_dismissed, watched_at
                        ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, ?6)
                        ON CONFLICT(profile_id, tmdb_id, media_type, COALESCE(season_number, -1), COALESCE(episode_number, -1))
                        DO UPDATE SET completed = 1, up_next_dismissed = 0, watched_at = ?6
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;

                let mut cw_del_stmt = tx
                    .prepare(
                        r#"
                        DELETE FROM continue_watching
                        WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                          AND (
                              (?4 = -1 AND ?5 = -1)
                              OR (?4 > 0 AND ?5 = -1 AND season_number = ?4)
                              OR (season_number = ?4 AND episode_number = ?5)
                          )
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;

                for item in &items_vec {
                    stmt.execute(params![uid, tmdb_id as i64, mtype, item.season, item.episode, now])
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    cw_del_stmt
                        .execute(params![uid, mtype, tmdb_id as i64, item.season, item.episode])
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    count += 1;
                }
            } else if act == "unmark" {
                let mut stmt = tx
                    .prepare(
                        r#"
                        DELETE FROM watch_history
                        WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3
                          AND COALESCE(season_number, -1) = ?4 AND COALESCE(episode_number, -1) = ?5
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;

                for item in &items_vec {
                    stmt.execute(params![uid, mtype, tmdb_id as i64, item.season, item.episode])
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    count += 1;
                }
            }

            tx.commit().map_err(|e| AppError::Database(e.to_string()))?;
            Ok(count)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_meta_status_watched(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<WatchedMetaStatus> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;

            if mtype == "movie" {
                let mut stmt = conn
                    .prepare(
                        "SELECT 1 FROM watch_history WHERE profile_id = ?1 AND media_type = 'movie' AND tmdb_id = ?2 AND completed = 1 LIMIT 1",
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let exists = stmt
                    .exists(params![uid, tmdb_id as i64])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                return Ok(WatchedMetaStatus {
                    title_watched: exists,
                    seasons: Vec::new(),
                    episodes: std::collections::HashMap::new(),
                });
            }

            // TV show: check title-level (-1, -1)
            let mut title_stmt = conn
                .prepare(
                    "SELECT 1 FROM watch_history WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2 AND COALESCE(season_number, -1) = -1 AND COALESCE(episode_number, -1) = -1 AND completed = 1 LIMIT 1",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let title_watched = title_stmt
                .exists(params![uid, tmdb_id as i64])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // Watched seasons (season > 0, episode = -1)
            let mut season_stmt = conn
                .prepare(
                    "SELECT season_number FROM watch_history WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2 AND season_number > 0 AND COALESCE(episode_number, -1) = -1 AND completed = 1 ORDER BY season_number ASC",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let s_rows = season_stmt
                .query_map(params![uid, tmdb_id as i64], |row| row.get(0))
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut seasons = Vec::new();
            for s in s_rows {
                seasons.push(s.map_err(|e| AppError::Database(e.to_string()))?);
            }

            // Watched episodes (season > 0, episode > 0)
            let mut ep_stmt = conn
                .prepare(
                    "SELECT season_number, episode_number FROM watch_history WHERE profile_id = ?1 AND media_type = 'tv' AND tmdb_id = ?2 AND season_number > 0 AND episode_number > 0 AND completed = 1 ORDER BY season_number ASC, episode_number ASC",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let ep_rows = ep_stmt
                .query_map(params![uid, tmdb_id as i64], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut episodes: std::collections::HashMap<i32, Vec<i32>> = std::collections::HashMap::new();
            for ep in ep_rows {
                let (s, e): (i32, i32) = ep.map_err(|err| AppError::Database(err.to_string()))?;
                episodes.entry(s).or_default().push(e);
            }

            Ok(WatchedMetaStatus {
                title_watched,
                seasons,
                episodes,
            })
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn dismiss_up_next(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool> {
        let db = self.db.clone();
        let uid = profile_id.to_string();
        let mtype = media_type.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE watch_history SET up_next_dismissed = 1 WHERE profile_id = ?1 AND media_type = ?2 AND tmdb_id = ?3",
                    params![uid, mtype, tmdb_id as i64],
                )
                .map_err(|e| AppError::Database(format!("Failed to dismiss up next: {e}")))?;
            Ok(rows > 0)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_title_watched(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WatchedItem>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, profile_id, tmdb_id, media_type, season_number, episode_number,
                           completed, COALESCE(up_next_dismissed, 0), watched_at
                    FROM watch_history
                    WHERE profile_id = ?1
                      AND completed = 1
                      AND COALESCE(season_number, -1) = -1
                      AND COALESCE(episode_number, -1) = -1
                    ORDER BY watched_at DESC
                    LIMIT ?2 OFFSET ?3
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid, limit, offset], |row| {
                    let tmdb_i64: i64 = row.get(2)?;
                    let comp_raw: i32 = row.get(6)?;
                    let dismissed_raw: i32 = row.get(7)?;
                    Ok(WatchedItem {
                        id: row.get(0)?,
                        profile_id: row.get(1)?,
                        tmdb_id: tmdb_i64.max(0) as u32,
                        media_type: row.get(3)?,
                        season_number: None,
                        episode_number: None,
                        completed: comp_raw != 0,
                        up_next_dismissed: dismissed_raw != 0,
                        watched_at: row.get(8)?,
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

    async fn get_watched_title_ids(&self, profile_id: &str) -> Result<Vec<String>> {
        let db = self.db.clone();
        let uid = profile_id.to_string();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT media_type, tmdb_id
                    FROM watch_history
                    WHERE profile_id = ?1
                      AND completed = 1
                      AND COALESCE(season_number, -1) = -1
                      AND COALESCE(episode_number, -1) = -1
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let rows = stmt
                .query_map(params![uid], |row| {
                    let m: String = row.get(0)?;
                    let id: i64 = row.get(1)?;
                    Ok(format!("{}:{}", m, id))
                })
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut ids = Vec::new();
            for r in rows {
                ids.push(r.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(ids)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
