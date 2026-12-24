use async_trait::async_trait;
use chrono::Utc;
use rusqlite::params;
use std::collections::BTreeMap;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::MetaRepository;
use crate::error::{AppError, Result};

#[derive(Clone)]
pub struct SqliteMetaRepository {
    db: DbManager,
}

impl SqliteMetaRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }
}

#[async_trait]
impl MetaRepository for SqliteMetaRepository {
    async fn get_cached_trailers(
        &self,
        media_type: &str,
        tmdb_id: u32,
        season: Option<u32>,
    ) -> Result<Option<Vec<String>>> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let season_num = season.unwrap_or(0) as i64;
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT trailers_json, expires_at 
                    FROM media_trailers 
                    WHERE media_type = ?1 AND tmdb_id = ?2 AND season_number = ?3
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![mtype, tmdb_id as i64, season_num])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let expires_at: i64 = row.get(1).map_err(|e| AppError::Database(e.to_string()))?;
                if expires_at < now {
                    let _ = conn.execute(
                        "DELETE FROM media_trailers WHERE media_type = ?1 AND tmdb_id = ?2 AND season_number = ?3",
                        params![mtype, tmdb_id as i64, season_num],
                    );
                    return Ok(None);
                }
                let json_str: String = row.get(0).map_err(|e| AppError::Database(e.to_string()))?;
                let list: Vec<String> = serde_json::from_str(&json_str)
                    .map_err(|e| AppError::Database(format!("Corrupt trailers_json: {e}")))?;
                Ok(Some(list))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn save_trailers(
        &self,
        media_type: &str,
        tmdb_id: u32,
        season: Option<u32>,
        trailers: &[String],
        ttl_secs: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let season_num = season.unwrap_or(0) as i64;
        let json_str = serde_json::to_string(trailers)
            .map_err(|e| AppError::Database(format!("Failed to serialize trailers: {e}")))?;
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                r#"
                INSERT INTO media_trailers (
                    media_type, tmdb_id, season_number, trailers_json, updated_at, expires_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(media_type, tmdb_id, season_number) DO UPDATE SET
                    trailers_json = excluded.trailers_json,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                "#,
                params![mtype, tmdb_id as i64, season_num, json_str, now, expires_at],
            )
            .map_err(|e| AppError::Database(format!("Failed to save trailers: {e}")))?;

            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_cached_title_meta(
        &self,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<Option<(Option<String>, Option<f64>)>> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT imdb_id, overall_imdb_rating, expires_at 
                    FROM media_title_meta 
                    WHERE media_type = ?1 AND tmdb_id = ?2
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![mtype, tmdb_id as i64])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let expires_at: i64 = row.get(2).map_err(|e| AppError::Database(e.to_string()))?;
                if expires_at < now {
                    let _ = conn.execute(
                        "DELETE FROM media_title_meta WHERE media_type = ?1 AND tmdb_id = ?2",
                        params![mtype, tmdb_id as i64],
                    );
                    return Ok(None);
                }
                let imdb_id: Option<String> = row.get(0).map_err(|e| AppError::Database(e.to_string()))?;
                let rating: Option<f64> = row.get(1).map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some((imdb_id, rating)))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn save_title_meta(
        &self,
        media_type: &str,
        tmdb_id: u32,
        imdb_id: Option<&str>,
        overall_rating: Option<f64>,
        ttl_secs: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let imdb = imdb_id.map(|s| s.to_string());
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                r#"
                INSERT INTO media_title_meta (
                    media_type, tmdb_id, imdb_id, overall_imdb_rating, updated_at, expires_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(media_type, tmdb_id) DO UPDATE SET
                    imdb_id = COALESCE(excluded.imdb_id, media_title_meta.imdb_id),
                    overall_imdb_rating = COALESCE(excluded.overall_imdb_rating, media_title_meta.overall_imdb_rating),
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                "#,
                params![mtype, tmdb_id as i64, imdb, overall_rating, now, expires_at],
            )
            .map_err(|e| AppError::Database(format!("Failed to save title meta: {e}")))?;

            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_cached_episode_ratings(
        &self,
        tmdb_id: u32,
        season: u32,
    ) -> Result<Option<BTreeMap<u32, f64>>> {
        let db = self.db.clone();
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT episode_number, rating, expires_at 
                    FROM media_episode_ratings 
                    WHERE tmdb_id = ?1 AND season_number = ?2
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![tmdb_id as i64, season as i64])
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut map = BTreeMap::new();
            let mut has_expired = false;

            while let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let expires_at: i64 = row.get(2).map_err(|e| AppError::Database(e.to_string()))?;
                if expires_at < now {
                    has_expired = true;
                    break;
                }
                let ep_num: i64 = row.get(0).map_err(|e| AppError::Database(e.to_string()))?;
                let rating: f64 = row.get(1).map_err(|e| AppError::Database(e.to_string()))?;
                map.insert(ep_num as u32, rating);
            }

            if has_expired || map.is_empty() {
                if has_expired {
                    let _ = conn.execute(
                        "DELETE FROM media_episode_ratings WHERE tmdb_id = ?1 AND season_number = ?2",
                        params![tmdb_id as i64, season as i64],
                    );
                }
                Ok(None)
            } else {
                Ok(Some(map))
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn save_episode_ratings(
        &self,
        tmdb_id: u32,
        season: u32,
        ratings: &BTreeMap<u32, f64>,
        ttl_secs: i64,
    ) -> Result<()> {
        if ratings.is_empty() {
            return Ok(());
        }

        let db = self.db.clone();
        let ratings_vec: Vec<(u32, f64)> = ratings.iter().map(|(&e, &r)| (e, r)).collect();
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;

        tokio::task::spawn_blocking(move || {
            let mut conn = db.get_conn()?;
            let tx = conn.transaction().map_err(|e| AppError::Database(e.to_string()))?;

            {
                let mut stmt = tx
                    .prepare(
                        r#"
                        INSERT INTO media_episode_ratings (
                            tmdb_id, season_number, episode_number, rating, updated_at, expires_at
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                        ON CONFLICT(tmdb_id, season_number, episode_number) DO UPDATE SET
                            rating = excluded.rating,
                            updated_at = excluded.updated_at,
                            expires_at = excluded.expires_at
                        "#,
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;

                for (ep_num, rating) in ratings_vec {
                    stmt.execute(params![
                        tmdb_id as i64,
                        season as i64,
                        ep_num as i64,
                        rating,
                        now,
                        expires_at
                    ])
                    .map_err(|e| AppError::Database(format!("Failed to save episode rating: {e}")))?;
                }
            }

            tx.commit().map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}

