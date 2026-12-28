use async_trait::async_trait;
use chrono::Utc;
use rusqlite::params;
use std::collections::BTreeMap;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{MetaRepository, TitleMetaRecord};
use crate::error::{AppError, Result};
use dad_local_core::{PopcornmeterRating, PopcornmeterState, TomatometerRating, TomatometerState};

#[derive(Clone)]
pub struct SqliteMetaRepository {
    db: DbManager,
}

impl SqliteMetaRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }
}

fn tomatometer_state_to_str(state: TomatometerState) -> &'static str {
    match state {
        TomatometerState::Rotten => "rotten",
        TomatometerState::Fresh => "fresh",
        TomatometerState::CertifiedFresh => "certified_fresh",
    }
}

fn tomatometer_state_from_str(raw: &str) -> Option<TomatometerState> {
    match raw {
        "rotten" => Some(TomatometerState::Rotten),
        "fresh" => Some(TomatometerState::Fresh),
        "certified_fresh" => Some(TomatometerState::CertifiedFresh),
        _ => None,
    }
}

fn popcornmeter_state_to_str(state: PopcornmeterState) -> &'static str {
    match state {
        PopcornmeterState::Tipped => "tipped",
        PopcornmeterState::Full => "full",
        PopcornmeterState::VerifiedHot => "verified_hot",
    }
}

fn popcornmeter_state_from_str(raw: &str) -> Option<PopcornmeterState> {
    match raw {
        "tipped" => Some(PopcornmeterState::Tipped),
        "full" => Some(PopcornmeterState::Full),
        "verified_hot" => Some(PopcornmeterState::VerifiedHot),
        _ => None,
    }
}

#[async_trait]
impl MetaRepository for SqliteMetaRepository {
    async fn get_cached_title_meta(
        &self,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<Option<TitleMetaRecord>> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT imdb_id, overall_imdb_rating, tomatometer_score, tomatometer_state,
                           popcornmeter_score, popcornmeter_state, metacritic_score, expires_at
                    FROM media_title_meta
                    WHERE media_type = ?1 AND tmdb_id = ?2
                    "#,
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![mtype, tmdb_id as i64])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let expires_at: i64 = row.get(7).map_err(|e| AppError::Database(e.to_string()))?;
                if expires_at < now {
                    let _ = conn.execute(
                        "DELETE FROM media_title_meta WHERE media_type = ?1 AND tmdb_id = ?2",
                        params![mtype, tmdb_id as i64],
                    );
                    return Ok(None);
                }
                let imdb_id: Option<String> = row.get(0).map_err(|e| AppError::Database(e.to_string()))?;
                let overall_imdb_rating: Option<f64> = row.get(1).map_err(|e| AppError::Database(e.to_string()))?;
                let tm_score: Option<i64> = row.get(2).map_err(|e| AppError::Database(e.to_string()))?;
                let tm_state: Option<String> = row.get(3).map_err(|e| AppError::Database(e.to_string()))?;
                let pm_score: Option<i64> = row.get(4).map_err(|e| AppError::Database(e.to_string()))?;
                let pm_state: Option<String> = row.get(5).map_err(|e| AppError::Database(e.to_string()))?;
                let mc_score: Option<i64> = row.get(6).map_err(|e| AppError::Database(e.to_string()))?;

                let tomatometer = match (tm_score, tm_state.as_deref().and_then(tomatometer_state_from_str)) {
                    (Some(s), Some(state)) if (0..=100).contains(&s) => {
                        Some(TomatometerRating { score: s as u8, state })
                    }
                    _ => None,
                };
                let popcornmeter = match (pm_score, pm_state.as_deref().and_then(popcornmeter_state_from_str)) {
                    (Some(s), Some(state)) if (0..=100).contains(&s) => {
                        Some(PopcornmeterRating { score: s as u8, state })
                    }
                    _ => None,
                };
                let metacritic_score = mc_score.filter(|s| (0..=100).contains(s)).map(|s| s as u8);

                Ok(Some(TitleMetaRecord {
                    imdb_id,
                    overall_imdb_rating,
                    tomatometer,
                    popcornmeter,
                    metacritic_score,
                }))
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
        meta: &TitleMetaRecord,
        ttl_secs: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let mtype = media_type.to_string();
        let imdb = meta.imdb_id.clone();
        let overall_rating = meta.overall_imdb_rating;
        let tm_score = meta.tomatometer.map(|t| t.score as i64);
        let tm_state = meta.tomatometer.map(|t| tomatometer_state_to_str(t.state).to_string());
        let pm_score = meta.popcornmeter.map(|p| p.score as i64);
        let pm_state = meta.popcornmeter.map(|p| popcornmeter_state_to_str(p.state).to_string());
        let mc_score = meta.metacritic_score.map(|s| s as i64);
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                r#"
                INSERT INTO media_title_meta (
                    media_type, tmdb_id, imdb_id, overall_imdb_rating,
                    tomatometer_score, tomatometer_state, popcornmeter_score, popcornmeter_state,
                    metacritic_score, updated_at, expires_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(media_type, tmdb_id) DO UPDATE SET
                    imdb_id = COALESCE(excluded.imdb_id, media_title_meta.imdb_id),
                    overall_imdb_rating = COALESCE(excluded.overall_imdb_rating, media_title_meta.overall_imdb_rating),
                    tomatometer_score = COALESCE(excluded.tomatometer_score, media_title_meta.tomatometer_score),
                    tomatometer_state = COALESCE(excluded.tomatometer_state, media_title_meta.tomatometer_state),
                    popcornmeter_score = COALESCE(excluded.popcornmeter_score, media_title_meta.popcornmeter_score),
                    popcornmeter_state = COALESCE(excluded.popcornmeter_state, media_title_meta.popcornmeter_state),
                    metacritic_score = COALESCE(excluded.metacritic_score, media_title_meta.metacritic_score),
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                "#,
                params![
                    mtype,
                    tmdb_id as i64,
                    imdb,
                    overall_rating,
                    tm_score,
                    tm_state,
                    pm_score,
                    pm_state,
                    mc_score,
                    now,
                    expires_at
                ],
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

