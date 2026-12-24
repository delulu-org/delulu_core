use chrono::Utc;
use dad_local_core::MediaType;
use rusqlite::params;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::database::sqlite::connection::DbManager;
use crate::error::{AppError, Result};

pub const DEFAULT_CACHE_TTL_SECS: i64 = 24 * 3600; // 24 Hours
pub const STREAM_RESPONSE_CACHE_TTL_SECS: i64 = 20 * 60; // 20 Minutes flat cache for aggregated stream search results
pub const SUBTITLES_CACHE_TTL_SECS: i64 = 20 * 60; // 20 Minutes for subtitles

#[derive(Clone)]
pub struct MediaCacheManager {
    db: DbManager,
}

impl MediaCacheManager {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }

    /// Retrieve a cached response if present and unexpired.
    pub async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        cache_key: &str,
    ) -> Result<Option<T>> {
        let db = self.db.clone();
        let key = cache_key.to_string();
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare("SELECT response_json, expires_at FROM media_response_cache WHERE cache_key = ?1")
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query(params![key])
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let expires_at: i64 = row.get(1).map_err(|e| AppError::Database(e.to_string()))?;
                if expires_at < now {
                    // Stale/expired entry: delete opportunistically and let caller refresh
                    let _ = conn.execute(
                        "DELETE FROM media_response_cache WHERE cache_key = ?1",
                        params![key],
                    );
                    return Ok(None);
                }
                let json_str: String = row.get(0).map_err(|e| AppError::Database(e.to_string()))?;
                let data: T = serde_json::from_str(&json_str)?;
                Ok(Some(data))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    /// Store a response in the 24-hour cache.
    pub async fn set<T: Serialize>(
        &self,
        cache_key: &str,
        capability: &str,
        data: &T,
        ttl_secs: i64,
    ) -> Result<()> {
        let db = self.db.clone();
        let key = cache_key.to_string();
        let cap = capability.to_string();
        let json_str = serde_json::to_string(data)?;
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            conn.execute(
                r#"
                INSERT INTO media_response_cache (cache_key, capability, response_json, created_at, expires_at)
                VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                "#,
                params![key, cap, json_str, now, expires_at],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    /// Remove expired entries across the cache.
    pub async fn cleanup_expired(&self) -> Result<usize> {
        let db = self.db.clone();
        let now = Utc::now().timestamp();

        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "DELETE FROM media_response_cache WHERE expires_at < ?1",
                    params![now],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    /// Purge all cached entries for a specific capability (e.g. "meta", "streams", "subtitles").
    pub async fn purge_capability(&self, capability: &str) -> Result<usize> {
        let db = self.db.clone();
        let cap = capability.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "DELETE FROM media_response_cache WHERE capability = ?1",
                    params![cap],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    /// Purge all cached media responses across all capabilities.
    pub async fn purge_all(&self) -> Result<usize> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let conn = db.get_conn()?;
            let rows = conn
                .execute("DELETE FROM media_response_cache", [])
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    // ── Canonical Cache Key Helpers ──────────────────────────────────────────

    pub fn streams_key(
        media_type: MediaType,
        tmdb_id: u32,
        s: Option<u32>,
        e: Option<u32>,
    ) -> String {
        format!(
            "streams:{}:{}:{}:{}",
            Self::media_type_str(media_type),
            tmdb_id,
            s.unwrap_or(0),
            e.unwrap_or(0)
        )
    }

    pub fn subtitles_key(
        media_type: MediaType,
        tmdb_id: u32,
        s: Option<u32>,
        e: Option<u32>,
    ) -> String {
        format!(
            "subtitles:{}:{}:{}:{}",
            Self::media_type_str(media_type),
            tmdb_id,
            s.unwrap_or(0),
            e.unwrap_or(0)
        )
    }

    /// The stream-declared half of the subtitle list.
    ///
    /// It is written by `/streams` and read by `/subtitles`, with its own TTL,
    /// so a subtitle query never has to guess when the stream shelf was last
    /// built and a subtitle-addon refresh can never erase these links.
    pub fn stream_subtitles_key(
        media_type: MediaType,
        tmdb_id: u32,
        s: Option<u32>,
        e: Option<u32>,
    ) -> String {
        format!(
            "stream_subtitles:{}:{}:{}:{}",
            Self::media_type_str(media_type),
            tmdb_id,
            s.unwrap_or(0),
            e.unwrap_or(0)
        )
    }

    fn media_type_str(media_type: MediaType) -> &'static str {
        match media_type {
            MediaType::Movie => "movie",
            MediaType::Tv => "tv",
        }
    }
}
