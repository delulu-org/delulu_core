use std::sync::Arc;
use async_trait::async_trait;
use rusqlite::params;
use uuid::Uuid;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{
    CreateProfileDto, Profile, ProfilePreferences, ProfileRepository, UpdateProfileDto,
};
use crate::error::{AppError, Result};
use crate::security::ApiKeyVault;

const MAX_PROFILES: usize = 5;

#[derive(Clone)]
pub struct SqliteProfileRepository {
    db: DbManager,
    vault: Arc<ApiKeyVault>,
}

impl SqliteProfileRepository {
    pub fn new(db: DbManager, vault: Arc<ApiKeyVault>) -> Self {
        Self { db, vault }
    }

    fn row_to_profile(row: &rusqlite::Row) -> rusqlite::Result<Profile> {
        let is_root_raw: i32 = row.get(5)?;
        let name: String = row.get(2)?;
        let seed_opt: Option<String> = row.get(3)?;
        let avatar_seed = seed_opt
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| name.clone());

        Ok(Profile {
            id:                   row.get(0)?,
            owner_id:             row.get(1)?,
            name,
            avatar_seed,
            pin_hash:             row.get(4)?,
            is_root:              is_root_raw == 1,
            preferred_audio_lang: row.get(6)?,
            preferred_sub_lang:   row.get(7)?,
            created_at:           row.get(8)?,
            failed_pin_attempts:  row.get(9).unwrap_or(0),
            pin_locked_until:     row.get(10).unwrap_or(0),
        })
    }

    fn row_to_preferences(row: &rusqlite::Row) -> rusqlite::Result<ProfilePreferences> {
        let auto_sub_raw: i32 = row.get(2).unwrap_or(0);
        let show_discord_raw: i32 = row.get(6).unwrap_or(1);
        let auto_play_raw: i32 = row.get(9).unwrap_or(1);
        let dead_guard_raw: i32 = row.get(11).unwrap_or(1);
        let min_seeders: u32 = row.get(12).unwrap_or(5);
        let autoplay_next_raw: i32 = row.get(13).unwrap_or(1);
        let prefetch_raw: i32 = row.get(14).unwrap_or(1);
        let toast_raw: i32 = row.get(15).unwrap_or(1);

        Ok(ProfilePreferences {
            preferred_audio_lang: row.get(0).unwrap_or_else(|_| "original".to_string()),
            preferred_sub_lang: row.get(1).unwrap_or_else(|_| "eng".to_string()),
            auto_load_subtitles: auto_sub_raw == 1,
            sub_size: row.get(3).unwrap_or_else(|_| "100%".to_string()),
            sub_color: row.get(4).unwrap_or_else(|_| "#ffffff".to_string()),
            sub_outline_color: row.get(5).unwrap_or_else(|_| "transparent".to_string()),
            show_discord_activity: show_discord_raw == 1,
            preferred_resolution: row.get(7).unwrap_or_else(|_| "1080p".to_string()),
            preferred_stream_type: row.get(8).unwrap_or_else(|_| "auto".to_string()),
            auto_play_source: auto_play_raw == 1,
            resolution_fallback_mode: row.get(10).unwrap_or_else(|_| "lower".to_string()),
            dead_torrent_guard: dead_guard_raw == 1,
            torrent_min_seeders: min_seeders,
            autoplay_next_episode: autoplay_next_raw == 1,
            prefetch_next_episode: prefetch_raw == 1,
            next_episode_toast: toast_raw == 1,
        })
    }
}

#[async_trait]
impl ProfileRepository for SqliteProfileRepository {
    async fn list_profiles(&self, owner_id: &str) -> Result<Vec<Profile>> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<Vec<Profile>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, owner_id, name, avatar_seed, pin_hash, is_root, preferred_audio_lang, preferred_sub_lang, created_at, failed_pin_attempts, pin_locked_until
                     FROM profiles
                     WHERE owner_id = ?1
                     ORDER BY created_at ASC",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let rows = stmt
                .query_map(params![oid], Self::row_to_profile)
                .map_err(|e| AppError::Database(e.to_string()))?;
            let profiles: rusqlite::Result<Vec<Profile>> = rows.collect();
            profiles.map_err(|e| AppError::Database(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_profile(&self, owner_id: &str, profile_id: &str) -> Result<Option<Profile>> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<Option<Profile>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, owner_id, name, avatar_seed, pin_hash, is_root, preferred_audio_lang, preferred_sub_lang, created_at, failed_pin_attempts, pin_locked_until
                     FROM profiles
                     WHERE owner_id = ?1 AND id = ?2",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut rows = stmt
                .query(params![oid, pid])
                .map_err(|e| AppError::Database(e.to_string()))?;
            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let p = Self::row_to_profile(row).map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(p))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn count_profiles(&self, owner_id: &str) -> Result<usize> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let conn = db.get_conn()?;
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM profiles WHERE owner_id = ?1",
                    params![oid],
                    |r| r.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(count as usize)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn create_profile(&self, owner_id: &str, dto: CreateProfileDto) -> Result<Profile> {
        let id = Uuid::new_v4().to_string();
        let oid = owner_id.to_string();
        let db = self.db.clone();
        let now = chrono::Utc::now().timestamp();

        let pin_hash = if let Some(ref pin) = dto.pin {
            let trimmed = pin.trim().to_string();
            if !trimmed.is_empty() {
                let vault = self.vault.clone();
                let hash = tokio::task::spawn_blocking(move || vault.hash_pin(&trimmed))
                    .await
                    .map_err(|e| AppError::Database(format!("Join error: {e}")))??;
                Some(hash)
            } else {
                None
            }
        } else {
            None
        };

        let avatar_seed = match dto.avatar_seed {
            Some(ref s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => dto.name.trim().to_string(),
        };

        let id_c = id.clone();
        let name_c = dto.name.trim().to_string();
        let seed_c = avatar_seed.clone();
        let pin_hash_c = pin_hash.clone();

        let is_root = tokio::task::spawn_blocking(move || -> Result<bool> {
            let mut conn = db.get_conn()?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| AppError::Database(e.to_string()))?;

            let account_exists: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM accounts WHERE id = ?1",
                    params![&oid],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if account_exists == 0 {
                return Err(AppError::Conflict(
                    "No account exists yet. Create an account before adding profiles.".to_string(),
                ));
            }

            let count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM profiles WHERE owner_id = ?1",
                    params![&oid],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if count as usize >= MAX_PROFILES {
                return Err(AppError::Validation(format!(
                    "Maximum of {MAX_PROFILES} profiles allowed per account"
                )));
            }

            let is_root = count == 0;
            let is_root_raw = if is_root { 1 } else { 0 };
            tx.execute(
                "INSERT INTO profiles (id, owner_id, name, avatar_seed, pin_hash, is_root, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![id_c, oid, name_c, seed_c, pin_hash_c, is_root_raw, now],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            tx.commit().map_err(|e| AppError::Database(e.to_string()))?;
            Ok(is_root)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        Ok(Profile {
            id,
            owner_id: owner_id.to_string(),
            name: dto.name.trim().to_string(),
            avatar_seed,
            pin_hash,
            is_root,
            preferred_audio_lang: Some("original".to_string()),
            preferred_sub_lang: Some("eng".to_string()),
            created_at: now,
            failed_pin_attempts: 0,
            pin_locked_until: 0,
        })
    }

    async fn ensure_root_profile(&self, owner_id: &str, display_name: &str) -> Result<Profile> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();

        // Check if root already exists
        let existing: Option<Profile> = {
            let db2  = db.clone();
            let oid2 = oid.clone();
            tokio::task::spawn_blocking(move || -> Result<Option<Profile>> {
                let conn = db2.get_conn()?;
                let mut stmt = conn
                    .prepare(
                        "SELECT id, owner_id, name, avatar_seed, pin_hash, is_root, preferred_audio_lang, preferred_sub_lang, created_at, failed_pin_attempts, pin_locked_until
                         FROM profiles WHERE owner_id = ?1 AND is_root = 1 LIMIT 1",
                    )
                    .map_err(|e| AppError::Database(e.to_string()))?;
                let mut rows = stmt
                    .query(params![oid2])
                    .map_err(|e| AppError::Database(e.to_string()))?;
                if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                    let p = Self::row_to_profile(row)
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    Ok(Some(p))
                } else {
                    Ok(None)
                }
            })
            .await
            .map_err(|e| AppError::Database(format!("Join error: {e}")))??
        };

        if let Some(p) = existing {
            return Ok(p);
        }

        // Create root profile
        let id   = Uuid::new_v4().to_string();
        let now  = chrono::Utc::now().timestamp();
        let name = display_name.trim().to_string();
        let seed = name.clone();

        let id_c   = id.clone();
        let oid_c  = oid.clone();
        let name_c = name.clone();
        let seed_c = seed.clone();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;

            // Same precondition as `create_profile`: setup may create the root
            // profile, but never the account. An account comes from the account
            // endpoint and nowhere else.
            let account_exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM accounts WHERE id = ?1",
                    params![&oid_c],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if account_exists == 0 {
                return Err(AppError::Conflict(
                    "No account exists yet. Create an account before setting up a profile."
                        .to_string(),
                ));
            }

            conn.execute(
                "INSERT OR IGNORE INTO profiles (id, owner_id, name, avatar_seed, pin_hash, is_root, created_at)
                 VALUES (?1, ?2, ?3, ?4, NULL, 1, ?5)",
                params![id_c, oid_c, name_c, seed_c, now],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        Ok(Profile {
            id,
            owner_id: oid,
            name,
            avatar_seed: seed,
            pin_hash: None,
            is_root: true,
            preferred_audio_lang: Some("original".to_string()),
            preferred_sub_lang: Some("eng".to_string()),
            created_at: now,
            failed_pin_attempts: 0,
            pin_locked_until: 0,
        })
    }

    async fn delete_profile(&self, owner_id: &str, profile_id: &str) -> Result<()> {
        let profile = self
            .get_profile(owner_id, profile_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Profile not found".to_string()))?;

        if profile.is_root {
            return Err(AppError::Validation("Root profile cannot be deleted".to_string()));
        }

        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut conn = db.get_conn()?;
            let tx = conn
                .transaction()
                .map_err(|e| AppError::Database(format!("Failed to start transaction: {e}")))?;

            // 1. Cascade delete watchlist items
            tx.execute("DELETE FROM watchlist WHERE profile_id = ?1", params![pid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // 2. Cascade delete favorites
            tx.execute("DELETE FROM favorites WHERE profile_id = ?1", params![pid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // 3. Cascade delete continue watching items
            tx.execute("DELETE FROM continue_watching WHERE profile_id = ?1", params![pid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // 4. Cascade delete watch history
            tx.execute("DELETE FROM watch_history WHERE profile_id = ?1", params![pid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // 5. Cascade delete persisted profile sessions
            tx.execute("DELETE FROM profile_sessions WHERE profile_id = ?1", params![pid])
                .map_err(|e| AppError::Database(e.to_string()))?;

            // 6. Delete profile itself
            let rows = tx.execute(
                "DELETE FROM profiles WHERE owner_id = ?1 AND id = ?2 AND is_root = 0",
                params![oid, pid],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;

            if rows == 0 {
                return Err(AppError::NotFound("Profile not found or is root".to_string()));
            }

            tx.commit()
                .map_err(|e| AppError::Database(format!("Failed to commit profile cascade deletion: {e}")))?;

            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn set_pin(&self, owner_id: &str, profile_id: &str, new_hash: Option<String>) -> Result<()> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE profiles SET pin_hash = ?1 WHERE owner_id = ?2 AND id = ?3",
                    params![new_hash, oid, pid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if rows == 0 {
                return Err(AppError::NotFound("Profile not found".to_string()));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn update_profile(
        &self,
        owner_id: &str,
        profile_id: &str,
        dto: UpdateProfileDto,
    ) -> Result<Profile> {
        let existing = self
            .get_profile(owner_id, profile_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Profile not found".to_string()))?;

        let new_name = match dto.name {
            Some(n) if !n.trim().is_empty() => n.trim().to_string(),
            _ => existing.name,
        };

        let new_seed = match dto.avatar_seed {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => existing.avatar_seed,
        };

        let db     = self.db.clone();
        let oid    = owner_id.to_string();
        let pid    = profile_id.to_string();
        let name_c = new_name;
        let seed_c = new_seed;

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE profiles
                     SET name = ?1, avatar_seed = ?2
                     WHERE owner_id = ?3 AND id = ?4",
                    params![name_c, seed_c, oid, pid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if rows == 0 {
                return Err(AppError::NotFound("Profile not found".to_string()));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        self.get_profile(owner_id, profile_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Profile not found after update".to_string()))
    }

    async fn get_preferences(
        &self,
        owner_id: &str,
        profile_id: &str,
    ) -> Result<Option<ProfilePreferences>> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();

        tokio::task::spawn_blocking(move || -> Result<Option<ProfilePreferences>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT preferred_audio_lang, preferred_sub_lang, auto_load_subtitles,
                            sub_size, sub_color, sub_outline_color, show_discord_activity,
                            preferred_resolution, preferred_stream_type, auto_play_source,
                            resolution_fallback_mode, dead_torrent_guard, torrent_min_seeders,
                            autoplay_next_episode, prefetch_next_episode, next_episode_toast
                     FROM profiles
                     WHERE owner_id = ?1 AND id = ?2",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let mut rows = stmt
                .query_map(params![oid, pid], Self::row_to_preferences)
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(res) = rows.next() {
                let pref = res.map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(pref))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn set_preferences(
        &self,
        owner_id: &str,
        profile_id: &str,
        prefs: ProfilePreferences,
    ) -> Result<ProfilePreferences> {
        let db      = self.db.clone();
        let oid     = owner_id.to_string();
        let pid     = profile_id.to_string();
        let to_save = prefs.clone();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            let rows = conn
                .execute(
                    "UPDATE profiles
                     SET preferred_audio_lang = ?1,
                         preferred_sub_lang = ?2,
                         auto_load_subtitles = ?3,
                         sub_size = ?4,
                         sub_color = ?5,
                         sub_outline_color = ?6,
                         show_discord_activity = ?7,
                         preferred_resolution = ?8,
                         preferred_stream_type = ?9,
                         auto_play_source = ?10,
                         resolution_fallback_mode = ?11,
                         dead_torrent_guard = ?12,
                         torrent_min_seeders = ?13,
                         autoplay_next_episode = ?14,
                         prefetch_next_episode = ?15,
                         next_episode_toast = ?16
                     WHERE owner_id = ?17 AND id = ?18",
                    params![
                        to_save.preferred_audio_lang,
                        to_save.preferred_sub_lang,
                        if to_save.auto_load_subtitles { 1 } else { 0 },
                        to_save.sub_size,
                        to_save.sub_color,
                        to_save.sub_outline_color,
                        if to_save.show_discord_activity { 1 } else { 0 },
                        to_save.preferred_resolution,
                        to_save.preferred_stream_type,
                        if to_save.auto_play_source { 1 } else { 0 },
                        to_save.resolution_fallback_mode,
                        if to_save.dead_torrent_guard { 1 } else { 0 },
                        to_save.torrent_min_seeders,
                        if to_save.autoplay_next_episode { 1 } else { 0 },
                        if to_save.prefetch_next_episode { 1 } else { 0 },
                        if to_save.next_episode_toast { 1 } else { 0 },
                        oid,
                        pid
                    ],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            if rows == 0 {
                return Err(AppError::NotFound("Profile not found".to_string()));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        Ok(prefs)
    }

    async fn rename_profile(&self, owner_id: &str, profile_id: &str, new_name: &str) -> Result<Profile> {
        self.update_profile(
            owner_id,
            profile_id,
            UpdateProfileDto {
                name: Some(new_name.to_string()),
                avatar_seed: None,
            },
        )
        .await
    }

    async fn record_pin_failure(&self, owner_id: &str, profile_id: &str) -> Result<Option<u64>> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();

        tokio::task::spawn_blocking(move || -> Result<Option<u64>> {
            let conn = db.get_conn()?;
            let current_failures: u32 = conn
                .query_row(
                    "SELECT failed_pin_attempts FROM profiles WHERE owner_id = ?1 AND id = ?2",
                    params![&oid, &pid],
                    |r| r.get(0),
                )
                .map_err(|e| AppError::Database(e.to_string()))?;

            let new_failures = current_failures + 1;
            let now = chrono::Utc::now().timestamp();
            if new_failures >= 10 {
                let lock_until = now + 1800; // 30 minutes
                conn.execute(
                    "UPDATE profiles SET failed_pin_attempts = 0, pin_locked_until = ?1 WHERE owner_id = ?2 AND id = ?3",
                    params![lock_until, &oid, &pid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(1800))
            } else {
                conn.execute(
                    "UPDATE profiles SET failed_pin_attempts = ?1 WHERE owner_id = ?2 AND id = ?3",
                    params![new_failures, &oid, &pid],
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn record_pin_success(&self, owner_id: &str, profile_id: &str) -> Result<()> {
        let db  = self.db.clone();
        let oid = owner_id.to_string();
        let pid = profile_id.to_string();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            conn.execute(
                "UPDATE profiles SET failed_pin_attempts = 0, pin_locked_until = 0 WHERE owner_id = ?1 AND id = ?2",
                params![&oid, &pid],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
