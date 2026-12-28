use crate::error::{AppError, Result};
use rusqlite::params;

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "0001_initial",
    sql: include_str!("0001_initial.sql"),
}];

/// Execute all pending embedded migrations sequentially in transactions.
pub fn run_migrations(conn: &mut rusqlite::Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| AppError::Database(format!("Failed to disable foreign keys: {e}")))?;

    conn.execute(
        r#"
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );
        "#,
        [],
    )
    .map_err(|e| AppError::Database(format!("Failed to create schema_version: {e}")))?;

    let applied_versions: std::collections::HashSet<i64> = {
        let mut stmt = conn
            .prepare("SELECT version FROM schema_version ORDER BY version ASC")
            .map_err(|e| AppError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| AppError::Database(e.to_string()))?;
        let mut versions = std::collections::HashSet::new();
        for r in rows {
            let v = r.map_err(|e| AppError::Database(e.to_string()))?;
            versions.insert(v);
        }
        versions
    };

    let max_known = MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0);
    let max_applied = applied_versions.iter().copied().max().unwrap_or(0);
    if max_applied > max_known {
        return Err(AppError::Database(format!(
            "Database schema is at version {max_applied}, but this build only knows up to {max_known}. \
             The database is from a newer or pre-squash build. Back up and reset your data directory."
        )));
    }

    for migration in MIGRATIONS {
        if applied_versions.contains(&migration.version) {
            continue;
        }

        tracing::info!(
            "[Database] Applying migration {}: {}",
            migration.version,
            migration.name
        );

        let tx = conn.transaction().map_err(|e| {
            AppError::Database(format!(
                "Failed to start transaction for migration {}: {e}",
                migration.version
            ))
        })?;

        tx.execute_batch(migration.sql).map_err(|e| {
            AppError::Database(format!(
                "Failed to execute migration {}: {e}",
                migration.name
            ))
        })?;

        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?1, ?2)",
            params![migration.version, now],
        )
        .map_err(|e| {
            AppError::Database(format!(
                "Failed to record schema_version for {}: {e}",
                migration.version
            ))
        })?;

        tx.commit().map_err(|e| {
            AppError::Database(format!(
                "Failed to commit migration {}: {e}",
                migration.version
            ))
        })?;

        let _ = conn.execute(&format!("PRAGMA user_version = {};", migration.version), []);
    }

    // Idempotent column check for new preferences on pre-existing databases
    let _ = conn.execute("ALTER TABLE profiles ADD COLUMN auto_load_subtitles INTEGER NOT NULL DEFAULT 0;", []);
    let _ = conn.execute("ALTER TABLE profiles ADD COLUMN sub_size TEXT NOT NULL DEFAULT '100%';", []);
    let _ = conn.execute("ALTER TABLE profiles ADD COLUMN sub_color TEXT NOT NULL DEFAULT '#ffffff';", []);
    let _ = conn.execute("ALTER TABLE profiles ADD COLUMN sub_outline_color TEXT NOT NULL DEFAULT 'transparent';", []);
    let _ = conn.execute("ALTER TABLE profiles ADD COLUMN show_discord_activity INTEGER NOT NULL DEFAULT 1;", []);
    let _ = conn.execute("UPDATE profiles SET preferred_audio_lang = 'original' WHERE preferred_audio_lang IS NULL OR preferred_audio_lang = '';", []);
    let _ = conn.execute("UPDATE profiles SET preferred_sub_lang = 'eng' WHERE preferred_sub_lang IS NULL OR preferred_sub_lang = '';", []);
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS catalog_sources (url TEXT PRIMARY KEY, added_at INTEGER NOT NULL, last_synced_at INTEGER NOT NULL DEFAULT 0);",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE catalog_sources ADD COLUMN last_synced_at INTEGER NOT NULL DEFAULT 0;",
        [],
    );
    let _ = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS catalog_items (
            catalog_url TEXT NOT NULL REFERENCES catalog_sources(url) ON DELETE CASCADE,
            uid TEXT NOT NULL,
            addon_id TEXT NOT NULL,
            addon_type TEXT NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            description TEXT,
            publisher TEXT,
            manifest_url TEXT NOT NULL,
            logo TEXT,
            sort_order INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (catalog_url, uid)
        );
        CREATE INDEX IF NOT EXISTS idx_catalog_items_type ON catalog_items(addon_type);
        CREATE INDEX IF NOT EXISTS idx_catalog_items_uid ON catalog_items(uid);",
    );

    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| AppError::Database(format!("Failed to re-enable foreign keys: {e}")))?;

    Ok(())
}
