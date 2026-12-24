use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use std::path::{Path, PathBuf};

use crate::database::sqlite::migrations::run_migrations;
use crate::error::{AppError, Result};

pub type DbPool = Pool<SqliteConnectionManager>;

#[derive(Clone)]
pub struct DbManager {
    pool: DbPool,
    db_path: Option<PathBuf>,
}

impl DbManager {
    /// Initialize a persistent database connection pool at the specified path.
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();

        if let Some(parent) = path_buf.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let manager = SqliteConnectionManager::file(&path_buf).with_init(|conn| {
            conn.execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                PRAGMA busy_timeout = 5000;
                PRAGMA synchronous = NORMAL;
                PRAGMA cache_size = -64000;
                PRAGMA temp_store = MEMORY;
                "#,
            )?;
            Ok(())
        });
        let pool = Pool::builder()
            .max_size(16)
            .min_idle(Some(2))
            .build(manager)
            .map_err(|e| AppError::Database(format!("Failed to build connection pool: {e}")))?;

        let mut conn = pool.get().map_err(|e| {
            AppError::Database(format!("Failed to acquire connection for migration: {e}"))
        })?;

        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| AppError::Database(format!("Failed to enable WAL mode: {e}")))?;

        run_migrations(&mut conn)?;

        Ok(Self {
            pool,
            db_path: Some(path_buf),
        })
    }

    /// Initialize an in-memory database connection pool (useful for tests).
    pub fn new_in_memory() -> Result<Self> {
        let manager = SqliteConnectionManager::memory().with_init(|conn| {
            conn.execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                PRAGMA busy_timeout = 5000;
                PRAGMA synchronous = NORMAL;
                "#,
            )?;
            Ok(())
        });
        let pool = Pool::builder()
            .max_size(1)
            .build(manager)
            .map_err(|e| AppError::Database(format!("Failed to build in-memory pool: {e}")))?;

        let mut conn = pool.get().map_err(|e| {
            AppError::Database(format!(
                "Failed to acquire connection for in-memory migration: {e}"
            ))
        })?;

        run_migrations(&mut conn)?;

        Ok(Self {
            pool,
            db_path: None,
        })
    }

    /// Acquire a connection from the pool.
    pub fn get_conn(&self) -> Result<r2d2::PooledConnection<SqliteConnectionManager>> {
        self.pool
            .get()
            .map_err(|e| AppError::Database(format!("Failed to acquire pooled connection: {e}")))
    }

    /// Get current database file path if stored on disk.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_pragmas_and_migrations_initial() {
        let db = DbManager::new_in_memory().expect("in-memory db");
        let conn = db.get_conn().expect("get conn");

        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
            .expect("pragma fk");
        assert_eq!(foreign_keys, 1, "foreign_keys PRAGMA must be 1 (ON)");

        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
            .expect("pragma busy_timeout");
        assert_eq!(busy_timeout, 5000, "busy_timeout must be 5000ms");

        let latest = crate::database::sqlite::migrations::MIGRATIONS
            .iter()
            .map(|migration| migration.version)
            .max()
            .expect("this build ships at least one migration");
        let schema_ver: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version;", [], |r| r.get(0))
            .expect("schema_version query");
        assert_eq!(
            schema_ver, latest,
            "every embedded migration must be recorded, up to the latest"
        );
    }

    #[test]
    fn test_in_memory_pool_shares_state() {
        let db = DbManager::new_in_memory().expect("in-memory db");
        {
            let conn1 = db.get_conn().expect("conn1");
            conn1
                .execute(
                    "INSERT INTO accounts (id, account_type, email, display_name) \
                     VALUES ('acc1', 'local', NULL, 'Test Account')",
                    [],
                )
                .expect("insert");
        }
        {
            let conn2 = db.get_conn().expect("conn2");
            let val: String = conn2
                .query_row(
                    "SELECT display_name FROM accounts WHERE id = 'acc1'",
                    [],
                    |r| r.get(0),
                )
                .expect("select");
            assert_eq!(
                val, "Test Account",
                "data must be visible across connection pool checks"
            );
        }
    }
}
