use async_trait::async_trait;
use rusqlite::{params, OptionalExtension};
use uuid::Uuid;

use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::traits::{
    Account, AccountRepository, CreateAccountDto, UpdateAccountDto,
};
use crate::error::{AppError, Result};

/// Account types the system understands.
pub const ACCOUNT_TYPE_LOCAL: &str = "local";
pub const ACCOUNT_TYPE_CLOUD: &str = "cloud";

/// Normalizes an optional email address: trims surrounding whitespace,
/// lowercases it (emails are case-insensitive), and treats an empty string as
/// "no email".
fn normalize_email(email: Option<String>) -> Option<String> {
    email
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
}

/// Normalizes and validates account_type ("local" or "cloud").
pub fn normalize_account_type(account_type: &str) -> Result<String> {
    let lower = account_type.trim().to_lowercase();
    if lower == ACCOUNT_TYPE_LOCAL {
        Ok(ACCOUNT_TYPE_LOCAL.to_string())
    } else if lower == ACCOUNT_TYPE_CLOUD {
        Ok(ACCOUNT_TYPE_CLOUD.to_string())
    } else {
        Err(AppError::Validation(format!(
            "Invalid account_type '{account_type}'. Expected 'local' or 'cloud'."
        )))
    }
}

/// Returns the id of an existing account that owns `email`, if any.
fn find_account_id_by_email(conn: &rusqlite::Connection, email: &str) -> Result<Option<String>> {
    conn.query_row(
        "SELECT id FROM accounts WHERE email = ?1 LIMIT 1",
        params![email],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| AppError::Database(e.to_string()))
}

#[derive(Clone)]
pub struct SqliteAccountRepository {
    db: DbManager,
}

impl SqliteAccountRepository {
    pub fn new(db: DbManager) -> Self {
        Self { db }
    }

    fn row_to_account(row: &rusqlite::Row) -> rusqlite::Result<Account> {
        Ok(Account {
            id: row.get(0)?,
            account_type: row.get(1)?,
            email: row.get(2)?,
            display_name: row.get(3)?,
            created_at: row.get(4)?,
        })
    }
}

#[async_trait]
impl AccountRepository for SqliteAccountRepository {
    async fn get_account(&self, id: &str) -> Result<Option<Account>> {
        let db = self.db.clone();
        let id = id.to_string();

        tokio::task::spawn_blocking(move || -> Result<Option<Account>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, account_type, email, display_name, created_at FROM accounts WHERE id = ?1",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut rows = stmt
                .query(params![id])
                .map_err(|e| AppError::Database(e.to_string()))?;
            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let acc = Self::row_to_account(row)
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(acc))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn get_first_account(&self) -> Result<Option<Account>> {
        let db = self.db.clone();

        tokio::task::spawn_blocking(move || -> Result<Option<Account>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, account_type, email, display_name, created_at FROM accounts ORDER BY CASE WHEN account_type = 'cloud' THEN 0 ELSE 1 END, created_at ASC LIMIT 1",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| AppError::Database(e.to_string()))?;
            if let Some(row) = rows.next().map_err(|e| AppError::Database(e.to_string()))? {
                let acc = Self::row_to_account(row)
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(Some(acc))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn list_accounts(&self) -> Result<Vec<Account>> {
        let db = self.db.clone();

        tokio::task::spawn_blocking(move || -> Result<Vec<Account>> {
            let conn = db.get_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, account_type, email, display_name, created_at FROM accounts ORDER BY CASE WHEN account_type = 'cloud' THEN 0 ELSE 1 END, created_at ASC",
                )
                .map_err(|e| AppError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| Self::row_to_account(row))
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut accounts = Vec::new();
            for acc in rows {
                accounts.push(acc.map_err(|e| AppError::Database(e.to_string()))?);
            }
            Ok(accounts)
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }

    async fn create_account(&self, dto: CreateAccountDto) -> Result<Account> {
        let account_type = normalize_account_type(&dto.account_type)?;

        let db = self.db.clone();
        let id = dto.id.unwrap_or_else(|| {
            if account_type == ACCOUNT_TYPE_LOCAL {
                "local".to_string()
            } else {
                Uuid::new_v4().to_string()
            }
        });
        let email = normalize_email(dto.email);
        let display_name = dto.display_name;
        let now = chrono::Utc::now().timestamp();

        let id_c = id.clone();
        let type_c = account_type.clone();
        let email_c = email.clone();
        let name_c = display_name.clone();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            if let Some(ref em) = email_c {
                if let Some(existing) = find_account_id_by_email(&conn, em)? {
                    if existing != id_c {
                        return Err(AppError::Conflict(format!(
                            "An account with email '{em}' already exists"
                        )));
                    }
                }
            }
            conn.execute(
                "INSERT INTO accounts (id, account_type, email, display_name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id_c, type_c, email_c, name_c, now],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        Ok(Account {
            id,
            account_type,
            email,
            display_name,
            created_at: now,
        })
    }

    async fn get_or_create_account(
        &self,
        id: &str,
        account_type: &str,
        display_name: Option<String>,
    ) -> Result<Account> {
        let account_type = normalize_account_type(account_type)?;

        if let Some(acc) = self.get_account(id).await? {
            return Ok(acc);
        }

        // Idempotent insert: racing callers converge on a single row instead of
        // failing on the primary-key constraint.
        let db = self.db.clone();
        let id_c = id.to_string();
        let type_c = account_type.clone();
        let name_c = display_name.clone();
        let now = chrono::Utc::now().timestamp();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            conn.execute(
                "INSERT OR IGNORE INTO accounts (id, account_type, email, display_name, created_at)
                 VALUES (?1, ?2, NULL, ?3, ?4)",
                params![id_c, type_c, name_c, now],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        self.get_account(id)
            .await?
            .ok_or_else(|| AppError::Internal(format!("Failed to create account '{id}'")))
    }

    async fn get_or_create_local_account(&self, display_name: Option<String>) -> Result<Account> {
        let name = display_name.or_else(|| Some("Local Account".to_string()));
        self.get_or_create_account("local", ACCOUNT_TYPE_LOCAL, name)
            .await
    }

    async fn update_account(&self, id: &str, dto: UpdateAccountDto) -> Result<Account> {
        let db = self.db.clone();
        let id_c = id.to_string();

        let acc = self
            .get_account(id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Account '{id}' not found")))?;

        let new_display = dto.display_name.or(acc.display_name);
        let new_email = normalize_email(dto.email).or(acc.email);

        let disp_c = new_display.clone();
        let email_c = new_email.clone();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            if let Some(ref em) = email_c {
                if let Some(existing) = find_account_id_by_email(&conn, em)? {
                    if existing != id_c {
                        return Err(AppError::Conflict(format!(
                            "An account with email '{em}' already exists"
                        )));
                    }
                }
            }
            conn.execute(
                "UPDATE accounts SET display_name = ?1, email = ?2 WHERE id = ?3",
                params![disp_c, email_c, id_c],
            )
            .map_err(|e| AppError::Database(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))??;

        Ok(Account {
            id: acc.id,
            account_type: acc.account_type,
            email: new_email,
            display_name: new_display,
            created_at: acc.created_at,
        })
    }

    async fn delete_account(&self, id: &str) -> Result<()> {
        let db = self.db.clone();
        let id = id.to_string();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = db.get_conn()?;
            let rows = conn
                .execute("DELETE FROM accounts WHERE id = ?1", params![id])
                .map_err(|e| AppError::Database(e.to_string()))?;
            if rows == 0 {
                return Err(AppError::NotFound("Account not found".to_string()));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Database(format!("Join error: {e}")))?
    }
}
