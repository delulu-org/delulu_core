use thiserror::Error;

pub type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Database error: {0}")]
    Database(String),

    #[error("Addon verification error: {0}")]
    Verification(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Invalid addon type '{0}'. Supported types: 'local', 'http', 'js', 'stremio'")]
    InvalidAddonType(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Addon integrity violation for '{addon_id}': expected SHA-256 {expected}, found {actual}. Binary has been modified or tampered with. Please reinstall.")]
    TamperedBinary {
        addon_id: String,
        expected: String,
        actual: String,
    },

    #[error("Addon error ({addon_id}): {message}")]
    AddonExecution { addon_id: String, message: String },

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Addon not found: {0}")]
    AddonNotFound(String),

    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// The request body could not be read as the endpoint's DTO (syntax error,
    /// wrong shape, missing field). Unlike [`Serialization`](Self::Serialization),
    /// which covers *our* encoding failures, this detail belongs to the caller and
    /// is safe to return.
    #[error("Invalid request body: {0}")]
    InvalidBody(String),

    #[error("Unsupported media type: {0}")]
    UnsupportedMediaType(String),

    #[error("Payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("Method not allowed: {0}")]
    MethodNotAllowed(String),

    #[error("Upgrade required: {0}")]
    UpgradeRequired(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Profile session expired: {0}")]
    ProfileSessionExpired(String),

    #[error("Internal server error: {0}")]
    Internal(String),
}

impl AppError {
    /// The one canonical HTTP mapping for every `AppError`.
    ///
    /// `IntoResponse` and any handler that builds the error envelope by hand
    /// (the profile routes, which also carry PIN-domain codes) both go through
    /// this, so a variant can never mean two different statuses or two different
    /// codes depending on who answered. Returns
    /// `(status, machine-readable code, client-facing message)`.
    ///
    /// `Validation` is the broad "the request is invalid" class - it covers a
    /// missing parameter, a malformed token and an out-of-range value alike - so
    /// it maps to `400 Bad Request` with the code `validation_error`, uniformly.
    /// A narrower split (malformed request vs. semantically invalid) is a future
    /// refinement, not a reason for the same variant to answer two ways.
    pub fn response_parts(&self) -> (axum::http::StatusCode, &'static str, String) {
        use axum::http::StatusCode;
        match self {
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg.clone()),
            AppError::ProfileSessionExpired(msg) => (
                StatusCode::UNAUTHORIZED,
                "invalid_profile_session",
                msg.clone(),
            ),
            AppError::NotFound(msg) | AppError::AddonNotFound(msg) => {
                (StatusCode::NOT_FOUND, "not_found", msg.clone())
            }
            AppError::InvalidAddonType(msg) => (
                StatusCode::BAD_REQUEST,
                "invalid_addon_type",
                format!(
                    "Invalid addon type '{msg}'. Supported types: 'local', 'http', 'js', 'stremio'"
                ),
            ),
            AppError::Validation(msg) => (StatusCode::BAD_REQUEST, "validation_error", msg.clone()),
            AppError::Verification(msg) => {
                (StatusCode::BAD_REQUEST, "verification_failed", msg.clone())
            }
            AppError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg.clone()),
            AppError::TamperedBinary { addon_id, .. } => (
                StatusCode::FORBIDDEN,
                "tampered_binary",
                format!(
                    "Addon '{addon_id}' failed runtime integrity check. Binary has been modified."
                ),
            ),
            AppError::AddonExecution { addon_id, message } => (
                StatusCode::BAD_GATEWAY,
                "addon_execution_error",
                format!("Addon '{addon_id}' execution failed: {message}"),
            ),
            AppError::Http(e) => {
                tracing::warn!("[HttpError] Upstream communication failed: {e}");
                if e.is_timeout() {
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream_timeout",
                        "Remote server timed out — please try again.".to_string(),
                    )
                } else if e.is_connect() {
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream_unreachable",
                        "Could not connect to remote server — check the URL or your connection."
                            .to_string(),
                    )
                } else if let Some(status) = e.status() {
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream_http_error",
                        format!("Remote server returned HTTP {}.", status.as_u16()),
                    )
                } else if e.is_decode() {
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream_invalid_response",
                        "Remote server returned an invalid or unreadable response.".to_string(),
                    )
                } else {
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        "Failed to communicate with remote server.".to_string(),
                    )
                }
            }
            AppError::Database(e) => {
                tracing::error!("[DatabaseError] Internal database operation failed: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database_error",
                    "A database operation failed".to_string(),
                )
            }
            AppError::Io(e) => {
                tracing::error!("[IoError] Filesystem I/O operation failed: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "io_error",
                    "A filesystem I/O operation failed".to_string(),
                )
            }
            AppError::Serialization(e) => {
                tracing::error!("[SerializationError] Payload serialization failed: {e}");
                (
                    StatusCode::BAD_REQUEST,
                    "bad_payload",
                    "Failed to parse or serialize JSON payload".to_string(),
                )
            }
            AppError::InvalidBody(msg) => (StatusCode::BAD_REQUEST, "bad_payload", msg.clone()),
            AppError::UnsupportedMediaType(msg) => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                msg.clone(),
            ),
            AppError::PayloadTooLarge(msg) => {
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", msg.clone())
            }
            AppError::MethodNotAllowed(msg) => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                msg.clone(),
            ),
            AppError::UpgradeRequired(msg) => (
                StatusCode::UPGRADE_REQUIRED,
                "upgrade_required",
                msg.clone(),
            ),
            AppError::Internal(e) => {
                tracing::error!("[InternalError] {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "An unexpected internal server error occurred".to_string(),
                )
            }
        }
    }
}

impl axum::response::IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let (status, code, message) = self.response_parts();
        let body = axum::Json(serde_json::json!({
            "ok": false,
            "error": {
                "code": code,
                "message": message,
            }
        }));
        (status, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn dns_failure_is_human_readable_and_hides_os_error() {
        let err = crate::net::validate_url(
            "https://nonexistent.invalid.example/catalog.json",
            true,
            crate::net::OutboundPolicy::default(),
        )
        .await
        .unwrap_err();
        let (_, code, msg) = err.response_parts();
        assert_eq!(code, "validation_error");
        assert!(msg.contains("Could not reach 'nonexistent.invalid.example'"));
        assert!(!msg.contains("os error"));
    }
}
