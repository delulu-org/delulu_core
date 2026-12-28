//! Security, Host/Origin guard, and constant-time Bearer authentication middleware.

use axum::extract::{Request, State};
use axum::http::{header, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::AppError;
use crate::server::client_side::AppState;

/// Security middleware enforcing Host guard, Origin allowlisting, and constant-time Bearer auth.
pub async fn security_guard_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers().clone();

    // 1. Preflight OPTIONS requests handled by CORS layer
    if method == Method::OPTIONS {
        return next.run(req).await;
    }

    // 2. Host Guard (blocks DNS rebinding: the listener is loopback-only, so the
    //    Host header must name the loopback address actually bound)
    let host_header = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    let (host_name, host_port_str) = if let Some(stripped) = host_header.strip_prefix('[') {
        if let Some(idx) = stripped.find(']') {
            let name = &stripped[..idx];
            let rest = &stripped[idx + 1..];
            let port = rest.strip_prefix(':');
            (name, port)
        } else {
            (host_header, None)
        }
    } else {
        let mut parts = host_header.split(':');
        let name = parts.next().unwrap_or("");
        let port = parts.next();
        (name, port)
    };

    let is_valid_local_host =
        host_name == "127.0.0.1" || host_name == "localhost" || host_name == "::1";

    let bound_port = state.config.endpoint.bound_port();
    let is_port_valid = match host_port_str {
        Some(p) => p
            .parse::<u16>()
            .map(|parsed| parsed == bound_port)
            .unwrap_or(false),
        None => true,
    };

    if !is_valid_local_host || !is_port_valid {
        return AppError::Forbidden(format!(
            "Host '{}' is not permitted (loopback only)",
            host_header
        ))
        .into_response();
    }

    // 3. Origin Guard (prevents drive-by websites from accessing the local service)
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) {
        if !state.config.is_origin_allowed(origin) {
            return AppError::Forbidden(format!("Origin '{origin}' is not permitted"))
                .into_response();
        }
    }

    // 4. Health check exemption (always open and non-sensitive, exempt from Bearer token)
    if path == "/api/v1/health" && method == Method::GET {
        return next.run(req).await;
    }

    // 5. Capability-URL Media Stream Routes (Exempt from Bearer headers for video players)
    let is_media_capability_route = path.starts_with("/api/v1/stream/proxy/")
        || path.starts_with("/api/v1/stream/youtube/")
        || path.starts_with("/api/v1/stream/torrent/")
        || path.starts_with("/stream/")
        || path == "/api/v1/ws";

    if is_media_capability_route {
        return next.run(req).await;
    }

    // 6. Bearer Auth Validation (always required — there is no unauthenticated mode)
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let token = match auth_header {
        Some(h) if h.starts_with("Bearer ") => h["Bearer ".len()..].trim(),
        _ => {
            return AppError::Unauthorized(
                "Missing or invalid Authorization header (expected 'Bearer <token>')".to_string(),
            )
            .into_response();
        }
    };

    if !state.config.verify_token(token) {
        return AppError::Unauthorized("Invalid Bearer authentication token".to_string())
            .into_response();
    }

    next.run(req).await
}
