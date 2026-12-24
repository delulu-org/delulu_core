use axum::middleware::from_fn_with_state;
use axum::Router;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub mod client_side;
pub mod extract;
pub mod internal;
pub mod middleware;
pub mod realtime;

pub use client_side::{build_client_router, AppState};
pub use crate::torrent::TorrentEngine;
pub use internal::LocalProxyEngine;
pub use middleware::security_guard_middleware;
pub use realtime::RealtimeHub;

/// Build the top-level Axum router with security guards, CORS allowlists, and tracing middlewares.
pub fn build_app_router(state: AppState) -> Router {
    let mut allowed_origin_headers = Vec::new();
    for orig in &state.config.allowed_origins {
        if let Ok(hdr) = orig.parse::<axum::http::HeaderValue>() {
            allowed_origin_headers.push(hdr);
        }
    }

    let cors = CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::list(allowed_origin_headers))
        .allow_methods(tower_http::cors::Any)
        .allow_headers(tower_http::cors::Any)
        .expose_headers([
            axum::http::header::CONTENT_LENGTH,
            axum::http::header::CONTENT_RANGE,
            axum::http::header::ACCEPT_RANGES,
        ]);

    Router::new()
        .merge(build_client_router(state.clone()))
        .layer(from_fn_with_state(state, security_guard_middleware))
        .layer(cors)
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::net::MAX_REQUEST_BODY_BYTES,
        ))
        .layer(TraceLayer::new_for_http())
}
