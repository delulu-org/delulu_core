use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::error::AppError;
use crate::server::client_side::handlers::{
    add_catalog_source_handler, add_to_favorites_handler, add_to_watchlist_handler, batch_meta_status_handler,
    check_favorites_handler, check_watched_handler, check_watchlist_handler,
    clear_engine_cache_handler, delete_addon_api_key_handler, delete_continue_watching_handler,
    dismiss_up_next_handler, get_account_handler, get_addon_handler, get_addon_health_handler, get_catalog_by_type_handler,
    get_catalog_item_handler, get_continue_watching_handler, get_engine_settings_handler,
    get_library_ids_handler, get_library_status_handler, get_meta_status_handler,
    get_unified_library_handler, get_watched_history_handler, health_handler,
    install_addon_handler, custom_install_addon_handler, list_addons_by_type_handler, list_addons_handler, list_catalog_handler,
    list_catalog_sources_handler, list_continue_watching_handler, logout_account_handler, mark_watched_handler,
    mutate_watched_handler, refresh_catalog_handler, remove_catalog_source_handler, remove_from_favorites_handler,
    remove_from_favorites_path_handler, remove_from_watchlist_handler,
    remove_from_watchlist_path_handler, remove_watched_by_id_handler, remove_watched_handler,
    resolve_meta_ratings_handler, resolve_streams_handler, resolve_subtitles_handler,
    set_addon_api_key_handler, uninstall_addon_handler,
    check_addon_updates_handler, check_single_addon_update_handler,
    delete_addon_api_key_by_uid_handler, get_addon_by_uid_handler,
    get_addon_health_by_uid_handler, set_addon_api_key_by_uid_handler,
    uninstall_addon_by_uid_handler, update_addon_by_uid_handler,
    update_addon_state_by_uid_handler, verify_addon_api_key_by_uid_handler,
    update_account_handler, update_addon_state_handler, update_engine_settings_handler,
    upsert_continue_watching_handler, verify_addon_api_key_handler,
};
use crate::server::client_side::profile_handlers::{
    create_profile_handler, delete_profile_handler, ensure_root_profile_handler,
    get_preferences_handler, list_profiles_handler, release_profile_handler,
    revoke_session_handler, select_profile_handler, set_pin_handler, update_preferences_handler,
    update_profile_handler,
};
use crate::server::client_side::AppState;

/// Canonical production-grade REST API router for Delulu Core.
///
/// Principles enforced:
/// - Composite identity: (addon_type, addon_id) in every targeted endpoint.
/// - RESTful resources: no arbitrary action-named routes.
/// - Single canonical route per logical operation.
/// - HTTP methods strictly honor RFC semantics: GET, POST (create), PATCH (partial update), PUT (idempotent replace), DELETE.
/// - Unified media orchestrator for streams (SSE), meta enrichment, and subtitles (SSE).
pub fn build_client_router(state: AppState) -> Router {
    Router::new()
        // 1. System Health
        .route("/api/v1/health", get(health_handler))
        // 2. Catalog (Store / Discovery)
        .route("/api/v1/catalog", get(list_catalog_handler))
        .route("/api/v1/catalog/refresh", post(refresh_catalog_handler))
        .route(
            "/api/v1/catalog/sources",
            get(list_catalog_sources_handler)
                .post(add_catalog_source_handler)
                .delete(remove_catalog_source_handler),
        )
        .route(
            "/api/v1/catalog/{addon_type}",
            get(get_catalog_by_type_handler),
        )
        .route(
            "/api/v1/catalog/{addon_type}/{addon_id}",
            get(get_catalog_item_handler),
        )
        // 4. Installed Add-ons (Resource Management)
        .route("/api/v1/addons", get(list_addons_handler))
        .route(
            "/api/v1/addons/custom-install",
            post(custom_install_addon_handler),
        )
        .route(
            "/api/v1/addons/check-updates",
            post(check_addon_updates_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}",
            get(get_addon_by_uid_handler)
                .delete(uninstall_addon_by_uid_handler)
                .patch(update_addon_state_by_uid_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}/health",
            get(get_addon_health_by_uid_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}/api-key",
            put(set_addon_api_key_by_uid_handler).delete(delete_addon_api_key_by_uid_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}/api-key/verify",
            post(verify_addon_api_key_by_uid_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}/check-update",
            post(check_single_addon_update_handler),
        )
        .route(
            "/api/v1/addons/item/{uid}/update",
            post(update_addon_by_uid_handler),
        )
        .route(
            "/api/v1/addons/{addon_type}",
            get(list_addons_by_type_handler).post(install_addon_handler),
        )
        .route(
            "/api/v1/addons/{addon_type}/{addon_id}",
            get(get_addon_handler)
                .delete(uninstall_addon_handler)
                .patch(update_addon_state_handler),
        )
        .route(
            "/api/v1/addons/{addon_type}/{addon_id}/health",
            get(get_addon_health_handler),
        )
        .route(
            "/api/v1/addons/{addon_type}/{addon_id}/api-key",
            put(set_addon_api_key_handler).delete(delete_addon_api_key_handler),
        )
        .route(
            "/api/v1/addons/{addon_type}/{addon_id}/api-key/verify",
            post(verify_addon_api_key_handler),
        )
        // 5. Media Orchestrator (Streams, Meta, Subtitles)
        .route(
            "/api/v1/streams/{media_type}/{tmdb_id}",
            get(resolve_streams_handler),
        )
        .route("/api/v1/meta/ratings", post(resolve_meta_ratings_handler))
        .route(
            "/api/v1/subtitles/{media_type}/{tmdb_id}",
            get(resolve_subtitles_handler),
        )
        // 6. On-Demand Stream Proxy (Lazy proxying for streams with needs_proxy: true)
        .route(
            "/api/v1/stream/proxy/{token}",
            get(crate::server::internal::local_proxy::stream_proxy_root_handler),
        )
        .route(
            "/api/v1/stream/proxy/{token}/{*subpath}",
            get(crate::server::internal::local_proxy::stream_proxy_subpath_handler),
        )
        // 6b. On-Demand YouTube Trailer Extraction & Zero-Copy Lazy HLS Remuxer
        .route(
            "/api/v1/trailer/resolve",
            post(crate::youtube::handlers::resolve_trailers_handler),
        )
        .route(
            "/api/v1/stream/youtube/{video_id}/master.m3u8",
            get(crate::youtube::handlers::youtube_master_handler),
        )
        .route(
            "/api/v1/stream/youtube/{video_id}/{variant}/index.m3u8",
            get(crate::youtube::handlers::youtube_playlist_handler),
        )
        .route(
            "/api/v1/stream/youtube/{video_id}/{variant}/init.mp4",
            get(crate::youtube::handlers::youtube_init_handler),
        )
        .route(
            "/api/v1/stream/youtube/{video_id}/{variant}/{file}",
            get(crate::youtube::handlers::youtube_segment_handler),
        )
        // 7. On-Demand Torrent Streaming (Lazy BitTorrent Swarm Streaming)
        .route(
            "/api/v1/stream/torrent/{info_hash}/{file_idx}",
            get(crate::torrent::stream_torrent_handler),
        )
        .route(
            "/api/v1/stream/torrent/{info_hash}",
            get(crate::torrent::stream_torrent_root_handler),
        )
        .route(
            "/api/v1/stream/torrent/{info_hash}/stats",
            get(crate::torrent::stream_torrent_stats_handler),
        )
        .route(
            "/api/v1/stream/torrent/{info_hash}/{file_idx}/stats",
            get(crate::torrent::stream_torrent_file_stats_handler),
        )
        // Canonical alias matching (baseUrl)/stream/{info_hash}/{file_idx}
        .route(
            "/stream/{info_hash}/{file_idx}",
            get(crate::torrent::stream_torrent_handler),
        )
        .route(
            "/stream/{info_hash}",
            get(crate::torrent::stream_torrent_root_handler),
        )
        // 8. Continue Watching & Smart 1-Click Resume Playback
        .route(
            "/api/v1/continue-watching",
            get(list_continue_watching_handler).put(upsert_continue_watching_handler),
        )
        .route(
            "/api/v1/continue-watching/{media_type}/{tmdb_id}",
            get(get_continue_watching_handler).delete(delete_continue_watching_handler),
        )
        // Real-time WebSocket Gateway
        .route(
            "/api/v1/ws",
            get(crate::server::realtime::ws_handler),
        )
        // 9. Unified Library & Watchlist/Favorites
        .route(
            "/api/v1/library",
            get(get_unified_library_handler),
        )
        .route(
            "/api/v1/library/watchlist",
            post(add_to_watchlist_handler)
                .delete(remove_from_watchlist_handler),
        )
        .route(
            "/api/v1/library/watchlist/{media_type}/{tmdb_id}",
            delete(remove_from_watchlist_path_handler),
        )
        .route(
            "/api/v1/watchlist",
            post(add_to_watchlist_handler)
                .delete(remove_from_watchlist_handler),
        )
        .route(
            "/api/v1/watchlist/{media_type}/{tmdb_id}",
            delete(remove_from_watchlist_path_handler),
        )
        .route(
            "/api/v1/watchlist/check/{media_type}/{tmdb_id}",
            get(check_watchlist_handler),
        )
        // 10. Library & Favorites
        .route(
            "/api/v1/library/favorites",
            post(add_to_favorites_handler)
                .delete(remove_from_favorites_handler),
        )
        .route(
            "/api/v1/library/favorites/{media_type}/{tmdb_id}",
            delete(remove_from_favorites_path_handler),
        )
        .route(
            "/api/v1/favorites",
            post(add_to_favorites_handler)
                .delete(remove_from_favorites_handler),
        )
        .route(
            "/api/v1/favorites/{media_type}/{tmdb_id}",
            delete(remove_from_favorites_path_handler),
        )
        .route(
            "/api/v1/favorites/check/{media_type}/{tmdb_id}",
            get(check_favorites_handler),
        )
        // 11. Watched (Atomic Mutation & Watch History)
        .route(
            "/api/v1/watched/mutate",
            post(mutate_watched_handler),
        )
        .route(
            "/api/v1/watched/dismiss-up-next",
            post(dismiss_up_next_handler),
        )
        .route(
            "/api/v1/watched",
            get(get_watched_history_handler).post(mark_watched_handler),
        )
        .route(
            "/api/v1/watched/{media_type}/{tmdb_id}",
            delete(remove_watched_handler),
        )
        .route(
            "/api/v1/watched/id/{id}",
            delete(remove_watched_by_id_handler),
        )
        .route(
            "/api/v1/watched/check/{media_type}/{tmdb_id}",
            get(check_watched_handler),
        )
        // 12. Unified Library IDs & Meta Status
        .route(
            "/api/v1/library/ids",
            get(get_library_ids_handler),
        )
        .route(
            "/api/v1/meta_status/{media_type}/{tmdb_id}",
            get(get_meta_status_handler),
        )
        .route(
            "/api/v1/meta_status/batch",
            post(batch_meta_status_handler),
        )
        .route(
            "/api/v1/library/status/{media_type}/{tmdb_id}",
            get(get_library_status_handler),
        )
        // 13. Authentication & Account Management (Local & Cloud)
        .route(
            "/api/v1/account",
            get(get_account_handler).patch(update_account_handler),
        )
        .route(
            "/api/v1/auth/local",
            post(crate::server::client_side::cloud_auth_handlers::auth_local_handler),
        )
        .route(
            "/api/v1/auth/logout",
            post(logout_account_handler),
        )
        // Cloud Auth endpoints (Supabase-backed GoTrue + PKCE Deep Link)
        .route(
            "/api/v1/auth/cloud/signup",
            post(crate::server::client_side::cloud_auth_handlers::cloud_signup_handler),
        )
        .route(
            "/api/v1/auth/cloud/login",
            post(crate::server::client_side::cloud_auth_handlers::cloud_login_handler),
        )
        .route(
            "/api/v1/auth/cloud/oauth/{provider}",
            get(crate::server::client_side::cloud_auth_handlers::cloud_oauth_url_handler),
        )
        .route(
            "/api/v1/auth/cloud/callback",
            post(crate::server::client_side::cloud_auth_handlers::cloud_callback_handler),
        )
        .route(
            "/api/v1/auth/cloud/refresh",
            post(crate::server::client_side::cloud_auth_handlers::cloud_refresh_handler),
        )
        .route(
            "/api/v1/auth/cloud/session",
            get(crate::server::client_side::cloud_auth_handlers::cloud_session_handler),
        )
        // 14. Profile Management (bearer token only — no profile session needed)
        .route(
            "/api/v1/profiles",
            get(list_profiles_handler).post(create_profile_handler),
        )
        .route(
            "/api/v1/profiles/session/revoke",
            post(revoke_session_handler),
        )
        .route(
            "/api/v1/profiles/setup",
            post(ensure_root_profile_handler),
        )
        .route(
            "/api/v1/profiles/{id}",
            delete(delete_profile_handler).patch(update_profile_handler),
        )
        .route(
            "/api/v1/profiles/{id}/select",
            post(select_profile_handler),
        )
        .route(
            "/api/v1/profiles/{id}/release",
            post(release_profile_handler),
        )
        .route(
            "/api/v1/profiles/{id}/pin",
            post(set_pin_handler),
        )
        // 15. Per-profile playback preferences (profile session required, never PIN-gated)
        .route(
            "/api/v1/profile/preferences",
            get(get_preferences_handler).patch(update_preferences_handler),
        )
        // 16. Device-local torrent engine settings (never synced to Supabase)
        .route(
            "/api/v1/engine/settings",
            get(get_engine_settings_handler).patch(update_engine_settings_handler),
        )
        .route(
            "/api/v1/engine/cache/clear",
            post(clear_engine_cache_handler),
        )
        .with_state(state)
        // The routing surface owns its own failures, including the two axum
        // answers for "no route" (empty 404) and "wrong method" (empty 405 along
        // with `Allow`). Both are part of the API, so both speak the standard
        // envelope. Defining them here — not on the middleware-wrapped router —
        // keeps every router built from this surface answering identically.
        .fallback(|| async { AppError::NotFound("No such route".to_string()) })
        .method_not_allowed_fallback(|| async {
            AppError::MethodNotAllowed("Method not allowed for this route".to_string())
        })
}
