use std::sync::Arc;
use tokio::sync::RwLock;

use crate::addons::catalog::AddonCatalogStore;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{
    AccountRepository, AddonRepository, ContinueWatchingRepository, FavoritesRepository,
    MetaRepository, ProfileRepository, ProfileSessionStore, WatchedRepository, WatchlistRepository,
};
use crate::orchestrator::AddonOrchestrator;
use crate::security::{ApiKeyVault, PinGuard};
use crate::server::internal::local_proxy::StreamProxyStore;
use crate::torrent::{TorrentEngine, TorrentStreamStore};

pub mod auth_context;
pub mod cloud_auth_handlers;
pub mod handlers;
pub mod profile_handlers;
pub mod routes;

pub use auth_context::AuthContext;
pub use routes::build_client_router;

#[derive(Clone)]
pub struct AppState {
    pub account_repo: Arc<dyn AccountRepository>,
    pub addon_repo: Arc<dyn AddonRepository>,
    pub profile_repo: Arc<dyn ProfileRepository>,
    pub session_store: Arc<dyn ProfileSessionStore>,
    pub continue_watching_repo: Arc<dyn ContinueWatchingRepository>,
    pub watchlist_repo: Arc<dyn WatchlistRepository>,
    pub favorites_repo: Arc<dyn FavoritesRepository>,
    pub watched_repo: Arc<dyn WatchedRepository>,
    pub meta_repo: Arc<dyn MetaRepository>,
    pub storage: FileStorageManager,
    pub catalog: Arc<RwLock<AddonCatalogStore>>,
    pub vault: Arc<ApiKeyVault>,
    /// In-memory brute-force guard for profile PIN verification.
    pub pin_guard: Arc<PinGuard>,
    pub orchestrator: Arc<AddonOrchestrator>,
    pub proxy_store: Arc<StreamProxyStore>,
    pub torrent_store: Arc<TorrentStreamStore>,
    pub torrent_engine: Arc<TorrentEngine>,
    pub realtime_hub: Arc<crate::server::realtime::RealtimeHub>,
    pub config: Arc<crate::config::Config>,
    pub supabase: Arc<Option<crate::auth::SupabaseClient>>,
    pub cloud_auth_store: Arc<crate::auth::CloudAuthStore>,
}
