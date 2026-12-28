//! Object-graph composition for the core runtime.
//!
//! This is the one place where concrete repositories, the API-key vault, the
//! addon catalogs and the orchestrator are assembled into [`AppState`].

use std::path::Path;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::addons::{CatalogManager, HiddenLocalAddons};
use crate::config::{Config, HostCapabilities};
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::connection::DbManager;
use crate::database::sqlite::repositories::{
    InMemoryProfileSessionStore, SqliteAccountRepository, SqliteAddonRepository,
    SqliteProfileRepository,
};
use crate::database::{
    AccountRepository, AddonRepository, ProfileRepository, ProfileSessionStore,
    SqliteContinueWatchingRepository, SqliteFavoritesRepository, SqliteMetaRepository,
    SqliteWatchedRepository, SqliteWatchlistRepository,
};
use crate::error::{AppError, Result};
use crate::security::{ApiKeyVault, PinGuard};
use crate::server::AppState;

/// Assemble the full application state, including the periodic background tasks
/// that keep the media cache and the addon catalogs fresh.
pub async fn build_state(config: Arc<Config>) -> Result<AppState> {
    let data_dir = config.data_dir.clone();
    std::fs::create_dir_all(&data_dir)?;

    let db_path = data_dir.join("delulu.db");
    tracing::info!("Opening persistent database at {}", db_path.display());
    let db = DbManager::new(&db_path)?;

    let storage = FileStorageManager::new(&data_dir)?;
    let account_repo: Arc<dyn AccountRepository> =
        Arc::new(SqliteAccountRepository::new(db.clone()));
    let addon_repo: Arc<dyn AddonRepository> = Arc::new(SqliteAddonRepository::new(db.clone()));
    // A host that cannot spawn local addon processes does not have a local addon
    // type. Hiding them here, once, means no downstream consumer — catalog,
    // orchestrator, handler or health probe — can see or reach one.
    let addon_repo: Arc<dyn AddonRepository> = if config.capabilities.local_addons {
        addon_repo
    } else {
        Arc::new(HiddenLocalAddons::new(addon_repo))
    };

    // An addon whose payload was deleted out from under the app is not
    // installed, whatever its row still says. Reconciling here — before the
    // catalog is synced — means the catalog, the installed-addon list and the
    // orchestrator all agree from the first request onwards, instead of
    // advertising something that cannot start.
    match crate::addons::local::reconcile_installed_local_addons(&addon_repo, &storage).await {
        Ok(demoted) if !demoted.is_empty() => tracing::warn!(
            "[Reconcile] {} local addon(s) lost their payload and are no longer installed: {}",
            demoted.len(),
            demoted.join(", ")
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!("[Reconcile] Could not reconcile local addons: {e}"),
    }

    match crate::addons::js::reconcile_installed_js_addons(&addon_repo, &storage).await {
        Ok(demoted) if !demoted.is_empty() => tracing::warn!(
            "[Reconcile] {} JS addon(s) lost their bundle and are no longer installed: {}",
            demoted.len(),
            demoted.join(", ")
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!("[Reconcile] Could not reconcile JS addons: {e}"),
    }

    // Initialize catalog store immediately so Core binds and signals readiness without waiting on remote catalog fetches.
    let catalog = Arc::new(RwLock::new(
        crate::addons::catalog::AddonCatalogStore::default(),
    ));

    let (vault, vault_key_identity) = resolve_vault(&config)?;

    let cache = crate::orchestrator::MediaCacheManager::new(db.clone());
    let proxy_store = Arc::new(crate::proxy::StreamProxyStore::new());
    let torrent_store = Arc::new(crate::torrent::TorrentStreamStore::new());
    let torrent_identity = crate::torrent::settings::load_or_create_peer_id(&db)?;
    let torrent_settings = crate::torrent::settings::load_engine_settings(&db, &data_dir)?;
    let torrent_engine = Arc::new(
        crate::torrent::TorrentEngine::new_with_runtime(
            torrent_store.clone(),
            torrent_settings,
            torrent_identity,
            config.outbound,
        )
        .with_db(db.clone()),
    );
    let orchestrator = Arc::new(
        crate::orchestrator::AddonOrchestrator::new(
            addon_repo.clone(),
            vault.clone(),
            storage.clone(),
            config.outbound,
            cache,
            proxy_store.clone(),
            torrent_store.clone(),
        )
        .with_server_endpoint(config.endpoint.clone()),
    );

    // Purge cached stream responses on every boot: playback capability tokens are
    // per-boot in RAM and URLs carry the bound port, so replaying old-boot cached
    // streams would point clients at dead tokens or a stale port.
    if let Err(e) = orchestrator.cache().purge_capability("streams").await {
        tracing::warn!("[Cache] Failed to purge previous-session streams cache on boot: {e}");
    }

    // A rotated master key changes the meaning of every value written under the
    // old one. Addon lifecycle changes already purge the cache; rotation is the
    // other door, and it is the one a user walks through by swapping the key in
    // the OS key store. Purge before anything can be served, and report it once.
    if let VaultKeyIdentity::Changed { stored, current } = &vault_key_identity {
        tracing::error!(
            "Master key changed: this data directory was created with key '{stored}' but the \
             active key is '{current}'. Stored addon API keys must be re-entered, profile PINs \
             will no longer verify, and cached media written under the old key is being purged."
        );
        if let Err(e) = orchestrator.cache().purge_all().await {
            tracing::warn!("[Vault] Failed to purge the media cache after a key change: {e}");
        }
    }

    let continue_watching_repo = Arc::new(SqliteContinueWatchingRepository::new(db.clone()));
    let watchlist_repo = Arc::new(SqliteWatchlistRepository::new(db.clone()));
    let favorites_repo = Arc::new(SqliteFavoritesRepository::new(db.clone()));
    let watched_repo = Arc::new(SqliteWatchedRepository::new(db.clone()));
    let meta_repo = Arc::new(SqliteMetaRepository::new(db.clone()));
    let profile_repo: Arc<dyn ProfileRepository> =
        Arc::new(SqliteProfileRepository::new(db.clone(), vault.clone()));
    let session_store: Arc<dyn ProfileSessionStore> =
        Arc::new(InMemoryProfileSessionStore::new(vault.clone()));
    let realtime_hub = Arc::new(crate::server::RealtimeHub::new());

    spawn_cache_cleanup(
        orchestrator.cache().clone(),
        proxy_store.clone(),
        torrent_store.clone(),
    );
    spawn_torrent_stats_ticker(realtime_hub.clone(), torrent_engine.clone());
    spawn_catalog_sync(
        catalog.clone(),
        addon_repo.clone(),
        config.capabilities,
        config.outbound,
    );
    spawn_addon_update_check(addon_repo.clone(), config.outbound);

    let supabase = match (&config.supabase_url, &config.supabase_anon_key) {
        (Some(url), Some(key)) => crate::auth::SupabaseClient::new(url, key, config.outbound).ok(),
        _ => None,
    };
    let cloud_auth_store = Arc::new(crate::auth::CloudAuthStore::new());

    // Restore and validate cloud session from OS Credential Store
    if let Some(supabase_client) = supabase.as_ref() {
        match config.credential_store.get_credential("cloud_session") {
            Ok(Some(session_json)) => {
                match crate::auth::parse_persisted_cloud_session(&session_json) {
                    Ok(slim) => {
                        // The persisted payload holds the refresh token only
                        // (Windows Credential Manager's 2560-byte blob limit rules
                        // out anything bigger, and a stale access token is
                        // worthless anyway): redeeming the refresh token for a
                        // fresh session is both the validation and the restore.
                        let refresh_res = tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            supabase_client.refresh(&slim.refresh_token),
                        )
                        .await;
                        match refresh_res {
                            Ok(Ok(fresh)) => {
                                tracing::info!(
                                    "[Auth] Cloud session restored for user {}. Cloud account prioritized over local.",
                                    fresh.user_id
                                );
                                persist_slim_cloud_session(config.as_ref(), &fresh);
                                cloud_auth_store.save_session(fresh.clone());
                                cloud_auth_store.set_active_account_id(Some(fresh.user_id))
                                    .await;
                            }
                            Ok(Err(AppError::Unauthorized(_))) => {
                                tracing::warn!("[Auth] Persisted refresh token is no longer valid. Purging dead cloud session.");
                                let _ = config.credential_store.delete_credential("cloud_session");
                            }
                            Ok(Err(e)) => {
                                // Unreachable at boot (host offline, resolver down,
                                // ...): keep the account active without a token and
                                // let the proactive refresher redeem it as soon as
                                // connectivity returns (`expires_at == 0` forces
                                // the next tick).
                                tracing::warn!(
                                    "[Auth] Could not reach Supabase on boot ({e}). Retaining cloud account optimistically; refresh will be retried."
                                );
                                cloud_auth_store.save_session(slim.tokenless_session());
                                cloud_auth_store.set_active_account_id(Some(slim.user_id)).await;
                            }
                            Err(_) => {
                                tracing::warn!(
                                    "[Auth] Timed out reaching Supabase on boot (>5s). Retaining cloud account optimistically; refresh will continue in background."
                                );
                                cloud_auth_store.save_session(slim.tokenless_session());
                                cloud_auth_store.set_active_account_id(Some(slim.user_id)).await;
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("[Auth] Persisted cloud_session is unreadable ({e}); purging it.");
                        let _ = config.credential_store.delete_credential("cloud_session");
                    }
                }
            }
            Ok(None) => {
                tracing::info!("[Auth] No persisted cloud session found; starting local-first.");
            }
            Err(e) => {
                tracing::error!("[Auth] Could not read the OS credential store on boot: {e}. Starting local-first.");
            }
        }
    }

    if let Some(supabase_client) = supabase.clone() {
        spawn_proactive_token_refresh(
            cloud_auth_store.clone(),
            supabase_client,
            config.credential_store.clone(),
        );
    }

    Ok(AppState {
        account_repo,
        addon_repo,
        profile_repo,
        session_store,
        continue_watching_repo,
        watchlist_repo,
        favorites_repo,
        watched_repo,
        meta_repo,
        storage,
        catalog,
        vault,
        pin_guard: Arc::new(PinGuard::new()),
        orchestrator,
        proxy_store,
        torrent_store,
        torrent_engine,
        realtime_hub,
        config,
        supabase: Arc::new(supabase),
        cloud_auth_store,
    })
}

/// Resolve the vault from the key store the host injected, then confirm that the
/// key we got is the one that encrypted this data directory.
fn resolve_vault(config: &Config) -> Result<(Arc<ApiKeyVault>, VaultKeyIdentity)> {
    let vault = ApiKeyVault::from_keystore(config.keystore.as_ref())?;
    let identity = record_vault_key_identity(&config.data_dir, &vault)?;
    Ok((Arc::new(vault), identity))
}

/// File in the data directory recording which master key encrypted it.
const VAULT_KEY_ID_FILE: &str = "vault.keyid";

/// What the recorded master-key fingerprint says about the active key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VaultKeyIdentity {
    /// Nothing was recorded yet; this boot records the fingerprint.
    FirstBoot,
    /// The recorded fingerprint matches the active key.
    Unchanged,
    /// The active key differs from the one this data directory was built with.
    /// Returned exactly once per rotation, because the fingerprint is re-stamped.
    Changed { stored: String, current: String },
}

/// Compare the recorded master-key fingerprint with the active key and record the
/// active one.
///
/// A changed key is reported rather than fatal: stored addon API keys become
/// undecryptable and profile PINs stop verifying, but refusing to start would
/// leave the user with no interface in which to see that, or to reset from it.
/// The caller uses the [`VaultKeyIdentity::Changed`] result to purge anything
/// that was written under the old key.
fn record_vault_key_identity(data_dir: &Path, vault: &ApiKeyVault) -> Result<VaultKeyIdentity> {
    let path = data_dir.join(VAULT_KEY_ID_FILE);
    let current = vault.key_id();

    match std::fs::read_to_string(&path) {
        Ok(stored) => {
            let stored = stored.trim().to_string();
            if stored == current {
                return Ok(VaultKeyIdentity::Unchanged);
            }
            // Re-stamp, so one rotation is reported once rather than on every
            // subsequent boot.
            std::fs::write(&path, format!("{current}\n"))?;
            Ok(VaultKeyIdentity::Changed {
                stored,
                current: current.to_string(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::write(&path, format!("{current}\n"))?;
            tracing::debug!(
                "Recorded master key fingerprint '{current}' in {}",
                path.display()
            );
            Ok(VaultKeyIdentity::FirstBoot)
        }
        Err(e) => Err(AppError::Internal(format!(
            "Failed to read master key fingerprint {}: {e}",
            path.display()
        ))),
    }
}

/// Spawn the periodic 10-minute cleanup task for expired media-cache rows and
/// long-idle in-memory stream sessions.
fn spawn_cache_cleanup(
    cache: crate::orchestrator::MediaCacheManager,
    proxy_store: Arc<crate::proxy::StreamProxyStore>,
    torrent_store: Arc<crate::torrent::TorrentStreamStore>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            match cache.cleanup_expired().await {
                Ok(n) if n > 0 => tracing::info!("[Cache] Purged {} expired media rows", n),
                Ok(_) => {}
                Err(e) => tracing::warn!("[Cache] Media cache cleanup failed: {}", e),
            }
            let max_idle = crate::orchestrator::cache::DEFAULT_CACHE_TTL_SECS;
            match proxy_store.cleanup_idle(max_idle).await {
                Ok(n) if n > 0 => {
                    tracing::info!("[ProxyStore] Swept {} idle stream proxy sessions", n)
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("[ProxyStore] Proxy store cleanup failed: {}", e),
            }
            match torrent_store.cleanup_idle(max_idle).await {
                Ok(n) if n > 0 => {
                    tracing::info!("[TorrentStore] Swept {} idle torrent stream sessions", n)
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("[TorrentStore] Torrent store cleanup failed: {}", e),
            }
        }
    });
}

/// Persist the slim cloud session derived from a full in-memory session.
///
/// GoTrue rotates refresh tokens on refresh, so after a successful restore
/// refresh the freshly issued token (not the consumed one) must replace the
/// persisted credential. Same slim payload and failure logging as the handler
/// side: a silent failure here means "logged in until reboot, then local".
fn persist_slim_cloud_session(config: &Config, sess: &crate::auth::SupabaseSession) {
    match serde_json::to_string(&crate::auth::PersistedCloudSession::from(sess)) {
        Ok(json) => {
            let len = json.len();
            if let Err(e) = config.credential_store.set_credential("cloud_session", &json) {
                tracing::error!(
                    "Failed to persist restored cloud session for user {}: {e}",
                    sess.user_id
                );
            } else {
                tracing::debug!(
                    "[Auth] Persisted restored cloud session credential ({} bytes)",
                    len
                );
            }
        }
        Err(e) => {
            tracing::error!(
                "Failed to serialize restored cloud session for persistence: {e}"
            );
        }
    }
}

/// Spawn a background task to autonomously refresh cloud tokens before they expire.
fn spawn_proactive_token_refresh(
    cloud_auth_store: Arc<crate::auth::CloudAuthStore>,
    supabase: crate::auth::SupabaseClient,
    credential_store: Arc<dyn crate::security::keyring::CredentialStore>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            if let Some(active_user_id) = cloud_auth_store.get_active_account_id().await {
                if let Some(sess) = cloud_auth_store.get_session(&active_user_id) {
                    let now = chrono::Utc::now().timestamp();
                    // Refresh when the access token is near expiry — or when there
                    // is none at all (`expires_at == 0`, the offline-boot retention
                    // case: the account is active but no redeemable token exists).
                    let needs_refresh =
                        sess.expires_at == 0 || (sess.expires_at > 0 && sess.expires_at - now < 600);
                    if needs_refresh {
                        tracing::info!("[Auth] Proactively refreshing expiring cloud token for user {}", active_user_id);
                        match supabase.refresh(&sess.refresh_token).await {
                            Ok(refreshed) => {
                                match serde_json::to_string(&crate::auth::PersistedCloudSession::from(&refreshed)) {
                                    Ok(json) => {
                                        if let Err(e) = credential_store.set_credential("cloud_session", &json) {
                                            tracing::error!(
                                                "Failed to persist refreshed cloud session for user {} to the OS credential store: {e}",
                                                refreshed.user_id
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        tracing::error!(
                                            "Failed to serialize refreshed cloud session for persistence (user {}): {e}",
                                            refreshed.user_id
                                        );
                                    }
                                }
                                cloud_auth_store.save_session(refreshed);
                                tracing::info!("[Auth] Proactively refreshed cloud token successfully");
                            }
                            Err(crate::error::AppError::Unauthorized(msg)) => {
                                tracing::warn!(
                                    "[Auth] Proactive token refresh rejected by GoTrue ({msg}). Session revoked or user deleted; purging dead session."
                                );
                                let _ = credential_store.delete_credential("cloud_session");
                                cloud_auth_store.remove_session(&active_user_id);
                                cloud_auth_store.set_active_account_id(None).await;
                                cloud_auth_store.clear_all_profile_access_tokens();
                            }
                            Err(e) => {
                                tracing::warn!("[Auth] Proactive token refresh failed (transient): {e}. Will retry on next interval.");
                            }
                        }
                    }
                }
            }
        }
    });
}

/// Periodically broadcasts live torrent swarm telemetry to active WebSocket subscribers.
fn spawn_torrent_stats_ticker(
    hub: Arc<crate::server::RealtimeHub>,
    torrent_engine: Arc<crate::torrent::TorrentEngine>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        interval.tick().await;
        loop {
            interval.tick().await;
            let hashes = hub.subscribed_torrent_hashes();
            if hashes.is_empty() {
                continue;
            }
            for hash in hashes {
                if let Ok(stats) = torrent_engine.get_stats(&hash, None).await {
                    hub.broadcast_torrent_stats(&hash, &stats);
                }
            }
        }
    });
}

/// Spawn the periodic 24h-throttled background catalog re-sync task.
fn spawn_catalog_sync(
    catalog: Arc<RwLock<crate::addons::catalog::AddonCatalogStore>>,
    addon_repo: Arc<dyn AddonRepository>,
    capabilities: HostCapabilities,
    outbound: crate::net::OutboundPolicy,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        loop {
            // First tick fires immediately on boot without blocking Core::bind.
            // Uses `only_due = true` so catalogs synced within 24h hit zero network.
            interval.tick().await;
            let fresh = CatalogManager::sync_catalogs_with_policy(
                &addon_repo,
                capabilities,
                outbound,
                true,
            )
            .await;
            *catalog.write().await = fresh;
        }
    });
}

/// Spawn the periodic 24h-throttled background addon update check task (non-blocking).
fn spawn_addon_update_check(
    addon_repo: Arc<dyn AddonRepository>,
    outbound: crate::net::OutboundPolicy,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let _ = crate::addons::catalog::check_all_addon_updates(&addon_repo, outbound, true).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(seed: u8) -> Arc<ApiKeyVault> {
        Arc::new(ApiKeyVault::new([seed; 32]).expect("a 32-byte key is valid"))
    }

    #[test]
    fn vault_key_identity_reports_each_transition_once() {
        let dir = tempfile::tempdir().expect("temp dir");

        // First boot records the fingerprint.
        let first = vault(0x11);
        assert_eq!(
            record_vault_key_identity(dir.path(), &first).unwrap(),
            VaultKeyIdentity::FirstBoot
        );

        // The same key on the next boot is quiet.
        assert_eq!(
            record_vault_key_identity(dir.path(), &first).unwrap(),
            VaultKeyIdentity::Unchanged
        );

        // A different key is reported exactly once, carrying both fingerprints,
        // and the file is re-stamped so the following boot is quiet again.
        let second = vault(0x22);
        assert_eq!(
            record_vault_key_identity(dir.path(), &second).unwrap(),
            VaultKeyIdentity::Changed {
                stored: first.key_id().to_string(),
                current: second.key_id().to_string(),
            }
        );
        assert_eq!(
            record_vault_key_identity(dir.path(), &second).unwrap(),
            VaultKeyIdentity::Unchanged
        );
    }
}
