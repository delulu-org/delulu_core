use axum::response::sse::Event;
use futures_util::stream::{self, Stream};
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::config::ServerEndpoint;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, InstalledAddonRecord, MetaRepository};
use crate::error::Result;
use crate::net::OutboundPolicy;
use crate::security::ApiKeyVault;
use crate::server::internal::local_proxy::StreamProxyStore;
use crate::torrent::TorrentStreamStore;
use dad_local_core::DadRequest;

pub mod cache;
pub mod meta;
pub mod models;
pub mod streams;
pub mod subtitles;
pub mod trailer_guard;

pub use cache::MediaCacheManager;
pub use meta::{MetaEnricher, RatingItemResult, TrailerItemResult};
pub use models::{
    AddonFailure, MediaTypeParam, StreamKind, UiStreamItem, UiSubtitleItem,
};
pub use streams::StreamAggregator;
pub use subtitles::SubtitleMerger;

pub(crate) fn channel_to_sse_stream(
    rx: mpsc::Receiver<Event>,
) -> impl Stream<Item = std::result::Result<Event, Infallible>> + Send {
    stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|ev| (Ok(ev), rx))
    })
}

pub(crate) fn sse_done_event(total: usize, failures: &[AddonFailure]) -> Event {
    Event::default().event("done").data(
        json!({
            "status": "completed",
            "total": total,
            "degraded": !failures.is_empty(),
            "failures": failures,
        })
        .to_string(),
    )
}

pub(crate) async fn send_sse_error(tx: &mpsc::Sender<Event>, err: &impl std::fmt::Display) {
    let _ = tx
        .send(Event::default().event("error").data(json!({ "error": err.to_string() }).to_string()))
        .await;
    let _ = tx
        .send(Event::default().event("done").data(json!({ "status": "error" }).to_string()))
        .await;
}

/// The enabled, installed, authorized addons that can answer a capability.
///
/// The three aggregators must agree on this set exactly: an addon queried by one
/// and skipped by another is a difference nobody notices until a user reports
/// "streams work but subtitles do not". The capability predicate is the only
/// thing that legitimately varies, and it is the caller's argument.
pub(crate) async fn capable_addons(
    addon_repo: &Arc<dyn AddonRepository>,
    vault: &ApiKeyVault,
    capable: impl Fn(&InstalledAddonRecord) -> bool,
) -> Result<Vec<InstalledAddonRecord>> {
    let addons = addon_repo.list_addons().await?;

    Ok(addons
        .into_iter()
        .filter(|addon| addon.is_enabled && addon.is_installed)
        .filter(|addon| capable(addon))
        .filter(|addon| addon.is_authorized_with_vault(vault).0)
        .collect())
}

#[derive(Clone)]
pub struct AddonOrchestrator {
    addon_repo: Arc<dyn AddonRepository>,
    vault: Arc<ApiKeyVault>,
    storage: FileStorageManager,
    /// The policy every outbound addon request inherits.
    outbound: OutboundPolicy,
    cache: MediaCacheManager,
    proxy_store: Arc<StreamProxyStore>,
    torrent_store: Arc<TorrentStreamStore>,
    endpoint: ServerEndpoint,
}

impl AddonOrchestrator {
    pub fn new(
        addon_repo: Arc<dyn AddonRepository>,
        vault: Arc<ApiKeyVault>,
        storage: FileStorageManager,
        outbound: OutboundPolicy,
        cache: MediaCacheManager,
        proxy_store: Arc<StreamProxyStore>,
        torrent_store: Arc<TorrentStreamStore>,
    ) -> Self {
        Self {
            addon_repo,
            vault,
            storage,
            outbound,
            cache,
            proxy_store,
            torrent_store,
            endpoint: ServerEndpoint::default(),
        }
    }

    /// Point the orchestrator at the core's real endpoint so that the playback
    /// URLs it emits follow the port the listener actually bound to.
    ///
    /// Without this call the orchestrator falls back to
    /// [`ServerEndpoint::default`], which is correct for tests that never bind.
    pub fn with_server_endpoint(mut self, endpoint: ServerEndpoint) -> Self {
        self.endpoint = endpoint;
        self
    }

    pub fn torrent_store(&self) -> &Arc<TorrentStreamStore> {
        &self.torrent_store
    }

    pub fn addon_repo(&self) -> &Arc<dyn AddonRepository> {
        &self.addon_repo
    }

    pub fn cache(&self) -> &MediaCacheManager {
        &self.cache
    }

    pub fn proxy_store(&self) -> &Arc<StreamProxyStore> {
        &self.proxy_store
    }

    /// Query streams in real time, delivering SSE events as each addon responds
    /// or immediately from the 20-minute cache on cache hit.
    pub fn resolve_streams_sse(
        &self,
        req: DadRequest,
    ) -> impl Stream<Item = std::result::Result<Event, Infallible>> + Send {
        StreamAggregator::resolve_streams_sse(
            self.addon_repo.clone(),
            self.vault.clone(),
            self.storage.clone(),
            self.outbound,
            self.cache.clone(),
            self.proxy_store.clone(),
            self.torrent_store.clone(),
            self.endpoint.clone(),
            req,
        )
    }

    /// Query and enrich trailers across all meta-capable addons.
    pub async fn resolve_trailers(
        &self,
        meta_repo: &Arc<dyn MetaRepository>,
        items: Vec<(dad_local_core::MediaType, u32, Option<u32>)>,
    ) -> Result<Vec<TrailerItemResult>> {
        MetaEnricher::resolve_trailers(
            meta_repo,
            &self.addon_repo,
            &self.vault,
            &self.storage,
            self.outbound,
            items,
        )
        .await
    }

    /// Query and enrich ratings across all meta-capable addons.
    pub async fn resolve_ratings(
        &self,
        meta_repo: &Arc<dyn MetaRepository>,
        items: Vec<(dad_local_core::MediaType, u32, Option<u32>)>,
    ) -> Result<Vec<RatingItemResult>> {
        MetaEnricher::resolve_ratings(
            meta_repo,
            &self.addon_repo,
            &self.vault,
            &self.storage,
            self.outbound,
            items,
        )
        .await
    }

    /// Query every subtitle link for a title in real time over SSE: cached
    /// stream-declared links first, then cached or live subtitle-capable addons
    /// deduplicated by URL (first arrived wins).
    ///
    /// The core only deals in URL-bearing files. The player owns any tracks it
    /// discovers itself.
    pub fn resolve_subtitles_sse(
        &self,
        req: DadRequest,
    ) -> impl Stream<Item = std::result::Result<Event, Infallible>> + Send {
        SubtitleMerger::resolve_subtitles_sse(
            self.addon_repo.clone(),
            self.vault.clone(),
            self.storage.clone(),
            self.outbound,
            self.cache.clone(),
            req,
        )
    }
}
