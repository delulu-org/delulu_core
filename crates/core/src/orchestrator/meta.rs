use futures_util::future::try_join_all;
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::addons::query::{authorize, query_meta};
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, MetaRepository};
use crate::error::Result;
use crate::net::OutboundPolicy;
use crate::orchestrator::cache::DEFAULT_CACHE_TTL_SECS;
use crate::orchestrator::capable_addons;
use crate::orchestrator::models::AddonFailure;
use crate::orchestrator::trailer_guard::filter_and_upgrade_trailers;
use crate::security::ApiKeyVault;
use dad_local_core::{DadRequest, MediaType};

/// Maximum unique trailer URLs retained per title/season.
pub const MAX_TRAILERS_PER_ITEM: usize = 5;

#[derive(Debug, Clone, Copy)]
enum MetaGoal {
    Trailers,
    Ratings { season: Option<u32> },
    All,
}

#[derive(Debug, Clone, Default)]
pub struct RawMetaResult {
    pub imdb_id: Option<String>,
    pub overall_imdb_rating: Option<f64>,
    pub episode_imdb_ratings: Option<BTreeMap<u32, f64>>,
    pub trailers: Vec<String>,
    pub failures: Vec<AddonFailure>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TrailerItemResult {
    pub media_type: MediaType,
    pub tmdb_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s: Option<u32>,
    pub trailers: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RatingItemResult {
    pub media_type: MediaType,
    pub tmdb_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imdb_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overall_imdb_rating: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub episode_imdb_ratings: Option<BTreeMap<u32, f64>>,
}

impl RawMetaResult {
    fn satisfies(&self, goal: MetaGoal) -> bool {
        let has_core_ratings = self.imdb_id.is_some() && self.overall_imdb_rating.is_some();
        match goal {
            // Hybrid cutoff: stop waiting once the trailer cap is reached or at least one
            // trailer arrives together with core ratings (preserving cross-cache preheat).
            MetaGoal::Trailers => {
                self.trailers.len() >= MAX_TRAILERS_PER_ITEM
                    || (!self.trailers.is_empty() && has_core_ratings)
            }
            MetaGoal::Ratings { season: None } => has_core_ratings,
            MetaGoal::Ratings { season: Some(_) } => {
                has_core_ratings
                    && self
                        .episode_imdb_ratings
                        .as_ref()
                        .is_some_and(|eps| !eps.is_empty())
            }
            MetaGoal::All => {
                self.trailers.len() >= MAX_TRAILERS_PER_ITEM
                    && has_core_ratings
                    && self
                        .episode_imdb_ratings
                        .as_ref()
                        .is_some_and(|eps| !eps.is_empty())
            }
        }
    }
}

fn media_type_str(media_type: MediaType) -> &'static str {
    match media_type {
        MediaType::Movie => "movie",
        MediaType::Tv => "tv",
    }
}

fn batch_key(item: (MediaType, u32, Option<u32>)) -> (u8, u32, Option<u32>) {
    let kind = match item.0 {
        MediaType::Movie => 0,
        MediaType::Tv => 1,
    };
    (kind, item.1, item.2)
}

pub struct MetaEnricher;

impl MetaEnricher {
    /// Internal fanout to meta addons for a given request
    pub async fn fetch_raw_from_addons(
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &Arc<ApiKeyVault>,
        storage: &FileStorageManager,
        outbound: OutboundPolicy,
        req: &DadRequest,
    ) -> Result<RawMetaResult> {
        Self::fetch_raw_for_goal(addon_repo, vault, storage, outbound, req, MetaGoal::All).await
    }

    async fn fetch_raw_for_goal(
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &Arc<ApiKeyVault>,
        storage: &FileStorageManager,
        outbound: OutboundPolicy,
        req: &DadRequest,
        goal: MetaGoal,
    ) -> Result<RawMetaResult> {
        let candidates = capable_addons(addon_repo, vault, |addon| addon.has_meta_capability).await?;
        let mut raw = RawMetaResult::default();

        if candidates.is_empty() {
            return Ok(raw);
        }

        let mut futures = FuturesUnordered::new();

        for addon in candidates {
            let mut addon_req = req.clone();
            if let Err(e) = authorize(&addon, vault, &mut addon_req) {
                raw.failures.push(AddonFailure {
                    addon_id: addon.addon_id.clone(),
                    addon_name: addon.name.clone(),
                    capability: "meta".to_string(),
                    message: e.to_string(),
                });
                continue;
            }

            futures.push(async move {
                let meta_res = query_meta(&addon, storage, &addon_req, outbound).await;
                (addon, meta_res)
            });
        }

        while let Some((addon, res)) = futures.next().await {
            match res {
                Ok(meta) => {
                    if raw.imdb_id.is_none() && meta.imdb_id.is_some() {
                        raw.imdb_id = meta.imdb_id;
                    }
                    if raw.overall_imdb_rating.is_none() && meta.overall_imdb_rating.is_some() {
                        raw.overall_imdb_rating = meta.overall_imdb_rating;
                    }
                    if let Some(ep_map) = meta.episode_imdb_ratings {
                        let current_map = raw.episode_imdb_ratings.get_or_insert_with(BTreeMap::new);
                        for (ep_num, rating) in ep_map {
                            current_map.entry(ep_num).or_insert(rating);
                        }
                    }
                    if let Some(t_list) = meta.trailers {
                        for t in t_list {
                            if raw.trailers.len() >= MAX_TRAILERS_PER_ITEM {
                                break;
                            }
                            let trimmed = t.trim();
                            if !trimmed.is_empty()
                                && !raw.trailers.iter().any(|existing| existing == trimmed)
                            {
                                raw.trailers.push(trimmed.to_string());
                            }
                        }
                    }

                    if raw.satisfies(goal) {
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!("[Orchestrator] Meta fetch failed for addon '{}': {e}", addon.addon_id);
                    raw.failures.push(AddonFailure {
                        addon_id: addon.addon_id,
                        addon_name: addon.name,
                        capability: "meta".to_string(),
                        message: e.to_string(),
                    });
                }
            }
        }
        // Dropping remaining running or queued futures immediately cancels child/JS work
        // and releases any held semaphore permits.
        drop(futures);

        // Quality Guard: Filter out MKV, upgrade HLS master playlists to direct 1080p+ streams,
        // and verify MP4 containers >= 1080p before saving to DB and returning to clients.
        if !raw.trailers.is_empty() {
            let client = reqwest::Client::new();
            raw.trailers = filter_and_upgrade_trailers(&client, raw.trailers).await;
        }

        Ok(raw)
    }

    /// Smart preheating helper: persists all extracted metadata into relational storage
    pub async fn ingest_and_preheat(
        meta_repo: &Arc<dyn MetaRepository>,
        media_type: MediaType,
        tmdb_id: u32,
        season: Option<u32>,
        raw: &RawMetaResult,
    ) {
        let mtype_str = media_type_str(media_type);

        // 1. Save title meta (imdb_id and overall_rating)
        if raw.imdb_id.is_some() || raw.overall_imdb_rating.is_some() {
            if let Err(e) = meta_repo
                .save_title_meta(
                    mtype_str,
                    tmdb_id,
                    raw.imdb_id.as_deref(),
                    raw.overall_imdb_rating,
                    DEFAULT_CACHE_TTL_SECS,
                )
                .await
            {
                tracing::warn!("[MetaEnricher] Failed to preheat title meta: {e}");
            }
        }

        // 2. Save trailers: season_number = season.unwrap_or(0). Title trailer (0) vs Season trailer (1..N) strictly distinct!
        if !raw.trailers.is_empty() {
            if let Err(e) = meta_repo
                .save_trailers(
                    mtype_str,
                    tmdb_id,
                    season,
                    &raw.trailers,
                    DEFAULT_CACHE_TTL_SECS,
                )
                .await
            {
                tracing::warn!("[MetaEnricher] Failed to preheat trailers: {e}");
            }
        }

        // 3. Save episode ratings for TV season
        if let (Some(s), Some(ref ratings)) = (season, &raw.episode_imdb_ratings) {
            if !ratings.is_empty() {
                if let Err(e) = meta_repo
                    .save_episode_ratings(tmdb_id, s, ratings, DEFAULT_CACHE_TTL_SECS)
                    .await
                {
                    tracing::warn!("[MetaEnricher] Failed to preheat episode ratings: {e}");
                }
            }
        }
    }

    /// Resolve unique batch keys concurrently while preserving caller order and
    /// deduplicating identical `(media_type, tmdb_id, season)` items within the batch.
    async fn resolve_batch_concurrently<T, F, Fut>(
        items: Vec<(MediaType, u32, Option<u32>)>,
        resolve_one: F,
    ) -> Result<Vec<T>>
    where
        T: Clone,
        F: Fn(MediaType, u32, Option<u32>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut unique_items = Vec::with_capacity(items.len());
        let mut seen = HashMap::with_capacity(items.len());
        let mut index_map = Vec::with_capacity(items.len());

        for item in items {
            let key = batch_key(item);
            let idx = *seen.entry(key).or_insert_with(|| {
                let idx = unique_items.len();
                unique_items.push(item);
                idx
            });
            index_map.push(idx);
        }

        let resolved = try_join_all(
            unique_items
                .into_iter()
                .map(|(media_type, tmdb_id, season)| resolve_one(media_type, tmdb_id, season)),
        )
        .await?;

        Ok(index_map
            .into_iter()
            .map(|idx| resolved[idx].clone())
            .collect())
    }

    /// Resolve trailers concurrently for a batch of requests
    pub async fn resolve_trailers(
        meta_repo: &Arc<dyn MetaRepository>,
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &Arc<ApiKeyVault>,
        storage: &FileStorageManager,
        outbound: OutboundPolicy,
        items: Vec<(MediaType, u32, Option<u32>)>,
    ) -> Result<Vec<TrailerItemResult>> {
        Self::resolve_batch_concurrently(items, |media_type, tmdb_id, season| async move {
            let mtype_str = media_type_str(media_type);

            if let Ok(Some(cached_trailers)) =
                meta_repo.get_cached_trailers(mtype_str, tmdb_id, season).await
            {
                return Ok(TrailerItemResult {
                    media_type,
                    tmdb_id,
                    s: season,
                    trailers: cached_trailers,
                });
            }

            let req = DadRequest {
                tmdb_id,
                media_type,
                s: season,
                e: None,
                auth: None,
            };

            let raw = Self::fetch_raw_for_goal(
                addon_repo,
                vault,
                storage,
                outbound,
                &req,
                MetaGoal::Trailers,
            )
            .await?;

            Self::ingest_and_preheat(meta_repo, media_type, tmdb_id, season, &raw).await;

            Ok(TrailerItemResult {
                media_type,
                tmdb_id,
                s: season,
                trailers: raw.trailers,
            })
        })
        .await
    }

    /// Resolve ratings concurrently for a batch of requests
    pub async fn resolve_ratings(
        meta_repo: &Arc<dyn MetaRepository>,
        addon_repo: &Arc<dyn AddonRepository>,
        vault: &Arc<ApiKeyVault>,
        storage: &FileStorageManager,
        outbound: OutboundPolicy,
        items: Vec<(MediaType, u32, Option<u32>)>,
    ) -> Result<Vec<RatingItemResult>> {
        Self::resolve_batch_concurrently(items, |media_type, tmdb_id, season| async move {
            let mtype_str = media_type_str(media_type);

            let cached_title_meta = meta_repo
                .get_cached_title_meta(mtype_str, tmdb_id)
                .await
                .unwrap_or(None);
            let cached_ep_ratings = if let Some(s) = season {
                meta_repo
                    .get_cached_episode_ratings(tmdb_id, s)
                    .await
                    .unwrap_or(None)
            } else {
                None
            };

            let is_hit = match (season, &cached_title_meta, &cached_ep_ratings) {
                (None, Some(_), _) => true,
                (Some(_), Some(_), Some(_)) => true,
                _ => false,
            };

            if is_hit {
                let (imdb_id, overall_imdb_rating) = cached_title_meta.unwrap();
                return Ok(RatingItemResult {
                    media_type,
                    tmdb_id,
                    s: season,
                    imdb_id,
                    overall_imdb_rating,
                    episode_imdb_ratings: cached_ep_ratings,
                });
            }

            let req = DadRequest {
                tmdb_id,
                media_type,
                s: season,
                e: None,
                auth: None,
            };

            let raw = Self::fetch_raw_for_goal(
                addon_repo,
                vault,
                storage,
                outbound,
                &req,
                MetaGoal::Ratings { season },
            )
            .await?;

            Self::ingest_and_preheat(meta_repo, media_type, tmdb_id, season, &raw).await;

            Ok(RatingItemResult {
                media_type,
                tmdb_id,
                s: season,
                imdb_id: raw.imdb_id,
                overall_imdb_rating: raw.overall_imdb_rating,
                episode_imdb_ratings: raw.episode_imdb_ratings,
            })
        })
        .await
    }
}
