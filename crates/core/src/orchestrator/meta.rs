use futures_util::future::try_join_all;
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::addons::query::{authorize, query_meta};
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::{AddonRepository, MetaRepository, TitleMetaRecord};
use crate::error::Result;
use crate::net::OutboundPolicy;
use crate::orchestrator::cache::DEFAULT_CACHE_TTL_SECS;
use crate::orchestrator::capable_addons;
use crate::orchestrator::models::AddonFailure;
use crate::security::ApiKeyVault;
use dad_local_core::{DadRequest, MediaType, MetaResponse, PopcornmeterRating, TomatometerRating};

#[derive(Debug, Clone, Copy)]
enum MetaGoal {
    Ratings { season: Option<u32> },
    All,
}

#[derive(Debug, Clone, Default)]
pub struct RawMetaResult {
    pub imdb_id: Option<String>,
    pub overall_imdb_rating: Option<f64>,
    pub episode_imdb_ratings: Option<BTreeMap<u32, f64>>,
    pub tomatometer: Option<TomatometerRating>,
    pub popcornmeter: Option<PopcornmeterRating>,
    pub metacritic_score: Option<u8>,
    pub failures: Vec<AddonFailure>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tomatometer: Option<TomatometerRating>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub popcornmeter: Option<PopcornmeterRating>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metacritic_score: Option<u8>,
}

impl RawMetaResult {
    fn satisfies(&self, goal: MetaGoal) -> bool {
        let has_all_title_metrics = self.imdb_id.is_some()
            && self.overall_imdb_rating.is_some()
            && self.tomatometer.is_some()
            && self.popcornmeter.is_some()
            && self.metacritic_score.is_some();
        match goal {
            MetaGoal::Ratings { season: None } => has_all_title_metrics,
            MetaGoal::Ratings { season: Some(_) } | MetaGoal::All => {
                has_all_title_metrics
                    && self
                        .episode_imdb_ratings
                        .as_ref()
                        .is_some_and(|eps| !eps.is_empty())
            }
        }
    }
}

fn merge_meta_response(raw: &mut RawMetaResult, meta: MetaResponse) {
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
    if raw.tomatometer.is_none() && meta.tomatometer.is_some() {
        raw.tomatometer = meta.tomatometer;
    }
    if raw.popcornmeter.is_none() && meta.popcornmeter.is_some() {
        raw.popcornmeter = meta.popcornmeter;
    }
    if raw.metacritic_score.is_none() && meta.metacritic_score.is_some() {
        raw.metacritic_score = meta.metacritic_score;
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
                    merge_meta_response(&mut raw, meta);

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

        // 1. Save title meta (IMDb, Rotten Tomatoes, Metacritic)
        if raw.imdb_id.is_some()
            || raw.overall_imdb_rating.is_some()
            || raw.tomatometer.is_some()
            || raw.popcornmeter.is_some()
            || raw.metacritic_score.is_some()
        {
            let title_meta = TitleMetaRecord {
                imdb_id: raw.imdb_id.clone(),
                overall_imdb_rating: raw.overall_imdb_rating,
                tomatometer: raw.tomatometer,
                popcornmeter: raw.popcornmeter,
                metacritic_score: raw.metacritic_score,
            };
            if let Err(e) = meta_repo
                .save_title_meta(mtype_str, tmdb_id, &title_meta, DEFAULT_CACHE_TTL_SECS)
                .await
            {
                tracing::warn!("[MetaEnricher] Failed to preheat title meta: {e}");
            }
        }

        // 2. Save episode ratings for TV season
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
                let title_meta = cached_title_meta.unwrap();
                return Ok(RatingItemResult {
                    media_type,
                    tmdb_id,
                    s: season,
                    imdb_id: title_meta.imdb_id,
                    overall_imdb_rating: title_meta.overall_imdb_rating,
                    episode_imdb_ratings: cached_ep_ratings,
                    tomatometer: title_meta.tomatometer,
                    popcornmeter: title_meta.popcornmeter,
                    metacritic_score: title_meta.metacritic_score,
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
                tomatometer: raw.tomatometer,
                popcornmeter: raw.popcornmeter,
                metacritic_score: raw.metacritic_score,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dad_local_core::{PopcornmeterState, TomatometerState};

    #[test]
    fn satisfies_requires_all_title_metrics_before_early_break() {
        let mut raw = RawMetaResult {
            imdb_id: Some("tt1234567".to_string()),
            overall_imdb_rating: Some(8.4),
            ..Default::default()
        };

        // IMDb alone must NOT trigger early break when RT/Metacritic are still missing
        assert!(!raw.satisfies(MetaGoal::Ratings { season: None }));

        raw.tomatometer = Some(TomatometerRating {
            score: 91,
            state: TomatometerState::CertifiedFresh,
        });
        assert!(!raw.satisfies(MetaGoal::Ratings { season: None }));

        raw.popcornmeter = Some(PopcornmeterRating {
            score: 88,
            state: PopcornmeterState::VerifiedHot,
        });
        assert!(!raw.satisfies(MetaGoal::Ratings { season: None }));

        raw.metacritic_score = Some(82);
        assert!(raw.satisfies(MetaGoal::Ratings { season: None }));

        // Season / All goals still require non-empty episode ratings
        assert!(!raw.satisfies(MetaGoal::Ratings { season: Some(1) }));
        assert!(!raw.satisfies(MetaGoal::All));

        raw.episode_imdb_ratings = Some(BTreeMap::from([(1, 8.7)]));
        assert!(raw.satisfies(MetaGoal::Ratings { season: Some(1) }));
        assert!(raw.satisfies(MetaGoal::All));
    }

    #[test]
    fn merge_meta_response_combines_partial_addons_without_overwriting() {
        let mut raw = RawMetaResult::default();

        // Addon 1: IMDb + episode 1
        merge_meta_response(
            &mut raw,
            MetaResponse {
                imdb_id: Some("tt111".to_string()),
                overall_imdb_rating: Some(8.1),
                episode_imdb_ratings: Some(BTreeMap::from([(1, 8.5)])),
                tomatometer: None,
                popcornmeter: None,
                metacritic_score: None,
            },
        );
        assert!(!raw.satisfies(MetaGoal::Ratings { season: Some(1) }));

        // Addon 2: RT + Metacritic + overlapping episode 1 + new episode 2
        merge_meta_response(
            &mut raw,
            MetaResponse {
                imdb_id: Some("tt222".to_string()),
                overall_imdb_rating: Some(7.0),
                episode_imdb_ratings: Some(BTreeMap::from([(1, 7.2), (2, 8.9)])),
                tomatometer: Some(TomatometerRating {
                    score: 94,
                    state: TomatometerState::Fresh,
                }),
                popcornmeter: Some(PopcornmeterRating {
                    score: 90,
                    state: PopcornmeterState::VerifiedHot,
                }),
                metacritic_score: Some(85),
            },
        );

        assert!(raw.satisfies(MetaGoal::Ratings { season: Some(1) }));
        assert_eq!(raw.imdb_id.as_deref(), Some("tt111"));
        assert_eq!(raw.overall_imdb_rating, Some(8.1));
        assert_eq!(raw.tomatometer.as_ref().map(|r| r.score), Some(94));
        assert_eq!(raw.popcornmeter.as_ref().map(|r| r.score), Some(90));
        assert_eq!(raw.metacritic_score, Some(85));
        assert_eq!(
            raw.episode_imdb_ratings,
            Some(BTreeMap::from([(1, 8.5), (2, 8.9)]))
        );
    }
}
