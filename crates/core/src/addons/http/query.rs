//! The HTTP half of the DAD query contract: one GET per capability, shaped as
//! `{baseUrl}/{segment}/{media_type}/{tmdb_id}[/{season}[/{episode}]]`.
//!
//! The three capabilities differ only in their contract segment, their timeout,
//! and the noun their payload goes by in an error message, so they share one
//! request step and each contributes a short wrapper over it.
//!
//! This file stays separate from [`crate::addons::local::query`] even though the
//! two agree on the payloads they return: HTTP and stdio JSON-RPC have their own
//! reasons to change (a pinned client and URL validation here, a child process
//! and its protocol framing there), so they are two implementations of one
//! external contract rather than one implementation written twice.

use dad_local_core::{
    validate_meta_response, validate_stream_items, validate_subtitle_items, DadRequest, MediaType,
    MetaResponse, StreamItem, SubtitleItem, Validation,
};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde_json::Value;
use std::time::Duration;

use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

/// One DAD GET endpoint: its contract segment, its timeout, and the noun its
/// payload is named by when a response violates the contract.
#[derive(Clone, Copy)]
struct Endpoint {
    segment: &'static str,
    timeout: Duration,
    noun: &'static str,
}

const META: Endpoint = Endpoint {
    segment: "meta",
    timeout: Duration::from_millis(3500),
    noun: "meta response",
};

const STREAMS: Endpoint = Endpoint {
    segment: "streams",
    timeout: Duration::from_secs(10),
    noun: "stream items",
};

const SUBTITLES: Endpoint = Endpoint {
    segment: "subtitles",
    timeout: Duration::from_millis(3500),
    noun: "subtitle items",
};

/// `{clean_base}/{segment}/{movie|tv}/{tmdb_id}[/{season}[/{episode}]]`.
///
/// Season and episode are appended for TV only, and episode only when season is
/// present - the same shape the contract's four cases describe.
fn contract_path(segment: &str, clean_base: &str, req: &DadRequest) -> String {
    match (req.media_type, req.s, req.e) {
        (MediaType::Movie, _, _) => format!("{clean_base}/{segment}/movie/{}", req.tmdb_id),
        (MediaType::Tv, Some(s), Some(e)) => {
            format!("{clean_base}/{segment}/tv/{}/{s}/{e}", req.tmdb_id)
        }
        (MediaType::Tv, Some(s), None) => {
            format!("{clean_base}/{segment}/tv/{}/{s}", req.tmdb_id)
        }
        (MediaType::Tv, None, _) => format!("{clean_base}/{segment}/tv/{}", req.tmdb_id),
    }
}

/// One request from `req.validate()` to a contract-checked payload: build the
/// path, attach the API key, run it through the outbound guard, turn a non-2xx
/// body into the addon's own message, then hand the body to the capability's
/// validator. `validate` is the only part that differs per capability.
async fn dad_get(
    base_url: &str,
    req: &DadRequest,
    endpoint: Endpoint,
    validate: impl Fn(&Value) -> Validation,
    policy: OutboundPolicy,
) -> Result<Value> {
    req.validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let clean_base = base_url.trim_end_matches('/');

    let mut headers = HeaderMap::new();
    if let Some(auth_key) = &req.auth {
        let bearer = format!("Bearer {}", auth_key.trim());
        let hv = HeaderValue::from_str(&bearer).map_err(|e| {
            AppError::Validation(format!("Invalid characters in API key header: {e}"))
        })?;
        headers.insert(AUTHORIZATION, hv);
    }

    let resp = crate::net::safe_get_or_post(
        reqwest::Method::GET,
        &contract_path(endpoint.segment, clean_base, req),
        Some(headers),
        None,
        Some(endpoint.timeout),
        policy,
    )
    .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        let msg = if let Ok(val) = serde_json::from_str::<Value>(&body_text) {
            val.get("error")
                .and_then(|e| e.get("message").or_else(|| e.get("error_message")))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or(body_text)
        } else if !body_text.is_empty() {
            body_text
        } else {
            format!("HTTP error {status}")
        };
        return Err(AppError::AddonExecution {
            addon_id: clean_base.to_string(),
            message: msg,
        });
    }

    let res_val: Value = resp.json().await?;
    let check = validate(&res_val);
    if !check.valid {
        return Err(AppError::AddonExecution {
            addon_id: clean_base.to_string(),
            message: format!(
                "HTTP {} contract violation: {}",
                endpoint.noun,
                check.errors.join("; ")
            ),
        });
    }

    Ok(res_val)
}

pub struct HttpMetaClient;

impl HttpMetaClient {
    /// Query metadata enrichment from an HTTP DAD addon adhering strictly to the dad-sdk GET contract:
    /// GET {baseUrl}/meta/{media_type}/{tmdb_id}[/{season}[/{episode}]]
    pub async fn fetch_meta(
        base_url: &str,
        req: &DadRequest,
        policy: OutboundPolicy,
    ) -> Result<MetaResponse> {
        let val = dad_get(base_url, req, META, validate_meta_response, policy).await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

pub struct HttpStreamsClient;

impl HttpStreamsClient {
    /// Query streams from an HTTP DAD addon adhering strictly to the dad-sdk GET contract:
    /// GET {baseUrl}/streams/{media_type}/{tmdb_id}[/{season}[/{episode}]]
    pub async fn fetch_streams(
        base_url: &str,
        req: &DadRequest,
        policy: OutboundPolicy,
    ) -> Result<Vec<StreamItem>> {
        let val = dad_get(
            base_url,
            req,
            STREAMS,
            |v| validate_stream_items(v, None),
            policy,
        )
        .await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

pub struct HttpSubtitlesClient;

impl HttpSubtitlesClient {
    /// Query subtitles from an HTTP DAD addon adhering strictly to the dad-sdk GET contract:
    /// GET {baseUrl}/subtitles/{media_type}/{tmdb_id}[/{season}[/{episode}]]
    pub async fn fetch_subtitles(
        base_url: &str,
        req: &DadRequest,
        policy: OutboundPolicy,
    ) -> Result<Vec<SubtitleItem>> {
        let val = dad_get(base_url, req, SUBTITLES, validate_subtitle_items, policy).await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(media_type: MediaType, s: Option<u32>, e: Option<u32>) -> DadRequest {
        DadRequest {
            tmdb_id: 550,
            media_type,
            s,
            e,
            auth: None,
        }
    }

    /// The path grammar is the contract's, and it is the one thing all three
    /// capabilities share, so it is pinned here rather than three times over.
    #[test]
    fn contract_path_follows_the_four_contract_cases() {
        assert_eq!(
            contract_path("meta", "http://addon", &req(MediaType::Movie, None, None)),
            "http://addon/meta/movie/550"
        );
        assert_eq!(
            contract_path("streams", "http://addon", &req(MediaType::Tv, None, None)),
            "http://addon/streams/tv/550"
        );
        assert_eq!(
            contract_path(
                "subtitles",
                "http://addon",
                &req(MediaType::Tv, Some(2), None)
            ),
            "http://addon/subtitles/tv/550/2"
        );
        assert_eq!(
            contract_path(
                "meta",
                "http://addon",
                &req(MediaType::Tv, Some(2), Some(3))
            ),
            "http://addon/meta/tv/550/2/3"
        );
    }

    /// Season and episode are TV fields: a movie ignores them, and so does an
    /// episode that arrives without a season.
    #[test]
    fn contract_path_ignores_season_and_episode_for_a_movie() {
        assert_eq!(
            contract_path(
                "meta",
                "http://addon",
                &req(MediaType::Movie, Some(2), Some(3))
            ),
            "http://addon/meta/movie/550"
        );
        assert_eq!(
            contract_path("meta", "http://addon", &req(MediaType::Tv, None, Some(3))),
            "http://addon/meta/tv/550"
        );
    }
}
