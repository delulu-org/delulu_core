use dad_local_core::{MediaType, SubtitleItem};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaTypeParam {
    Movie,
    Tv,
    All,
}

impl MediaTypeParam {
    pub const fn as_str(&self) -> &'static str {
        match self {
            MediaTypeParam::Movie => "movie",
            MediaTypeParam::Tv => "tv",
            MediaTypeParam::All => "all",
        }
    }

    pub fn to_media_type(&self) -> Result<MediaType, crate::error::AppError> {
        match self {
            MediaTypeParam::Movie => Ok(MediaType::Movie),
            MediaTypeParam::Tv => Ok(MediaType::Tv),
            MediaTypeParam::All => Err(crate::error::AppError::Validation(
                "Media type 'all' is only valid for multi-title metadata queries with explicit item prefixes (e.g. 'movie:550,tv:1396').".into(),
            )),
        }
    }
}

impl TryFrom<MediaTypeParam> for MediaType {
    type Error = crate::error::AppError;

    fn try_from(p: MediaTypeParam) -> Result<Self, Self::Error> {
        p.to_media_type()
    }
}

impl std::fmt::Display for MediaTypeParam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MediaTypeParam::Movie => write!(f, "movie"),
            MediaTypeParam::Tv => write!(f, "tv"),
            MediaTypeParam::All => write!(f, "all"),
        }
    }
}

impl std::str::FromStr for MediaTypeParam {
    type Err = crate::error::AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "movie" => Ok(MediaTypeParam::Movie),
            "tv" => Ok(MediaTypeParam::Tv),
            "all" | "mixed" | "any" | "multi" => Ok(MediaTypeParam::All),
            other => Err(crate::error::AppError::Validation(format!(
                "Invalid media_type '{other}'. Supported: 'movie', 'tv', 'all'"
            ))),
        }
    }
}

/// Strong typing for stream kind: direct playable vs torrent p2p.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamKind {
    Direct,
    Torrent,
}

impl From<dad_local_core::DadStreamType> for StreamKind {
    fn from(t: dad_local_core::DadStreamType) -> Self {
        match t {
            dad_local_core::DadStreamType::Direct => StreamKind::Direct,
            dad_local_core::DadStreamType::Torrent => StreamKind::Torrent,
        }
    }
}

impl std::fmt::Display for StreamKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamKind::Direct => write!(f, "direct"),
            StreamKind::Torrent => write!(f, "torrent"),
        }
    }
}

/// A per-addon failure observed while serving one aggregated request.
///
/// Aggregators fan out to every capable addon and keep whatever comes back. The
/// survivors are indistinguishable from success on their own: an empty trailer
/// list means "found nothing" *or* "the trailer addon is broken", and a caller
/// had no way to tell the two apart. Every aggregated response therefore carries
/// the failures that happened alongside the data that arrived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonFailure {
    /// The addon that failed.
    pub addon_id: String,
    /// Its display name, so a client can name it without a second lookup.
    pub addon_name: String,
    /// Which capability was being served: "meta" | "streams" | "subtitles".
    pub capability: String,
    /// Human-readable reason (query error, missing/tampered binary, timeout).
    pub message: String,
}

/// Clean, lightweight UI shelf representation of a stream candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiStreamItem {
    /// Human-friendly display title (e.g. "Server 1 - 1080p [65 seeders]").
    pub title: String,
    /// Originating addon human-friendly display name (e.g. "Public Domain", "Torrentio").
    pub addon_name: String,
    /// Stream kind: "direct" or "torrent".
    pub stream_type: StreamKind,
    /// Playable URL: direct CDN URL or local proxy stream URL. None for raw torrent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playback_url: Option<String>,
    /// Torrent info hash (if stream_type == "torrent").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info_hash: Option<String>,
    /// Torrent file index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_idx: Option<u64>,
    /// Reported seeders.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seeders: Option<u64>,
    /// Tracker announce URLs for torrent items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trackers: Option<Vec<String>>,
    /// Video resolution hint (e.g. "1080p", "4K").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Container/format hint (e.g. "mp4", "mkv", "hls").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_format: Option<String>,
    /// Video codec (e.g. "HEVC", "AV1").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// HDR format (e.g. "HDR10", "Dolby Vision").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hdr_format: Option<String>,
    /// Audio format (e.g. "Dolby Atmos", "AAC").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_format: Option<String>,
    /// Audio language tags (e.g. ["en", "bn"]).
    pub audio_languages: Vec<String>,
    /// File size in gigabytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_gb: Option<f64>,
    /// Human-friendly formatted size badge (e.g. "2.40 GB", "850 MB").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_size: Option<String>,
}

/// Clean UI representation of a subtitle link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSubtitleItem {
    pub id: String,
    /// Display name of the addon that supplied this subtitle.
    pub source: String,
    pub url: String,
    pub lang_code: String,
    pub language: String,
    pub title: String,
    pub format: String,
}

impl UiSubtitleItem {
    /// Convert an addon's subtitle items into clean UI subtitle items.
    ///
    /// Invalid URLs are dropped individually; the rest of the addon's response
    /// still stands. Valid URLs are trimmed so deduplication compares canonical URLs.
    pub(crate) fn collect(
        addon_id: &str,
        addon_name: &str,
        items: impl IntoIterator<Item = SubtitleItem>,
    ) -> Vec<Self> {
        items
            .into_iter()
            .filter_map(|item| {
                let url = item.url.trim();
                if !crate::net::is_valid_media_url(url) {
                    tracing::warn!(
                        "[Orchestrator] Discarding invalid subtitle URL from addon '{}' ({}): {}",
                        addon_name,
                        addon_id,
                        item.url
                    );
                    return None;
                }

                Some(Self {
                    id: item.id,
                    source: addon_name.to_string(),
                    url: url.to_string(),
                    lang_code: item.lang_code,
                    language: item.language,
                    title: item.title,
                    format: format!("{:?}", item.format).to_lowercase(),
                })
            })
            .collect()
    }

    /// Deduplicate subtitle items globally by trimmed URL (first arrived wins).
    ///
    /// Same `lang_code` with different URLs survives; identical URLs are dropped
    /// regardless of originating addon or track id.
    #[cfg(test)]
    pub(crate) fn dedupe_by_url(items: impl IntoIterator<Item = Self>) -> Vec<Self> {
        let mut seen_urls = std::collections::HashSet::new();
        items
            .into_iter()
            .filter(|item| seen_urls.insert(item.url.trim().to_string()))
            .collect()
    }
}

/// Clean UI representation of metadata enrichment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiMetaResponse {
    pub tmdb_id: u32,
    pub media_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imdb_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overall_imdb_rating: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode_imdb_ratings: Option<BTreeMap<u32, f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tomatometer: Option<dad_local_core::TomatometerRating>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub popcornmeter: Option<dad_local_core::PopcornmeterRating>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metacritic_score: Option<u8>,
    /// Per-addon failures that happened while collecting this response. Never
    /// cached: a cached reply describes data that was already gathered, so it has
    /// no live failures to report.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<AddonFailure>,
}



#[cfg(test)]
mod tests {
    use super::UiSubtitleItem;
    use dad_local_core::{SubtitleFormat, SubtitleItem};

    fn track(source: &str, id: &str, lang_code: &str, url: &str, title: &str) -> UiSubtitleItem {
        UiSubtitleItem {
            id: id.to_string(),
            source: source.to_string(),
            url: url.to_string(),
            lang_code: lang_code.to_string(),
            language: "English".to_string(),
            title: title.to_string(),
            format: "vtt".to_string(),
        }
    }

    #[test]
    fn dedupe_preserves_language_variants_with_different_urls() {
        let tracks = vec![
            track("addon", "en", "en", "https://cdn/en.vtt", "English"),
            track("addon", "en", "en", "https://cdn/en-sdh.vtt", "English SDH"),
        ];

        let out = UiSubtitleItem::dedupe_by_url(tracks);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].url, "https://cdn/en.vtt");
        assert_eq!(out[1].url, "https://cdn/en-sdh.vtt");
    }

    #[test]
    fn dedupe_drops_duplicate_url_within_addon() {
        let by_url = vec![
            track("addon", "en-a", "en", "https://cdn/en.vtt", "English"),
            track("addon", "en-b", "en", "  https://cdn/en.vtt  ", "English Copy"),
        ];
        let out = UiSubtitleItem::dedupe_by_url(by_url);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "en-a");
    }

    #[test]
    fn dedupe_drops_duplicate_url_across_addons_first_wins() {
        let tracks = vec![
            track("Addon A", "en-a", "en", "https://cdn/en.vtt", "English"),
            track("Addon B", "en-b", "en", "https://cdn/en.vtt", "English"),
            track("Addon B", "es-b", "es", "https://cdn/es.srt", "Spanish"),
        ];

        let out = UiSubtitleItem::dedupe_by_url(tracks);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].source, "Addon A");
        assert_eq!(out[1].source, "Addon B");
    }

    #[test]
    fn collect_discards_invalid_urls_without_dropping_valid_ones() {
        let items = vec![
            SubtitleItem {
                id: "bad".to_string(),
                url: "javascript:alert(1)".to_string(),
                lang_code: "en".to_string(),
                language: "English".to_string(),
                title: "Bad".to_string(),
                format: SubtitleFormat::Vtt,
                provider: None,
            },
            SubtitleItem {
                id: "ok".to_string(),
                url: "  https://cdn/ok.vtt  ".to_string(),
                lang_code: "en".to_string(),
                language: "English".to_string(),
                title: "Good".to_string(),
                format: SubtitleFormat::Vtt,
                provider: Some("Provider".to_string()),
            },
        ];

        let out = UiSubtitleItem::collect("addon.id", "Addon Name", items);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "ok");
        assert_eq!(out[0].source, "Addon Name");
        assert_eq!(out[0].url, "https://cdn/ok.vtt");
    }
}
