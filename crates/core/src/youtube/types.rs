use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct InnertubeContext {
    pub client: InnertubeClient,
}

#[derive(Debug, Clone, Serialize)]
pub struct InnertubeClient {
    #[serde(rename = "clientName")]
    pub client_name: String,
    #[serde(rename = "clientVersion")]
    pub client_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hl: Option<String>,
    #[serde(rename = "timeZone", skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(rename = "utcOffsetMinutes", skip_serializing_if = "Option::is_none")]
    pub utc_offset_minutes: Option<i32>,
    #[serde(rename = "androidSdkVersion", skip_serializing_if = "Option::is_none")]
    pub android_sdk_version: Option<i32>,
    #[serde(rename = "osName", skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[serde(rename = "osVersion", skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(rename = "deviceMake", skip_serializing_if = "Option::is_none")]
    pub device_make: Option<String>,
    #[serde(rename = "deviceModel", skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(rename = "userAgent", skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlayerRequest {
    pub context: InnertubeContext,
    #[serde(rename = "videoId")]
    pub video_id: String,
    #[serde(rename = "playbackContext", skip_serializing_if = "Option::is_none")]
    pub playback_context: Option<PlaybackContext>,
    #[serde(rename = "contentCheckOk")]
    pub content_check_ok: bool,
    #[serde(rename = "racyCheckOk")]
    pub racy_check_ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybackContext {
    #[serde(rename = "contentPlaybackContext")]
    pub content_playback_context: ContentPlaybackContext,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContentPlaybackContext {
    #[serde(rename = "html5Preference")]
    pub html5_preference: String,
    #[serde(rename = "signatureTimestamp", skip_serializing_if = "Option::is_none")]
    pub signature_timestamp: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct PlayerResponse {
    #[serde(rename = "videoDetails")]
    pub video_details: Option<VideoDetails>,
    #[serde(rename = "streamingData")]
    pub streaming_data: Option<StreamingData>,
    #[serde(rename = "playabilityStatus")]
    pub playability_status: Option<PlayabilityStatus>,
}

#[derive(Debug, Deserialize)]
pub struct VideoDetails {
    #[serde(rename = "videoId")]
    pub video_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StreamingData {
    #[serde(rename = "adaptiveFormats")]
    pub adaptive_formats: Option<Vec<FormatData>>,
    #[serde(rename = "formats")]
    pub formats: Option<Vec<FormatData>>,
    #[serde(rename = "hlsManifestUrl")]
    pub hls_manifest_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FormatData {
    pub itag: Option<i32>,
    pub url: Option<String>,
    #[serde(rename = "signatureCipher")]
    pub signature_cipher: Option<String>,
    #[serde(rename = "mimeType")]
    pub mime_type: Option<String>,
    pub bitrate: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct PlayabilityStatus {
    pub status: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FormatInfo {
    pub itag: i32,
    pub mime_type: String,
    pub bitrate: Option<u32>,
    pub is_video: bool,
    pub is_audio: bool,
    pub is_mp4: bool,
    pub url: Option<String>,
    pub signature_cipher: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractedVideo {
    pub hls_manifest_url: Option<String>,
    pub formats: Vec<FormatInfo>,
}

/// Persisted in SQLite `media_response_cache` for 1 hour under `yt:extract:{video_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedExtractedUrls {
    pub hls_manifest_url: Option<String>,
    pub video_urls: Vec<String>,
    pub audio_url: Option<String>,
    pub expires_at: i64,
}
