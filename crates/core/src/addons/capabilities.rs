use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedCapabilities {
    pub has_meta: bool,
    pub has_direct_stream: bool,
    pub has_torrent: bool,
    pub has_subtitle: bool,
    pub capabilities: Vec<String>,
}

/// Extract standardized capability flags and array from any addon manifest JSON.
/// Supports both local DAD addons and remote HTTP DAD addons.
pub fn extract_capabilities(manifest_val: &Value) -> ExtractedCapabilities {
    let mut caps_list = Vec::new();

    if let Some(caps_arr) = manifest_val.get("capabilities").and_then(|v| v.as_array()) {
        for cap in caps_arr {
            if let Some(s) = cap.as_str() {
                let trimmed = s.trim().to_lowercase();
                if !trimmed.is_empty() && !caps_list.contains(&trimmed) {
                    caps_list.push(trimmed);
                }
            }
        }
    }

    let has_meta = caps_list.iter().any(|c| c == "meta");
    let has_direct_stream = caps_list
        .iter()
        .any(|c| c == "direct_stream" || c == "stream");
    let has_torrent = caps_list.iter().any(|c| c == "torrent");
    let has_subtitle = caps_list
        .iter()
        .any(|c| c == "subtitle" || c == "subtitles");

    ExtractedCapabilities {
        has_meta,
        has_direct_stream,
        has_torrent,
        has_subtitle,
        capabilities: caps_list,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedApiKeyGate {
    pub required: bool,
    pub page_url: Option<String>,
}

/// Extract API key requirement and page URL from any addon manifest (supports snake_case and camelCase).
pub fn extract_api_key_gate(manifest_val: &Value) -> ExtractedApiKeyGate {
    let gate_obj = manifest_val
        .get("api_key")
        .or_else(|| manifest_val.get("apiKey"));
    if let Some(obj) = gate_obj {
        let required = obj
            .get("required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let page_url = obj
            .get("page_url")
            .or_else(|| obj.get("pageUrl"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        ExtractedApiKeyGate { required, page_url }
    } else {
        ExtractedApiKeyGate {
            required: false,
            page_url: None,
        }
    }
}
