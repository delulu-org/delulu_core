use anyhow::Result;
use futures_util::future::join_all;
use std::collections::HashSet;
use wreq::Client;

use super::parser;
use super::signature::{self, JsChallengeSolver};
use super::types::*;

struct ClientConfig {
    client_name: &'static str,
    client_version: &'static str,
    context_client_name: i32,
    user_agent: Option<&'static str>,
    os_name: Option<&'static str>,
    os_version: Option<&'static str>,
    device_make: Option<&'static str>,
    device_model: Option<&'static str>,
    android_sdk_version: Option<i32>,
}

const VISIONOS: ClientConfig = ClientConfig {
    client_name: "VISIONOS",
    client_version: "1.02",
    context_client_name: 101,
    user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 15_7_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"),
    os_name: Some("visionOS"),
    os_version: Some("26.5.23O471"),
    device_make: Some("Apple"),
    device_model: Some("RealityDevice17,1"),
    android_sdk_version: None,
};

const ANDROID_VR: ClientConfig = ClientConfig {
    client_name: "ANDROID_VR",
    client_version: "1.65.10",
    context_client_name: 28,
    user_agent: Some("com.google.android.apps.youtube.vr.oculus/1.65.10 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip"),
    os_name: Some("Android"),
    os_version: Some("12L"),
    device_make: Some("Oculus"),
    device_model: Some("Quest 3"),
    android_sdk_version: Some(32),
};

const ANDROID: ClientConfig = ClientConfig {
    client_name: "ANDROID",
    client_version: "21.26.364",
    context_client_name: 3,
    user_agent: Some("com.google.android.youtube/21.26.364 (Linux; U; Android 11) gzip"),
    os_name: Some("Android"),
    os_version: Some("11"),
    device_make: None,
    device_model: None,
    android_sdk_version: Some(30),
};

const IOS: ClientConfig = ClientConfig {
    client_name: "IOS",
    client_version: "21.26.4",
    context_client_name: 5,
    user_agent: Some("com.google.ios.youtube/21.26.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)"),
    os_name: Some("iPhone"),
    os_version: Some("18.3.2.22D82"),
    device_make: Some("Apple"),
    device_model: Some("iPhone16,2"),
    android_sdk_version: None,
};

const WEB: ClientConfig = ClientConfig {
    client_name: "WEB",
    client_version: "2.20260708.00.00",
    context_client_name: 1,
    user_agent: None,
    os_name: None,
    os_version: None,
    device_make: None,
    device_model: None,
    android_sdk_version: None,
};

const INNERTUBE_API_URL: &str = "https://www.youtube.com/youtubei/v1/player";

fn build_player_request(video_id: &str, config: &ClientConfig) -> PlayerRequest {
    PlayerRequest {
        context: InnertubeContext {
            client: InnertubeClient {
                client_name: config.client_name.to_string(),
                client_version: config.client_version.to_string(),
                hl: Some("en".to_string()),
                time_zone: Some("UTC".to_string()),
                utc_offset_minutes: Some(0),
                android_sdk_version: config.android_sdk_version,
                os_name: config.os_name.map(str::to_string),
                os_version: config.os_version.map(str::to_string),
                device_make: config.device_make.map(str::to_string),
                device_model: config.device_model.map(str::to_string),
                user_agent: config.user_agent.map(str::to_string),
            },
        },
        video_id: video_id.to_string(),
        playback_context: Some(PlaybackContext {
            content_playback_context: ContentPlaybackContext {
                html5_preference: "HTML5_PREF_WANTS".to_string(),
                signature_timestamp: None,
            },
        }),
        content_check_ok: true,
        racy_check_ok: true,
    }
}

async fn try_client(
    client: &Client,
    video_id: &str,
    config: &ClientConfig,
    api_key: Option<&str>,
    visitor_data: Option<&str>,
) -> Result<PlayerResponse> {
    let url = match api_key {
        Some(key) => format!("{INNERTUBE_API_URL}?key={key}&prettyPrint=false"),
        None => format!("{INNERTUBE_API_URL}?prettyPrint=false"),
    };
    let request = build_player_request(video_id, config);

    let mut req_builder = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header(
            "X-YouTube-Client-Name",
            config.context_client_name.to_string(),
        )
        .header("X-YouTube-Client-Version", config.client_version)
        .header("Origin", "https://www.youtube.com");

    if let Some(ua) = config.user_agent {
        req_builder = req_builder.header("User-Agent", ua);
    }
    if let Some(vd) = visitor_data {
        req_builder = req_builder.header("X-Goog-Visitor-Id", vd);
    }

    let body_str = serde_json::to_string(&request)?;
    let text = req_builder.body(body_str).send().await?.text().await?;
    serde_json::from_str::<PlayerResponse>(&text)
        .map_err(|e| anyhow::anyhow!("Deserialization error: {e}"))
}

pub async fn extract_video(client: &Client, video_id: &str) -> Result<ExtractedVideo> {
    let watch_url = format!("https://www.youtube.com/watch?v={video_id}");
    let html = client.get(&watch_url).send().await?.text().await?;

    let html_response = parser::extract_player_response(&html)
        .ok()
        .and_then(|json| serde_json::from_value::<PlayerResponse>(json).ok());

    let ytcfg = parser::extract_ytcfg(&html);
    let api_key = ytcfg
        .as_ref()
        .and_then(|c| c.get("INNERTUBE_API_KEY")?.as_str());
    let visitor_data = ytcfg
        .as_ref()
        .and_then(|c| c.get("VISITOR_DATA")?.as_str());

    if html.len() < 1000 && ytcfg.is_none() {
        return Err(anyhow::anyhow!(
            "YouTube returned a challenge page instead of video data"
        ));
    }

    let player_url = signature::extract_player_url(&html);
    let all_configs: [&ClientConfig; 5] = [&VISIONOS, &ANDROID_VR, &ANDROID, &IOS, &WEB];
    let client_futs = all_configs
        .iter()
        .map(|cfg| try_client(client, video_id, cfg, api_key, visitor_data));

    let js_fut = async {
        match &player_url {
            Some(purl) => signature::download_player_js(client, purl).await.ok(),
            None => None,
        }
    };

    let (client_results, player_js) = tokio::join!(join_all(client_futs), js_fut);
    let has_js = player_js.is_some();

    let mut best_response: Option<PlayerResponse> = None;
    let mut best_usable: usize = 0;

    for resp in client_results.into_iter().flatten() {
        let (with_url, with_sc) = count_usable_formats(&resp);
        let usable = with_url + if has_js { with_sc } else { 0 };
        if usable > best_usable {
            best_usable = usable;
            best_response = Some(resp);
        }
    }

    if best_response.is_none() {
        best_response = html_response;
    }

    if let (Some(ref mut resp), Some(js)) = (&mut best_response, player_js) {
        if let Some(streaming) = &mut resp.streaming_data {
            decrypt_streaming_data(streaming, js).await;
        }
    }

    let response = best_response
        .ok_or_else(|| anyhow::anyhow!("Failed to extract video info from any YouTube client"))?;

    let (with_url, _) = count_usable_formats(&response);
    if with_url == 0 {
        let status = response
            .playability_status
            .as_ref()
            .and_then(|s| s.status.as_deref())
            .unwrap_or("unknown");
        let reason = response
            .playability_status
            .as_ref()
            .and_then(|s| s.reason.as_deref())
            .unwrap_or("no reason");
        return Err(anyhow::anyhow!(
            "YouTube returned no playable formats (status: {status}, reason: {reason})"
        ));
    }

    let streaming = response
        .streaming_data
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("No streamingData in YouTube response"))?;

    let mut formats = Vec::new();
    for fmt in streaming
        .formats
        .iter()
        .chain(streaming.adaptive_formats.iter())
        .flatten()
    {
        if let Some(info) = parse_format(fmt) {
            formats.push(info);
        }
    }

    Ok(ExtractedVideo {
        hls_manifest_url: streaming.hls_manifest_url.clone(),
        formats,
    })
}

fn count_usable_formats(resp: &PlayerResponse) -> (usize, usize) {
    resp.streaming_data
        .as_ref()
        .map(|s| {
            let with_url = s
                .formats
                .iter()
                .chain(s.adaptive_formats.iter())
                .flatten()
                .filter(|f| f.url.is_some())
                .count();
            let with_sc = s
                .formats
                .iter()
                .chain(s.adaptive_formats.iter())
                .flatten()
                .filter(|f| f.signature_cipher.is_some())
                .count();
            (with_url, with_sc)
        })
        .unwrap_or((0, 0))
}

async fn decrypt_streaming_data(streaming: &mut StreamingData, player_js: String) {
    let mut sig_lengths = HashSet::new();
    let mut n_challenges = HashSet::new();

    for fmt in streaming
        .formats
        .iter()
        .chain(streaming.adaptive_formats.iter())
        .flatten()
    {
        if let Some(url) = &fmt.url {
            if let Some(n) = signature::extract_n_from_url(url) {
                n_challenges.insert(n);
            }
        } else if let Some(sc) = &fmt.signature_cipher {
            if let Some((_, encrypted_sig, _)) = signature::extract_signature_cipher(sc) {
                sig_lengths.insert(encrypted_sig.len());
            }
        }
    }

    if sig_lengths.is_empty() && n_challenges.is_empty() {
        return;
    }

    let sig_vec: Vec<usize> = sig_lengths.into_iter().collect();
    let n_vec: Vec<String> = n_challenges.into_iter().collect();

    if let Ok(Ok(output)) = tokio::task::spawn_blocking(move || {
        JsChallengeSolver::solve(&player_js, &sig_vec, &n_vec)
    })
    .await
    {
        for fmt in streaming
            .formats
            .iter_mut()
            .chain(streaming.adaptive_formats.iter_mut())
            .flatten()
        {
            if let Some(sc) = &fmt.signature_cipher {
                if let Some((mut base_url, encrypted_sig, sp)) =
                    signature::extract_signature_cipher(sc)
                {
                    if let Some(spec) = output.sig_specs.get(&encrypted_sig.len()) {
                        let decrypted = signature::solve_sig(&encrypted_sig, spec);
                        base_url = format!("{base_url}&{sp}={decrypted}");
                    }
                    if let Some(n_val) = signature::extract_n_from_url(&base_url) {
                        if let Some(n_result) = output.n_results.get(&n_val) {
                            base_url = set_url_param(&base_url, "n", n_result);
                        }
                    }
                    fmt.url = Some(base_url);
                }
            } else if let Some(url) = &fmt.url {
                if let Some(n_val) = signature::extract_n_from_url(url) {
                    if let Some(n_result) = output.n_results.get(&n_val) {
                        fmt.url = Some(set_url_param(url, "n", n_result));
                    }
                }
            }
        }
    }
}

fn set_url_param(url: &str, key: &str, value: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(url) {
        let new_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .filter(|(k, _)| k != key)
            .collect();
        parsed.query_pairs_mut().clear();
        for (k, v) in &new_pairs {
            parsed.query_pairs_mut().append_pair(k, v);
        }
        parsed.query_pairs_mut().append_pair(key, value);
        parsed.to_string()
    } else {
        format!("{url}&{key}={value}")
    }
}

fn parse_format(fmt: &FormatData) -> Option<FormatInfo> {
    let mime = fmt.mime_type.as_deref()?.to_string();
    let is_video = mime.starts_with("video/");
    let is_audio = mime.starts_with("audio/");
    let is_mp4 = mime.starts_with("video/mp4") || mime.starts_with("audio/mp4");

    Some(FormatInfo {
        itag: fmt.itag.unwrap_or(0),
        mime_type: mime,
        bitrate: fmt.bitrate,
        is_video,
        is_audio,
        is_mp4,
        url: fmt.url.clone(),
        signature_cipher: fmt.signature_cipher.clone(),
    })
}
