use anyhow::Result;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use wreq::Client;

const MERIYAH_JS: &str = include_str!("js/meriyah.js");
const SOLVER_JS: &str = include_str!("js/yt.solver.core.js");

pub struct JsChallengeOutput {
    pub sig_specs: HashMap<usize, Vec<usize>>,
    pub n_results: HashMap<String, String>,
}

pub struct JsChallengeSolver;

impl JsChallengeSolver {
    pub fn solve(
        player_js: &str,
        sig_lengths: &[usize],
        n_challenges: &[String],
    ) -> Result<JsChallengeOutput> {
        use rquickjs::{Context, Runtime};

        let mut requests = Vec::new();
        if !sig_lengths.is_empty() {
            let dummy_challenges: Vec<String> = sig_lengths
                .iter()
                .map(|&len| {
                    (0..len)
                        .map(|i| char::from_u32(i as u32).unwrap_or('\0'))
                        .collect()
                })
                .collect();
            requests.push(json!({
                "type": "sig",
                "challenges": dummy_challenges
            }));
        }
        if !n_challenges.is_empty() {
            requests.push(json!({
                "type": "n",
                "challenges": n_challenges
            }));
        }

        if requests.is_empty() {
            return Ok(JsChallengeOutput {
                sig_specs: HashMap::new(),
                n_results: HashMap::new(),
            });
        }

        let data = json!({
            "type": "player",
            "player": player_js,
            "requests": requests,
            "output_preprocessed": true
        });
        let data_str = serde_json::to_string(&data)?;

        let script = format!(
            "{MERIYAH_JS}\n\
             Object.assign(globalThis, lib);\n\
             {SOLVER_JS}\n\
             JSON.stringify(jsc({data_str}))"
        );

        let runtime = Runtime::new()?;
        let ctx = Context::full(&runtime)?;
        let result_str: String = ctx.with(|ctx| ctx.eval(script.as_bytes()))?;
        let result: Value = serde_json::from_str(&result_str)?;

        let mut sig_specs = HashMap::new();
        let mut n_results = HashMap::new();

        if let Some(responses) = result.get("responses").and_then(|r| r.as_array()) {
            for response in responses {
                if response.get("type").and_then(|t| t.as_str()) != Some("result") {
                    continue;
                }
                if let Some(data) = response.get("data").and_then(|d| d.as_object()) {
                    for (challenge, value) in data {
                        let Some(result_str) = value.as_str() else {
                            continue;
                        };
                        if challenge.len() > 1 && challenge.chars().next() == Some('\0') {
                            let spec: Vec<usize> =
                                result_str.chars().map(|c| c as usize).collect();
                            if spec.len() == challenge.len() {
                                sig_specs.insert(challenge.len(), spec);
                            }
                        } else if !challenge.is_empty() && result_str != challenge {
                            n_results.insert(challenge.clone(), result_str.to_string());
                        }
                    }
                }
            }
        }

        Ok(JsChallengeOutput {
            sig_specs,
            n_results,
        })
    }
}

pub fn solve_sig(encrypted_sig: &str, spec: &[usize]) -> String {
    let chars: Vec<char> = encrypted_sig.chars().collect();
    spec.iter().filter_map(|&i| chars.get(i)).collect()
}

pub fn extract_player_url(html: &str) -> Option<String> {
    static RE_PLAYER_JS_URL: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r#"PLAYER_JS_URL"\s*:\s*"([^"]+)""#).expect("valid regex")
    });
    static RE_PLAYER_ID: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"/s/player/([a-fA-F0-9]{8,})/").expect("valid regex")
    });

    if let Some(m) = RE_PLAYER_JS_URL.captures(html) {
        let path = m.get(1)?.as_str();
        if path.starts_with("http") {
            return Some(path.to_string());
        }
        return Some(format!("https://www.youtube.com{path}"));
    }

    let player_id = RE_PLAYER_ID.captures(html)?.get(1)?.as_str();
    Some(format!(
        "https://www.youtube.com/s/player/{player_id}/player_ias.vflset/en_US/base.js"
    ))
}

pub async fn download_player_js(client: &Client, player_url: &str) -> Result<String> {
    static PLAYER_JS_CACHE: std::sync::LazyLock<std::sync::Mutex<Vec<(String, String)>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

    {
        let cache = PLAYER_JS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, body)) = cache.iter().find(|(u, _)| u == player_url) {
            return Ok(body.clone());
        }
    }

    let body = client.get(player_url).send().await?.text().await?;
    {
        let mut cache = PLAYER_JS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if !cache.iter().any(|(u, _)| u == player_url) {
            if cache.len() >= 4 {
                cache.remove(0);
            }
            cache.push((player_url.to_string(), body.clone()));
        }
    }
    Ok(body)
}

pub fn extract_n_from_url(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    parsed
        .query_pairs()
        .find(|(k, _)| k == "n")
        .map(|(_, v)| v.to_string())
}

pub fn extract_signature_cipher(signature_cipher: &str) -> Option<(String, String, String)> {
    let params: HashMap<String, String> =
        url::form_urlencoded::parse(signature_cipher.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

    let encrypted_sig = params.get("s")?.clone();
    let param_name = params
        .get("sp")
        .cloned()
        .unwrap_or_else(|| "signature".to_string());
    let base_url = params.get("url")?.clone();

    Some((base_url, encrypted_sig, param_name))
}
