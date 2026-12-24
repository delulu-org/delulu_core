//! DAD Contract Dispatcher for JavaScript Addons.
//!
//! Executes `getStreams`, `getMeta`, and `getSubtitles` inside the isolated
//! QuickJS sandbox, validating arguments and parsing output into DAD structs.

use dad_local_core::{DadRequest, MetaResponse, StreamItem, SubtitleItem};
use serde_json::{json, Value};
use std::time::Duration;

use crate::addons::js::runtime::engine::JsEngine;
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;

/// Per-addon JS watchdog ceilings aligned with HTTP and Local RPC timeouts.
pub const META_WATCHDOG_TIMEOUT: Duration = Duration::from_millis(3500);
pub const STREAMS_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(10);
pub const SUBTITLES_WATCHDOG_TIMEOUT: Duration = Duration::from_millis(3500);

/// Executes the `getStreams` handler of a JavaScript addon bundle with the streams watchdog timeout.
pub async fn execute_streams(
    engine: &JsEngine,
    bundle_code: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<Vec<StreamItem>> {
    execute_streams_with_timeout(
        engine,
        bundle_code,
        req,
        policy,
        addon_id,
        STREAMS_WATCHDOG_TIMEOUT,
    )
    .await
}

/// Executes the `getStreams` handler of a JavaScript addon bundle with an explicit watchdog timeout.
pub async fn execute_streams_with_timeout(
    engine: &JsEngine,
    bundle_code: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
    timeout: Duration,
) -> Result<Vec<StreamItem>> {
    let raw_json = execute_handler(
        engine,
        bundle_code,
        "getStreams",
        req,
        policy,
        addon_id,
        timeout,
    )
    .await?;
    normalize_and_parse_streams(&raw_json, addon_id)
}

/// Executes the `getMeta` handler of a JavaScript addon bundle.
pub async fn execute_meta(
    engine: &JsEngine,
    bundle_code: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<MetaResponse> {
    let raw_json = execute_handler(
        engine,
        bundle_code,
        "getMeta",
        req,
        policy,
        addon_id,
        META_WATCHDOG_TIMEOUT,
    )
    .await?;
    let val: Value = serde_json::from_str(&raw_json).map_err(|e| AppError::AddonExecution {
        addon_id: addon_id.to_string(),
        message: format!("Failed to parse getMeta response: {e}"),
    })?;

    if val.is_null() {
        return Ok(MetaResponse::default());
    }

    serde_json::from_value(val).map_err(|e| AppError::AddonExecution {
        addon_id: addon_id.to_string(),
        message: format!("Meta response violated DAD contract: {e}"),
    })
}

/// Executes the `getSubtitles` handler of a JavaScript addon bundle.
pub async fn execute_subtitles(
    engine: &JsEngine,
    bundle_code: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
) -> Result<Vec<SubtitleItem>> {
    let raw_json = execute_handler(
        engine,
        bundle_code,
        "getSubtitles",
        req,
        policy,
        addon_id,
        SUBTITLES_WATCHDOG_TIMEOUT,
    )
    .await?;
    serde_json::from_str(&raw_json).map_err(|e| AppError::AddonExecution {
        addon_id: addon_id.to_string(),
        message: format!("Subtitles response violated DAD contract: {e}"),
    })
}

async fn execute_handler(
    engine: &JsEngine,
    bundle_code: &str,
    handler_name: &str,
    req: &DadRequest,
    policy: OutboundPolicy,
    addon_id: &str,
    timeout: Duration,
) -> Result<String> {
    let context = engine.create_context(policy, addon_id).await?;
    let code = bundle_code.to_string();
    let handler = handler_name.to_string();
    let id = addon_id.to_string();

    let args_json = json!({
        "tmdb_id": req.tmdb_id,
        "media_type": req.media_type,
        "s": req.s,
        "e": req.e,
        "auth": req.auth,
        // CamelCase aliases for JS ergonomics
        "tmdbId": req.tmdb_id,
        "mediaType": req.media_type,
        "season": req.s,
        "episode": req.e,
        "apiKey": req.auth,
    })
    .to_string();

    let execution = context.async_with(async |ctx| {
        // 1. Evaluate user addon bundle inside an isolated closure
        let wrapped_bundle = format!(
            r#"
            (function() {{
                {code}
            }})();
            "#
        );
        ctx.eval::<(), _>(wrapped_bundle).map_err(|e| {
            AppError::AddonExecution {
                addon_id: id.clone(),
                message: format!("JavaScript bundle execution error: {e}"),
            }
        })?;

        // 2. Locate and invoke target handler with explicit try/catch for rich error diagnostics
        let invoker_script = format!(
            r#"
            (async function() {{
                try {{
                    var mod = (typeof module !== 'undefined' && module.exports) ? module.exports : {{}};
                    if (mod.default && typeof mod.default === 'object') {{
                        mod = mod.default;
                    }}
                    var fn = mod.{handler} || (typeof exports !== 'undefined' && exports.{handler}) || globalThis.{handler};
                    if (typeof fn !== 'function') {{
                        return JSON.stringify({{ error: "Addon does not export required handler '{handler}'" }});
                    }}

                    var args = JSON.parse({args_json:?});
                    var res = await fn(args);
                    return JSON.stringify({{ ok: true, data: res == null ? [] : res }});
                }} catch (e) {{
                    var msg = (e && e.message) ? e.message : String(e);
                    var stack = (e && e.stack) ? ("\n" + e.stack) : "";
                    return JSON.stringify({{ error: msg + stack }});
                }}
            }})()
            "#
        );

        let promise: rquickjs::Promise = ctx.eval(invoker_script).map_err(|e| {
            AppError::AddonExecution {
                addon_id: id.clone(),
                message: format!("Failed to evaluate invoker script for '{handler}': {e}"),
            }
        })?;

        let res_json: String = promise.into_future::<String>().await.map_err(|e| {
            AppError::AddonExecution {
                addon_id: id.clone(),
                message: format!("Promise resolution error during '{handler}': {e}"),
            }
        })?;

        let parsed: serde_json::Value = serde_json::from_str(&res_json).map_err(|e| {
            AppError::AddonExecution {
                addon_id: id.clone(),
                message: format!("Failed to parse invoker output: {e}"),
            }
        })?;

        if let Some(err_msg) = parsed.get("error").and_then(|v| v.as_str()) {
            return Err(AppError::AddonExecution {
                addon_id: id.clone(),
                message: err_msg.to_string(),
            });
        }

        let data_val = parsed.get("data").cloned().unwrap_or(serde_json::Value::Null);
        Ok::<String, AppError>(serde_json::to_string(&data_val).unwrap_or_else(|_| "[]".to_string()))
    });

    engine.set_deadline_after(timeout);
    let outcome = tokio::time::timeout(timeout + Duration::from_millis(500), execution).await;
    engine.clear_deadline();

    outcome.map_err(|_| AppError::AddonExecution {
        addon_id: addon_id.to_string(),
        message: format!("Watchdog timeout ({timeout:?}) exceeded while running '{handler_name}'"),
    })?
}

fn normalize_and_parse_streams(raw_json: &str, addon_id: &str) -> Result<Vec<StreamItem>> {
    let mut raw_val: Value =
        serde_json::from_str(raw_json).map_err(|e| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!("Failed to parse stream JSON response: {e}"),
        })?;

    let array = raw_val
        .as_array_mut()
        .ok_or_else(|| AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: "Handler returned non-array for streams".to_string(),
        })?;

    let mut streams = Vec::new();

    for item in array {
        if let Some(obj) = item.as_object_mut() {
            // Normalize "url" to "stream_url"
            if !obj.contains_key("stream_url") {
                if let Some(url_val) = obj.get("url").cloned() {
                    obj.insert("stream_url".to_string(), url_val);
                }
            }

            // Ensure "type" exists
            if !obj.contains_key("type") {
                if obj.contains_key("info_hash") || obj.contains_key("infoHash") {
                    obj.insert("type".to_string(), json!("torrent"));
                } else {
                    obj.insert("type".to_string(), json!("direct"));
                }
            }

            // Normalize "infoHash" to "info_hash"
            if !obj.contains_key("info_hash") {
                if let Some(ih) = obj.get("infoHash").cloned() {
                    obj.insert("info_hash".to_string(), ih);
                }
            }

            // Normalize "headers" requiring "needs_proxy"
            if let Some(headers_val) = obj.get("headers") {
                if headers_val.is_object() && !obj.contains_key("needs_proxy") {
                    obj.insert("needs_proxy".to_string(), json!(true));
                }
            }

            // Ensure "audio_languages" is an array
            if !obj.contains_key("audio_languages") {
                obj.insert("audio_languages".to_string(), json!([]));
            }

            let parsed: StreamItem =
                serde_json::from_value(Value::Object(obj.clone())).map_err(|e| {
                    AppError::AddonExecution {
                        addon_id: addon_id.to_string(),
                        message: format!("Stream item violated DAD contract: {e}"),
                    }
                })?;

            streams.push(parsed);
        }
    }

    Ok(streams)
}
