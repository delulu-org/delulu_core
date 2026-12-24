//! The stdio JSON-RPC half of the DAD query contract: one call per capability,
//! framed as a `protocol_version: "2.0"` request whose `params` are the
//! [`DadRequest`] itself.
//!
//! The three capabilities differ only in their RPC method name, their timeout,
//! and the noun their payload goes by in an error message, so they share one
//! call step and each contributes a short wrapper over it.
//!
//! This file stays separate from [`crate::addons::http::query`] even though the
//! two agree on the payloads they return: HTTP and stdio JSON-RPC have their own
//! reasons to change (a pinned client and URL validation there, a child process
//! and its protocol framing here), so they are two implementations of one
//! external contract rather than one implementation written twice.

use dad_local_core::{
    validate_meta_response, validate_stream_items, validate_subtitle_items, DadRequest,
    MetaResponse, StreamItem, SubtitleItem, Validation,
};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

use crate::addons::local::manifest::WIRE_PROTOCOL_VERSION;
use crate::addons::local::process::AddonProcessRunner;
use crate::error::{AppError, Result};

/// One RPC endpoint: the method name the addon dispatches on, its timeout, and
/// the noun its payload is named by when a response violates the contract.
#[derive(Clone, Copy)]
struct Endpoint {
    method: &'static str,
    timeout: Duration,
    noun: &'static str,
}

const META: Endpoint = Endpoint {
    method: "getMeta",
    timeout: Duration::from_millis(3500),
    noun: "meta response",
};

const STREAMS: Endpoint = Endpoint {
    method: "getStreams",
    timeout: Duration::from_secs(10),
    noun: "stream items",
};

const SUBTITLES: Endpoint = Endpoint {
    method: "getSubtitles",
    timeout: Duration::from_millis(3500),
    noun: "subtitle items",
};

/// The JSON-RPC 2.0 frame an addon dispatches on. `params` is the request
/// itself, which is the point of the contract: one universal request, one
/// method name per capability.
fn rpc_payload(endpoint: Endpoint, req: &DadRequest) -> serde_json::Result<Value> {
    Ok(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "protocol_version": WIRE_PROTOCOL_VERSION,
        "method": endpoint.method,
        "params": serde_json::to_value(req)?,
    }))
}

/// One call from `req.validate()` to a contract-checked payload: frame the
/// request, run the addon binary, then hand the result to the capability's
/// validator. `validate` is the only part that differs per capability.
async fn rpc_call(
    binary_path: &Path,
    expected_sha256: &str,
    addon_id: &str,
    req: &DadRequest,
    endpoint: Endpoint,
    validate: impl Fn(&Value) -> Validation,
) -> Result<Value> {
    req.validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let payload = rpc_payload(endpoint, req)?;

    let res_val = AddonProcessRunner::execute(
        binary_path,
        expected_sha256,
        addon_id,
        &payload,
        endpoint.timeout,
    )
    .await?;

    let check = validate(&res_val);
    if !check.valid {
        return Err(AppError::AddonExecution {
            addon_id: addon_id.to_string(),
            message: format!(
                "Local {} contract violation: {}",
                endpoint.noun,
                check.errors.join("; ")
            ),
        });
    }

    Ok(res_val)
}

pub struct LocalRpcMetaClient;

impl LocalRpcMetaClient {
    /// Query metadata enrichment from a local native addon over stdio JSON-RPC 2.0.
    pub async fn fetch_meta(
        binary_path: &Path,
        expected_sha256: &str,
        addon_id: &str,
        req: &DadRequest,
    ) -> Result<MetaResponse> {
        let val = rpc_call(
            binary_path,
            expected_sha256,
            addon_id,
            req,
            META,
            validate_meta_response,
        )
        .await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

pub struct LocalRpcStreamsClient;

impl LocalRpcStreamsClient {
    /// Query streams from a local native addon over stdio JSON-RPC 2.0.
    pub async fn fetch_streams(
        binary_path: &Path,
        expected_sha256: &str,
        addon_id: &str,
        req: &DadRequest,
    ) -> Result<Vec<StreamItem>> {
        let val = rpc_call(binary_path, expected_sha256, addon_id, req, STREAMS, |v| {
            validate_stream_items(v, None)
        })
        .await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

pub struct LocalRpcSubtitlesClient;

impl LocalRpcSubtitlesClient {
    /// Query subtitles from a local native addon over stdio JSON-RPC 2.0.
    pub async fn fetch_subtitles(
        binary_path: &Path,
        expected_sha256: &str,
        addon_id: &str,
        req: &DadRequest,
    ) -> Result<Vec<SubtitleItem>> {
        let val = rpc_call(
            binary_path,
            expected_sha256,
            addon_id,
            req,
            SUBTITLES,
            validate_subtitle_items,
        )
        .await?;
        serde_json::from_value(val).map_err(AppError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dad_local_core::MediaType;

    fn request(auth: Option<&str>) -> DadRequest {
        DadRequest {
            tmdb_id: 550,
            media_type: MediaType::Movie,
            s: None,
            e: None,
            auth: auth.map(str::to_string),
        }
    }

    /// The frame is what the addon's own runtime parses, so it is pinned: the
    /// envelope, and `params` being the request verbatim.
    #[test]
    fn rpc_payload_frames_the_dad_envelope() {
        let req = request(Some("api-key"));
        let payload = rpc_payload(META, &req).expect("frame");

        assert_eq!(payload["jsonrpc"], json!("2.0"));
        assert_eq!(payload["protocol_version"], json!("2.0"));
        assert_eq!(payload["id"], json!(1));
        assert_eq!(
            payload["params"],
            serde_json::to_value(&req).expect("params")
        );
    }

    /// One method name per capability - the only thing that differs between the
    /// three, and nothing else in the suite exercises it.
    #[test]
    fn each_capability_dispatches_on_its_own_method() {
        let req = request(None);

        for (endpoint, method) in [
            (META, "getMeta"),
            (STREAMS, "getStreams"),
            (SUBTITLES, "getSubtitles"),
        ] {
            let payload = rpc_payload(endpoint, &req).expect("frame");
            assert_eq!(payload["method"], json!(method));
        }
    }
}
