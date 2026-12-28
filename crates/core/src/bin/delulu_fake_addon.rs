//! A throwaway DAD local addon, in the shape a real one ships in.
//!
//! A local addon is an executable the core spawns as `<binary> rpc` and speaks
//! JSON-RPC 2.0 to over stdio. That is the one part of the addon path a test
//! cannot stand in for in-process: without a real child process the resolution
//! rule, the anti-tamper hash check, the stdio framing and the contract
//! validators all go unexercised. This binary is that child process.
//!
//! It is a test fixture that happens to be built by cargo, not a product: it is
//! deliberately tiny, depends on nothing but `serde_json`, and takes its
//! behaviour from the request it is handed, so a test decides the answer without
//! touching the environment:
//!
//! | `params.auth` | Answer                                                    |
//! | ------------- | --------------------------------------------------------- |
//! | absent        | A contract-valid response for the method.                  |
//! | `"invalid"`   | An error envelope, as an addon that rejects a key answers. |
//! | `"malformed"` | A contract-violating `result`, as a broken addon returns.  |
//! | anything else | A contract-valid response, echoing the request's `tmdb_id`. |
//!
//! The echo is the point of that last row: it is how a test proves the request
//! reached *this* process intact, rather than merely that some call succeeded.

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

/// Reverse-DNS, the form the health contract requires.
const ADDON_ID: &str = "dev.delulu.fakeaddon";

fn main() {
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);

    let response = match read {
        Ok(0) | Err(_) => {
            // Nothing arrived. Answer on the one channel the core reads, so a
            // spawn that went wrong surfaces as a message instead of a timeout.
            error_envelope(json!(1), "fake addon received no request")
        }
        Ok(_) => match serde_json::from_str::<Value>(line.trim()) {
            Ok(request) => respond(&request),
            Err(e) => error_envelope(
                json!(1),
                &format!("fake addon could not parse the request: {e}"),
            ),
        },
    };

    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{response}");
    let _ = out.flush();
}

fn respond(request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(json!(1));
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));

    match params.get("auth").and_then(Value::as_str) {
        Some("invalid") => return error_envelope(id, "invalid API key"),
        Some("malformed") => {
            return match method {
                "getMeta" | "getStreams" | "getSubtitles" => {
                    ok_envelope(id, json!({"not": "a contract"}))
                }
                _ => unknown_method(id, method),
            }
        }
        _ => {}
    }

    let result = match method {
        // Health is unauthenticated by contract, so it always answers.
        "healthCheck" | "health" | "ping" => json!({
            "ok": true,
            "addon_id": ADDON_ID,
            "name": "Delulu Fake Addon",
            "version": "1.0.0",
        }),
        "getMeta" => json!({
            "imdb_id": format!("tt{:07}", tmdb_id(&params)),
            "overall_imdb_rating": 8.8,
            "tomatometer": { "score": 82, "state": "certified_fresh" },
            "popcornmeter": { "score": 91, "state": "verified_hot" },
            "metacritic_score": 74,
        }),
        "getStreams" => json!([{
            "type": "direct",
            "title": format!("Fake Stream {}", tmdb_id(&params)),
            "stream_url": "https://example.com/video.mp4",
            "media_format": "mp4",
            "resolution": "1080p",
            "audio_languages": ["English"],
        }]),
        "getSubtitles" => json!([{
            "id": format!("fake-{}", tmdb_id(&params)),
            "url": "https://example.com/subtitles/en.vtt",
            "lang_code": "en",
            "language": "English",
            "title": "English",
            "format": "vtt",
        }]),
        _ => return unknown_method(id, method),
    };

    ok_envelope(id, result)
}

fn tmdb_id(params: &Value) -> u64 {
    params.get("tmdb_id").and_then(Value::as_u64).unwrap_or(0)
}

fn ok_envelope(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_envelope(id: Value, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"error_message": message}})
}

fn unknown_method(id: Value, method: &str) -> Value {
    error_envelope(id, &format!("fake addon has no method '{method}'"))
}
