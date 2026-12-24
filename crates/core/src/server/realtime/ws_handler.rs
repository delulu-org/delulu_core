use axum::extract::ws::{Message, WebSocket};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc;

use super::messages::{ClientMessage, ServerMessage};
use crate::server::client_side::AppState;
use crate::server::extract::WebSocketUpgrade;

const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const WS_CHANNEL_BOUND: usize = 128;

/// Handler for the unified bidirectional WebSocket endpoint: `GET /api/v1/ws`
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    // 1. Authenticate Owner & Profile
    let (owner_id, profile_id, selected_protocol) = match authenticate_ws(&headers, &state).await {
        Ok(res) => res,
        Err(err_resp) => return *err_resp,
    };

    // 2. Upgrade to WebSocket with selected subprotocol if present
    let mut ws = ws.0;
    if let Some(proto) = selected_protocol {
        ws = ws.protocols([proto]);
    }

    ws.on_upgrade(move |socket| handle_socket(socket, state, owner_id, profile_id))
}

async fn authenticate_ws(
    headers: &HeaderMap,
    state: &AppState,
) -> std::result::Result<(String, String, Option<String>), Box<Response>> {
    // Parse subprotocols from Sec-WebSocket-Protocol (e.g. "bearer.<token>, profile.<token>")
    let mut proto_bearer = None;
    let mut proto_profile = None;
    let mut matched_protocol = None;

    if let Some(raw_protocols) = headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|h| h.to_str().ok())
    {
        for p in raw_protocols.split(',') {
            let part = p.trim();
            if let Some(b) = part.strip_prefix("bearer.") {
                proto_bearer = Some(b.trim().to_string());
                matched_protocol = Some(part.to_string());
            } else if let Some(pt) = part.strip_prefix("profile.") {
                proto_profile = Some(pt.trim().to_string());
                matched_protocol = Some(part.to_string());
            }
        }
    }

    // 1. Resolve bearer token: Header -> Sec-WebSocket-Protocol -> Query Param
    let bearer_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").map(str::trim))
        .map(|s| s.to_string())
        .or(proto_bearer);

    // Bearer auth is always required: the core has no unauthenticated mode.
    let token = match bearer_token {
        Some(t) => t,
        None => {
            return Err(Box::new(ws_auth_error(
                "unauthorized",
                "Missing Bearer token in Authorization header or Sec-WebSocket-Protocol",
            )));
        }
    };

    if !state.config.verify_token(&token) {
        return Err(Box::new(ws_auth_error(
            "unauthorized",
            "Invalid authentication token",
        )));
    }

    // Account identity is independent of where the core runs; the only account
    // today is the offline local account, so the owner is always "local".
    let owner_id = "local".to_string();

    // 2. Resolve profile token: Header -> Sec-WebSocket-Protocol
    let raw_profile_token = headers
        .get("x-profile-token")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.trim().to_string())
        .or(proto_profile);

    let ptoken = match raw_profile_token {
        Some(pt) if !pt.is_empty() => pt,
        _ => {
            return Err(Box::new(ws_auth_error(
                "missing_profile_token",
                "X-Profile-Token header or Sec-WebSocket-Protocol required",
            )));
        }
    };

    // Verify session existence and cryptographic signature via session_store
    let session = match state.session_store.get_session(&ptoken).await {
        Ok(Some(s)) => s,
        _ => {
            return Err(Box::new(ws_auth_error(
                "invalid_profile_token",
                "Profile session token not found or invalid",
            )));
        }
    };

    Ok((owner_id, session.profile_id, matched_protocol))
}

/// Build the uniform JSON 401 returned when a WebSocket handshake fails auth.
/// The response is boxed at the call sites to keep `authenticate_ws`'s success
/// path (and its stack footprint) small.
fn ws_auth_error(code: &str, message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "application/json")],
        json!({
            "ok": false,
            "error": {
                "code": code,
                "message": message
            }
        })
        .to_string(),
    )
        .into_response()
}

async fn handle_socket(
    socket: WebSocket,
    state: AppState,
    _owner_id: String,
    // Authenticated profile identity. Kept (and validated in the handshake) so the
    // push-only socket can be scoped per profile once live multi-device sync lands;
    // it is unused while the socket only carries torrent telemetry.
    _profile_id: String,
) {
    let (mut ws_sender, mut ws_receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ServerMessage>(WS_CHANNEL_BOUND);

    let conn_id = state.realtime_hub.allocate_conn_id();

    // Outbound task: read from internal channel and send frames to WebSocket client
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let json_str = match serde_json::to_string(&msg) {
                Ok(j) => j,
                Err(_) => continue,
            };
            if ws_sender
                .send(Message::Text(json_str.into()))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // Inbound loop with idle timeout (60 seconds) to reap dead/unresponsive clients
    loop {
        let frame_opt = match tokio::time::timeout(WS_IDLE_TIMEOUT, ws_receiver.next()).await {
            Ok(Some(Ok(f))) => Some(f),
            Ok(Some(Err(_))) | Ok(None) => None, // Socket closed or error
            Err(_) => {
                tracing::warn!("[WebSocket] Client connection timed out due to 60s inactivity");
                None
            }
        };

        let frame = match frame_opt {
            Some(f) => f,
            None => break,
        };

        match frame {
            Message::Ping(_payload) => {
                let _ = tx.try_send(ServerMessage::Pong {
                    timestamp: chrono::Utc::now().timestamp_millis(),
                });
            }
            Message::Text(text) => {
                if let Ok(client_msg) = serde_json::from_str::<ClientMessage>(&text) {
                    match client_msg {
                        ClientMessage::Ping => {
                            let _ = tx.try_send(ServerMessage::Pong {
                                timestamp: chrono::Utc::now().timestamp_millis(),
                            });
                        }
                        ClientMessage::Subscribe { topic } => {
                            if let Some(hash) = topic.strip_prefix("torrent:") {
                                let clean = hash.trim().to_lowercase();
                                let is_valid_hash = (clean.len() == 40 || clean.len() == 64)
                                    && clean.chars().all(|c| c.is_ascii_hexdigit());
                                if is_valid_hash {
                                    // TODO(security): scope torrent stats subscriptions to the profile
                                    state
                                        .realtime_hub
                                        .subscribe_torrent(&clean, conn_id, tx.clone());
                                    if let Ok(stats) =
                                        state.torrent_engine.get_stats(&clean, None).await
                                    {
                                        let _ = tx.try_send(ServerMessage::TorrentStats { data: stats });
                                    }
                                    let _ = tx.try_send(ServerMessage::Subscribed { topic });
                                } else {
                                    let _ = tx.try_send(ServerMessage::Error {
                                        code: "INVALID_TOPIC".to_string(),
                                        message: format!("Invalid torrent hash in topic '{}'", topic),
                                    });
                                }
                            } else {
                                let _ = tx.try_send(ServerMessage::Subscribed { topic });
                            }
                        }
                        ClientMessage::Unsubscribe { topic } => {
                            if let Some(hash) = topic.strip_prefix("torrent:") {
                                state.realtime_hub.unsubscribe_torrent(hash, conn_id);
                            }
                            let _ = tx.try_send(ServerMessage::Unsubscribed { topic });
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Cleanup connection
    state.realtime_hub.unregister(conn_id);
    send_task.abort();
}
