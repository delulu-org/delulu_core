//! The wire contract at the framework boundary.
//!
//! A handler never sees a malformed request: axum rejects it during extraction,
//! before the handler body runs. Without the [`crate::server::extract`] wrappers,
//! those rejections — malformed JSON, wrong content type, an oversized body, a
//! bad path or query parameter, an unknown route, a wrong method, a plain GET on
//! the WebSocket route — escape the standard `{ ok: false, error: { code,
//! message } }` envelope and answer in axum's own shapes instead (`text/plain`,
//! or an empty body).
//!
//! These tests pin the envelope, not just the status code: a client that can
//! branch on `error.code` for a 404 must be able to do the same for a 415.

mod common;

use common::prelude::*;

/// A router over a fresh in-memory core.
///
/// The *app* router, not the bare client router: it is what a real host serves,
/// and it exercises the security middleware in front of the routing surface. The
/// 404/405 fallbacks themselves live in [`delulu_core::server::build_client_router`]
/// and are inherited by the merge.
fn app() -> axum::Router {
    delulu_core::server::build_app_router(create_test_state_with_config(Config::for_tests()))
}

/// Issue a request with a raw body, an explicit content type, and optional
/// session header. Returns the status, the response `Content-Type`, and the body
/// parsed as JSON (`Null` when the body is not JSON — which itself is a failure
/// these tests care about).
async fn raw(
    router: &axum::Router,
    method: &str,
    uri: &str,
    profile_token: Option<&str>,
    content_type: Option<&str>,
    body: Body,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let mut builder = Request::builder()
        .uri(uri)
        .method(method)
        .header("Host", "127.0.0.1")
        .header("Authorization", test_bearer());
    if let Some(token) = profile_token {
        builder = builder.header("x-profile-token", token);
    }
    if let Some(ct) = content_type {
        builder = builder.header("Content-Type", ct);
    }

    let resp = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);

    (status, content_type, value)
}

#[tokio::test]
async fn malformed_json_is_bad_payload_not_plain_text() {
    let (status, content_type, body) = raw(
        &app(),
        "POST",
        "/api/v1/profiles",
        None,
        Some("application/json"),
        Body::from(r#"{"name":"#),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(
        content_type.as_deref(),
        Some("application/json"),
        "a rejected body must still answer in JSON"
    );
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "bad_payload");
    assert!(
        body["error"]["message"].is_string(),
        "the envelope carries a message: {body}"
    );
}

#[tokio::test]
async fn valid_json_of_the_wrong_shape_is_bad_payload_not_422() {
    // Syntactically valid, but `name` is not a string. Axum's own JSON rejection
    // would answer 422 here; the API contract is a single 400 `bad_payload`.
    let (status, _, body) = raw(
        &app(),
        "POST",
        "/api/v1/profiles",
        None,
        Some("application/json"),
        Body::from(r#"{"name": 123}"#),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"]["code"], "bad_payload");
}

#[tokio::test]
async fn a_non_json_content_type_is_415() {
    let (status, content_type, body) = raw(
        &app(),
        "POST",
        "/api/v1/profiles",
        None,
        Some("text/plain"),
        Body::from(r#"{"name":"x"}"#),
    )
    .await;

    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "unsupported_media_type");
}

#[tokio::test]
async fn a_body_over_the_limit_is_413() {
    // One byte over `MAX_REQUEST_BODY_BYTES`. The whitespace body never parses as
    // JSON, so this proves the *size* limit tripped during the read, not a syntax
    // error afterwards.
    let oversized = vec![b' '; delulu_core::net::MAX_REQUEST_BODY_BYTES + 1];

    let (status, _, body) = raw(
        &app(),
        "POST",
        "/api/v1/profiles",
        None,
        Some("application/json"),
        Body::from(oversized),
    )
    .await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "body: {body}");
    assert_eq!(body["error"]["code"], "payload_too_large");
}

#[tokio::test]
async fn a_bad_path_param_is_a_json_400() {
    let router = app();
    let token = provision_profile_session_over_router(&router, &test_bearer()).await;

    // `{addon_type}` deserializes into `AddonType`; `bogus` is not a variant.
    let (status, content_type, body) = raw(
        &router,
        "GET",
        "/api/v1/addons/bogus",
        Some(&token),
        None,
        Body::empty(),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "validation_error");
}

#[tokio::test]
async fn a_bad_query_param_is_a_json_400() {
    let router = app();
    let token = provision_profile_session_over_router(&router, &test_bearer()).await;

    let (status, content_type, body) = raw(
        &router,
        "GET",
        "/api/v1/addons?type=bogus",
        Some(&token),
        None,
        Body::empty(),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "validation_error");
}

#[tokio::test]
async fn an_unknown_route_is_a_json_404() {
    let (status, content_type, body) = raw(
        &app(),
        "GET",
        "/api/v1/definitely-not-a-route",
        None,
        None,
        Body::empty(),
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn a_wrong_method_is_a_json_405() {
    // `/api/v1/health` exists, but only for GET.
    let (status, content_type, body) =
        raw(&app(), "PUT", "/api/v1/health", None, None, Body::empty()).await;

    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "method_not_allowed");
}

#[tokio::test]
async fn a_plain_get_on_the_websocket_route_is_a_json_400() {
    // No `Upgrade` / `Connection: upgrade` headers. The upgrade extractor rejects
    // before the handler can authenticate, so without the wrapper this answered
    // `text/plain`.
    let (status, content_type, body) =
        raw(&app(), "GET", "/api/v1/ws", None, None, Body::empty()).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body["error"]["code"], "validation_error");
}
