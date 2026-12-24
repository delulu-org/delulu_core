//! Proxy Verification Tests
//!
//! Validates:
//! 1. Delulu Core successfully proxies media streams with byte-range support (206 Partial Content).
//! 2. Custom scraper headers (Referer, Origin, Auth) are properly attached and forwarded to upstream.
//! 3. When an upstream CDN responds with HTTP 429 Too Many Requests (rate limiting),
//!    Delulu Core faithfully relays that status to the player rather than failing internally or generating 429 itself.

mod common;

use common::prelude::*;
use axum::routing::get;

#[tokio::test]
async fn test_proxy_streaming_ranges_and_upstream_429_passthrough() {
    // 1. Build a mock upstream media CDN server
    let upstream = axum::Router::new()
        // Route 1: Standard playable media with byte-range support
        .route(
            "/media/sample.mp4",
            get(|headers: axum::http::HeaderMap| async move {
                let range = headers.get("range").and_then(|v| v.to_str().ok());
                if let Some(r) = range {
                    if r == "bytes=0-19" {
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", "bytes 0-19/1000"),
                                ("content-length", "20"),
                                ("content-type", "video/mp4"),
                                ("accept-ranges", "bytes"),
                            ],
                            "01234567890123456789",
                        )
                            .into_response();
                    }
                }

                (
                    StatusCode::OK,
                    [
                        ("content-length", "1000"),
                        ("content-type", "video/mp4"),
                        ("accept-ranges", "bytes"),
                    ],
                    "FULL_VIDEO_PAYLOAD_HERE",
                )
                    .into_response()
            }),
        )
        // Route 2: Rate-limited upstream CDN simulating HTTP 429
        .route(
            "/media/rate_limited.mp4",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [
                        ("content-type", "application/json"),
                        ("retry-after", "30"),
                    ],
                    json!({
                        "error": "Too Many Requests",
                        "message": "Upstream CDN rate limit exceeded for client IP"
                    })
                    .to_string(),
                )
                    .into_response()
            }),
        )
        // Route 3: Protected media requiring custom scraper auth headers
        .route(
            "/media/protected.mp4",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers.get("x-scraper-token").and_then(|v| v.to_str().ok());
                let referer = headers.get("referer").and_then(|v| v.to_str().ok());

                if auth == Some("secret-addon-pass-999") && referer == Some("https://trusted-provider.org/") {
                    (
                        StatusCode::OK,
                        [
                            ("content-length", "14"),
                            ("content-type", "video/mp4"),
                        ],
                        "PROTECTED_DATA",
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        "Missing required scraper credentials",
                    )
                        .into_response()
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    // 2. Boot an in-process HTTP server with real app router + security middleware
    let (_temp, config) = test_config();
    let (srv_listener, srv_addr) = config.bind_listener().await.unwrap();
    let base_url = format!("http://{srv_addr}");
    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, app).await;
    });
    let client = http_client();

    let now = chrono::Utc::now().timestamp();
    let token_valid = "1111111111111111111111111111111111111111111111111111111111111111";
    let token_429 = "2222222222222222222222222222222222222222222222222222222222222222";
    let token_protected = "3333333333333333333333333333333333333333333333333333333333333333";

    let mut protected_headers = std::collections::BTreeMap::new();
    protected_headers.insert(
        "x-scraper-token".to_string(),
        "secret-addon-pass-999".to_string(),
    );
    protected_headers.insert(
        "Referer".to_string(),
        "https://trusted-provider.org/".to_string(),
    );

    for (tok, url, hdrs) in [
        (
            token_valid,
            format!("http://127.0.0.1:{upstream_port}/media/sample.mp4"),
            std::collections::BTreeMap::new(),
        ),
        (
            token_429,
            format!("http://127.0.0.1:{upstream_port}/media/rate_limited.mp4"),
            std::collections::BTreeMap::new(),
        ),
        (
            token_protected,
            format!("http://127.0.0.1:{upstream_port}/media/protected.mp4"),
            protected_headers,
        ),
    ] {
        state
            .proxy_store
            .insert_session(delulu_core::proxy::StreamProxySession {
                token: tok.to_string(),
                addon_id: "addon.test".to_string(),
                stream_url: url,
                headers: hdrs,
                media_format: Some("mp4".to_string()),
                created_at: now,
            })
            .await
            .unwrap();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // VERIFICATION 1: Core successfully proxies media stream with Byte-Range seeking
    // ─────────────────────────────────────────────────────────────────────────
    let res = client
        .get(format!("{base_url}/api/v1/stream/proxy/{token_valid}"))
        .header("range", "bytes=0-19")
        .send()
        .await
        .expect("send range request to proxy");

    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT, "Proxy must support 206 Partial Content");
    assert_eq!(
        res.headers().get("content-range").and_then(|v| v.to_str().ok()),
        Some("bytes 0-19/1000"),
        "Content-Range must be forwarded from upstream"
    );
    assert_eq!(
        res.headers().get("access-control-allow-origin").and_then(|v| v.to_str().ok()),
        Some("*"),
        "CORS wildcard must be present for web/player consumption"
    );
    let bytes = res.bytes().await.unwrap();
    assert_eq!(&bytes[..], b"01234567890123456789", "Received stream body must match upstream bytes exactly");

    // ─────────────────────────────────────────────────────────────────────────
    // VERIFICATION 2: Core faithfully forwards custom addon/scraper headers
    // ─────────────────────────────────────────────────────────────────────────
    let res_prot = client
        .get(format!("{base_url}/api/v1/stream/proxy/{token_protected}"))
        .send()
        .await
        .expect("send request to protected proxy stream");

    assert_eq!(res_prot.status(), StatusCode::OK, "Core must attach custom headers to pass upstream auth");
    let prot_body = res_prot.text().await.unwrap();
    assert_eq!(prot_body, "PROTECTED_DATA", "Protected media content must be received");

    // ─────────────────────────────────────────────────────────────────────────
    // VERIFICATION 3: When upstream returns 429 Rate Limit, Core passes it through
    // ─────────────────────────────────────────────────────────────────────────
    let res_429 = client
        .get(format!("{base_url}/api/v1/stream/proxy/{token_429}"))
        .send()
        .await
        .expect("send request to rate limited proxy stream");

    assert_eq!(
        res_429.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "Core must relay the 429 status code from upstream without panicking or altering the status"
    );
    let body_429 = res_429.text().await.unwrap();
    assert!(
        body_429.contains("Upstream CDN rate limit exceeded"),
        "The upstream 429 error response payload must be preserved through the proxy: {body_429}"
    );
}
