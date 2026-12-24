//! Everything that guards the transport.
//!
//! The bearer token, the Host header, the origin allowlist and CORS preflight, port
//! binding and fallback, and the outbound (SSRF) guard.
//!
//! This is also the file that pins the **restrictive** outbound policy. The shared
//! fixture (`Config::for_tests`) reaches loopback, because a suite's upstreams are
//! mock servers it started itself; every assertion here that something is refused
//! therefore narrows the policy itself rather than inheriting it.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[test]
fn test_phase1_user_profile_token_omission() {
    let profile = delulu_core::database::Profile {
        id: "p123".to_string(),
        owner_id: "local".to_string(),
        name: "TestUser".to_string(),
        avatar_seed: "TestUser".to_string(),
        pin_hash: Some("super_secret_pin_hash_value".to_string()),
        is_root: true,
        preferred_audio_lang: None,
        preferred_sub_lang: None,
        failed_pin_attempts: 0,
        pin_locked_until: 0,
        created_at: 1000,
    };

    let serialized = serde_json::to_string(&profile).expect("serialize profile");
    assert!(!serialized.contains("super_secret_pin_hash_value"));
    assert!(!serialized.contains("\"pin_hash\""));
    assert!(serialized.contains("\"name\":\"TestUser\""));
}

#[tokio::test]
async fn test_phase1_bearer_auth_guard() {
    let token = "test_secure_random_token_12345678901234567890";
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some(token.to_string());

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // The probe route is a bearer-only one (`/api/v1/profiles`). The addon and
    // catalog routes deliberately need a *profile session* on top of the bearer,
    // which would confound a test about the bearer alone.
    let probe = "/api/v1/profiles";

    // 1. Missing Authorization header -> 401 Unauthorized
    let req = Request::builder()
        .uri(probe)
        .header("Host", "127.0.0.1:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Wrong Authorization token -> 401 Unauthorized
    let req = Request::builder()
        .uri(probe)
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", "Bearer invalid_token_12345678901234567890")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid Authorization token -> 200 OK
    let req = Request::builder()
        .uri(probe)
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", format!("Bearer {}", token))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

/// The addon and catalog surface is profile-scoped.
///
/// A valid host bearer is not enough there: installing an addon, browsing the
/// catalog or handing over an API key is an act performed *as* a profile, and so
/// has to happen under that profile's PIN policy.
#[tokio::test]
async fn test_addon_and_catalog_routes_require_a_profile_session() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("profile_gate_token_123456789012345678901234567890".to_string());
    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);
    let auth = "Bearer profile_gate_token_123456789012345678901234567890";

    // With the bearer alone, every route in the family refuses.
    for (method, uri) in [
        ("GET", "/api/v1/catalog"),
        ("GET", "/api/v1/catalog/local"),
        ("GET", "/api/v1/addons"),
        ("GET", "/api/v1/addons/local"),
        ("POST", "/api/v1/catalog/refresh"),
    ] {
        let (status, body) = send_json(&app, method, uri, auth, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} must require a profile session: {body}"
        );
        assert_eq!(
            body["error"]["code"], "no_profile_session",
            "{method} {uri}: {body}"
        );
    }

    // A token that was never issued is refused as firmly as a missing one.
    let (status, body) =
        send_json_with_session(&app, "GET", "/api/v1/addons", auth, "not-a-real-session", None)
            .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_profile_session");

    // With a real session, the same routes answer.
    let session = provision_profile_session_over_router(&app, auth).await;
    let (status, body) =
        send_json_with_session(&app, "GET", "/api/v1/addons", auth, &session, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Media resolution is a user action, not a public read.
///
/// The profile is the user and the account owns its users, so a request for
/// streams, metadata or subtitles is *that user* asking for their shelf. A
/// bearer with no session is the owner's device talking about nobody in
/// particular - a ghost, and refused. The core never shapes the answer to a
/// profile's tastes (it has no player to consult), but it does insist the
/// request is made as someone.
#[tokio::test]
async fn test_media_resolution_requires_a_profile_session() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("media_gate_token_123456789012345678901234567890".to_string());
    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);
    let auth = "Bearer media_gate_token_123456789012345678901234567890";

    // With the bearer alone, every media route refuses, including the
    // batch form.
    for (method, uri) in [
        ("GET", "/api/v1/streams/movie/550"),
        ("POST", "/api/v1/meta/trailers"),
        ("POST", "/api/v1/meta/ratings"),
        ("GET", "/api/v1/subtitles/movie/550"),
    ] {
        let (status, body) = send_json(&app, method, uri, auth, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} must require a profile session: {body}"
        );
        assert_eq!(
            body["error"]["code"], "no_profile_session",
            "{method} {uri}: {body}"
        );
    }

    // A token that was never issued is refused as firmly as a missing one.
    let (status, body) = send_json_with_session(
        &app,
        "POST",
        "/api/v1/meta/trailers",
        auth,
        "not-a-real-session",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_profile_session");

    // With a real session, the same routes answer.
    let session = provision_profile_session_over_router(&app, auth).await;
    let (status, body) =
        send_json_with_session(&app, "GET", "/api/v1/streams/movie/550", auth, &session, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Regression: the core used to grow an implicitly-open "dev" mode in which an
/// absent token disabled authentication entirely. A core without a configured
/// token must now reject every request instead of serving anyone.
#[tokio::test]
async fn test_core_without_configured_token_authenticates_nobody() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = None;

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    for auth in [
        None,
        Some("Bearer delulu_test_token_0123456789abcdefghijklmnop"),
    ] {
        let mut builder = Request::builder()
            .uri("/api/v1/addons")
            .method("GET")
            .header("Host", "127.0.0.1:27650");
        if let Some(auth) = auth {
            builder = builder.header("Authorization", auth);
        }

        let resp = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "core without a token must authenticate nobody (auth={auth:?})"
        );
    }
}

#[tokio::test]
async fn test_phase1_health_and_capability_url_exemptions() {
    let token = "test_secure_random_token_12345678901234567890";
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some(token.to_string());

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // GET /api/v1/health with NO auth header -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "127.0.0.1:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Capability URL /api/v1/stream/proxy/mocktoken/playlist.m3u8 with NO auth header -> not 401
    let req = Request::builder()
        .uri("/api/v1/stream/proxy/mocktoken/playlist.m3u8")
        .header("Host", "127.0.0.1:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_phase1_host_header_guard() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = None;

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // Foreign host header -> 403 Forbidden
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "attacker.dnsrebinding.com:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Valid 127.0.0.1 Host header -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "127.0.0.1:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Valid localhost Host header -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "localhost:27650")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_phase1_origin_guard_and_cors() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = None;

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // Unauthorized web origin -> 403 Forbidden
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "127.0.0.1:27650")
        .header("Origin", "https://malicious-website.com")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Allowed Tauri origin -> 200 OK with CORS header
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("Host", "127.0.0.1:27650")
        .header("Origin", "http://tauri.localhost")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("Access-Control-Allow-Origin").unwrap(),
        "http://tauri.localhost"
    );
}

#[tokio::test]
async fn test_phase1_port_fallback() {
    // Attempt to bind a listener on 127.0.0.1:27650 first
    if let Ok(blocker) = tokio::net::TcpListener::bind("127.0.0.1:27650").await {
        let mut config = delulu_core::config::Config::for_tests();
        config.bind = delulu_core::config::BindSpec::Preferred {
            port: 27650,
            span: 100,
        };

        let (fallback_listener, addr) =
            config.bind_listener().await.expect("port fallback binding");
        assert_ne!(addr.port(), 27650);
        assert!(addr.port() > 27650);
        drop(fallback_listener);
        drop(blocker);
    }
}

#[tokio::test]
async fn test_phase1_gap_a_cors_preflight() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("secret-token-123".to_string());

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // OPTIONS preflight with no bearer token on /api/v1/profiles
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("OPTIONS")
        .header("Host", "127.0.0.1:27650")
        .header("Origin", "http://tauri.localhost")
        .header("Access-Control-Request-Method", "GET")
        .header(
            "Access-Control-Request-Headers",
            "authorization,content-type,x-profile-id",
        )
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert!(resp.status().is_success());
    assert_eq!(
        resp.headers()
            .get("Access-Control-Allow-Origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "http://tauri.localhost"
    );
    let allow_headers = resp
        .headers()
        .get("Access-Control-Allow-Headers")
        .unwrap()
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(allow_headers.contains("authorization") || allow_headers.contains("*"));
    assert!(allow_headers.contains("x-profile-id") || allow_headers.contains("*"));
}

#[tokio::test]
async fn test_phase1_gap_b_foreign_origin_on_profiles_with_valid_bearer() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("secret-token-123".to_string());

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // Valid bearer token + foreign Origin -> 403 Forbidden
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("GET")
        .header("Host", "127.0.0.1:27650")
        .header("Authorization", "Bearer secret-token-123")
        .header("Origin", "https://attacker-domain.evil")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_phase1_gap_c_host_guard_uses_actual_bound_port() {
    let mut config = delulu_core::config::Config::for_tests();
    config.bind = delulu_core::config::BindSpec::Preferred {
        port: 27650,
        span: 100,
    };
    // Simulate fallback to 27651
    config.endpoint.set_bound_port(27651);

    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state);

    // Host with old/primary port 27650 -> 403 Forbidden
    let req = Request::builder()
        .uri("/api/v1/health")
        .method("GET")
        .header("Host", "127.0.0.1:27650")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Host with actual bound fallback port 27651 -> 200 OK
    let req = Request::builder()
        .uri("/api/v1/health")
        .method("GET")
        .header("Host", "127.0.0.1:27651")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_outbound_guard_ssrf_and_protocols() {
    let policy = OutboundPolicy::default();

    // Userinfo forbidden
    let res = delulu_core::net::validate_url(
        "https://user:pass@example.com/manifest.json",
        true,
        policy,
    )
    .await;
    assert!(res.is_err());

    // Non-HTTPS manifest rejected when HTTPS required
    let res = delulu_core::net::validate_url("http://example.com/manifest.json", true, policy).await;
    assert!(res.is_err());

    // Loopback and link-local are refused by the policy production runs.
    let res = delulu_core::net::validate_url("http://127.0.0.1:27650/manifest.json", false, policy).await;
    assert!(res.is_err());
    let res =
        delulu_core::net::validate_url("http://169.254.169.254/latest/meta-data", false, policy).await;
    assert!(res.is_err());

    // ...and permitted by the fixture's policy, which is why the socket-level
    // assertion below has to build its own restrictive core.
    let res = delulu_core::net::validate_url(
        "http://127.0.0.1:27650/manifest.json",
        false,
        OutboundPolicy::PERMISSIVE,
    )
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn test_is_valid_media_url_validation() {
    use delulu_core::net::is_valid_media_url;

    assert!(is_valid_media_url("https://cdn.example.com/video.mp4"));
    assert!(is_valid_media_url("http://example.com/stream.m3u8"));
    assert!(is_valid_media_url("https://subtitles.org/sub.vtt"));

    assert!(!is_valid_media_url("javascript:alert(1)"));
    assert!(!is_valid_media_url("file:///C:/Windows/system32/cmd.exe"));
    assert!(!is_valid_media_url("data:text/html;base64,PHNjcmlwdD4="));
    assert!(!is_valid_media_url("ftp://ftp.example.com/video.mp4"));
    assert!(!is_valid_media_url("https://admin:secret@malicious.com/stream"));
    assert!(!is_valid_media_url("not a url at all"));
    assert!(!is_valid_media_url(""));
}

// ── Over a real socket ──────────────────────────────────────────────────────
//
// The tests above drive the router directly. These boot a whole core with
// `boot_core` and speak HTTP to it, so the listener, the bound port and the
// middleware chain are all real rather than assembled.

/// Send a raw HTTP/1.1 request over a socket and return the response as text.
///
/// Needed wherever the test must send something a client library refuses to:
/// a foreign `Host` header, for instance.
async fn raw_request(port: u16, path: &str, host: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test]
async fn test_over_http_health_is_open_and_everything_else_needs_the_token() {
    let (temp, config) = test_config();
    let core = boot_core(temp, config).await;
    let client = http_client();

    // Health is the liveness probe: open, and carrying no user data.
    let res = client.get(core.url("/api/v1/health")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // No token at all.
    let res = client.get(core.url("/api/v1/profiles")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // A token that is not the configured one.
    let res = client
        .get(core.url("/api/v1/profiles"))
        .bearer_auth("not-the-configured-token-at-all")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // The configured token.
    let res = client
        .get(core.url("/api/v1/profiles"))
        .bearer_auth(&core.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_over_http_cors_preflight_origin_and_host_guards() {
    let (temp, config) = test_config();
    let core = boot_core(temp, config).await;
    let client = http_client();

    // Preflight from an allowlisted origin passes without a bearer token: the
    // browser has not sent one yet, which is the whole point of a preflight.
    let res = client
        .request(reqwest::Method::OPTIONS, core.url("/api/v1/profiles"))
        .header("Origin", "http://tauri.localhost")
        .header("Access-Control-Request-Method", "GET")
        .header(
            "Access-Control-Request-Headers",
            "authorization,content-type,x-profile-id",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "http://tauri.localhost"
    );

    // A valid bearer token does not excuse a foreign origin.
    let res = client
        .get(core.url("/api/v1/profiles"))
        .bearer_auth(&core.token)
        .header("Origin", "http://evil-attacker.site")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // A foreign Host header is refused before routing, at the socket.
    let raw = raw_request(core.port, "/api/v1/health", "evil.attacker.site").await;
    assert!(raw.contains("403 Forbidden"), "{raw}");
}

#[tokio::test]
async fn test_over_http_busy_port_falls_back_and_the_host_guard_follows() {
    use delulu_core::config::BindSpec;

    // Ask the OS for a free port, then hand the same one to two cores in turn.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_port = probe.local_addr().unwrap().port();
    drop(probe);

    let (temp_a, mut config_a) = test_config();
    config_a.bind = BindSpec::Preferred {
        port: base_port,
        span: 100,
    };
    let first = boot_core(temp_a, config_a).await;
    assert_eq!(
        first.port, base_port,
        "the first core should get the port it asked for"
    );

    let (temp_b, mut config_b) = test_config();
    config_b.bind = BindSpec::Preferred {
        port: base_port,
        span: 100,
    };
    let second = boot_core(temp_b, config_b).await;
    assert_eq!(
        second.port,
        base_port + 1,
        "the second core must step over the busy port"
    );

    // The Host guard compares against the port actually bound, never the one
    // that was requested — and the requested one is the busy one here.
    let ok = raw_request(
        second.port,
        "/api/v1/health",
        &format!("127.0.0.1:{}", second.port),
    )
    .await;
    assert!(ok.contains("200 OK"), "{ok}");

    let denied = raw_request(
        second.port,
        "/api/v1/health",
        &format!("127.0.0.1:{base_port}"),
    )
    .await;
    assert!(denied.contains("403 Forbidden"), "{denied}");
}

#[tokio::test]
async fn test_over_http_the_core_will_not_reach_a_loopback_upstream() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A perfectly reachable upstream — on loopback, where the guard forbids it.
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let upstream = axum::Router::new().route(
        "/stream.m3u8",
        axum::routing::get(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "#EXTM3U\n#EXT-X-ENDLIST\n"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    // This core runs under the *restrictive* policy — the one production runs —
    // rather than the loopback-reaching policy the shared fixture provides. That
    // is the entire point of this test, so the config is narrowed here rather
    // than inherited.
    let (_temp, mut config) = test_config();
    config.outbound.allow_private = false;
    let (srv_listener, srv_addr) = config.bind_listener().await.unwrap();
    let base_url = format!("http://{srv_addr}");
    let state = create_test_state_with_config(config);
    let app = delulu_core::server::build_app_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, app).await;
    });

    // A proxy session pointing straight at the loopback upstream.
    let token = "loopback_guard_session_token_0123456789abcdef0123456789abcdef012345";
    let now = chrono::Utc::now().timestamp();
    state
        .proxy_store
        .insert_session(delulu_core::proxy::StreamProxySession {
            token: token.to_string(),
            addon_id: "test_addon".to_string(),
            stream_url: format!("http://127.0.0.1:{upstream_port}/stream.m3u8"),
            headers: std::collections::BTreeMap::new(),
            media_format: Some("hls".to_string()),
            created_at: now,
        })
        .await
        .unwrap();

    let client = http_client();
    let res = client
        .get(format!("{base_url}/api/v1/stream/proxy/{token}"))
        .send()
        .await
        .unwrap();

    assert!(
        !res.status().is_success(),
        "the outbound guard must refuse the fetch, got {}",
        res.status()
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the upstream must never be contacted"
    );
}
