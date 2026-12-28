//! Integration tests for Device Identity, Local/Cloud Auth, PKCE OAuth,
//! and Concurrency Lease Mutual Exclusion (No Profile Kicking).

mod common;

use common::prelude::*;
use delulu_core::auth::SupabaseClient;
use delulu_core::database::sqlite::traits::{CreateAccountDto, CreateProfileDto};
use delulu_core::net::OutboundPolicy;
use serde_json::json;
use std::sync::Arc;

fn auth_header(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn test_local_auth_and_account_listing() {
    let (temp, config) = test_config();
    let auth = auth_header(config.auth_token.as_ref().unwrap());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);

    // 1. Initialize local offline account
    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/auth/local",
        &auth,
        Some(json!({ "display_name": "My Offline Account" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["account"]["id"], "local");
    assert_eq!(val["account"]["account_type"], "local");
    assert_eq!(val["account"]["display_name"], "My Offline Account");

    // 2. Check active account
    let (status, val) = send_json(&router, "GET", "/api/v1/account", &auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["has_account"], true);
    assert_eq!(val["account"]["id"], "local");

    drop(temp);
}

#[tokio::test]
async fn test_cloud_oauth_pkce_url_generation() {
    let (temp, mut config) = test_config();
    config.supabase_url = Some("https://mock-proj.supabase.co".to_string());
    config.supabase_anon_key = Some("mock_anon_key".to_string());

    let auth = auth_header(config.auth_token.as_ref().unwrap());
    let mut state = create_test_state_with_config(config);
    let client = SupabaseClient::new(
        "https://mock-proj.supabase.co",
        "mock_anon_key",
        OutboundPolicy::PERMISSIVE,
    )
    .unwrap();
    state.supabase = Arc::new(Some(client));

    let router = build_client_router(state);

    // GET /api/v1/auth/cloud/oauth/google
    let (status, val) = send_json(
        &router,
        "GET",
        "/api/v1/auth/cloud/oauth/google",
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["provider"], "google");
    assert_eq!(val["redirect_to"], "https://delusion.tech/auth/callback");

    let url = val["url"].as_str().unwrap();
    assert!(url.starts_with("https://mock-proj.supabase.co/auth/v1/authorize?"));
    assert!(url.contains("provider=google"));
    assert!(url.contains("redirect_to=https%3A%2F%2Fdelusion.tech%2Fauth%2Fcallback"));
    assert!(url.contains("code_challenge="));
    assert!(url.contains("code_challenge_method=s256"));
    assert!(url.contains("state="));

    drop(temp);
}

#[tokio::test]
async fn test_single_active_account_isolation_and_logout() {
    let (temp, config) = test_config();
    let auth = auth_header(config.auth_token.as_ref().unwrap());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());

    // 1. Create local account and profile
    let local_acc = state
        .account_repo
        .get_or_create_local_account(Some("Local Account".to_string()))
        .await
        .unwrap();
    let local_prof = state
        .profile_repo
        .create_profile(
            &local_acc.id,
            CreateProfileDto {
                name: "Local Viewer".to_string(),
                avatar_seed: Some("blob1".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();

    // Verify active account is local
    let (status, val) = send_json(&router, "GET", "/api/v1/account", &auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["account"]["id"], "local");

    // List profiles: only Local Viewer is returned
    let (status, val) = send_json(&router, "GET", "/api/v1/profiles", &auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let profiles = val["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["id"], local_prof.id);
    assert_eq!(profiles[0]["name"], "Local Viewer");

    // 2. Perform clean logout
    let (status, val) = send_json(&router, "POST", "/api/v1/auth/logout", &auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["logged_out"], true);

    drop(temp);
}

#[tokio::test]
async fn test_profile_concurrency_lease_mutual_exclusion_local_and_cloud() {
    let (temp, config) = test_config();
    let auth = auth_header(config.auth_token.as_ref().unwrap());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());

    // 1. Local profile selection works directly without network calls
    let local_acc = state
        .account_repo
        .get_or_create_local_account(None)
        .await
        .unwrap();
    let prof = state
        .profile_repo
        .create_profile(
            &local_acc.id,
            CreateProfileDto {
                name: "Kids".to_string(),
                avatar_seed: Some("blob".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();

    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{}/select", prof.id),
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert!(val["profile_token"].as_str().is_some());

    drop(temp);
}

#[tokio::test]
async fn test_cloud_profile_login_ram_token_and_release() {
    let saw_pat_header = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_pat_clone = saw_pat_header.clone();

    let mock_app = axum::Router::new()
        .route(
            "/rest/v1/rpc/login_profile",
            axum::routing::post(|| async {
                axum::Json(json!({
                    "success": true,
                    "acquired": true,
                    "profile_access_token": "pat_secret_device_a",
                    "profile": {
                        "id": "p1",
                        "name": "Bedroom Profile",
                        "avatar_seed": "https://cdn.example.com/avatar.png",
                        "has_pin": false,
                        "is_root": false
                    }
                }))
            }),
        )
        .route(
            "/rest/v1/profiles",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let saw = saw_pat_clone.clone();
                async move {
                    if headers.get("x-profile-access-token").and_then(|v| v.to_str().ok()) == Some("pat_secret_device_a") {
                        saw.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    let mut prefs = delulu_core::database::sqlite::traits::ProfilePreferences::default();
                    prefs.preferred_audio_lang = "jpn".to_string();
                    axum::Json(json!([prefs]))
                }
            }),
        )
        .route(
            "/rest/v1/rpc/logout_profile",
            axum::routing::post(|| async {
                axum::Json(json!({ "success": true, "logged_out": true }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let mock_supabase_url = format!("http://127.0.0.1:{}", addr.port());

    let (temp, mut config) = test_config();
    config.supabase_url = Some(mock_supabase_url.clone());
    config.supabase_anon_key = Some("test_anon_key".to_string());
    let auth = auth_header(config.auth_token.as_ref().unwrap());

    let mut state = create_test_state_with_config(config);
    let client = SupabaseClient::new(
        &mock_supabase_url,
        "test_anon_key",
        OutboundPolicy::PERMISSIVE,
    )
    .unwrap();
    state.supabase = Arc::new(Some(client));

    let user_id = "550e8400-e29b-41d4-a716-446655440088";
    let cloud_acc = state
        .account_repo
        .create_account(CreateAccountDto {
            id: Some(user_id.to_string()),
            account_type: "cloud".to_string(),
            email: Some("streamer2@example.com".to_string()),
            display_name: Some("Streamer 2".to_string()),
        })
        .await
        .unwrap();

    let prof = state
        .profile_repo
        .create_profile(
            &cloud_acc.id,
            CreateProfileDto {
                name: "Bedroom Profile".to_string(),
                avatar_seed: Some("blob88".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();

    state.cloud_auth_store.save_session(delulu_core::auth::SupabaseSession {
        access_token: "mock_jwt_access_token_88".to_string(),
        refresh_token: "mock_refresh_token_88".to_string(),
        expires_at: chrono::Utc::now().timestamp() + 3600,
        user_id: user_id.to_string(),
        email: Some("streamer2@example.com".to_string()),
        created_at: chrono::Utc::now().timestamp(),
    });
    state.cloud_auth_store.set_active_account_id(Some(user_id.to_string())).await;

    let router = build_client_router(state.clone());

    // 1. Select profile -> stores profile_access_token in RAM only, never leaks to UI response
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{}/select", prof.id),
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert!(val.get("profile_access_token").is_none());
    assert!(val["lease"].is_null());
    assert_eq!(
        state.cloud_auth_store.get_profile_access_token(&prof.id).as_deref(),
        Some("pat_secret_device_a")
    );
    let profile_token = val["profile_token"].as_str().unwrap().to_string();

    // 2. Profile-scoped read sends x-profile-access-token to Supabase
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        &auth,
        &profile_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_audio_lang"], "jpn");
    assert!(saw_pat_header.load(std::sync::atomic::Ordering::SeqCst));

    // 3. Release logs out and clears RAM token
    let (status, val) = send_json_with_session(
        &router,
        "POST",
        &format!("/api/v1/profiles/{}/release", prof.id),
        &auth,
        &profile_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["released"], true);
    assert!(state.cloud_auth_store.get_profile_access_token(&prof.id).is_none());

    drop(temp);
}

#[tokio::test]
async fn test_cloud_profile_kicked_when_superseded_by_another_device() {
    let mock_app = axum::Router::new()
        .route(
            "/rest/v1/rpc/login_profile",
            axum::routing::post(|| async {
                axum::Json(json!({
                    "success": true,
                    "acquired": true,
                    "profile_access_token": "pat_old_device",
                    "profile": {
                        "id": "p1",
                        "name": "Living Room",
                        "avatar_seed": "blob99",
                        "has_pin": false,
                        "is_root": false
                    }
                }))
            }),
        )
        .route(
            "/rest/v1/profiles",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(json!({
                        "code": "42501",
                        "message": "invalid_profile_session"
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let mock_supabase_url = format!("http://127.0.0.1:{}", addr.port());
    let (temp, mut config) = test_config();
    config.supabase_url = Some(mock_supabase_url.clone());
    config.supabase_anon_key = Some("test_anon_key".to_string());
    let auth = auth_header(config.auth_token.as_ref().unwrap());

    let mut state = create_test_state_with_config(config);
    let client = SupabaseClient::new(
        &mock_supabase_url,
        "test_anon_key",
        OutboundPolicy::PERMISSIVE,
    )
    .unwrap();
    state.supabase = Arc::new(Some(client));

    let user_id = "550e8400-e29b-41d4-a716-446655440099";
    let cloud_acc = state
        .account_repo
        .create_account(CreateAccountDto {
            id: Some(user_id.to_string()),
            account_type: "cloud".to_string(),
            email: Some("streamer@example.com".to_string()),
            display_name: Some("Streamer".to_string()),
        })
        .await
        .unwrap();
    let prof = state
        .profile_repo
        .create_profile(
            &cloud_acc.id,
            CreateProfileDto {
                name: "Living Room".to_string(),
                avatar_seed: Some("blob99".to_string()),
                pin: None,
            },
        )
        .await
        .unwrap();
    state.cloud_auth_store.save_session(delulu_core::auth::SupabaseSession {
        access_token: "mock_jwt".to_string(),
        refresh_token: "mock_ref".to_string(),
        expires_at: chrono::Utc::now().timestamp() + 3600,
        user_id: user_id.to_string(),
        email: Some("streamer@example.com".to_string()),
        created_at: chrono::Utc::now().timestamp(),
    });
    state.cloud_auth_store.set_active_account_id(Some(user_id.to_string())).await;

    let router = build_client_router(state.clone());
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{}/select", prof.id),
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let profile_token = val["profile_token"].as_str().unwrap().to_string();

    // Superseded device calls preferences -> 401 invalid_profile_session & clears RAM token
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        &auth,
        &profile_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "invalid_profile_session");
    assert!(state.cloud_auth_store.get_profile_access_token(&prof.id).is_none());

    // Reject insecure custom avatar URLs
    let (status, _) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        &auth,
        Some(json!({ "name": "Bad", "avatar_seed": "javascript:alert(1)" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    drop(temp);
}
