//! Accounts and profiles.
//!
//! Account hierarchy, deletion cascades, account-type validation, and the profile PIN
//! policy - including the lockout that follows ten consecutive failures.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

#[tokio::test]
async fn test_account_and_profile_hierarchy_lifecycle() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());
    let auth = "Bearer test_account_bearer_token_32_characters_ok";

    // 1. Initial GET /api/v1/account returns has_account: false when DB is fresh
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("GET")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["has_account"], false);
    assert!(val["account"].is_null());

    // 1b. POST /api/v1/auth/local explicitly creates the local account
    let req = Request::builder()
        .uri("/api/v1/auth/local")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "display_name": "Local Account" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["account"]["id"], "local");
    assert_eq!(val["account"]["account_type"], "local");
    assert_eq!(val["profile_count"], 0);
    assert_eq!(val["max_profiles"], 5);

    // 1c. Subsequent GET /api/v1/account returns has_account: true
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("GET")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["has_account"], true);
    assert_eq!(val["account"]["id"], "local");

    // 2. PATCH /api/v1/account updates display name
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("PATCH")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "display_name": "Sparsho's Local Family" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["account"]["display_name"], "Sparsho's Local Family");

    // 3. Create Profile 1 (Becomes Root Profile)
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "name": "Sparsho (Root)" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["profile"]["is_root"], true);
    let root_id = val["profile"]["id"].as_str().unwrap().to_string();

    // 4. Create Profiles 2, 3, 4, 5 (Secondary Profiles)
    for i in 2..=5 {
        let req = Request::builder()
            .uri("/api/v1/profiles")
            .method("POST")
            .header("Authorization", auth)
            .header("Content-Type", "application/json")
            .body(Body::from(json!({ "name": format!("Member {}", i) }).to_string()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(val["profile"]["is_root"], false);
    }

    // 5. Profile count in /api/v1/account is now 5
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("GET")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let val: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["profile_count"], 5);

    // 6. Creating 6th profile fails (Netflix max 5 profile rule)
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "name": "Member 6 (Overflow)" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["error"]["code"], json!("validation_error"));

    // 7. Root profile cannot be deleted (403 Forbidden), and — because it can
    // never succeed — the refusal is direct: it does not ask for a PIN, and on a
    // PIN-protected root it still answers 403 rather than 401 pin_required.
    // Put a PIN on the root profile first to prove the ordering.
    let (status, _) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{root_id}/pin"),
        auth,
        Some(json!({ "pin": "4321" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "root profile may carry a PIN");

    let req = Request::builder()
        .uri(format!("/api/v1/profiles/{}", root_id))
        .method("DELETE")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        val["error"]["code"],
        json!("forbidden"),
        "root delete is directly forbidden, never a PIN challenge"
    );

    // The root profile is still there.
    let req = Request::builder()
        .uri("/api/v1/profiles")
        .method("GET")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(
        val["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(root_id)),
        "the root profile survives the refusal"
    );
}

// ── Profiles are never a back door to an account ────────────────────────────

#[tokio::test]
async fn test_profiles_cannot_be_created_before_an_account_exists() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state);
    let auth = "Bearer test_account_bearer_token_32_characters_ok";

    // Both profile entry points refuse. Creating a profile used to create the
    // account that owned it, which meant an account could come into existence
    // without the user ever asking for one.
    for uri in ["/api/v1/profiles", "/api/v1/profiles/setup"] {
        let (status, body) = send_json(
            &router,
            "POST",
            uri,
            auth,
            Some(json!({ "name": "Orphan" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "POST {uri}: {body}");
        assert_eq!(body["error"]["code"], "conflict", "POST {uri}: {body}");
    }

    // Nothing was written on the way to being refused.
    let (_, val) = send_json(&router, "GET", "/api/v1/account", auth, None).await;
    assert_eq!(val["has_account"], false);
    assert_eq!(val["profile_count"], 0);

    // With the account created explicitly, the same call succeeds.
    let (status, _) = send_json(
        &router,
        "POST",
        "/api/v1/auth/local",
        auth,
        Some(json!({ "display_name": "Local" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        auth,
        Some(json!({ "name": "Root" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{val}");
    assert_eq!(val["profile"]["is_root"], true);
}

// ── Account Lifecycle: deletion, cascade, session invalidation ───────────────

#[tokio::test]
async fn test_account_deletion_cascades_and_requires_explicit_recreation() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());
    let auth = "Bearer test_account_bearer_token_32_characters_ok";

    // 1. Seed an owner account explicitly, then its root profile. A profile is
    //    never created implicitly alongside an account, so this is two steps.
    let req = Request::builder()
        .uri("/api/v1/auth/local")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "display_name": "Owner" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::builder()
        .uri("/api/v1/profiles/setup")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "name": "Owner" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let root_id = val["profile"]["id"].as_str().unwrap().to_string();

    // 2. Acquire a profile session, then write per-profile data
    let req = Request::builder()
        .uri(format!("/api/v1/profiles/{root_id}/select"))
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({}).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let profile_token = val["profile_token"].as_str().expect("profile_token").to_string();

    let req = Request::builder()
        .uri("/api/v1/watchlist")
        .method("POST")
        .header("Authorization", auth)
        .header("x-profile-token", &profile_token)
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({ "tmdb_id": 550, "media_type": "movie" }).to_string(),
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. DELETE /api/v1/account wipes the account and everything it owns
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("DELETE")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["deleted"], true);

    // 4. The profile session was invalidated along with the account
    let req = Request::builder()
        .uri("/api/v1/library")
        .method("GET")
        .header("Authorization", auth)
        .header("x-profile-token", &profile_token)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "deleting an account must invalidate its live profile sessions"
    );

    // 5. GET /account must NOT lazily re-create an account. Deleting is permanent;
    //    an account is only ever created by an explicit user action.
    let req = Request::builder()
        .uri("/api/v1/account")
        .method("GET")
        .header("Authorization", auth)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        val["has_account"], false,
        "GET /account must never create an account on the user's behalf"
    );
    assert!(val["account"].is_null());
    assert_eq!(val["profile_count"], 0);

    // 6. A new account is created only through an explicit user action
    let req = Request::builder()
        .uri("/api/v1/auth/local")
        .method("POST")
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "display_name": "Owner" }).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(val["account"]["id"], "local");
}

#[tokio::test]
async fn test_account_email_uniqueness_and_type_validation() {
    let db = DbManager::new_in_memory().expect("in-memory db init");
    let repo = SqliteAccountRepository::new(db);

    // 1. Account creation with a valid cloud type succeeds
    let a = repo
        .create_account(CreateAccountDto {
            id: None,
            account_type: "cloud".to_string(),
            email: Some("  Alice@Example.COM ".to_string()),
            display_name: Some("Alice".to_string()),
        })
        .await
        .expect("valid cloud account");
    // Email is normalized (trimmed + lowercased) and account_type is "cloud"
    assert_eq!(a.email.as_deref(), Some("alice@example.com"));
    assert_eq!(a.account_type, "cloud");

    // 2. A second account cannot reuse the same (normalized) email
    let dup = repo
        .create_account(CreateAccountDto {
            id: None,
            account_type: "cloud".to_string(),
            email: Some("alice@example.com".to_string()),
            display_name: Some("Impostor".to_string()),
        })
        .await;
    assert!(
        matches!(dup, Err(AppError::Conflict(_))),
        "duplicate email must be rejected with a conflict, got: {dup:?}"
    );

    // 3. An unknown account_type (like "martian" or old "online") is rejected as a validation error
    let bad = repo
        .create_account(CreateAccountDto {
            id: None,
            account_type: "martian".to_string(),
            email: None,
            display_name: None,
        })
        .await;
    assert!(
        matches!(bad, Err(AppError::Validation(_))),
        "unknown account_type must be rejected, got: {bad:?}"
    );

    let old_online = repo
        .create_account(CreateAccountDto {
            id: None,
            account_type: "online".to_string(),
            email: None,
            display_name: None,
        })
        .await;
    assert!(
        matches!(old_online, Err(AppError::Validation(_))),
        "legacy 'online' account_type must be rejected in favor of 'cloud', got: {old_online:?}"
    );

    // 4. get_or_create_account is idempotent and keyed by the given id
    let first = repo
        .get_or_create_account("cloud-account-1", "cloud", Some("Cloud".to_string()))
        .await
        .expect("first create");
    let second = repo
        .get_or_create_account("cloud-account-1", "cloud", Some("Ignored".to_string()))
        .await
        .expect("second create is idempotent");
    assert_eq!(first.id, "cloud-account-1");
    assert_eq!(second.id, "cloud-account-1");
    assert_eq!(
        first.created_at, second.created_at,
        "get_or_create_account must return the existing row on the second call"
    );
}

// ── Profile PIN policy: exactly 4 digits, identity gate, current-PIN required ──

#[tokio::test]
async fn test_profile_pin_policy_lifecycle() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());
    let auth = "Bearer test_account_bearer_token_32_characters_ok";

    // 1. Create the account. It must NOT create a profile, and setup is incomplete.
    let (status, val) =
        send_json(&router, "POST", "/api/v1/auth/local", auth, Some(json!({ "display_name": "Local" }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["profile_count"], 0);
    assert_eq!(val["setup_complete"], false, "account creation must not complete setup");

    let (status, val) = send_json(&router, "GET", "/api/v1/account", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["has_account"], true);
    assert_eq!(val["setup_complete"], false, "no profile yet → setup incomplete");

    // 2. PINs must be exactly 4 digits.
    for bad_pin in ["123", "12345", "12ab"] {
        let (status, val) = send_json(
            &router,
            "POST",
            "/api/v1/profiles",
            auth,
            Some(json!({ "name": "Bad PIN", "pin": bad_pin })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "PIN {bad_pin:?} must be rejected"
        );
        assert_eq!(
            val["error"]["code"],
            json!("validation_error"),
            "one code for the validation class, on every route"
        );
    }

    // 3. Valid 4-digit PIN is accepted.
    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        auth,
        Some(json!({ "name": "Protected", "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(val["profile"]["has_pin"], true);
    let pid = val["profile"]["id"].as_str().unwrap().to_string();

    // 4. Setup is complete once a profile exists.
    let (_, val) = send_json(&router, "GET", "/api/v1/account", auth, None).await;
    assert_eq!(val["setup_complete"], true);
    assert_eq!(val["profile_count"], 1);

    // 5. Renaming is PIN-gated: missing → pin_required, wrong → wrong_pin.
    let rename = Some(json!({ "name": "Renamed" }));
    let (status, val) = send_json(&router, "PATCH", &format!("/api/v1/profiles/{pid}"), auth, rename.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "pin_required");

    let (status, val) = send_json(
        &router,
        "PATCH",
        &format!("/api/v1/profiles/{pid}"),
        auth,
        Some(json!({ "name": "Renamed", "pin": "0000" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "wrong_pin");

    let (status, val) = send_json(
        &router,
        "PATCH",
        &format!("/api/v1/profiles/{pid}"),
        auth,
        Some(json!({ "name": "Renamed", "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "correct PIN must allow the rename");
    assert_eq!(val["profile"]["name"], "Renamed");

    // 6. Playback preferences are settings, not identity. They are reached
    //    through the profile session and never ask for the PIN again: the
    //    session only exists because the PIN was verified at select time.
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/select"),
        auth,
        Some(json!({ "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "selecting with the PIN opens a session");
    let session = val["profile_token"].as_str().unwrap().to_string();

    //    Bearer alone cannot reach the preference surface.
    let (status, val) = send_json(&router, "GET", "/api/v1/profile/preferences", auth, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "no_profile_session");

    //    With the session, the change lands and no PIN is asked for.
    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        auth,
        &session,
        Some(json!({ "preferred_sub_lang": "eng" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "language prefs must not be PIN-gated");
    assert_eq!(val["preferences"]["preferred_sub_lang"], "eng");

    //    Preferences must not leak through the bearer-only profile list.
    let (_, val) = send_json(&router, "GET", "/api/v1/profiles", auth, None).await;
    assert!(
        val["profiles"][0].get("preferred_sub_lang").is_none(),
        "prefs must not be readable with the bearer alone"
    );

    // 7. Changing the PIN requires the current PIN (the gate can't be cleared blind).
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/pin"),
        auth,
        Some(json!({ "pin": "9999" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "pin_required");

    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/pin"),
        auth,
        Some(json!({ "current_pin": "0000", "pin": "9999" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "wrong_pin");

    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/pin"),
        auth,
        Some(json!({ "current_pin": "1234", "pin": "9999" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["message"], "PIN set");

    // 8. Removing the PIN also requires the current one.
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/pin"),
        auth,
        Some(json!({ "current_pin": "9999", "pin": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["message"], "PIN removed");

    // 9. Without a PIN the profile is open again.
    let (status, _) = send_json(
        &router,
        "PATCH",
        &format!("/api/v1/profiles/{pid}"),
        auth,
        Some(json!({ "name": "Unlocked" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "no PIN → no gate");
}

#[tokio::test]
async fn test_profile_pin_lockout_after_ten_consecutive_failures() {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    let state = create_test_state_with_config(config);
    let router = build_client_router(state.clone());
    let auth = "Bearer test_account_bearer_token_32_characters_ok";

    let (_, val) = send_json(&router, "POST", "/api/v1/auth/local", auth, Some(json!({ "display_name": "Local" }))).await;
    assert_eq!(val["ok"], true);

    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        auth,
        Some(json!({ "name": "Locked", "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let pid = val["profile"]["id"].as_str().unwrap().to_string();

    // A sibling profile (no PIN) and its session, opened before the lockout, so
    // the test can prove the ejection is scoped to the locked profile.
    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        auth,
        Some(json!({ "name": "Sibling" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sibling = val["profile"]["id"].as_str().unwrap().to_string();

    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{sibling}/select"),
        auth,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "another profile must not be locked out");
    let sibling_session = val["profile_token"].as_str().unwrap().to_string();

    // A session on the locked profile, opened with the correct PIN *before* the
    // failures. Locking must eject this one too.
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/select"),
        auth,
        Some(json!({ "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let locked_session = val["profile_token"].as_str().unwrap().to_string();

    // Nine consecutive wrong attempts → wrong_pin (not yet locked).
    for attempt in 1..=9 {
        let (status, val) = send_json(
            &router,
            "POST",
            &format!("/api/v1/profiles/{pid}/select"),
            auth,
            Some(json!({ "pin": "0000" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
        assert_eq!(val["error"]["code"], "wrong_pin", "attempt {attempt}");
    }

    // The 10th consecutive failure trips the lockout.
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/select"),
        auth,
        Some(json!({ "pin": "0000" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(val["error"]["code"], "too_many_attempts");
    let retry = val["error"]["retry_after_seconds"].as_u64().unwrap_or(0);
    assert!(retry > 0 && retry <= 30 * 60, "retry_after_seconds out of range: {retry}");

    // While locked, even the correct PIN is refused.
    let (status, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{pid}/select"),
        auth,
        Some(json!({ "pin": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(val["error"]["code"], "too_many_attempts");

    // Locking ejects: the session opened before the lockout is now dead.
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/library",
        auth,
        &locked_session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a locked profile's session must be revoked");
    assert_eq!(val["error"]["code"], "invalid_profile_session");

    // The sibling's session is untouched: the lock is per-profile.
    let (status, _) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/library",
        auth,
        &sibling_session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "another profile's session must survive");

    // The account bearer is untouched too, so the unlock path stays reachable.
    let (status, _) = send_json(&router, "GET", "/api/v1/profiles", auth, None).await;
    assert_eq!(status, StatusCode::OK, "the bearer must still reach the profile list");
}

// ── Over a real socket ──────────────────────────────────────────────────────
//
// The tests above drive the router directly. This one boots a whole core with
// `boot_core` and speaks HTTP to it, so the middleware chain is real: profile
// context is resolved from headers before any handler runs.

#[tokio::test]
async fn test_over_http_a_profile_token_alone_decides_whose_data_is_read() {
    let (temp, config) = test_config();
    let core = boot_core(temp, config).await;
    let client = http_client();
    let auth = core.bearer();

    // 0. The account is created by an explicit user action; a profile is not.
    let res = client
        .post(core.url("/api/v1/auth/local"))
        .header("Authorization", &auth)
        .json(&json!({ "display_name": "Owner" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 1. Create and select the root profile (P1).
    let res = client
        .post(core.url("/api/v1/profiles/setup"))
        .header("Authorization", &auth)
        .json(&json!({ "name": "Owner P1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let p1_id = res.json::<serde_json::Value>().await.unwrap()["profile"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let res = client
        .post(core.url(&format!("/api/v1/profiles/{p1_id}/select")))
        .header("Authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let p1_token = res.json::<serde_json::Value>().await.unwrap()["profile_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Create and select a second profile (P2).
    let res = client
        .post(core.url("/api/v1/profiles"))
        .header("Authorization", &auth)
        .json(&json!({ "name": "Profile P2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let p2_id = res.json::<serde_json::Value>().await.unwrap()["profile"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let res = client
        .post(core.url(&format!("/api/v1/profiles/{p2_id}/select")))
        .header("Authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let p2_token = res.json::<serde_json::Value>().await.unwrap()["profile_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Write library data under P1.
    let res = client
        .post(core.url("/api/v1/watchlist"))
        .header("Authorization", &auth)
        .header("x-profile-token", &p1_token)
        .json(&json!({ "tmdb_id": 550, "media_type": "movie" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = client
        .post(core.url("/api/v1/watched"))
        .header("Authorization", &auth)
        .header("x-profile-token", &p1_token)
        .json(&json!({
            "tmdb_id": 550,
            "media_type": "movie",
            "completed": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let p1_watched_id = res.json::<serde_json::Value>().await.unwrap()["item"]["id"]
        .as_i64()
        .unwrap();

    // 4. P1's writes are invisible under P2.
    let body = client
        .get(core.url("/api/v1/watchlist/check/movie/550"))
        .header("Authorization", &auth)
        .header("x-profile-token", &p2_token)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["in_watchlist"], false);

    // 5. Naming P1 explicitly in a query parameter or header changes nothing:
    //    the profile token alone decides whose data is read.
    let body = client
        .get(core.url(&format!(
            "/api/v1/watchlist/check/movie/550?profile_id={p1_id}"
        )))
        .header("Authorization", &auth)
        .header("X-Profile-Id", &p1_id)
        .header("x-profile-token", &p2_token)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        body["in_watchlist"], false,
        "?profile_id and X-Profile-Id must be completely ignored"
    );

    // 6. Deleting one of P1's rows by id, from P2, must miss.
    let res = client
        .delete(core.url(&format!("/api/v1/watched/id/{p1_watched_id}")))
        .header("Authorization", &auth)
        .header("x-profile-token", &p2_token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let body = client
        .get(core.url("/api/v1/watched/check/movie/550"))
        .header("Authorization", &auth)
        .header("x-profile-token", &p1_token)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["is_watched"], true, "P1's row must survive the attempt");

    // 7. A forged or unknown profile token is not a profile at all.
    let res = client
        .get(core.url("/api/v1/library"))
        .header("Authorization", &auth)
        .header("x-profile-token", "non_existent_profile_token_or_forged")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 8. Deleting P2 revokes its session.
    let res = client
        .delete(core.url(&format!("/api/v1/profiles/{p2_id}")))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = client
        .get(core.url("/api/v1/library"))
        .header("Authorization", &auth)
        .header("x-profile-token", &p2_token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 9. The last profile cannot be deleted: an account with no profile is a
    //    state the setup flow does not have to recover from.
    let res = client
        .delete(core.url(&format!("/api/v1/profiles/{p1_id}")))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert!(res.status().is_client_error(), "got {}", res.status());
}
