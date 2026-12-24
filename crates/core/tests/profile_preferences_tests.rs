//! Per-profile playback preferences.
//!
//! Preferences are settings *as* the profile, not identity. They are reached
//! through the profile session (`GET`/`PATCH /api/v1/profile/preferences`), are
//! isolated per profile, and never ask for the PIN — a session only exists
//! because the PIN was verified at select time.
//!
//! See `tests/common/mod.rs` for the shared fixtures.

mod common;

use common::prelude::*;

const AUTH: &str = "Bearer test_account_bearer_token_32_characters_ok";

fn test_config_with_bearer() -> Config {
    let mut config = delulu_core::config::Config::for_tests();
    config.auth_token = Some("test_account_bearer_token_32_characters_ok".to_string());
    config
}

/// Create an account, add a profile, select it and return `(profile_id, session)`.
async fn add_profile(
    router: &axum::Router,
    name: &str,
    pin: Option<&str>,
) -> (String, String) {
    let body = match pin {
        Some(pin) => json!({ "name": name, "pin": pin }),
        None => json!({ "name": name }),
    };
    let (status, val) = send_json(router, "POST", "/api/v1/profiles", AUTH, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "create profile: {val}");
    let profile_id = val["profile"]["id"].as_str().unwrap().to_string();

    let select_body = match pin {
        Some(pin) => json!({ "pin": pin }),
        None => json!({}),
    };
    let (status, val) = send_json(
        router,
        "POST",
        &format!("/api/v1/profiles/{profile_id}/select"),
        AUTH,
        Some(select_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "select profile: {val}");
    let session = val["profile_token"].as_str().unwrap().to_string();
    (profile_id, session)
}

#[tokio::test]
async fn test_preferences_are_session_scoped_and_isolated() {
    let state = create_test_state_with_config(test_config_with_bearer());
    let router = build_client_router(state.clone());

    let (_, val) = send_json(
        &router,
        "POST",
        "/api/v1/auth/local",
        AUTH,
        Some(json!({ "display_name": "Local" })),
    )
    .await;
    assert_eq!(val["ok"], true);

    let (p1, s1) = add_profile(&router, "One", None).await;
    let (p2, s2) = add_profile(&router, "Two", None).await;

    // 1. A fresh profile has default preferences.
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_audio_lang"], "original");
    assert_eq!(val["preferences"]["preferred_sub_lang"], "eng");
    assert_eq!(val["preferences"]["auto_load_subtitles"], false);
    assert_eq!(val["preferences"]["show_discord_activity"], true);
    assert_eq!(val["preferences"]["sub_size"], "100%");
    assert_eq!(val["preferences"]["sub_color"], "#ffffff");
    assert_eq!(val["preferences"]["sub_outline_color"], "transparent");

    // 2. Bearer alone cannot reach the preference surface at all.
    let (status, val) = send_json(&router, "GET", "/api/v1/profile/preferences", AUTH, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "no_profile_session");

    let (status, val) = send_json(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        Some(json!({ "preferred_sub_lang": "spa" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "no_profile_session");

    // 3. A change lands on the session's profile.
    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        Some(json!({ "preferred_audio_lang": "eng", "preferred_sub_lang": "spa" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_audio_lang"], "eng");
    assert_eq!(val["preferences"]["preferred_sub_lang"], "spa");

    let (_, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        None,
    )
    .await;
    assert_eq!(val["preferences"]["preferred_audio_lang"], "eng");
    assert_eq!(val["preferences"]["preferred_sub_lang"], "spa");

    // 4. Another profile is unaffected: preferences are per profile.
    let (_, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s2,
        None,
    )
    .await;
    assert_eq!(val["preferences"]["preferred_audio_lang"], "original", "P2 must not see P1's audio");
    assert_eq!(val["preferences"]["preferred_sub_lang"], "eng", "P2 must not see P1's subtitles");

    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &s2,
        Some(json!({ "preferred_sub_lang": "fra" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_sub_lang"], "fra");

    let (_, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        None,
    )
    .await;
    assert_eq!(val["preferences"]["preferred_sub_lang"], "spa", "P1 must keep its own value");

    // 5. An omitted field is left alone; an empty string resets it to default.
    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        Some(json!({ "preferred_sub_lang": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_sub_lang"], "eng", "empty string resets to default");
    assert_eq!(val["preferences"]["preferred_audio_lang"], "eng", "omitted field is unchanged");

    // 6. The bearer-only profile list must not leak preferences.
    let (_, val) = send_json(&router, "GET", "/api/v1/profiles", AUTH, None).await;
    let profiles = val["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2);
    for profile in profiles {
        assert!(profile.get("preferred_audio_lang").is_none(), "prefs must not leak: {profile}");
        assert!(profile.get("preferred_sub_lang").is_none(), "prefs must not leak: {profile}");
    }

    // 7. Creating a profile cannot seed preferences either.
    let (status, val) = send_json(
        &router,
        "POST",
        "/api/v1/profiles",
        AUTH,
        Some(json!({ "name": "Three", "preferred_sub_lang": "deu" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p3 = val["profile"]["id"].as_str().unwrap().to_string();
    assert!(val["profile"].get("preferred_sub_lang").is_none());

    let (_, val) = send_json(
        &router,
        "POST",
        &format!("/api/v1/profiles/{p3}/select"),
        AUTH,
        Some(json!({})),
    )
    .await;
    let s3 = val["profile_token"].as_str().unwrap().to_string();
    let (_, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s3,
        None,
    )
    .await;
    assert_eq!(val["preferences"]["preferred_sub_lang"], "eng", "create must not seed prefs");
    let _ = (p1, p2);
}

#[tokio::test]
async fn test_preferences_never_ask_for_the_pin() {
    let state = create_test_state_with_config(test_config_with_bearer());
    let router = build_client_router(state.clone());

    let (_, val) = send_json(
        &router,
        "POST",
        "/api/v1/auth/local",
        AUTH,
        Some(json!({ "display_name": "Local" })),
    )
    .await;
    assert_eq!(val["ok"], true);

    // The session was opened with the PIN; from here on, preferences must not
    // ask for it again.
    let (pid, session) = add_profile(&router, "Protected", Some("1234")).await;

    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &session,
        Some(json!({ "preferred_audio_lang": "ben" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prefs must not be PIN-gated: {val}");
    assert_eq!(val["preferences"]["preferred_audio_lang"], "ben");

    // The preference surface is not wired through the identity route: a prefs
    // field sent there is ignored, and the stored value is untouched.
    let (status, _) = send_json(
        &router,
        "PATCH",
        &format!("/api/v1/profiles/{pid}"),
        AUTH,
        Some(json!({ "preferred_audio_lang": "jpn" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &session,
        None,
    )
    .await;
    assert_eq!(val["preferences"]["preferred_audio_lang"], "ben", "identity route must not touch prefs");

    // Renaming on the same profile still requires the PIN: identity is gated,
    // preferences are not.
    let (status, val) = send_json(
        &router,
        "PATCH",
        &format!("/api/v1/profiles/{pid}"),
        AUTH,
        Some(json!({ "name": "Renamed" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], "pin_required");
}

#[tokio::test]
async fn test_playback_preferences_defaults_and_updates() {
    let state = create_test_state_with_config(test_config_with_bearer());
    let router = build_client_router(state.clone());

    let (_, val) = send_json(
        &router,
        "POST",
        "/api/v1/auth/local",
        AUTH,
        Some(json!({ "display_name": "Playback Account" })),
    )
    .await;
    assert_eq!(val["ok"], true);

    let (_p1, s1) = add_profile(&router, "Streamer 1", None).await;
    let (_p2, s2) = add_profile(&router, "Streamer 2", None).await;

    // 1. Check default values on fresh profile
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let prefs = &val["preferences"];
    assert_eq!(prefs["preferred_audio_lang"], "original");
    assert_eq!(prefs["preferred_sub_lang"], "eng");
    assert_eq!(prefs["auto_load_subtitles"], false);
    assert_eq!(prefs["sub_size"], "100%");
    assert_eq!(prefs["sub_color"], "#ffffff");
    assert_eq!(prefs["sub_outline_color"], "transparent");
    assert_eq!(prefs["show_discord_activity"], true);
    assert_eq!(prefs["preferred_resolution"], "1080p");
    assert_eq!(prefs["preferred_stream_type"], "auto");
    assert_eq!(prefs["auto_play_source"], true);
    assert_eq!(prefs["resolution_fallback_mode"], "lower");
    assert_eq!(prefs["dead_torrent_guard"], true);
    assert_eq!(prefs["torrent_min_seeders"], 5);
    assert_eq!(prefs["autoplay_next_episode"], true);
    assert_eq!(prefs["prefetch_next_episode"], true);
    assert_eq!(prefs["next_episode_toast"], true);

    // 2. Update with camelCase payload (e.g. 360p, torrent, lower, etc.)
    let update_body = json!({
        "preferredAudioLang": "jpn",
        "preferredSubLang": "ben",
        "autoLoadSubtitles": true,
        "subSize": "125%",
        "subColor": "#ffff00",
        "subOutlineColor": "#000000",
        "showDiscordActivity": false,
        "preferredResolution": "360p",
        "preferredStreamType": "torrent",
        "autoPlaySource": false,
        "resolutionFallbackMode": "higher",
        "deadTorrentGuard": false,
        "torrentMinSeeders": 12,
        "autoplayNextEpisode": false,
        "prefetchNextEpisode": false,
        "nextEpisodeToast": true
    });

    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        Some(update_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let updated = &val["preferences"];
    assert_eq!(updated["preferred_audio_lang"], "jpn");
    assert_eq!(updated["preferred_sub_lang"], "ben");
    assert_eq!(updated["auto_load_subtitles"], true);
    assert_eq!(updated["sub_size"], "125%");
    assert_eq!(updated["sub_color"], "#ffff00");
    assert_eq!(updated["sub_outline_color"], "#000000");
    assert_eq!(updated["show_discord_activity"], false);
    assert_eq!(updated["preferred_resolution"], "360p");
    assert_eq!(updated["preferred_stream_type"], "torrent");
    assert_eq!(updated["auto_play_source"], false);
    assert_eq!(updated["resolution_fallback_mode"], "higher");
    assert_eq!(updated["dead_torrent_guard"], false);
    assert_eq!(updated["torrent_min_seeders"], 12);
    assert_eq!(updated["autoplay_next_episode"], false);
    assert_eq!(updated["prefetch_next_episode"], false);
    assert_eq!(updated["next_episode_toast"], true);

    // 3. Verify persistence via GET
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fetched = &val["preferences"];
    assert_eq!(fetched["preferred_audio_lang"], "jpn");
    assert_eq!(fetched["preferred_sub_lang"], "ben");
    assert_eq!(fetched["auto_load_subtitles"], true);
    assert_eq!(fetched["sub_size"], "125%");
    assert_eq!(fetched["sub_color"], "#ffff00");
    assert_eq!(fetched["sub_outline_color"], "#000000");
    assert_eq!(fetched["show_discord_activity"], false);
    assert_eq!(fetched["preferred_resolution"], "360p");
    assert_eq!(fetched["preferred_stream_type"], "torrent");
    assert_eq!(fetched["auto_play_source"], false);
    assert_eq!(fetched["resolution_fallback_mode"], "higher");
    assert_eq!(fetched["dead_torrent_guard"], false);
    assert_eq!(fetched["torrent_min_seeders"], 12);
    assert_eq!(fetched["autoplay_next_episode"], false);
    assert_eq!(fetched["prefetch_next_episode"], false);
    assert_eq!(fetched["next_episode_toast"], true);

    // 4. Verify Profile 2 is unaffected (isolation)
    let (status, val) = send_json_with_session(
        &router,
        "GET",
        "/api/v1/profile/preferences",
        AUTH,
        &s2,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_resolution"], "1080p");
    assert_eq!(val["preferences"]["auto_play_source"], true);

    // 5. Partial update: change only preferred_resolution to "4k"
    let (status, val) = send_json_with_session(
        &router,
        "PATCH",
        "/api/v1/profile/preferences",
        AUTH,
        &s1,
        Some(json!({ "preferred_resolution": "4k" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["preferences"]["preferred_resolution"], "4k");
    // Ensure untouched fields remain as previously set
    assert_eq!(val["preferences"]["preferred_stream_type"], "torrent");
    assert_eq!(val["preferences"]["auto_play_source"], false);
}
