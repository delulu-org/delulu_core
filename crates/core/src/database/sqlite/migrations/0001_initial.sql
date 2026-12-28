-- Migration 0001: Baseline schema (consolidated initial baseline)

CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

-- 1. Accounts (Identity layer: Local or Cloud)
CREATE TABLE IF NOT EXISTS accounts (
    id           TEXT PRIMARY KEY,
    account_type TEXT NOT NULL DEFAULT 'local',
    email        TEXT,
    display_name TEXT,
    created_at   INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

CREATE INDEX IF NOT EXISTS idx_accounts_type ON accounts(account_type);

-- Email is the natural key for cloud accounts; enforce uniqueness when present
-- (local accounts have no email). Partial index so NULLs are unconstrained.
CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_email_unique
ON accounts(email) WHERE email IS NOT NULL;

-- 2. Profiles (Netflix-style, up to 5 per account)
CREATE TABLE IF NOT EXISTS profiles (
    id                   TEXT PRIMARY KEY,
    owner_id             TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name                 TEXT NOT NULL,
    pin_hash             TEXT,
    is_root              INTEGER NOT NULL DEFAULT 0,
    created_at           INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    preferred_audio_lang         TEXT NOT NULL DEFAULT 'original',
    preferred_sub_lang           TEXT NOT NULL DEFAULT 'eng',
    auto_load_subtitles          INTEGER NOT NULL DEFAULT 0,
    sub_size                     TEXT NOT NULL DEFAULT '100%',
    sub_color                    TEXT NOT NULL DEFAULT '#ffffff',
    sub_outline_color            TEXT NOT NULL DEFAULT 'transparent',
    show_discord_activity        INTEGER NOT NULL DEFAULT 1,
    avatar_seed                  TEXT,
    preferred_resolution         TEXT NOT NULL DEFAULT '1080p',
    preferred_stream_type        TEXT NOT NULL DEFAULT 'auto',
    auto_play_source             INTEGER NOT NULL DEFAULT 1,
    resolution_fallback_mode     TEXT NOT NULL DEFAULT 'lower',
    dead_torrent_guard           INTEGER NOT NULL DEFAULT 1,
    torrent_min_seeders          INTEGER NOT NULL DEFAULT 5,
    autoplay_next_episode        INTEGER NOT NULL DEFAULT 1,
    prefetch_next_episode        INTEGER NOT NULL DEFAULT 1,
    next_episode_toast           INTEGER NOT NULL DEFAULT 1,
    failed_pin_attempts          INTEGER NOT NULL DEFAULT 0,
    pin_locked_until             INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_profiles_owner ON profiles(owner_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_profiles_root ON profiles(owner_id, is_root);

-- 3. Profile Sessions
CREATE TABLE IF NOT EXISTS profile_sessions (
    token TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    expires_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_profile_sessions_profile ON profile_sessions(profile_id);
CREATE INDEX IF NOT EXISTS idx_profile_sessions_owner ON profile_sessions(owner_id);

CREATE TABLE IF NOT EXISTS addon_states (
    uid TEXT PRIMARY KEY,
    addon_type TEXT NOT NULL,
    addon_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    -- Where an HTTP addon is queried: the manifest's declared `baseUrl`.
    -- `installed_from` is provenance only (the URL the manifest was fetched
    -- from); it is never used to derive the address.
    base_url TEXT,
    installed_from TEXT NOT NULL DEFAULT '',
    manifest_json TEXT NOT NULL,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    is_installed INTEGER NOT NULL DEFAULT 1,
    binary_name TEXT,
    expected_sha256 TEXT,
    has_meta_capability INTEGER NOT NULL DEFAULT 0,
    has_direct_stream_capability INTEGER NOT NULL DEFAULT 0,
    has_torrent_capability INTEGER NOT NULL DEFAULT 0,
    has_subtitle_capability INTEGER NOT NULL DEFAULT 0,
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    api_key_required INTEGER NOT NULL DEFAULT 0,
    api_key_page_url TEXT,
    api_key_encrypted TEXT,
    available_version TEXT,
    last_update_check_at INTEGER NOT NULL DEFAULT 0,
    installed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (addon_type, addon_id, installed_from)
);

CREATE INDEX IF NOT EXISTS idx_addon_states_type ON addon_states(addon_type);
CREATE INDEX IF NOT EXISTS idx_addon_states_type_id ON addon_states(addon_type, addon_id);
CREATE INDEX IF NOT EXISTS idx_addon_states_type_enabled ON addon_states(addon_type, is_enabled);
CREATE INDEX IF NOT EXISTS idx_addon_states_meta ON addon_states(is_enabled, has_meta_capability);
CREATE INDEX IF NOT EXISTS idx_addon_states_stream ON addon_states(is_enabled, has_direct_stream_capability);
CREATE INDEX IF NOT EXISTS idx_addon_states_torrent ON addon_states(is_enabled, has_torrent_capability);
CREATE INDEX IF NOT EXISTS idx_addon_states_subtitle ON addon_states(is_enabled, has_subtitle_capability);

CREATE TABLE IF NOT EXISTS continue_watching (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    tmdb_id INTEGER NOT NULL,
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    season_number INTEGER NOT NULL DEFAULT -1 CHECK (season_number <> 0),
    episode_number INTEGER NOT NULL DEFAULT -1,
    current_time_sec REAL NOT NULL DEFAULT 0.0,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    progress_percentage REAL NOT NULL DEFAULT 0.0,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    UNIQUE(profile_id, tmdb_id, media_type)
);

CREATE INDEX IF NOT EXISTS idx_continue_watching_recent ON continue_watching(profile_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS watch_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    tmdb_id INTEGER NOT NULL,
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    season_number INTEGER CHECK (season_number IS NULL OR season_number <> 0),
    episode_number INTEGER,
    completed INTEGER NOT NULL DEFAULT 1,
    up_next_dismissed INTEGER NOT NULL DEFAULT 0,
    watched_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_watch_history_unique
ON watch_history(profile_id, tmdb_id, media_type, COALESCE(season_number, -1), COALESCE(episode_number, -1));

CREATE INDEX IF NOT EXISTS idx_watch_history_watched ON watch_history(profile_id, watched_at DESC);
CREATE INDEX IF NOT EXISTS idx_watch_history_title_watched ON watch_history(profile_id, completed, COALESCE(season_number, -1), COALESCE(episode_number, -1), watched_at DESC);

CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    tmdb_id INTEGER NOT NULL,
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    added_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    UNIQUE(profile_id, tmdb_id, media_type)
);

CREATE INDEX IF NOT EXISTS idx_watchlist_added ON watchlist(profile_id, added_at DESC);

CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    tmdb_id INTEGER NOT NULL,
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    added_at INTEGER NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    UNIQUE(profile_id, tmdb_id, media_type)
);

CREATE INDEX IF NOT EXISTS idx_favorites_added ON favorites(profile_id, added_at DESC);

CREATE TABLE IF NOT EXISTS media_response_cache (
    cache_key TEXT PRIMARY KEY,
    capability TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_media_cache_expires ON media_response_cache(expires_at);
CREATE INDEX IF NOT EXISTS idx_media_cache_cap ON media_response_cache(capability, expires_at);

CREATE TABLE IF NOT EXISTS media_title_meta (
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    tmdb_id INTEGER NOT NULL,
    imdb_id TEXT,
    overall_imdb_rating REAL,
    tomatometer_score INTEGER,
    tomatometer_state TEXT,
    popcornmeter_score INTEGER,
    popcornmeter_state TEXT,
    metacritic_score INTEGER,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (media_type, tmdb_id)
);

CREATE INDEX IF NOT EXISTS idx_media_title_meta_expires ON media_title_meta(expires_at);

CREATE TABLE IF NOT EXISTS media_episode_ratings (
    tmdb_id INTEGER NOT NULL,
    season_number INTEGER NOT NULL,
    episode_number INTEGER NOT NULL,
    rating REAL NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (tmdb_id, season_number, episode_number)
);

CREATE INDEX IF NOT EXISTS idx_media_ep_ratings_lookup ON media_episode_ratings(tmdb_id, season_number);
CREATE INDEX IF NOT EXISTS idx_media_ep_ratings_expires ON media_episode_ratings(expires_at);

CREATE TABLE IF NOT EXISTS local_engine_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS catalog_sources (
    url TEXT PRIMARY KEY,
    added_at INTEGER NOT NULL,
    last_synced_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS catalog_items (
    catalog_url TEXT NOT NULL REFERENCES catalog_sources(url) ON DELETE CASCADE,
    uid TEXT NOT NULL,
    addon_id TEXT NOT NULL,
    addon_type TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    description TEXT,
    publisher TEXT,
    manifest_url TEXT NOT NULL,
    logo TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (catalog_url, uid)
);

CREATE INDEX IF NOT EXISTS idx_catalog_items_type ON catalog_items(addon_type);
CREATE INDEX IF NOT EXISTS idx_catalog_items_uid ON catalog_items(uid);
