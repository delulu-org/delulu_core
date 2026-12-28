use crate::addons::AddonType;
use crate::error::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ── Account System ──────────────────────────────────────────────────────────

/// An Account represents the root identity (Local or Cloud/Supabase).
/// An account owns up to 5 profiles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub account_type: String, // "local" | "cloud"
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct CreateAccountDto {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_account_type_local")]
    pub account_type: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

fn default_account_type_local() -> String {
    "local".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateAccountDto {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[async_trait]
pub trait AccountRepository: Send + Sync {
    /// Get account by ID.
    async fn get_account(&self, id: &str) -> Result<Option<Account>>;

    /// Get the first account stored in database (local or cloud), if any exists.
    async fn get_first_account(&self) -> Result<Option<Account>>;

    /// List all accounts stored in database.
    async fn list_accounts(&self) -> Result<Vec<Account>>;

    /// Create a new account.
    async fn create_account(&self, dto: CreateAccountDto) -> Result<Account>;

    /// Get an account by `id`, creating it (idempotently) if it does not exist.
    ///
    /// Safe under concurrent callers: uses `INSERT OR IGNORE` followed by a
    /// read, so racing requests converge on a single row instead of erroring.
    async fn get_or_create_account(
        &self,
        id: &str,
        account_type: &str,
        display_name: Option<String>,
    ) -> Result<Account>;

    /// Get existing or create the default local account (`id = "local"`).
    async fn get_or_create_local_account(&self, display_name: Option<String>) -> Result<Account>;

    /// Update display name or email on account.
    async fn update_account(&self, id: &str, dto: UpdateAccountDto) -> Result<Account>;
}

// ── Profile System (Phase 2B) ────────────────────────────────────────────────

/// A viewer profile belonging to an owner account.
/// `is_root = true` → auto-created, cannot be deleted.
/// `pin_hash` is a bcrypt hash; None means no PIN required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub owner_id: String,
    pub name: String,
    /// Client-chosen or client-generated blobatar seed.
    pub avatar_seed: String,
    #[serde(skip_serializing)]
    pub pin_hash: Option<String>,
    pub is_root: bool,
    /// BCP-47 language tag e.g. "eng", "ben", "jpn". None = app default.
    pub preferred_audio_lang: Option<String>,
    /// BCP-47 language tag. None = no subtitle (or app default).
    pub preferred_sub_lang: Option<String>,
    pub created_at: i64,
    #[serde(default)]
    pub failed_pin_attempts: u32,
    #[serde(default)]
    pub pin_locked_until: i64,
}

impl Profile {
    pub fn has_pin(&self) -> bool {
        self.pin_hash.is_some()
    }
}

/// API response shape for a profile (no pin_hash exposed).
///
/// Identity only. Playback preferences (`preferred_audio_lang`,
/// `preferred_sub_lang`) are deliberately absent: they are read and written
/// through the profile-session-scoped `/profile/preferences` resource, never
/// through the bearer-only profile list.
#[derive(Debug, Clone, Serialize)]
pub struct ProfileResponse {
    pub id: String,
    pub owner_id: String,
    pub name: String,
    pub avatar_seed: String,
    pub has_pin: bool,
    pub is_root: bool,
    pub created_at: i64,
}

impl From<Profile> for ProfileResponse {
    fn from(p: Profile) -> Self {
        let has_pin = p.has_pin();
        ProfileResponse {
            id: p.id,
            owner_id: p.owner_id,
            name: p.name,
            avatar_seed: p.avatar_seed,
            has_pin,
            is_root: p.is_root,
            created_at: p.created_at,
        }
    }
}

fn default_pref_resolution() -> String {
    "1080p".to_string()
}
fn default_pref_stream_type() -> String {
    "auto".to_string()
}
fn default_pref_true() -> bool {
    true
}
fn default_pref_false() -> bool {
    false
}
fn default_pref_fallback_mode() -> String {
    "lower".to_string()
}
fn default_pref_min_seeders() -> u32 {
    5
}
fn default_pref_audio_lang() -> String {
    "original".to_string()
}
fn default_pref_sub_lang() -> String {
    "eng".to_string()
}
fn default_pref_sub_size() -> String {
    "100%".to_string()
}
fn default_pref_sub_color() -> String {
    "#ffffff".to_string()
}
fn default_pref_sub_transparent() -> String {
    "transparent".to_string()
}

/// A profile's playback preferences.
///
/// These are settings *as* the profile, not identity: they are reached through
/// `AuthContext` (a live profile session) and never ask for the PIN. A session
/// only exists because the PIN was verified at select time, so the session
/// already proves what a re-prompt would ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePreferences {
    /// BCP-47 language tag or "original". Default: "original".
    #[serde(default = "default_pref_audio_lang", alias = "preferredAudioLang")]
    pub preferred_audio_lang: String,
    /// BCP-47 language tag. Default: "eng".
    #[serde(default = "default_pref_sub_lang", alias = "preferredSubLang")]
    pub preferred_sub_lang: String,
    /// Whether subtitles automatically load on playback start. Default: false.
    #[serde(default = "default_pref_false", alias = "autoLoadSubtitles")]
    pub auto_load_subtitles: bool,
    /// Subtitle font size percentage. Default: "100%".
    #[serde(default = "default_pref_sub_size", alias = "subSize", alias = "subtitleSize")]
    pub sub_size: String,
    /// Subtitle text HEX color. Default: "#ffffff".
    #[serde(default = "default_pref_sub_color", alias = "subColor", alias = "subtitleColor")]
    pub sub_color: String,
    /// Subtitle outline stroke color. Default: "transparent".
    #[serde(default = "default_pref_sub_transparent", alias = "subOutlineColor", alias = "subtitleOutlineColor")]
    pub sub_outline_color: String,
    /// Show Discord Rich Presence activity. Default: true.
    #[serde(default = "default_pref_true", alias = "showDiscordActivity", alias = "discordRpcEnabled")]
    pub show_discord_activity: bool,

    /// Preferred playback resolution: "4k", "1440p", "1080p", "720p", "480p", "360p".
    /// Default: "1080p".
    #[serde(default = "default_pref_resolution", alias = "preferredResolution")]
    pub preferred_resolution: String,

    /// Preferred stream source type: "auto", "http", "torrent".
    /// Default: "auto".
    #[serde(default = "default_pref_stream_type", alias = "preferredStreamType")]
    pub preferred_stream_type: String,

    /// Automatically select the top matching source and start playback immediately without opening shelf.
    /// Default: true.
    #[serde(default = "default_pref_true", alias = "autoPlaySource")]
    pub auto_play_source: bool,

    /// Resolution fallback direction if preferred resolution not found: "lower" or "higher".
    /// Default: "lower".
    #[serde(default = "default_pref_fallback_mode", alias = "resolutionFallbackMode")]
    pub resolution_fallback_mode: String,

    /// Ignore torrents below minimum seeder threshold during auto-play.
    /// Default: true.
    #[serde(default = "default_pref_true", alias = "deadTorrentGuard")]
    pub dead_torrent_guard: bool,

    /// Minimum seeders required for dead torrent guard.
    /// Default: 5.
    #[serde(default = "default_pref_min_seeders", alias = "torrentMinSeeders")]
    pub torrent_min_seeders: u32,

    /// Automatically play the next episode when current episode ends.
    /// Default: true.
    #[serde(default = "default_pref_true", alias = "autoplayNextEpisode")]
    pub autoplay_next_episode: bool,

    /// Pre-resolve and fetch next episode stream in background before current finishes.
    /// Default: true.
    #[serde(default = "default_pref_true", alias = "prefetchNextEpisode")]
    pub prefetch_next_episode: bool,

    /// Show countdown toast / next episode prompt in the last trigger seconds.
    /// Default: true.
    #[serde(default = "default_pref_true", alias = "nextEpisodeToast")]
    pub next_episode_toast: bool,
}

impl Default for ProfilePreferences {
    fn default() -> Self {
        Self {
            preferred_audio_lang: default_pref_audio_lang(),
            preferred_sub_lang: default_pref_sub_lang(),
            auto_load_subtitles: default_pref_false(),
            sub_size: default_pref_sub_size(),
            sub_color: default_pref_sub_color(),
            sub_outline_color: default_pref_sub_transparent(),
            show_discord_activity: default_pref_true(),
            preferred_resolution: default_pref_resolution(),
            preferred_stream_type: default_pref_stream_type(),
            auto_play_source: default_pref_true(),
            resolution_fallback_mode: default_pref_fallback_mode(),
            dead_torrent_guard: default_pref_true(),
            torrent_min_seeders: default_pref_min_seeders(),
            autoplay_next_episode: default_pref_true(),
            prefetch_next_episode: default_pref_true(),
            next_episode_toast: default_pref_true(),
        }
    }
}

/// DTO for `PATCH /api/v1/profile/preferences`.
///
/// `None` leaves a field unchanged.
#[derive(Debug, Default, Deserialize)]
pub struct UpdatePreferencesDto {
    #[serde(default, alias = "preferredAudioLang")]
    pub preferred_audio_lang: Option<String>,
    #[serde(default, alias = "preferredSubLang")]
    pub preferred_sub_lang: Option<String>,
    #[serde(default, alias = "autoLoadSubtitles")]
    pub auto_load_subtitles: Option<bool>,
    #[serde(default, alias = "subSize", alias = "subtitleSize")]
    pub sub_size: Option<String>,
    #[serde(default, alias = "subColor", alias = "subtitleColor")]
    pub sub_color: Option<String>,
    #[serde(default, alias = "subOutlineColor", alias = "subtitleOutlineColor")]
    pub sub_outline_color: Option<String>,
    #[serde(default, alias = "showDiscordActivity", alias = "discordRpcEnabled")]
    pub show_discord_activity: Option<bool>,
    #[serde(default, alias = "preferredResolution")]
    pub preferred_resolution: Option<String>,
    #[serde(default, alias = "preferredStreamType")]
    pub preferred_stream_type: Option<String>,
    #[serde(default, alias = "autoPlaySource")]
    pub auto_play_source: Option<bool>,
    #[serde(default, alias = "resolutionFallbackMode")]
    pub resolution_fallback_mode: Option<String>,
    #[serde(default, alias = "deadTorrentGuard")]
    pub dead_torrent_guard: Option<bool>,
    #[serde(default, alias = "torrentMinSeeders")]
    pub torrent_min_seeders: Option<u32>,
    #[serde(default, alias = "autoplayNextEpisode")]
    pub autoplay_next_episode: Option<bool>,
    #[serde(default, alias = "prefetchNextEpisode")]
    pub prefetch_next_episode: Option<bool>,
    #[serde(default, alias = "nextEpisodeToast")]
    pub next_episode_toast: Option<bool>,
}

/// DTO for creating a new profile. Identity only - preferences are set after
/// the profile is selected.
#[derive(Debug, Deserialize)]
pub struct CreateProfileDto {
    pub name: String,
    /// Blobatar seed chosen or generated by frontend. If None, defaults to name.
    #[serde(default, alias = "avatarSeed")]
    pub avatar_seed: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
}

/// DTO for updating profile identity (`PATCH /profiles/{id}`).
///
/// Renaming or changing the avatar is an identity change and is PIN-gated.
/// Playback preferences are *not* here: see [`UpdatePreferencesDto`].
#[derive(Debug, Deserialize)]
pub struct UpdateProfileDto {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, alias = "avatarSeed")]
    pub avatar_seed: Option<String>,
}

/// DTO for setting / changing / removing a PIN.
#[derive(Debug, Deserialize)]
pub struct SetPinDto {
    /// Current PIN — required when the profile already has one.
    #[serde(default, alias = "currentPin")]
    pub current_pin: Option<String>,
    /// New PIN. `None` or `""` removes the PIN. Must be exactly 4 digits otherwise.
    pub pin: Option<String>,
}

/// DTO for selecting (switching to) a profile.
#[derive(Debug, Deserialize)]
pub struct SelectProfileDto {
    #[serde(default)]
    pub pin: Option<String>,
}

/// A short-lived profile session (process-lifetime).
#[derive(Debug, Clone)]
pub struct ProfileSession {
    pub token: String,
    pub profile_id: String,
    pub owner_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[async_trait]
pub trait ProfileRepository: Send + Sync {
    /// List all profiles for an owner (max 5).
    async fn list_profiles(&self, owner_id: &str) -> Result<Vec<Profile>>;

    /// Get a single profile by id, validated to belong to owner.
    async fn get_profile(&self, owner_id: &str, profile_id: &str) -> Result<Option<Profile>>;

    /// Count profiles for owner.
    async fn count_profiles(&self, owner_id: &str) -> Result<usize>;

    /// Create a new profile (enforces max 5 limit).
    async fn create_profile(&self, owner_id: &str, dto: CreateProfileDto) -> Result<Profile>;

    /// Create the root profile on first boot (skipped if already exists).
    async fn ensure_root_profile(&self, owner_id: &str, display_name: &str) -> Result<Profile>;

    /// Delete a profile (returns Err if is_root = true).
    async fn delete_profile(&self, owner_id: &str, profile_id: &str) -> Result<()>;

    /// Set, change, or remove a PIN on a profile.
    async fn set_pin(
        &self,
        owner_id: &str,
        profile_id: &str,
        new_hash: Option<String>,
    ) -> Result<()>;

    /// Update a profile's identity (name and/or avatar seed).
    async fn update_profile(
        &self,
        owner_id: &str,
        profile_id: &str,
        dto: UpdateProfileDto,
    ) -> Result<Profile>;

    /// Read a profile's playback preferences. `None` when the profile is unknown
    /// to this owner.
    async fn get_preferences(
        &self,
        owner_id: &str,
        profile_id: &str,
    ) -> Result<Option<ProfilePreferences>>;

    /// Overwrite a profile's playback preferences and return what was stored.
    async fn set_preferences(
        &self,
        owner_id: &str,
        profile_id: &str,
        prefs: ProfilePreferences,
    ) -> Result<ProfilePreferences>;

    /// Rename a profile.
    async fn rename_profile(
        &self,
        owner_id: &str,
        profile_id: &str,
        new_name: &str,
    ) -> Result<Profile>;

    /// Record a failed PIN attempt in SQLite for a local profile.
    /// Returns the lockout duration in seconds if locked out (failed_pin_attempts >= 10).
    async fn record_pin_failure(&self, owner_id: &str, profile_id: &str) -> Result<Option<u64>>;

    /// Clear failed PIN attempts and lockout in SQLite for a local profile on successful PIN.
    async fn record_pin_success(&self, owner_id: &str, profile_id: &str) -> Result<()>;
}

/// In-memory store for process-lifetime profile sessions.
/// Backed by DashMap — lives in AppState, cleared on restart automatically.
#[async_trait]
pub trait ProfileSessionStore: Send + Sync {
    /// Issue a new session token for a profile.
    async fn create_session(&self, owner_id: &str, profile_id: &str) -> Result<ProfileSession>;

    /// Validate and retrieve a session by token. Returns None if not found.
    async fn get_session(&self, token: &str) -> Result<Option<ProfileSession>>;

    /// Revoke a session (profile switch / logout).
    async fn revoke_session(&self, token: &str) -> Result<()>;

    /// Revoke all sessions for a specific profile (when profile is deleted).
    async fn revoke_all_for_profile(&self, profile_id: &str) -> Result<()>;

    /// Revoke all sessions for an owner (full logout).
    async fn revoke_all_for_owner(&self, owner_id: &str) -> Result<()>;
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItemRecord {
    pub catalog_url: String,
    pub uid: String,
    pub addon_id: String,
    pub addon_type: AddonType,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub manifest_url: String,
    pub logo: Option<String>,
    pub sort_order: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAddonRecord {
    pub uid: String,
    pub addon_id: String,
    pub addon_type: AddonType,
    pub name: String,
    pub version: String,
    /// Where an HTTP addon is queried: the manifest's declared `baseUrl`.
    ///
    /// A bare HTTPS origin, validated by the HTTP manifest contract at install
    /// time. `None` for local addons, which are addressed by binary instead.
    /// This is the *only* value media queries and health checks address; it is
    /// never derived by stripping a suffix off a URL.
    pub base_url: Option<String>,
    /// The URL the manifest was fetched from, when it was not supplied inline.
    ///
    /// Provenance only - it records where the contract came from, not where the
    /// addon is queried. `None` for an inline-manifest install and for local
    /// addons installed from a manifest the caller already held.
    pub installed_from: Option<String>,
    pub manifest_json: String,
    pub is_enabled: bool,
    pub is_installed: bool,
    /// File name of the installed executable, for local addons only.
    ///
    /// Never an absolute path: it is resolved against the storage root on every
    /// use (see [`crate::addons::local::resolve_binary`]), so moving the data
    /// directory does not orphan installed addons.
    pub binary_name: Option<String>,
    pub expected_sha256: Option<String>,
    pub has_meta_capability: bool,
    pub has_direct_stream_capability: bool,
    pub has_torrent_capability: bool,
    pub has_subtitle_capability: bool,
    pub capabilities: Vec<String>,
    pub api_key_required: bool,
    pub api_key_page_url: Option<String>,
    pub api_key_encrypted: Option<String>,
    pub available_version: Option<String>,
    pub last_update_check_at: i64,
    pub installed_at: i64,
    pub updated_at: i64,
}

impl InstalledAddonRecord {
    pub fn effective_uid(&self) -> String {
        if !self.uid.is_empty() {
            self.uid.clone()
        } else {
            crate::addons::types::compute_addon_uid(
                self.addon_type,
                &self.addon_id,
                self.installed_from.as_deref(),
            )
        }
    }

    pub fn is_authorized(&self) -> bool {
        if !self.api_key_required {
            true
        } else {
            self.api_key_encrypted
                .as_ref()
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false)
        }
    }

    /// Check authorization by attempting decryption through the provided vault cipher.
    /// Returns `(is_authorized, api_key_status)`.
    /// When the key cannot be decrypted (e.g. freshly generated vault key), returns
    /// `(false, Some("API key must be re-entered"))`.
    pub fn is_authorized_with_vault(
        &self,
        vault: &crate::security::ApiKeyVault,
    ) -> (bool, Option<String>) {
        if !self.api_key_required {
            (true, None)
        } else {
            let uid = self.effective_uid();
            match &self.api_key_encrypted {
                Some(enc) if !enc.trim().is_empty() => match vault.decrypt_for_uid(&uid, enc) {
                    Ok(_) => (true, Some("valid".to_string())),
                    Err(_) => (false, Some("API key must be re-entered".to_string())),
                },
                _ => (false, None),
            }
        }
    }
}


#[async_trait]
pub trait AddonRepository: Send + Sync {
    /// Retrieve an installed add-on by deterministic UID.
    async fn get_addon_by_uid(&self, uid: &str) -> Result<Option<InstalledAddonRecord>>;

    /// Retrieve an installed add-on by composite identity (addon_type, addon_id).
    async fn get_addon(
        &self,
        addon_type: AddonType,
        addon_id: &str,
    ) -> Result<Option<InstalledAddonRecord>>;

    /// List all installed add-ons across all namespaces.
    async fn list_addons(&self) -> Result<Vec<InstalledAddonRecord>>;

    /// List installed add-ons belonging to a specific namespace type.
    async fn list_addons_by_type(&self, addon_type: AddonType)
        -> Result<Vec<InstalledAddonRecord>>;

    /// List installed add-ons with server-side type filter, search query, and pagination.
    async fn list_addons_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<InstalledAddonRecord>, usize)>;

    /// Upsert an add-on record, resolving conflict on `uid`.
    async fn upsert_addon(&self, record: InstalledAddonRecord) -> Result<()>;

    /// Delete an installed add-on by UID.
    async fn delete_addon_by_uid(&self, uid: &str) -> Result<()>;

    /// Delete an installed add-on targeting (addon_type, addon_id).
    async fn delete_addon(&self, addon_type: AddonType, addon_id: &str) -> Result<()>;

    /// Update enabled status by UID.
    async fn set_enabled_by_uid(&self, uid: &str, enabled: bool) -> Result<()>;

    /// Update enabled status for (addon_type, addon_id).
    async fn set_enabled(&self, addon_type: AddonType, addon_id: &str, enabled: bool)
        -> Result<()>;

    /// Update or clear encrypted API key by UID.
    async fn set_addon_api_key_by_uid(
        &self,
        uid: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()>;

    /// Update or clear encrypted API key for (addon_type, addon_id).
    async fn set_addon_api_key(
        &self,
        addon_type: AddonType,
        addon_id: &str,
        encrypted_key: Option<&str>,
    ) -> Result<()>;

    /// Persist update-check result (`available_version`, `last_update_check_at`) for a UID.
    async fn set_addon_update_info_by_uid(
        &self,
        uid: &str,
        available_version: Option<&str>,
        checked_at: i64,
    ) -> Result<()>;

    /// List user-installed catalog source URLs ordered by addition time.
    async fn list_catalog_sources(&self) -> Result<Vec<String>>;

    /// List catalog sources with their `last_synced_at` timestamps.
    async fn list_catalog_sources_with_sync(&self) -> Result<Vec<(String, i64)>>;

    /// Save a validated catalog source URL.
    async fn add_catalog_source(&self, url: &str) -> Result<()>;

    /// Remove a catalog source URL (cascades to `catalog_items`).
    async fn remove_catalog_source(&self, url: &str) -> Result<()>;

    /// Atomically replace cached items for a catalog URL and update `last_synced_at`.
    async fn replace_catalog_items(
        &self,
        catalog_url: &str,
        items: &[CatalogItemRecord],
        synced_at: i64,
    ) -> Result<()>;

    /// Query cached catalog items with server-side type/search filtering and pagination.
    async fn list_catalog_items_paginated(
        &self,
        addon_type: Option<AddonType>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
        include_local: bool,
    ) -> Result<(Vec<CatalogItemRecord>, usize)>;

    /// Fetch a single cached catalog item by UID.
    async fn get_catalog_item_by_uid(&self, uid: &str) -> Result<Option<CatalogItemRecord>>;
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinueWatchingRecord {
    pub id: i64,
    pub profile_id: String,
    pub tmdb_id: u32,
    pub media_type: String,  // "movie" | "tv"
    pub season_number: i32,  // -1 for movie
    pub episode_number: i32, // -1 for movie
    pub current_time_sec: f64,
    pub duration_sec: f64,
    pub progress_percentage: f64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertContinueWatchingDto {
    #[serde(default, alias = "profileId")]
    pub profile_id: Option<String>,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(alias = "mediaType")]
    pub media_type: String,
    #[serde(default, alias = "seasonNumber", alias = "s")]
    pub season_number: Option<i32>,
    #[serde(default, alias = "episodeNumber", alias = "e")]
    pub episode_number: Option<i32>,
    #[serde(alias = "currentTimeSec", alias = "currentTime")]
    pub current_time_sec: f64,
    #[serde(alias = "durationSec", alias = "duration")]
    pub duration_sec: f64,
    #[serde(default, alias = "progressPercentage", alias = "progress")]
    pub progress_percentage: Option<f64>,
}

#[async_trait]
pub trait ContinueWatchingRepository: Send + Sync {
    async fn upsert_progress(
        &self,
        dto: UpsertContinueWatchingDto,
    ) -> Result<ContinueWatchingRecord>;

    async fn get_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<Option<ContinueWatchingRecord>>;

    async fn list_continue_watching(
        &self,
        profile_id: &str,
        limit: u32,
    ) -> Result<Vec<ContinueWatchingRecord>>;

    async fn delete_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<bool>;
}

// ── Watchlist Models & Trait ───────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchlistItem {
    pub id: i64,
    pub profile_id: String,
    pub tmdb_id: u32,
    pub media_type: String, // "movie" | "tv"
    pub added_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddWatchlistItemDto {
    #[serde(default, alias = "profileId")]
    pub profile_id: Option<String>,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(alias = "mediaType")]
    pub media_type: String, // "movie" | "tv"
}

#[async_trait]
pub trait WatchlistRepository: Send + Sync {
    async fn add_item(&self, dto: AddWatchlistItemDto) -> Result<WatchlistItem>;
    async fn remove_item(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool>;
    async fn is_in_watchlist(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool>;
    async fn get_watchlist(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WatchlistItem>>;
    async fn get_all_ids(&self, profile_id: &str) -> Result<Vec<String>>;
}

// ── Favorites Models & Trait ───────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FavoriteItem {
    pub id: i64,
    pub profile_id: String,
    pub tmdb_id: u32,
    pub media_type: String, // "movie" | "tv"
    pub added_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddFavoriteItemDto {
    #[serde(default, alias = "profileId")]
    pub profile_id: Option<String>,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(alias = "mediaType")]
    pub media_type: String, // "movie" | "tv"
}

#[async_trait]
pub trait FavoritesRepository: Send + Sync {
    async fn add_item(&self, dto: AddFavoriteItemDto) -> Result<FavoriteItem>;
    async fn remove_item(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool>;
    async fn is_in_favorites(&self, profile_id: &str, media_type: &str, tmdb_id: u32) -> Result<bool>;
    async fn get_favorites(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<FavoriteItem>>;
    async fn get_all_ids(&self, profile_id: &str) -> Result<Vec<String>>;
}

// ── Watched (History / Mark as Watched) Models & Trait ──────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedItem {
    pub id: i64,
    pub profile_id: String,
    pub tmdb_id: u32,
    pub media_type: String, // "movie" | "tv"
    pub season_number: Option<i32>,
    pub episode_number: Option<i32>,
    pub completed: bool,
    #[serde(default)]
    pub up_next_dismissed: bool,
    pub watched_at: i64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkWatchedDto {
    #[serde(default, alias = "profileId")]
    pub profile_id: Option<String>,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(alias = "mediaType")]
    pub media_type: String, // "movie" | "tv"
    #[serde(default, alias = "seasonNumber", alias = "s")]
    pub season_number: Option<i32>,
    #[serde(default, alias = "episodeNumber", alias = "e")]
    pub episode_number: Option<i32>,
    #[serde(default = "default_true")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedItemKey {
    #[serde(default = "default_neg_one")]
    pub season: i32,
    #[serde(default = "default_neg_one")]
    pub episode: i32,
}

fn default_neg_one() -> i32 {
    -1
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchedMetaStatus {
    pub title_watched: bool,
    pub seasons: Vec<i32>,
    pub episodes: std::collections::HashMap<i32, Vec<i32>>,
}

#[async_trait]
pub trait WatchedRepository: Send + Sync {
    async fn record_watched(&self, dto: MarkWatchedDto) -> Result<WatchedItem>;
    async fn is_watched(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<bool>;
    async fn get_history(&self, profile_id: &str, limit: u32, offset: u32)
        -> Result<Vec<WatchedItem>>;
    async fn remove_watched_item(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        season: Option<i32>,
        episode: Option<i32>,
    ) -> Result<bool>;
    async fn remove_by_id(&self, profile_id: &str, id: i64) -> Result<bool>;
    async fn batch_mutate(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
        action: &str,
        items: &[WatchedItemKey],
    ) -> Result<usize>;
    async fn get_meta_status_watched(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<WatchedMetaStatus>;
    async fn dismiss_up_next(
        &self,
        profile_id: &str,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<bool>;
    async fn get_title_watched(
        &self,
        profile_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WatchedItem>>;
    async fn get_watched_title_ids(&self, profile_id: &str) -> Result<Vec<String>>;
}

// ── Relational Metadata Repository ───────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct TitleMetaRecord {
    pub imdb_id: Option<String>,
    pub overall_imdb_rating: Option<f64>,
    pub tomatometer: Option<dad_local_core::TomatometerRating>,
    pub popcornmeter: Option<dad_local_core::PopcornmeterRating>,
    pub metacritic_score: Option<u8>,
}

#[async_trait]
pub trait MetaRepository: Send + Sync {
    async fn get_cached_title_meta(
        &self,
        media_type: &str,
        tmdb_id: u32,
    ) -> Result<Option<TitleMetaRecord>>;

    async fn save_title_meta(
        &self,
        media_type: &str,
        tmdb_id: u32,
        meta: &TitleMetaRecord,
        ttl_secs: i64,
    ) -> Result<()>;

    async fn get_cached_episode_ratings(
        &self,
        tmdb_id: u32,
        season: u32,
    ) -> Result<Option<BTreeMap<u32, f64>>>;

    async fn save_episode_ratings(
        &self,
        tmdb_id: u32,
        season: u32,
        ratings: &BTreeMap<u32, f64>,
        ttl_secs: i64,
    ) -> Result<()>;
}
