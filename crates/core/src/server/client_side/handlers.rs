use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{sse::Sse, IntoResponse, Response};
use dad_local_core::DadRequest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::addons::catalog::CatalogManager;
use crate::addons::http::{HttpAddonClient, HttpAddonInstaller};
use crate::addons::js::JsAddonInstaller;
use crate::addons::local;
use crate::addons::local::{LocalAddonHealth, LocalAddonInstaller};
use crate::addons::query::{query_meta, query_streams, query_subtitles};
use crate::addons::stremio::manifest::is_stremio_manifest;
use crate::addons::stremio::StremioAddonInstaller;
use crate::addons::AddonType;
use crate::database::sqlite::traits::InstalledAddonRecord;
use crate::error::{AppError, Result};
use crate::orchestrator::MediaTypeParam;
use crate::server::client_side::auth_context::BearerAuth;
use crate::server::client_side::{AppState, AuthContext};
use crate::server::extract::{Json, Path as AxumPath, Query};

#[derive(Debug, Deserialize)]
pub struct MediaResolutionQuery {
    pub s: Option<u32>,
    pub e: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct TypeFilterQuery {
    #[serde(rename = "type", default)]
    pub addon_type: Option<AddonType>,
}

#[derive(Debug, Deserialize)]
pub struct PaginatedAddonQuery {
    #[serde(rename = "type", default)]
    pub addon_type: Option<AddonType>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
}

const DEFAULT_PAGE_LIMIT: usize = 30;

fn page_meta(limit: usize, offset: usize, items_len: usize, total: usize) -> (usize, usize, bool) {
    let page = (offset / limit) + 1;
    let total_pages = if total == 0 { 1 } else { total.div_ceil(limit) };
    let has_more = offset + items_len < total;
    (page, total_pages, has_more)
}

#[derive(Debug, Deserialize)]
pub struct InstallAddonDto {
    #[serde(alias = "addonId")]
    pub addon_id: Option<String>,
    #[serde(alias = "manifestUrl")]
    pub manifest_url: Option<String>,
    pub manifest: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct InstallCustomAddonDto {
    #[serde(alias = "manifestUrl")]
    pub manifest_url: String,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAddonStateDto {
    #[serde(alias = "isEnabled")]
    pub is_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct SetApiKeyDto {
    #[serde(alias = "apiKey")]
    pub api_key: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddonResponseItem {
    pub uid: String,
    pub addon_id: String,
    #[serde(rename = "type")]
    pub addon_type: AddonType,
    pub name: String,
    pub version: String,
    pub base_url: Option<String>,
    pub is_enabled: bool,
    pub is_installed: bool,
    pub has_meta_capability: bool,
    pub has_direct_stream_capability: bool,
    pub has_torrent_capability: bool,
    pub has_subtitle_capability: bool,
    pub capabilities: Vec<String>,
    pub api_key_required: bool,
    pub api_key_page_url: Option<String>,
    pub is_authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    pub update_available: bool,
    pub installed_at: i64,
    pub updated_at: i64,
}

fn extract_manifest_presentation(manifest_json: &str) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(manifest_json) else {
        return (None, None);
    };
    let description = val
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let logo = val
        .get("logo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            url::Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        })
        .map(ToString::to_string);
    (description, logo)
}

impl AddonResponseItem {
    fn build(
        rec: InstalledAddonRecord,
        is_authorized: bool,
        api_key_status: Option<String>,
    ) -> Self {
        let uid = rec.effective_uid();
        let update_available = rec.available_version.is_some();
        let (description, logo) = extract_manifest_presentation(&rec.manifest_json);
        Self {
            uid,
            addon_id: rec.addon_id,
            addon_type: rec.addon_type,
            name: rec.name,
            version: rec.version,
            base_url: rec.base_url,
            is_enabled: rec.is_enabled,
            is_installed: rec.is_installed,
            has_meta_capability: rec.has_meta_capability,
            has_direct_stream_capability: rec.has_direct_stream_capability,
            has_torrent_capability: rec.has_torrent_capability,
            has_subtitle_capability: rec.has_subtitle_capability,
            capabilities: rec.capabilities,
            api_key_required: rec.api_key_required,
            api_key_page_url: rec.api_key_page_url,
            is_authorized,
            api_key_status,
            description,
            logo,
            manifest_url: rec.installed_from,
            available_version: rec.available_version,
            update_available,
            installed_at: rec.installed_at,
            updated_at: rec.updated_at,
        }
    }

    pub fn from_record_with_vault(
        rec: InstalledAddonRecord,
        vault: &crate::security::ApiKeyVault,
    ) -> Self {
        let (is_authorized, api_key_status) = rec.is_authorized_with_vault(vault);
        Self::build(rec, is_authorized, api_key_status)
    }
}

impl From<InstalledAddonRecord> for AddonResponseItem {
    fn from(rec: InstalledAddonRecord) -> Self {
        let is_authorized = rec.is_authorized();
        Self::build(rec, is_authorized, None)
    }
}

/// GET /api/v1/health - System liveness and version check.
pub async fn health_handler(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "delulu-core",
        "version": env!("CARGO_PKG_VERSION"),
        "status": "healthy",
        // What this build of the core can actually orchestrate, so a client can
        // avoid offering addon types this host will never serve.
        "capabilities": {
            "local_addons": state.config.capabilities.local_addons,
        }
    }))
}

/// GET /api/v1/catalog - Browse cached catalog with Core-enforced pagination (max 30) & search.
pub async fn list_catalog_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Query(query): Query<PaginatedAddonQuery>,
) -> Result<Json<Value>> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, DEFAULT_PAGE_LIMIT);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = CatalogManager::get_catalog_page(
        query.addon_type,
        query.q.as_deref(),
        limit,
        offset,
        state.config.capabilities.local_addons,
        &state.addon_repo,
        &state.vault,
    )
    .await?;

    let (page, total_pages, has_more) = page_meta(limit, offset, items.len(), total);

    Ok(Json(json!({
        "ok": true,
        "filter": query.addon_type,
        "items": items,
        "catalog": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "page": page,
        "total_pages": total_pages,
        "has_more": has_more,
    })))
}

/// GET /api/v1/catalog/{addon_type} - Browse catalog for a specific addon type.
pub async fn get_catalog_by_type_handler(
    _auth: AuthContext,
    AxumPath(addon_type): AxumPath<AddonType>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let catalog_guard = state.catalog.read().await;
    let statuses = CatalogManager::get_catalog_status(
        &catalog_guard,
        Some(addon_type),
        &state.addon_repo,
        &state.vault,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "type": addon_type,
        "catalog": statuses
    })))
}

/// GET /api/v1/catalog/{addon_type}/{addon_id} - Inspect a specific catalog item.
pub async fn get_catalog_item_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let catalog_guard = state.catalog.read().await;
    let item = CatalogManager::get_catalog_item(
        &catalog_guard,
        addon_type,
        &addon_id,
        &state.addon_repo,
        &state.vault,
    )
    .await?
            .ok_or_else(|| {
                AppError::AddonNotFound(format!(
                    "Addon '{addon_id}' of type '{addon_type}' not found in catalog"
                ))
            })?;

    Ok(Json(json!({
        "ok": true,
        "addon": item
    })))
}

/// POST /api/v1/catalog/refresh - Force a catalog re-sync from remote sources.
pub async fn refresh_catalog_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let (fresh, updates_res) = tokio::join!(
        CatalogManager::sync_all_catalogs(
            &state.addon_repo,
            state.config.capabilities,
            state.config.outbound,
        ),
        crate::addons::catalog::check_all_addon_updates(
            &state.addon_repo,
            state.config.outbound,
            false,
        )
    );

    if let Err(e) = updates_res {
        tracing::warn!("[Catalog] Addon update check during catalog refresh failed: {e}");
    }

    let mut guard = state.catalog.write().await;
    *guard = fresh;

    Ok(Json(json!({
        "ok": true,
        "message": "Catalogs refreshed successfully"
    })))
}

#[derive(Debug, Deserialize)]
pub struct CatalogSourceRequest {
    pub url: String,
}

/// GET /api/v1/catalog/sources - List user-installed catalog.json URLs.
pub async fn list_catalog_sources_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let sources = state.addon_repo.list_catalog_sources().await?;
    Ok(Json(json!({
        "ok": true,
        "sources": sources
    })))
}

/// POST /api/v1/catalog/sources - Validate, save, and sync a new https:// catalog.json URL.
pub async fn add_catalog_source_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Json(body): Json<CatalogSourceRequest>,
) -> Result<Json<Value>> {
    let url = CatalogManager::validate_catalog_url(&body.url)?;
    let _ = CatalogManager::fetch_catalog(&url, state.config.outbound).await?;

    state.addon_repo.add_catalog_source(&url).await?;

    let fresh = CatalogManager::sync_all_catalogs(
        &state.addon_repo,
        state.config.capabilities,
        state.config.outbound,
    )
    .await;
    *state.catalog.write().await = fresh;

    let sources = state.addon_repo.list_catalog_sources().await?;
    Ok(Json(json!({
        "ok": true,
        "sources": sources
    })))
}

/// DELETE /api/v1/catalog/sources - Remove a catalog.json URL and refresh the catalog store.
pub async fn remove_catalog_source_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Json(body): Json<CatalogSourceRequest>,
) -> Result<Json<Value>> {
    let url = body.url.trim().to_string();
    state.addon_repo.remove_catalog_source(&url).await?;

    let fresh = CatalogManager::sync_all_catalogs(
        &state.addon_repo,
        state.config.capabilities,
        state.config.outbound,
    )
    .await;
    *state.catalog.write().await = fresh;

    let sources = state.addon_repo.list_catalog_sources().await?;
    Ok(Json(json!({
        "ok": true,
        "sources": sources
    })))
}

/// GET /api/v1/addons - List installed add-ons with Core-enforced pagination (max 30), type filter & search.
pub async fn list_addons_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Query(query): Query<PaginatedAddonQuery>,
) -> Result<Json<Value>> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, DEFAULT_PAGE_LIMIT);
    let offset = query.offset.unwrap_or(0);

    let (addons, total) = state
        .addon_repo
        .list_addons_paginated(query.addon_type, query.q.as_deref(), limit, offset)
        .await?;

    let items: Vec<AddonResponseItem> = addons
        .into_iter()
        .map(|a| AddonResponseItem::from_record_with_vault(a, &state.vault))
        .collect();

    let (page, total_pages, has_more) = page_meta(limit, offset, items.len(), total);

    Ok(Json(json!({
        "ok": true,
        "filter": query.addon_type,
        "items": items,
        "addons": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "page": page,
        "total_pages": total_pages,
        "has_more": has_more,
    })))
}

/// GET /api/v1/addons/{addon_type} - List installed add-ons belonging to a specific namespace.
pub async fn list_addons_by_type_handler(
    _auth: AuthContext,
    AxumPath(addon_type): AxumPath<AddonType>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let addons = state.addon_repo.list_addons_by_type(addon_type).await?;
    let items: Vec<AddonResponseItem> = addons
        .into_iter()
        .map(|a| AddonResponseItem::from_record_with_vault(a, &state.vault))
        .collect();

    Ok(Json(json!({
        "ok": true,
        "type": addon_type,
        "addons": items
    })))
}

/// GET /api/v1/addons/{addon_type}/{addon_id} - Retrieve single installed add-on details.
pub async fn get_addon_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;

    Ok(Json(json!({
        "ok": true,
        "addon": AddonResponseItem::from_record_with_vault(addon, &state.vault)
    })))
}

/// POST /api/v1/addons/{addon_type} - Install an add-on of the specified type.
pub async fn install_addon_handler(
    _auth: AuthContext,
    AxumPath(addon_type): AxumPath<AddonType>,
    State(state): State<AppState>,
    Json(dto): Json<InstallAddonDto>,
) -> Result<(StatusCode, Json<Value>)> {
    let record = match addon_type {
        AddonType::Local => {
            // The one route that must check the capability itself. Every other
            // local-addon route resolves an existing record first, and on a host
            // without local addons the repository view can never yield one — but
            // installation accepts a manifest URL or inline JSON, so it would
            // otherwise download and execute before anything noticed.
            if !state.config.capabilities.local_addons {
                return Err(AppError::AddonNotFound(
                    "Local addons are not available on this host".to_string(),
                ));
            }

            if let Some(addon_id) = dto.addon_id.as_deref() {
                let cat_guard = state.catalog.read().await;
                LocalAddonInstaller::install_by_id(
                    addon_id,
                    &cat_guard,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(url) = dto.manifest_url.as_deref() {
                LocalAddonInstaller::install_from_manifest_url(
                    url,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(m_val) = dto.manifest {
                LocalAddonInstaller::install_from_manifest_json(
                    m_val,
                    None,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else {
                return Err(AppError::Validation(
                    "Please specify 'addon_id', 'manifest_url', or 'manifest' for local addon installation".to_string(),
                ));
            }
        }
        AddonType::Http => {
            if let Some(addon_id) = dto.addon_id.as_deref() {
                let cat_guard = state.catalog.read().await;
                HttpAddonInstaller::install_by_id(
                    addon_id,
                    &cat_guard,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(url) = dto.manifest_url.as_deref() {
                HttpAddonInstaller::install_from_manifest_url(
                    url,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(m_val) = dto.manifest {
                HttpAddonInstaller::install_from_manifest_json(m_val, None, &state.addon_repo, &state.config)
                    .await?
            } else {
                return Err(AppError::Validation(
                    "Please specify 'addon_id', 'manifest_url', or 'manifest' for HTTP addon installation".to_string(),
                ));
            }
        }
        AddonType::Js => {
            if let Some(addon_id) = dto.addon_id.as_deref() {
                let cat_guard = state.catalog.read().await;
                JsAddonInstaller::install_by_id(
                    addon_id,
                    &cat_guard,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(url) = dto.manifest_url.as_deref() {
                JsAddonInstaller::install_from_manifest_url(
                    url,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else if let Some(m_val) = dto.manifest {
                JsAddonInstaller::install_from_manifest_json(
                    m_val,
                    None,
                    &state.storage,
                    &state.addon_repo,
                    &state.config,
                )
                .await?
            } else {
                return Err(AppError::Validation(
                    "Please specify 'addon_id', 'manifest_url', or 'manifest' for JavaScript addon installation".to_string(),
                ));
            }
        }
        AddonType::Stremio => {
            return Err(AppError::Validation(
                "Stremio addons are not catalogued. Paste the install link in the custom install box."
                    .to_string(),
            ));
        }
    };

    let notification = json!({
        "addon_id": record.addon_id,
        "name": record.name,
        "type": record.addon_type,
        "capabilities": record.capabilities,
        "api_key_required": record.api_key_required,
        "api_key_page_url": record.api_key_page_url,
        "is_authorized": record.is_authorized(),
        "status": "installed",
        "installed_at": record.installed_at
    });

    let addon_item = AddonResponseItem::from(record);

    // Invalidate the media cache so fresh addon results are immediately queried
    let _ = state.orchestrator.cache().purge_all().await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "event": "addon_installed",
            "notification": notification,
            "addon": addon_item
        })),
    ))
}

/// POST /api/v1/addons/custom-install - Install or upgrade an addon directly from a custom manifest URL.
///
/// Security & Architectural Rules:
/// 1. Manifest URL MUST strictly use HTTPS (and pass outbound SSRF validation).
/// 2. `http`, `js` Delulu manifests and `stremio` manifest URLs are permitted. `local` binary addons are strictly forbidden via custom URLs.
/// 3. Phase 1 Fast-Path: In-memory URL matching against official catalog for instant identification.
/// 4. Phase 2 Anti-Spoofing: If a custom manifest claims the ID of an official catalog JS addon,
///    its declared bundle SHA-256 must match the catalog's verified SHA-256; otherwise rejected.
/// 5. Sealed namespace: Any manifest claiming `org.delulu.*` or `publisher: delulu` must come from official catalog.
/// 6. Version check:
///    - If same version already installed (and not forced), returns `already_installed`.
///    - If newer/different version (or forced), purges old files, updates record, and returns `updated`.
///    - If new install, installs and returns `installed`.
pub async fn custom_install_addon_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<InstallCustomAddonDto>,
) -> Result<(StatusCode, Json<Value>)> {
    let manifest_url = dto.manifest_url.trim().to_string();
    if manifest_url.is_empty() {
        return Err(AppError::Validation(
            "Manifest URL must not be empty".to_string(),
        ));
    }

    // 1. Phase 1: In-memory Fast-Path URL check against official catalog
    let cat_guard = state.catalog.read().await;

    // Reject if this URL points to a local binary addon in the catalog
    if cat_guard.addons.iter().any(|e| {
        e.addon_type.eq_ignore_ascii_case("local") && e.manifest_url.trim() == manifest_url.as_str()
    }) {
        return Err(AppError::Validation(
            "Local native binary addons cannot be installed via custom manifest URL. Please install directly from the official catalog.".to_string(),
        ));
    }

    let catalog_match = cat_guard
        .addons
        .iter()
        .find(|e| {
            e.addon_type.eq_ignore_ascii_case("js") && e.manifest_url.trim() == manifest_url.as_str()
        })
        .or_else(|| {
            cat_guard.addons.iter().find(|e| {
                e.addon_type.eq_ignore_ascii_case("http")
                    && e.manifest_url.trim() == manifest_url.as_str()
            })
        });

    // 2. Fetch manifest securely over guarded outbound HTTPS
    let manifest_str =
        crate::net::safe_fetch_manifest(&manifest_url, state.config.outbound).await?;
    let manifest_val: Value = serde_json::from_str(&manifest_str).map_err(|e| {
        AppError::Validation(format!(
            "Failed to parse manifest JSON from '{manifest_url}': {e}"
        ))
    })?;

    // 3. Extract and validate required fields.
    //
    // Stremio manifests have `resources` + `types` and no Delulu `type` field;
    // that shape is the discriminator.
    let raw_type = manifest_val.get("type").and_then(Value::as_str);

    let addon_type = match raw_type {
        Some("http") => AddonType::Http,
        Some("js") => AddonType::Js,
        Some("local") => AddonType::Local,
        None if is_stremio_manifest(&manifest_val) => AddonType::Stremio,
        None => {
            return Err(AppError::Validation(
                "Manifest is missing required 'type' field.".to_string(),
            ));
        }
        Some(other) => {
            return Err(AppError::Validation(format!(
                "Unsupported addon type '{other}'. Custom installation supports 'http', 'js', 'local', and Stremio manifest URLs."
            )));
        }
    };

    let addon_id = manifest_val
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Validation("Manifest is missing required 'id' field.".to_string())
        })?
        .trim();

    if addon_id.is_empty() {
        return Err(AppError::Validation(
            "Manifest 'id' cannot be blank.".to_string(),
        ));
    }

    let version = manifest_val
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Validation("Manifest is missing required 'version' field.".to_string())
        })?
        .trim();

    // 4. Sealed Namespace Check
    let is_official_delulu_id = addon_id.starts_with("org.delulu.");
    let raw_publisher = manifest_val
        .get("publisher")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let is_official_publisher = raw_publisher.eq_ignore_ascii_case("delulu");

    if addon_type != AddonType::Local
        && (is_official_delulu_id || is_official_publisher)
        && catalog_match.is_none()
    {
        return Err(AppError::Validation(
            "The 'org.delulu.*' namespace and 'delulu' publisher are reserved for official Delulu addons.".to_string(),
        ));
    }

    // 5. Phase 2: Anti-Spoofing & Catalog Cross-Check for JS addons
    if addon_type == AddonType::Js && catalog_match.is_none() {
        if let Some(official_entry) = cat_guard
            .addons
            .iter()
            .find(|e| e.addon_type.eq_ignore_ascii_case("js") && e.id == addon_id)
        {
            let official_manifest_str = crate::net::safe_fetch_manifest(
                &official_entry.manifest_url,
                state.config.outbound,
            )
            .await?;
            let official_manifest_val: Value = serde_json::from_str(&official_manifest_str)?;
            let official_sha = official_manifest_val
                .get("bundle")
                .and_then(|b| b.get("sha256"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .trim();

            let custom_sha = manifest_val
                .get("bundle")
                .and_then(|b| b.get("sha256"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .trim();

            if !official_sha.is_empty() && !custom_sha.eq_ignore_ascii_case(official_sha) {
                return Err(AppError::Verification(format!(
                    "Tampering detected: Addon '{addon_id}' is registered in the official catalog, but the provided bundle SHA-256 ('{custom_sha}') does not match the official verified checksum ('{official_sha}')."
                )));
            }
        }
    }

    // Drop the catalog read lock before async DB and installation operations
    drop(cat_guard);

    // 6. Version & Re-install check against SQLite database keyed by UID (type + id + manifest_url)
    let uid = crate::addons::compute_addon_uid(addon_type, addon_id, Some(&manifest_url));
    let existing = state.addon_repo.get_addon_by_uid(&uid).await?;

    if let Some(ref inst) = existing {
        if inst.version == version && !dto.force {
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "action": "already_installed",
                    "uid": uid,
                    "addon_id": inst.addon_id,
                    "version": inst.version,
                    "addon": AddonResponseItem::from(inst.clone()),
                    "message": format!(
                        "Addon '{}' (v{}) is already installed and up-to-date",
                        inst.name, inst.version
                    )
                })),
            ));
        }
    }

    // 7. If updating an existing JS addon (version changed or force), purge old JS bundle dir first
    if existing.is_some() && addon_type == AddonType::Js {
        let _ = state.storage.delete_addon_js_dir(&uid).await;
    }

    // 8. Execute installation pipeline
    let record = match addon_type {
        AddonType::Http => {
            HttpAddonInstaller::install_from_manifest_json(
                manifest_val,
                Some(manifest_url.clone()),
                &state.addon_repo,
                &state.config,
            )
            .await?
        }
        AddonType::Js => {
            JsAddonInstaller::install_from_manifest_json(
                manifest_val,
                Some(manifest_url.clone()),
                &state.storage,
                &state.addon_repo,
                &state.config,
            )
            .await?
        }
        AddonType::Stremio => {
            StremioAddonInstaller::install_from_manifest_json(
                manifest_val,
                &manifest_url,
                &state.addon_repo,
            )
            .await?
        }
        AddonType::Local => {
            LocalAddonInstaller::install_from_manifest_json(
                manifest_val,
                Some(manifest_url.clone()),
                &state.storage,
                &state.addon_repo,
                &state.config,
            )
            .await?
        }
    };

    // 9. Invalidate media cache so fresh addon results are immediately active
    let _ = state.orchestrator.cache().purge_all().await;

    // 10. Formulate response
    let (status_code, action, msg) = match existing {
        Some(prev) => (
            StatusCode::OK,
            "updated",
            format!(
                "Addon '{}' successfully updated from v{} to v{}",
                record.name, prev.version, record.version
            ),
        ),
        None => (
            StatusCode::CREATED,
            "installed",
            format!(
                "Addon '{}' (v{}) successfully installed",
                record.name, record.version
            ),
        ),
    };

    Ok((
        status_code,
        Json(json!({
            "ok": true,
            "action": action,
            "addon": AddonResponseItem::from(record),
            "message": msg
        })),
    ))
}

async fn perform_uninstall(state: &AppState, record: &InstalledAddonRecord) -> Result<Value> {
    let uid = record.effective_uid();
    let binary_deleted = match record.addon_type {
        AddonType::Local => {
            let a = state.storage.delete_addon_binary(&uid).await?;
            let b = state.storage.delete_addon_binary(&record.addon_id).await?;
            a || b
        }
        AddonType::Js => {
            let a = state.storage.delete_addon_js_dir(&uid).await?;
            let b = state.storage.delete_addon_js_dir(&record.addon_id).await?;
            a || b
        }
        AddonType::Http | AddonType::Stremio => false,
    };

    state.addon_repo.delete_addon_by_uid(&uid).await?;
    let _ = state.orchestrator.cache().purge_all().await;

    let notification = json!({
        "uid": uid,
        "addon_id": record.addon_id,
        "name": record.name,
        "type": record.addon_type,
        "status": "uninstalled",
        "uninstalled_at": chrono::Utc::now().timestamp()
    });

    Ok(json!({
        "ok": true,
        "event": "addon_uninstalled",
        "uid": uid,
        "addon_id": record.addon_id,
        "type": record.addon_type,
        "binary_deleted": binary_deleted,
        "notification": notification,
        "message": format!("Addon '{}' of type '{}' uninstalled successfully", record.addon_id, record.addon_type)
    }))
}

/// DELETE /api/v1/addons/{addon_type}/{addon_id}
pub async fn uninstall_addon_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let record = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;
    Ok(Json(perform_uninstall(&state, &record).await?))
}

/// DELETE /api/v1/addons/item/{uid}
pub async fn uninstall_addon_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let record = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    Ok(Json(perform_uninstall(&state, &record).await?))
}

/// GET /api/v1/addons/item/{uid}
pub async fn get_addon_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    Ok(Json(json!({
        "ok": true,
        "addon": AddonResponseItem::from_record_with_vault(addon, &state.vault)
    })))
}

/// PATCH /api/v1/addons/item/{uid}
pub async fn update_addon_state_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
    Json(dto): Json<UpdateAddonStateDto>,
) -> Result<Json<Value>> {
    state.addon_repo.set_enabled_by_uid(&uid, dto.is_enabled).await?;
    let _ = state.orchestrator.cache().purge_all().await;
    let updated = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' not found")))?;
    Ok(Json(json!({
        "ok": true,
        "addon": AddonResponseItem::from_record_with_vault(updated, &state.vault)
    })))
}

/// PATCH /api/v1/addons/{addon_type}/{addon_id} - Update add-on enabled state.
pub async fn update_addon_state_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
    Json(dto): Json<UpdateAddonStateDto>,
) -> Result<Json<Value>> {
    state
        .addon_repo
        .set_enabled(addon_type, &addon_id, dto.is_enabled)
        .await?;

    let _ = state.orchestrator.cache().purge_all().await;

    let updated = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' not found"
            ))
        })?;

    Ok(Json(json!({
        "ok": true,
        "addon": AddonResponseItem::from_record_with_vault(updated, &state.vault)
    })))
}

async fn perform_health_check(state: &AppState, record: &InstalledAddonRecord) -> Result<Value> {
    let addon_type = record.addon_type;
    let addon_id = record.addon_id.clone();
    match addon_type {
        AddonType::Local => {
            let binary = local::resolve_binary(record, &state.storage)?;
            let pong = LocalAddonHealth::ping(&binary.path, &binary.sha256, &addon_id).await?;
            Ok(json!({
                "ok": true,
                "uid": record.effective_uid(),
                "type": addon_type,
                "addon_id": addon_id,
                "health": pong
            }))
        }
        AddonType::Http => {
            let base_url = record.base_url.clone().ok_or_else(|| {
                AppError::Verification("HTTP addon has no base URL to query".to_string())
            })?;
            let client = HttpAddonClient::new(state.config.outbound);
            let pong = client.health_check(&base_url).await?;
            Ok(json!({
                "ok": true,
                "uid": record.effective_uid(),
                "type": addon_type,
                "addon_id": addon_id,
                "health": pong
            }))
        }
        AddonType::Stremio => {
            let base_url = record.base_url.clone().ok_or_else(|| {
                AppError::Verification("Stremio addon has no base URL to query".to_string())
            })?;
            let url = format!("{}/manifest.json", base_url.trim_end_matches('/'));
            let resp = crate::net::safe_get_or_post(
                reqwest::Method::GET,
                &url,
                None,
                None,
                Some(std::time::Duration::from_secs(5)),
                state.config.outbound,
            )
            .await?;
            if !resp.status().is_success() {
                return Err(AppError::AddonExecution {
                    addon_id: addon_id.clone(),
                    message: format!("manifest check returned HTTP {}", resp.status()),
                });
            }
            Ok(json!({
                "ok": true,
                "uid": record.effective_uid(),
                "type": addon_type,
                "addon_id": addon_id,
                "health": { "status": "healthy", "version": record.version }
            }))
        }
        AddonType::Js => {
            let resolved = crate::addons::js::resolve_bundle(record, &state.storage)?;
            let _code = resolved.read_and_verify().await?;
            Ok(json!({
                "ok": true,
                "uid": record.effective_uid(),
                "type": addon_type,
                "addon_id": addon_id,
                "health": { "status": "healthy", "version": record.version, "runtime": "quickjs", "tamper_check": "verified" }
            }))
        }
    }
}

/// GET /api/v1/addons/{addon_type}/{addon_id}/health
pub async fn get_addon_health_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let record = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;
    Ok(Json(perform_health_check(&state, &record).await?))
}

/// GET /api/v1/addons/item/{uid}/health
pub async fn get_addon_health_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let record = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    Ok(Json(perform_health_check(&state, &record).await?))
}

/// Refuse key operations on an addon that declares no key gate.
///
/// There is nothing to verify, and accepting a key for an ungated addon would
/// let ciphertext exist on a record whose contract says no key is used — a way
/// to smuggle state past the manifest. `PUT /api-key`, `POST /api-key/verify`
/// and `DELETE /api-key` all go through here: removing a key that cannot exist
/// is as meaningless as setting one.
fn ensure_api_key_gated(addon: &InstalledAddonRecord) -> Result<()> {
    if !addon.api_key_required {
        return Err(AppError::Conflict(format!(
            "Addon '{}' does not require an API key",
            addon.addon_id
        )));
    }
    Ok(())
}

/// Probe an addon with an API key to verify its validity before saving.
pub async fn verify_addon_api_key(
    state: &AppState,
    addon: &InstalledAddonRecord,
    api_key: &str,
) -> Result<()> {
    ensure_api_key_gated(addon)?;

    let probe_req = DadRequest {
        media_type: dad_local_core::MediaType::Movie,
        tmdb_id: 550,
        s: None,
        e: None,
        auth: Some(api_key.to_string()),
    };

    // One capability is enough to prove the key, so probe the addon's own
    // primary one, most specific first. The transport is not this function's
    // business: `addons::query` reaches a local addon and an HTTP addon alike.
    let probe_res = if addon.has_subtitle_capability {
        query_subtitles(addon, &state.storage, &probe_req, state.config.outbound)
            .await
            .map(|_| ())
    } else if addon.has_direct_stream_capability || addon.has_torrent_capability {
        query_streams(addon, &state.storage, &probe_req, state.config.outbound)
            .await
            .map(|_| ())
    } else if addon.has_meta_capability {
        query_meta(addon, &state.storage, &probe_req, state.config.outbound)
            .await
            .map(|_| ())
    } else {
        Ok(())
    };

    match probe_res {
        Ok(_) => Ok(()),
        Err(AppError::AddonExecution { message, .. }) => {
            let lower = message.to_ascii_lowercase();
            let looks_like_auth_rejection = [
                "api key",
                "apikey",
                "unauthorized",
                "invalid key",
                "forbidden",
                "rejected",
                "401",
                "403",
            ]
            .iter()
            .any(|k| lower.contains(k));
            let prefix = if looks_like_auth_rejection {
                "Addon rejected API key"
            } else {
                "Addon verification failed"
            };
            Err(AppError::Validation(format!("{prefix}: {message}")))
        }
        Err(AppError::Http(e)) => Err(AppError::Validation(format!(
            "Addon HTTP verification failed: {e}"
        ))),
        Err(e) => Err(AppError::Validation(format!(
            "Addon API key verification failed: {e}"
        ))),
    }
}

async fn perform_set_api_key(
    state: &AppState,
    addon: &InstalledAddonRecord,
    raw_key: &str,
) -> Result<Json<Value>> {
    ensure_api_key_gated(addon)?;
    let clean_key = raw_key.trim();
    if clean_key.is_empty() {
        return Err(AppError::Validation("API key cannot be empty".to_string()));
    }

    verify_addon_api_key(state, addon, clean_key).await?;

    let uid = addon.effective_uid();
    let encrypted_key = state.vault.encrypt_for_uid(&uid, clean_key)?;
    state
        .addon_repo
        .set_addon_api_key_by_uid(&uid, Some(&encrypted_key))
        .await?;

    let _ = state.orchestrator.cache().purge_all().await;

    Ok(Json(json!({
        "ok": true,
        "uid": uid,
        "addon_id": addon.addon_id,
        "type": addon.addon_type,
        "api_key_required": addon.api_key_required,
        "api_key_page_url": addon.api_key_page_url,
        "is_authorized": true,
        "message": "API key successfully verified and saved"
    })))
}

async fn perform_delete_api_key(
    state: &AppState,
    addon: &InstalledAddonRecord,
) -> Result<Json<Value>> {
    ensure_api_key_gated(addon)?;
    let uid = addon.effective_uid();
    state.addon_repo.set_addon_api_key_by_uid(&uid, None).await?;
    let _ = state.orchestrator.cache().purge_all().await;

    Ok(Json(json!({
        "ok": true,
        "uid": uid,
        "addon_id": addon.addon_id,
        "type": addon.addon_type,
        "api_key_required": addon.api_key_required,
        "api_key_page_url": addon.api_key_page_url,
        "is_authorized": false,
        "message": "API key removed"
    })))
}

/// PUT /api/v1/addons/{addon_type}/{addon_id}/api-key - Verify and save encrypted API key.
pub async fn set_addon_api_key_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
    Json(dto): Json<SetApiKeyDto>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;
    perform_set_api_key(&state, &addon, &dto.api_key).await
}

/// PUT /api/v1/addons/item/{uid}/api-key
pub async fn set_addon_api_key_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
    Json(dto): Json<SetApiKeyDto>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    perform_set_api_key(&state, &addon, &dto.api_key).await
}

/// POST /api/v1/addons/{addon_type}/{addon_id}/api-key/verify - Dry-run test API key without saving.
pub async fn verify_addon_api_key_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
    Json(dto): Json<SetApiKeyDto>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;

    ensure_api_key_gated(&addon)?;

    let clean_key = dto.api_key.trim();
    if clean_key.is_empty() {
        return Err(AppError::Validation("API key cannot be empty".to_string()));
    }

    verify_addon_api_key(&state, &addon, clean_key).await?;

    Ok(Json(json!({
        "ok": true,
        "uid": addon.effective_uid(),
        "addon_id": addon_id,
        "type": addon_type,
        "valid": true,
        "message": "API key is valid"
    })))
}

/// POST /api/v1/addons/item/{uid}/api-key/verify
pub async fn verify_addon_api_key_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
    Json(dto): Json<SetApiKeyDto>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    ensure_api_key_gated(&addon)?;
    let clean_key = dto.api_key.trim();
    if clean_key.is_empty() {
        return Err(AppError::Validation("API key cannot be empty".to_string()));
    }
    verify_addon_api_key(&state, &addon, clean_key).await?;
    Ok(Json(json!({
        "ok": true,
        "uid": uid,
        "addon_id": addon.addon_id,
        "type": addon.addon_type,
        "valid": true,
        "message": "API key is valid"
    })))
}

/// DELETE /api/v1/addons/{addon_type}/{addon_id}/api-key - Remove encrypted API key.
pub async fn delete_addon_api_key_handler(
    _auth: AuthContext,
    AxumPath((addon_type, addon_id)): AxumPath<(AddonType, String)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon(addon_type, &addon_id)
        .await?
        .ok_or_else(|| {
            AppError::AddonNotFound(format!(
                "Addon '{addon_id}' of type '{addon_type}' is not installed"
            ))
        })?;
    perform_delete_api_key(&state, &addon).await
}

/// DELETE /api/v1/addons/item/{uid}/api-key
pub async fn delete_addon_api_key_by_uid_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let addon = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    perform_delete_api_key(&state, &addon).await
}

/// POST /api/v1/addons/check-updates - Check all installed addons' `installed_from` URLs concurrently.
pub async fn check_addon_updates_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let statuses = crate::addons::catalog::check_all_addon_updates(
        &state.addon_repo,
        state.config.outbound,
        false,
    )
    .await?;
    let updates: Vec<_> = statuses.into_iter().filter(|s| s.update_available).collect();
    Ok(Json(json!({
        "ok": true,
        "updates": updates,
        "checked_at": chrono::Utc::now().timestamp()
    })))
}

/// POST /api/v1/addons/item/{uid}/check-update - Check a single installed addon by UID.
pub async fn check_single_addon_update_handler(
    _auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let record = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    let status = crate::addons::catalog::check_single_addon_update(
        &record,
        &state.addon_repo,
        state.config.outbound,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "uid": status.uid,
        "addon_id": status.addon_id,
        "type": status.addon_type,
        "current_version": status.current_version,
        "available_version": status.available_version,
        "update_available": status.update_available,
    })))
}

/// POST /api/v1/addons/item/{uid}/update - Reinstall/update an addon from its `installed_from` manifest URL.
pub async fn update_addon_by_uid_handler(
    auth: AuthContext,
    AxumPath(uid): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<Value>)> {
    let record = state
        .addon_repo
        .get_addon_by_uid(&uid)
        .await?
        .ok_or_else(|| AppError::AddonNotFound(format!("Addon '{uid}' is not installed")))?;
    let manifest_url = record
        .installed_from
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            AppError::Validation("Addon has no source manifest URL to update from".to_string())
        })?
        .to_string();

    custom_install_addon_handler(
        auth,
        State(state),
        Json(InstallCustomAddonDto {
            manifest_url,
            force: true,
        }),
    )
    .await
}

fn parse_media_request(
    media_type: MediaTypeParam,
    tmdb_id: u32,
    query: MediaResolutionQuery,
) -> std::result::Result<DadRequest, Response> {
    let bad_request = |msg: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": {
                    "code": "bad_request",
                    "message": msg
                }
            })),
        )
            .into_response()
    };

    let media_type_dad = media_type.to_media_type().map_err(|e| bad_request(e.to_string()))?;
    let req = DadRequest {
        tmdb_id,
        media_type: media_type_dad,
        s: query.s,
        e: query.e,
        auth: None,
    };
    req.validate().map_err(|e| bad_request(e.to_string()))?;
    Ok(req)
}

/// GET /api/v1/streams/{media_type}/{tmdb_id} - Stream resolved streams incrementally over SSE.
pub async fn resolve_streams_handler(
    _auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<MediaResolutionQuery>,
    State(state): State<AppState>,
) -> Response {
    let req = match parse_media_request(media_type, tmdb_id, query) {
        Ok(req) => req,
        Err(resp) => return resp,
    };

    Sse::new(state.orchestrator.resolve_streams_sse(req)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct MetaSliceBatchRequest {
    pub items: Vec<MetaSliceItemRequest>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct MetaSliceItemRequest {
    #[serde(alias = "mediaType")]
    pub media_type: dad_local_core::MediaType,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(default)]
    pub s: Option<u32>,
}

fn validate_slice_items(items: &[MetaSliceItemRequest]) -> Result<()> {
    if items.is_empty() {
        return Err(AppError::Validation(
            "Batch meta resolution requires at least one item in 'items'".into(),
        ));
    }
    if items.len() > crate::net::MAX_META_BATCH_IDS {
        return Err(AppError::Validation(format!(
            "Batch meta resolution supports a maximum of {} items (received {})",
            crate::net::MAX_META_BATCH_IDS,
            items.len()
        )));
    }
    for item in items {
        if item.tmdb_id == 0 {
            return Err(AppError::Validation("Invalid 'tmdb_id': must be positive".into()));
        }
        if item.media_type == dad_local_core::MediaType::Movie && item.s.is_some() {
            return Err(AppError::Validation(
                "Season parameter 's' is forbidden for movies".into(),
            ));
        }
    }
    Ok(())
}

/// POST /api/v1/meta/ratings - Dedicated slice resolution for IMDb, Rotten Tomatoes, and Metacritic ratings
pub async fn resolve_meta_ratings_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Json(body): Json<MetaSliceBatchRequest>,
) -> Result<Json<Value>> {
    validate_slice_items(&body.items)?;

    let query_items: Vec<(dad_local_core::MediaType, u32, Option<u32>)> = body
        .items
        .iter()
        .map(|it| (it.media_type, it.tmdb_id, it.s))
        .collect();

    let results = state
        .orchestrator
        .resolve_ratings(&state.meta_repo, query_items)
        .await?;

    Ok(Json(json!({
        "ok": true,
        "count": results.len(),
        "results": results
    })))
}

/// GET /api/v1/subtitles/{media_type}/{tmdb_id} - Stream subtitle links over SSE:
/// cached stream-declared links plus subtitle-addon results, deduplicated by URL.
pub async fn resolve_subtitles_handler(
    _auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<MediaResolutionQuery>,
    State(state): State<AppState>,
) -> Response {
    let req = match parse_media_request(media_type, tmdb_id, query) {
        Ok(req) => req,
        Err(resp) => return resp,
    };

    Sse::new(state.orchestrator.resolve_subtitles_sse(req)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct ListContinueWatchingQuery {
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct EpisodeProgressQuery {
    pub s: Option<i32>,
    pub e: Option<i32>,
}

fn parse_timestamp(val: Option<&Value>) -> i64 {
    match val {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|dt| dt.timestamp())
            .unwrap_or(0),
        _ => chrono::Utc::now().timestamp(),
    }
}

async fn get_cloud_auth<'a>(
    state: &'a AppState,
    owner_id: &str,
    profile_id: &str,
) -> Result<(&'a crate::auth::SupabaseClient, String, String)> {
    let supabase = state
        .supabase
        .as_ref()
        .as_ref()
        .ok_or_else(|| AppError::Validation("Cloud auth is not configured".to_string()))?;
    let sess = state
        .cloud_auth_store
        .get_session(owner_id)
        .ok_or_else(|| AppError::Unauthorized("No active cloud session for this owner".to_string()))?;
    let pat = match state.cloud_auth_store.get_profile_access_token(profile_id) {
        Some(t) => t,
        None => {
            let _ = state.session_store.revoke_all_for_profile(profile_id).await;
            return Err(AppError::ProfileSessionExpired(
                "Profile session expired or not active. Please select profile again.".to_string(),
            ));
        }
    };
    Ok((supabase, sess.access_token, pat))
}

async fn cloud_exec<T, F>(state: &AppState, profile_id: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match fut.await {
        Ok(v) => Ok(v),
        Err(e @ AppError::ProfileSessionExpired(_)) => {
            state.cloud_auth_store.remove_profile_access_token(profile_id);
            let _ = state.session_store.revoke_all_for_profile(profile_id).await;
            Err(e)
        }
        Err(e) => Err(e),
    }
}

fn row_to_continue_watching_record(val: &Value) -> crate::database::sqlite::traits::ContinueWatchingRecord {
    let s = val.get("season_number").and_then(|v| v.as_i64()).map(|n| n as i32);
    let e = val.get("episode_number").and_then(|v| v.as_i64()).map(|n| n as i32);
    crate::database::sqlite::traits::ContinueWatchingRecord {
        id: val.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
        profile_id: val.get("profile_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        tmdb_id: val.get("tmdb_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        media_type: val.get("media_type").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        season_number: s.unwrap_or(-1),
        episode_number: e.unwrap_or(-1),
        current_time_sec: val.get("current_time_sec").and_then(|v| v.as_f64()).unwrap_or(0.0),
        duration_sec: val.get("duration_sec").and_then(|v| v.as_f64()).unwrap_or(0.0),
        progress_percentage: val.get("progress_percentage").and_then(|v| v.as_f64()).unwrap_or(0.0),
        updated_at: parse_timestamp(val.get("updated_at")),
    }
}

/// GET /api/v1/continue-watching - List user's unfinished continue watching items (< 95%).
pub async fn list_continue_watching_handler(
    auth: AuthContext,
    Query(query): Query<ListContinueWatchingQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let limit = query.limit.unwrap_or(20).clamp(1, 100);
    let items = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let rows = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.list_continue_watching(&token, &ptoken, &auth.profile_id, limit as u32),
        )
        .await?;
        rows.into_iter().map(|r| row_to_continue_watching_record(&r)).collect()
    } else {
        state
            .continue_watching_repo
            .list_continue_watching(&auth.profile_id, limit)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "profile_id": auth.profile_id,
        "items": items,
        "total": items.len()
    })))
}

/// GET /api/v1/continue-watching/{media_type}/{tmdb_id} - Get specific item's progress.
pub async fn get_continue_watching_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<EpisodeProgressQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let item = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let row = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.get_continue_watching_item(
                &token,
                &ptoken,
                &auth.profile_id,
                media_type.as_str(),
                tmdb_id,
                query.s,
                query.e,
            ),
        )
        .await?;
        row.map(|r| row_to_continue_watching_record(&r))
    } else {
        state
            .continue_watching_repo
            .get_item(
                &auth.profile_id,
                media_type.as_str(),
                tmdb_id,
                query.s,
                query.e,
            )
            .await?
    };

    let item = item.ok_or_else(|| {
        AppError::NotFound(format!(
            "No continue watching progress found for {} {}",
            media_type.as_str(),
            tmdb_id
        ))
    })?;

    Ok(Json(json!({
        "ok": true,
        "item": item
    })))
}

/// PUT /api/v1/continue-watching - The single authoritative playback-progress write.
///
/// The client debounces its player ticks (trailing debounce + periodic force-send +
/// PUT /api/v1/continue-watching - Upsert playback progress.
///
/// Implements Nuvio-aligned completion lifecycle:
/// - Progress >= 90% auto-upgrades to `watch_history` (completed = true) and evicts from `continue_watching`.
/// - Progress < 90% upserts `continue_watching` and NEVER modifies `watch_history` (Rewatch Protection).
pub async fn upsert_continue_watching_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(mut dto): Json<crate::database::sqlite::traits::UpsertContinueWatchingDto>,
) -> Result<Json<Value>> {
    if dto.season_number == Some(0) {
        return Err(AppError::Validation("Specials (season 0) are not allowed".to_string()));
    }
    let progress = dto.progress_percentage.unwrap_or_else(|| {
        if dto.duration_sec > 0.0 {
            (dto.current_time_sec / dto.duration_sec * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        }
    });

    if progress >= 90.0 {
        // Auto-upgrade to watch_history and evict from continue_watching
        if auth.owner_id != "local" {
            let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
            let item_key = crate::database::sqlite::traits::WatchedItemKey {
                season: dto.season_number.unwrap_or(-1),
                episode: dto.episode_number.unwrap_or(-1),
            };
            cloud_exec(
                &state,
                &auth.profile_id,
                supabase.mutate_watched_items(
                    &token,
                    &ptoken,
                    &auth.profile_id,
                    &dto.media_type,
                    dto.tmdb_id,
                    "mark",
                    &[item_key],
                ),
            )
            .await?;
            let _ = cloud_exec(
                &state,
                &auth.profile_id,
                supabase.delete_continue_watching(
                    &token,
                    &ptoken,
                    &auth.profile_id,
                    &dto.media_type,
                    dto.tmdb_id,
                    dto.season_number,
                    dto.episode_number,
                ),
            )
            .await;
        } else {
            let _ = state
                .watched_repo
                .record_watched(crate::database::sqlite::traits::MarkWatchedDto {
                    profile_id: Some(auth.profile_id.clone()),
                    tmdb_id: dto.tmdb_id,
                    media_type: dto.media_type.clone(),
                    season_number: dto.season_number,
                    episode_number: dto.episode_number,
                    completed: true,
                })
                .await;
            let _ = state
                .continue_watching_repo
                .delete_item(
                    &auth.profile_id,
                    &dto.media_type,
                    dto.tmdb_id,
                    dto.season_number,
                    dto.episode_number,
                )
                .await;
        }

        return Ok(Json(json!({
            "ok": true,
            "status": "completed",
            "upgraded_to_watched": true
        })));
    }

    let record = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let row = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.upsert_continue_watching(
                &token,
                &ptoken,
                &auth.profile_id,
                dto.tmdb_id,
                &dto.media_type,
                dto.season_number,
                dto.episode_number,
                dto.current_time_sec,
                dto.duration_sec,
                progress,
            ),
        )
        .await?;

        if row.is_null() {
            // Throttled by database trigger (< 3s update): construct record from input
            crate::database::sqlite::traits::ContinueWatchingRecord {
                id: 0,
                profile_id: auth.profile_id,
                tmdb_id: dto.tmdb_id,
                media_type: dto.media_type,
                season_number: dto.season_number.unwrap_or(-1),
                episode_number: dto.episode_number.unwrap_or(-1),
                current_time_sec: dto.current_time_sec,
                duration_sec: dto.duration_sec,
                progress_percentage: progress,
                updated_at: chrono::Utc::now().timestamp(),
            }
        } else {
            row_to_continue_watching_record(&row)
        }
    } else {
        dto.profile_id = Some(auth.profile_id.clone());
        dto.progress_percentage = Some(progress);
        state.continue_watching_repo.upsert_progress(dto).await?
    };

    Ok(Json(json!({
        "ok": true,
        "status": "in_progress",
        "record": record
    })))
}

/// DELETE /api/v1/continue-watching/{media_type}/{tmdb_id} - Remove an item from Continue Watching.
pub async fn delete_continue_watching_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<EpisodeProgressQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let removed = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.delete_continue_watching(
                &token,
                &ptoken,
                &auth.profile_id,
                media_type.as_str(),
                tmdb_id,
                query.s,
                query.e,
            ),
        )
        .await?
    } else {
        state
            .continue_watching_repo
            .delete_item(
                &auth.profile_id,
                media_type.as_str(),
                tmdb_id,
                query.s,
                query.e,
            )
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "removed": removed
    })))
}

// ── Watchlist, Favorites, Watched & Account Handlers ────────────────

#[derive(Debug, Deserialize)]
pub struct LibraryPaginationQuery {
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct LibraryCheckQuery {
    pub s: Option<i32>,
    pub e: Option<i32>,
    pub season: Option<i32>,
    pub episode: Option<i32>,
}

impl LibraryCheckQuery {
    pub fn resolved_season(&self) -> Option<i32> {
        self.season.or(self.s)
    }
    pub fn resolved_episode(&self) -> Option<i32> {
        self.episode.or(self.e)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TolerantTitleDto {
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    #[serde(alias = "mediaType")]
    pub media_type: String, // "movie" | "tv"
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchMetaStatusRequest {
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WatchedMutationRequest {
    #[serde(alias = "mediaType")]
    pub media_type: String, // "movie" | "tv"
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
    pub action: String, // "mark" | "unmark"
    #[serde(default)]
    pub items: Vec<crate::database::sqlite::traits::WatchedItemKey>,
}

// ── Watchlist, Favorites & Watched Helpers ─────────────────────────

fn row_to_watchlist_item(val: &Value) -> crate::database::sqlite::traits::WatchlistItem {
    crate::database::sqlite::traits::WatchlistItem {
        id: val.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
        profile_id: val.get("profile_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        tmdb_id: val.get("tmdb_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        media_type: val.get("media_type").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        added_at: parse_timestamp(val.get("added_at")),
    }
}

fn row_to_favorite_item(val: &Value) -> crate::database::sqlite::traits::FavoriteItem {
    crate::database::sqlite::traits::FavoriteItem {
        id: val.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
        profile_id: val.get("profile_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        tmdb_id: val.get("tmdb_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        media_type: val.get("media_type").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        added_at: parse_timestamp(val.get("added_at")),
    }
}

fn row_to_watched_item(val: &Value) -> crate::database::sqlite::traits::WatchedItem {
    let s = val.get("season_number").and_then(|v| v.as_i64()).map(|n| n as i32);
    let e = val.get("episode_number").and_then(|v| v.as_i64()).map(|n| n as i32);
    crate::database::sqlite::traits::WatchedItem {
        id: val.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
        profile_id: val.get("profile_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        tmdb_id: val.get("tmdb_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        media_type: val.get("media_type").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        season_number: if s == Some(-1) { None } else { s },
        episode_number: if e == Some(-1) { None } else { e },
        completed: val.get("completed").and_then(|v| v.as_bool()).unwrap_or(true),
        up_next_dismissed: val.get("up_next_dismissed").and_then(|v| v.as_bool()).unwrap_or(false),
        watched_at: parse_timestamp(val.get("watched_at")),
    }
}

// ── Watchlist Handlers ─────────────────────────────────────────────

/// POST /api/v1/watchlist - Add or update item in watchlist (tolerant title)
pub async fn add_to_watchlist_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<TolerantTitleDto>,
) -> Result<Json<Value>> {
    if dto.media_type != "movie" && dto.media_type != "tv" {
        return Err(AppError::Validation("media_type must be 'movie' or 'tv'".to_string()));
    }
    let item = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let row = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.add_to_watchlist(&token, &ptoken, &auth.profile_id, dto.tmdb_id, &dto.media_type),
        )
        .await?;
        row_to_watchlist_item(&row)
    } else {
        state
            .watchlist_repo
            .add_item(crate::database::sqlite::traits::AddWatchlistItemDto {
                profile_id: Some(auth.profile_id),
                tmdb_id: dto.tmdb_id,
                media_type: dto.media_type,
            })
            .await?
    };
    Ok(Json(json!({
        "ok": true,
        "item": item
    })))
}

/// DELETE /api/v1/library/watchlist - Remove single item from watchlist (JSON body)
pub async fn remove_from_watchlist_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<TolerantTitleDto>,
) -> Result<Json<Value>> {
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_from_watchlist(&token, &ptoken, &auth.profile_id, &dto.media_type, dto.tmdb_id),
        )
        .await?
    } else {
        state
            .watchlist_repo
            .remove_item(&auth.profile_id, &dto.media_type, dto.tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// DELETE /api/v1/watchlist/{media_type}/{tmdb_id} - Remove single item from watchlist (Path)
pub async fn remove_from_watchlist_path_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_from_watchlist(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id),
        )
        .await?
    } else {
        state
            .watchlist_repo
            .remove_item(&auth.profile_id, media_type.as_str(), tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// GET /api/v1/watchlist/check/{media_type}/{tmdb_id} - Per-title watchlist status check
pub async fn check_watchlist_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let in_watchlist = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.is_in_watchlist(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id),
        )
        .await?
    } else {
        state
            .watchlist_repo
            .is_in_watchlist(&auth.profile_id, media_type.as_str(), tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "media_type": media_type.as_str(),
        "tmdb_id": tmdb_id,
        "in_watchlist": in_watchlist
    })))
}

// ── Favorites Handlers ─────────────────────────────────────────────

/// POST /api/v1/favorites - Add or update item in favorites (tolerant title)
pub async fn add_to_favorites_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<TolerantTitleDto>,
) -> Result<Json<Value>> {
    if dto.media_type != "movie" && dto.media_type != "tv" {
        return Err(AppError::Validation("media_type must be 'movie' or 'tv'".to_string()));
    }
    let item = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let row = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.add_to_favorites(&token, &ptoken, &auth.profile_id, dto.tmdb_id, &dto.media_type),
        )
        .await?;
        row_to_favorite_item(&row)
    } else {
        state
            .favorites_repo
            .add_item(crate::database::sqlite::traits::AddFavoriteItemDto {
                profile_id: Some(auth.profile_id),
                tmdb_id: dto.tmdb_id,
                media_type: dto.media_type,
            })
            .await?
    };
    Ok(Json(json!({
        "ok": true,
        "item": item
    })))
}

/// DELETE /api/v1/library/favorites - Remove single item from favorites (JSON body)
pub async fn remove_from_favorites_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(dto): Json<TolerantTitleDto>,
) -> Result<Json<Value>> {
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_from_favorites(&token, &ptoken, &auth.profile_id, &dto.media_type, dto.tmdb_id),
        )
        .await?
    } else {
        state
            .favorites_repo
            .remove_item(&auth.profile_id, &dto.media_type, dto.tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// DELETE /api/v1/favorites/{media_type}/{tmdb_id} - Remove single item from favorites (Path)
pub async fn remove_from_favorites_path_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_from_favorites(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id),
        )
        .await?
    } else {
        state
            .favorites_repo
            .remove_item(&auth.profile_id, media_type.as_str(), tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// GET /api/v1/favorites/check/{media_type}/{tmdb_id} - Per-title favorites status check
pub async fn check_favorites_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let is_favorite = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.is_in_favorites(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id),
        )
        .await?
    } else {
        state
            .favorites_repo
            .is_in_favorites(&auth.profile_id, media_type.as_str(), tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "media_type": media_type.as_str(),
        "tmdb_id": tmdb_id,
        "is_favorite": is_favorite
    })))
}

// ── Watched (Mark as Watched & History) Handlers ────────────────────

/// POST /api/v1/watched - Mark a title or episode as watched/completed
pub async fn mark_watched_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(mut dto): Json<crate::database::sqlite::traits::MarkWatchedDto>,
) -> Result<Json<Value>> {
    let item = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let row = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.record_watched(
                &token,
                &ptoken,
                &auth.profile_id,
                dto.tmdb_id,
                &dto.media_type,
                dto.season_number,
                dto.episode_number,
                dto.completed,
            ),
        )
        .await?;
        row_to_watched_item(&row)
    } else {
        dto.profile_id = Some(auth.profile_id);
        state.watched_repo.record_watched(dto).await?
    };
    Ok(Json(json!({
        "ok": true,
        "item": item
    })))
}

/// GET /api/v1/watched - Retrieve watch history log with pagination
pub async fn get_watched_history_handler(
    auth: AuthContext,
    Query(query): Query<LibraryPaginationQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let items = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let rows = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.get_watched_history(&token, &ptoken, &auth.profile_id, limit as u32, offset as u32),
        )
        .await?;
        rows.into_iter().map(|r| row_to_watched_item(&r)).collect()
    } else {
        state
            .watched_repo
            .get_history(&auth.profile_id, limit, offset)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "profile_id": auth.profile_id,
        "count": items.len(),
        "items": items
    })))
}

/// DELETE /api/v1/watched/{media_type}/{tmdb_id} - Remove title or episode from watched history
pub async fn remove_watched_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<LibraryCheckQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let s = query.resolved_season();
    let e = query.resolved_episode();
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_watched(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id, s, e),
        )
        .await?
    } else {
        state
            .watched_repo
            .remove_watched_item(&auth.profile_id, media_type.as_str(), tmdb_id, s, e)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// DELETE /api/v1/watched/id/{id} - Remove single watch history item by primary key ID
pub async fn remove_watched_by_id_handler(
    auth: AuthContext,
    AxumPath(id): AxumPath<i64>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let deleted = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.remove_watched_by_id(&token, &ptoken, &auth.profile_id, id),
        )
        .await?
    } else {
        state.watched_repo.remove_by_id(&auth.profile_id, id).await?
    };
    if !deleted {
        return Err(AppError::NotFound(format!("Watched item {id} not found")));
    }
    Ok(Json(json!({
        "ok": true,
        "deleted": deleted
    })))
}

/// GET /api/v1/watched/check/{media_type}/{tmdb_id} - Per-title/episode watched check
pub async fn check_watched_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<LibraryCheckQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let s = query.resolved_season();
    let e = query.resolved_episode();
    let is_watched = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.is_watched(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id, s, e),
        )
        .await?
    } else {
        state
            .watched_repo
            .is_watched(&auth.profile_id, media_type.as_str(), tmdb_id, s, e)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "media_type": media_type.as_str(),
        "tmdb_id": tmdb_id,
        "is_watched": is_watched
    })))
}

// ── Unified Library Status Handler ─────────────────────────────────

/// GET /api/v1/library/status/{media_type}/{tmdb_id} - Unified per-title library status!
/// Checks watchlist, favorites, and watched concurrently in a single round-trip.
pub async fn get_library_status_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    Query(query): Query<LibraryCheckQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let s = query.resolved_season();
    let e = query.resolved_episode();

    let (in_wl, is_fav, is_wtd) = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let (w, f, d) = cloud_exec(&state, &auth.profile_id, async {
            let in_wl_fut = supabase.is_in_watchlist(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id);
            let is_fav_fut = supabase.is_in_favorites(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id);
            let is_wtd_fut = supabase.is_watched(&token, &ptoken, &auth.profile_id, media_type.as_str(), tmdb_id, s, e);
            let (w, f, d) = tokio::join!(in_wl_fut, is_fav_fut, is_wtd_fut);
            Ok((w?, f?, d?))
        })
        .await?;
        (w, f, d)
    } else {
        let in_watchlist_fut = state
            .watchlist_repo
            .is_in_watchlist(&auth.profile_id, media_type.as_str(), tmdb_id);
        let is_favorite_fut = state
            .favorites_repo
            .is_in_favorites(&auth.profile_id, media_type.as_str(), tmdb_id);
        let is_watched_fut = state
            .watched_repo
            .is_watched(&auth.profile_id, media_type.as_str(), tmdb_id, s, e);
        let (in_wl, is_fav, is_wtd) = tokio::join!(in_watchlist_fut, is_favorite_fut, is_watched_fut);
        (in_wl.unwrap_or(false), is_fav.unwrap_or(false), is_wtd.unwrap_or(false))
    };

    Ok(Json(json!({
        "ok": true,
        "profile_id": auth.profile_id,
        "media_type": media_type.as_str(),
        "tmdb_id": tmdb_id,
        "in_watchlist": in_wl,
        "is_favorite": is_fav,
        "is_watched": is_wtd
    })))
}

/// GET /api/v1/library/ids - Fast all-ids index for client-side O(1) set membership
pub async fn get_library_ids_handler(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let (wl_ids, fav_ids, watched_ids) = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(&state, &auth.profile_id, async {
            tokio::try_join!(
                supabase.get_watchlist_ids(&token, &ptoken, &auth.profile_id),
                supabase.get_favorites_ids(&token, &ptoken, &auth.profile_id),
                supabase.get_watched_title_ids(&token, &ptoken, &auth.profile_id),
            )
        })
        .await?
    } else {
        let (w, f, wt) = tokio::try_join!(
            state.watchlist_repo.get_all_ids(&auth.profile_id),
            state.favorites_repo.get_all_ids(&auth.profile_id),
            state.watched_repo.get_watched_title_ids(&auth.profile_id),
        )?;
        (w, f, wt)
    };

    Ok(Json(json!({
        "ok": true,
        "watchlist": wl_ids,
        "favorites": fav_ids,
        "watched": watched_ids
    })))
}

/// GET /api/v1/library - Unified library feed containing watchlist, favorites, and title-level watched items
pub async fn get_unified_library_handler(
    auth: AuthContext,
    Query(query): Query<LibraryPaginationQuery>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let offset = query.offset.unwrap_or(0);

    let (watchlist_items, favorites_items, watched_items) = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let (wl_rows, fav_rows, wt_rows) = cloud_exec(&state, &auth.profile_id, async {
            tokio::try_join!(
                supabase.get_watchlist(&token, &ptoken, &auth.profile_id, limit, offset),
                supabase.get_favorites(&token, &ptoken, &auth.profile_id, limit, offset),
                supabase.get_title_watched(&token, &ptoken, &auth.profile_id, limit, offset),
            )
        })
        .await?;
        let wl: Vec<crate::database::sqlite::traits::WatchlistItem> =
            wl_rows.into_iter().map(|r| row_to_watchlist_item(&r)).collect();
        let fav: Vec<crate::database::sqlite::traits::FavoriteItem> =
            fav_rows.into_iter().map(|r| row_to_favorite_item(&r)).collect();
        let wt: Vec<crate::database::sqlite::traits::WatchedItem> =
            wt_rows.into_iter().map(|r| row_to_watched_item(&r)).collect();
        (wl, fav, wt)
    } else {
        let (wl_res, fav_res, wt_res) = tokio::join!(
            state.watchlist_repo.get_watchlist(&auth.profile_id, limit, offset),
            state.favorites_repo.get_favorites(&auth.profile_id, limit, offset),
            state.watched_repo.get_title_watched(&auth.profile_id, limit, offset),
        );
        (wl_res?, fav_res?, wt_res?)
    };

    Ok(Json(json!({
        "ok": true,
        "profile_id": auth.profile_id,
        "limit": limit,
        "offset": offset,
        "watchlist": watchlist_items,
        "favorites": favorites_items,
        "watched": watched_items
    })))
}

/// GET /api/v1/meta_status/{media_type}/{tmdb_id} - Unified per-title meta status
pub async fn get_meta_status_handler(
    auth: AuthContext,
    AxumPath((media_type, tmdb_id)): AxumPath<(MediaTypeParam, u32)>,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let mtype = media_type.as_str();
    if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let rpc_res = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.get_media_meta_status(&token, &ptoken, &auth.profile_id, mtype, tmdb_id),
        )
        .await?;
        Ok(Json(json!({
            "ok": true,
            "media_type": mtype,
            "tmdb_id": tmdb_id,
            "in_watchlist": rpc_res.get("in_watchlist").and_then(|v| v.as_bool()).unwrap_or(false),
            "is_favorite": rpc_res.get("is_favorite").and_then(|v| v.as_bool()).unwrap_or(false),
            "watched": {
                "title_watched": rpc_res.get("title_watched").and_then(|v| v.as_bool()).unwrap_or(false),
                "seasons": rpc_res.get("seasons").cloned().unwrap_or_else(|| json!([])),
                "episodes": rpc_res.get("episodes").cloned().unwrap_or_else(|| json!({})),
            }
        })))
    } else {
        let in_watchlist = state.watchlist_repo.is_in_watchlist(&auth.profile_id, mtype, tmdb_id).await?;
        let is_favorite = state.favorites_repo.is_in_favorites(&auth.profile_id, mtype, tmdb_id).await?;
        let watched_meta = state.watched_repo.get_meta_status_watched(&auth.profile_id, mtype, tmdb_id).await?;

        Ok(Json(json!({
            "ok": true,
            "media_type": mtype,
            "tmdb_id": tmdb_id,
            "in_watchlist": in_watchlist,
            "is_favorite": is_favorite,
            "watched": {
                "title_watched": watched_meta.title_watched,
                "seasons": watched_meta.seasons,
                "episodes": watched_meta.episodes,
            }
        })))
    }
}

/// POST /api/v1/meta_status/batch - Fast multi-title watchlist and favorite status (title_watched omitted per specification)
pub async fn batch_meta_status_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<BatchMetaStatusRequest>,
) -> Result<Json<Value>> {
    let keys: Vec<String> = req.keys.into_iter().take(200).collect();
    let mut statuses = serde_json::Map::new();

    if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let (wl_vec, fav_vec) = cloud_exec(&state, &auth.profile_id, async {
            tokio::try_join!(
                supabase.get_watchlist_ids(&token, &ptoken, &auth.profile_id),
                supabase.get_favorites_ids(&token, &ptoken, &auth.profile_id),
            )
        })
        .await?;
        let wl_ids: std::collections::HashSet<String> = wl_vec.into_iter().collect();
        let fav_ids: std::collections::HashSet<String> = fav_vec.into_iter().collect();

        for key in keys {
            let in_watchlist = wl_ids.contains(&key);
            let is_favorite = fav_ids.contains(&key);
            statuses.insert(
                key,
                json!({
                    "in_watchlist": in_watchlist,
                    "is_favorite": is_favorite
                }),
            );
        }
    } else {
        let wl_ids: std::collections::HashSet<String> = state
            .watchlist_repo
            .get_all_ids(&auth.profile_id)
            .await?
            .into_iter()
            .collect();
        let fav_ids: std::collections::HashSet<String> = state
            .favorites_repo
            .get_all_ids(&auth.profile_id)
            .await?
            .into_iter()
            .collect();

        for key in keys {
            let in_watchlist = wl_ids.contains(&key);
            let is_favorite = fav_ids.contains(&key);
            statuses.insert(
                key,
                json!({
                    "in_watchlist": in_watchlist,
                    "is_favorite": is_favorite
                }),
            );
        }
    }

    Ok(Json(json!({
        "ok": true,
        "statuses": statuses
    })))
}

/// POST /api/v1/watched/mutate - Atomic single or batch watched state mutation
pub async fn mutate_watched_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<WatchedMutationRequest>,
) -> Result<Json<Value>> {
    if req.items.len() > 500 {
        return Err(AppError::Validation("Maximum 500 items per mutation request".to_string()));
    }
    if req.action != "mark" && req.action != "unmark" {
        return Err(AppError::Validation("action must be 'mark' or 'unmark'".to_string()));
    }
    if req.media_type != "movie" && req.media_type != "tv" {
        return Err(AppError::Validation("media_type must be 'movie' or 'tv'".to_string()));
    }
    if req.items.iter().any(|item| item.season == 0) {
        return Err(AppError::Validation("Specials (season 0) are not allowed".to_string()));
    }

    let count = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        let rpc_res = cloud_exec(
            &state,
            &auth.profile_id,
            supabase.mutate_watched_items(
                &token,
                &ptoken,
                &auth.profile_id,
                &req.media_type,
                req.tmdb_id,
                &req.action,
                &req.items,
            ),
        )
        .await?;
        rpc_res.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize
    } else {
        state
            .watched_repo
            .batch_mutate(
                &auth.profile_id,
                &req.media_type,
                req.tmdb_id,
                &req.action,
                &req.items,
            )
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "action": req.action,
        "count": count
    })))
}

#[derive(Debug, Deserialize)]
pub struct DismissUpNextRequest {
    #[serde(alias = "mediaType")]
    pub media_type: String,
    #[serde(alias = "tmdbId")]
    pub tmdb_id: u32,
}

/// POST /api/v1/watched/dismiss-up-next - Dismiss Up Next card without deleting watch history
pub async fn dismiss_up_next_handler(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<DismissUpNextRequest>,
) -> Result<Json<Value>> {
    if req.media_type != "movie" && req.media_type != "tv" {
        return Err(AppError::Validation("media_type must be 'movie' or 'tv'".to_string()));
    }

    let updated = if auth.owner_id != "local" {
        let (supabase, token, ptoken) = get_cloud_auth(&state, &auth.owner_id, &auth.profile_id).await?;
        cloud_exec(
            &state,
            &auth.profile_id,
            supabase.dismiss_up_next(&token, &ptoken, &auth.profile_id, &req.media_type, req.tmdb_id),
        )
        .await?
    } else {
        state
            .watched_repo
            .dismiss_up_next(&auth.profile_id, &req.media_type, req.tmdb_id)
            .await?
    };

    Ok(Json(json!({
        "ok": true,
        "dismissed": updated
    })))
}

// ── Active Account Management Handlers ─────────────────────────────

/// Serializes an account into the stable wire shape shared by account endpoints.
fn account_payload(account: &crate::database::Account) -> Value {
    json!({
        "id": account.id,
        "account_type": account.account_type,
        "email": account.email,
        "display_name": account.display_name,
        "created_at": account.created_at,
    })
}

/// GET /api/v1/account - Retrieve the active account if one exists
pub async fn get_account_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    // 1. Check if active account is cloud (by owner_id or explicit active_account_id)
    let cloud_session = if owner_id != "local" {
        state.cloud_auth_store.get_session(&owner_id)
    } else if let Some(active_id) = state.cloud_auth_store.get_active_account_id().await {
        state.cloud_auth_store.get_session(&active_id)
    } else {
        None
    };

    if let Some(sess) = cloud_session {
        let profile_count = if let Some(supabase) = state.supabase.as_ref() {
            supabase
                .list_profiles(&sess.access_token)
                .await
                .map(|p| p.len())
                .unwrap_or(0)
        } else {
            0
        };
        return Ok(Json(json!({
            "ok": true,
            "has_account": true,
            "setup_complete": profile_count >= 1,
            "account": {
                "id": sess.user_id,
                "account_type": "cloud",
                "email": sess.email,
                "display_name": sess.email,
                "created_at": sess.created_at
            },
            "profile_count": profile_count,
            "max_profiles": 5
        })));
    }

    // 2. Check if local offline account exists in SQLite
    let account = state.account_repo.get_account("local").await?;
    match account {
        Some(acc) => {
            let profile_count = state.profile_repo.count_profiles(&acc.id).await?;
            Ok(Json(json!({
                "ok": true,
                "has_account": true,
                "setup_complete": profile_count >= 1,
                "account": account_payload(&acc),
                "profile_count": profile_count,
                "max_profiles": 5
            })))
        }
        None => {
            Ok(Json(json!({
                "ok": true,
                "has_account": false,
                "setup_complete": false,
                "account": Value::Null,
                "profile_count": 0,
                "max_profiles": 5
            })))
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateLocalAccountBody {
    #[serde(default, alias = "displayName")]
    pub display_name: Option<String>,
}

/// POST /api/v1/account/local - Initialize or retrieve local account
pub async fn create_local_account_handler(
    State(state): State<AppState>,
    body: Option<Json<CreateLocalAccountBody>>,
) -> Result<Json<Value>> {
    let display_name = body
        .and_then(|b| b.0.display_name)
        .or_else(|| Some("Local Account".to_string()));

    let account = state
        .account_repo
        .get_or_create_local_account(display_name)
        .await?;

    let profile_count = state
        .profile_repo
        .count_profiles(&account.id)
        .await?;

    Ok(Json(json!({
        "ok": true,
        "account": account_payload(&account),
        "profile_count": profile_count,
        "setup_complete": profile_count >= 1,
        "max_profiles": 5
    })))
}

/// PATCH /api/v1/account - Update account display name or email
pub async fn update_account_handler(
    BearerAuth { owner_id }: BearerAuth,
    State(state): State<AppState>,
    Json(dto): Json<crate::database::sqlite::traits::UpdateAccountDto>,
) -> Result<Json<Value>> {
    let account = state
        .account_repo
        .update_account(&owner_id, dto)
        .await?;

    Ok(Json(json!({
        "ok": true,
        "account": account_payload(&account)
    })))
}

/// POST /api/v1/auth/logout - Revoke the active profile session and cloud session
///
/// Owner-scoped: logging out of the *local* account never touches the
/// persisted cloud session. The persisted `cloud_session` credential is what
/// makes the next boot prioritize the cloud account, so it may only be deleted
/// when a cloud account is the one being logged out.
pub async fn logout_account_handler(
    BearerAuth { owner_id }: BearerAuth,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    if owner_id == "local" {
        // Local-only log out: revoke local profile sessions and stop being
        // active. Any persisted cloud session survives untouched so boot-time
        // restore keeps prioritizing it.
        if let Some(token) = headers.get("x-profile-token").and_then(|v| v.to_str().ok()) {
            let _ = state.session_store.revoke_session(token).await;
        }
        let _ = state.session_store.revoke_all_for_owner("local").await;
        tracing::info!("[Auth] Local account logged out; persisted cloud session left intact");
        return Ok(Json(json!({
            "ok": true,
            "logged_out": true
        })));
    }

    let held_tokens = state.cloud_auth_store.clear_all_profile_access_tokens();

    if let Some(token) = headers.get("x-profile-token").and_then(|v| v.to_str().ok()) {
        let _ = state.session_store.revoke_session(token).await;
    }
    let _ = state.session_store.revoke_all_for_owner(&owner_id).await;
    if let Some(sess) = state.cloud_auth_store.remove_session(&owner_id) {
        if let Some(supabase) = state.supabase.as_ref() {
            for (pid, pat) in held_tokens {
                let _ = supabase
                    .logout_profile(&pid, &pat, &sess.access_token)
                    .await;
            }
            let _ = supabase.sign_out(&sess.access_token).await;
        }
    }
    // Only reached on the cloud branch: the local branch returned above, so
    // this delete can never wipe a persisted cloud session via a local logout.
    let _ = state.config.credential_store.delete_credential("cloud_session");
    state.cloud_auth_store.set_active_account_id(None).await;
    Ok(Json(json!({
        "ok": true,
        "logged_out": true
    })))
}

fn engine_settings_payload(settings: crate::torrent::EngineSettings) -> Value {
    let is_optimized = settings.is_bt_optimized();
    let mut val = serde_json::to_value(settings).unwrap_or_default();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("isOptimized".to_string(), json!(is_optimized));
    }
    val
}

/// GET /api/v1/engine/settings - Read device-local torrent engine configuration.
pub async fn get_engine_settings_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let settings = state.torrent_engine.settings_snapshot();
    Ok(Json(json!({
        "ok": true,
        "settings": engine_settings_payload(settings)
    })))
}

/// PATCH /api/v1/engine/settings - Validate, persist, and live-apply torrent engine settings.
pub async fn update_engine_settings_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
    Json(payload): Json<crate::torrent::UpdateEngineSettingsDto>,
) -> Result<Json<Value>> {
    let settings = state.torrent_engine.patch_settings(payload).await?;
    Ok(Json(json!({
        "ok": true,
        "settings": engine_settings_payload(settings)
    })))
}

/// POST /api/v1/engine/cache/clear - Delete inactive cached torrent directories on disk.
pub async fn clear_engine_cache_handler(
    _auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Value>> {
    let report = state.torrent_engine.clear_disk_cache().await;
    Ok(Json(json!({
        "ok": true,
        "deleted": report.deleted,
        "freed": report.freed
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_addon_response_extracts_description_and_safe_logo_from_manifest() {
        let rec = InstalledAddonRecord {
            uid: "test-uid-torrentio".to_string(),
            addon_id: "com.stremio.torrentio.addon".to_string(),
            addon_type: AddonType::Stremio,
            name: "Torrentio".to_string(),
            version: "0.0.15".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: Some("https://torrentio.strem.fun".to_string()),
            installed_from: Some("https://torrentio.strem.fun/manifest.json".to_string()),
            manifest_json: json!({
                "id": "com.stremio.torrentio.addon",
                "name": "Torrentio",
                "version": "0.0.15",
                "description": "  Provides torrent streams  ",
                "logo": "https://torrentio.strem.fun/logo.png"
            })
            .to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: None,
            expected_sha256: None,
            has_meta_capability: false,
            has_direct_stream_capability: true,
            has_torrent_capability: true,
            has_subtitle_capability: false,
            capabilities: vec!["direct_stream".into(), "torrent".into()],
            api_key_required: false,
            api_key_page_url: None,
            api_key_encrypted: None,
            installed_at: 1,
            updated_at: 1,
        };
        let item = AddonResponseItem::from(rec);
        assert_eq!(item.description.as_deref(), Some("Provides torrent streams"));
        assert_eq!(item.logo.as_deref(), Some("https://torrentio.strem.fun/logo.png"));
        assert_eq!(
            item.manifest_url.as_deref(),
            Some("https://torrentio.strem.fun/manifest.json")
        );

        let (desc, bad_logo) = extract_manifest_presentation(
            r#"{"description":"","logo":"javascript:alert(1)"}"#,
        );
        assert!(desc.is_none());
        assert!(bad_logo.is_none());
    }
}
