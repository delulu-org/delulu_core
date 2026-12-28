//! The addon query facade: everything the core does to ask an installed addon a
//! question.
//!
//! Addressing an addon is the part that has to be uniform, and it is the part
//! three callers used to each reimplement:
//!
//! - a **local** addon is an executable located through [`crate::addons::local`];
//! - an **HTTP** addon is a base URL taken from its manifest;
//! - a **gated** addon needs its stored key decrypted onto the request first.
//!
//! Both kinds live in the same table, so each capability has one entry point
//! here that picks the transport. Callers say *what* they want, never *how* it
//! is reached: the orchestrator, the health handler and the API-key probe all go
//! through these functions, which is why they can no longer disagree about
//! where an addon is.

use std::sync::OnceLock;
use tokio::sync::{Semaphore, SemaphorePermit};

use dad_local_core::{DadRequest, DadStreamType, MetaResponse, StreamItem, SubtitleItem};

/// Global process-wide concurrency caps across all capabilities (streams,
/// subtitles, meta, and probes). HTTP addons stay uncapped.
pub const MAX_CONCURRENT_LOCAL_ADDONS: usize = 5;
pub const MAX_CONCURRENT_JS_ADDONS: usize = 10;

static LOCAL_ADDON_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();
static JS_ADDON_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();

pub fn local_addon_semaphore() -> &'static Semaphore {
    LOCAL_ADDON_SEMAPHORE.get_or_init(|| Semaphore::new(MAX_CONCURRENT_LOCAL_ADDONS))
}

pub fn js_addon_semaphore() -> &'static Semaphore {
    JS_ADDON_SEMAPHORE.get_or_init(|| Semaphore::new(MAX_CONCURRENT_JS_ADDONS))
}

async fn acquire_addon_permit(addon_type: AddonType) -> Result<Option<SemaphorePermit<'static>>> {
    let sem = match addon_type {
        AddonType::Local => local_addon_semaphore(),
        AddonType::Js => js_addon_semaphore(),
        AddonType::Http | AddonType::Stremio => return Ok(None),
    };
    let permit = sem
        .acquire()
        .await
        .map_err(|_| AppError::Internal("Addon concurrency semaphore closed".to_string()))?;
    Ok(Some(permit))
}

use crate::addons::http::{HttpMetaClient, HttpStreamsClient, HttpSubtitlesClient};
use crate::addons::local::{
    self, LocalRpcMetaClient, LocalRpcStreamsClient, LocalRpcSubtitlesClient,
};
use crate::addons::AddonType;
use crate::database::file_storage::FileStorageManager;
use crate::database::sqlite::traits::InstalledAddonRecord;
use crate::error::{AppError, Result};
use crate::net::OutboundPolicy;
use crate::security::ApiKeyVault;

/// Decrypt this addon's stored API key onto `req`, if the addon is gated.
///
/// A gated addon with no stored key is left unauthenticated rather than refused:
/// the addon answers with the more specific rejection. A key that will not
/// decrypt is a vault-level fault, so it aborts instead of degrading into a
/// request that is certain to be turned away.
pub fn authorize(
    record: &InstalledAddonRecord,
    vault: &ApiKeyVault,
    req: &mut DadRequest,
) -> Result<()> {
    if !record.api_key_required {
        return Ok(());
    }

    let Some(encrypted) = record.api_key_encrypted.as_deref() else {
        return Ok(());
    };

    let uid = record.effective_uid();
    let decrypted = vault.decrypt_for_uid(&uid, encrypted).map_err(|e| {
        tracing::error!(
            "[addons] Failed to decrypt API key for addon '{}': {e}",
            record.addon_id
        );
        AppError::Unauthorized(format!(
            "Failed to decrypt API key for addon '{}': {e}",
            record.addon_id
        ))
    })?;

    req.auth = Some(decrypted);
    Ok(())
}

/// The base URL an HTTP addon is addressed at.
///
/// This is the origin the manifest declared (`baseUrl`), recorded at install
/// time. It is used verbatim: routes live directly under it, and nothing is
/// derived by trimming a suffix off some other URL. A row without one is an
/// error rather than an empty-string request that fails somewhere deeper with a
/// less useful message.
fn base_url(record: &InstalledAddonRecord) -> Result<String> {
    record
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            AppError::Verification(format!(
                "Addon '{}' has no base URL to query; reinstall it",
                record.addon_id
            ))
        })
}

/// Query metadata enrichment from one addon.
pub async fn query_meta(
    record: &InstalledAddonRecord,
    storage: &FileStorageManager,
    req: &DadRequest,
    policy: OutboundPolicy,
) -> Result<MetaResponse> {
    // Acquire permit before spawning a child or JS engine so per-addon timeouts
    // count actual execution time rather than queue wait time.
    let _permit = acquire_addon_permit(record.addon_type).await?;
    match record.addon_type {
        AddonType::Local => {
            let binary = local::resolve_binary(record, storage)?;
            LocalRpcMetaClient::fetch_meta(&binary.path, &binary.sha256, &record.addon_id, req).await
        }
        AddonType::Http => {
            let base = base_url(record)?;
            HttpMetaClient::fetch_meta(&base, req, policy).await
        }
        AddonType::Stremio => Err(AppError::Verification(
            "Stremio addons do not support meta queries".to_string(),
        )),
        AddonType::Js => {
            let resolved = crate::addons::js::resolve_bundle(record, storage)?;
            let bundle_code = resolved.read_and_verify().await?;
            let engine = crate::addons::js::runtime::JsEngine::new().await?;
            crate::addons::js::runtime::execute_meta(&engine, &bundle_code, req, policy, &record.addon_id).await
        }
    }
}

/// Query streams from one addon.
pub async fn query_streams(
    record: &InstalledAddonRecord,
    storage: &FileStorageManager,
    req: &DadRequest,
    policy: OutboundPolicy,
) -> Result<Vec<StreamItem>> {
    let _permit = acquire_addon_permit(record.addon_type).await?;
    let raw_items = match record.addon_type {
        AddonType::Local => {
            let binary = local::resolve_binary(record, storage)?;
            LocalRpcStreamsClient::fetch_streams(&binary.path, &binary.sha256, &record.addon_id, req)
                .await?
        }
        AddonType::Http => {
            let base = base_url(record)?;
            HttpStreamsClient::fetch_streams(&base, req, policy).await?
        }
        AddonType::Stremio => {
            let base = base_url(record)?;
            crate::addons::stremio::query::fetch_streams(&base, req, policy, &record.addon_id)
                .await?
        }
        AddonType::Js => {
            let resolved = crate::addons::js::resolve_bundle(record, storage)?;
            let bundle_code = resolved.read_and_verify().await?;
            let engine = crate::addons::js::runtime::JsEngine::new().await?;
            crate::addons::js::runtime::execute_streams(&engine, &bundle_code, req, policy, &record.addon_id).await?
        }
    };

    let filtered: Vec<StreamItem> = raw_items
        .into_iter()
        .filter(|item| match item.item_type {
            DadStreamType::Direct => record.has_direct_stream_capability,
            DadStreamType::Torrent => record.has_torrent_capability,
        })
        .collect();

    Ok(filtered)
}

/// Query subtitles from one addon.
pub async fn query_subtitles(
    record: &InstalledAddonRecord,
    storage: &FileStorageManager,
    req: &DadRequest,
    policy: OutboundPolicy,
) -> Result<Vec<SubtitleItem>> {
    let _permit = acquire_addon_permit(record.addon_type).await?;
    match record.addon_type {
        AddonType::Local => {
            let binary = local::resolve_binary(record, storage)?;
            LocalRpcSubtitlesClient::fetch_subtitles(
                &binary.path,
                &binary.sha256,
                &record.addon_id,
                req,
            )
            .await
        }
        AddonType::Http => {
            let base = base_url(record)?;
            HttpSubtitlesClient::fetch_subtitles(&base, req, policy).await
        }
        AddonType::Stremio => {
            let base = base_url(record)?;
            crate::addons::stremio::query::fetch_subtitles(&base, req, policy, &record.addon_id)
                .await
        }
        AddonType::Js => {
            let resolved = crate::addons::js::resolve_bundle(record, storage)?;
            let bundle_code = resolved.read_and_verify().await?;
            let engine = crate::addons::js::runtime::JsEngine::new().await?;
            crate::addons::js::runtime::execute_subtitles(&engine, &bundle_code, req, policy, &record.addon_id).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addons::AddonType;

    fn record(
        addon_type: AddonType,
        base_url: Option<&str>,
        installed_from: Option<&str>,
    ) -> InstalledAddonRecord {
        InstalledAddonRecord {
            uid: crate::addons::compute_addon_uid(
                addon_type,
                "dev.delulu.fake",
                installed_from,
            ),
            addon_id: "dev.delulu.fake".to_string(),
            addon_type,
            name: "Fake".to_string(),
            version: "1.0.0".to_string(),
            available_version: None,
            last_update_check_at: 0,
            base_url: base_url.map(str::to_string),
            installed_from: installed_from.map(str::to_string),
            manifest_json: "{}".to_string(),
            is_enabled: true,
            is_installed: true,
            binary_name: None,
            expected_sha256: None,
            has_meta_capability: false,
            has_direct_stream_capability: false,
            has_torrent_capability: false,
            has_subtitle_capability: false,
            capabilities: Vec::new(),
            api_key_required: false,
            api_key_page_url: None,
            api_key_encrypted: None,
            installed_at: 0,
            updated_at: 0,
        }
    }

    fn request() -> DadRequest {
        DadRequest {
            tmdb_id: 550,
            media_type: dad_local_core::MediaType::Movie,
            s: None,
            e: None,
            auth: None,
        }
    }

    #[test]
    fn base_url_is_the_manifests_declared_origin() {
        // The declared origin is the address, even when the manifest was
        // fetched from somewhere else: the install URL is provenance, not
        // routing.
        let record = record(
            AddonType::Http,
            Some("https://addon.example"),
            Some("https://mirror.example/manifest.json"),
        );

        assert_eq!(
            base_url(&record).expect("declared base URL resolves"),
            "https://addon.example"
        );
    }

    #[test]
    fn base_url_never_derives_an_address_from_the_install_url() {
        // The old model stripped `/manifest.json` off the install URL. A
        // manifest served from a non-addon host (a raw GitHub mirror, say)
        // would have produced a nonsense address instead of an error.
        let record = record(
            AddonType::Http,
            None,
            Some("https://raw.githubusercontent.com/org/repo/main/addon/manifest.json"),
        );

        let err = base_url(&record).expect_err("no declared base URL, no query");

        assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    }

    #[test]
    fn base_url_errors_when_there_is_nothing_to_address() {
        let record = record(AddonType::Http, Some("   "), None);

        let err = base_url(&record).expect_err("no URL, no query");

        assert!(matches!(err, AppError::Verification(_)), "got {err:?}");
    }

    #[test]
    fn authorize_is_a_no_op_for_an_ungated_addon() {
        let vault = ApiKeyVault::new([0x42; 32]).expect("vault");
        let record = record(AddonType::Http, None, None);
        let mut req = request();

        authorize(&record, &vault, &mut req).expect("ungated addons need no key");

        assert!(req.auth.is_none());
    }

    #[test]
    fn authorize_puts_the_decrypted_key_on_the_request() {
        let vault = ApiKeyVault::new([0x42; 32]).expect("vault");
        let mut record = record(AddonType::Http, None, None);
        record.api_key_required = true;
        record.api_key_encrypted = Some(vault.encrypt("the-api-key").expect("encrypt"));
        let mut req = request();

        authorize(&record, &vault, &mut req).expect("the stored key decrypts");

        assert_eq!(req.auth.as_deref(), Some("the-api-key"));
    }

    #[test]
    fn authorize_aborts_when_the_stored_key_will_not_decrypt() {
        let vault = ApiKeyVault::new([0x42; 32]).expect("vault");
        let mut record = record(AddonType::Http, None, None);
        record.api_key_required = true;
        record.api_key_encrypted = Some("v1:00000000:not:a-real-envelope".to_string());
        let mut req = request();

        let err = authorize(&record, &vault, &mut req).expect_err("a corrupt key must not be sent");

        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
        assert!(req.auth.is_none(), "nothing may reach the addon");
    }

    #[tokio::test]
    async fn permit_acquisition_respects_addon_type_caps_and_releases_on_drop() {
        assert_eq!(MAX_CONCURRENT_LOCAL_ADDONS, 5);
        assert_eq!(MAX_CONCURRENT_JS_ADDONS, 10);

        let before_local = local_addon_semaphore().available_permits();
        let p_local = acquire_addon_permit(AddonType::Local)
            .await
            .expect("local permit")
            .expect("local must be capped");
        assert!(local_addon_semaphore().available_permits() <= before_local - 1);
        drop(p_local);

        let before_js = js_addon_semaphore().available_permits();
        let p_js = acquire_addon_permit(AddonType::Js)
            .await
            .expect("js permit")
            .expect("js must be capped");
        assert!(js_addon_semaphore().available_permits() <= before_js - 1);
        drop(p_js);

        let p_http = acquire_addon_permit(AddonType::Http)
            .await
            .expect("http permit");
        assert!(p_http.is_none(), "http addons must stay uncapped");
    }
}
