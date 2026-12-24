//! Sandboxed JavaScript Addon Subsystem for Delulu Core.
//!
//! Provides execution, lifecycle management, and DAD contract compliance
//! for JavaScript-based add-ons running inside an embedded QuickJS engine.

pub mod installer;
pub mod manifest;
pub mod reconcile;
pub mod resolve;
pub mod runtime;

pub use installer::JsAddonInstaller;
pub use manifest::{JsAddonManifest, JsBundle, JsCapability, JsManifestKind};
pub use reconcile::reconcile_installed_js_addons;
pub use resolve::{resolve_bundle, ResolvedJsBundle};
pub use runtime::{
    execute_meta, execute_streams, execute_streams_with_timeout, execute_subtitles, JsEngine,
    META_WATCHDOG_TIMEOUT, STREAMS_WATCHDOG_TIMEOUT, SUBTITLES_WATCHDOG_TIMEOUT,
};
