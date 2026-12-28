pub mod capabilities;
pub mod catalog;
pub mod http;
pub mod js;
pub mod local;
pub mod query;
pub mod stremio;
pub mod types;
pub mod visibility;

pub use capabilities::{extract_capabilities, ExtractedCapabilities};
pub use catalog::{
    AddonCatalog, AddonCatalogStore, CatalogAddonEntry, CatalogItemStatus, CatalogManager,
};
pub use http::{HttpAddonClient, HttpAddonInstaller, HttpAddonManifest};
pub use js::{
    reconcile_installed_js_addons, resolve_bundle, JsAddonInstaller, JsAddonManifest, JsBundle,
    JsCapability, JsManifestKind, ResolvedJsBundle,
};
pub use local::{
    AddonProcessRunner, LocalAddonHealth, LocalAddonInstaller, LocalAddonVerifier,
};
pub use stremio::{StremioAddonInstaller, StremioManifest};
pub use types::{compute_addon_uid, AddonType};
pub use visibility::HiddenLocalAddons;
