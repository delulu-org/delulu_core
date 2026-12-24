//! The Stremio addon bridge: streams and subtitles only.
//!
//! Stremio addons are addressed by manifest URL and speak IMDb ids. Everything
//! Stremio-specific lives here; the rest of the core keeps using DAD types.

pub mod installer;
pub mod manifest;
pub mod query;

pub use installer::StremioAddonInstaller;
pub use manifest::StremioManifest;
