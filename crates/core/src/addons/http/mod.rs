//! The HTTP addon contract: a remote service the host reaches over the network,
//! described by a manifest that is never signed.
//!
//! Every module here belongs to HTTP addons alone. The trust machinery for local
//! (native process) addons lives in [`crate::addons::local`], and nothing in this
//! module reaches for it.

pub mod client;
pub mod installer;
pub mod manifest;
pub mod query;

pub use client::HttpAddonClient;
pub use installer::HttpAddonInstaller;
pub use manifest::{HttpAddonManifest, HttpCapability};
pub use query::{HttpMetaClient, HttpStreamsClient, HttpSubtitlesClient};
