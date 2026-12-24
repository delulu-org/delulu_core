//! The local addon contract: a native process the host spawns and talks to over
//! stdio JSON-RPC, described by a signed manifest.
//!
//! Every module here belongs to local addons alone - the signature trust root,
//! the install pipeline that downloads and verifies a binary, the process runner
//! that re-checks the binary hash before spawning it, and the binary resolution
//! rule. Nothing here is reachable from the HTTP path, and the HTTP manifest
//! contract ([`crate::addons::http::manifest`]) cannot produce a record this
//! module would ever spawn.

pub mod health;
pub mod installer;
pub mod manifest;
pub mod process;
pub mod query;
pub mod reconcile;
pub mod resolve;
pub mod trust;

pub use health::LocalAddonHealth;
pub use installer::LocalAddonInstaller;
pub use manifest::LocalAddonManifest;
pub use process::AddonProcessRunner;
pub use query::{LocalRpcMetaClient, LocalRpcStreamsClient, LocalRpcSubtitlesClient};
pub use reconcile::reconcile_installed_local_addons;
pub use resolve::{resolve_binary, AddonBinary};
pub use trust::LocalAddonVerifier;
