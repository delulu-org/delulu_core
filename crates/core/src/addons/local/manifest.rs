//! The local addon manifest contract.
//!
//! The typed manifest, its parser and its canonical signing payload live in the
//! DAD local SDK (`dad-local-core`); the core mirrors that contract rather than
//! re-deriving it, and re-exports it here so both addon contracts have one
//! obvious home.
//!
//! A local manifest is **signed**: the addon ships a native binary the host
//! executes, and the manifest names it by download URL and SHA-256. The
//! signature is verified before anything is downloaded, and the hash again
//! before the binary is spawned - both in [`crate::addons::local::trust`].

pub use dad_local_core::LocalAddonManifest;

/// The single local RPC wire protocol this host speaks, re-exported from the
/// SDK's `SUPPORTED_PROTOCOL_VERSION` so the core and its addons cannot drift.
pub const WIRE_PROTOCOL_VERSION: &str = dad_local_core::SUPPORTED_PROTOCOL_VERSION;
