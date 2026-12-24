//! The trust root for local addons: Ed25519 manifest verification and SHA-256
//! integrity for the binaries the host spawns.
//!
//! This module exists only for local (native process) addons, and nothing
//! outside [`crate::addons::local`] should reach for it. HTTP addons are not
//! signed and are not verified - see [`crate::addons::http::manifest`] for why -
//! so the only legitimate callers here are the local installer and the process
//! runner.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dad_local_core::LocalAddonManifest;
use dashmap::DashMap;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::SystemTime;

use crate::config::LocalAddonTrust;
use crate::error::{AppError, Result};

/// The domain separator prepended to every signed manifest payload, so a
/// signature over these bytes can only ever mean "a local addon manifest".
pub const PAYLOAD_DOMAIN: &[u8] = b"dad-local-manifest-v1\0";

static HASH_CACHE: LazyLock<DashMap<(PathBuf, SystemTime, u64), String>> =
    LazyLock::new(DashMap::new);

/// Ed25519 trust and file hashing for local addons.
pub struct LocalAddonVerifier;

impl LocalAddonVerifier {
    /// Retrieve the official Ed25519 verifying public key for local addons.
    ///
    /// A debug build may carry an override (see [`LocalAddonTrust`]) so an
    /// integration test can install a manifest it signed itself. A release build
    /// always uses the compile-time embedded `DELULU_PINNED_PUBKEY`: the override
    /// accessor returns `None` there, so no runtime source at all can move the
    /// trust root.
    pub fn get_official_public_key(trust: &LocalAddonTrust) -> Result<String> {
        if let Some(key) = trust.official_pubkey_override() {
            return Ok(key.to_string());
        }

        let pinned = env!("DELULU_PINNED_PUBKEY").trim();
        if pinned.is_empty() {
            return Err(AppError::Verification(
                "Pinned official public key is empty or not configured".to_string(),
            ));
        }

        Ok(pinned.to_string())
    }

    /// Construct the canonical bytes covered by the Ed25519 signature.
    pub fn signing_payload(manifest: &LocalAddonManifest) -> Result<Vec<u8>> {
        let canonical = manifest
            .canonical_payload()
            .map_err(|e| AppError::Verification(format!("Failed to canonicalize manifest: {e}")))?;
        let mut payload = Vec::with_capacity(PAYLOAD_DOMAIN.len() + canonical.len());
        payload.extend_from_slice(PAYLOAD_DOMAIN);
        payload.extend_from_slice(&canonical);
        Ok(payload)
    }

    /// Verify the Ed25519 digital signature of a manifest against a public key hex string.
    pub fn verify_manifest_signature(
        manifest: &LocalAddonManifest,
        pubkey_hex: &str,
    ) -> Result<()> {
        let key_bytes = hex::decode(pubkey_hex.trim())
            .map_err(|_| AppError::Verification("Public key is not valid hex".to_string()))?;

        let key_array: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            AppError::Verification("Public key must be exactly 32 bytes".to_string())
        })?;

        let verifying_key = VerifyingKey::from_bytes(&key_array)
            .map_err(|e| AppError::Verification(format!("Invalid Ed25519 public key: {e}")))?;

        let payload = Self::signing_payload(manifest)?;

        let sig_bytes = STANDARD
            .decode(manifest.signature.trim().as_bytes())
            .map_err(|_| {
                AppError::Verification("Signature is not valid standard base64".to_string())
            })?;

        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|_| AppError::Verification("Signature must be 64 bytes".to_string()))?;

        verifying_key.verify(&payload, &signature).map_err(|_| {
            AppError::Verification("Manifest digital signature verification failed".to_string())
        })
    }

    /// Calculate lowercase hex SHA-256 hash of a file on disk synchronously.
    pub fn calculate_file_sha256<P: AsRef<Path>>(path: P) -> Result<String> {
        let bytes = std::fs::read(path.as_ref())?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(hex::encode(hasher.finalize()))
    }

    /// Calculate lowercase hex SHA-256 hash of a file on disk asynchronously
    /// inside spawn_blocking with memoization on `(path, mtime, size)`.
    pub async fn calculate_file_sha256_async<P: AsRef<Path>>(path: P) -> Result<String> {
        let path_buf = path.as_ref().to_path_buf();
        let metadata = tokio::fs::metadata(&path_buf).await?;
        let mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let size = metadata.len();

        let key = (path_buf.clone(), mtime, size);
        if let Some(cached) = HASH_CACHE.get(&key) {
            return Ok(cached.clone());
        }

        let hash = tokio::task::spawn_blocking(move || Self::calculate_file_sha256(&path_buf))
            .await
            .map_err(|e| AppError::Internal(format!("Hash calculation task failed: {e}")))??;

        HASH_CACHE.insert(key, hash.clone());
        Ok(hash)
    }
}
