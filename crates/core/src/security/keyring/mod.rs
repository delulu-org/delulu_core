//! Key storage — the one piece of secret material the core must be handed.
//!
//! The core deliberately does not decide *where* the master key lives. Only the
//! host knows what its platform offers (Credential Manager, Keychain, Secret
//! Service, a mobile keystore, or a plain in-process value), so the host injects
//! a [`KeyStore`] through [`crate::Config::keystore`].

use std::sync::{Arc, Mutex};

use crate::error::Result;

/// Supplies the 256-bit master key.
///
/// The master key does triple duty: it is the AES-256-GCM vault key, the profile
/// PIN pepper, and the session-token HMAC key. Losing it locks users out of their
/// local profiles and makes stored addon API keys unreadable, so implementations
/// must persist it durably.
pub trait KeyStore: Send + Sync + std::fmt::Debug {
    /// Return the existing key, or generate and persist one on first use.
    fn get_or_create_key(&self) -> Result<[u8; 32]>;
}

/// In-memory [`KeyStore`]: generates one key per process and forgets it on exit.
///
/// Intended for tests and for hosts that already hold key material of their own.
/// Nothing survives a restart, so it must never back a real install.
#[derive(Default, Debug, Clone)]
pub struct InMemoryKeyStore {
    key: Arc<Mutex<Option<[u8; 32]>>>,
}

impl InMemoryKeyStore {
    /// A store that will mint a fresh random key on first use.
    pub fn new() -> Self {
        Self {
            key: Arc::new(Mutex::new(None)),
        }
    }

    /// A store pinned to a known key, for deterministic tests.
    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            key: Arc::new(Mutex::new(Some(key))),
        }
    }
}

impl KeyStore for InMemoryKeyStore {
    fn get_or_create_key(&self) -> Result<[u8; 32]> {
        let mut lock = self.key.lock().unwrap();
        if let Some(existing) = *lock {
            Ok(existing)
        } else {
            let mut new_key = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut new_key);
            *lock = Some(new_key);
            Ok(new_key)
        }
    }
}

/// Supplies durable storage for sensitive credentials like cloud auth sessions.
pub trait CredentialStore: Send + Sync + std::fmt::Debug {
    /// Retrieve stored credential string by account key.
    fn get_credential(&self, key: &str) -> Result<Option<String>>;
    /// Save credential string by account key.
    fn set_credential(&self, key: &str, value: &str) -> Result<()>;
    /// Delete credential by account key.
    fn delete_credential(&self, key: &str) -> Result<()>;
}

/// In-memory implementation of [`CredentialStore`] for tests and non-persistent runs.
#[derive(Default, Debug, Clone)]
pub struct InMemoryCredentialStore {
    entries: Arc<Mutex<std::collections::HashMap<String, String>>>,
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn get_credential(&self, key: &str) -> Result<Option<String>> {
        let lock = self.entries.lock().unwrap();
        Ok(lock.get(key).cloned())
    }

    fn set_credential(&self, key: &str, value: &str) -> Result<()> {
        let mut lock = self.entries.lock().unwrap();
        lock.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete_credential(&self, key: &str) -> Result<()> {
        let mut lock = self.entries.lock().unwrap();
        lock.remove(key);
        Ok(())
    }
}

