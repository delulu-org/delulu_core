use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};

use crate::error::{AppError, Result};
use crate::security::keyring::KeyStore;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Envelope version. The payload that follows is `<key-id>:<nonce>:<ciphertext>`.
pub const KEY_VERSION_PREFIX: &str = "v1:";
/// Bound envelope version: AEAD AAD binds ciphertext to an addon UID hash.
pub const KEY_VERSION_V2_PREFIX: &str = "v2:";

/// Length of the master-key fingerprint, in hex characters (8 bytes).
///
/// This is an identifier, not a secret and not a security boundary: a wrong key
/// is still rejected by the AEAD tag. Its job is to say *which* key encrypted a
/// value, so a rotated key can be reported as such instead of surfacing as a
/// generic decryption failure.
pub const KEY_ID_HEX_LEN: usize = 16;

/// Domain-separation label for the key fingerprint.
const KEY_ID_LABEL: &[u8] = b"delulu:vault:key-id:v1:";

#[derive(Clone)]
pub struct ApiKeyVault {
    cipher: Aes256Gcm,
    master_key: [u8; 32],
    key_id: String,
}

impl ApiKeyVault {
    pub fn new(key_bytes: [u8; 32]) -> Result<Self> {
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        Ok(Self {
            cipher,
            master_key: key_bytes,
            key_id: Self::derive_key_id(&key_bytes),
        })
    }

    /// Access the raw 256-bit master key bytes.
    pub fn master_key(&self) -> &[u8; 32] {
        &self.master_key
    }

    /// Short public fingerprint of the master key.
    ///
    /// Every use of the master key is domain-separated, so publishing this
    /// reveals nothing about the key itself.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// `SHA-256("delulu:vault:key-id:v1:" || master_key)`, first 8 bytes, hex.
    fn derive_key_id(master_key: &[u8; 32]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_LABEL);
        hasher.update(master_key);
        hex::encode(&hasher.finalize()[..KEY_ID_HEX_LEN / 2])
    }

    /// Derive a domain-separated 256-bit capability key from the master key.
    pub fn derive_capability_secret(&self, label: &[u8]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.master_key)
            .expect("HMAC can accept keys of any size");
        mac.update(label);
        let output = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&output[..32]);
        key
    }

    /// Domain-separated HMAC-SHA256 Pepper for profile PINs.
    ///
    /// RFC 5869 / NIST Domain Separation pattern:
    /// Computes `HMAC-SHA256(master_key, "delulu:profile:pin:v1:" || pin)`.
    ///
    /// Converts a 4-digit numeric PIN into a 64-character hex cryptographically
    /// bound peppered secret before passing to bcrypt.
    ///
    /// Security Guarantee:
    /// Even if an attacker copies the local SQLite database file, offline brute-force
    /// of the 10,000 PIN combinations is mathematically impossible without the 256-bit
    /// master key ($2^{256}$ search space).
    pub fn pepper_pin(&self, raw_pin: &str) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.master_key)
            .expect("HMAC can accept keys of any size");
        mac.update(b"delulu:profile:pin:v1:");
        mac.update(raw_pin.trim().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Hash a PIN using the master-key HMAC pepper + bcrypt.
    pub fn hash_pin(&self, raw_pin: &str) -> Result<String> {
        let peppered = self.pepper_pin(raw_pin);
        // A bcrypt failure is our fault, not the caller's: it is not an invalid
        // request, so it must not surface as a client validation error.
        bcrypt::hash(&peppered, bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::Internal(format!("PIN hash error: {e}")))
    }

    /// Constant-time verification of a PIN against its bcrypt hash.
    ///
    /// There is exactly one PIN hash format — peppered — so there is nothing to
    /// upgrade and no unpeppered fallback path.
    pub fn verify_pin(&self, provided_pin: &str, stored_hash: &str) -> bool {
        let peppered = self.pepper_pin(provided_pin);
        bcrypt::verify(&peppered, stored_hash).unwrap_or(false)
    }

    /// Cryptographically sign a profile session token using HMAC-SHA256.
    /// Format: `<uuid>.<hmac_hex>`
    ///
    /// # Subprotocol Compatibility Invariant
    /// Profile tokens consist strictly of UUID hyphenated characters and hex-encoded HMAC
    /// separated by a dot (`<uuid>.<hex>`). Both sets contain only RFC 6455 / RFC 7230 safe
    /// characters (`[a-zA-Z0-9.-]`), ensuring safe carriage in `Sec-WebSocket-Protocol`
    /// as `profile.<token>`. Never introduce base64 padding or delimiters (`+`, `/`, `=`).
    pub fn sign_session_token(&self, profile_id: &str, session_uuid: &str) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.master_key)
            .expect("HMAC accepts any key size");
        mac.update(b"delulu:session:token:v1:");
        mac.update(profile_id.as_bytes());
        mac.update(b":");
        mac.update(session_uuid.as_bytes());
        let signature = hex::encode(&mac.finalize().into_bytes()[..16]); // 128-bit truncated signature
        let token = format!("{session_uuid}.{signature}");
        debug_assert!(
            token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'),
            "Profile token must be subprotocol-safe (alphanumeric, hyphen, dot)"
        );
        token
    }

    /// Constant-time verification of a signed session token.
    pub fn verify_session_token(&self, profile_id: &str, token: &str) -> bool {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 2 {
            return false;
        }
        let session_uuid = parts[0];
        let provided_sig = parts[1];

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.master_key)
            .expect("HMAC accepts any key size");
        mac.update(b"delulu:session:token:v1:");
        mac.update(profile_id.as_bytes());
        mac.update(b":");
        mac.update(session_uuid.as_bytes());
        let expected_sig = hex::encode(&mac.finalize().into_bytes()[..16]);

        provided_sig.as_bytes().ct_eq(expected_sig.as_bytes()).into()
    }

    /// Build the cipher from the key a host's [`KeyStore`] supplies.
    ///
    /// This is the only constructor production code uses; resolving *where* the
    /// key comes from is the host's decision, not the core's.
    pub fn from_keystore(store: &dyn KeyStore) -> Result<Self> {
        let key_bytes = store.get_or_create_key()?;
        Self::new(key_bytes)
    }

    /// Encrypt an API key string into `v1:<key-id>:<nonce>:<ciphertext>`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|e| AppError::Internal(format!("AES-GCM encryption failed: {e}")))?;

        Ok(format!(
            "{}{}:{}:{}",
            KEY_VERSION_PREFIX,
            self.key_id,
            hex::encode(nonce),
            hex::encode(ciphertext)
        ))
    }

    /// Encrypt an API key bound to a specific addon `uid` via AEAD AAD (`v2:<key-id>:<nonce>:<ciphertext>`).
    pub fn encrypt_for_uid(&self, uid: &str, plaintext: &str) -> Result<String> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: uid.as_bytes(),
                },
            )
            .map_err(|e| AppError::Internal(format!("AES-GCM encryption failed: {e}")))?;

        Ok(format!(
            "{}{}:{}:{}",
            KEY_VERSION_V2_PREFIX,
            self.key_id,
            hex::encode(nonce),
            hex::encode(ciphertext)
        ))
    }

    /// Decrypt an addon API key bound to `uid` (`v2:` verified with AAD, or legacy `v1:`).
    pub fn decrypt_for_uid(&self, uid: &str, encrypted_str: &str) -> Result<String> {
        if let Some(payload) = encrypted_str.strip_prefix(KEY_VERSION_V2_PREFIX) {
            return self.decrypt_parts(payload, Some(uid.as_bytes()));
        }
        self.decrypt(encrypted_str)
    }

    /// Decrypt a `v1:<key-id>:<nonce>:<ciphertext>` value back to the plaintext.
    pub fn decrypt(&self, encrypted_str: &str) -> Result<String> {
        let payload = encrypted_str
            .strip_prefix(KEY_VERSION_PREFIX)
            .ok_or_else(|| {
                AppError::Verification(
                    "Malformed encrypted API key payload (missing 'v1:' version prefix)"
                        .to_string(),
                )
            })?;

        self.decrypt_parts(payload, None)
    }

    fn decrypt_parts(&self, payload: &str, aad: Option<&[u8]>) -> Result<String> {
        let parts: Vec<&str> = payload.split(':').collect();
        if parts.len() != 3 {
            return Err(AppError::Verification(
                "Malformed encrypted API key payload (expected '<key-id>:<nonce>:<ciphertext>')"
                    .to_string(),
            ));
        }

        // Fail with the real reason when the value belongs to another master key,
        // instead of letting it surface as an opaque AEAD failure.
        if !parts[0].eq_ignore_ascii_case(&self.key_id) {
            return Err(AppError::Verification(format!(
                "Encrypted with master key '{}' but the active master key is '{}'",
                parts[0], self.key_id
            )));
        }

        let nonce_bytes = hex::decode(parts[1]).map_err(|e| {
            AppError::Verification(format!("Invalid nonce hex in encrypted key: {e}"))
        })?;
        let ciphertext_bytes = hex::decode(parts[2]).map_err(|e| {
            AppError::Verification(format!("Invalid ciphertext hex in encrypted key: {e}"))
        })?;

        if nonce_bytes.len() != 12 {
            return Err(AppError::Verification(format!(
                "Invalid AES-GCM nonce length: expected 12, got {}",
                nonce_bytes.len()
            )));
        }

        let nonce = Nonce::from_slice(&nonce_bytes);
        let decrypted_bytes = match aad {
            Some(aad_bytes) => self.cipher.decrypt(
                nonce,
                Payload {
                    msg: ciphertext_bytes.as_slice(),
                    aad: aad_bytes,
                },
            ),
            None => self.cipher.decrypt(nonce, ciphertext_bytes.as_slice()),
        }
        .map_err(|e| AppError::Verification(format!("AES-GCM decryption failed: {e}")))?;

        String::from_utf8(decrypted_bytes)
            .map_err(|e| AppError::Verification(format!("Decrypted bytes not valid UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::keyring::InMemoryKeyStore;

    #[test]
    fn test_vault_roundtrip() {
        let test_key = [0x5au8; 32];
        let vault = ApiKeyVault::new(test_key).unwrap();
        let original_key = "test_secret_api_key_abc_123";

        let encrypted = vault.encrypt(original_key).unwrap();
        assert_ne!(encrypted, original_key);
        assert!(encrypted.starts_with("v1:"));
        assert!(
            encrypted.starts_with(&format!("v1:{}:", vault.key_id())),
            "ciphertext must name the master key that produced it"
        );

        let decrypted = vault.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, original_key);
    }

    #[test]
    fn test_vault_tamper_detection() {
        let test_key = [0x5au8; 32];
        let vault = ApiKeyVault::new(test_key).unwrap();
        let original_key = "test_secret_api_key_abc_123";
        let encrypted = vault.encrypt(original_key).unwrap();

        // Tamper with ciphertext
        let tampered = format!("{}00", encrypted);
        assert!(vault.decrypt(&tampered).is_err());
    }

    #[test]
    fn test_vault_rejects_missing_version_prefix() {
        let test_key = [0x5au8; 32];
        let vault = ApiKeyVault::new(test_key).unwrap();
        let original_key = "test_secret_api_key_abc_123";
        let encrypted = vault.encrypt(original_key).unwrap();

        // Strip v1: prefix
        let stripped = encrypted.strip_prefix("v1:").unwrap();
        let err = vault.decrypt(stripped).unwrap_err();
        assert!(err.to_string().contains("missing 'v1:' version prefix"));
    }

    #[test]
    fn test_vault_rejects_malformed_envelope() {
        let vault = ApiKeyVault::new([0x5au8; 32]).unwrap();

        assert!(vault.decrypt("v1:notenough").is_err());
        assert!(vault
            .decrypt(&format!("v1:{}:onlynonce", vault.key_id()))
            .is_err());
    }

    #[test]
    fn test_vault_wrong_key_fails() {
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let vault_a = ApiKeyVault::new(key_a).unwrap();
        let vault_b = ApiKeyVault::new(key_b).unwrap();

        let encrypted = vault_a.encrypt("super_secret").unwrap();
        let err = vault_b.decrypt(&encrypted).unwrap_err();

        // The failure must name the key mismatch rather than blaming the payload.
        let message = err.to_string();
        assert!(message.contains(vault_a.key_id()), "{message}");
        assert!(message.contains(vault_b.key_id()), "{message}");
    }

    #[test]
    fn test_vault_key_id_is_stable_and_distinguishing() {
        assert_eq!(
            ApiKeyVault::new([0x33u8; 32]).unwrap().key_id(),
            ApiKeyVault::new([0x33u8; 32]).unwrap().key_id()
        );
        assert_ne!(
            ApiKeyVault::new([0x33u8; 32]).unwrap().key_id(),
            ApiKeyVault::new([0x34u8; 32]).unwrap().key_id()
        );
        assert_eq!(
            ApiKeyVault::new([0x33u8; 32]).unwrap().key_id().len(),
            KEY_ID_HEX_LEN
        );
    }

    #[test]
    fn test_vault_from_in_memory_keystore() {
        let store = InMemoryKeyStore::new();
        let vault1 = ApiKeyVault::from_keystore(&store).unwrap();
        let encrypted = vault1.encrypt("vault_token").unwrap();

        let vault2 = ApiKeyVault::from_keystore(&store).unwrap();
        let decrypted = vault2.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, "vault_token");
    }

    #[test]
    fn test_vault_pin_pepper_and_verification() {
        let test_key = [0x77u8; 32];
        let vault = ApiKeyVault::new(test_key).unwrap();

        let hash = vault.hash_pin("1234").expect("hash pin");
        assert!(vault.verify_pin("1234", &hash));
        assert!(!vault.verify_pin("9999", &hash));

        // An unpeppered hash is not a supported format and must not verify.
        let unpeppered = bcrypt::hash("1234", bcrypt::DEFAULT_COST).unwrap();
        assert!(!vault.verify_pin("1234", &unpeppered));

        // The pepper is keyed: the same PIN hashes differently under another key.
        let other = ApiKeyVault::new([0x78u8; 32]).unwrap();
        assert!(!other.verify_pin("1234", &hash));
    }

    #[test]
    fn test_vault_signed_session_tokens() {
        let test_key = [0x88u8; 32];
        let vault = ApiKeyVault::new(test_key).unwrap();

        let profile_id = "prof-test-123";
        let session_uuid = uuid::Uuid::new_v4().to_string();

        let token = vault.sign_session_token(profile_id, &session_uuid);
        assert!(token.starts_with(&session_uuid));

        // Valid verification
        assert!(vault.verify_session_token(profile_id, &token));

        // Tampered profile_id
        assert!(!vault.verify_session_token("other-profile", &token));

        // Tampered token string
        assert!(!vault.verify_session_token(profile_id, &format!("{token}x")));

        // Different vault key fails
        let vault_wrong = ApiKeyVault::new([0x99u8; 32]).unwrap();
        assert!(!vault_wrong.verify_session_token(profile_id, &token));
    }
}
