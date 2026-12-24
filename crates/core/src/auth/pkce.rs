//! RFC 7636 Proof Key for Code Exchange (PKCE) + CSRF `state` generation.
//!
//! Native/desktop OAuth must never use a client secret, so we use PKCE (S256):
//! the core keeps the `code_verifier` locally and only ever sends its SHA-256
//! `code_challenge` to Supabase. Even if the authorization code is intercepted,
//! it is useless without the verifier, which never leaves this process.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{AppError, Result};

/// Base64url (no padding) encoding, per RFC 7636 §A.
pub fn base64url_nopad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A PKCE verifier/challenge pair using the S256 method.
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    /// Secret, kept only inside the core for the lifetime of one auth attempt.
    pub code_verifier: String,
    /// SHA-256(code_verifier), base64url — this is what travels to Supabase.
    pub code_challenge: String,
}

impl PkceChallenge {
    /// Generate a fresh 256-bit verifier and derive its S256 challenge.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self::from_verifier(base64url_nopad(&bytes))
    }

    /// Deterministically derive the S256 challenge for an existing verifier.
    pub fn from_verifier(code_verifier: String) -> Self {
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = base64url_nopad(&digest);
        Self {
            code_verifier,
            code_challenge,
        }
    }

    /// Validate a verifier against the RFC 7636 §4.1 length and charset rules.
    pub fn validate_verifier(verifier: &str) -> Result<()> {
        let len = verifier.len();
        if !(43..=128).contains(&len) {
            return Err(AppError::Validation(format!(
                "PKCE code_verifier must be 43-128 characters (got {len})"
            )));
        }
        let charset_ok = verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'));
        if !charset_ok {
            return Err(AppError::Validation(
                "PKCE code_verifier contains characters outside the allowed set".to_string(),
            ));
        }
        Ok(())
    }
}

/// Generate an opaque, unguessable CSRF `state` value.
pub fn generate_state() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64url_nopad(&bytes)
}

/// Constant-time comparison of two `state` values.
pub fn state_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_appendix_b_vector() {
        // The official S256 example from RFC 7636 Appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let pair = PkceChallenge::from_verifier(verifier.to_string());
        assert_eq!(pair.code_challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn generated_pair_is_valid_and_deterministic() {
        let pair = PkceChallenge::generate();
        PkceChallenge::validate_verifier(&pair.code_verifier).unwrap();
        assert_eq!(pair.code_verifier.len(), 43);
        assert_eq!(
            PkceChallenge::from_verifier(pair.code_verifier.clone()).code_challenge,
            pair.code_challenge
        );
    }

    #[test]
    fn rejects_out_of_range_or_illegal_verifiers() {
        assert!(PkceChallenge::validate_verifier("tooshort").is_err());
        assert!(PkceChallenge::validate_verifier(&"a".repeat(129)).is_err());
        assert!(PkceChallenge::validate_verifier(&format!("{}!", "a".repeat(42))).is_err());
    }

    #[test]
    fn state_is_unique_and_constant_time_comparable() {
        let a = generate_state();
        let b = generate_state();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert!(state_eq(&a, &a));
        assert!(!state_eq(&a, &b));
    }
}
