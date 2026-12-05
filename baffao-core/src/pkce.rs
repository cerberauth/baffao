//! Proof Key for Code Exchange (RFC 7636).
//!
//! Only the `S256` method is supported: RFC 9700 §2.1.1 forbids `plain` whenever `S256`
//! can be used.

use crate::crypto::{b64url_encode, random_token, sha256};
use crate::secret::{ExposeSecret, SecretString};

/// The only supported code challenge method.
pub const CODE_CHALLENGE_METHOD: &str = "S256";

/// A PKCE verifier and its S256 challenge.
#[derive(Debug)]
pub struct Pkce {
    verifier: SecretString,
    challenge: String,
}

impl Pkce {
    /// Generates a new verifier (256 bits of entropy, 43 characters) and its challenge.
    pub fn generate() -> Self {
        let verifier = random_token(32);
        let challenge = s256_challenge(&verifier);
        Self { verifier: SecretString::from(verifier), challenge }
    }

    /// The verifier, sent to the token endpoint only.
    pub fn verifier(&self) -> &SecretString {
        &self.verifier
    }

    /// The challenge, sent in the authorization request.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Consumes the value and returns the verifier.
    pub fn into_verifier(self) -> SecretString {
        self.verifier
    }
}

/// Computes `BASE64URL(SHA256(ASCII(verifier)))`.
pub fn s256_challenge(verifier: &str) -> String {
    b64url_encode(&sha256(verifier.as_bytes()))
}

/// Checks the verifier syntax of RFC 7636 §4.1 (43–128 unreserved characters).
pub fn is_valid_verifier(verifier: &SecretString) -> bool {
    let v = verifier.expose_secret();
    (43..=128).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

#[cfg(test)]
mod tests;
