//! User identity passed to an upstream application in session-only mode (RFC 10017 §7.1):
//! identity headers and short-lived signed identity JWTs.
//!
//! * Identity headers carry `sub` and allow-listed claims, as `<prefix><claim>` headers.
//!   Values are UTF-8, percent-encoded (RFC 3986) for `%`, `,`, spaces, control and
//!   non-ASCII characters; arrays are comma-separated; objects and numbers are JSON.
//! * The identity JWT is signed with Ed25519 (`EdDSA`) by an [`IdentitySigner`], whose public
//!   keys are published as a JWK Set so that upstreams can verify it.

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::crypto::{b64url_encode, fill_random, random_token, sha256};
use crate::error::{Error, Result};

/// PKCS#8 v1 prefix of an Ed25519 private key (RFC 8410), followed by the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// Maximum lifetime of an identity JWT.
pub const MAX_IDENTITY_JWT_LIFETIME_SECS: u64 = 60;

/// Whether `name` can be used as an identity header claim (`[A-Za-z0-9_-]+`).
pub fn is_header_claim_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Header name of a claim: `<prefix><claim>`, lowercase, `_` replaced by `-`.
pub fn claim_header_name(prefix: &str, claim: &str) -> String {
    format!("{prefix}{}", claim.to_ascii_lowercase().replace('_', "-"))
}

fn percent_encode(s: &str, out: &mut String) {
    for b in s.bytes() {
        if (0x21..=0x7e).contains(&b) && b != b'%' && b != b',' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// Encodes a claim value as a header value (see the module documentation).
pub fn encode_claim_value(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::String(s) => percent_encode(s, &mut out),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match item {
                    Value::String(s) => percent_encode(s, &mut out),
                    other => percent_encode(&other.to_string(), &mut out),
                }
            }
        }
        other => percent_encode(&other.to_string(), &mut out),
    }
    out
}

struct SigningKey {
    kid: String,
    encoding: EncodingKey,
    x: String,
}

/// Signs identity JWTs with Ed25519 keys. The first key signs; every key is published.
pub struct IdentitySigner {
    keys: Vec<SigningKey>,
}

impl std::fmt::Debug for IdentitySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySigner").field("kids", &self.keys.iter().map(|k| &k.kid).collect::<Vec<_>>()).finish()
    }
}

fn key_from_seed(seed: &[u8; 32]) -> SigningKey {
    let public = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
    let mut der = zeroize::Zeroizing::new(ED25519_PKCS8_PREFIX.to_vec());
    der.extend_from_slice(seed);
    SigningKey {
        kid: b64url_encode(&sha256(&public)[..12]),
        encoding: EncodingKey::from_ed_der(&der),
        x: b64url_encode(&public),
    }
}

impl IdentitySigner {
    /// Parses one or more PEM `PRIVATE KEY` blocks holding Ed25519 keys (PKCS#8, as written by
    /// `openssl genpkey -algorithm ed25519`). The first key signs; the others are only
    /// published (rotation).
    pub fn from_pem(pem: &str) -> Result<Self> {
        use base64::Engine;
        let bad = || Error::Config("identity signing keys must be Ed25519 PKCS#8 PEM private keys".into());
        let mut keys = Vec::new();
        let mut rest = pem;
        while let Some(start) = rest.find("-----BEGIN PRIVATE KEY-----") {
            let body_start = start + "-----BEGIN PRIVATE KEY-----".len();
            let end = rest[body_start..].find("-----END PRIVATE KEY-----").ok_or_else(bad)? + body_start;
            let b64: String = rest[body_start..end].chars().filter(|c| !c.is_whitespace()).collect();
            let der = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| bad())?,
            );
            if der.len() != 48 || der[..16] != ED25519_PKCS8_PREFIX {
                return Err(bad());
            }
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&der[16..]);
            keys.push(key_from_seed(&seed));
            rest = &rest[end + "-----END PRIVATE KEY-----".len()..];
        }
        if keys.is_empty() || !rest.trim().is_empty() && rest.contains("-----BEGIN") {
            return Err(bad());
        }
        Ok(Self { keys })
    }

    /// A random key that lives as long as the process (single-instance deployments; the
    /// key changes on restart).
    pub fn ephemeral() -> Self {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        fill_random(&mut seed[..]);
        Self { keys: vec![key_from_seed(&seed)] }
    }

    /// Key identifier of the signing key.
    pub fn kid(&self) -> &str {
        &self.keys[0].kid
    }

    /// JWK Set of the public keys.
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|k| json!({"kty": "OKP", "crv": "Ed25519", "x": k.x, "kid": k.kid, "use": "sig", "alg": "EdDSA"}))
            .collect();
        json!({ "keys": keys })
    }

    /// Signs an identity JWT: `iss`, `aud`, `sub`, `iat`, `exp` (`iat + lifetime`, at most
    /// [`MAX_IDENTITY_JWT_LIFETIME_SECS`]), `jti` and `claims`. Registered claims in
    /// `claims` are ignored.
    pub fn sign(
        &self,
        issuer: &str,
        audience: &str,
        subject: &str,
        lifetime_secs: u64,
        claims: &Map<String, Value>,
    ) -> Result<String> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let lifetime = lifetime_secs.clamp(1, MAX_IDENTITY_JWT_LIFETIME_SECS) as i64;
        let mut body: Map<String, Value> = claims
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "iss" | "aud" | "sub" | "iat" | "nbf" | "exp" | "jti"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        body.insert("iss".into(), issuer.into());
        body.insert("aud".into(), audience.into());
        body.insert("sub".into(), subject.into());
        body.insert("iat".into(), now.into());
        body.insert("exp".into(), (now + lifetime).into());
        body.insert("jti".into(), random_token(16).into());
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("JWT".into());
        header.kid = Some(self.kid().to_owned());
        encode(&header, &body, &self.keys[0].encoding).map_err(|e| Error::Crypto(format!("identity JWT: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{decode, DecodingKey, Validation};

    use super::*;

    const PEM: &str = include_str!("../tests/fixtures/ed25519.pem");

    #[test]
    fn header_values() {
        assert_eq!(claim_header_name("x-baffao-", "preferred_username"), "x-baffao-preferred-username");
        assert_eq!(encode_claim_value(&json!("alice@example.com")), "alice@example.com");
        assert_eq!(encode_claim_value(&json!("Zoë 100%")), "Zo%C3%AB%20100%25");
        assert_eq!(encode_claim_value(&json!("a\r\nX-Evil: 1")), "a%0D%0AX-Evil:%201");
        assert_eq!(encode_claim_value(&json!(["admin", "a,b"])), "admin,a%2Cb");
        assert_eq!(encode_claim_value(&json!(true)), "true");
        assert_eq!(encode_claim_value(&json!(42)), "42");
        assert!(http::HeaderValue::from_str(&encode_claim_value(&json!({"k": "v\u{0}"}))).is_ok());
        assert!(
            is_header_claim_name("email_verified")
                && !is_header_claim_name("https://x/roles")
                && !is_header_claim_name("")
        );
    }

    #[test]
    fn signs_verifiable_short_lived_tokens() {
        let signer = IdentitySigner::from_pem(PEM).unwrap();
        let jwks: JwkSet = serde_json::from_value(signer.jwks()).unwrap();
        let jwk = jwks.find(signer.kid()).unwrap();
        let mut claims = Map::new();
        claims.insert("email".into(), "a@example.com".into());
        claims.insert("exp".into(), 9_999_999_999i64.into());
        let token = signer.sign("https://app.example", "https://upstream.example", "user-1", 600, &claims).unwrap();
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_audience(&["https://upstream.example"]);
        validation.set_issuer(&["https://app.example"]);
        let data = decode::<Map<String, Value>>(&token, &DecodingKey::from_jwk(jwk).unwrap(), &validation).unwrap();
        let c = data.claims;
        assert_eq!(c["sub"], "user-1");
        assert_eq!(c["email"], "a@example.com");
        assert_eq!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap(), 60, "lifetime capped at 60 s");
        assert_eq!(data.header.kid.as_deref(), Some(signer.kid()));
        // The ephemeral key and the fixture key differ.
        assert_ne!(IdentitySigner::ephemeral().kid(), signer.kid());
    }

    #[test]
    fn rejects_other_keys() {
        assert!(IdentitySigner::from_pem("").is_err());
        assert!(IdentitySigner::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----").is_err());
        let two = format!("{PEM}\n{}", include_str!("../tests/fixtures/ed25519-other.pem"));
        let signer = IdentitySigner::from_pem(&two).unwrap();
        assert_eq!(signer.jwks()["keys"].as_array().unwrap().len(), 2);
    }
}
