//! OpenID Connect ID Token and back-channel logout token validation.

use std::sync::Arc;

use jsonwebtoken::{decode, decode_header, Algorithm, Validation};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::crypto::{b64url_encode, constant_time_eq};
use crate::error::{Error, Result};
use crate::jwk::JwksCache;

/// Back-channel logout event identifier.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Validated ID Token claims.
#[derive(Debug, Clone)]
pub struct IdTokenClaims {
    /// Subject.
    pub sub: String,
    /// OP session identifier (`sid`), if present.
    pub sid: Option<String>,
    /// All claims.
    pub claims: Map<String, Value>,
}

/// Expectations for a specific ID Token.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdTokenCheck<'a> {
    /// Nonce sent in the authorization request (required for the code flow response).
    pub nonce: Option<&'a str>,
    /// Access token issued with the ID Token, to verify `at_hash` when present.
    pub access_token: Option<&'a str>,
    /// Authorization code, to verify `c_hash` when present.
    pub code: Option<&'a str>,
    /// Expected subject (refresh: must equal the original `sub`).
    pub subject: Option<&'a str>,
}

/// Validated logout token claims.
#[derive(Debug, Clone)]
pub struct LogoutTokenClaims {
    /// Subject, if present.
    pub sub: Option<String>,
    /// OP session id, if present.
    pub sid: Option<String>,
    /// Token identifier (replay detection).
    pub jti: String,
    /// Issued-at.
    pub iat: i64,
}

/// Validates ID Tokens issued to this client.
pub struct IdTokenValidator {
    issuer: String,
    client_id: String,
    algorithms: Vec<Algorithm>,
    jwks: Arc<JwksCache>,
    leeway_secs: u64,
}

impl std::fmt::Debug for IdTokenValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdTokenValidator")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

impl IdTokenValidator {
    /// Creates a validator. `algorithms` must only contain asymmetric algorithms
    /// (see [`crate::jwk::allowed_algorithms`]).
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        algorithms: Vec<Algorithm>,
        jwks: Arc<JwksCache>,
    ) -> Result<Self> {
        if algorithms.is_empty() || algorithms.iter().any(|a| !crate::jwk::ASYMMETRIC_ALGORITHMS.contains(a)) {
            return Err(Error::Config("ID Token algorithms must be a non-empty set of asymmetric algorithms".into()));
        }
        Ok(Self { issuer: issuer.into(), client_id: client_id.into(), algorithms, jwks, leeway_secs: 60 })
    }

    /// Clock skew tolerance in seconds (default 60).
    pub fn leeway(mut self, secs: u64) -> Self {
        self.leeway_secs = secs;
        self
    }

    async fn verify(&self, token: &str, required: &[&str]) -> Result<(Algorithm, Map<String, Value>)> {
        let header = decode_header(token).map_err(|e| Error::InvalidIdToken(format!("malformed JWT: {e}")))?;
        if !self.algorithms.contains(&header.alg) {
            return Err(Error::InvalidIdToken(format!("algorithm {:?} not allowed", header.alg)));
        }
        let key = self.jwks.key(header.kid.as_deref(), header.alg).await?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = self.leeway_secs;
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.client_id]);
        validation.set_required_spec_claims(required);
        validation.validate_nbf = true;
        let data =
            decode::<Map<String, Value>>(token, &key, &validation).map_err(|e| Error::InvalidIdToken(e.to_string()))?;
        let claims = data.claims;
        // `iat` must not be in the future.
        let iat =
            claims.get("iat").and_then(Value::as_i64).ok_or_else(|| Error::InvalidIdToken("missing iat".into()))?;
        if iat > time::OffsetDateTime::now_utc().unix_timestamp() + self.leeway_secs as i64 {
            return Err(Error::InvalidIdToken("iat is in the future".into()));
        }
        // OIDC Core §3.1.3.7 (4)-(5): multiple audiences require azp; azp must be us.
        let multi_aud = matches!(claims.get("aud"), Some(Value::Array(a)) if a.len() > 1);
        match claims.get("azp").and_then(Value::as_str) {
            Some(azp) if azp != self.client_id => return Err(Error::InvalidIdToken("azp mismatch".into())),
            None if multi_aud => return Err(Error::InvalidIdToken("azp required with multiple audiences".into())),
            _ => {}
        }
        Ok((header.alg, claims))
    }

    /// Validates an ID Token: signature (JWKS, allow-listed asymmetric algorithms),
    /// `iss`, `aud`, `azp`, `exp`, `iat`, `nonce`, and `at_hash` / `c_hash` when present.
    pub async fn validate(&self, token: &str, check: IdTokenCheck<'_>) -> Result<IdTokenClaims> {
        let (alg, claims) = self.verify(token, &["exp", "iat", "iss", "aud", "sub"]).await?;
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidIdToken("missing sub".into()))?
            .to_owned();
        if let Some(expected) = check.subject {
            if sub != expected {
                return Err(Error::InvalidIdToken("sub changed".into()));
            }
        }
        if let Some(expected) = check.nonce {
            let nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
            if !constant_time_eq(nonce.as_bytes(), expected.as_bytes()) {
                return Err(Error::InvalidIdToken("nonce mismatch".into()));
            }
        }
        if let (Some(at), Some(at_hash)) = (check.access_token, claims.get("at_hash").and_then(Value::as_str)) {
            if !constant_time_eq(half_hash(alg, at.as_bytes()).as_bytes(), at_hash.as_bytes()) {
                return Err(Error::InvalidIdToken("at_hash mismatch".into()));
            }
        }
        if let (Some(code), Some(c_hash)) = (check.code, claims.get("c_hash").and_then(Value::as_str)) {
            if !constant_time_eq(half_hash(alg, code.as_bytes()).as_bytes(), c_hash.as_bytes()) {
                return Err(Error::InvalidIdToken("c_hash mismatch".into()));
            }
        }
        let sid = claims.get("sid").and_then(Value::as_str).map(str::to_owned);
        Ok(IdTokenClaims { sub, sid, claims })
    }

    /// Validates an OIDC Back-Channel Logout token (§2.6). Replay detection of `jti` is
    /// the caller's responsibility.
    pub async fn validate_logout_token(&self, token: &str) -> Result<LogoutTokenClaims> {
        let (_, claims) = self.verify(token, &["exp", "iat", "iss", "aud"]).await?;
        let has_event = claims
            .get("events")
            .and_then(Value::as_object)
            .is_some_and(|e| e.get(BACKCHANNEL_LOGOUT_EVENT).is_some_and(Value::is_object));
        if !has_event {
            return Err(Error::InvalidIdToken("missing back-channel logout event".into()));
        }
        if claims.contains_key("nonce") {
            return Err(Error::InvalidIdToken("logout token must not contain nonce".into()));
        }
        let sub = claims.get("sub").and_then(Value::as_str).map(str::to_owned);
        let sid = claims.get("sid").and_then(Value::as_str).map(str::to_owned);
        if sub.is_none() && sid.is_none() {
            return Err(Error::InvalidIdToken("logout token needs sub or sid".into()));
        }
        let jti = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidIdToken("missing jti".into()))?
            .to_owned();
        let iat = claims.get("iat").and_then(Value::as_i64).unwrap_or_default();
        Ok(LogoutTokenClaims { sub, sid, jti, iat })
    }
}

/// Left-most half of the hash of `data`, base64url encoded, using the hash function of
/// the JWS algorithm (OIDC Core §3.1.3.6 / §3.3.2.11).
pub fn half_hash(alg: Algorithm, data: &[u8]) -> String {
    let digest: Vec<u8> = match alg {
        Algorithm::RS384 | Algorithm::PS384 | Algorithm::ES384 => Sha384::digest(data).to_vec(),
        Algorithm::RS512 | Algorithm::PS512 | Algorithm::EdDSA => Sha512::digest(data).to_vec(),
        _ => Sha256::digest(data).to_vec(),
    };
    b64url_encode(&digest[..digest.len() / 2])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_hash_vector() {
        // Left half of SHA-256, computed independently (python hashlib).
        assert_eq!(
            half_hash(Algorithm::RS256, b"jHkWEdUXMU1BwAsC4vtUsZwnNXRrK0iqMUW0mhyMIUw"),
            "UaP7nXoG082auy7ziyNOPg"
        );
        assert_eq!(half_hash(Algorithm::ES384, b"x").len(), 32);
        assert_eq!(half_hash(Algorithm::EdDSA, b"x").len(), 43);
    }
}
