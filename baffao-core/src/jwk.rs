//! JWK Set retrieval and caching for signature verification.
//!
//! Keys are selected by `kid` and must be compatible with the (allow-listed,
//! asymmetric) algorithm of the token. An unknown `kid` triggers a refetch of the JWK
//! Set (key rotation), at most once per `min_refresh_interval`.

use std::sync::{Arc, RwLock};

use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::error::{Error, Result};
use crate::http_client::HttpClient;

/// Asymmetric JWS algorithms accepted for ID Tokens and logout tokens. Symmetric
/// (`HS*`) algorithms and `none` are never accepted.
pub const ASYMMETRIC_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Parses an algorithm name, accepting only asymmetric algorithms.
pub fn parse_asymmetric_algorithm(name: &str) -> Option<Algorithm> {
    let alg: Algorithm = name.parse().ok()?;
    ASYMMETRIC_ALGORITHMS.contains(&alg).then_some(alg)
}

/// Computes the allowed algorithms: configured ∩ advertised (∩ asymmetric).
///
/// An empty `configured` list means "all asymmetric algorithms"; a missing advertised
/// list means "no restriction from the AS" (OIDC defaults to RS256 but many AS omit it).
pub fn allowed_algorithms(configured: &[String], advertised: Option<&[String]>) -> Result<Vec<Algorithm>> {
    let mut algs: Vec<Algorithm> = if configured.is_empty() {
        ASYMMETRIC_ALGORITHMS.to_vec()
    } else {
        configured
            .iter()
            .map(|a| {
                parse_asymmetric_algorithm(a)
                    .ok_or_else(|| Error::Config(format!("algorithm {a:?} is not an allowed asymmetric algorithm")))
            })
            .collect::<Result<_>>()?
    };
    if let Some(adv) = advertised {
        algs.retain(|a| adv.iter().any(|s| parse_asymmetric_algorithm(s) == Some(*a)));
    }
    if algs.is_empty() {
        return Err(Error::Config(
            "no usable ID Token signing algorithm: intersection of configured and advertised \
             asymmetric algorithms is empty"
                .into(),
        ));
    }
    Ok(algs)
}

fn key_matches_alg(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(use_) = &jwk.common.public_key_use {
        if *use_ != PublicKeyUse::Signature {
            return false;
        }
    }
    if let Some(key_alg) = &jwk.common.key_algorithm {
        if serde_json::to_value(key_alg).ok() != serde_json::to_value(alg).ok() {
            return false;
        }
    }
    match (&jwk.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES256) => p.curve == EllipticCurve::P256,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES384) => p.curve == EllipticCurve::P384,
        (AlgorithmParameters::OctetKeyPair(p), Algorithm::EdDSA) => p.curve == EllipticCurve::Ed25519,
        _ => false,
    }
}

struct Cached {
    set: JwkSet,
    fetched_at: OffsetDateTime,
}

/// Cached JWK Set of the authorization server.
pub struct JwksCache {
    http: Arc<dyn HttpClient>,
    jwks_uri: Url,
    min_refresh_interval: Duration,
    cached: RwLock<Option<Cached>>,
}

impl std::fmt::Debug for JwksCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwksCache").field("jwks_uri", &self.jwks_uri.as_str()).finish_non_exhaustive()
    }
}

impl JwksCache {
    /// Creates an empty cache.
    pub fn new(http: Arc<dyn HttpClient>, jwks_uri: Url) -> Self {
        Self { http, jwks_uri, min_refresh_interval: Duration::seconds(60), cached: RwLock::new(None) }
    }

    /// Creates a cache pre-filled with `set` (tests, static keys).
    pub fn with_keys(http: Arc<dyn HttpClient>, jwks_uri: Url, set: JwkSet) -> Self {
        let cache = Self::new(http, jwks_uri);
        *cache.cached.write().expect("lock") = Some(Cached { set, fetched_at: OffsetDateTime::now_utc() });
        cache
    }

    /// Sets the minimum interval between two fetches triggered by unknown key ids.
    pub fn min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    fn lookup(&self, kid: Option<&str>, alg: Algorithm) -> Option<Result<DecodingKey>> {
        let guard = self.cached.read().expect("lock");
        let cached = guard.as_ref()?;
        let candidates: Vec<&Jwk> = cached
            .set
            .keys
            .iter()
            .filter(|k| match kid {
                Some(kid) => k.common.key_id.as_deref() == Some(kid),
                None => true,
            })
            .filter(|k| key_matches_alg(k, alg))
            .collect();
        match candidates.as_slice() {
            [jwk] => Some(DecodingKey::from_jwk(jwk).map_err(|e| Error::InvalidIdToken(format!("unusable JWK: {e}")))),
            [] => None,
            // Without `kid`, refuse to guess between several candidate keys.
            _ => Some(Err(Error::InvalidIdToken("ambiguous signing key (no kid)".into()))),
        }
    }

    fn can_refresh(&self) -> bool {
        match &*self.cached.read().expect("lock") {
            None => true,
            Some(c) => OffsetDateTime::now_utc() - c.fetched_at >= self.min_refresh_interval,
        }
    }

    /// Fetches the JWK Set now.
    pub async fn refresh(&self) -> Result<()> {
        let request = http::Request::get(self.jwks_uri.as_str())
            .header(http::header::ACCEPT, "application/json, application/jwk-set+json")
            .body(Vec::new())
            .map_err(|e| Error::Http(e.to_string()))?;
        let response = self.http.execute(request).await?;
        if !response.status().is_success() {
            return Err(Error::Http(format!("JWKS endpoint returned {}", response.status())));
        }
        // Unknown key types are skipped rather than failing the whole set.
        let raw: serde_json::Value = serde_json::from_slice(response.body())?;
        let keys = raw
            .get("keys")
            .and_then(|k| k.as_array())
            .ok_or_else(|| Error::InvalidIdToken("JWKS document has no keys".into()))?
            .iter()
            .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
            .collect();
        *self.cached.write().expect("lock") =
            Some(Cached { set: JwkSet { keys }, fetched_at: OffsetDateTime::now_utc() });
        Ok(())
    }

    /// Returns the decoding key for `kid` / `alg`, refetching the set on cache miss
    /// (rate-limited).
    pub async fn key(&self, kid: Option<&str>, alg: Algorithm) -> Result<DecodingKey> {
        if let Some(found) = self.lookup(kid, alg) {
            return found;
        }
        if self.can_refresh() {
            self.refresh().await?;
            if let Some(found) = self.lookup(kid, alg) {
                return found;
            }
        }
        Err(Error::InvalidIdToken("no matching signing key".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_algorithms_are_refused() {
        assert!(parse_asymmetric_algorithm("HS256").is_none());
        assert!(parse_asymmetric_algorithm("none").is_none());
        assert_eq!(parse_asymmetric_algorithm("ES256"), Some(Algorithm::ES256));
        assert!(allowed_algorithms(&["HS256".into()], None).is_err());
    }

    #[test]
    fn intersection_with_metadata() {
        let algs = allowed_algorithms(&[], Some(&["RS256".into(), "HS256".into()])).unwrap();
        assert_eq!(algs, vec![Algorithm::RS256]);
        assert!(allowed_algorithms(&["ES256".into()], Some(&["RS256".into()])).is_err());
    }
}
