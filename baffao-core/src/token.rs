//! Token types.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::secret::{serde_secret, ExposeSecret, SecretString};

/// A canonical (sorted, de-duplicated) set of OAuth scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScopeSet(BTreeSet<String>);

impl ScopeSet {
    /// Empty scope set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a space-delimited scope string (RFC 6749 §3.3).
    pub fn parse(scope: &str) -> Self {
        Self(scope.split(' ').filter(|s| !s.is_empty()).map(str::to_owned).collect())
    }

    /// Returns `true` when every scope token uses the RFC 6749 §3.3 character set.
    pub fn is_well_formed(&self) -> bool {
        self.0.iter().all(|s| s.bytes().all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b)))
    }

    /// Whether the set contains `scope`.
    pub fn contains(&self, scope: &str) -> bool {
        self.0.contains(scope)
    }

    /// Whether `self ⊆ other`.
    pub fn is_subset(&self, other: &ScopeSet) -> bool {
        self.0.is_subset(&other.0)
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the scopes in canonical order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// Adds a scope.
    pub fn insert(&mut self, scope: impl Into<String>) {
        self.0.insert(scope.into());
    }

    /// Union of both sets.
    pub fn union(&self, other: &ScopeSet) -> ScopeSet {
        ScopeSet(self.0.union(&other.0).cloned().collect())
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for s in &self.0 {
            if !first {
                f.write_str(" ")?;
            }
            f.write_str(s)?;
            first = false;
        }
        Ok(())
    }
}

impl<S: Into<String>> FromIterator<S> for ScopeSet {
    fn from_iter<I: IntoIterator<Item = S>>(iter: I) -> Self {
        Self(iter.into_iter().map(Into::into).filter(|s: &String| !s.is_empty()).collect())
    }
}

/// Cache key of an access token: its exact scope set and resource indicator.
///
/// Tokens are only ever reused for an identical key, so a request can never receive a
/// token with broader scope or audience than it asked for (RFC 10017 §6.2.2.3).
pub fn token_cache_key(scope: &ScopeSet, resource: Option<&str>) -> String {
    format!("{}|{}", scope, resource.unwrap_or(""))
}

/// An OAuth 2.0 access token and its metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessToken {
    /// Token value.
    #[serde(with = "serde_secret")]
    pub value: SecretString,
    /// Token type (`Bearer`, or a sender-constrained type added by extensions).
    pub token_type: String,
    /// Issue time (as seen by the backend).
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    /// Expiry time.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Granted scope (requested scope when the response omitted `scope`).
    pub scope: ScopeSet,
    /// RFC 8707 resource indicator the token was requested for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

impl AccessToken {
    /// Whether the token is expired, or will be within `skew`.
    pub fn expires_within(&self, skew: Duration) -> bool {
        self.expires_at - skew <= OffsetDateTime::now_utc()
    }

    /// Whether the token should be refreshed: expired, or within `skew` of expiry. The skew
    /// is capped at half the token lifetime so that short-lived tokens are still used.
    pub fn needs_refresh(&self, skew: Duration) -> bool {
        let half_life = (self.expires_at - self.issued_at) / 2;
        self.expires_within(skew.min(half_life).max(Duration::ZERO))
    }

    /// Whole seconds until expiry (0 if expired).
    pub fn expires_in_secs(&self) -> i64 {
        (self.expires_at - OffsetDateTime::now_utc()).whole_seconds().max(0)
    }

    /// Cache key of this token.
    pub fn cache_key(&self) -> String {
        token_cache_key(&self.scope, self.resource.as_deref())
    }

    /// Token value.
    pub fn secret(&self) -> &str {
        self.value.expose_secret()
    }
}

/// An OAuth 2.0 refresh token.
#[derive(Clone, Serialize, Deserialize)]
pub struct RefreshToken {
    /// Token value.
    #[serde(with = "serde_secret")]
    pub value: SecretString,
    /// Absolute expiry when known (`refresh_expires_in` or configured maximum lifetime).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshToken").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parsing_is_canonical() {
        let a = ScopeSet::parse("b a  a c");
        assert_eq!(a.to_string(), "a b c");
        assert_eq!(a, ScopeSet::parse("c b a"));
        assert!(ScopeSet::parse("a").is_subset(&a));
        assert!(!a.is_subset(&ScopeSet::parse("a b")));
    }

    #[test]
    fn scope_charset() {
        assert!(ScopeSet::parse("read:orders https://x/y").is_well_formed());
        assert!(!ScopeSet::parse("bad\"scope").is_well_formed());
        assert!(!ScopeSet::parse("bad\\scope").is_well_formed());
    }

    #[test]
    fn cache_key_distinguishes_scope_and_resource() {
        let s = ScopeSet::parse("a b");
        assert_ne!(token_cache_key(&s, None), token_cache_key(&ScopeSet::parse("a"), None));
        assert_ne!(token_cache_key(&s, None), token_cache_key(&s, Some("https://rs")));
    }

    #[test]
    fn refresh_skew_is_capped_by_lifetime() {
        let now = OffsetDateTime::now_utc();
        let t = AccessToken {
            value: SecretString::from("x"),
            token_type: "Bearer".into(),
            issued_at: now,
            expires_at: now + Duration::seconds(10),
            scope: ScopeSet::new(),
            resource: None,
        };
        assert!(!t.needs_refresh(Duration::seconds(30)));
        assert!(t.expires_within(Duration::seconds(30)));
        let expired =
            AccessToken { expires_at: now - Duration::seconds(1), issued_at: now - Duration::seconds(5), ..t };
        assert!(expired.needs_refresh(Duration::seconds(30)));
    }

    #[test]
    fn debug_redacts_token() {
        let t = AccessToken {
            value: SecretString::from("super-secret"),
            token_type: "Bearer".into(),
            issued_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc(),
            scope: ScopeSet::new(),
            resource: None,
        };
        assert!(!format!("{t:?}").contains("super-secret"));
        let r = RefreshToken { value: SecretString::from("rt-secret"), expires_at: None };
        assert!(!format!("{r:?}").contains("rt-secret"));
    }
}
