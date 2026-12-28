//! CSRF defense (RFC 10017 §6.1.3.3 and §6.2.3.3).
//!
//! Default ([`CsrfMode::Header`]): every protected request — whatever its method — must
//! carry a static custom header (e.g. `X-Baffao-CSRF: 1`). Browsers cannot attach a
//! custom header to a cross-origin request without a CORS preflight, and the backend only
//! approves preflights from explicitly configured origins (§6.1.3.3.2). In addition,
//! requests with `Sec-Fetch-Site: cross-site` and state-changing requests with a foreign
//! `Origin` are rejected.
//!
//! Alternative ([`CsrfMode::Token`]): the header carries a session-bound token
//! (HMAC of the session identifier) obtained from the session endpoint, reusable for the
//! whole session lifetime and compared in constant time.
//!
//! Alternative ([`CsrfMode::DoubleSubmit`]): signed double-submit cookie. A session-bound
//! signed token is set in a cookie readable by JavaScript, and the header must repeat it.

use http::{HeaderMap, HeaderName, Method};
use serde::Deserialize;

use crate::crypto::{b64url_encode, constant_time_eq, hmac_sha256, random_token};

/// CSRF mechanism.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsrfMode {
    /// Static custom header (recommended).
    #[default]
    Header,
    /// Session-bound token in the custom header.
    Token,
    /// Signed double-submit cookie: the custom header repeats the session-bound signed token
    /// set in a cookie.
    DoubleSubmit,
}

/// Reason a request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfViolation {
    /// Custom header missing.
    MissingHeader,
    /// Custom header present with a wrong value / token.
    InvalidHeader,
    /// `Sec-Fetch-Site: cross-site`.
    CrossSite,
    /// `Origin` not allowed.
    OriginMismatch,
    /// Double-submit cookie missing, or not signed for the session.
    InvalidCookie,
}

impl std::fmt::Display for CsrfViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CsrfViolation::MissingHeader => "missing CSRF header",
            CsrfViolation::InvalidHeader => "invalid CSRF header",
            CsrfViolation::CrossSite => "cross-site request",
            CsrfViolation::OriginMismatch => "origin not allowed",
            CsrfViolation::InvalidCookie => "missing or invalid CSRF cookie",
        })
    }
}

/// CSRF policy.
#[derive(Debug, Clone)]
pub struct CsrfPolicy {
    /// Custom header name.
    pub header_name: HeaderName,
    /// Expected static value ([`CsrfMode::Header`]).
    pub header_value: String,
    /// Mechanism.
    pub mode: CsrfMode,
    /// Reject `Sec-Fetch-Site: cross-site`.
    pub reject_cross_site: bool,
    /// Reject state-changing requests whose `Origin` is not allowed.
    pub check_origin: bool,
    /// Allowed origins (`scheme://host[:port]`): the backend origin and CORS origins.
    pub allowed_origins: Vec<String>,
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

impl CsrfPolicy {
    /// CSRF check for requests proxied to a session-mode upstream application, where
    /// navigations and HTML form posts cannot carry a custom header: state-changing
    /// requests are rejected when `Sec-Fetch-Site` is `cross-site` or `same-site`, or when
    /// `Origin` is not allowed. Safe methods pass (the session cookie is `SameSite`).
    pub fn check_unsafe_request(&self, method: &Method, headers: &HeaderMap) -> Result<(), CsrfViolation> {
        if is_safe(method) {
            return Ok(());
        }
        if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if site.eq_ignore_ascii_case("cross-site") || site.eq_ignore_ascii_case("same-site") {
                return Err(CsrfViolation::CrossSite);
            }
        }
        if let Some(origin) = headers.get(http::header::ORIGIN) {
            let origin = origin.to_str().unwrap_or("null");
            if !self.allowed_origins.iter().any(|o| o.eq_ignore_ascii_case(origin)) {
                return Err(CsrfViolation::OriginMismatch);
            }
        }
        Ok(())
    }

    /// Checks a request.
    ///
    /// `expected_token` is the session-bound token in [`CsrfMode::Token`] when the request
    /// has a session and the endpoint requires the token; otherwise only the presence of
    /// the header is checked in that mode. In [`CsrfMode::DoubleSubmit`], requests with a
    /// session go through [`CsrfPolicy::check_double_submit`] instead.
    pub fn check(
        &self,
        method: &Method,
        headers: &HeaderMap,
        expected_token: Option<&str>,
    ) -> Result<(), CsrfViolation> {
        if self.reject_cross_site {
            if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
                if site.eq_ignore_ascii_case("cross-site") {
                    return Err(CsrfViolation::CrossSite);
                }
            }
        }
        if self.check_origin && !is_safe(method) {
            if let Some(origin) = headers.get(http::header::ORIGIN) {
                let origin = origin.to_str().unwrap_or("null");
                if !self.allowed_origins.iter().any(|o| o.eq_ignore_ascii_case(origin)) {
                    return Err(CsrfViolation::OriginMismatch);
                }
            }
        }
        let mut values = headers.get_all(&self.header_name).iter();
        let value = values.next().ok_or(CsrfViolation::MissingHeader)?;
        if values.next().is_some() {
            return Err(CsrfViolation::InvalidHeader);
        }
        let value = value.to_str().map_err(|_| CsrfViolation::InvalidHeader)?;
        if value.is_empty() {
            return Err(CsrfViolation::MissingHeader);
        }
        let ok = match (self.mode, expected_token) {
            (CsrfMode::Header, _) => constant_time_eq(value.as_bytes(), self.header_value.as_bytes()),
            (CsrfMode::Token | CsrfMode::DoubleSubmit, Some(token)) => {
                constant_time_eq(value.as_bytes(), token.as_bytes())
            }
            (CsrfMode::Token | CsrfMode::DoubleSubmit, None) => true,
        };
        if ok {
            Ok(())
        } else {
            Err(CsrfViolation::InvalidHeader)
        }
    }

    /// [`CsrfPolicy::check`] for a request with a session in [`CsrfMode::DoubleSubmit`]: the
    /// header must repeat the `cookie` value, and that value must be signed for the session.
    pub fn check_double_submit(
        &self,
        method: &Method,
        headers: &HeaderMap,
        cookie: Option<&str>,
        key: &[u8],
        session_id: &str,
    ) -> Result<(), CsrfViolation> {
        self.check(method, headers, cookie)?;
        match cookie {
            Some(token) if verify_signed_token(key, session_id, token) => Ok(()),
            _ => Err(CsrfViolation::InvalidCookie),
        }
    }
}

/// Session-bound CSRF token: `base64url(HMAC-SHA-256(key, "csrf|" + session_id))`.
pub fn session_token(key: &[u8], session_id: &str) -> String {
    b64url_encode(&hmac_sha256(key, format!("csrf|{session_id}").as_bytes()))
}

fn signature(key: &[u8], session_id: &str, random: &str) -> String {
    b64url_encode(&hmac_sha256(key, format!("csrf-double-submit|{session_id}|{random}").as_bytes()))
}

/// New double-submit token: `<signature>.<random>`, where the signature is
/// `base64url(HMAC-SHA-256(key, "csrf-double-submit|" + session_id + "|" + random))`.
pub fn signed_token(key: &[u8], session_id: &str) -> String {
    let random = random_token(32);
    format!("{}.{random}", signature(key, session_id, &random))
}

/// Whether `token` was issued by [`signed_token`] for this session.
pub fn verify_signed_token(key: &[u8], session_id: &str, token: &str) -> bool {
    token
        .split_once('.')
        .is_some_and(|(sig, random)| constant_time_eq(sig.as_bytes(), signature(key, session_id, random).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(mode: CsrfMode) -> CsrfPolicy {
        CsrfPolicy {
            header_name: HeaderName::from_static("x-baffao-csrf"),
            header_value: "1".into(),
            mode,
            reject_cross_site: true,
            check_origin: true,
            allowed_origins: vec!["https://app.example".into()],
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn header_required_for_every_method() {
        let p = policy(CsrfMode::Header);
        assert_eq!(p.check(&Method::GET, &headers(&[]), None), Err(CsrfViolation::MissingHeader));
        assert!(p.check(&Method::GET, &headers(&[("x-baffao-csrf", "1")]), None).is_ok());
        assert_eq!(
            p.check(&Method::POST, &headers(&[("x-baffao-csrf", "2")]), None),
            Err(CsrfViolation::InvalidHeader)
        );
    }

    #[test]
    fn cross_site_and_origin() {
        let p = policy(CsrfMode::Header);
        let h = headers(&[("x-baffao-csrf", "1"), ("sec-fetch-site", "cross-site")]);
        assert_eq!(p.check(&Method::GET, &h, None), Err(CsrfViolation::CrossSite));
        let h = headers(&[("x-baffao-csrf", "1"), ("origin", "https://evil.example")]);
        assert_eq!(p.check(&Method::POST, &h, None), Err(CsrfViolation::OriginMismatch));
        let h = headers(&[("x-baffao-csrf", "1"), ("origin", "null")]);
        assert_eq!(p.check(&Method::POST, &h, None), Err(CsrfViolation::OriginMismatch));
        let h =
            headers(&[("x-baffao-csrf", "1"), ("origin", "https://app.example"), ("sec-fetch-site", "same-origin")]);
        assert!(p.check(&Method::POST, &h, None).is_ok());
    }

    #[test]
    fn token_mode() {
        let p = policy(CsrfMode::Token);
        let key = random_token(32);
        let key = key.as_bytes();
        let token = session_token(key, "session-id");
        assert_ne!(token, session_token(key, "other-session"));
        let h = headers(&[("x-baffao-csrf", &token)]);
        assert!(p.check(&Method::POST, &h, Some(&token)).is_ok());
        // Reusable: checking twice works.
        assert!(p.check(&Method::POST, &h, Some(&token)).is_ok());
        let other = session_token(key, "other-session");
        assert_eq!(p.check(&Method::POST, &h, Some(&other)), Err(CsrfViolation::InvalidHeader));
    }

    #[test]
    fn double_submit_mode() {
        let p = policy(CsrfMode::DoubleSubmit);
        let (key, other_key) = (random_token(32), random_token(32));
        let (key, other_key) = (key.as_bytes(), other_key.as_bytes());
        let check = |header: &str, cookie: Option<&str>| {
            p.check_double_submit(&Method::POST, &headers(&[("x-baffao-csrf", header)]), cookie, key, "session-id")
        };
        let token = signed_token(key, "session-id");
        assert_ne!(token, signed_token(key, "session-id"), "tokens are random");
        assert!(check(&token, Some(&token)).is_ok());

        // The header must repeat the cookie, even when both are valid for the session.
        assert_eq!(check("1", Some(&token)), Err(CsrfViolation::InvalidHeader));
        let second = signed_token(key, "session-id");
        assert_eq!(check(&second, Some(&token)), Err(CsrfViolation::InvalidHeader));
        // The cookie is required.
        assert_eq!(check(&token, None), Err(CsrfViolation::InvalidCookie));
        // Matching values are not enough: an injected cookie is not signed for the session.
        let random = token.split_once('.').unwrap().1;
        for forged in [
            "forged".to_owned(),
            ".".to_owned(),
            format!(".{random}"),
            format!("{token}x"),
            session_token(key, "session-id"),
            signed_token(key, "other-session"),
            signed_token(other_key, "session-id"),
        ] {
            assert_eq!(check(&forged, Some(&forged)), Err(CsrfViolation::InvalidCookie), "{forged}");
        }
        // The other checks still apply.
        let h = headers(&[("x-baffao-csrf", &token), ("sec-fetch-site", "cross-site")]);
        assert_eq!(
            p.check_double_submit(&Method::GET, &h, Some(&token), key, "session-id"),
            Err(CsrfViolation::CrossSite)
        );
    }

    #[test]
    fn duplicate_headers_rejected() {
        let p = policy(CsrfMode::Header);
        let h = headers(&[("x-baffao-csrf", "1"), ("x-baffao-csrf", "1")]);
        assert_eq!(p.check(&Method::GET, &h, None), Err(CsrfViolation::InvalidHeader));
    }

    #[test]
    fn unsafe_requests_to_session_upstream() {
        let p = policy(CsrfMode::Header);
        let h = headers;
        assert!(p.check_unsafe_request(&Method::GET, &h(&[("sec-fetch-site", "cross-site")])).is_ok());
        assert!(p.check_unsafe_request(&Method::POST, &h(&[])).is_ok());
        assert!(p.check_unsafe_request(&Method::POST, &h(&[("sec-fetch-site", "same-origin")])).is_ok());
        assert!(p.check_unsafe_request(&Method::POST, &h(&[("origin", "https://app.example")])).is_ok());
        assert!(p.check_unsafe_request(&Method::POST, &h(&[("sec-fetch-site", "same-site")])).is_err());
        assert!(p.check_unsafe_request(&Method::DELETE, &h(&[("sec-fetch-site", "cross-site")])).is_err());
        assert!(p.check_unsafe_request(&Method::POST, &h(&[("origin", "https://evil.example")])).is_err());
    }
}
