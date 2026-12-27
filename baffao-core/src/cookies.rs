//! Cookie construction, removal, parsing and validation (RFC 10017 §6.1.3.2).

use cookie::{Cookie, SameSite};
use http::header::COOKIE;
use http::HeaderMap;
use serde::Deserialize;

use crate::error::{Error, Result};

/// Default session cookie name (`__Host-Http-` prefix, RFC 10017 §6.1.3.2).
pub const DEFAULT_SESSION_COOKIE: &str = "__Host-Http-baffao-session";
/// Default login transaction cookie name.
pub const DEFAULT_TRANSACTION_COOKIE: &str = "__Host-Http-baffao-tx";

/// Default double-submit CSRF cookie name. It is read by JavaScript, which the
/// `__Host-Http-` prefix forbids.
pub const DEFAULT_CSRF_COOKIE: &str = "__Host-baffao-csrf";

/// `SameSite` attribute.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SameSitePolicy {
    /// `Strict` (recommended for the session cookie).
    #[default]
    Strict,
    /// `Lax` (required for the login transaction cookie).
    Lax,
    /// `None` (never recommended).
    None,
}

impl From<SameSitePolicy> for SameSite {
    fn from(p: SameSitePolicy) -> Self {
        match p {
            SameSitePolicy::Strict => SameSite::Strict,
            SameSitePolicy::Lax => SameSite::Lax,
            SameSitePolicy::None => SameSite::None,
        }
    }
}

/// Attributes of a cookie set by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieSettings {
    /// Cookie name.
    pub name: String,
    /// `SameSite`.
    pub same_site: SameSitePolicy,
    /// `Secure`.
    pub secure: bool,
    /// `HttpOnly`.
    pub http_only: bool,
    /// `Path`.
    pub path: String,
    /// `Domain` (discouraged).
    pub domain: Option<String>,
}

impl CookieSettings {
    /// Hardened defaults for the session cookie.
    pub fn session_default() -> Self {
        Self {
            name: DEFAULT_SESSION_COOKIE.into(),
            same_site: SameSitePolicy::Strict,
            secure: true,
            http_only: true,
            path: "/".into(),
            domain: None,
        }
    }

    /// Defaults for the login transaction cookie: `SameSite=Lax` is needed because the
    /// callback is a cross-site top-level navigation from the authorization server.
    pub fn transaction_default() -> Self {
        Self { name: DEFAULT_TRANSACTION_COOKIE.into(), same_site: SameSitePolicy::Lax, ..Self::session_default() }
    }

    /// Same settings, other name.
    pub fn with_name(&self, name: impl Into<String>) -> Self {
        Self { name: name.into(), ..self.clone() }
    }

    /// Builds a cookie with this configuration.
    pub fn build(&self, value: impl Into<String>, max_age_secs: Option<i64>) -> Cookie<'static> {
        let mut c = Cookie::new(self.name.clone(), value.into());
        c.set_path(self.path.clone());
        c.set_secure(self.secure);
        c.set_http_only(self.http_only);
        c.set_same_site(SameSite::from(self.same_site));
        if let Some(d) = &self.domain {
            c.set_domain(d.clone());
        }
        if let Some(secs) = max_age_secs {
            c.set_max_age(time::Duration::seconds(secs.max(0)));
        }
        c
    }

    /// Builds a removal cookie: empty value, `Max-Age=0`, `Expires` in the past, and the
    /// same `Path` / `Domain` / `Secure` / `HttpOnly` / `SameSite` attributes so the browser
    /// matches (and accepts) it.
    pub fn removal(&self) -> Cookie<'static> {
        let mut c = self.build("", Some(0));
        c.set_expires(time::OffsetDateTime::UNIX_EPOCH);
        c
    }

    /// Validates the attributes.
    ///
    /// Errors: `Secure` / `HttpOnly` disabled outside `dev_mode` (MUST), violated
    /// `__Host-` / `__Secure-` prefix constraints, `SameSite=None` without `Secure`.
    /// Warnings: `SameSite` not `Strict` (when `expect_strict`), `Path` not `/`, `Domain` set.
    pub fn validate(&self, dev_mode: bool, expect_strict: bool) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        let name = &self.name;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b)) {
            return Err(Error::Config(format!("invalid cookie name {name:?}")));
        }
        for (flag, label) in [(self.secure, "Secure"), (self.http_only, "HttpOnly")] {
            if !flag {
                if dev_mode {
                    warnings.push(format!("cookie {name}: {label} disabled (dev_mode only)"));
                } else {
                    return Err(Error::Config(format!("cookie {name}: {label} must be enabled")));
                }
            }
        }
        if name.starts_with("__Host-") {
            if !self.secure || self.path != "/" || self.domain.is_some() {
                return Err(Error::Config(format!(
                    "cookie {name}: the __Host- prefix requires Secure, Path=/ and no Domain"
                )));
            }
            if name.starts_with("__Host-Http-") && !self.http_only {
                return Err(Error::Config(format!("cookie {name}: the __Host-Http- prefix requires HttpOnly")));
            }
        } else {
            if name.starts_with("__Secure-") && !self.secure {
                return Err(Error::Config(format!("cookie {name}: the __Secure- prefix requires Secure")));
            }
            warnings.push(format!("cookie {name}: consider the `__Host-Http-` prefix"));
        }
        if self.same_site == SameSitePolicy::None && !self.secure {
            return Err(Error::Config(format!("cookie {name}: SameSite=None requires Secure")));
        }
        if expect_strict && self.same_site != SameSitePolicy::Strict {
            warnings.push(format!("cookie {name}: SameSite=Strict is recommended"));
        }
        if self.path != "/" {
            warnings.push(format!("cookie {name}: Path=/ is recommended"));
        }
        if self.domain.is_some() {
            warnings.push(format!("cookie {name}: Domain should not be set (it widens the cookie scope)"));
        }
        Ok(warnings)
    }
}

/// Returns the value of the first cookie named `name` from the `Cookie` request headers.
pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then(|| v.trim_matches('"').to_owned())
        })
        .next()
}

/// Serializes a cookie for a `Set-Cookie` header.
pub fn to_header_value(cookie: &Cookie<'_>) -> Result<http::HeaderValue> {
    http::HeaderValue::from_str(&cookie.encoded().to_string())
        .map_err(|_| Error::InvalidRequest("cookie value is not a valid header".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        assert!(CookieSettings::session_default().validate(false, true).unwrap().is_empty());
        assert!(CookieSettings::transaction_default().validate(false, false).unwrap().is_empty());
    }

    #[test]
    fn insecure_flags_rejected_outside_dev_mode() {
        let c = CookieSettings { secure: false, name: "sess".into(), ..CookieSettings::session_default() };
        assert!(c.validate(false, true).is_err());
        assert!(c.validate(true, true).is_ok());
        let c = CookieSettings { http_only: false, name: "sess".into(), ..CookieSettings::session_default() };
        assert!(c.validate(false, true).is_err());
    }

    #[test]
    fn host_prefix_constraints() {
        let c = CookieSettings { path: "/app".into(), ..CookieSettings::session_default() };
        assert!(c.validate(false, true).is_err());
        let c = CookieSettings { domain: Some("example.com".into()), ..CookieSettings::session_default() };
        assert!(c.validate(false, true).is_err());
        let c = CookieSettings { http_only: false, ..CookieSettings::session_default() };
        assert!(c.validate(true, true).is_err());
    }

    #[test]
    fn warnings() {
        let c = CookieSettings { same_site: SameSitePolicy::Lax, ..CookieSettings::session_default() };
        assert_eq!(c.validate(false, true).unwrap().len(), 1);
    }

    #[test]
    fn removal_cookie() {
        let s = CookieSettings::session_default().removal().to_string();
        assert!(s.contains("Max-Age=0"));
        assert!(s.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(s.contains("Path=/"));
        assert!(s.contains("Secure"));
        assert!(s.contains("HttpOnly"));
        assert!(s.contains("SameSite=Strict"));
    }

    #[test]
    fn read_cookie_from_headers() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, "a=1; __Host-Http-baffao-session=abc".parse().unwrap());
        h.append(COOKIE, "b=2".parse().unwrap());
        assert_eq!(read_cookie(&h, "__Host-Http-baffao-session").as_deref(), Some("abc"));
        assert_eq!(read_cookie(&h, "b").as_deref(), Some("2"));
        assert_eq!(read_cookie(&h, "c"), None);
    }
}
