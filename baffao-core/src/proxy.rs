//! Strict outbound allow-list for the BFF proxy (RFC 10017 §6.1.3.6).
//!
//! Each route maps a path prefix to one upstream base URL, with the allowed HTTP
//! methods, the scope / resource of the access token to attach, and nothing else. Request
//! paths are validated (no dot segments, no encoded separators, no backslashes) and the
//! final URL is checked to stay under the route's upstream origin and base path.

use serde::Deserialize;
use url::Url;

use crate::error::{Error, Result};
use crate::token::ScopeSet;

/// Route configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRouteConfig {
    /// Path prefix under the proxy mount point, e.g. `/orders`.
    pub prefix: String,
    /// Upstream base URL, e.g. `https://order-api.example.com/v1`.
    pub upstream: Url,
    /// Allowed HTTP methods.
    pub methods: Vec<String>,
    /// Scope of the access token attached to requests (empty = token obtained at login).
    #[serde(default)]
    pub scopes: Vec<String>,
    /// RFC 8707 resource indicator for the token.
    #[serde(default)]
    pub resource: Option<String>,
}

/// A validated route.
#[derive(Debug, Clone)]
pub struct ProxyRoute {
    /// Path prefix (no trailing slash, `/` for catch-all).
    pub prefix: String,
    /// Upstream base URL (path without trailing slash).
    pub upstream: Url,
    /// Allowed methods.
    pub methods: Vec<http::Method>,
    /// Token scope (`None` = default token).
    pub scope: Option<ScopeSet>,
    /// Token resource.
    pub resource: Option<String>,
}

impl ProxyRoute {
    fn base_path(&self) -> &str {
        self.upstream.path().trim_end_matches('/')
    }
}

/// Resolution result.
#[derive(Debug, Clone)]
pub struct ResolvedRoute<'a> {
    /// Matched route.
    pub route: &'a ProxyRoute,
    /// Final upstream URL.
    pub url: Url,
}

/// Validated set of routes.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    routes: Vec<ProxyRoute>,
}

fn validate_prefix(prefix: &str) -> Result<String> {
    if prefix == "/" {
        return Ok("/".into());
    }
    let p = prefix.trim_end_matches('/');
    if !p.starts_with('/') {
        return Err(Error::Config(format!("proxy prefix {prefix:?} must start with '/'")));
    }
    validate_path(p).map_err(|_| Error::Config(format!("proxy prefix {prefix:?} is not a clean path")))?;
    Ok(p.to_owned())
}

impl RouteTable {
    /// Validates the configuration. `allow_http` permits plain-http upstreams (dev only).
    pub fn new(configs: &[ProxyRouteConfig], allow_http: bool) -> Result<Self> {
        let mut routes = Vec::with_capacity(configs.len());
        for c in configs {
            let prefix = validate_prefix(&c.prefix)?;
            if routes.iter().any(|r: &ProxyRoute| r.prefix == prefix) {
                return Err(Error::Config(format!("duplicate proxy prefix {prefix:?}")));
            }
            let up = &c.upstream;
            match up.scheme() {
                "https" => {}
                "http" if allow_http => {}
                _ => return Err(Error::Config(format!("proxy upstream {up} must use https"))),
            }
            if up.host_str().is_none() || !up.username().is_empty() || up.password().is_some() {
                return Err(Error::Config(format!("proxy upstream {up} must have a host and no credentials")));
            }
            if up.query().is_some() || up.fragment().is_some() {
                return Err(Error::Config(format!("proxy upstream {up} must not have a query or fragment")));
            }
            if c.methods.is_empty() {
                return Err(Error::Config(format!("proxy route {prefix:?} must list allowed methods")));
            }
            let methods = c
                .methods
                .iter()
                .map(|m| {
                    let m = m.to_ascii_uppercase();
                    match m.as_str() {
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" => {
                            Ok(m.parse::<http::Method>().expect("valid"))
                        }
                        _ => Err(Error::Config(format!("proxy route {prefix:?}: method {m} not allowed"))),
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let scope = (!c.scopes.is_empty()).then(|| c.scopes.iter().cloned().collect::<ScopeSet>());
            if scope.as_ref().is_some_and(|s| !s.is_well_formed()) {
                return Err(Error::Config(format!("proxy route {prefix:?}: invalid scope")));
            }
            let mut upstream = up.clone();
            let base = upstream.path().trim_end_matches('/').to_owned();
            upstream.set_path(&base);
            routes.push(ProxyRoute { prefix, upstream, methods, scope, resource: c.resource.clone() });
        }
        // Longest prefix first.
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Ok(Self { routes })
    }

    /// Routes.
    pub fn routes(&self) -> &[ProxyRoute] {
        &self.routes
    }

    /// Whether no route is configured.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Resolves `path` (relative to the proxy mount point, starting with `/`) and the raw
    /// query string to an upstream URL.
    pub fn resolve(&self, method: &http::Method, path: &str, query: Option<&str>) -> Result<ResolvedRoute<'_>> {
        validate_path(path)?;
        if let Some(q) = query {
            if q.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'#') {
                return Err(Error::InvalidPath("invalid query"));
            }
        }
        let route = self
            .routes
            .iter()
            .find(|r| r.prefix == "/" || path == r.prefix || path.starts_with(&format!("{}/", r.prefix)))
            .ok_or(Error::RouteNotFound)?;
        if !route.methods.contains(method) {
            return Err(Error::MethodNotAllowed);
        }
        let rest = if route.prefix == "/" { path } else { &path[route.prefix.len()..] };
        let base = route.base_path();
        let mut url = route.upstream.clone();
        url.set_path(&format!("{base}{rest}"));
        url.set_query(query.filter(|q| !q.is_empty()));
        // Defense in depth: the final URL must stay under the upstream origin and base path.
        let final_path = url.path();
        let under_base = final_path == base
            || (base.is_empty() && final_path.starts_with('/'))
            || final_path.starts_with(&format!("{base}/"));
        if url.origin() != route.upstream.origin() || !under_base {
            return Err(Error::InvalidPath("escapes upstream base"));
        }
        Ok(ResolvedRoute { route, url })
    }
}

/// Validates a request path: must start with `/`; rejects backslashes, `?`, `#`, control
/// characters, empty segments, dot segments (also with `;` parameters), and
/// percent-encoded `.`, `/`, `\`, `%` and NUL.
pub fn validate_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(Error::InvalidPath("must start with '/'"));
    }
    if path.bytes().any(|b| matches!(b, b'\\' | b' ' | b'?' | b'#') || b.is_ascii_control() || b >= 0x80) {
        return Err(Error::InvalidPath("forbidden character"));
    }
    let lower = path.to_ascii_lowercase();
    for enc in ["%2e", "%2f", "%5c", "%25", "%00"] {
        if lower.contains(enc) {
            return Err(Error::InvalidPath("forbidden percent-encoding"));
        }
    }
    let mut segments = path[1..].split('/').peekable();
    while let Some(seg) = segments.next() {
        if seg.is_empty() {
            // Allow a single trailing slash only.
            if segments.peek().is_none() {
                break;
            }
            return Err(Error::InvalidPath("empty segment"));
        }
        let name = seg.split(';').next().unwrap_or("");
        if name == "." || name == ".." {
            return Err(Error::InvalidPath("dot segment"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    fn table() -> RouteTable {
        RouteTable::new(
            &[
                ProxyRouteConfig {
                    prefix: "/orders".into(),
                    upstream: Url::parse("https://order-api.example.com/v1/").unwrap(),
                    methods: vec!["GET".into(), "POST".into()],
                    scopes: vec!["orders".into()],
                    resource: Some("https://order-api.example.com".into()),
                },
                ProxyRouteConfig {
                    prefix: "/orders/admin".into(),
                    upstream: Url::parse("https://admin.example.com").unwrap(),
                    methods: vec!["GET".into()],
                    scopes: vec![],
                    resource: None,
                },
            ],
            false,
        )
        .unwrap()
    }

    #[test]
    fn resolves_with_prefix_boundaries() {
        let t = table();
        let r = t.resolve(&Method::GET, "/orders/42", Some("x=1")).unwrap();
        assert_eq!(r.url.as_str(), "https://order-api.example.com/v1/42?x=1");
        assert_eq!(r.route.scope.as_ref().unwrap().to_string(), "orders");
        let r = t.resolve(&Method::GET, "/orders", None).unwrap();
        assert_eq!(r.url.as_str(), "https://order-api.example.com/v1");
        let r = t.resolve(&Method::GET, "/orders/admin/users", None).unwrap();
        assert_eq!(r.url.as_str(), "https://admin.example.com/users");
        assert!(matches!(t.resolve(&Method::GET, "/ordersX", None), Err(Error::RouteNotFound)));
        assert!(matches!(t.resolve(&Method::GET, "/unknown", None), Err(Error::RouteNotFound)));
    }

    #[test]
    fn method_restriction() {
        let t = table();
        assert!(matches!(t.resolve(&Method::DELETE, "/orders/1", None), Err(Error::MethodNotAllowed)));
        assert!(matches!(t.resolve(&Method::POST, "/orders/admin/x", None), Err(Error::MethodNotAllowed)));
    }

    #[test]
    fn traversal_is_rejected() {
        let t = table();
        for p in [
            "/orders/../admin",
            "/orders/%2e%2e/x",
            "/orders/%2E%2E/x",
            "/orders/..%2fx",
            "/orders/%2fx",
            "/orders/..\\x",
            "/orders/x\\..\\..",
            "/orders//x",
            "/orders/..;/x",
            "/orders/.",
            "/orders/%252e%252e/x",
            "/orders/%00",
            "orders",
            "/orders/\u{e9}",
        ] {
            assert!(t.resolve(&Method::GET, p, None).is_err(), "{p:?} must be rejected");
        }
        assert!(t.resolve(&Method::GET, "/orders/x/", None).is_ok());
        assert!(t.resolve(&Method::GET, "/orders/a.b/..c", None).is_ok());
    }

    #[test]
    fn config_validation() {
        let cfg = |up: &str, methods: Vec<&str>| ProxyRouteConfig {
            prefix: "/a".into(),
            upstream: Url::parse(up).unwrap(),
            methods: methods.into_iter().map(Into::into).collect(),
            scopes: vec![],
            resource: None,
        };
        assert!(RouteTable::new(&[cfg("http://x.example", vec!["GET"])], false).is_err());
        assert!(RouteTable::new(&[cfg("http://x.example", vec!["GET"])], true).is_ok());
        assert!(RouteTable::new(&[cfg("https://u:p@x.example", vec!["GET"])], false).is_err());
        assert!(RouteTable::new(&[cfg("https://x.example/?q=1", vec!["GET"])], false).is_err());
        assert!(RouteTable::new(&[cfg("https://x.example", vec![])], false).is_err());
        assert!(RouteTable::new(&[cfg("https://x.example", vec!["CONNECT"])], false).is_err());
        let dup = cfg("https://x.example", vec!["GET"]);
        assert!(RouteTable::new(&[dup.clone(), dup], false).is_err());
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        /// Path segments biased towards traversal attempts.
        fn segment() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::sample::select(vec![
                    ".", "..", "%2e", "%2E", "%2f", "%2F", "%5c", "%25", "%00", "\\", ";", "a", "b", "admin", "~",
                    "%41", "?", "#", " ", "\u{e9}", "",
                ]),
                0..4,
            )
            .prop_map(|parts| parts.concat())
        }

        fn path() -> impl Strategy<Value = String> {
            (
                prop::sample::select(vec!["/orders", "/orders/admin", "/other", ""]),
                prop::collection::vec(segment(), 0..6),
            )
                .prop_map(|(prefix, segs)| format!("{prefix}/{}", segs.join("/")))
        }

        proptest! {
            /// Threat model invariant: a resolved URL always stays under the route's
            /// upstream origin and base path, and never contains dot segments.
            #[test]
            fn resolved_url_stays_under_upstream(path in path(), query in prop::option::of("[ -~]{0,12}")) {
                let t = table();
                if let Ok(r) = t.resolve(&Method::GET, &path, query.as_deref()) {
                    let base = r.route.upstream.path().trim_end_matches('/');
                    prop_assert_eq!(r.url.origin(), r.route.upstream.origin());
                    let under = r.url.path() == base || r.url.path().starts_with(&format!("{base}/"));
                    prop_assert!(under, "{} escapes {}", r.url, base);
                    prop_assert!(!r.url.path().split('/').any(|s| s == "." || s == ".."));
                    let lower = r.url.path().to_ascii_lowercase();
                    prop_assert!(!lower.contains("%2e") && !lower.contains("%2f") && !lower.contains("%5c"));
                    // What was matched is what is sent: URL parsing did not rewrite the path.
                    let rest = if r.route.prefix == "/" { path.as_str() } else { &path[r.route.prefix.len()..] };
                    let expected = format!("{base}{rest}");
                    prop_assert_eq!(r.url.path(), if expected.is_empty() { "/" } else { expected.as_str() });
                }
            }
        }
    }
}
