//! Proxy path normalisation and route matching: traversal, encoded separators,
//! backslashes. Input: `<path>[?<query>]`.
#![no_main]

use std::sync::LazyLock;

use baffao_core::proxy::{ProxyRouteConfig, RouteTable};
use libfuzzer_sys::fuzz_target;
use url::Url;

static TABLE: LazyLock<RouteTable> = LazyLock::new(|| {
    let route = |prefix: &str, upstream: &str| ProxyRouteConfig {
        prefix: prefix.into(),
        upstream: Url::parse(upstream).unwrap(),
        methods: vec!["GET".into(), "POST".into()],
        scopes: vec![],
        resource: None,
    };
    RouteTable::new(
        &[
            route("/orders", "https://orders.example/v1/"),
            route("/orders/admin", "https://admin.example"),
            route("/files", "https://files.example/base/dir"),
        ],
        false,
    )
    .unwrap()
});

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else { return };
    let (path, query) = match input.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (input, None),
    };
    let Ok(resolved) = TABLE.resolve(&http::Method::GET, path, query) else { return };
    let upstream = &resolved.route.upstream;
    let base = upstream.path().trim_end_matches('/');
    let final_path = resolved.url.path();
    assert_eq!(resolved.url.origin(), upstream.origin(), "{input:?} changed origin");
    assert!(
        final_path == base || final_path == "/" && base.is_empty() || final_path.starts_with(&format!("{base}/")),
        "{input:?} escapes the upstream base: {}",
        resolved.url
    );
    assert!(!final_path.split('/').any(|s| s == "." || s == ".."), "{input:?} kept a dot segment");
    let lower = final_path.to_ascii_lowercase();
    assert!(!["%2e", "%2f", "%5c", "%00"].iter().any(|e| lower.contains(e)), "{input:?} kept an encoded separator");
    assert!(resolved.url.username().is_empty() && resolved.url.password().is_none());
});
