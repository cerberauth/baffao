//! Redirect target validation (open-redirect prevention).

use url::Url;

/// Returns `true` if `path` is a same-origin relative path that cannot be turned into a
/// cross-origin navigation: it starts with a single `/`, contains no backslash, no
/// control or whitespace characters, and resolves to the same origin.
///
/// Rejected examples: `//evil.com`, `/\evil.com`, `https://evil.com`, `javascript:…`.
pub fn is_safe_relative_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    if path.bytes().any(|b| b == b'\\' || b.is_ascii_control() || b == b' ') {
        return false;
    }
    let base = Url::parse("https://baffao.invalid/").expect("static URL");
    match base.join(path) {
        Ok(u) => u.origin() == base.origin(),
        Err(_) => false,
    }
}

/// Validates a `return_to` value against an allow-list of path prefixes (segment
/// boundary match: `/app` allows `/app` and `/app/x` but not `/apple`; `/` allows every
/// safe path).
pub fn validate_return_to(path: &str, allowed_prefixes: &[String]) -> Option<String> {
    if path.len() > 2048 || !is_safe_relative_path(path) {
        return None;
    }
    // Match the path the browser will navigate to: URL parsing resolves dot segments,
    // including percent-encoded ones (`/app/%2e%2e/admin` is `/admin`).
    let resolved = Url::parse("https://baffao.invalid/").expect("static URL").join(path).ok()?;
    let p = resolved.path();
    let allowed = allowed_prefixes.iter().any(|prefix| {
        let prefix = prefix.trim_end_matches('/');
        prefix.is_empty() || p == prefix || p.starts_with(&format!("{prefix}/"))
    });
    allowed.then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_redirect_vectors_rejected() {
        for bad in [
            "//evil.com",
            "/\\evil.com",
            "\\\\evil.com",
            "https://evil.com",
            "javascript:alert(1)",
            "/ /evil.com",
            "/\t/evil.com",
            "evil.com",
            "",
            "/foo\\bar",
        ] {
            assert!(!is_safe_relative_path(bad), "{bad:?} must be rejected");
        }
        for good in ["/", "/app", "/app/page?x=1#frag", "/%2F%2Fevil.com"] {
            assert!(is_safe_relative_path(good), "{good:?} must be accepted");
        }
    }

    #[test]
    fn return_to_allow_list() {
        let allowed = vec!["/app".to_owned()];
        assert_eq!(validate_return_to("/app/x?y=1", &allowed).as_deref(), Some("/app/x?y=1"));
        assert_eq!(validate_return_to("/app", &allowed).as_deref(), Some("/app"));
        assert!(validate_return_to("/apple", &allowed).is_none());
        assert!(validate_return_to("/other", &allowed).is_none());
        assert!(validate_return_to("//evil.com", &["/".to_owned()]).is_none());
        assert!(validate_return_to("/anything", &["/".to_owned()]).is_some());
        for traversal in ["/app/../admin", "/app/%2e%2e/admin", "/app/.%2E/admin", "/app/x/../../admin"] {
            assert!(validate_return_to(traversal, &allowed).is_none(), "{traversal:?} must be rejected");
        }
        assert_eq!(validate_return_to("/app/x/../y", &allowed).as_deref(), Some("/app/x/../y"));
    }
}
