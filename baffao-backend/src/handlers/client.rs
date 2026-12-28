//! JavaScript client for the frontend, embedded in the binary.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use baffao_core::crypto::{b64url_encode, sha256};
use baffao_core::csrf::CsrfMode;
use serde_json::json;

use crate::config::{BackendConfig, Mode};
use crate::state::Backend;

const CLIENT_JS: &str = include_str!("../../js/baffao.js");

/// The client module, plus a `baffao` export configured like this server. Everything in it
/// is already visible to the frontend: no secret, no upstream.
fn module(cfg: &BackendConfig) -> String {
    let options = json!({
        "apiPath": (cfg.mode == Mode::Bff).then_some(&cfg.proxy.path),
        "csrf": {
            "mode": match cfg.csrf.mode {
                CsrfMode::Header => "header",
                CsrfMode::Token => "token",
                CsrfMode::DoubleSubmit => "double_submit",
            },
            "headerName": cfg.csrf.header_name,
            "headerValue": cfg.csrf.header_value,
            "cookieName": cfg.csrf.cookie_name,
        },
    });
    format!(
        "{CLIENT_JS}\n/** Client configured by the server. */\n\
         export const baffao = createClient({{ baseUrl: new URL('..', import.meta.url).href, ...{options} }});\n"
    )
}

/// `GET {base_path}/.well-known/baffao.js`: revalidated on every use, as it changes with the
/// configuration and the version of the server.
pub(crate) async fn client_js(State(b): State<Backend>, headers: HeaderMap) -> Response {
    let body = module(b.config());
    let etag = format!("\"{}\"", b64url_encode(&sha256(body.as_bytes())));
    // `contains`: a reverse proxy that compresses the response makes the tag weak (`W/"…"`).
    let fresh = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains(&etag));
    let caching = [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache".to_owned())];
    if fresh {
        return (StatusCode::NOT_MODIFIED, caching).into_response();
    }
    (caching, [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], body).into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn npm_package_has_the_version_of_the_crate() {
        let package: serde_json::Value = serde_json::from_str(include_str!("../../js/package.json")).unwrap();
        assert_eq!(package["version"], crate::VERSION);
    }
}
