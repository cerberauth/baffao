//! Authorization server metadata (RFC 8414) and OpenID Connect Discovery.
//!
//! The backend is configured with an `issuer` only; endpoints are discovered and the
//! metadata is validated (exact issuer match, HTTPS endpoints, PKCE `S256` support).

use serde::Deserialize;
use url::Url;

use crate::error::{Error, Result};
use crate::http_client::HttpClient;

/// Authorization server metadata.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationServerMetadata {
    /// Issuer identifier.
    pub issuer: String,
    /// Authorization endpoint.
    #[serde(default)]
    pub authorization_endpoint: Option<Url>,
    /// Token endpoint.
    #[serde(default)]
    pub token_endpoint: Option<Url>,
    /// JWK Set document.
    #[serde(default)]
    pub jwks_uri: Option<Url>,
    /// OIDC UserInfo endpoint.
    #[serde(default)]
    pub userinfo_endpoint: Option<Url>,
    /// RFC 7009 revocation endpoint.
    #[serde(default)]
    pub revocation_endpoint: Option<Url>,
    /// OIDC RP-initiated logout endpoint.
    #[serde(default)]
    pub end_session_endpoint: Option<Url>,
    /// Supported response types.
    #[serde(default)]
    pub response_types_supported: Option<Vec<String>>,
    /// Supported grant types.
    #[serde(default)]
    pub grant_types_supported: Option<Vec<String>>,
    /// Supported PKCE methods.
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    /// Supported token endpoint client authentication methods.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// Supported ID Token signing algorithms.
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Option<Vec<String>>,
    /// RFC 9207: the AS sends `iss` in authorization responses.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    /// OIDC back-channel logout support.
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    /// Every other metadata value.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Endpoint overrides for authorization servers without (complete) discovery.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointOverrides {
    /// Authorization endpoint.
    #[serde(default)]
    pub authorization_endpoint: Option<Url>,
    /// Token endpoint.
    #[serde(default)]
    pub token_endpoint: Option<Url>,
    /// JWKS URI.
    #[serde(default)]
    pub jwks_uri: Option<Url>,
    /// UserInfo endpoint.
    #[serde(default)]
    pub userinfo_endpoint: Option<Url>,
    /// Revocation endpoint.
    #[serde(default)]
    pub revocation_endpoint: Option<Url>,
    /// End session endpoint.
    #[serde(default)]
    pub end_session_endpoint: Option<Url>,
}

/// Validation policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct MetadataPolicy {
    /// Accept `http` issuer and endpoints (development only).
    pub allow_http: bool,
}

/// Which well-known document to query first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryKind {
    /// `/.well-known/openid-configuration` (appended to the issuer).
    OpenIdConnect,
    /// `/.well-known/oauth-authorization-server` (RFC 8414 §3.1, inserted before the path).
    OAuth,
}

/// Builds the well-known URL for `issuer`.
pub fn well_known_url(issuer: &str, kind: DiscoveryKind) -> Result<Url> {
    let mut url = Url::parse(issuer).map_err(|_| Error::Metadata("issuer is not a URL".into()))?;
    let path = url.path().trim_end_matches('/').to_owned();
    match kind {
        DiscoveryKind::OpenIdConnect => url.set_path(&format!("{path}/.well-known/openid-configuration")),
        DiscoveryKind::OAuth => url.set_path(&format!("/.well-known/oauth-authorization-server{path}")),
    }
    Ok(url)
}

impl AuthorizationServerMetadata {
    /// Builds metadata from explicit endpoints only (no discovery).
    pub fn from_overrides(issuer: &str, overrides: &EndpointOverrides) -> Self {
        let mut m = Self::empty(issuer);
        m.apply_overrides(overrides);
        m
    }

    fn empty(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            authorization_endpoint: None,
            token_endpoint: None,
            jwks_uri: None,
            userinfo_endpoint: None,
            revocation_endpoint: None,
            end_session_endpoint: None,
            response_types_supported: None,
            grant_types_supported: None,
            code_challenge_methods_supported: None,
            token_endpoint_auth_methods_supported: None,
            id_token_signing_alg_values_supported: None,
            authorization_response_iss_parameter_supported: false,
            backchannel_logout_supported: false,
            extra: Default::default(),
        }
    }

    /// Replaces endpoints with explicitly configured values.
    pub fn apply_overrides(&mut self, o: &EndpointOverrides) {
        macro_rules! ov {
            ($($f:ident),*) => {$( if let Some(v) = &o.$f { self.$f = Some(v.clone()); } )*};
        }
        ov!(
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            userinfo_endpoint,
            revocation_endpoint,
            end_session_endpoint
        );
    }

    /// Fetches and parses the metadata of `issuer`, trying `preferred` first and the other
    /// document second. The result is not validated; call [`Self::validate`].
    pub async fn discover(http: &dyn HttpClient, issuer: &str, preferred: DiscoveryKind) -> Result<Self> {
        let other = match preferred {
            DiscoveryKind::OpenIdConnect => DiscoveryKind::OAuth,
            DiscoveryKind::OAuth => DiscoveryKind::OpenIdConnect,
        };
        let mut last_err = None;
        for kind in [preferred, other] {
            let url = well_known_url(issuer, kind)?;
            let request = http::Request::get(url.as_str())
                .header(http::header::ACCEPT, "application/json")
                .body(Vec::new())
                .map_err(|e| Error::Http(e.to_string()))?;
            match http.execute(request).await {
                Ok(resp) if resp.status().is_success() => {
                    return serde_json::from_slice(resp.body())
                        .map_err(|e| Error::Metadata(format!("invalid metadata document at {url}: {e}")));
                }
                Ok(resp) => last_err = Some(Error::Metadata(format!("{url} returned {}", resp.status()))),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Metadata("discovery failed".into())))
    }

    /// Validates the metadata. Returns non-fatal warnings.
    pub fn validate(&self, expected_issuer: &str, policy: MetadataPolicy) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        // RFC 8414 §3.3 / OIDC Discovery §4.3: exact string comparison.
        if self.issuer != expected_issuer {
            return Err(Error::Metadata(format!(
                "issuer mismatch: expected {expected_issuer:?}, metadata says {:?}",
                self.issuer
            )));
        }
        let issuer = Url::parse(&self.issuer).map_err(|_| Error::Metadata("issuer is not a URL".into()))?;
        check_url("issuer", &issuer, policy)?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(Error::Metadata("issuer must not have a query or fragment".into()));
        }
        let auth = self
            .authorization_endpoint
            .as_ref()
            .ok_or_else(|| Error::Metadata("authorization_endpoint is missing".into()))?;
        check_url("authorization_endpoint", auth, policy)?;
        let token = self.token_endpoint.as_ref().ok_or_else(|| Error::Metadata("token_endpoint is missing".into()))?;
        check_url("token_endpoint", token, policy)?;
        for (name, url) in [
            ("jwks_uri", &self.jwks_uri),
            ("userinfo_endpoint", &self.userinfo_endpoint),
            ("revocation_endpoint", &self.revocation_endpoint),
            ("end_session_endpoint", &self.end_session_endpoint),
        ] {
            if let Some(url) = url {
                check_url(name, url, policy)?;
            }
        }
        match &self.code_challenge_methods_supported {
            Some(methods) if !methods.iter().any(|m| m == "S256") => {
                return Err(Error::Metadata(
                    "authorization server does not support PKCE S256 (code_challenge_methods_supported)".into(),
                ))
            }
            None => warnings.push(
                "authorization server metadata does not advertise code_challenge_methods_supported; \
                 make sure PKCE S256 is enforced for this client"
                    .into(),
            ),
            _ => {}
        }
        if let Some(rt) = &self.response_types_supported {
            if !rt.iter().any(|t| t == "code") {
                return Err(Error::Metadata("response type `code` is not supported".into()));
            }
        }
        // Only the authorization_code grant is required; refresh_token is optional.
        if let Some(gt) = &self.grant_types_supported {
            if !gt.iter().any(|t| t == "authorization_code") {
                return Err(Error::Metadata("grant type `authorization_code` is not supported".into()));
            }
        }
        if !self.authorization_response_iss_parameter_supported {
            warnings.push(
                "authorization server does not advertise authorization_response_iss_parameter_supported \
                 (RFC 9207); mix-up protection relies on a single, dedicated redirect URI"
                    .into(),
            );
        }
        Ok(warnings)
    }

    /// Checks that the AS supports the given client authentication method (when advertised).
    pub fn supports_auth_method(&self, method: &str) -> bool {
        match &self.token_endpoint_auth_methods_supported {
            Some(methods) => methods.iter().any(|m| m == method),
            // RFC 8414: default is client_secret_basic.
            None => method == "client_secret_basic",
        }
    }

    /// Authorization endpoint (validated to exist).
    pub fn authorization_endpoint(&self) -> Result<&Url> {
        self.authorization_endpoint.as_ref().ok_or_else(|| Error::Metadata("authorization_endpoint is missing".into()))
    }

    /// Token endpoint (validated to exist).
    pub fn token_endpoint(&self) -> Result<&Url> {
        self.token_endpoint.as_ref().ok_or_else(|| Error::Metadata("token_endpoint is missing".into()))
    }
}

fn check_url(name: &str, url: &Url, policy: MetadataPolicy) -> Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if policy.allow_http => Ok(()),
        _ => Err(Error::Metadata(format!("{name} must use https: {url}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(json: serde_json::Value) -> AuthorizationServerMetadata {
        serde_json::from_value(json).unwrap()
    }

    fn base() -> serde_json::Value {
        serde_json::json!({
            "issuer": "https://as.example",
            "authorization_endpoint": "https://as.example/authorize",
            "token_endpoint": "https://as.example/token",
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true
        })
    }

    #[test]
    fn well_known_urls() {
        assert_eq!(
            well_known_url("https://as.example/tenant/", DiscoveryKind::OpenIdConnect).unwrap().as_str(),
            "https://as.example/tenant/.well-known/openid-configuration"
        );
        assert_eq!(
            well_known_url("https://as.example/tenant", DiscoveryKind::OAuth).unwrap().as_str(),
            "https://as.example/.well-known/oauth-authorization-server/tenant"
        );
        assert_eq!(
            well_known_url("https://as.example", DiscoveryKind::OAuth).unwrap().as_str(),
            "https://as.example/.well-known/oauth-authorization-server"
        );
    }

    #[test]
    fn exact_issuer_match() {
        let m = metadata(base());
        assert!(m.validate("https://as.example", MetadataPolicy::default()).is_ok());
        assert!(m.validate("https://as.example/", MetadataPolicy::default()).is_err());
    }

    #[test]
    fn https_required() {
        let mut j = base();
        j["token_endpoint"] = "http://as.example/token".into();
        let m = metadata(j);
        assert!(m.validate("https://as.example", MetadataPolicy::default()).is_err());
        assert!(m.validate("https://as.example", MetadataPolicy { allow_http: true }).is_ok());
    }

    #[test]
    fn s256_required_when_advertised() {
        let mut j = base();
        j["code_challenge_methods_supported"] = serde_json::json!(["plain"]);
        assert!(metadata(j).validate("https://as.example", MetadataPolicy::default()).is_err());
        let mut j = base();
        j.as_object_mut().unwrap().remove("code_challenge_methods_supported");
        let w = metadata(j).validate("https://as.example", MetadataPolicy::default()).unwrap();
        assert!(!w.is_empty());
    }

    #[test]
    fn refresh_grant_not_required() {
        let mut j = base();
        j["grant_types_supported"] = serde_json::json!(["authorization_code"]);
        assert!(metadata(j).validate("https://as.example", MetadataPolicy::default()).is_ok());
    }

    #[test]
    fn auth_method_support() {
        let m = metadata(base());
        assert!(m.supports_auth_method("client_secret_basic"));
        assert!(!m.supports_auth_method("client_secret_post"));
    }
}
