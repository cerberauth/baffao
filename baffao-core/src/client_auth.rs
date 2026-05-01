//! Client authentication at the authorization server (RFC 6749 §2.3).
//!
//! RFC 10017 §6.1.3.1 / §6.2.3.1 require the backend to be a confidential client.
//! Open-source implementations: `client_secret_basic` (default) and
//! `client_secret_post`. Other methods (`private_key_jwt`, mTLS, …) plug in by
//! implementing [`ClientAuthenticator`].

use http::header::{HeaderValue, AUTHORIZATION};
use serde::Deserialize;
use url::form_urlencoded;
use url::Url;

use crate::error::{Error, Result};
use crate::secret::{ExposeSecret, SecretString};
use crate::MaybeSendSync;

/// Kind of request sent to an authorization server endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenRequestKind {
    /// `grant_type=authorization_code`.
    AuthorizationCode,
    /// `grant_type=refresh_token`.
    RefreshToken,
    /// RFC 7009 revocation.
    Revocation,
    /// Any other grant (extension grants such as CIBA), identified by its `grant_type`.
    Other(String),
}

/// A form-encoded POST to the token (or revocation) endpoint, before it is sent.
///
/// [`ClientAuthenticator`]s and [`crate::hooks::TokenRequestCustomizer`]s mutate it.
#[derive(Debug, Clone)]
pub struct TokenEndpointRequest {
    /// Request kind.
    pub kind: TokenRequestKind,
    /// Endpoint URL.
    pub url: Url,
    /// Extra headers.
    pub headers: http::HeaderMap,
    /// Form parameters (`application/x-www-form-urlencoded`). Repeated keys are allowed.
    pub form: Vec<(String, String)>,
}

impl TokenEndpointRequest {
    /// Creates a request.
    pub fn new(kind: TokenRequestKind, url: Url) -> Self {
        Self { kind, url, headers: http::HeaderMap::new(), form: Vec::new() }
    }

    /// Appends a form parameter.
    pub fn param(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.form.push((key.into(), value.into()));
        self
    }

    /// Returns the first value of a form parameter.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Encodes the form body.
    pub fn encode_form(&self) -> String {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.form {
            ser.append_pair(k, v);
        }
        ser.finish()
    }
}

/// Token endpoint authentication method names (RFC 7591 §2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEndpointAuthMethod {
    /// HTTP Basic authentication (default).
    #[default]
    ClientSecretBasic,
    /// Credentials in the request body.
    ClientSecretPost,
}

impl TokenEndpointAuthMethod {
    /// Registered name.
    pub fn as_str(&self) -> &'static str {
        match self {
            TokenEndpointAuthMethod::ClientSecretBasic => "client_secret_basic",
            TokenEndpointAuthMethod::ClientSecretPost => "client_secret_post",
        }
    }

    /// Builds the authenticator for this method.
    pub fn authenticator(
        &self,
        client_id: &str,
        secret: SecretString,
    ) -> Result<std::sync::Arc<dyn ClientAuthenticator>> {
        if client_id.is_empty() || secret.expose_secret().is_empty() {
            return Err(Error::Config(
                "client credentials are required: the backend must be a confidential client".into(),
            ));
        }
        Ok(match self {
            TokenEndpointAuthMethod::ClientSecretBasic => {
                std::sync::Arc::new(ClientSecretBasic::new(client_id, secret))
            }
            TokenEndpointAuthMethod::ClientSecretPost => std::sync::Arc::new(ClientSecretPost::new(client_id, secret)),
        })
    }
}

/// Authenticates the client on token endpoint requests.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ClientAuthenticator: MaybeSendSync {
    /// Registered method name (e.g. `client_secret_basic`), checked against AS metadata.
    fn method(&self) -> &str;

    /// Client identifier.
    fn client_id(&self) -> &str;

    /// Adds credentials to the request.
    async fn authenticate(&self, request: &mut TokenEndpointRequest) -> Result<()>;
}

/// `client_secret_basic`.
pub struct ClientSecretBasic {
    client_id: String,
    secret: SecretString,
}

impl std::fmt::Debug for ClientSecretBasic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSecretBasic").field("client_id", &self.client_id).finish_non_exhaustive()
    }
}

impl ClientSecretBasic {
    /// Creates the authenticator.
    pub fn new(client_id: impl Into<String>, secret: SecretString) -> Self {
        Self { client_id: client_id.into(), secret }
    }
}

fn form_encode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ClientAuthenticator for ClientSecretBasic {
    fn method(&self) -> &str {
        "client_secret_basic"
    }

    fn client_id(&self) -> &str {
        &self.client_id
    }

    async fn authenticate(&self, request: &mut TokenEndpointRequest) -> Result<()> {
        use base64::Engine;
        // RFC 6749 §2.3.1: id and secret are form-urlencoded before Base64.
        let credentials = zeroize::Zeroizing::new(format!(
            "{}:{}",
            form_encode(&self.client_id),
            form_encode(self.secret.expose_secret())
        ));
        let encoded = zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes()));
        let mut value = HeaderValue::from_str(&format!("Basic {}", encoded.as_str()))
            .map_err(|_| Error::Config("invalid client credentials".into()))?;
        value.set_sensitive(true);
        request.headers.insert(AUTHORIZATION, value);
        Ok(())
    }
}

/// `client_secret_post`.
pub struct ClientSecretPost {
    client_id: String,
    secret: SecretString,
}

impl std::fmt::Debug for ClientSecretPost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSecretPost").field("client_id", &self.client_id).finish_non_exhaustive()
    }
}

impl ClientSecretPost {
    /// Creates the authenticator.
    pub fn new(client_id: impl Into<String>, secret: SecretString) -> Self {
        Self { client_id: client_id.into(), secret }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ClientAuthenticator for ClientSecretPost {
    fn method(&self) -> &str {
        "client_secret_post"
    }

    fn client_id(&self) -> &str {
        &self.client_id
    }

    async fn authenticate(&self, request: &mut TokenEndpointRequest) -> Result<()> {
        request.param("client_id", self.client_id.clone());
        request.param("client_secret", self.secret.expose_secret().to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> TokenEndpointRequest {
        TokenEndpointRequest::new(TokenRequestKind::AuthorizationCode, Url::parse("https://as.example/token").unwrap())
    }

    #[tokio::test]
    async fn basic_encodes_per_rfc6749() {
        let auth = ClientSecretBasic::new("client id", SecretString::from("s3cr:t+"));
        let mut r = req();
        auth.authenticate(&mut r).await.unwrap();
        let h = r.headers.get(AUTHORIZATION).unwrap();
        assert!(h.is_sensitive());
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(h.to_str().unwrap().strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "client+id:s3cr%3At%2B");
        assert!(r.get("client_secret").is_none());
    }

    #[tokio::test]
    async fn post_adds_form_params() {
        let auth = ClientSecretPost::new("cid", SecretString::from("sec"));
        let mut r = req();
        auth.authenticate(&mut r).await.unwrap();
        assert_eq!(r.get("client_id"), Some("cid"));
        assert_eq!(r.get("client_secret"), Some("sec"));
    }

    #[test]
    fn empty_credentials_are_refused() {
        let m = TokenEndpointAuthMethod::ClientSecretBasic;
        assert!(m.authenticator("cid", SecretString::from("")).is_err());
        assert!(m.authenticator("", SecretString::from("x")).is_err());
        assert!(m.authenticator("cid", SecretString::from("x")).is_ok());
    }
}
