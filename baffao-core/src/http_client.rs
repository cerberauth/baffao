//! HTTP client abstraction used to talk to the authorization server.
//!
//! Hosts provide an implementation of [`HttpClient`]; [`ReqwestHttpClient`] is the
//! default (feature `reqwest`). Implementations MUST NOT follow redirects: discovery,
//! token, revocation, JWKS and UserInfo endpoints are never expected to redirect, and
//! following redirects could leak client credentials.

use crate::error::Result;
use crate::MaybeSendSync;

/// Outgoing request.
pub type HttpRequest = http::Request<Vec<u8>>;
/// Incoming response.
pub type HttpResponse = http::Response<Vec<u8>>;

/// Maximum response body size accepted from the authorization server.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Minimal async HTTP client.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait HttpClient: MaybeSendSync {
    /// Executes the request and returns the full response.
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse>;
}

#[cfg(feature = "reqwest")]
pub use self::reqwest_impl::ReqwestHttpClient;

#[cfg(feature = "reqwest")]
mod reqwest_impl {
    use std::time::Duration;

    use super::{HttpClient, HttpRequest, HttpResponse, MAX_RESPONSE_BYTES};
    use crate::error::{Error, Result};

    /// [`HttpClient`] backed by `reqwest`: no redirects, bounded response size.
    #[derive(Debug, Clone)]
    pub struct ReqwestHttpClient {
        client: reqwest::Client,
        max_response_bytes: usize,
    }

    impl ReqwestHttpClient {
        /// Creates a client. When `https_only` is set, plain `http` URLs are refused.
        pub fn new(timeout: Duration, https_only: bool) -> Result<Self> {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .https_only(https_only)
                .timeout(timeout)
                .connect_timeout(Duration::from_secs(10))
                .user_agent(concat!("baffao/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| Error::Http(e.to_string()))?;
            Ok(Self { client, max_response_bytes: MAX_RESPONSE_BYTES })
        }

        /// Wraps an existing client (e.g. configured for mTLS). The client must not follow
        /// redirects.
        pub fn from_client(client: reqwest::Client) -> Self {
            Self { client, max_response_bytes: MAX_RESPONSE_BYTES }
        }
    }

    #[async_trait::async_trait]
    impl HttpClient for ReqwestHttpClient {
        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
            let request =
                reqwest::Request::try_from(request.map(reqwest::Body::from)).map_err(|e| Error::Http(e.to_string()))?;
            let mut response = self.client.execute(request).await.map_err(|e| Error::Http(e.to_string()))?;
            if response.content_length().unwrap_or(0) as usize > self.max_response_bytes {
                return Err(Error::Http("response too large".into()));
            }
            let mut builder = http::Response::builder().status(response.status());
            for (name, value) in response.headers() {
                builder = builder.header(name, value);
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| Error::Http(e.to_string()))? {
                if body.len() + chunk.len() > self.max_response_bytes {
                    return Err(Error::Http("response too large".into()));
                }
                body.extend_from_slice(&chunk);
            }
            builder.body(body).map_err(|e| Error::Http(e.to_string()))
        }
    }
}
