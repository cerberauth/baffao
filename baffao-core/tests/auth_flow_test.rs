//! Plain authorization code + PKCE flow against a mock authorization server:
//! discovery → authorization request → callback validation → code exchange → ID Token
//! validation → refresh (with down-scoping) → revocation.

#[path = "common/mock_as.rs"]
mod mock_as;

use std::sync::Arc;
use std::time::Duration;

use baffao_core::auth::{AuthorizationResponse, OAuthClient, OAuthClientConfig};
use baffao_core::auth_server::{AuthorizationServerMetadata, DiscoveryKind, MetadataPolicy};
use baffao_core::client_auth::TokenEndpointAuthMethod;
use baffao_core::http_client::{HttpClient, ReqwestHttpClient};
use baffao_core::jwk::{allowed_algorithms, JwksCache};
use baffao_core::oidc::{IdTokenCheck, IdTokenValidator};
use baffao_core::secret::{ExposeSecret, SecretString};
use baffao_core::token::ScopeSet;
use mock_as::{MockAs, CLIENT_ID, CLIENT_SECRET};

struct Setup {
    mock: MockAs,
    client: OAuthClient,
    validator: IdTokenValidator,
}

async fn setup(method: TokenEndpointAuthMethod) -> Setup {
    let mock = MockAs::start().await;
    let http: Arc<dyn HttpClient> = Arc::new(ReqwestHttpClient::new(Duration::from_secs(5), false).unwrap());
    let issuer = mock.issuer();
    let metadata =
        AuthorizationServerMetadata::discover(http.as_ref(), &issuer, DiscoveryKind::OpenIdConnect).await.unwrap();
    // http is only accepted with the development policy.
    assert!(metadata.validate(&issuer, MetadataPolicy::default()).is_err());
    metadata.validate(&issuer, MetadataPolicy { allow_http: true }).unwrap();
    let algs = allowed_algorithms(&[], metadata.id_token_signing_alg_values_supported.as_deref()).unwrap();
    let jwks = Arc::new(JwksCache::new(http.clone(), metadata.jwks_uri.clone().unwrap()));
    let validator = IdTokenValidator::new(issuer.clone(), CLIENT_ID, algs, jwks).unwrap();
    let client = OAuthClient::new(
        OAuthClientConfig {
            redirect_uri: url::Url::parse("https://app.example/baffao/auth/callback").unwrap(),
            scope: ScopeSet::parse("openid orders profile"),
            resources: vec![],
            default_resource: None,
            extra_authorization_params: vec![],
            default_access_token_lifetime: time::Duration::seconds(300),
            accepted_token_types: vec!["Bearer".into()],
        },
        Arc::new(metadata),
        http,
        method.authenticator(CLIENT_ID, SecretString::from(CLIENT_SECRET)).unwrap(),
    )
    .unwrap();
    Setup { mock, client, validator }
}

#[tokio::test]
async fn pkce_flow_end_to_end() {
    for method in [TokenEndpointAuthMethod::ClientSecretBasic, TokenEndpointAuthMethod::ClientSecretPost] {
        let Setup { mock, client, validator } = setup(method).await;
        let request = client.authorization_request(Some("/after".into())).unwrap();
        let tx = request.transaction;
        let query = mock.approve(request.url.as_str());
        let response = AuthorizationResponse::from_query(&query).unwrap();
        let code = client.validate_authorization_response(&tx, &response).unwrap();
        let tokens = client.exchange_code(&code, &tx).await.unwrap();
        assert_eq!(mock.with(|s| s.token_auth_seen.last().cloned()).unwrap(), method.as_str());
        assert_eq!(tokens.access_token.scope.to_string(), "openid orders profile");
        let id_token = tokens.id_token.as_ref().unwrap();
        let claims = validator
            .validate(
                id_token.expose_secret(),
                IdTokenCheck {
                    nonce: tx.nonce.as_deref(),
                    access_token: Some(tokens.access_token.secret()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-123");
        assert_eq!(claims.sid.as_deref(), Some("op-session-1"));

        // Code is single use.
        assert!(client.exchange_code(&code, &tx).await.unwrap_err().is_invalid_grant());

        // Down-scoped refresh.
        let rt = tokens.refresh_token.unwrap();
        let narrowed = ScopeSet::parse("orders");
        let refreshed = client
            .refresh(&rt, Some(&narrowed), Some("https://orders.example"), &tokens.access_token.scope)
            .await
            .unwrap();
        assert_eq!(refreshed.access_token.scope, narrowed);
        assert_eq!(refreshed.access_token.resource.as_deref(), Some("https://orders.example"));
        let issued = mock.introspect(refreshed.access_token.secret()).unwrap();
        assert_eq!(issued.scope, "orders");
        assert_eq!(issued.resource.as_deref(), Some("https://orders.example"));

        // Rotation: the old refresh token is now invalid.
        assert!(client.refresh(&rt, None, None, &tokens.access_token.scope).await.unwrap_err().is_invalid_grant());

        // Revocation.
        let new_rt = refreshed.refresh_token.unwrap();
        assert!(client.revoke(&new_rt.value, "refresh_token").await.unwrap());
        assert!(mock.with(|s| s.revoked.contains(&new_rt.value.expose_secret().to_owned())));
    }
}

#[tokio::test]
async fn wrong_pkce_verifier_is_rejected_by_the_as() {
    let Setup { mock, client, .. } = setup(TokenEndpointAuthMethod::ClientSecretBasic).await;
    let request = client.authorization_request(None).unwrap();
    let mut tx = request.transaction;
    let query = mock.approve(request.url.as_str());
    let code =
        client.validate_authorization_response(&tx, &AuthorizationResponse::from_query(&query).unwrap()).unwrap();
    tx.pkce_verifier = SecretString::from("a".repeat(43));
    assert!(client.exchange_code(&code, &tx).await.unwrap_err().is_invalid_grant());
}

#[tokio::test]
async fn missing_scope_in_response_records_requested_scope() {
    let Setup { mock, client, .. } = setup(TokenEndpointAuthMethod::ClientSecretBasic).await;
    mock.with(|s| s.omit_scope = true);
    let request = client.authorization_request(None).unwrap();
    let tx = request.transaction;
    let query = mock.approve(request.url.as_str());
    let code =
        client.validate_authorization_response(&tx, &AuthorizationResponse::from_query(&query).unwrap()).unwrap();
    let tokens = client.exchange_code(&code, &tx).await.unwrap();
    assert!(!tokens.scope_in_response);
    assert_eq!(tokens.access_token.scope, ScopeSet::parse("openid orders profile"));
}

#[tokio::test]
async fn refresh_expiry_is_recorded() {
    let Setup { mock, client, .. } = setup(TokenEndpointAuthMethod::ClientSecretBasic).await;
    mock.with(|s| s.refresh_expires_in = Some(1800));
    let request = client.authorization_request(None).unwrap();
    let tx = request.transaction;
    let query = mock.approve(request.url.as_str());
    let code =
        client.validate_authorization_response(&tx, &AuthorizationResponse::from_query(&query).unwrap()).unwrap();
    let tokens = client.exchange_code(&code, &tx).await.unwrap();
    let exp = tokens.refresh_token.unwrap().expires_at.unwrap();
    let delta = (exp - time::OffsetDateTime::now_utc()).whole_seconds();
    assert!((1790..=1800).contains(&delta));
}
