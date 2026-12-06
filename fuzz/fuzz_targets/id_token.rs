//! ID Token and back-channel logout token parsing and validation. Input: a compact JWS.
#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};

use baffao_core::http_client::{HttpClient, HttpRequest, HttpResponse};
use baffao_core::jwk::{JwksCache, ASYMMETRIC_ALGORITHMS};
use baffao_core::oidc::{IdTokenCheck, IdTokenValidator};
use baffao_core::{Error, Result};
use libfuzzer_sys::fuzz_target;

struct Offline;

#[async_trait::async_trait]
impl HttpClient for Offline {
    async fn execute(&self, _: HttpRequest) -> Result<HttpResponse> {
        Err(Error::Http("offline".into()))
    }
}

/// The validator never awaits real I/O here (the HTTP client fails immediately).
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

static VALIDATOR: LazyLock<IdTokenValidator> = LazyLock::new(|| {
    let x = include_str!("../../baffao-core/tests/fixtures/ed25519.x").trim();
    let set = serde_json::from_value(serde_json::json!({"keys": [
        {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "test-key", "use": "sig", "alg": "EdDSA"},
        {"kty": "RSA", "kid": "enc-key", "use": "enc", "n": "AQAB", "e": "AQAB"}
    ]}))
    .unwrap();
    let jwks = JwksCache::with_keys(Arc::new(Offline), "https://as.example/jwks".parse().unwrap(), set)
        .min_refresh_interval(time::Duration::days(365));
    IdTokenValidator::new("https://as.example", "baffao-client", ASYMMETRIC_ALGORITHMS.to_vec(), Arc::new(jwks))
        .unwrap()
});

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else { return };
    let check = IdTokenCheck { nonce: Some("n-1"), access_token: Some("at"), code: Some("code"), subject: None };
    // Nothing the fuzzer produces carries a valid signature.
    assert!(block_on(VALIDATOR.validate(token, check)).is_err());
    assert!(block_on(VALIDATOR.validate_logout_token(token)).is_err());
});
