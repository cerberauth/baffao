//! Negative tests for ID Token and logout token validation.

#[path = "common/mock_as.rs"]
mod mock_as;

use std::sync::Arc;
use std::time::Duration;

use baffao_core::http_client::{HttpClient, ReqwestHttpClient};
use baffao_core::jwk::{JwksCache, ASYMMETRIC_ALGORITHMS};
use baffao_core::oidc::{half_hash, IdTokenCheck, IdTokenValidator, BACKCHANNEL_LOGOUT_EVENT};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use mock_as::{other_signing_key, sign, signing_key, MockAs, CLIENT_ID, KID};
use serde_json::{json, Value};

async fn validator() -> (MockAs, IdTokenValidator) {
    let mock = MockAs::start().await;
    let http: Arc<dyn HttpClient> = Arc::new(ReqwestHttpClient::new(Duration::from_secs(5), false).unwrap());
    let jwks_uri = url::Url::parse(&format!("{}/jwks", mock.issuer())).unwrap();
    let jwks = Arc::new(JwksCache::new(http, jwks_uri));
    let v = IdTokenValidator::new(mock.issuer(), CLIENT_ID, ASYMMETRIC_ALGORITHMS.to_vec(), jwks).unwrap();
    (mock, v)
}

type Mutation = Box<dyn Fn(&mut Value)>;

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn claims(iss: &str) -> Value {
    json!({"iss": iss, "aud": CLIENT_ID, "sub": "user-123", "iat": now(), "exp": now() + 300, "nonce": "n-1"})
}

fn check() -> IdTokenCheck<'static> {
    IdTokenCheck { nonce: Some("n-1"), ..Default::default() }
}

#[tokio::test]
async fn valid_id_token() {
    let (mock, v) = validator().await;
    let t = sign(claims(&mock.issuer()), &signing_key(), Some(KID));
    assert_eq!(v.validate(&t, check()).await.unwrap().sub, "user-123");
}

#[tokio::test]
async fn rejects_tampered_claims() {
    let (mock, v) = validator().await;
    let iss = mock.issuer();
    let cases: Vec<(&str, Mutation)> = vec![
        ("wrong nonce", Box::new(|c| c["nonce"] = "other".into())),
        (
            "missing nonce",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("nonce");
            }),
        ),
        ("wrong audience", Box::new(|c| c["aud"] = "someone-else".into())),
        ("wrong issuer", Box::new(|c| c["iss"] = "https://evil.example".into())),
        (
            "expired",
            Box::new(|c| {
                c["exp"] = (now() - 3600).into();
                c["iat"] = (now() - 7200).into();
            }),
        ),
        ("iat in the future", Box::new(|c| c["iat"] = (now() + 3600).into())),
        (
            "missing sub",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("sub");
            }),
        ),
        ("multi aud without azp", Box::new(|c| c["aud"] = json!([CLIENT_ID, "other"]))),
        ("wrong azp", Box::new(|c| c["azp"] = "other".into())),
    ];
    for (name, mutate) in cases {
        let mut c = claims(&iss);
        mutate(&mut c);
        let t = sign(c, &signing_key(), Some(KID));
        assert!(v.validate(&t, check()).await.is_err(), "{name} must be rejected");
    }
    // Multiple audiences with a correct azp are fine.
    let mut c = claims(&iss);
    c["aud"] = json!([CLIENT_ID, "other"]);
    c["azp"] = CLIENT_ID.into();
    assert!(v.validate(&sign(c, &signing_key(), Some(KID)), check()).await.is_ok());
}

#[tokio::test]
async fn rejects_wrong_key_and_symmetric_algorithms() {
    let (mock, v) = validator().await;
    let iss = mock.issuer();
    // Signed with an unknown key under a known kid.
    let t = sign(claims(&iss), &other_signing_key(), Some(KID));
    assert!(v.validate(&t, check()).await.is_err());
    // Unknown kid.
    let t = sign(claims(&iss), &signing_key(), Some("unknown"));
    assert!(v.validate(&t, check()).await.is_err());
    // HS256 with the public key bytes as secret (algorithm confusion).
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(KID.into());
    let t = encode(&header, &claims(&iss), &EncodingKey::from_secret(mock_as::public_x().as_bytes()).unwrap()).unwrap();
    assert!(v.validate(&t, check()).await.is_err());
    // alg=none.
    let unsigned = format!(
        "{}.{}.",
        baffao_core::crypto::b64url_encode(br#"{"alg":"none"}"#),
        baffao_core::crypto::b64url_encode(claims(&iss).to_string().as_bytes())
    );
    assert!(v.validate(&unsigned, check()).await.is_err());
}

#[tokio::test]
async fn at_hash_and_subject_checks() {
    let (mock, v) = validator().await;
    let mut c = claims(&mock.issuer());
    c["at_hash"] = half_hash(Algorithm::EdDSA, b"the-access-token").into();
    let t = sign(c, &signing_key(), Some(KID));
    let ok = IdTokenCheck { access_token: Some("the-access-token"), ..check() };
    assert!(v.validate(&t, ok).await.is_ok());
    let bad = IdTokenCheck { access_token: Some("another-token"), ..check() };
    assert!(v.validate(&t, bad).await.is_err());
    let other_sub = IdTokenCheck { subject: Some("someone-else"), ..check() };
    assert!(v.validate(&t, other_sub).await.is_err());
}

#[tokio::test]
async fn logout_tokens() {
    let (mock, v) = validator().await;
    let iss = mock.issuer();
    let base = json!({
        "iss": iss, "aud": CLIENT_ID, "iat": now(), "exp": now() + 120, "jti": "jti-1",
        "sid": "op-session-1", "events": {BACKCHANNEL_LOGOUT_EVENT: {}}
    });
    let t = sign(base.clone(), &signing_key(), Some(KID));
    let claims = v.validate_logout_token(&t).await.unwrap();
    assert_eq!(claims.sid.as_deref(), Some("op-session-1"));

    let mut with_nonce = base.clone();
    with_nonce["nonce"] = "x".into();
    assert!(v.validate_logout_token(&sign(with_nonce, &signing_key(), Some(KID))).await.is_err());
    let mut no_event = base.clone();
    no_event["events"] = json!({});
    assert!(v.validate_logout_token(&sign(no_event, &signing_key(), Some(KID))).await.is_err());
    let mut no_sid = base.clone();
    no_sid.as_object_mut().unwrap().remove("sid");
    assert!(v.validate_logout_token(&sign(no_sid, &signing_key(), Some(KID))).await.is_err());
    let mut no_jti = base;
    no_jti.as_object_mut().unwrap().remove("jti");
    assert!(v.validate_logout_token(&sign(no_jti, &signing_key(), Some(KID))).await.is_err());
}
