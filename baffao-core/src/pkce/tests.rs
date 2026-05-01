use super::*;

#[test]
fn rfc7636_appendix_b_vector() {
    assert_eq!(
        s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn generated_verifier_is_valid_and_matches_challenge() {
    let pkce = Pkce::generate();
    assert!(is_valid_verifier(pkce.verifier()));
    assert_eq!(pkce.verifier().expose_secret().len(), 43);
    assert_eq!(pkce.challenge(), s256_challenge(pkce.verifier().expose_secret()));
}

#[test]
fn verifiers_are_unique() {
    let a = Pkce::generate();
    let b = Pkce::generate();
    assert_ne!(a.verifier().expose_secret(), b.verifier().expose_secret());
}

#[test]
fn verifier_syntax() {
    assert!(!is_valid_verifier(&SecretString::from("short")));
    assert!(!is_valid_verifier(&SecretString::from("a".repeat(129))));
    assert!(!is_valid_verifier(&SecretString::from(format!("{}=", "a".repeat(43)))));
    assert!(is_valid_verifier(&SecretString::from("a-._~".repeat(9))));
}

#[test]
fn only_s256_is_supported() {
    assert_eq!(CODE_CHALLENGE_METHOD, "S256");
}
