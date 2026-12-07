//! `return_to` validation (open redirect and allow-list bypass).
#![no_main]

use baffao_core::utils::{is_safe_relative_path, validate_return_to};
use libfuzzer_sys::fuzz_target;
use url::Url;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else { return };
    let allowed = ["/app".to_owned(), "/account/settings/".to_owned()];
    let Some(accepted) = validate_return_to(input, &allowed) else { return };
    assert!(is_safe_relative_path(&accepted));
    let base = Url::parse("https://baffao.invalid/").unwrap();
    let target = base.join(&accepted).expect("accepted paths resolve");
    assert_eq!(target.origin(), base.origin(), "{input:?} leaves the origin");
    let path = target.path();
    assert!(
        path == "/app"
            || path.starts_with("/app/")
            || path == "/account/settings"
            || path.starts_with("/account/settings/"),
        "{input:?} resolves outside the allow-list: {path}"
    );
});
