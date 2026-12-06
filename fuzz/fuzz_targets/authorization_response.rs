//! Redirect URI query parsing (`code`, `state`, `iss`, `error`).
#![no_main]

use baffao_core::auth::AuthorizationResponse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(query) = std::str::from_utf8(data) else { return };
    let _ = AuthorizationResponse::from_query(query);
});
