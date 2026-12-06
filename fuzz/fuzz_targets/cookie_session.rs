//! Cookie parsing and chunk reassembly of cookie-mode sessions.
//!
//! Each input is used twice: as a raw `Cookie` header, and spliced into the header of a
//! valid multi-chunk session (first two bytes: offset). A tampered header must never load
//! a session other than the original one.
#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};

use baffao_core::cookies::{read_cookie, CookieSettings};
use baffao_core::crypto::KeyRing;
use baffao_core::secret::SecretString;
use baffao_core::session::{CookieSessionStore, Session, SessionStore};
use baffao_core::store::MemoryStore;
use baffao_core::token::{AccessToken, RefreshToken, ScopeSet};
use http::header::COOKIE;
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use time::OffsetDateTime;

/// `MemoryStore` futures complete immediately.
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Fixture {
    store: CookieSessionStore,
    session_id: String,
    header: String,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let store = CookieSessionStore::new(
        Arc::new(MemoryStore::new(1000)),
        Arc::new(KeyRing::ephemeral()),
        CookieSettings::session_default(),
        4,
    );
    let now = OffsetDateTime::now_utc();
    let token = AccessToken {
        value: SecretString::from("at"),
        token_type: "Bearer".into(),
        issued_at: now,
        expires_at: now + time::Duration::hours(1),
        scope: ScopeSet::parse("openid"),
        resource: None,
    };
    let refresh = RefreshToken { value: SecretString::from("rt"), expires_at: None };
    let mut session = Session::new(token, Some(refresh), now + time::Duration::days(365));
    // Large enough to span several chunks.
    session.claims.insert("pad".into(), "x".repeat(5000).into());
    let cookies = block_on(store.save(&session)).unwrap();
    let header = cookies
        .iter()
        .filter(|c| !c.value().is_empty())
        .map(|c| format!("{}={}", c.name(), c.value()))
        .collect::<Vec<_>>()
        .join("; ");
    Fixture { store, session_id: session.id, header }
});

fn load(header: &str) -> Option<Session> {
    let value = HeaderValue::from_str(header).ok()?;
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, value);
    let _ = read_cookie(&headers, "__Host-Http-baffao-session");
    block_on(FIXTURE.store.load(&headers)).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let fixture = &*FIXTURE;
    if let Ok(raw) = std::str::from_utf8(data) {
        assert!(load(raw).is_none_or(|s| s.id == fixture.session_id), "forged session accepted");
    }
    let [a, b, rest @ ..] = data else { return };
    let Ok(patch) = std::str::from_utf8(rest) else { return };
    let at = usize::from(u16::from_le_bytes([*a, *b])) % (fixture.header.len() + 1);
    let mut header = fixture.header.clone();
    let end = (at + patch.len()).min(header.len());
    header.replace_range(at..end, patch);
    if let Some(s) = load(&header) {
        assert_eq!(s.id, fixture.session_id, "tampered cookie loaded another session");
    }
});
