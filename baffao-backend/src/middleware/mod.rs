//! Middleware: CSRF defense, request policies.

pub(crate) mod csrf;
pub(crate) mod policy;

/// Session loaded by a middleware, reused by handlers to avoid loading it twice.
#[derive(Clone)]
pub(crate) struct LoadedSession(pub Option<baffao_core::session::Session>);
