//! Pluggable login methods.
//!
//! The authorization code flow is built in. Additional methods (for example
//! decoupled/backchannel authentication) implement [`LoginMethod`]: their routes are
//! mounted at `{base_path}/auth/login/{name}`, behind the CSRF defense and the
//! `Cache-Control: no-store` / `Referrer-Policy` headers of the auth endpoints. They
//! obtain tokens with [`crate::Backend::oauth`] (e.g.
//! [`baffao_core::auth::OAuthClient::token_request`]) and create the session with
//! [`crate::Backend::establish_session`].

use crate::state::Backend;

/// A login method contributed by another crate.
pub trait LoginMethod: Send + Sync + 'static {
    /// Path segment (`[a-z0-9-]+`).
    fn name(&self) -> &str;

    /// Routes of the method; paths are relative to `{base_path}/auth/login/{name}`.
    fn router(&self, backend: Backend) -> axum::Router;
}
