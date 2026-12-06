//! Client IP resolution through trusted reverse proxies.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use ipnet::IpNet;

use crate::state::Backend;

/// Client IP address of the request, resolved by the backend middleware.
///
/// When the TCP peer is a trusted proxy, `X-Forwarded-For` is walked from right to left
/// and the first untrusted address is used. Otherwise the peer address is used and
/// forwarding headers are ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientIp(pub Option<IpAddr>);

/// Resolves the client IP from the TCP peer address, the (comma-joined) `X-Forwarded-For`
/// values and the trusted proxy networks. Forwarding headers are only read when the peer
/// is trusted.
pub fn resolve(peer: Option<IpAddr>, xff: Option<&str>, trusted: &[IpNet]) -> Option<IpAddr> {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    let peer = peer?;
    if !is_trusted(&peer) {
        return Some(peer);
    }
    let Some(xff) = xff else { return Some(peer) };
    let mut last = peer;
    for hop in xff.rsplit(',').map(str::trim) {
        match hop.parse::<IpAddr>() {
            Ok(ip) if is_trusted(&ip) => last = ip,
            Ok(ip) => return Some(ip),
            // Malformed entry: stop at the last trusted hop.
            Err(_) => return Some(last),
        }
    }
    Some(last)
}

pub(crate) async fn client_ip_middleware(State(backend): State<Backend>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let xff =
        req.headers().get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
    let ip = resolve(peer, (!xff.is_empty()).then_some(xff.as_str()), &backend.config().http.trusted_proxies);
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(parts.extensions.get::<ClientIp>().copied().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_ignores_xff() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(resolve(Some(peer), Some("1.1.1.1"), &[]), Some(peer));
    }

    #[test]
    fn trusted_chain() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(
            resolve(Some(peer), Some("6.6.6.6, 198.51.100.7, 10.0.0.5"), &trusted),
            Some("198.51.100.7".parse().unwrap())
        );
        assert_eq!(resolve(Some(peer), None, &trusted), Some(peer));
        assert_eq!(resolve(Some(peer), Some("garbage"), &trusted), Some(peer));
    }
}
