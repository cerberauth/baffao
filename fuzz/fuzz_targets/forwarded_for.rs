//! `X-Forwarded-For` parsing through trusted proxies. Input: `<peer ip>\n<header value>`.
#![no_main]

use std::net::IpAddr;
use std::sync::LazyLock;

use baffao_backend::resolve_client_ip;
use ipnet::IpNet;
use libfuzzer_sys::fuzz_target;

static TRUSTED: LazyLock<Vec<IpNet>> =
    LazyLock::new(|| vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()]);

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else { return };
    let (peer, xff) = input.split_once('\n').unwrap_or((input, ""));
    let Ok(peer) = peer.trim().parse::<IpAddr>() else { return };
    let xff = (!xff.is_empty()).then_some(xff);
    let ip = resolve_client_ip(Some(peer), xff, &TRUSTED).expect("a peer always yields an address");
    let trusted = |ip: &IpAddr| TRUSTED.iter().any(|n| n.contains(ip));
    if !trusted(&peer) {
        assert_eq!(ip, peer, "forwarding headers from an untrusted peer were used");
    } else if ip != peer {
        let hops: Vec<IpAddr> = xff.unwrap_or("").split(',').filter_map(|h| h.trim().parse().ok()).collect();
        assert!(hops.contains(&ip), "{ip} does not come from the header");
    }
});
