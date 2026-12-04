//! Detection of proxy forwarding loops.
//!
//! Two independent checks:
//! - [`targets_self`]: the resolved destination is this proxy's own listener
//!   (catches HTTP, CONNECT and SOCKS requests aimed at the proxy itself).
//! - [`has_own_via`]: an HTTP request already carries this instance's `Via`
//!   token, meaning it travelled through this proxy before (catches loops via
//!   LAN/public addresses or port forwarding that the address check misses).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::OnceLock;

/// Header name used for loop detection on forwarded HTTP requests.
pub const VIA_HEADER: &str = "Via";

/// Per-process random token identifying this proxy instance in `Via` headers.
pub fn instance_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        // RandomState is seeded from the OS RNG; mix in pid and time for good measure.
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            hasher.write_u128(now.as_nanos());
        }
        format!("chunky-{:016x}", hasher.finish())
    })
}

/// The `Via` value this instance appends to forwarded requests.
pub fn via_value(version: &str) -> String {
    let proto = version.strip_prefix("HTTP/").unwrap_or("1.1");
    format!("{proto} {}", instance_token())
}

/// Returns true if any `Via` header in `headers` contains `token`.
pub fn has_via_token(headers: &str, token: &str) -> bool {
    headers.split("\r\n").any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case(VIA_HEADER)
                && value
                    .split(',')
                    .filter_map(|hop| hop.split_whitespace().nth(1))
                    .any(|by| by == token)
        })
    })
}

/// Returns true if the request already passed through this proxy instance.
pub fn has_own_via(headers: &str) -> bool {
    has_via_token(headers, instance_token())
}

/// Returns true if connecting to `ip:port` would reach the listener bound on
/// `listen_host:listen_port`.
pub fn targets_self(ip: IpAddr, port: u16, listen_host: &str, listen_port: u16) -> bool {
    if port != listen_port {
        return false;
    }
    let ip = canonical(ip);
    let Ok(listen_ip) = listen_host.trim_matches(['[', ']']).parse::<IpAddr>() else {
        // Hostname listener (e.g. "localhost"): be conservative and treat loopback as self.
        return ip.is_loopback() || ip.is_unspecified();
    };
    let listen_ip = canonical(listen_ip);
    if listen_ip.is_unspecified() {
        // Bound on all interfaces: every loopback/unspecified destination hits us.
        return ip.is_loopback() || ip.is_unspecified();
    }
    // Connecting to 0.0.0.0 / :: reaches localhost.
    ip == listen_ip || (ip.is_unspecified() && listen_ip.is_loopback())
}

/// Returns true if any of `ips` on `port` targets this proxy's listener.
pub fn any_targets_self(ips: &[IpAddr], port: u16, listen_host: &str, listen_port: u16) -> bool {
    ips.iter()
        .any(|&ip| targets_self(ip, port, listen_host, listen_port))
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn different_port_is_never_self() {
        assert!(!targets_self(ip("127.0.0.1"), 8001, "127.0.0.1", 8000));
        assert!(!targets_self(ip("127.0.0.1"), 8001, "0.0.0.0", 8000));
    }

    #[test]
    fn loopback_listener() {
        assert!(targets_self(ip("127.0.0.1"), 8000, "127.0.0.1", 8000));
        assert!(targets_self(ip("0.0.0.0"), 8000, "127.0.0.1", 8000));
        assert!(targets_self(
            ip("::ffff:127.0.0.1"),
            8000,
            "127.0.0.1",
            8000
        ));
        assert!(!targets_self(ip("127.0.0.2"), 8000, "127.0.0.1", 8000));
        assert!(!targets_self(ip("93.184.216.34"), 8000, "127.0.0.1", 8000));
    }

    #[test]
    fn wildcard_listener() {
        assert!(targets_self(ip("127.0.0.1"), 8000, "0.0.0.0", 8000));
        assert!(targets_self(ip("127.5.5.5"), 8000, "0.0.0.0", 8000));
        assert!(targets_self(ip("::1"), 8000, "::", 8000));
        assert!(targets_self(ip("0.0.0.0"), 8000, "[::]", 8000));
        assert!(!targets_self(ip("93.184.216.34"), 8000, "0.0.0.0", 8000));
    }

    #[test]
    fn specific_lan_listener() {
        assert!(targets_self(ip("192.168.1.5"), 8000, "192.168.1.5", 8000));
        assert!(!targets_self(ip("127.0.0.1"), 8000, "192.168.1.5", 8000));
        assert!(!targets_self(ip("0.0.0.0"), 8000, "192.168.1.5", 8000));
    }

    #[test]
    fn hostname_listener_treats_loopback_as_self() {
        assert!(targets_self(ip("127.0.0.1"), 8000, "localhost", 8000));
        assert!(!targets_self(ip("10.0.0.1"), 8000, "localhost", 8000));
    }

    #[test]
    fn any_targets_self_checks_all_addresses() {
        let ips = [ip("93.184.216.34"), ip("127.0.0.1")];
        assert!(any_targets_self(&ips, 8000, "0.0.0.0", 8000));
        assert!(!any_targets_self(&ips[..1], 8000, "0.0.0.0", 8000));
        assert!(!any_targets_self(&[], 8000, "0.0.0.0", 8000));
    }

    #[test]
    fn instance_token_is_stable_and_prefixed() {
        assert_eq!(instance_token(), instance_token());
        assert!(instance_token().starts_with("chunky-"));
    }

    #[test]
    fn via_value_uses_request_protocol_version() {
        assert_eq!(via_value("HTTP/1.0"), format!("1.0 {}", instance_token()));
        assert_eq!(via_value("HTTP/1.1"), format!("1.1 {}", instance_token()));
    }

    #[test]
    fn detects_own_token_in_via_header() {
        let tok = "chunky-abc";
        assert!(has_via_token("Host: x\r\nVia: 1.1 chunky-abc\r\n", tok));
        assert!(has_via_token("via:1.0 squid, 1.1 chunky-abc (x)\r\n", tok));
        assert!(has_via_token(
            "Via: 1.1 other\r\nVIA: 1.1 chunky-abc\r\n",
            tok
        ));
    }

    #[test]
    fn ignores_foreign_or_partial_tokens() {
        let tok = "chunky-abc";
        assert!(!has_via_token("Host: x\r\n", tok));
        assert!(!has_via_token("Via: 1.1 chunky-abcd\r\n", tok));
        assert!(!has_via_token("Via: 1.1 other-proxy\r\n", tok));
        assert!(!has_via_token("X-Via: 1.1 chunky-abc\r\n", tok));
        assert!(!has_via_token(
            "Referer: http://x/?Via: 1.1 chunky-abc\r\n",
            tok
        ));
    }

    #[test]
    fn has_own_via_matches_this_instance_only() {
        let own = format!("Via: {}\r\n", via_value("HTTP/1.1"));
        assert!(has_own_via(&own));
        assert!(!has_own_via("Via: 1.1 chunky-0000000000000000\r\n"));
    }
}
