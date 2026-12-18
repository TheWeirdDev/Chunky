# Unreleased
- Add unprivileged zero-copy SNI spoofing (`--fake-sni-mode zerocopy`, Linux and Android): the decoy ClientHello is sent from shared pages with a low TTL (`--fake-ttl`) or a TCP MD5 signature (`--fake-md5`), then the real bytes are swapped in for the kernel's retransmission. No `CAP_NET_RAW` needed
- `--fake-sni-mode inject` (the default) keeps the existing `AF_PACKET` injection unchanged
- With `--fake-sni-mode zerocopy`, `--split-sni` splits the part of the ClientHello after the decoy at SNI/ECH boundaries and into `--chunk-size` records, so a real SNI past the decoy is not sent whole

# 0.2.2
- Fix a forwarding loop where a request targeting the proxy itself (e.g. `GET /` with `Host: 127.0.0.1:8000`) was proxied back into the proxy, flooding connections until timeouts or file descriptor exhaustion
- Reject HTTP, CONNECT and SOCKS destinations that resolve to the proxy's own listen address with `508 Loop Detected` (SOCKS: failure reply)
- Add a per-instance `Via` header to forwarded HTTP requests and reject requests that already passed through this proxy

# 0.2.1
- Fix `Too many open files` crash: transient `accept()` errors (`EMFILE`, `ENFILE`, ...) are retried with backoff instead of stopping the proxy
- Close both sockets as soon as either tunnel direction fails; close idle tunnels (`--idle-timeout`) and stalled handshakes (`--handshake-timeout`)
- Cap concurrent connections (`--max-connections`, derived from the open file limit by default) and raise the soft `RLIMIT_NOFILE` to the hard limit at startup
- Fix a pending SNI-spoof entry leak when a connection attempt is cancelled

# 0.2.0
- Add unified HTTP(S) + SOCKS4/4a + SOCKS5 auto-detection on a single listening port
- Support all HTTP methods (`POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, etc.) and strip proxy-only headers
- Add HTTP Basic and SOCKS5 username/password authentication (`--auth`)
- Add PAC (`FindProxyForURL`) HTTP endpoint (`/proxy.pac`, `--pac-path`, `--no-pac`, `--pac-proxy`)
- Add TOML configuration (`--config`) and `SIGHUP` hot-reload
- Add SNI (`0x0000`) and ECH (`0xfe0d`) boundary TLS ClientHello splitting with `TCP_NODELAY` (`--split-sni`)
- Add `--fake-ttl`, `--fake-bad-checksum`, IPv6 support, and dynamic multi-interface routing to SNI spoofing
- Add DNS cache TTL + bounded LRU eviction (`--dns-cache-ttl`, `--dns-cache-capacity`), DoH/DoT `--dns-bootstrap` IPs, concurrent DoH `A`/`AAAA` queries, multi-server TCP/UDP fallback, and RFC 8305 Happy Eyeballs connection racing
- Add allowlist (`evade`) rule mode (`--rule-mode evade`, `--evade-ip`, `--evade-domain`, `--evade-tld`, `--evade-geoip`, `--evade-file`)
- Add bypass lists: matched destinations are still proxied but skip chunking and SNI spoofing
- Match bypass rules by IP/CIDR, exact or wildcard domain, top-level domain, and GeoIP country
- Load rules from the command line or a `--bypass-file`, with optional `--bypass-private` ranges
- GeoIP support is behind the `geoip` feature so the database and dependency stay optional

# 0.1.0
- Initial release

# 0.1.2
- Use vendored openssl

# 0.1.3
- Add tcp dns server support

# 0.1.4
- Add udp dns server support

# 0.1.5
- Add DNS-over-HTTPS upstream via -H
- Add -6/--prefer-ipv6 and -4/--prefer-ipv4 (mutually exclusive)
- Try the next resolved address when a DoH server or the target host fails, with a 5 second connect timeout
- Order addresses IPv4 first by default, so unreachable IPv6 addresses don't cost a timeout
- Add --fake-sni to spoof the SNI with a fake ClientHello sent before the real one, which turns chunking off. Needs CAP_NET_RAW, and checked at startup
- Only the client's TLS ClientHello is chunked; server replies are forwarded unchanged
- Return errors instead of panicking on malformed request lines, and stop spinning when a client disconnects before sending a request
- Refactor DNS and HTTP code and add unit tests
