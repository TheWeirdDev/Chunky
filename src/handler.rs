use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{
    self, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::bypass::{BypassList, EvadePolicy};
use crate::config::{Credential, TlsSettings};
use crate::dns::CachedResolver;
use crate::first_record::{
    read_first_record, send_first_record, FirstRead, FirstRecord, TunnelWriter,
};
use crate::http;
use crate::limits::{with_timeout, Activity, ConnectionLimits, IdleGuard};
use crate::loop_guard;
use crate::pac;
use crate::socks4;
use crate::socks5;
use crate::spoof::Spoofer;
use crate::zerocopy::ZeroCopySpoofer;

/// How long a single connection attempt may take before failing.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// RFC 8305 Happy Eyeballs stagger delay before starting the next address attempt.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Live runtime state shared across connections and atomically swapped on SIGHUP reload.
pub struct RuntimeState {
    pub listen_host: String,
    pub listen_port: u16,
    pub resolver: Arc<CachedResolver>,
    pub tls: TlsSettings,
    pub limits: ConnectionLimits,
    pub spoofer: Option<Arc<Spoofer>>,
    /// Zero-copy SNI spoofing; when set, `spoofer` is `None`.
    pub zerocopy: Option<Arc<ZeroCopySpoofer>>,
    pub policy: EvadePolicy,
    pub auth: Vec<Credential>,
    pub pac_path: Option<String>,
    pub pac_proxy: Option<String>,
}

impl RuntimeState {
    /// How the client's first TLS record is sent upstream. `evade` is the policy decision and
    /// `tls_possible` whether TLS may follow (false for plain HTTP requests).
    fn first_record_mode(&self, evade: bool, tls_possible: bool) -> FirstRecord<'_> {
        if !evade || !tls_possible {
            return FirstRecord::Pass;
        }
        if let Some(spoofer) = self.zerocopy.as_deref() {
            return FirstRecord::Decoy {
                spoofer,
                split_tail: self.tls.split_sni.then_some(self.tls.chunk_size),
            };
        }
        if self.spoofer.is_none() || self.tls.split_sni {
            return FirstRecord::Split {
                chunk_size: self.tls.chunk_size,
                split_sni: self.tls.split_sni,
            };
        }
        FirstRecord::Pass
    }
}

/// Entry point for every client connection on the unified listening port.
/// Auto-detects SOCKS4 (`0x04`), SOCKS5 (`0x05`), vs HTTP/HTTPS proxy requests.
pub async fn handle_connection(stream: TcpStream, state: Arc<RuntimeState>) -> io::Result<()> {
    let mut first = [0u8; 1];
    let peeked = with_timeout(
        state.limits.handshake_timeout,
        "waiting for the first byte",
        stream.peek(&mut first),
    )
    .await?;
    if peeked == 0 {
        return Ok(());
    }
    match first[0] {
        0x04 => handle_socks4(stream, &state).await,
        0x05 => handle_socks5(stream, &state).await,
        _ => handle_http(stream, &state).await,
    }
}

async fn handle_socks4(mut stream: TcpStream, state: &RuntimeState) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    let target = with_timeout(
        state.limits.handshake_timeout,
        "SOCKS4 handshake",
        socks4::handshake(&mut stream, &state.auth),
    )
    .await?;
    log::debug!(
        "new SOCKS4 connection from {peer:?} to {}:{}",
        target.host,
        target.port
    );

    let (upstream, first) = match connect_socks_upstream(state, &target.host, target.port).await {
        Ok(res) => res,
        Err(e) => {
            let _ = socks4::send_reply(&mut stream, socks4::REP_REJECTED, None).await;
            return Err(e);
        }
    };
    socks4::send_reply(&mut stream, socks4::REP_GRANTED, upstream.local_addr().ok()).await?;
    tunnel_socks(stream, upstream, state, first).await
}

async fn handle_socks5(mut stream: TcpStream, state: &RuntimeState) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    let target = with_timeout(
        state.limits.handshake_timeout,
        "SOCKS5 handshake",
        socks5::handshake(&mut stream, &state.auth),
    )
    .await?;
    log::debug!(
        "new SOCKS5 connection from {peer:?} to {}:{}",
        target.host,
        target.port
    );

    let (upstream, first) = match connect_socks_upstream(state, &target.host, target.port).await {
        Ok(res) => res,
        Err(e) => {
            let _ = socks5::send_reply(
                &mut stream,
                socks5::REP_GENERAL_FAILURE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(e);
        }
    };

    let bound = upstream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    socks5::send_reply(&mut stream, socks5::REP_SUCCEEDED, bound).await?;
    tunnel_socks(stream, upstream, state, first).await
}

async fn connect_socks_upstream<'a>(
    state: &'a RuntimeState,
    host: &str,
    port: u16,
) -> io::Result<(TcpStream, FirstRecord<'a>)> {
    let ips = state.resolver.lookup_ips_for(host).await?;
    if loop_guard::any_targets_self(&ips, port, &state.listen_host, state.listen_port) {
        log::warn!("refusing SOCKS request to {host}:{port} ({ips:?}): target is this proxy");
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("loop detected: {host}:{port} targets this proxy"),
        ));
    }
    let decision = state.policy.decide(host, &ips);
    if let Some(reason) = &decision.reason {
        log::debug!("policy for {host} ({reason}): evade={}", decision.evade);
    }

    let upstream = connect_upstream(
        &decision.ips,
        port,
        state
            .spoofer
            .as_deref()
            .map(|spoofer| move |ip| spoofer.connect(ip, port)),
        !decision.evade,
    )
    .await?;

    let first = state.first_record_mode(decision.evade, true);
    if !first.is_pass() {
        let _ = upstream.set_nodelay(true);
    }
    Ok((upstream, first))
}

async fn tunnel_socks(
    stream: TcpStream,
    upstream: TcpStream,
    state: &RuntimeState,
    first: FirstRecord<'_>,
) -> io::Result<()> {
    let (client_reader, client_writer) = stream.into_split();
    let (upstream_reader, upstream_writer) = upstream.into_split();
    tunnel(
        BufReader::new(client_reader),
        client_writer,
        BufReader::new(upstream_reader),
        upstream_writer,
        first,
        state.limits.idle_timeout,
    )
    .await
}

async fn handle_http(stream: TcpStream, state: &RuntimeState) -> io::Result<()> {
    let addr = stream.peer_addr()?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let (req_line, headers) = with_timeout(
        state.limits.handshake_timeout,
        "reading the HTTP request head",
        read_request_head(&mut reader),
    )
    .await?;
    let req = http::parse_http_request_with_headers(&req_line, &headers)?;

    // Serve PAC endpoint on origin-form GET/HEAD requests matching `pac_path`.
    if req.is_origin_form {
        let req_path = req.path_and_query.split('?').next().unwrap_or("");
        if let Some(pac_path) = &state.pac_path {
            if req_path == pac_path && (req.method == "GET" || req.method == "HEAD") {
                let proxy_addr = state
                    .pac_proxy
                    .clone()
                    .or_else(|| http::header_value(&headers, "host").map(str::to_string))
                    .unwrap_or_else(|| format!("{}:{}", state.listen_host, state.listen_port));
                let body = pac::generate_pac(&state.policy, &proxy_addr);
                let resp = format!(
                    "{} 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                    req.version,
                    body.len()
                );
                writer.write_all(resp.as_bytes()).await?;
                if req.method == "GET" {
                    writer.write_all(body.as_bytes()).await?;
                }
                writer.shutdown().await?;
                return Ok(());
            }
        }
    }

    if !state.auth.is_empty() && !http::verify_basic_auth(&headers, &state.auth) {
        let resp = format!(
            "{} 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"chunky\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            req.version
        );
        writer.write_all(resp.as_bytes()).await?;
        writer.shutdown().await?;
        return Ok(());
    }

    if req.is_origin_form && req.host.is_empty() {
        let resp = format!(
            "{} 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            req.version
        );
        writer.write_all(resp.as_bytes()).await?;
        writer.shutdown().await?;
        return Ok(());
    }

    log::debug!(
        "new HTTP {} connection from {addr:?} to {}:{}",
        req.method,
        req.host,
        req.port
    );
    if loop_guard::has_own_via(&headers) {
        log::warn!(
            "refusing HTTP request from {addr:?} to {}:{}: already forwarded by this proxy (Via)",
            req.host,
            req.port
        );
        return reject_loop(&mut writer, &req.version).await;
    }
    let ips = state.resolver.lookup_ips_for(&req.host).await?;
    log::debug!("resolved host: {ips:?}");
    if loop_guard::any_targets_self(&ips, req.port, &state.listen_host, state.listen_port) {
        log::warn!(
            "refusing HTTP request from {addr:?} to {}:{} ({ips:?}): target is this proxy",
            req.host,
            req.port
        );
        return reject_loop(&mut writer, &req.version).await;
    }

    let decision = state.policy.decide(&req.host, &ips);
    if let Some(reason) = &decision.reason {
        log::debug!(
            "policy for {} ({reason}): evade={}",
            req.host,
            decision.evade
        );
    }

    let port = req.port;
    let upstream = connect_upstream(
        &decision.ips,
        port,
        state
            .spoofer
            .as_deref()
            .map(|spoofer| move |ip| spoofer.connect(ip, port)),
        !decision.evade,
    )
    .await?;

    let first = state.first_record_mode(decision.evade, req.is_https);
    if !first.is_pass() {
        let _ = upstream.set_nodelay(true);
    }

    let (upstream_reader, mut upstream_writer) = upstream.into_split();
    let upstream_reader = BufReader::new(upstream_reader);

    if req.is_https {
        writer
            .write_all(format!("{} 200 OK\r\n\r\n", req.version).as_bytes())
            .await?;
    } else {
        let via = loop_guard::via_value(&req.version);
        let forwarded_head =
            http::format_upstream_request_head_with_via(&req, &headers, Some(&via));
        upstream_writer.write_all(forwarded_head.as_bytes()).await?;
    }

    tunnel(
        reader,
        writer,
        upstream_reader,
        upstream_writer,
        first,
        state.limits.idle_timeout,
    )
    .await
}

/// Answers a request that would loop back into this proxy with `508 Loop Detected`.
async fn reject_loop<W: AsyncWrite + Unpin>(writer: &mut W, version: &str) -> io::Result<()> {
    let resp =
        format!("{version} 508 Loop Detected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    writer.write_all(resp.as_bytes()).await?;
    writer.shutdown().await
}

/// Legacy test-friendly entrypoint for HTTP/HTTPS proxy handling.
#[allow(dead_code)]
pub async fn proxy(
    stream: TcpStream,
    resolver: &CachedResolver,
    chunk_size: usize,
    spoofer: Option<&Spoofer>,
    bypass: &BypassList,
) -> io::Result<()> {
    let addr = stream.peer_addr()?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let (req_line, headers) = read_request_head(&mut reader).await?;
    let req = http::parse_http_request_with_headers(&req_line, &headers)?;

    log::debug!("new connection from {addr:?} to {}:{}", req.host, req.port);
    let ips = resolver.lookup_ips_for(&req.host).await?;
    let bypassed = bypass.check(&req.host, &ips);
    let ips = match &bypassed {
        Some(found) => found.ips.clone(),
        None => ips,
    };

    let port = req.port;
    let upstream = connect_upstream(
        &ips,
        port,
        spoofer.map(|s| move |ip| s.connect(ip, port)),
        bypassed.is_some(),
    )
    .await?;
    let (upstream_reader, mut upstream_writer) = upstream.into_split();
    let upstream_reader = BufReader::new(upstream_reader);

    if req.is_https {
        writer
            .write_all(format!("{} 200 OK\r\n\r\n", req.version).as_bytes())
            .await?;
    } else {
        let forwarded_head = http::format_upstream_request_head(&req, &headers);
        upstream_writer.write_all(forwarded_head.as_bytes()).await?;
    }

    tunnel(
        reader,
        writer,
        upstream_reader,
        upstream_writer,
        if req.is_https && spoofer.is_none() && bypassed.is_none() {
            FirstRecord::Split {
                chunk_size,
                split_sni: false,
            }
        } else {
            FirstRecord::Pass
        },
        ConnectionLimits::default().idle_timeout,
    )
    .await
}

/// Pumps both directions of a tunnel until each side hits EOF.
///
/// Both directions run inside the calling task, so the first error (or the caller being dropped
/// or aborted) drops the sibling direction too and every socket closes immediately instead of
/// lingering until the other side happens to finish. A clean EOF on one direction only
/// half-closes, so the opposite direction can still drain. The tunnel is closed after
/// `idle_timeout` without traffic in either direction (zero disables).
async fn tunnel<CR, CW, UR, UW>(
    client_reader: CR,
    client_writer: CW,
    upstream_reader: UR,
    upstream_writer: UW,
    first: FirstRecord<'_>,
    idle_timeout: Duration,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: TunnelWriter,
    UR: AsyncRead + Unpin,
    UW: TunnelWriter,
{
    let activity = Activity::new();
    let idle = IdleGuard {
        idle: idle_timeout,
        activity: &activity,
    };
    activity.touch();
    tokio::try_join!(
        forward(client_reader, upstream_writer, first, "client", &idle),
        forward(
            upstream_reader,
            client_writer,
            FirstRecord::Pass,
            "server",
            &idle
        ),
    )?;
    Ok(())
}

/// Connects using `spoof` when given, unless evasion is skipped (`plain_connect`).
async fn connect_upstream<F, Fut>(
    ips: &[IpAddr],
    port: u16,
    spoof: Option<F>,
    plain_connect: bool,
) -> io::Result<TcpStream>
where
    F: Fn(IpAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send,
{
    match spoof {
        Some(spoof) if !plain_connect => connect_any_with(ips, CONNECT_TIMEOUT, spoof).await,
        _ => connect_any(ips, port).await,
    }
}

async fn connect_any(ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    connect_any_with(ips, CONNECT_TIMEOUT, move |ip| {
        TcpStream::connect((ip, port))
    })
    .await
}

/// Interleaves IPv4 and IPv6 addresses (RFC 8305 style) while keeping the first address first.
fn interleave_addresses(ips: &[IpAddr]) -> Vec<IpAddr> {
    if ips.len() <= 2 {
        return ips.to_vec();
    }
    let first_is_v4 = ips[0].is_ipv4();
    let (primary, secondary): (Vec<IpAddr>, Vec<IpAddr>) = ips
        .iter()
        .copied()
        .partition(|ip| ip.is_ipv4() == first_is_v4);
    let mut out = Vec::with_capacity(ips.len());
    let max_len = primary.len().max(secondary.len());
    for i in 0..max_len {
        if let Some(&ip) = primary.get(i) {
            out.push(ip);
        }
        if let Some(&ip) = secondary.get(i) {
            out.push(ip);
        }
    }
    out
}

/// Happy Eyeballs (RFC 8305) connection racing: starts attempts staggered by
/// `min(250ms, limit / 2)`, advancing immediately if an attempt fails early.
async fn connect_any_with<F, Fut>(
    ips: &[IpAddr],
    limit: Duration,
    connect: F,
) -> io::Result<TcpStream>
where
    F: Fn(IpAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send,
{
    let ordered = interleave_addresses(ips);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No addresses to connect to",
        ));
    }

    let stagger = HAPPY_EYEBALLS_DELAY.min((limit / 2).max(Duration::from_millis(1)));
    let mut active = Vec::new();
    let mut next_idx = 0usize;
    let mut last_err = None;

    loop {
        if next_idx < ordered.len() && active.is_empty() {
            let ip = ordered[next_idx];
            next_idx += 1;
            active.push(Box::pin(timeout(limit, connect(ip))));
        }

        if next_idx < ordered.len() {
            tokio::select! {
                res = poll_any_timed(&mut active) => {
                    match res {
                        Some(Ok(Ok(stream))) => return Ok(stream),
                        Some(Ok(Err(e))) => {
                            log::debug!("connect attempt failed, trying next: {e}");
                            last_err = Some(e);
                        }
                        Some(Err(_)) => {
                            log::debug!("connect attempt timed out after {limit:?}, trying next");
                            last_err = Some(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
                        }
                        None => {}
                    }
                }
                _ = sleep(stagger) => {
                    let ip = ordered[next_idx];
                    next_idx += 1;
                    active.push(Box::pin(timeout(limit, connect(ip))));
                }
            }
        } else {
            match poll_any_timed(&mut active).await {
                Some(Ok(Ok(stream))) => return Ok(stream),
                Some(Ok(Err(e))) => {
                    log::debug!("connect attempt failed: {e}");
                    last_err = Some(e);
                }
                Some(Err(_)) => {
                    log::debug!("connect attempt timed out after {limit:?}");
                    last_err = Some(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
                }
                None => break,
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No addresses to connect to")))
}

async fn poll_any_timed<Fut>(
    futs: &mut Vec<Pin<Box<tokio::time::Timeout<Fut>>>>,
) -> Option<Result<io::Result<TcpStream>, tokio::time::error::Elapsed>>
where
    Fut: Future<Output = io::Result<TcpStream>> + Send,
{
    std::future::poll_fn(|cx| {
        for idx in 0..futs.len() {
            if let Poll::Ready(res) = futs[idx].as_mut().poll(cx) {
                drop(futs.swap_remove(idx));
                return Poll::Ready(Some(res));
            }
        }
        if futs.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Reads the request line and the header block, up to the blank line that ends them.
async fn read_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<(String, String)> {
    let mut req_line = String::new();
    let mut headers = String::new();
    while req_line.is_empty() {
        if reader.read_line(&mut req_line).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Connection closed before a request was received",
            ));
        }
        while reader.read_line(&mut headers).await? > 2 {}
    }
    Ok((req_line, headers))
}

/// Copies bytes from `reader` to `writer` until EOF.
///
/// Unless `first` is [`FirstRecord::Pass`], inspects the first write; if it starts with a TLS
/// handshake record (`0x16 0x03 <4`), reads that whole record and sends it as `first` says.
/// Non-TLS traffic (such as SSH or plain protocols over SOCKS5) is forwarded immediately without
/// blocking for extra bytes.
async fn forward<R, W>(
    mut reader: R,
    mut writer: W,
    first: FirstRecord<'_>,
    name: &str,
    idle: &IdleGuard<'_>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: TunnelWriter,
{
    let mut buf = [0u8; 4096];

    if !first.is_pass() {
        match read_first_record(&mut reader, &mut buf, idle).await? {
            FirstRead::Eof => {
                writer.shutdown().await?;
                log::debug!("Connection closed by {name}");
                return Ok(());
            }
            FirstRead::Truncated(bytes) => {
                idle.write_all(&mut writer, &bytes).await?;
                writer.shutdown().await?;
                return Ok(());
            }
            FirstRead::Other(bytes) => idle.write_all(&mut writer, &bytes).await?,
            FirstRead::Tls { bytes, record_len } => {
                send_first_record(&mut writer, first, &bytes[..record_len], idle).await?;
                if bytes.len() > record_len {
                    idle.write_all(&mut writer, &bytes[record_len..]).await?;
                }
            }
        }
    }

    loop {
        let n = idle.read(&mut reader, &mut buf).await?;
        if n == 0 {
            writer.shutdown().await?;
            log::debug!("Connection closed by {name}");
            return Ok(());
        }
        idle.write_all(&mut writer, &buf[..n]).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bypass::BypassList;
    use crate::dns::{DNSServerKind, IpPreference};
    use crate::tls;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use tokio::io::AsyncReadExt;

    fn test_state(
        resolver: Arc<CachedResolver>,
        policy: EvadePolicy,
        auth: Vec<Credential>,
        pac_path: Option<String>,
        chunk_size: usize,
        split_sni: bool,
    ) -> Arc<RuntimeState> {
        Arc::new(RuntimeState {
            listen_host: "127.0.0.1".to_string(),
            listen_port: 8000,
            resolver,
            tls: TlsSettings {
                chunk_size,
                split_sni,
                fake_sni: None,
                fake_ttl: None,
                fake_bad_checksum: false,
                fake_sni_mode: crate::config::FakeSniMode::Inject,
                fake_md5: false,
            },
            limits: ConnectionLimits::default(),
            spoofer: None,
            zerocopy: None,
            policy,
            auth,
            pac_path,
            pac_proxy: None,
        })
    }

    #[tokio::test]
    async fn connect_any_falls_back_to_next_address() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ips = [IpAddr::from([127, 0, 0, 2]), IpAddr::from([127, 0, 0, 1])];
        let stream = connect_any(&ips, port).await.unwrap();
        assert_eq!(
            stream.peer_addr().unwrap().ip(),
            IpAddr::from([127, 0, 0, 1])
        );
    }

    #[tokio::test]
    async fn connect_any_moves_on_after_timeout_via_happy_eyeballs() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stalled = IpAddr::from([127, 0, 0, 2]);
        let ips = [stalled, IpAddr::from([127, 0, 0, 1])];
        let stream = connect_any_with(&ips, Duration::from_millis(50), move |ip| async move {
            if ip == stalled {
                std::future::pending().await
            } else {
                TcpStream::connect((ip, port)).await
            }
        })
        .await
        .unwrap();
        assert_eq!(
            stream.peer_addr().unwrap().ip(),
            IpAddr::from([127, 0, 0, 1])
        );
    }

    #[tokio::test]
    async fn connect_any_errors_when_no_address_works() {
        let ips = [IpAddr::from([127, 0, 0, 2]), IpAddr::from([127, 0, 0, 3])];
        assert!(connect_any(&ips, 1).await.is_err());
        assert!(connect_any(&[], 1).await.is_err());
    }

    #[tokio::test]
    async fn read_request_head_errors_on_eof_before_request() {
        let mut reader = BufReader::new(&b""[..]);
        let err = read_request_head(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn read_request_head_returns_line_and_headers() {
        let mut reader = BufReader::new(&b"GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\nbody"[..]);
        let (req_line, headers) = read_request_head(&mut reader).await.unwrap();
        assert_eq!(req_line, "GET http://a/ HTTP/1.1\r\n");
        assert_eq!(headers, "Host: a\r\n\r\n");
    }

    #[test]
    fn chunks_payload_into_records() {
        let header = [0x16, 0x03, 0x01];
        let payload = [1u8, 2, 3, 4, 5];
        let out: Vec<u8> = tls::split_tls_record(&header, &payload, 2, false)
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(
            out,
            [
                0x16, 0x03, 0x01, 0x00, 0x02, 1, 2, //
                0x16, 0x03, 0x01, 0x00, 0x02, 3, 4, //
                0x16, 0x03, 0x01, 0x00, 0x01, 5,
            ]
        );
    }

    const CHUNK_SIZE: usize = 4;
    const CLIENT_RECORD: [u8; 15] = [0x16, 0x03, 0x01, 0x00, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    const PING: &[u8] = b"ping";
    const SERVER_REPLY: [u8; 10] = [0x16, 0x03, 0x03, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];

    /// Runs `proxy` for a CONNECT to a local fake upstream and returns the bytes it received.
    async fn run_proxy_roundtrip(bypass: BypassList, expected_upstream: Vec<u8>) {
        use tokio::net::{TcpListener, TcpStream};

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_len = expected_upstream.len();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut received = vec![0u8; upstream_len];
            sock.read_exact(&mut received).await.unwrap();
            sock.write_all(&SERVER_REPLY).await.unwrap();
            sock.shutdown().await.unwrap();
            received
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
            .await
            .unwrap();
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            super::proxy(stream, &resolver, CHUNK_SIZE, None, &bypass).await
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n\r\n");
        client.write_all(connect.as_bytes()).await.unwrap();
        let mut established = [0u8; 19];
        client.read_exact(&mut established).await.unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 OK\r\n\r\n");

        client.write_all(&CLIENT_RECORD).await.unwrap();
        client.write_all(PING).await.unwrap();

        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .expect("timed out waiting for server reply")
            .unwrap();
        assert_eq!(reply, SERVER_REPLY);

        let received = timeout(Duration::from_secs(5), upstream)
            .await
            .expect("timed out waiting for upstream")
            .unwrap();
        assert_eq!(received, expected_upstream);

        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(5), proxy_task)
            .await
            .expect("proxy did not finish")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn proxy_chunks_client_hello_only() {
        let mut expected_upstream = vec![
            0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4, //
            0x16, 0x03, 0x01, 0x00, 0x04, 5, 6, 7, 8, //
            0x16, 0x03, 0x01, 0x00, 0x02, 9, 10,
        ];
        expected_upstream.extend_from_slice(PING);
        run_proxy_roundtrip(BypassList::default(), expected_upstream).await;
    }

    #[tokio::test]
    async fn bypassed_destinations_skip_the_spoofed_connect() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ips = [IpAddr::from([127, 0, 0, 1])];

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_true = calls.clone();
        let spoofed = move |_ip| {
            calls_true.fetch_add(1, Ordering::SeqCst);
            async { Err(io::Error::other("spoofed connect used")) }
        };
        assert!(connect_upstream(&ips, port, Some(spoofed), true)
            .await
            .is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let calls_false = calls.clone();
        let spoofed = move |_ip| {
            calls_false.fetch_add(1, Ordering::SeqCst);
            async { Err(io::Error::other("spoofed connect used")) }
        };
        assert!(connect_upstream(&ips, port, Some(spoofed), false)
            .await
            .is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn proxy_does_not_chunk_bypassed_host() {
        let mut bypass = BypassList::default();
        bypass.add_ip("127.0.0.1").unwrap();

        let mut expected_upstream = CLIENT_RECORD.to_vec();
        expected_upstream.extend_from_slice(PING);
        run_proxy_roundtrip(bypass, expected_upstream).await;
    }

    #[tokio::test]
    async fn unified_port_serves_socks5_with_auth_and_chunks_tls() {
        use tokio::net::TcpListener;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let mut expected = vec![
            0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4, //
            0x16, 0x03, 0x01, 0x00, 0x04, 5, 6, 7, 8, //
            0x16, 0x03, 0x01, 0x00, 0x02, 9, 10,
        ];
        expected.extend_from_slice(PING);
        let expected_len = expected.len();

        let upstream = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got = vec![0u8; expected_len];
            sock.read_exact(&mut got).await.unwrap();
            sock.write_all(&SERVER_REPLY).await.unwrap();
            sock.shutdown().await.unwrap();
            got
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let state = test_state(
            resolver,
            EvadePolicy::default(),
            vec![Credential::parse("u1:p1").unwrap()],
            None,
            4,
            false,
        );

        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            handle_connection(stream, state).await
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        // Greeting offering no-auth (0x00) and userpass (0x02).
        client.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x02]);

        // RFC 1929 auth
        client
            .write_all(&[0x01, 2, b'u', b'1', 2, b'p', b'1'])
            .await
            .unwrap();
        let mut auth_resp = [0u8; 2];
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);

        // CONNECT 127.0.0.1:upstream_port
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&upstream_port.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[0x05, 0x00]);

        client.write_all(&CLIENT_RECORD).await.unwrap();
        client.write_all(PING).await.unwrap();
        client.shutdown().await.unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, SERVER_REPLY);
        assert_eq!(upstream.await.unwrap(), expected);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unified_port_requires_http_basic_auth_and_serves_pac() {
        use tokio::net::TcpListener;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let state = test_state(
            resolver,
            EvadePolicy::default(),
            vec![Credential::parse("user:pass").unwrap()],
            Some("/proxy.pac".to_string()),
            500,
            false,
        );

        let state_pac = state.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = proxy_listener.accept().await.unwrap();
                let st = state_pac.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st).await;
                });
            }
        });

        // 1. PAC endpoint works without auth
        let mut pac_client = TcpStream::connect(proxy_addr).await.unwrap();
        pac_client
            .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n")
            .await
            .unwrap();
        let mut pac_resp = String::new();
        pac_client.read_to_string(&mut pac_resp).await.unwrap();
        assert!(pac_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(pac_resp.contains("FindProxyForURL"));
        assert!(pac_resp.contains("PROXY 127.0.0.1:8000; DIRECT"));

        // 2. Unauthenticated CONNECT returns 407
        let mut unauth_client = TcpStream::connect(proxy_addr).await.unwrap();
        unauth_client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut unauth_resp = String::new();
        unauth_client
            .read_to_string(&mut unauth_resp)
            .await
            .unwrap();
        assert!(unauth_resp.starts_with("HTTP/1.1 407 Proxy Authentication Required"));
        assert!(unauth_resp.contains("Proxy-Authenticate: Basic"));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_post_forwards_body_and_strips_proxy_auth() {
        use tokio::net::TcpListener;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got = String::new();
            sock.read_to_string(&mut got).await.unwrap();
            sock.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            sock.shutdown().await.unwrap();
            got
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let state = test_state(
            resolver,
            EvadePolicy::default(),
            vec![Credential::parse("alice:secret").unwrap()],
            None,
            500,
            false,
        );
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            handle_connection(stream, state).await
        });

        let token = BASE64.encode("alice:secret");
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST http://127.0.0.1:{upstream_port}/items HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nProxy-Authorization: Basic {token}\r\nContent-Length: 4\r\n\r\nbody"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("201 Created"));
        assert!(resp.ends_with("ok"));

        let got = upstream.await.unwrap();
        assert!(got.starts_with("POST /items HTTP/1.1\r\n"));
        assert!(!got.contains("Proxy-Authorization"));
        assert!(got.ends_with("\r\n\r\nbody"));
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn allowlist_mode_evades_only_matching_targets() {
        use tokio::net::TcpListener;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let expected_len = CLIENT_RECORD.len() + PING.len();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got = vec![0u8; expected_len];
            sock.read_exact(&mut got).await.unwrap();
            sock.write_all(&SERVER_REPLY).await.unwrap();
            sock.shutdown().await.unwrap();
            got
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        // Allowlist only matches 10.0.0.0/8, so 127.0.0.1 is NOT chunked.
        let mut evade = BypassList::default();
        evade.add_ip("10.0.0.0/8").unwrap();
        let policy = EvadePolicy::new(crate::bypass::RuleMode::Evade, BypassList::default(), evade);
        let state = test_state(resolver, policy, Vec::new(), None, 4, false);

        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            handle_connection(stream, state).await
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut ok_buf = [0u8; 19];
        client.read_exact(&mut ok_buf).await.unwrap();
        client.write_all(&CLIENT_RECORD).await.unwrap();
        client.write_all(PING).await.unwrap();
        client.shutdown().await.unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, SERVER_REPLY);

        let mut expected = CLIENT_RECORD.to_vec();
        expected.extend_from_slice(PING);
        assert_eq!(upstream.await.unwrap(), expected);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unified_port_serves_socks4_and_socks4a_and_rejects_with_auth() {
        use tokio::net::TcpListener;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let mut expected = vec![
            0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4, //
            0x16, 0x03, 0x01, 0x00, 0x04, 5, 6, 7, 8, //
            0x16, 0x03, 0x01, 0x00, 0x02, 9, 10,
        ];
        expected.extend_from_slice(PING);
        let expected_len = expected.len();

        let upstream = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got = vec![0u8; expected_len];
            sock.read_exact(&mut got).await.unwrap();
            sock.write_all(&SERVER_REPLY).await.unwrap();
            sock.shutdown().await.unwrap();
            got
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let state_open = test_state(
            resolver.clone(),
            EvadePolicy::default(),
            Vec::new(),
            None,
            4,
            false,
        );
        let state_authed = test_state(
            resolver,
            EvadePolicy::default(),
            vec![Credential::parse("u:p").unwrap()],
            None,
            4,
            false,
        );

        let srv = tokio::spawn(async move {
            let (s1, _) = proxy_listener.accept().await.unwrap();
            handle_connection(s1, state_open).await.unwrap();
            let (s2, _) = proxy_listener.accept().await.unwrap();
            let err = handle_connection(s2, state_authed).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        });

        // 1. SOCKS4a CONNECT to 127.0.0.1 (via 0.0.0.1 + "127.0.0.1\0")
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let mut req = vec![0x04, 0x01];
        req.extend_from_slice(&upstream_port.to_be_bytes());
        req.extend_from_slice(&[0, 0, 0, 1]);
        req.extend_from_slice(b"user\0");
        req.extend_from_slice(b"127.0.0.1\0");
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 8];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[0x00, socks4::REP_GRANTED]);

        client.write_all(&CLIENT_RECORD).await.unwrap();
        client.write_all(PING).await.unwrap();
        client.shutdown().await.unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, SERVER_REPLY);
        assert_eq!(upstream.await.unwrap(), expected);

        // 2. SOCKS4 rejected when auth is enabled
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let mut req2 = vec![0x04, 0x01];
        req2.extend_from_slice(&upstream_port.to_be_bytes());
        req2.extend_from_slice(&[127, 0, 0, 1]);
        req2.extend_from_slice(b"\0");
        c2.write_all(&req2).await.unwrap();
        let mut rep2 = [0u8; 8];
        c2.read_exact(&mut rep2).await.unwrap();
        assert_eq!(&rep2[..2], &[0x00, socks4::REP_REJECTED]);

        srv.await.unwrap();
    }

    /// A writer whose every write fails, to simulate an upstream that reset the connection.
    struct BrokenWriter;

    impl TunnelWriter for BrokenWriter {}

    impl AsyncWrite for BrokenWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn tunnel_closes_an_idle_connection() {
        let (client_side, proxy_client) = tokio::io::duplex(1024);
        let (proxy_upstream, _upstream_side) = tokio::io::duplex(1024);
        let (cr, cw) = tokio::io::split(proxy_client);
        let (ur, uw) = tokio::io::split(proxy_upstream);

        let started = std::time::Instant::now();
        let res = timeout(
            Duration::from_secs(5),
            tunnel(
                cr,
                cw,
                ur,
                uw,
                FirstRecord::Pass,
                Duration::from_millis(100),
            ),
        )
        .await
        .expect("idle tunnel must not hang");
        let err = res.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(client_side);
    }

    #[tokio::test]
    async fn tunnel_stays_open_while_traffic_flows() {
        let (mut client_side, proxy_client) = tokio::io::duplex(1024);
        let (proxy_upstream, mut upstream_side) = tokio::io::duplex(1024);
        let (cr, cw) = tokio::io::split(proxy_client);
        let (ur, uw) = tokio::io::split(proxy_upstream);
        let task = tokio::spawn(tunnel(
            cr,
            cw,
            ur,
            uw,
            FirstRecord::Pass,
            Duration::from_millis(200),
        ));

        // Only the upstream talks for ~500ms (> idle); the silent client side must not time out.
        for _ in 0..5 {
            sleep(Duration::from_millis(100)).await;
            upstream_side.write_all(b"x").await.unwrap();
            let mut byte = [0u8; 1];
            client_side.read_exact(&mut byte).await.unwrap();
        }
        assert!(!task.is_finished());

        client_side.shutdown().await.unwrap();
        upstream_side.shutdown().await.unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn tunnel_error_in_one_direction_closes_the_other() {
        let (mut client_side, proxy_client) = tokio::io::duplex(1024);
        let (proxy_upstream, upstream_side) = tokio::io::duplex(1024);
        let (cr, cw) = tokio::io::split(proxy_client);
        let (ur, _uw) = tokio::io::split(proxy_upstream);

        // Idle timeout disabled: only the error can end the tunnel.
        let task = tokio::spawn(tunnel(
            cr,
            cw,
            ur,
            BrokenWriter,
            FirstRecord::Pass,
            Duration::ZERO,
        ));
        client_side.write_all(b"hello").await.unwrap();

        let err = timeout(Duration::from_secs(5), task)
            .await
            .expect("tunnel must end after a write error")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // The client side was torn down too: the peer sees EOF instead of a dangling socket.
        let mut buf = [0u8; 8];
        let n = timeout(Duration::from_secs(5), client_side.read(&mut buf))
            .await
            .expect("client side left open")
            .unwrap();
        assert_eq!(n, 0);
        drop(upstream_side);
    }

    #[tokio::test]
    async fn silent_client_hits_the_handshake_timeout() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let mut state = Arc::try_unwrap(test_state(
            resolver,
            EvadePolicy::default(),
            Vec::new(),
            None,
            4,
            false,
        ))
        .ok()
        .unwrap();
        state.limits.handshake_timeout = Duration::from_millis(100);
        let state = Arc::new(state);

        let _silent = TcpStream::connect(addr).await.unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let err = timeout(
            Duration::from_secs(5),
            handle_connection(server_side, state),
        )
        .await
        .expect("handshake timeout did not fire")
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    async fn loop_test_proxy(
        listen_host: &str,
    ) -> (SocketAddr, Arc<RuntimeState>, tokio::net::TcpListener) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let resolver = Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        );
        let base = test_state(resolver, EvadePolicy::default(), vec![], None, 4, false);
        let state = Arc::new(RuntimeState {
            listen_host: listen_host.to_string(),
            listen_port: addr.port(),
            resolver: base.resolver.clone(),
            tls: base.tls.clone(),
            limits: ConnectionLimits::default(),
            spoofer: None,
            zerocopy: None,
            policy: EvadePolicy::default(),
            auth: vec![],
            pac_path: None,
            pac_proxy: None,
        });
        (addr, state, listener)
    }

    /// Accepts every connection on `listener`, counting them, until the test ends.
    fn spawn_counting_server(
        listener: tokio::net::TcpListener,
        state: Arc<RuntimeState>,
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st).await;
                });
            }
        });
        accepted
    }

    async fn send_and_read(addr: SocketAddr, request: &[u8]) -> String {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut resp = String::new();
        timeout(Duration::from_secs(5), client.read_to_string(&mut resp))
            .await
            .expect("proxy did not answer")
            .unwrap();
        resp
    }

    #[tokio::test]
    async fn origin_form_request_to_own_address_is_rejected_without_looping() {
        let (addr, state, listener) = loop_test_proxy("127.0.0.1").await;
        let accepted = spawn_counting_server(listener, state);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port());
        let resp = send_and_read(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 508 Loop Detected"), "{resp}");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn absolute_and_connect_requests_to_own_address_are_rejected() {
        let (addr, state, listener) = loop_test_proxy("0.0.0.0").await;
        let accepted = spawn_counting_server(listener, state);
        let port = addr.port();
        let get =
            format!("GET http://localhost:{port}/x HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        assert!(send_and_read(addr, get.as_bytes())
            .await
            .starts_with("HTTP/1.1 508"));
        let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
        assert!(send_and_read(addr, connect.as_bytes())
            .await
            .starts_with("HTTP/1.1 508"));
        sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn request_carrying_own_via_token_is_rejected_before_connecting() {
        use tokio::net::TcpListener;

        // A real upstream that must never be contacted.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let (addr, state, listener) = loop_test_proxy("127.0.0.1").await;
        spawn_counting_server(listener, state);
        let req = format!(
            "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nVia: {}\r\n\r\n",
            loop_guard::via_value("HTTP/1.1")
        );
        let resp = send_and_read(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 508 Loop Detected"), "{resp}");
        assert!(timeout(Duration::from_millis(200), upstream.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn forwarded_http_request_carries_via_token() {
        use tokio::net::TcpListener;

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            let (sock, _) = upstream.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            let (_line, headers) = read_request_head(&mut reader).await.unwrap();
            let mut sock = reader.into_inner();
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            sock.shutdown().await.unwrap();
            headers
        });
        let (addr, state, listener) = loop_test_proxy("127.0.0.1").await;
        spawn_counting_server(listener, state);
        let req = format!(
            "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nVia: 1.0 other\r\n\r\n"
        );
        let resp = send_and_read(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 204"), "{resp}");
        let headers = upstream_task.await.unwrap();
        assert!(headers.contains("Via: 1.0 other\r\n"), "{headers}");
        assert!(loop_guard::has_own_via(&headers), "{headers}");
    }

    #[tokio::test]
    async fn socks5_connect_to_own_address_is_refused() {
        let (addr, state, listener) = loop_test_proxy("127.0.0.1").await;
        let accepted = spawn_counting_server(listener, state);
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, socks5::REP_GENERAL_FAILURE]);
        sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    async fn local_resolver() -> Arc<CachedResolver> {
        Arc::new(
            CachedResolver::new("127.0.0.1", DNSServerKind::Tcp, IpPreference::Any)
                .await
                .unwrap(),
        )
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn with_zerocopy(state: Arc<RuntimeState>) -> Arc<RuntimeState> {
        use crate::zerocopy::DropMethod;

        let mut state = Arc::into_inner(state).expect("fresh state");
        state.zerocopy = Some(Arc::new(
            ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap(),
        ));
        Arc::new(state)
    }

    #[tokio::test]
    async fn first_record_mode_follows_policy_and_spoofing() {
        let state = test_state(
            local_resolver().await,
            EvadePolicy::default(),
            vec![],
            None,
            7,
            false,
        );
        assert!(state.first_record_mode(false, true).is_pass());
        assert!(state.first_record_mode(true, false).is_pass());
        assert!(matches!(
            state.first_record_mode(true, true),
            FirstRecord::Split {
                chunk_size: 7,
                split_sni: false
            }
        ));

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let state = with_zerocopy(state);
            assert!(matches!(
                state.first_record_mode(true, true),
                FirstRecord::Decoy {
                    split_tail: None,
                    ..
                }
            ));
            // Bypassed destinations and plain HTTP never get a decoy.
            assert!(state.first_record_mode(false, true).is_pass());
            assert!(state.first_record_mode(true, false).is_pass());

            // --split-sni also splits what follows the decoy, at --chunk-size.
            let split_state = with_zerocopy(test_state(
                local_resolver().await,
                EvadePolicy::default(),
                vec![],
                None,
                9,
                true,
            ));
            assert!(matches!(
                split_state.first_record_mode(true, true),
                FirstRecord::Decoy {
                    split_tail: Some(9),
                    ..
                }
            ));
        }
    }

    /// SOCKS5 CONNECT through a zero-copy spoofing proxy: the upstream receives the client's
    /// ClientHello re-framed in two records, intact, and never the decoy.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn socks5_tunnel_sends_the_client_hello_behind_a_zerocopy_decoy() {
        use tokio::net::TcpListener;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let state = with_zerocopy(test_state(
            local_resolver().await,
            EvadePolicy::default(),
            vec![],
            None,
            500,
            false,
        ));
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            handle_connection(stream, state).await
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&upstream_port.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[0x05, 0x00]);

        let mut hello = vec![0x16, 0x03, 0x01, 0x05, 0xdc, 0x01];
        hello.resize(5 + 1500, 0x5a);
        client.write_all(&hello).await.unwrap();
        client.write_all(b"after").await.unwrap();
        client.shutdown().await.unwrap();

        let got = timeout(Duration::from_secs(10), upstream)
            .await
            .expect("upstream never finished")
            .unwrap();
        let first_len = 5 + usize::from(u16::from_be_bytes([got[3], got[4]]));
        let second_len =
            5 + usize::from(u16::from_be_bytes([got[first_len + 3], got[first_len + 4]]));
        assert!(first_len < hello.len(), "the ClientHello must be re-framed");
        let mut payload = got[5..first_len].to_vec();
        payload.extend_from_slice(&got[first_len + 5..first_len + second_len]);
        assert_eq!(payload, hello[5..]);
        assert_eq!(&got[first_len + second_len..], b"after");
        assert!(!got.windows(13).any(|w| w == b"decoy.example"));
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        proxy_task.await.unwrap().unwrap();
    }
}
