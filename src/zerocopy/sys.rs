//! Linux socket primitives for the zero-copy decoy: the shared decoy buffer, the socket options
//! that make the decoy die before the server, and the queue probes that tell when it has left.

use std::ffi::CStr;
use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::time::sleep;

use super::plan::DecoyPlan;
use super::DropMethod;

/// `SO_MEMINFO` (`asm-generic/socket.h`) and `SK_MEMINFO_*` (`linux/sock_diag.h`), which the
/// `libc` crate does not define for every target.
const SO_MEMINFO: libc::c_int = 55;
const SK_MEMINFO_WMEM_ALLOC: usize = 2;
const SK_MEMINFO_VARS: usize = 9;
/// Bytes written but not yet sent (`linux/sockios.h`).
const SIOCOUTQNSD: libc::c_ulong = 0x894B;
const TCP_MD5SIG_MAXKEYLEN: usize = 80;
/// Any key will do: the server has none, so it drops every signed segment.
const MD5_KEY: &[u8] = b"chunky";

const POLL: Duration = Duration::from_millis(1);
/// How long queued data may take to leave the socket and the driver.
const QUEUE_WAIT: Duration = Duration::from_secs(1);
/// Bounds of the extra wait for queues past the driver (virtual links, shapers).
const SETTLE_MIN: Duration = Duration::from_millis(5);
const SETTLE_MAX: Duration = Duration::from_millis(500);

/// Where the decoy's pages come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferKind {
    /// A `memfd` sent with `sendfile`.
    Memfd,
    /// Shared anonymous memory, `vmsplice`d into a pipe and `splice`d to the socket. For kernels
    /// or sandboxes without `memfd_create`.
    Pipe,
}

/// Sends `plan.decoy` on `stream` so it dies before the server, then puts `plan.real` in its
/// place for the kernel's retransmission. The caller sends `plan.tail` next.
///
/// On error the connection must be closed. Once the decoy is under way, an error leaves the
/// socket dropping everything it sends and makes its close a reset, so a decoy that is still
/// queued is discarded rather than retransmitted to the server with the normal TTL.
pub async fn send_decoy(
    stream: &TcpStream,
    plan: &DecoyPlan,
    drop: DropMethod,
    kind: BufferKind,
) -> io::Result<()> {
    if plan.decoy.is_empty() || plan.decoy.len() != plan.real.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "decoy ({} bytes) and real bytes ({}) must be equally long and not empty",
                plan.decoy.len(),
                plan.real.len()
            ),
        ));
    }
    let fd = stream.as_raw_fd();
    let peer = stream.peer_addr()?;
    // Earlier bytes (an HTTP request head) must be on the wire before the TTL changes.
    wait_unsent(fd).await?;
    let mut buffer = DecoyBuffer::new(&plan.decoy, kind)?;
    let settle = match tcp_info(fd) {
        Ok(info) => settle_time(&info),
        Err(e) => {
            log::debug!("TCP_INFO unavailable ({e}), settling for {SETTLE_MIN:?}");
            SETTLE_MIN
        }
    };

    let saved = apply_drop(fd, drop, peer)?;
    let sent = async {
        buffer.send(stream).await?;
        wait_sent(fd, settle).await?;
        warn_if_acknowledged(fd, plan.decoy.len(), drop, peer);
        // The segment in the retransmit queue references these pages: from now on it carries
        // the real bytes. They are written before the drop is undone, so no segment can leave
        // with the decoy and the normal TTL.
        buffer.overwrite(&plan.real);
        Ok::<(), io::Error>(())
    }
    .await;
    if let Err(e) = sent {
        // The pages may still hold the decoy and its segment may still be queued: keep the drop
        // so a retransmission dies too, and reset on close to discard the queue.
        abort_on_close(fd, peer);
        return Err(e);
    }
    if let Err(restore_err) = restore_drop(fd, &saved) {
        // Every later segment would die: the connection cannot work.
        abort_on_close(fd, peer);
        return Err(io::Error::new(
            restore_err.kind(),
            format!("could not restore the socket after the decoy: {restore_err}"),
        ));
    }
    log::debug!(
        "decoy ClientHello ({} bytes) sent to {peer} with {drop}, settled {settle:?}",
        plan.decoy.len()
    );
    Ok(())
}

/// Makes closing `fd` send a reset and discard every queued segment (`SO_LINGER` of zero),
/// instead of retransmitting them while the connection winds down.
fn abort_on_close(fd: RawFd, peer: SocketAddr) {
    if let Err(e) = set_linger_zero(fd) {
        log::warn!("could not arm a reset on close for the failed decoy to {peer}: {e}");
    }
}

fn set_linger_zero(fd: RawFd) -> io::Result<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` is readable for the length passed.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            ptr::addr_of!(linger).cast(),
            mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    check(ret, "setsockopt(SO_LINGER)").map(|_| ())
}

/// Bytes written to `fd` that the peer has not acknowledged (`SIOCOUTQ`).
fn unacked_bytes(fd: RawFd) -> io::Result<usize> {
    let mut unacked: libc::c_int = 0;
    // SAFETY: SIOCOUTQ (TIOCOUTQ) writes one int.
    let ret = unsafe { libc::ioctl(fd, libc::TIOCOUTQ as _, &mut unacked) };
    check(ret, "ioctl(SIOCOUTQ)")?;
    usize::try_from(unacked)
        .map_err(|_| io::Error::other(format!("ioctl(SIOCOUTQ) returned {unacked}")))
}

/// Whether the server acknowledged part of a `decoy_len` byte decoy, the last thing written:
/// unacknowledged, it alone keeps `unacked` at `decoy_len` or more.
fn decoy_acknowledged(unacked: usize, decoy_len: usize) -> bool {
    unacked < decoy_len
}

/// Warns when the server acknowledged the decoy: `drop` did not stop it, so the server reads
/// the decoy and the handshake fails. Best effort: an acknowledgement still in flight is missed.
fn warn_if_acknowledged(fd: RawFd, decoy_len: usize, drop: DropMethod, peer: SocketAddr) {
    match unacked_bytes(fd) {
        Ok(unacked) if decoy_acknowledged(unacked, decoy_len) => log::warn!(
            "the decoy ClientHello reached {peer}: {drop} did not drop it, so the handshake will \
             likely fail; {}",
            leak_hint(drop)
        ),
        Ok(_) => {}
        Err(e) => log::debug!("could not check whether {peer} acknowledged the decoy: {e}"),
    }
}

fn leak_hint(drop: DropMethod) -> String {
    match drop {
        DropMethod::Ttl(ttl) => format!("lower --fake-ttl (now {ttl})"),
        DropMethod::Md5 => "the server's TCP stack accepts segments signed with an unknown MD5 \
                            key; use --fake-ttl instead"
            .to_owned(),
    }
}

/// Checks on a throwaway socket that the kernel accepts `drop`, so a missing kernel feature
/// (such as `CONFIG_TCP_MD5SIG`) fails at startup instead of on every connection.
pub fn probe_drop(drop: DropMethod) -> io::Result<()> {
    // SAFETY: plain socket(2) call; the result is checked before use.
    let raw = check(
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) },
        "socket",
    )?;
    // SAFETY: `raw` is a fresh descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let peer = SocketAddr::from(([127, 0, 0, 1], 443));
    let saved = apply_drop(socket.as_raw_fd(), drop, peer)?;
    restore_drop(socket.as_raw_fd(), &saved)
}

/// Checks that `kind` of decoy buffer can be created.
pub fn probe_buffer(kind: BufferKind) -> io::Result<()> {
    DecoyBuffer::new(&[0], kind).map(|_| ())
}

/// The socket state a drop method changed, for [`restore_drop`].
#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    Ttl {
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    },
    Md5(IpAddr),
}

fn ttl_option(peer: &SocketAddr) -> (libc::c_int, libc::c_int) {
    match peer {
        SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_TTL),
        SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
    }
}

pub fn apply_drop(fd: RawFd, drop: DropMethod, peer: SocketAddr) -> io::Result<Saved> {
    match drop {
        DropMethod::Ttl(ttl) => {
            let (level, name) = ttl_option(&peer);
            let value = get_int(fd, level, name, "getsockopt(TTL)")?;
            set_int(fd, level, name, libc::c_int::from(ttl), "setsockopt(TTL)")?;
            Ok(Saved::Ttl { level, name, value })
        }
        DropMethod::Md5 => {
            set_md5(fd, peer.ip(), MD5_KEY)?;
            Ok(Saved::Md5(peer.ip()))
        }
    }
}

pub fn restore_drop(fd: RawFd, saved: &Saved) -> io::Result<()> {
    match *saved {
        Saved::Ttl { level, name, value } => {
            set_int(fd, level, name, value, "setsockopt(TTL) restore")
        }
        Saved::Md5(ip) => set_md5(fd, ip, &[]),
    }
}

/// `struct tcp_md5sig` (`linux/tcp.h`).
#[repr(C)]
struct TcpMd5Sig {
    addr: libc::sockaddr_storage,
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: libc::c_int,
    key: [u8; TCP_MD5SIG_MAXKEYLEN],
}

/// Sets the MD5 signature key for segments to `ip`; an empty key removes it.
fn set_md5(fd: RawFd, ip: IpAddr, key: &[u8]) -> io::Result<()> {
    // SAFETY: all-zero bytes are a valid `TcpMd5Sig` (integers and arrays only).
    let mut sig: TcpMd5Sig = unsafe { mem::zeroed() };
    let storage = ptr::addr_of_mut!(sig.addr);
    match ip {
        IpAddr::V4(v4) => {
            let sin = storage.cast::<libc::sockaddr_in>();
            // SAFETY: `sockaddr_storage` is large and aligned enough for `sockaddr_in`.
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            }
        }
        IpAddr::V6(v6) => {
            let sin6 = storage.cast::<libc::sockaddr_in6>();
            // SAFETY: `sockaddr_storage` is large and aligned enough for `sockaddr_in6`.
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_addr.s6_addr = v6.octets();
            }
        }
    }
    sig.keylen = key.len() as u16;
    sig.key[..key.len()].copy_from_slice(key);
    // SAFETY: `sig` is a valid `tcp_md5sig` of the size passed.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MD5SIG,
            ptr::addr_of!(sig).cast(),
            mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };
    check(ret, "setsockopt(TCP_MD5SIG)").map(|_| ())
}

/// The leading fields of `struct tcp_info` (`linux/tcp.h`), up to `tcpi_total_retrans`. The
/// kernel copies only as much as the caller asks for, so newer kernels fill it all.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpInfo {
    pub state: u8,
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    pub wscale: u8,
    pub flags: u8,
    pub rto: u32,
    pub ato: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub fackets: u32,
    pub last_data_sent: u32,
    pub last_ack_sent: u32,
    pub last_data_recv: u32,
    pub last_ack_recv: u32,
    pub pmtu: u32,
    pub rcv_ssthresh: u32,
    /// Smoothed round trip time, microseconds.
    pub rtt: u32,
    /// Round trip time variation, microseconds.
    pub rttvar: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub reordering: u32,
    pub rcv_rtt: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,
}

pub fn tcp_info(fd: RawFd) -> io::Result<TcpInfo> {
    let mut info = TcpInfo::default();
    let mut len = mem::size_of::<TcpInfo>() as libc::socklen_t;
    // SAFETY: `info` is writable for `len` bytes.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            ptr::addr_of_mut!(info).cast(),
            &mut len,
        )
    };
    check(ret, "getsockopt(TCP_INFO)")?;
    Ok(info)
}

/// The extra wait after the driver released the decoy: the handshake crossed the same queues,
/// so its round trip plus variation covers them.
pub fn settle_time(info: &TcpInfo) -> Duration {
    Duration::from_micros(u64::from(info.rtt) + u64::from(info.rttvar))
        .clamp(SETTLE_MIN, SETTLE_MAX)
}

fn unsent_bytes(fd: RawFd) -> io::Result<libc::c_int> {
    let mut unsent: libc::c_int = 0;
    // SAFETY: SIOCOUTQNSD writes one int.
    let ret = unsafe { libc::ioctl(fd, SIOCOUTQNSD as _, &mut unsent) };
    check(ret, "ioctl(SIOCOUTQNSD)")?;
    Ok(unsent)
}

/// Bytes of this socket's segments still held below TCP (qdisc, driver).
fn wmem_alloc(fd: RawFd) -> io::Result<u32> {
    let mut meminfo = [0u32; SK_MEMINFO_VARS];
    let mut len = mem::size_of_val(&meminfo) as libc::socklen_t;
    // SAFETY: `meminfo` is writable for `len` bytes.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MEMINFO,
            meminfo.as_mut_ptr().cast(),
            &mut len,
        )
    };
    check(ret, "getsockopt(SO_MEMINFO)")?;
    Ok(meminfo[SK_MEMINFO_WMEM_ALLOC])
}

/// Waits until TCP has sent everything written to `fd`.
async fn wait_unsent(fd: RawFd) -> io::Result<()> {
    let deadline = Instant::now() + QUEUE_WAIT;
    loop {
        let unsent = unsent_bytes(fd)?;
        if unsent == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{unsent} bytes still unsent after {QUEUE_WAIT:?}"),
            ));
        }
        sleep(POLL).await;
    }
}

/// Waits until the decoy has been sent and every copy below TCP released, then `settle` more.
async fn wait_sent(fd: RawFd, settle: Duration) -> io::Result<()> {
    wait_unsent(fd).await?;
    let deadline = Instant::now() + QUEUE_WAIT;
    loop {
        let held = wmem_alloc(fd)?;
        if held == 0 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("decoy still held below TCP ({held} bytes) after {QUEUE_WAIT:?}"),
            ));
        }
        sleep(POLL).await;
    }
    sleep(settle).await;
    Ok(())
}

/// The decoy, in shared pages that a queued segment keeps referencing after the send.
pub struct DecoyBuffer {
    map: NonNull<u8>,
    len: usize,
    source: Source,
}

enum Source {
    Memfd(OwnedFd),
    Pipe { read: OwnedFd, write: OwnedFd },
}

// SAFETY: the mapping belongs to this value alone and is only written through `&mut self`.
unsafe impl Send for DecoyBuffer {}
// SAFETY: `&self` methods never write the mapping.
unsafe impl Sync for DecoyBuffer {}

impl DecoyBuffer {
    pub fn new(decoy: &[u8], kind: BufferKind) -> io::Result<Self> {
        if decoy.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the decoy is empty",
            ));
        }
        let mut buffer = match kind {
            BufferKind::Memfd => Self::memfd(decoy.len())?,
            BufferKind::Pipe => Self::pipe(decoy.len())?,
        };
        buffer.overwrite(decoy);
        Ok(buffer)
    }

    fn memfd(len: usize) -> io::Result<Self> {
        const NAME: &CStr = c"chunky-decoy";
        // SAFETY: memfd_create(2) with a valid C string; via syscall(2) because older Android
        // C libraries lack the wrapper.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                NAME.as_ptr(),
                libc::MFD_CLOEXEC as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(os_error("memfd_create"));
        }
        // SAFETY: `raw` is a fresh descriptor that nothing else owns.
        let memfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        // SAFETY: plain ftruncate(2) on our descriptor.
        check(
            unsafe { libc::ftruncate(memfd.as_raw_fd(), len as libc::off_t) },
            "ftruncate(memfd)",
        )?;
        let map = map_shared(len, libc::MAP_SHARED, memfd.as_raw_fd())?;
        Ok(Self {
            map,
            len,
            source: Source::Memfd(memfd),
        })
    }

    fn pipe(len: usize) -> io::Result<Self> {
        let map = map_shared(len, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1)?;
        let mut fds = [0 as RawFd; 2];
        // SAFETY: pipe2(2) writes two descriptors into `fds`.
        let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if ret < 0 {
            let err = os_error("pipe2");
            // SAFETY: `map` was mapped above with this length and is not used again.
            unsafe { libc::munmap(map.as_ptr().cast(), len) };
            return Err(err);
        }
        // SAFETY: both descriptors are fresh and owned by nothing else.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        Ok(Self {
            map,
            len,
            source: Source::Pipe { read, write },
        })
    }

    /// Writes `bytes` over the whole buffer.
    ///
    /// # Panics
    /// If `bytes` is not exactly as long as the buffer.
    pub fn overwrite(&mut self, bytes: &[u8]) {
        assert_eq!(bytes.len(), self.len, "decoy buffer length mismatch");
        // SAFETY: the mapping is `self.len` writable bytes and does not overlap `bytes`.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), self.map.as_ptr(), self.len) };
    }

    #[cfg(test)]
    fn contents(&self) -> Vec<u8> {
        // SAFETY: the mapping is `self.len` readable bytes.
        unsafe { std::slice::from_raw_parts(self.map.as_ptr(), self.len) }.to_vec()
    }

    /// Queues the buffer on `stream` without copying it.
    pub async fn send(&self, stream: &TcpStream) -> io::Result<()> {
        let socket = stream.as_raw_fd();
        match &self.source {
            Source::Memfd(memfd) => {
                let memfd = memfd.as_raw_fd();
                send_all(stream, self.len, "sendfile", |sent| {
                    let mut offset = sent as libc::off_t;
                    // SAFETY: sendfile(2) between two descriptors we hold open.
                    let n = unsafe { libc::sendfile(socket, memfd, &mut offset, self.len - sent) };
                    if n < 0 {
                        return Err(os_error("sendfile"));
                    }
                    Ok(n as usize)
                })
                .await
            }
            Source::Pipe { read, write } => {
                self.vmsplice_into(write.as_raw_fd())?;
                let pipe = read.as_raw_fd();
                send_all(stream, self.len, "splice", |sent| {
                    // SAFETY: splice(2) from our pipe to our socket, no offsets.
                    let n = unsafe {
                        libc::splice(
                            pipe,
                            ptr::null_mut(),
                            socket,
                            ptr::null_mut(),
                            self.len - sent,
                            libc::SPLICE_F_NONBLOCK,
                        )
                    };
                    if n < 0 {
                        return Err(os_error("splice"));
                    }
                    Ok(n as usize)
                })
                .await
            }
        }
    }
}

impl DecoyBuffer {
    /// Puts references to the mapping's pages into the pipe `write`.
    fn vmsplice_into(&self, write: RawFd) -> io::Result<()> {
        let iov = libc::iovec {
            iov_base: self.map.as_ptr().cast(),
            iov_len: self.len,
        };
        // SAFETY: `iov` describes our live mapping; the pipe is empty and holds far more than a
        // ClientHello, so this does not block.
        let queued = unsafe { libc::vmsplice(write, &iov, 1, 0) };
        if queued < 0 {
            return Err(os_error("vmsplice"));
        }
        if queued as usize != self.len {
            return Err(io::Error::other(format!(
                "vmsplice queued {queued} of {} bytes",
                self.len
            )));
        }
        Ok(())
    }
}

impl Drop for DecoyBuffer {
    fn drop(&mut self) {
        // SAFETY: the mapping was created with this length and is not used after this. Queued
        // segments hold their own page references, so they outlive the mapping safely.
        if unsafe { libc::munmap(self.map.as_ptr().cast(), self.len) } != 0 {
            log::warn!(
                "munmap of the decoy buffer failed: {}",
                io::Error::last_os_error()
            );
        }
    }
}

fn map_shared(len: usize, flags: libc::c_int, fd: RawFd) -> io::Result<NonNull<u8>> {
    // SAFETY: a new mapping at a kernel-chosen address; checked against MAP_FAILED.
    let addr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            fd,
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return Err(os_error("mmap"));
    }
    NonNull::new(addr.cast()).ok_or_else(|| io::Error::other("mmap returned null"))
}

/// Calls `step(bytes_sent)` whenever `stream` is writable until `len` bytes are sent.
async fn send_all(
    stream: &TcpStream,
    len: usize,
    what: &str,
    mut step: impl FnMut(usize) -> io::Result<usize>,
) -> io::Result<()> {
    let mut sent = 0;
    while sent < len {
        stream.writable().await?;
        match stream.try_io(Interest::WRITABLE, || step(sent)) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("{what} sent nothing after {sent} of {len} bytes"),
                ))
            }
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn get_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    what: &str,
) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` is writable for `len` bytes.
    let ret =
        unsafe { libc::getsockopt(fd, level, name, ptr::addr_of_mut!(value).cast(), &mut len) };
    check(ret, what)?;
    Ok(value)
}

fn set_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
    what: &str,
) -> io::Result<()> {
    // SAFETY: `value` is readable for the length passed.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            ptr::addr_of!(value).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    check(ret, what).map(|_| ())
}

/// The last OS error with `what` failed in front; the error kind is kept.
fn os_error(what: &str) -> io::Error {
    let err = io::Error::last_os_error();
    io::Error::new(err.kind(), format!("{what}: {err}"))
}

fn check(ret: libc::c_int, what: &str) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(os_error(what))
    } else {
        Ok(ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zerocopy::plan::{decoy_client_hello, plan};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// A fake ClientHello record of `payload_len` bytes after its header, with a recognizable SNI.
    fn real_client_hello(payload_len: usize) -> Vec<u8> {
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(payload_len as u16).to_be_bytes());
        record.push(0x01);
        record.extend((1..payload_len).map(|i| b"real.example."[i % 13]));
        record
    }

    async fn loopback_pair(ip: IpAddr) -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind((ip, 0)).await?;
        let addr = listener.local_addr()?;
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        Ok((client?, accepted?.0))
    }

    /// Sends a real ClientHello behind an MD5-signed decoy over loopback and checks that the
    /// server reads exactly the real bytes, while the client had to retransmit (the decoy was
    /// dropped, and its segment carried the real bytes the second time).
    async fn md5_decoy_round_trip(ip: IpAddr, kind: BufferKind) {
        let (client, mut server) = loopback_pair(ip).await.expect("loopback connection");
        let decoy = decoy_client_hello("decoy.example", &mut rand::thread_rng());
        let plan = plan(&real_client_hello(1400), decoy).unwrap();

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.map(|_| got)
        });

        let mut client = client;
        timeout(
            TEST_TIMEOUT,
            send_decoy(&client, &plan, DropMethod::Md5, kind),
        )
        .await
        .expect("decoy send timed out")
        .expect("decoy send failed");
        client.write_all(&plan.tail).await.unwrap();
        client.shutdown().await.unwrap();

        let got = timeout(TEST_TIMEOUT, reader)
            .await
            .expect("server read timed out")
            .unwrap()
            .unwrap();
        let mut expected = plan.real.clone();
        expected.extend_from_slice(&plan.tail);
        assert_eq!(got.len(), expected.len());
        assert!(got == expected, "server must receive the real bytes only");
        assert!(
            !got.windows(13).any(|w| w == b"decoy.example"),
            "the decoy reached the server"
        );

        let info = tcp_info(client.as_raw_fd()).unwrap();
        assert!(
            info.total_retrans >= 1,
            "the decoy segment must have been retransmitted, total_retrans={}",
            info.total_retrans
        );
    }

    #[tokio::test]
    async fn md5_decoy_is_replaced_by_the_real_bytes_memfd_ipv4() {
        md5_decoy_round_trip(IpAddr::from([127, 0, 0, 1]), BufferKind::Memfd).await;
    }

    #[tokio::test]
    async fn md5_decoy_is_replaced_by_the_real_bytes_pipe_ipv4() {
        md5_decoy_round_trip(IpAddr::from([127, 0, 0, 1]), BufferKind::Pipe).await;
    }

    #[tokio::test]
    async fn md5_decoy_is_replaced_by_the_real_bytes_ipv6() {
        let ip = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
        if std::net::TcpListener::bind((ip, 0)).is_err() {
            eprintln!("skipping: IPv6 loopback is unavailable");
            return;
        }
        md5_decoy_round_trip(ip, BufferKind::Memfd).await;
    }

    #[tokio::test]
    async fn ttl_drop_is_applied_and_restored() {
        for ip in [
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let Ok((client, _server)) = loopback_pair(ip).await else {
                assert!(ip.is_ipv6(), "IPv4 loopback must work");
                continue;
            };
            let fd = client.as_raw_fd();
            let peer = client.peer_addr().unwrap();
            let (level, name) = ttl_option(&peer);
            let before = get_int(fd, level, name, "ttl").unwrap();

            let saved = apply_drop(fd, DropMethod::Ttl(3), peer).unwrap();
            assert_eq!(get_int(fd, level, name, "ttl").unwrap(), 3);
            restore_drop(fd, &saved).unwrap();
            assert_eq!(get_int(fd, level, name, "ttl").unwrap(), before);
        }
    }

    #[tokio::test]
    async fn md5_drop_is_applied_and_removed() {
        let (client, _server) = loopback_pair(IpAddr::from([127, 0, 0, 1])).await.unwrap();
        let fd = client.as_raw_fd();
        let peer = client.peer_addr().unwrap();
        let saved = apply_drop(fd, DropMethod::Md5, peer).unwrap();
        assert_eq!(saved, Saved::Md5(peer.ip()));
        restore_drop(fd, &saved).unwrap();
    }

    #[test]
    fn probes_accept_supported_drops_and_buffers() {
        probe_drop(DropMethod::Ttl(8)).unwrap();
        probe_drop(DropMethod::Md5).unwrap();
        probe_buffer(BufferKind::Memfd).unwrap();
        probe_buffer(BufferKind::Pipe).unwrap();
    }

    #[test]
    fn buffer_holds_the_decoy_then_the_overwrite() {
        for kind in [BufferKind::Memfd, BufferKind::Pipe] {
            let mut buffer = DecoyBuffer::new(b"decoy bytes", kind).unwrap();
            assert_eq!(buffer.contents(), b"decoy bytes");
            buffer.overwrite(b"real  bytes");
            assert_eq!(buffer.contents(), b"real  bytes");
        }
        assert!(DecoyBuffer::new(&[], BufferKind::Memfd).is_err());
    }

    #[test]
    fn memfd_buffer_is_shared_with_the_file() {
        let mut buffer = DecoyBuffer::new(b"abc", BufferKind::Memfd).unwrap();
        buffer.overwrite(b"xyz");
        let Source::Memfd(memfd) = &buffer.source else {
            panic!("memfd buffer expected");
        };
        let mut read = [0u8; 3];
        // SAFETY: pread(2) into a 3 byte buffer.
        let n = unsafe { libc::pread(memfd.as_raw_fd(), read.as_mut_ptr().cast(), 3, 0) };
        assert_eq!(n, 3);
        assert_eq!(&read, b"xyz", "sendfile must see the overwritten bytes");
    }

    #[test]
    #[should_panic(expected = "length mismatch")]
    fn overwrite_rejects_a_different_length() {
        DecoyBuffer::new(b"abc", BufferKind::Memfd)
            .unwrap()
            .overwrite(b"abcd");
    }

    #[tokio::test]
    async fn send_decoy_rejects_unequal_lengths() {
        let (client, _server) = loopback_pair(IpAddr::from([127, 0, 0, 1])).await.unwrap();
        let plan = DecoyPlan {
            decoy: vec![1, 2, 3],
            real: vec![1, 2],
            tail: vec![9],
        };
        let err = send_decoy(&client, &plan, DropMethod::Md5, BufferKind::Memfd)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    fn linger(fd: RawFd) -> libc::linger {
        let mut value = libc::linger {
            l_onoff: 0,
            l_linger: 0,
        };
        let mut len = mem::size_of::<libc::linger>() as libc::socklen_t;
        // SAFETY: `value` is writable for `len` bytes.
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                ptr::addr_of_mut!(value).cast(),
                &mut len,
            )
        };
        check(ret, "getsockopt(SO_LINGER)").unwrap();
        value
    }

    /// A decoy that fails once under way must not leave the socket able to retransmit it with
    /// the normal TTL: the drop stays, and closing the socket resets it.
    #[tokio::test]
    async fn failed_decoy_keeps_the_drop_and_resets_on_close() {
        let (client, _server) = loopback_pair(IpAddr::from([127, 0, 0, 1])).await.unwrap();
        let fd = client.as_raw_fd();
        let peer = client.peer_addr().unwrap();
        let (level, name) = ttl_option(&peer);
        let normal_ttl = get_int(fd, level, name, "ttl").unwrap();
        assert_ne!(normal_ttl, 3);
        assert_eq!(linger(fd).l_onoff, 0);
        // A shut-down write side makes the decoy's sendfile fail after the drop is applied.
        // SAFETY: shutdown(2) on our open socket.
        check(unsafe { libc::shutdown(fd, libc::SHUT_WR) }, "shutdown").unwrap();

        let decoy = decoy_client_hello("decoy.example", &mut rand::thread_rng());
        let plan = plan(&real_client_hello(1400), decoy).unwrap();
        let result = timeout(
            TEST_TIMEOUT,
            send_decoy(&client, &plan, DropMethod::Ttl(3), BufferKind::Memfd),
        )
        .await
        .expect("decoy send timed out");

        assert!(result.is_err(), "sending on a shut-down socket must fail");
        assert_eq!(get_int(fd, level, name, "ttl").unwrap(), 3, "drop kept");
        let linger = linger(fd);
        assert_eq!((linger.l_onoff, linger.l_linger), (1, 0), "reset on close");
    }

    #[tokio::test]
    async fn unacked_bytes_count_what_the_peer_has_not_acknowledged() {
        let (mut client, mut server) = loopback_pair(IpAddr::from([127, 0, 0, 1])).await.unwrap();
        let fd = client.as_raw_fd();
        let peer = client.peer_addr().unwrap();

        client.write_all(&[7; 100]).await.unwrap();
        let mut got = [0u8; 100];
        server.read_exact(&mut got).await.unwrap();
        timeout(TEST_TIMEOUT, async {
            while unacked_bytes(fd).unwrap() != 0 {
                sleep(POLL).await;
            }
        })
        .await
        .expect("acknowledged bytes must leave the count");

        // The server drops segments signed with a key it does not have: nothing is acknowledged.
        let saved = apply_drop(fd, DropMethod::Md5, peer).unwrap();
        client.write_all(&[8; 100]).await.unwrap();
        sleep(Duration::from_millis(50)).await;
        let unacked = unacked_bytes(fd).unwrap();
        assert!(unacked >= 100, "unacked={unacked}");
        assert!(!decoy_acknowledged(unacked, 100));
        restore_drop(fd, &saved).unwrap();
    }

    /// A decoy the drop does not stop reaches the server; that is only worth a warning, and the
    /// send itself succeeds.
    #[tokio::test]
    async fn an_acknowledged_decoy_only_warns() {
        let (client, mut server) = loopback_pair(IpAddr::from([127, 0, 0, 1])).await.unwrap();
        let decoy = decoy_client_hello("decoy.example", &mut rand::thread_rng());
        let plan = plan(&real_client_hello(1400), decoy).unwrap();

        // Loopback delivers any TTL, so the decoy is acknowledged.
        timeout(
            TEST_TIMEOUT,
            send_decoy(&client, &plan, DropMethod::Ttl(64), BufferKind::Memfd),
        )
        .await
        .expect("decoy send timed out")
        .expect("an acknowledged decoy must not fail the send");

        // Loopback hands the sender's page references to the receive queue, so the overwrite
        // may show through there: only the length is checked.
        let mut got = vec![0u8; plan.decoy.len()];
        timeout(TEST_TIMEOUT, server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unacked_bytes(client.as_raw_fd()).unwrap(),
            0,
            "acknowledged"
        );
        assert_eq!(linger(client.as_raw_fd()).l_onoff, 0, "a normal close");
    }

    #[test]
    fn decoy_acknowledgement_and_hints() {
        assert!(decoy_acknowledged(0, 300));
        assert!(decoy_acknowledged(299, 300));
        assert!(!decoy_acknowledged(300, 300));
        assert!(!decoy_acknowledged(900, 300));
        assert!(leak_hint(DropMethod::Ttl(9)).contains("--fake-ttl (now 9)"));
        assert!(leak_hint(DropMethod::Md5).contains("MD5"));
    }

    #[test]
    fn settle_time_follows_the_round_trip_within_bounds() {
        let info = |rtt: u32, rttvar: u32| TcpInfo {
            rtt,
            rttvar,
            ..TcpInfo::default()
        };
        assert_eq!(settle_time(&info(10, 5)), SETTLE_MIN);
        assert_eq!(
            settle_time(&info(40_000, 10_000)),
            Duration::from_millis(50)
        );
        assert_eq!(settle_time(&info(2_000_000, 0)), SETTLE_MAX);
    }
}
