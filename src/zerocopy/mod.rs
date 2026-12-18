//! Zero-copy SNI spoofing (`--fake-sni-mode zerocopy`), for Linux and Android.
//!
//! The real ClientHello is re-framed so that its first TLS record is exactly as long as a decoy
//! ClientHello naming the fake SNI. The decoy is sent from shared pages that the socket's queued
//! segment keeps referencing (a `memfd` sent with `sendfile`, or shared memory `vmsplice`d into a
//! pipe), while a socket option makes it die before the origin server: a low TTL / hop limit, or
//! a TCP MD5 signature the server has no key for. Once the decoy has left, the pages are
//! overwritten with the real first record. The decoy is never acknowledged, so the kernel
//! retransmits that same segment, now carrying the real bytes, with the normal TTL. The rest of
//! the ClientHello follows at once, so the server's SACK triggers a fast retransmit.
//!
//! DPI that keeps the first segment it sees for a sequence range reads the decoy SNI; the server
//! only ever receives the real ClientHello. The kernel builds every packet, so no raw sockets or
//! capabilities are needed, and routing, TCP options and checksums stay correct.

mod plan;
mod sys;

use std::fmt;
use std::io;

use tokio::net::TcpStream;

pub use plan::{DecoyPlan, PlanError};
use sys::BufferKind;

/// How the decoy is made to die before the origin server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropMethod {
    /// Send it with this IP TTL / IPv6 hop limit: past the DPI box, short of the server.
    Ttl(u8),
    /// Sign it with a TCP MD5 option (RFC 2385); a server without the key drops it.
    Md5,
}

impl fmt::Display for DropMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ttl(ttl) => write!(f, "TTL {ttl}"),
            Self::Md5 => write!(f, "a TCP MD5 signature"),
        }
    }
}

/// Sends ClientHellos behind zero-copy decoys. Cheap to build: it holds no sockets or threads.
#[derive(Debug)]
pub struct ZeroCopySpoofer {
    fake_sni: String,
    drop: DropMethod,
    buffer: BufferKind,
}

impl ZeroCopySpoofer {
    /// Validates `fake_sni` and checks that the kernel supports `drop` and a decoy buffer.
    pub fn new(fake_sni: &str, drop: DropMethod) -> io::Result<Self> {
        let fake_sni = plan::normalize_decoy_sni(fake_sni)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        if drop == DropMethod::Ttl(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the decoy TTL must be between 1 and 255",
            ));
        }
        sys::probe_drop(drop).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("dropping the decoy with {drop} is not supported here: {e}"),
            )
        })?;
        let buffer = match sys::probe_buffer(BufferKind::Memfd) {
            Ok(()) => BufferKind::Memfd,
            Err(memfd_err) => {
                sys::probe_buffer(BufferKind::Pipe).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("no decoy buffer available ({memfd_err}; {e})"),
                    )
                })?;
                log::info!("memfd_create is unavailable ({memfd_err}), decoys use vmsplice");
                BufferKind::Pipe
            }
        };
        Ok(Self {
            fake_sni,
            drop,
            buffer,
        })
    }

    pub fn fake_sni(&self) -> &str {
        &self.fake_sni
    }

    pub fn drop_method(&self) -> DropMethod {
        self.drop
    }

    /// Plans a fresh decoy for the real ClientHello `record` (one whole TLS record).
    pub fn plan(&self, record: &[u8]) -> Result<DecoyPlan, PlanError> {
        let decoy = plan::decoy_client_hello(&self.fake_sni, &mut rand::thread_rng());
        plan::plan(record, decoy)
    }

    /// Sends `plan.decoy` and puts `plan.real` in its place; the caller sends `plan.tail` next.
    /// On error the connection must be closed.
    pub async fn send_decoy(&self, stream: &TcpStream, plan: &DecoyPlan) -> io::Result<()> {
        sys::send_decoy(stream, plan, self.drop, self.buffer).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_validates_the_sni_and_the_ttl() {
        assert!(ZeroCopySpoofer::new("1.2.3.4", DropMethod::Md5).is_err());
        assert!(ZeroCopySpoofer::new("bad name", DropMethod::Md5).is_err());
        assert!(ZeroCopySpoofer::new("ok.example", DropMethod::Ttl(0)).is_err());
        let spoofer = ZeroCopySpoofer::new("OK.Example", DropMethod::Ttl(4)).unwrap();
        assert_eq!(spoofer.fake_sni(), "ok.example");
        assert_eq!(spoofer.drop_method(), DropMethod::Ttl(4));
    }

    #[test]
    fn plans_carry_a_fresh_decoy_each_time() {
        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        let mut record = vec![0x16, 0x03, 0x01, 0x05, 0xdc, 0x01];
        record.resize(5 + 1500, 0xaa);
        let a = spoofer.plan(&record).unwrap();
        let b = spoofer.plan(&record).unwrap();
        assert_eq!(a.real, b.real);
        assert_eq!(a.tail, b.tail);
        assert_ne!(a.decoy, b.decoy);
    }
}
