//! Zero-copy SNI spoofing relies on Linux `sendfile`/`splice` page sharing, so elsewhere
//! `--fake-sni-mode zerocopy` is accepted but fails at startup.

use std::fmt;
use std::io;

use tokio::net::TcpStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropMethod {
    Ttl(u8),
    Md5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyPlan {
    pub decoy: Vec<u8>,
    pub real: Vec<u8>,
    pub tail: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanError;

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("zero-copy SNI spoofing is unsupported on this platform")
    }
}

impl std::error::Error for PlanError {}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "--fake-sni-mode zerocopy is only supported on Linux and Android, not on {}",
            std::env::consts::OS
        ),
    )
}

#[derive(Debug)]
pub struct ZeroCopySpoofer;

impl ZeroCopySpoofer {
    pub fn new(_fake_sni: &str, _drop: DropMethod) -> io::Result<Self> {
        Err(unsupported())
    }

    pub fn fake_sni(&self) -> &str {
        ""
    }

    pub fn drop_method(&self) -> DropMethod {
        DropMethod::Md5
    }

    pub fn plan(&self, _record: &[u8]) -> Result<DecoyPlan, PlanError> {
        Err(PlanError)
    }

    pub async fn send_decoy(&self, _stream: &TcpStream, _plan: &DecoyPlan) -> io::Result<()> {
        Err(unsupported())
    }
}
