//! The decoy drop method, shared by the Linux implementation and the unsupported-platform stub
//! so both expose the same type and `Display` output.

use std::fmt;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_the_drop_method_for_startup_logs() {
        assert_eq!(DropMethod::Ttl(4).to_string(), "TTL 4");
        assert_eq!(DropMethod::Md5.to_string(), "a TCP MD5 signature");
    }
}
