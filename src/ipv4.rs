//! IPv4 Address as a host-order `u32`.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use thiserror::Error;

/// Parse failure for a dotted-quad IPv4 string.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid IPv4 address: {0}")]
pub struct ParseIpv4Error(String);

/// Parse a dotted-quad IPv4 string into host-order `u32`.
pub fn parse_ipv4(s: &str) -> Result<u32, ParseIpv4Error> {
    Ipv4Addr::from_str(s)
        .map(u32::from)
        .map_err(|_| ParseIpv4Error(s.to_owned()))
}

/// Format a host-order `u32` as a dotted-quad string.
pub fn format_ipv4(addr: u32) -> String {
    Ipv4Addr::from(addr).to_string()
}

/// Newtype wrapper used when a typed IPv4 is clearer than a bare `u32`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Ipv4(pub u32);

impl Ipv4 {
    /// Parse from a dotted-quad string.
    pub fn parse(s: &str) -> Result<Self, ParseIpv4Error> {
        parse_ipv4(s).map(Self)
    }

    /// Host-order integer identity.
    pub fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format_ipv4(self.0))
    }
}

impl From<Ipv4Addr> for Ipv4 {
    fn from(addr: Ipv4Addr) -> Self {
        Self(u32::from(addr))
    }
}

impl From<Ipv4> for Ipv4Addr {
    fn from(addr: Ipv4) -> Self {
        Ipv4Addr::from(addr.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_dotted_quad() {
        assert_eq!(parse_ipv4("0.0.0.0").unwrap(), 0);
        assert_eq!(parse_ipv4("127.0.0.1").unwrap(), 0x7f00_0001);
        assert_eq!(parse_ipv4("192.0.2.1").unwrap(), 0xc000_0201);
        assert_eq!(parse_ipv4("255.255.255.255").unwrap(), u32::MAX);
    }

    #[test]
    fn parse_rejects_invalid() {
        assert!(parse_ipv4("").is_err());
        assert!(parse_ipv4("not-an-ip").is_err());
        assert!(parse_ipv4("1.2.3").is_err());
        assert!(parse_ipv4("1.2.3.4.5").is_err());
        assert!(parse_ipv4("256.0.0.1").is_err());
        assert!(parse_ipv4("::1").is_err());
        assert!(parse_ipv4(" 127.0.0.1").is_err());
    }

    #[test]
    fn format_round_trips() {
        for s in ["0.0.0.0", "10.0.0.1", "192.0.2.44", "255.255.255.255"] {
            let n = parse_ipv4(s).unwrap();
            assert_eq!(format_ipv4(n), s);
        }
    }

    #[test]
    fn ipv4_newtype_display() {
        let ip = Ipv4::parse("203.0.113.9").unwrap();
        assert_eq!(ip.as_u32(), 0xcb00_7109);
        assert_eq!(ip.to_string(), "203.0.113.9");
    }
}
