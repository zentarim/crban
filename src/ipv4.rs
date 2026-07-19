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

/// Parse failure for an IPv4 CIDR string (`a.b.c.d/n`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseIpv4CidrError {
    #[error("invalid IPv4 CIDR: {0}")]
    Invalid(String),
    #[error("IPv4 CIDR must include a prefix length (e.g. /32), bare address rejected: {0}")]
    MissingPrefix(String),
    #[error("IPv6 CIDR is not supported: {0}")]
    Ipv6NotSupported(String),
    #[error("invalid IPv4 CIDR prefix length: {0}")]
    InvalidPrefix(String),
    #[error("IPv4 CIDR has non-zero host bits: {0}")]
    HostBitsSet(String),
}

/// IPv4 network in CIDR form (`a.b.c.d/n`), validated at parse time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    /// Parse `a.b.c.d/n` with `n` in `0..=32`. Bare addresses without `/` are rejected.
    pub fn parse(s: &str) -> Result<Self, ParseIpv4CidrError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(ParseIpv4CidrError::Invalid(s.to_owned()));
        }
        if s.contains(':') {
            return Err(ParseIpv4CidrError::Ipv6NotSupported(s.to_owned()));
        }
        let (addr_part, prefix_part) = s
            .split_once('/')
            .ok_or_else(|| ParseIpv4CidrError::MissingPrefix(s.to_owned()))?;
        if prefix_part.is_empty() || prefix_part.contains('/') {
            return Err(ParseIpv4CidrError::Invalid(s.to_owned()));
        }
        let prefix_len: u8 = prefix_part
            .parse()
            .map_err(|_| ParseIpv4CidrError::InvalidPrefix(prefix_part.to_owned()))?;
        if prefix_len > 32 {
            return Err(ParseIpv4CidrError::InvalidPrefix(prefix_part.to_owned()));
        }
        let network =
            parse_ipv4(addr_part).map_err(|_| ParseIpv4CidrError::Invalid(s.to_owned()))?;
        let mask = cidr_mask(prefix_len);
        if network & !mask != 0 {
            return Err(ParseIpv4CidrError::HostBitsSet(s.to_owned()));
        }
        Ok(Self { network, mask })
    }

    #[cfg(test)]
    pub fn prefix_len(&self) -> u8 {
        self.mask.leading_ones() as u8
    }

    /// Whether `addr` (host-order IPv4) lies in this network.
    pub fn contains(&self, addr: u32) -> bool {
        addr & self.mask == self.network
    }
}

fn cidr_mask(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        32 => u32::MAX,
        n => u32::MAX << (32 - n),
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

    #[test]
    fn cidr_parse_valid() {
        let cidr = Ipv4Cidr::parse("0.0.0.0/0").unwrap();
        assert_eq!(cidr.network, 0);
        assert_eq!(cidr.prefix_len(), 0);

        let cidr = Ipv4Cidr::parse("192.0.2.0/24").unwrap();
        assert_eq!(cidr.network, parse_ipv4("192.0.2.0").unwrap());
        assert_eq!(cidr.prefix_len(), 24);

        let cidr = Ipv4Cidr::parse("10.0.0.1/32").unwrap();
        assert_eq!(cidr.network, parse_ipv4("10.0.0.1").unwrap());
        assert_eq!(cidr.prefix_len(), 32);
    }

    #[test]
    fn cidr_parse_rejects_bare_address() {
        assert_eq!(
            Ipv4Cidr::parse("192.0.2.1").unwrap_err(),
            ParseIpv4CidrError::MissingPrefix("192.0.2.1".into())
        );
    }

    #[test]
    fn cidr_parse_rejects_ipv6() {
        assert_eq!(
            Ipv4Cidr::parse("2001:db8::/32").unwrap_err(),
            ParseIpv4CidrError::Ipv6NotSupported("2001:db8::/32".into())
        );
    }

    #[test]
    fn cidr_parse_rejects_invalid_prefix() {
        assert!(matches!(
            Ipv4Cidr::parse("192.0.2.0/33").unwrap_err(),
            ParseIpv4CidrError::InvalidPrefix(_)
        ));
        assert!(matches!(
            Ipv4Cidr::parse("192.0.2.0/x").unwrap_err(),
            ParseIpv4CidrError::InvalidPrefix(_)
        ));
    }

    #[test]
    fn cidr_parse_rejects_host_bits() {
        assert_eq!(
            Ipv4Cidr::parse("192.0.2.1/24").unwrap_err(),
            ParseIpv4CidrError::HostBitsSet("192.0.2.1/24".into())
        );
        assert_eq!(
            Ipv4Cidr::parse("10.0.0.1/8").unwrap_err(),
            ParseIpv4CidrError::HostBitsSet("10.0.0.1/8".into())
        );
    }

    #[test]
    fn cidr_contains_membership() {
        let cidr = Ipv4Cidr::parse("192.0.2.0/24").unwrap();
        assert!(cidr.contains(parse_ipv4("192.0.2.0").unwrap()));
        assert!(cidr.contains(parse_ipv4("192.0.2.44").unwrap()));
        assert!(!cidr.contains(parse_ipv4("192.0.3.1").unwrap()));

        let all = Ipv4Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(parse_ipv4("203.0.113.9").unwrap()));

        let host = Ipv4Cidr::parse("10.0.0.1/32").unwrap();
        assert!(host.contains(parse_ipv4("10.0.0.1").unwrap()));
        assert!(!host.contains(parse_ipv4("10.0.0.2").unwrap()));
    }
}
