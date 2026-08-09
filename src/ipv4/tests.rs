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
