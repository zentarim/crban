use super::*;

#[test]
fn window_usec_bounds_basic() {
    let (start, end) = window_usec_bounds(1_000, 10);
    assert_eq!(start, 990_000_000);
    assert_eq!(end, 1_000_000_000);
}

#[test]
fn window_usec_bounds_saturates_when_window_exceeds_now() {
    let (start, end) = window_usec_bounds(5, 100);
    assert_eq!(start, 0);
    assert_eq!(end, 5_000_000);
}

#[test]
fn unit_match_formats_systemd_field() {
    let s = unit_match_cstring("sshd.service").unwrap();
    assert_eq!(s.to_str().unwrap(), "_SYSTEMD_UNIT=sshd.service");
}

#[test]
fn unit_match_rejects_empty_and_nul() {
    assert!(unit_match_cstring("").is_err());
    assert!(unit_match_cstring("bad\0unit").is_err());
}

#[test]
fn message_payload_strips_prefix() {
    assert_eq!(
        message_payload(b"MESSAGE=Failed password for root"),
        Some(&b"Failed password for root"[..])
    );
    assert_eq!(message_payload(b"MESSAGE="), Some(&b""[..]));
    assert_eq!(message_payload(b"PRIORITY=6"), None);
    assert_eq!(message_payload(b"MESSAGE=\xff"), Some(&b"\xff"[..]));
}

#[test]
fn sd_err_maps_negative_errno() {
    let err = sd_err("op", -libc::EACCES);
    assert!(err.0.contains("op"));
    assert!(err.0.contains("Permission") || err.0.contains("os error 13"));
}
