use super::*;

fn plain_header() -> ListHeader {
    ListHeader {
        typename: Some("hash:ip".into()),
        family: Some(ffi::NFPROTO_IPV4 as u8),
        has_timeout: false,
        cadt_flags: 0,
    }
}

#[test]
fn validate_accepts_plain_hash_ip_inet() {
    validate_list_header(&plain_header()).unwrap();
}

#[test]
fn validate_rejects_wrong_type() {
    let mut h = plain_header();
    h.typename = Some("hash:net".into());
    let err = validate_list_header(&h).unwrap_err();
    assert!(err.0.contains("hash:ip"), "{err}");
}

#[test]
fn validate_rejects_timeout() {
    let mut h = plain_header();
    h.has_timeout = true;
    let err = validate_list_header(&h).unwrap_err();
    assert!(err.0.contains("timeout"), "{err}");
}

#[test]
fn validate_rejects_counters() {
    let mut h = plain_header();
    h.cadt_flags = ffi::IPSET_FLAG_WITH_COUNTERS;
    let err = validate_list_header(&h).unwrap_err();
    assert!(err.0.contains("counters"), "{err}");
}

#[test]
fn validate_rejects_skbinfo() {
    let mut h = plain_header();
    h.cadt_flags = ffi::IPSET_FLAG_WITH_SKBINFO;
    let err = validate_list_header(&h).unwrap_err();
    assert!(err.0.contains("skbinfo"), "{err}");
}

#[test]
fn validate_rejects_non_inet_family() {
    let mut h = plain_header();
    h.family = Some(10); // NFPROTO_IPV6
    let err = validate_list_header(&h).unwrap_err();
    assert!(err.0.contains("inet"), "{err}");
}

#[test]
fn validate_rejects_missing_typename_or_family() {
    let mut h = plain_header();
    h.typename = None;
    assert!(validate_list_header(&h).unwrap_err().0.contains("typename"));
    let mut h = plain_header();
    h.family = None;
    assert!(validate_list_header(&h).unwrap_err().0.contains("family"));
}

#[test]
fn map_ipset_status_add_treats_eexist_and_ipset_exist_as_ok() {
    assert!(map_ipset_status("add", -1, EEXIST, Some(true)).is_ok());
    assert!(map_ipset_status("add", -1, ffi::IPSET_ERR_EXIST as i32, Some(true)).is_ok());
    let err = map_ipset_status("add", -1, ENOENT, Some(true)).unwrap_err();
    assert!(err.0.contains("add"));
}

#[test]
fn map_ipset_status_delete_treats_enoent_and_ipset_exist_as_ok() {
    assert!(map_ipset_status("delete", -1, ENOENT, Some(false)).is_ok());
    assert!(map_ipset_status("delete", -1, ffi::IPSET_ERR_EXIST as i32, Some(false)).is_ok());
    let err = map_ipset_status("delete", -1, EEXIST, Some(false)).unwrap_err();
    assert!(err.0.contains("delete"));
}

#[test]
fn new_rejects_empty_and_nul_and_too_long() {
    assert!(IpsetBanSet::new("").is_err());
    assert!(IpsetBanSet::new("bad\0name").is_err());
    let long = "a".repeat(ffi::IPSET_MAXNAMELEN as usize);
    assert!(IpsetBanSet::new(&long).is_err());
}

#[test]
fn add_without_resolve_fails() {
    let mut set = IpsetBanSet::new("crban_unresolved").unwrap();
    let err = set.add_element(0xc000_0209).unwrap_err();
    assert!(err.0.contains("not resolved"), "{err}");
}

#[test]
fn delete_without_resolve_fails() {
    let mut set = IpsetBanSet::new("crban_unresolved").unwrap();
    let err = set.delete_element(0xc000_0209).unwrap_err();
    assert!(err.0.contains("not resolved"), "{err}");
}

#[test]
fn list_without_resolve_fails() {
    let mut set = IpsetBanSet::new("crban_unresolved").unwrap();
    let err = set.list_elements().unwrap_err();
    assert!(err.0.contains("not resolved"), "{err}");
}
