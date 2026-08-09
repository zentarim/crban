use std::ffi::CString;

use super::*;

#[test]
fn alloc_succeeds() {
    let set = NftnlSet::alloc().expect("nftnl_set_alloc");
    assert!(!set.as_ptr().is_null());
    let elem = NftnlSetElem::alloc().expect("nftnl_set_elem_alloc");
    assert!(!elem.as_ptr().is_null());
}

#[test]
fn set_str_and_u32_on_set() {
    let mut set = NftnlSet::alloc().expect("alloc set");
    set.set_u32(ffi::NFTNL_SET_FAMILY as u16, ffi::NFPROTO_IPV4);
    let table = CString::new("filter").unwrap();
    set.set_str(ffi::NFTNL_SET_TABLE as u16, &table)
        .expect("set table");
    let name = CString::new("crban_test").unwrap();
    set.set_str(ffi::NFTNL_SET_NAME as u16, &name)
        .expect("set name");
}

#[test]
fn elem_key_ipv4_roundtrip() {
    let mut elem = NftnlSetElem::alloc().expect("alloc elem");
    let key = 0xc000_0201u32.to_be_bytes();
    elem.set(ffi::NFTNL_SET_ELEM_KEY as u16, &key)
        .expect("set key");

    // SAFETY: `elem` is a live local object.
    let ip = unsafe { elem_key_ipv4(elem.as_mut_ptr()) };
    assert_eq!(ip, Some(0xc000_0201));
}

#[test]
fn elem_key_ipv4_rejects_non_ipv4_key() {
    let mut elem = NftnlSetElem::alloc().expect("alloc elem");
    elem.set(ffi::NFTNL_SET_ELEM_KEY as u16, &[1, 2, 3])
        .expect("set short key");

    // SAFETY: `elem` is a live local object.
    let ip = unsafe { elem_key_ipv4(elem.as_mut_ptr()) };
    assert_eq!(ip, None);
}

#[test]
fn add_elem_transfers_ownership() {
    let mut set = NftnlSet::alloc().expect("alloc set");
    let mut elem = NftnlSetElem::alloc().expect("alloc elem");
    let key = 0x7f00_0001u32.to_be_bytes();
    elem.set(ffi::NFTNL_SET_ELEM_KEY as u16, &key)
        .expect("set key");
    set.add_elem(elem);
    // `elem` was consumed; set drop frees the attached element.
}
