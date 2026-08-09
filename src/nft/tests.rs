use super::*;

#[test]
fn map_mnl_status_ok_on_non_negative() {
    assert!(map_mnl_status("op", 0, 0, None).is_ok());
    assert!(map_mnl_status("op", 1, 0, None).is_ok());
}

#[test]
fn map_mnl_status_add_treats_eexist_as_ok() {
    // libmnl: status MNL_CB_ERROR (-1), real code in errno.
    assert!(map_mnl_status("add", -1, EEXIST, Some(EEXIST)).is_ok());
    let err = map_mnl_status("add", -1, ENOENT, Some(EEXIST)).unwrap_err();
    assert!(err.0.contains("add"));
}

#[test]
fn map_mnl_status_delete_treats_enoent_as_ok() {
    assert!(map_mnl_status("delete", -1, ENOENT, Some(ENOENT)).is_ok());
    let err = map_mnl_status("delete", -1, EEXIST, Some(ENOENT)).unwrap_err();
    assert!(err.0.contains("delete"));
}

#[test]
fn map_mnl_status_reads_errno_not_negated_status() {
    // Regression: treating status -1 as EPERM hid the real ENOENT.
    assert!(map_mnl_status("delete", -1, ENOENT, Some(ENOENT)).is_ok());
    let err = map_mnl_status("delete", -1, ENOENT, None).unwrap_err();
    assert!(err.0.contains("No such file") || err.0.contains("os error 2"));
}

#[test]
fn add_without_resolve_fails() {
    let mut nft = NftTables::new("filter", "crban_ssh").unwrap();
    let err = nft.add_element(0x7f00_0001).unwrap_err();
    assert!(err.0.contains("not resolved"));
}

#[test]
fn delete_without_resolve_fails() {
    let mut nft = NftTables::new("filter", "crban_ssh").unwrap();
    let err = nft.delete_element(0x7f00_0001).unwrap_err();
    assert!(err.0.contains("not resolved"));
}

#[test]
fn list_without_resolve_fails() {
    let mut nft = NftTables::new("filter", "crban_ssh").unwrap();
    let err = nft.list_elements().unwrap_err();
    assert!(err.0.contains("not resolved"));
}

#[test]
fn new_rejects_nul_in_names() {
    assert!(NftTables::new("fil\0ter", "set").is_err());
    assert!(NftTables::new("filter", "se\0t").is_err());
}
