use super::*;

#[test]
fn with_attr_nest_commits_on_ok_and_grows_message() {
    let mut header = IpsetHeader::build(
        ffi::IPSET_CMD_ADD as u16,
        (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK) as u16,
        1,
    )
    .unwrap();
    let before = header.nlmsg_len();
    header
        .with_attr_nest(ffi::IPSET_ATTR_DATA as u16, |_| Ok(()))
        .unwrap();
    assert!(
        header.nlmsg_len() > before,
        "committed nest should remain in the message"
    );
}

#[test]
fn with_attr_nest_cancels_on_err_and_restores_length() {
    let mut header = IpsetHeader::build(
        ffi::IPSET_CMD_ADD as u16,
        (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK) as u16,
        1,
    )
    .unwrap();
    let before = header.nlmsg_len();
    let err = header
        .with_attr_nest(ffi::IPSET_ATTR_DATA as u16, |_| {
            Err::<(), _>(BanSetError("nest body failed".into()))
        })
        .unwrap_err();
    assert!(err.0.contains("nest body failed"), "{err}");
    assert_eq!(
        header.nlmsg_len(),
        before,
        "cancelled nest should roll back nlmsg_len"
    );
}
