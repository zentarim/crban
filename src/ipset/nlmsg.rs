//! RAII helpers for building IPSET netlink request messages.

use std::ffi::CString;

use crate::nft::ffi as mnl;
use crate::nl_socket::NLSocket;
use crate::workflow::BanSetError;

use super::SOCKET_BUF_SIZE;
use super::ffi;
use super::ipv4_key_be;

/// Nest RAII: [`Drop`] cancels the nest unless [`IpsetNest::commit`] was called.
struct IpsetNest {
    nlh: *mut mnl::nlmsghdr,
    nest: *mut mnl::nlattr,
}

impl IpsetNest {
    /// Finish the nest successfully; suppresses cancel-on-drop.
    fn commit(self) {
        unsafe { mnl::mnl_attr_nest_end(self.nlh, self.nest) }
        std::mem::forget(self);
    }
}

impl Drop for IpsetNest {
    fn drop(&mut self) {
        unsafe { mnl::mnl_attr_nest_cancel(self.nlh, self.nest) }
    }
}

/// Owned IPSET netlink request buffer.
pub(super) struct IpsetHeader(Vec<u8>);

impl IpsetHeader {
    pub(super) fn build(cmd: u16, flags: u16, seq: u32) -> Result<Self, BanSetError> {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        unsafe {
            let nlh = mnl::mnl_nlmsg_put_header(buf.as_mut_ptr().cast());
            if nlh.is_null() {
                return Err(BanSetError("mnl_nlmsg_put_header failed".into()));
            }
            (*nlh).nlmsg_type = ((ffi::NFNL_SUBSYS_IPSET as u16) << 8) | cmd;
            (*nlh).nlmsg_flags = flags;
            (*nlh).nlmsg_seq = seq;
            let nfh = mnl::mnl_nlmsg_put_extra_header(nlh, size_of::<mnl::nfgenmsg>())
                .cast::<mnl::nfgenmsg>();
            if nfh.is_null() {
                return Err(BanSetError("mnl_nlmsg_put_extra_header failed".into()));
            }
            (*nfh).nfgen_family = ffi::NFPROTO_IPV4 as u8;
            (*nfh).version = mnl::NFNETLINK_V0 as u8;
            (*nfh).res_id = 0;
        }
        Ok(Self(buf))
    }

    pub(super) fn put_u8(&mut self, attr: u16, data: u8) {
        unsafe { mnl::mnl_attr_put_u8(self.0.as_mut_ptr().cast(), attr, data) }
    }

    pub(super) fn put_u32(&mut self, attr: u16, data: u32) {
        unsafe { mnl::mnl_attr_put_u32(self.0.as_mut_ptr().cast(), attr, data) }
    }

    pub(super) fn put_strz(&mut self, attr: u16, data: &CString) {
        unsafe { mnl::mnl_attr_put_strz(self.0.as_mut_ptr().cast(), attr, data.as_ptr()) }
    }

    fn put_nested(&mut self, attr: u16) -> Result<IpsetNest, BanSetError> {
        let nlh = self.0.as_mut_ptr().cast();
        let nest = unsafe { mnl::mnl_attr_nest_start(nlh, attr) };
        if nest.is_null() {
            Err(BanSetError(format!(
                "mnl_attr_nest_start attr={attr} failed"
            )))
        } else {
            Ok(IpsetNest { nlh, nest })
        }
    }

    /// Run `body` inside a nested attribute; commit on `Ok`, cancel on `Err` / panic.
    pub(super) fn with_attr_nest<R>(
        &mut self,
        attr: u16,
        body: impl FnOnce(&mut Self) -> Result<R, BanSetError>,
    ) -> Result<R, BanSetError> {
        let nest = self.put_nested(attr)?;
        let result = body(self)?;
        nest.commit();
        Ok(result)
    }

    /// Send this request and return the buffer for reuse as a recv scratch area.
    pub(super) fn send_into_buf(self, sock: &mut NLSocket) -> Result<Vec<u8>, BanSetError> {
        let to_send = unsafe { (*self.0.as_ptr().cast::<mnl::nlmsghdr>()).nlmsg_len as usize };
        sock.sendto(&self.0[..to_send])?;
        Ok(self.0)
    }

    #[cfg(test)]
    fn nlmsg_len(&self) -> usize {
        unsafe { (*self.0.as_ptr().cast::<mnl::nlmsghdr>()).nlmsg_len as usize }
    }
}

pub(super) fn build_list_request(name: &CString, seq: u32) -> Result<IpsetHeader, BanSetError> {
    let mut header = IpsetHeader::build(
        ffi::IPSET_CMD_LIST as u16,
        (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK | mnl::NLM_F_DUMP) as u16,
        seq,
    )?;
    header.put_u8(ffi::IPSET_ATTR_PROTOCOL as u16, ffi::IPSET_PROTOCOL as u8);
    header.put_strz(ffi::IPSET_ATTR_SETNAME as u16, name);
    Ok(header)
}

pub(super) fn build_elem_request(
    name: &CString,
    ipv4: u32,
    cmd: u16,
    seq: u32,
) -> Result<IpsetHeader, BanSetError> {
    let mut header = IpsetHeader::build(
        cmd,
        (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK | mnl::NLM_F_EXCL) as u16,
        seq,
    )?;
    header.put_u8(ffi::IPSET_ATTR_PROTOCOL as u16, ffi::IPSET_PROTOCOL as u8);
    header.put_strz(ffi::IPSET_ATTR_SETNAME as u16, name);
    header.with_attr_nest(ffi::IPSET_ATTR_DATA as u16, |h| {
        h.with_attr_nest(ffi::IPSET_ATTR_IP as u16, |h| {
            h.put_u32(
                (ffi::IPSET_ATTR_IPADDR_IPV4 | mnl::NLA_F_NET_BYTEORDER) as u16,
                ipv4_key_be(ipv4),
            );
            Ok(())
        })
    })?;
    Ok(header)
}

#[cfg(test)]
mod tests {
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
}
