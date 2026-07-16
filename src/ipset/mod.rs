//! Safe Ipset Ban Set Element wrapper over libmnl + IPSET netlink (SPEC §7.2, ADR-0001/0004/0010).

mod ffi;

use std::collections::HashSet;
use std::ffi::{CStr, CString, c_void};
use std::io;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use libc::{EEXIST, ENOENT};

use crate::nft::ffi as mnl;
use crate::workflow::{BanSetBackend, BanSetError};

/// Netlink receive buffer size (upper bound of `MNL_SOCKET_BUFFER_SIZE`).
const SOCKET_BUF_SIZE: usize = 8192;

/// libmnl callback continue status (`MNL_CB_OK`).
const MNL_CB_OK: i32 = 1;

/// Live Ipset backend: identity in constructor; `resolve` checks type/family and
/// rejects timeout/counters/skbinfo.
#[derive(Debug)]
pub struct IpsetBanSet {
    name: CString,
    resolved: bool,
}

impl IpsetBanSet {
    /// Build a backend for the named Ipset. Call [`BanSetBackend::resolve`] before Element ops.
    pub fn new(name: &str) -> Result<Self, BanSetError> {
        if name.is_empty() {
            return Err(BanSetError("ipset name must not be empty".into()));
        }
        if name.len() >= ffi::IPSET_MAXNAMELEN as usize {
            return Err(BanSetError(format!(
                "ipset name too long (max {} bytes)",
                ffi::IPSET_MAXNAMELEN - 1
            )));
        }
        let name = CString::new(name).map_err(|_| BanSetError("ipset name contains NUL".into()))?;
        Ok(Self {
            name,
            resolved: false,
        })
    }

    fn require_resolved(&self) -> Result<&CString, BanSetError> {
        if self.resolved {
            Ok(&self.name)
        } else {
            Err(BanSetError("ipset not resolved; call resolve first".into()))
        }
    }
}

impl BanSetBackend for IpsetBanSet {
    fn resolve(&mut self) -> Result<(), BanSetError> {
        let dump = list_dump(&self.name)?;
        validate_list_header(&dump.header)?;
        self.resolved = true;
        Ok(())
    }

    fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        let name = self.require_resolved()?.clone();
        elem_op(&name, ipv4, ffi::IPSET_CMD_ADD as u16, "add element", true)
    }

    fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        let name = self.require_resolved()?.clone();
        elem_op(
            &name,
            ipv4,
            ffi::IPSET_CMD_DEL as u16,
            "delete element",
            false,
        )
    }

    fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError> {
        let name = self.require_resolved()?.clone();
        Ok(list_dump(&name)?.members)
    }
}

/// Host-order IPv4 `u32` → network-order key (same encoding as nft Element keys).
pub fn ipv4_key_be(ipv4: u32) -> u32 {
    ipv4.to_be()
}

/// Parsed LIST header fields used by resolve constraints (ADR-0010).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ListHeader {
    pub typename: Option<String>,
    pub family: Option<u8>,
    pub has_timeout: bool,
    pub cadt_flags: u32,
}

/// Validate LIST create/header attrs for ADR-0010 constraints.
///
/// Rejects timeout, counters, and skbinfo: those change Element semantics so
/// Ban Clock / member parsing cannot own them.
pub fn validate_list_header(header: &ListHeader) -> Result<(), BanSetError> {
    let typename = header
        .typename
        .as_deref()
        .ok_or_else(|| BanSetError("ipset LIST missing typename".into()))?;
    if typename != "hash:ip" {
        return Err(BanSetError(format!(
            "ipset type must be hash:ip, got {typename:?}"
        )));
    }

    let family = header
        .family
        .ok_or_else(|| BanSetError("ipset LIST missing family".into()))?;
    if u32::from(family) != ffi::NFPROTO_IPV4 {
        return Err(BanSetError(format!(
            "ipset family must be inet (NFPROTO_IPV4), got {family}"
        )));
    }

    if header.has_timeout {
        return Err(BanSetError(
            "ipset must not enable timeout (plain hash:ip inet only)".into(),
        ));
    }
    if header.cadt_flags & ffi::IPSET_FLAG_WITH_COUNTERS != 0 {
        return Err(BanSetError(
            "ipset must not enable counters (plain hash:ip inet only)".into(),
        ));
    }
    if header.cadt_flags & ffi::IPSET_FLAG_WITH_SKBINFO != 0 {
        return Err(BanSetError(
            "ipset must not enable skbinfo (plain hash:ip inet only)".into(),
        ));
    }
    Ok(())
}

struct ListDump {
    header: ListHeader,
    members: HashSet<u32>,
    saw_set: bool,
    err: Option<String>,
}

fn list_dump(name: &CString) -> Result<ListDump, BanSetError> {
    with_nl_socket(|nl, portid| {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let seq = next_seq();
        let mut ctx = ListDump {
            header: ListHeader::default(),
            members: HashSet::new(),
            saw_set: false,
            err: None,
        };

        // SAFETY: request is built into `buf`; dump callback only reads nlh.
        unsafe {
            let nlh = build_list_request(buf.as_mut_ptr(), buf.len(), name, seq)?;
            let len = (*nlh).nlmsg_len as usize;
            if mnl::mnl_socket_sendto(nl, nlh.cast(), len) < 0 {
                return Err(BanSetError(format!(
                    "ipset list: sendto: {}",
                    io::Error::last_os_error()
                )));
            }

            let mut ret = mnl::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
            while ret > 0 {
                let status = mnl::mnl_cb_run(
                    buf.as_ptr().cast(),
                    ret as usize,
                    seq,
                    portid,
                    Some(list_cb),
                    (&raw mut ctx).cast(),
                );
                if status < 0 {
                    let os_errno = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    map_ipset_status("ipset list", status, os_errno, None)?;
                    break;
                }
                if status == 0 {
                    break;
                }
                ret = mnl::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
            }
            if ret < 0 {
                return Err(BanSetError(format!(
                    "ipset list: recvfrom: {}",
                    io::Error::last_os_error()
                )));
            }
        }

        if let Some(err) = ctx.err {
            return Err(BanSetError(err));
        }
        if !ctx.saw_set {
            return Err(BanSetError(format!(
                "ipset list: set {:?} not found",
                name.to_string_lossy()
            )));
        }
        Ok(ctx)
    })
}

fn elem_op(name: &CString, ipv4: u32, cmd: u16, op: &str, is_add: bool) -> Result<(), BanSetError> {
    with_nl_socket(|nl, portid| {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let seq = next_seq();

        // SAFETY: request is built into `buf`; ACK wait uses a fresh recv buffer.
        unsafe {
            let nlh = build_elem_request(buf.as_mut_ptr(), buf.len(), name, ipv4, cmd, seq)?;
            let len = (*nlh).nlmsg_len as usize;
            if mnl::mnl_socket_sendto(nl, nlh.cast(), len) < 0 {
                return Err(BanSetError(format!(
                    "{op}: sendto: {}",
                    io::Error::last_os_error()
                )));
            }
            recv_until_done(nl, portid, seq, op, is_add)
        }
    })
}

/// SAFETY: `buf` must hold at least `buflen` bytes for the LIST request.
unsafe fn build_list_request(
    buf: *mut u8,
    buflen: usize,
    name: &CString,
    seq: u32,
) -> Result<*mut mnl::nlmsghdr, BanSetError> {
    unsafe {
        let nlh = put_ipset_hdr(
            buf,
            buflen,
            ffi::IPSET_CMD_LIST as u16,
            (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK | mnl::NLM_F_DUMP) as u16,
            seq,
        )?;
        mnl::mnl_attr_put_u8(
            nlh,
            ffi::IPSET_ATTR_PROTOCOL as u16,
            ffi::IPSET_PROTOCOL as u8,
        );
        mnl::mnl_attr_put_strz(nlh, ffi::IPSET_ATTR_SETNAME as u16, name.as_ptr());
        Ok(nlh)
    }
}

/// SAFETY: `buf` must hold at least `buflen` bytes for the ADD/DEL request.
unsafe fn build_elem_request(
    buf: *mut u8,
    buflen: usize,
    name: &CString,
    ipv4: u32,
    cmd: u16,
    seq: u32,
) -> Result<*mut mnl::nlmsghdr, BanSetError> {
    unsafe {
        // NLM_F_EXCL clears kernel IPSET_FLAG_EXIST so duplicate ADD / missing DEL
        // return IPSET_ERR_EXIST (and EEXIST/ENOENT on some paths); we map those to Ok.
        let nlh = put_ipset_hdr(
            buf,
            buflen,
            cmd,
            (mnl::NLM_F_REQUEST | mnl::NLM_F_ACK | mnl::NLM_F_EXCL) as u16,
            seq,
        )?;
        mnl::mnl_attr_put_u8(
            nlh,
            ffi::IPSET_ATTR_PROTOCOL as u16,
            ffi::IPSET_PROTOCOL as u8,
        );
        mnl::mnl_attr_put_strz(nlh, ffi::IPSET_ATTR_SETNAME as u16, name.as_ptr());

        let data = mnl::mnl_attr_nest_start(nlh, ffi::IPSET_ATTR_DATA as u16);
        if data.is_null() {
            return Err(BanSetError("mnl_attr_nest_start DATA failed".into()));
        }
        let ip = mnl::mnl_attr_nest_start(nlh, ffi::IPSET_ATTR_IP as u16);
        if ip.is_null() {
            mnl::mnl_attr_nest_cancel(nlh, data);
            return Err(BanSetError("mnl_attr_nest_start IP failed".into()));
        }
        // Kernel requires NLA_F_NET_BYTEORDER on IPADDR_IPV4; value is network-order.
        mnl::mnl_attr_put_u32(
            nlh,
            (ffi::IPSET_ATTR_IPADDR_IPV4 | mnl::NLA_F_NET_BYTEORDER) as u16,
            ipv4_key_be(ipv4),
        );
        mnl::mnl_attr_nest_end(nlh, ip);
        mnl::mnl_attr_nest_end(nlh, data);
        Ok(nlh)
    }
}

/// SAFETY: `buf` must be large enough for nlmsghdr + nfgenmsg.
unsafe fn put_ipset_hdr(
    buf: *mut u8,
    _buflen: usize,
    cmd: u16,
    flags: u16,
    seq: u32,
) -> Result<*mut mnl::nlmsghdr, BanSetError> {
    unsafe {
        let nlh = mnl::mnl_nlmsg_put_header(buf.cast());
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
        Ok(nlh)
    }
}

unsafe extern "C" fn list_cb(nlh: *const mnl::nlmsghdr, data: *mut c_void) -> i32 {
    // SAFETY: `data` is `&mut ListDump` for the duration of mnl_cb_run.
    let ctx = unsafe { &mut *data.cast::<ListDump>() };
    unsafe {
        if mnl::mnl_attr_parse(
            nlh,
            size_of::<mnl::nfgenmsg>() as u32,
            Some(list_cmd_attr_cb),
            data,
        ) < 0
        {
            ctx.err = Some("ipset list: attr parse failed".into());
            return -1;
        }
    }
    MNL_CB_OK
}

unsafe extern "C" fn list_cmd_attr_cb(attr: *const mnl::nlattr, data: *mut c_void) -> i32 {
    let ctx = unsafe { &mut *data.cast::<ListDump>() };
    unsafe {
        let atype = u32::from(mnl::mnl_attr_get_type(attr));
        match atype {
            x if x == ffi::IPSET_ATTR_TYPENAME => {
                let s = CStr::from_ptr(mnl::mnl_attr_get_str(attr));
                ctx.header.typename = Some(s.to_string_lossy().into_owned());
                ctx.saw_set = true;
            }
            x if x == ffi::IPSET_ATTR_FAMILY => {
                ctx.header.family = Some(mnl::mnl_attr_get_u8(attr));
                ctx.saw_set = true;
            }
            x if x == ffi::IPSET_ATTR_SETNAME => {
                ctx.saw_set = true;
            }
            x if x == ffi::IPSET_ATTR_DATA => {
                ctx.saw_set = true;
                if mnl::mnl_attr_parse_nested(attr, Some(list_data_attr_cb), data) < 0 {
                    ctx.err = Some("ipset list: DATA attr parse failed".into());
                    return -1;
                }
            }
            x if x == ffi::IPSET_ATTR_ADT => {
                ctx.saw_set = true;
                if mnl::mnl_attr_parse_nested(attr, Some(list_adt_attr_cb), data) < 0 {
                    ctx.err = Some("ipset list: ADT attr parse failed".into());
                    return -1;
                }
            }
            _ => {}
        }
    }
    MNL_CB_OK
}

unsafe extern "C" fn list_data_attr_cb(attr: *const mnl::nlattr, data: *mut c_void) -> i32 {
    let ctx = unsafe { &mut *data.cast::<ListDump>() };
    unsafe {
        let atype = u32::from(mnl::mnl_attr_get_type(attr));
        match atype {
            x if x == ffi::IPSET_ATTR_TIMEOUT => {
                ctx.header.has_timeout = true;
            }
            x if x == ffi::IPSET_ATTR_CADT_FLAGS => {
                // CADT_FLAGS is NLA_F_NET_BYTEORDER be32.
                ctx.header.cadt_flags = u32::from_be(mnl::mnl_attr_get_u32(attr));
            }
            x if x == ffi::IPSET_ATTR_IP
                && mnl::mnl_attr_parse_nested(attr, Some(list_ip_attr_cb), data) < 0 =>
            {
                ctx.err = Some("ipset list: IP attr parse failed".into());
                return -1;
            }
            _ => {}
        }
    }
    MNL_CB_OK
}

unsafe extern "C" fn list_adt_attr_cb(attr: *const mnl::nlattr, data: *mut c_void) -> i32 {
    let ctx = unsafe { &mut *data.cast::<ListDump>() };
    unsafe {
        if u32::from(mnl::mnl_attr_get_type(attr)) == ffi::IPSET_ATTR_DATA
            && mnl::mnl_attr_parse_nested(attr, Some(list_data_attr_cb), data) < 0
        {
            ctx.err = Some("ipset list: ADT DATA attr parse failed".into());
            return -1;
        }
    }
    MNL_CB_OK
}

unsafe extern "C" fn list_ip_attr_cb(attr: *const mnl::nlattr, data: *mut c_void) -> i32 {
    let ctx = unsafe { &mut *data.cast::<ListDump>() };
    unsafe {
        if u32::from(mnl::mnl_attr_get_type(attr)) == ffi::IPSET_ATTR_IPADDR_IPV4 {
            // Value is network-order; convert to host-order domain u32.
            let be = mnl::mnl_attr_get_u32(attr);
            ctx.members.insert(u32::from_be(be));
        }
    }
    MNL_CB_OK
}

fn with_nl_socket<F, T>(f: F) -> Result<T, BanSetError>
where
    F: FnOnce(*mut mnl::mnl_socket, u32) -> Result<T, BanSetError>,
{
    // SAFETY: open/bind/close follow libmnl socket lifecycle.
    unsafe {
        let nl = mnl::mnl_socket_open(mnl::NETLINK_NETFILTER as i32);
        if nl.is_null() {
            return Err(BanSetError(format!(
                "mnl_socket_open: {}",
                io::Error::last_os_error()
            )));
        }
        if mnl::mnl_socket_bind(nl, 0, mnl::MNL_SOCKET_AUTOPID as i32) < 0 {
            let err = io::Error::last_os_error();
            mnl::mnl_socket_close(nl);
            return Err(BanSetError(format!("mnl_socket_bind: {err}")));
        }
        let portid = mnl::mnl_socket_get_portid(nl);
        let result = f(nl, portid);
        mnl::mnl_socket_close(nl);
        result
    }
}

/// SAFETY: `nl` is a bound netlink socket.
unsafe fn recv_until_done(
    nl: *mut mnl::mnl_socket,
    portid: u32,
    seq: u32,
    op: &str,
    is_add: bool,
) -> Result<(), BanSetError> {
    unsafe {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let mut ret = mnl::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
        while ret > 0 {
            let status = mnl::mnl_cb_run(
                buf.as_ptr().cast(),
                ret as usize,
                seq,
                portid,
                None,
                ptr::null_mut(),
            );
            if status <= 0 {
                let os_errno = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                return map_ipset_status(op, status, os_errno, Some(is_add));
            }
            ret = mnl::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
        }
        if ret < 0 {
            return Err(BanSetError(format!(
                "{op}: recvfrom: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }
}

/// Map an `mnl_cb_run` status into [`BanSetError`], with ADR-0004 idempotency.
///
/// With `NLM_F_EXCL`, duplicate ADD / missing DEL return `IPSET_ERR_EXIST` (and
/// sometimes `EEXIST` / `ENOENT`). Treat those as success like nft's EEXIST/ENOENT.
fn map_ipset_status(
    op: &str,
    status: i32,
    os_errno: i32,
    idempotent_add: Option<bool>,
) -> Result<(), BanSetError> {
    if status >= 0 {
        return Ok(());
    }
    let errno = if status == -1 { os_errno } else { -status };
    if let Some(is_add) = idempotent_add {
        let ok = if is_add {
            errno == EEXIST || errno == ffi::IPSET_ERR_EXIST as i32
        } else {
            errno == ENOENT || errno == ffi::IPSET_ERR_EXIST as i32
        };
        if ok {
            return Ok(());
        }
    }
    Err(BanSetError(format!(
        "{op}: {}",
        io::Error::from_raw_os_error(errno)
    )))
}

fn next_seq() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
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
    fn ipv4_key_is_network_byte_order() {
        assert_eq!(ipv4_key_be(0x7f00_0001), 0x7f00_0001u32.to_be());
        assert_eq!(u32::from_be(ipv4_key_be(0xc000_0201)), 0xc000_0201);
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
}

/// Privileged integration tests: require `cargo test --features integration`,
/// `CAP_NET_ADMIN` (or root), and precreated Ipsets.
///
/// When `CRBAN_TEST_IPSET=crban_test` is set, also expect a sibling
/// `{name}_timeout` set for the resolve-reject path:
///
/// ```text
/// sudo ipset create crban_test hash:ip family inet
/// sudo ipset create crban_test_timeout hash:ip family inet timeout 5
/// sudo env CRBAN_TEST_IPSET=crban_test cargo test --features integration
/// ```
#[cfg(all(test, feature = "integration"))]
mod integration {
    use super::*;
    use std::env;

    fn test_set() -> Option<String> {
        let name = env::var("CRBAN_TEST_IPSET").ok()?;
        if name.is_empty() {
            return None;
        }
        Some(name)
    }

    #[test]
    fn resolve_missing_set_fails() {
        let mut set = IpsetBanSet::new("crban_missing_ipset_zzz").unwrap();
        let err = set.resolve().unwrap_err();
        assert!(!err.0.is_empty(), "{err}");
    }

    #[test]
    fn resolve_timeout_set_fails() {
        let Some(plain) = test_set() else {
            eprintln!("skipping resolve_timeout_set_fails: set CRBAN_TEST_IPSET");
            return;
        };
        let name = format!("{plain}_timeout");
        let mut set = IpsetBanSet::new(&name).expect("construct");
        let err = set.resolve().expect_err(&format!(
            "resolve must reject timeout-enabled set {name:?} (create with: ipset create {name} hash:ip family inet timeout 5)"
        ));
        assert!(
            err.0.contains("timeout"),
            "expected timeout in error for {name:?}, got: {err}"
        );
    }

    #[test]
    fn add_delete_roundtrip_when_configured() {
        let Some(name) = test_set() else {
            eprintln!("skipping add_delete_roundtrip_when_configured: set CRBAN_TEST_IPSET");
            return;
        };

        let mut set = IpsetBanSet::new(&name).expect("construct");
        set.resolve()
            .expect("resolve precreated set (need CAP_NET_ADMIN and hash:ip inet no timeout)");

        let ip = 0xc000_0209; // 192.0.2.9
        set.add_element(ip).expect("add");
        set.add_element(ip).expect("idempotent add");
        let listed = set.list_elements().expect("list");
        assert!(listed.contains(&ip), "listed={listed:?}");
        set.delete_element(ip).expect("delete");
        set.delete_element(ip).expect("idempotent delete");
        let listed = set.list_elements().expect("list after delete");
        assert!(!listed.contains(&ip), "listed={listed:?}");
    }
}
