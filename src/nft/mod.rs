//! Safe nftables set Element wrapper over libnftnl / libmnl (SPEC §7, ADR-0001/0004).

pub(crate) mod ffi;

use std::collections::HashSet;
use std::ffi::{CString, c_void};
use std::io;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use libc::{EEXIST, ENOENT};

use crate::workflow::{BanSetBackend, BanSetError};

/// Netlink receive / batch buffer size (upper bound of `MNL_SOCKET_BUFFER_SIZE`).
const SOCKET_BUF_SIZE: usize = 8192;

/// Hardcoded nftables family: `ip` / IPv4 (SPEC §4).
const FAMILY: u16 = ffi::NFPROTO_IPV4 as u16;

/// libmnl callback continue status (`MNL_CB_OK`).
const MNL_CB_OK: i32 = 1;

/// Live nftables Nft Set backend: identity in constructor; `resolve` checks existence.
#[derive(Debug)]
pub struct NftTables {
    table: CString,
    set: CString,
    resolved: bool,
}

impl NftTables {
    /// Build a backend for `table` / `set`. Call [`BanSetBackend::resolve`] before Element ops.
    pub fn new(table: &str, set: &str) -> Result<Self, BanSetError> {
        let table =
            CString::new(table).map_err(|_| BanSetError("nft_table contains NUL".into()))?;
        let set = CString::new(set).map_err(|_| BanSetError("nft_set contains NUL".into()))?;
        Ok(Self {
            table,
            set,
            resolved: false,
        })
    }

    fn require_resolved(&self) -> Result<(&CString, &CString), BanSetError> {
        if self.resolved {
            Ok((&self.table, &self.set))
        } else {
            Err(BanSetError(
                "nft set not resolved; call resolve first".into(),
            ))
        }
    }
}

impl BanSetBackend for NftTables {
    fn resolve(&mut self) -> Result<(), BanSetError> {
        with_nl_socket(|nl, portid| {
            let mut buf = vec![0u8; SOCKET_BUF_SIZE];
            let seq = next_seq();

            // SAFETY: set object is allocated, configured, built into `buf`, then freed
            // before any further use of the pointer.
            unsafe {
                let s = alloc_set(&self.table, &self.set)?;
                let nlh = ffi::nftnl_nlmsg_build_hdr(
                    buf.as_mut_ptr().cast(),
                    ffi::NFT_MSG_GETSET as u16,
                    FAMILY,
                    (ffi::NLM_F_ACK) as u16,
                    seq,
                );
                if nlh.is_null() {
                    ffi::nftnl_set_free(s);
                    return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
                }
                ffi::nftnl_set_nlmsg_build_payload(nlh, s);
                ffi::nftnl_set_free(s);

                send_and_ack(nl, portid, nlh, seq, "resolve set", None)
            }
        })?;

        self.resolved = true;
        Ok(())
    }

    fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        let (table, set) = self.require_resolved()?;
        let table = table.clone();
        let set = set.clone();
        elem_op(
            &table,
            &set,
            ipv4,
            ffi::NFT_MSG_NEWSETELEM as u16,
            (ffi::NLM_F_CREATE | ffi::NLM_F_ACK) as u16,
            "add element",
            Some(EEXIST),
        )
    }

    fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        let (table, set) = self.require_resolved()?;
        let table = table.clone();
        let set = set.clone();
        elem_op(
            &table,
            &set,
            ipv4,
            ffi::NFT_MSG_DELSETELEM as u16,
            ffi::NLM_F_ACK as u16,
            "delete element",
            Some(ENOENT),
        )
    }

    fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError> {
        let (table, set) = self.require_resolved()?;
        let table = table.clone();
        let set = set.clone();
        list_elements_dump(&table, &set)
    }
}

/// Host-order IPv4 `u32` → 4-byte network-order Element key.
pub fn ipv4_key_bytes(ipv4: u32) -> [u8; 4] {
    ipv4.to_be_bytes()
}

/// Map an `mnl_cb_run` status into [`BanSetError`], treating `idempotent_errno` as success.
///
/// libmnl returns `MNL_CB_ERROR` (-1) on `NLMSG_ERROR` and stores the real code in
/// `errno` (passed here as `os_errno`). Capture it immediately after `mnl_cb_run`.
pub fn map_mnl_status(
    op: &str,
    status: i32,
    os_errno: i32,
    idempotent_errno: Option<i32>,
) -> Result<(), BanSetError> {
    if status >= 0 {
        return Ok(());
    }
    let errno = if status == -1 { os_errno } else { -status };
    if idempotent_errno == Some(errno) {
        return Ok(());
    }
    Err(BanSetError(format!(
        "{op}: {}",
        io::Error::from_raw_os_error(errno)
    )))
}

struct DumpCtx {
    ips: HashSet<u32>,
    err: Option<String>,
}

fn list_elements_dump(table: &CString, set: &CString) -> Result<HashSet<u32>, BanSetError> {
    with_nl_socket(|nl, portid| {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let seq = next_seq();
        let mut ctx = DumpCtx {
            ips: HashSet::new(),
            err: None,
        };

        // SAFETY: set is built into `buf` then freed; dump callback only reads nlh.
        unsafe {
            let s = alloc_set(table, set)?;
            let nlh = ffi::nftnl_nlmsg_build_hdr(
                buf.as_mut_ptr().cast(),
                ffi::NFT_MSG_GETSETELEM as u16,
                FAMILY,
                (ffi::NLM_F_DUMP | ffi::NLM_F_ACK) as u16,
                seq,
            );
            if nlh.is_null() {
                ffi::nftnl_set_free(s);
                return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
            }
            ffi::nftnl_set_elems_nlmsg_build_payload(nlh, s);
            ffi::nftnl_set_free(s);

            let len = (*nlh).nlmsg_len as usize;
            if ffi::mnl_socket_sendto(nl, nlh.cast(), len) < 0 {
                return Err(BanSetError(format!(
                    "list elements: sendto: {}",
                    io::Error::last_os_error()
                )));
            }

            let mut ret = ffi::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
            while ret > 0 {
                let status = ffi::mnl_cb_run(
                    buf.as_ptr().cast(),
                    ret as usize,
                    seq,
                    portid,
                    Some(dump_set_cb),
                    (&raw mut ctx).cast(),
                );
                if status < 0 {
                    let os_errno = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    map_mnl_status("list elements", status, os_errno, None)?;
                    break;
                }
                if status == 0 {
                    break;
                }
                ret = ffi::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
            }
            if ret < 0 {
                return Err(BanSetError(format!(
                    "list elements: recvfrom: {}",
                    io::Error::last_os_error()
                )));
            }
        }

        if let Some(err) = ctx.err {
            return Err(BanSetError(err));
        }
        Ok(ctx.ips)
    })
}

unsafe extern "C" fn dump_set_cb(nlh: *const ffi::nlmsghdr, data: *mut c_void) -> i32 {
    // SAFETY: `data` is `&mut DumpCtx` for the duration of mnl_cb_run.
    let ctx = unsafe { &mut *data.cast::<DumpCtx>() };
    unsafe {
        let s = ffi::nftnl_set_alloc();
        if s.is_null() {
            ctx.err = Some("nftnl_set_alloc failed during dump".into());
            return -1;
        }
        if ffi::nftnl_set_elems_nlmsg_parse(nlh, s) < 0 {
            ffi::nftnl_set_free(s);
            // Non-element messages (e.g. DONE) — ignore.
            return MNL_CB_OK;
        }
        let rc = ffi::nftnl_set_elem_foreach(s, Some(collect_elem_cb), (&raw mut ctx.ips).cast());
        ffi::nftnl_set_free(s);
        if rc < 0 {
            ctx.err = Some("nftnl_set_elem_foreach failed".into());
            return -1;
        }
    }
    MNL_CB_OK
}

unsafe extern "C" fn collect_elem_cb(
    e: *mut ffi::nftnl_set_elem,
    data: *mut c_void,
) -> libc::c_int {
    // SAFETY: `data` is `&mut HashSet<u32>`; `e` is a live set element from foreach.
    let ips = unsafe { &mut *data.cast::<HashSet<u32>>() };
    unsafe {
        let mut len = 0u32;
        let key = ffi::nftnl_set_elem_get(e, ffi::NFTNL_SET_ELEM_KEY as u16, &mut len);
        if key.is_null() || len != 4 {
            return 0;
        }
        let bytes = std::slice::from_raw_parts(key.cast::<u8>(), 4);
        let ip = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        ips.insert(ip);
    }
    0
}

fn elem_op(
    table: &CString,
    set: &CString,
    ipv4: u32,
    msg_type: u16,
    flags: u16,
    op: &str,
    idempotent: Option<i32>,
) -> Result<(), BanSetError> {
    with_nl_socket(|nl, portid| {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let mut seq = next_seq();

        // SAFETY: batch buffer owns the messages; set/elem are freed before ACK wait.
        unsafe {
            let s = alloc_set(table, set)?;
            let e = ffi::nftnl_set_elem_alloc();
            if e.is_null() {
                ffi::nftnl_set_free(s);
                return Err(BanSetError("nftnl_set_elem_alloc failed".into()));
            }
            let key = ipv4_key_bytes(ipv4);
            if ffi::nftnl_set_elem_set(
                e,
                ffi::NFTNL_SET_ELEM_KEY as u16,
                key.as_ptr().cast::<c_void>(),
                key.len() as u32,
            ) < 0
            {
                ffi::nftnl_set_elem_free(e);
                ffi::nftnl_set_free(s);
                return Err(BanSetError("nftnl_set_elem_set KEY failed".into()));
            }
            ffi::nftnl_set_elem_add(s, e);

            let batch = ffi::mnl_nlmsg_batch_start(buf.as_mut_ptr().cast(), buf.len());
            if batch.is_null() {
                ffi::nftnl_set_free(s);
                return Err(BanSetError("mnl_nlmsg_batch_start failed".into()));
            }

            ffi::nftnl_batch_begin(ffi::mnl_nlmsg_batch_current(batch).cast(), seq);
            seq = seq.wrapping_add(1);
            if !ffi::mnl_nlmsg_batch_next(batch) {
                ffi::mnl_nlmsg_batch_stop(batch);
                ffi::nftnl_set_free(s);
                return Err(BanSetError("nft batch full after begin".into()));
            }

            let nlh = ffi::nftnl_nlmsg_build_hdr(
                ffi::mnl_nlmsg_batch_current(batch).cast(),
                msg_type,
                FAMILY,
                flags,
                seq,
            );
            seq = seq.wrapping_add(1);
            if nlh.is_null() {
                ffi::mnl_nlmsg_batch_stop(batch);
                ffi::nftnl_set_free(s);
                return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
            }
            ffi::nftnl_set_elems_nlmsg_build_payload(nlh, s);
            ffi::nftnl_set_free(s);
            if !ffi::mnl_nlmsg_batch_next(batch) {
                ffi::mnl_nlmsg_batch_stop(batch);
                return Err(BanSetError("nft batch full after setelem".into()));
            }

            ffi::nftnl_batch_end(ffi::mnl_nlmsg_batch_current(batch).cast(), seq);
            if !ffi::mnl_nlmsg_batch_next(batch) {
                ffi::mnl_nlmsg_batch_stop(batch);
                return Err(BanSetError("nft batch full after end".into()));
            }

            let head = ffi::mnl_nlmsg_batch_head(batch);
            let size = ffi::mnl_nlmsg_batch_size(batch);
            if ffi::mnl_socket_sendto(nl, head, size) < 0 {
                let err = io::Error::last_os_error();
                ffi::mnl_nlmsg_batch_stop(batch);
                return Err(BanSetError(format!("{op}: sendto: {err}")));
            }
            ffi::mnl_nlmsg_batch_stop(batch);

            // Batch ACKs: examples pass seq=0 to skip strict demux.
            recv_until_done(nl, portid, 0, op, idempotent)
        }
    })
}

fn with_nl_socket<F, T>(f: F) -> Result<T, BanSetError>
where
    F: FnOnce(*mut ffi::mnl_socket, u32) -> Result<T, BanSetError>,
{
    // SAFETY: open/bind/close follow libmnl socket lifecycle.
    unsafe {
        let nl = ffi::mnl_socket_open(ffi::NETLINK_NETFILTER as i32);
        if nl.is_null() {
            return Err(BanSetError(format!(
                "mnl_socket_open: {}",
                io::Error::last_os_error()
            )));
        }
        if ffi::mnl_socket_bind(nl, 0, ffi::MNL_SOCKET_AUTOPID as i32) < 0 {
            let err = io::Error::last_os_error();
            ffi::mnl_socket_close(nl);
            return Err(BanSetError(format!("mnl_socket_bind: {err}")));
        }
        let portid = ffi::mnl_socket_get_portid(nl);
        let result = f(nl, portid);
        ffi::mnl_socket_close(nl);
        result
    }
}

/// SAFETY: `table`/`set` must outlive the returned set until `nftnl_set_free`.
unsafe fn alloc_set(table: &CString, set: &CString) -> Result<*mut ffi::nftnl_set, BanSetError> {
    unsafe {
        let s = ffi::nftnl_set_alloc();
        if s.is_null() {
            return Err(BanSetError("nftnl_set_alloc failed".into()));
        }
        ffi::nftnl_set_set_u32(s, ffi::NFTNL_SET_FAMILY as u16, u32::from(FAMILY));
        if ffi::nftnl_set_set_str(s, ffi::NFTNL_SET_TABLE as u16, table.as_ptr()) < 0 {
            ffi::nftnl_set_free(s);
            return Err(BanSetError("nftnl_set_set_str TABLE failed".into()));
        }
        if ffi::nftnl_set_set_str(s, ffi::NFTNL_SET_NAME as u16, set.as_ptr()) < 0 {
            ffi::nftnl_set_free(s);
            return Err(BanSetError("nftnl_set_set_str NAME failed".into()));
        }
        Ok(s)
    }
}

/// SAFETY: `nlh` points at a complete request in a live buffer; `nl` is bound.
unsafe fn send_and_ack(
    nl: *mut ffi::mnl_socket,
    portid: u32,
    nlh: *const ffi::nlmsghdr,
    seq: u32,
    op: &str,
    idempotent: Option<i32>,
) -> Result<(), BanSetError> {
    unsafe {
        let len = (*nlh).nlmsg_len as usize;
        if ffi::mnl_socket_sendto(nl, nlh.cast(), len) < 0 {
            return Err(BanSetError(format!(
                "{op}: sendto: {}",
                io::Error::last_os_error()
            )));
        }
        recv_until_done(nl, portid, seq, op, idempotent)
    }
}

/// SAFETY: `nl` is a bound netlink socket.
unsafe fn recv_until_done(
    nl: *mut ffi::mnl_socket,
    portid: u32,
    seq: u32,
    op: &str,
    idempotent: Option<i32>,
) -> Result<(), BanSetError> {
    unsafe {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let mut ret = ffi::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
        while ret > 0 {
            let status = ffi::mnl_cb_run(
                buf.as_ptr().cast(),
                ret as usize,
                seq,
                portid,
                None,
                ptr::null_mut(),
            );
            if status <= 0 {
                let os_errno = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                return map_mnl_status(op, status, os_errno, idempotent);
            }
            ret = ffi::mnl_socket_recvfrom(nl, buf.as_mut_ptr().cast(), buf.len());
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

fn next_seq() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_key_is_network_byte_order() {
        assert_eq!(ipv4_key_bytes(0x7f00_0001), [127, 0, 0, 1]);
        assert_eq!(ipv4_key_bytes(0xc000_0201), [192, 0, 2, 1]);
        assert_eq!(ipv4_key_bytes(0), [0, 0, 0, 0]);
    }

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
}

/// Privileged integration tests: require `cargo test --features integration`,
/// `CAP_NET_ADMIN` (or root), and a precreated `ip` set.
///
/// Setup example:
/// ```text
/// sudo nft add table ip crban_test
/// sudo nft add set ip crban_test crban_addrs '{ type ipv4_addr; }'
/// sudo env "PATH=$PATH" "HOME=$HOME" \
///   CRBAN_TEST_NFT_TABLE=crban_test CRBAN_TEST_NFT_SET=crban_addrs \
///   cargo test --features integration
/// ```
#[cfg(all(test, feature = "integration"))]
mod integration {
    use super::*;
    use std::env;

    fn test_target() -> Option<(String, String)> {
        let table = env::var("CRBAN_TEST_NFT_TABLE").ok()?;
        let set = env::var("CRBAN_TEST_NFT_SET").ok()?;
        if table.is_empty() || set.is_empty() {
            return None;
        }
        Some((table, set))
    }

    #[test]
    fn resolve_missing_set_fails() {
        let mut nft = NftTables::new("crban_missing_table_zzz", "crban_missing_set_zzz").unwrap();
        let err = nft.resolve().unwrap_err();
        assert!(!err.0.is_empty());
    }

    #[test]
    fn add_delete_roundtrip_when_configured() {
        let Some((table, set)) = test_target() else {
            eprintln!(
                "skipping add_delete_roundtrip_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
            );
            return;
        };

        let mut nft = NftTables::new(&table, &set).expect("construct");
        nft.resolve()
            .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");

        // TEST-NET-1 documentation address.
        let ip = 0xc000_0209; // 192.0.2.9

        nft.add_element(ip).expect("add element");
        nft.add_element(ip).expect("idempotent add");

        let listed = nft.list_elements().expect("list elements");
        assert!(listed.contains(&ip), "listed={listed:?}");

        nft.delete_element(ip).expect("delete element");
        nft.delete_element(ip).expect("idempotent delete");

        let listed = nft.list_elements().expect("list after delete");
        assert!(!listed.contains(&ip), "listed={listed:?}");
    }
}
