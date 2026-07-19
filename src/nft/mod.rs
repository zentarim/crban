//! Safe nftables set Element wrapper over libnftnl / libmnl (SPEC §7, ADR-0001/0004).

pub(crate) mod ffi;
mod nftnl_set;

use nftnl_set::{NftnlSet, NftnlSetElem, elem_key_ipv4};

use std::collections::HashSet;
use std::ffi::{CString, c_void};
use std::io;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use libc::{EEXIST, ENOENT};

use crate::nl_socket::{NLSocket, open_netfilter_socket};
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
        let mut nl = open_netfilter_socket()?;
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let seq = next_seq();

        // SAFETY: set object is built into `buf`; RAII drops it before further use.
        unsafe {
            let mut s = alloc_set(&self.table, &self.set)?;
            let nlh = ffi::nftnl_nlmsg_build_hdr(
                buf.as_mut_ptr().cast(),
                ffi::NFT_MSG_GETSET as u16,
                FAMILY,
                (ffi::NLM_F_ACK) as u16,
                seq,
            );
            if nlh.is_null() {
                return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
            }
            s.write_into(nlh);

            send_and_ack(&mut nl, &buf, nlh, seq, "resolve set", None)?;
        }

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
    let mut nl = open_netfilter_socket()?;
    let mut buf = vec![0u8; SOCKET_BUF_SIZE];
    let seq = next_seq();
    let mut ctx = DumpCtx {
        ips: HashSet::new(),
        err: None,
    };

    // SAFETY: set is built into `buf`; dump callback only reads nlh.
    unsafe {
        let mut s = alloc_set(table, set)?;
        let nlh = ffi::nftnl_nlmsg_build_hdr(
            buf.as_mut_ptr().cast(),
            ffi::NFT_MSG_GETSETELEM as u16,
            FAMILY,
            (ffi::NLM_F_DUMP | ffi::NLM_F_ACK) as u16,
            seq,
        );
        if nlh.is_null() {
            return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
        }
        s.write_elements(nlh);

        let len = (*nlh).nlmsg_len as usize;
        nl.sendto(&buf[..len])
            .map_err(|e| BanSetError(format!("list elements: {e}")))?;

        let portid = nl.obtain_portid();
        let mut ret = nl
            .recvfrom(&mut buf)
            .map_err(|e| BanSetError(format!("list elements: {e}")))?;
        while ret > 0 {
            let status = ffi::mnl_cb_run(
                buf.as_ptr().cast(),
                ret,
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
            ret = nl
                .recvfrom(&mut buf)
                .map_err(|e| BanSetError(format!("list elements: {e}")))?;
        }
    }

    if let Some(err) = ctx.err {
        return Err(BanSetError(err));
    }
    Ok(ctx.ips)
}

unsafe extern "C" fn dump_set_cb(nlh: *const ffi::nlmsghdr, data: *mut c_void) -> i32 {
    // SAFETY: `data` is `&mut DumpCtx` for the duration of mnl_cb_run.
    let ctx = unsafe { &mut *data.cast::<DumpCtx>() };
    let mut s = match NftnlSet::alloc() {
        Ok(s) => s,
        Err(_) => {
            ctx.err = Some("nftnl_set_alloc failed during dump".into());
            return -1;
        }
    };
    if s.parse_elems(nlh) < 0 {
        // Non-element messages (e.g. DONE) — ignore.
        return MNL_CB_OK;
    }
    let rc = s.foreach(Some(collect_elem_cb), (&raw mut ctx.ips).cast());
    if rc < 0 {
        ctx.err = Some("nftnl_set_elem_foreach failed".into());
        return -1;
    }
    MNL_CB_OK
}

unsafe extern "C" fn collect_elem_cb(
    e: *mut ffi::nftnl_set_elem,
    data: *mut c_void,
) -> libc::c_int {
    // SAFETY: `data` is `&mut HashSet<u32>`; `e` is a live set element from foreach.
    let ips = unsafe { &mut *data.cast::<HashSet<u32>>() };
    if let Some(ip) = unsafe { elem_key_ipv4(e) } {
        ips.insert(ip);
    }
    0
}

/// Owned libmnl batch: message buffer plus the heap control handle from
/// [`ffi::mnl_nlmsg_batch_start`] (not the same pointer as `buf`).
struct Batch {
    buf: Vec<u8>,
    batch: *mut ffi::mnl_nlmsg_batch,
}

impl Batch {
    fn build() -> Result<Self, BanSetError> {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        // SAFETY: `batch` points into `buf` for the lifetime of this Batch.
        unsafe {
            let batch = ffi::mnl_nlmsg_batch_start(buf.as_mut_ptr().cast(), buf.len());
            if batch.is_null() {
                Err(BanSetError("mnl_nlmsg_batch_start failed".into()))
            } else {
                Ok(Self { buf, batch })
            }
        }
    }

    fn begin(&mut self, seq: u32) {
        // SAFETY: `current()` is a writable position in `buf`.
        unsafe {
            ffi::nftnl_batch_begin(self.current().cast(), seq);
        }
    }

    fn end(&mut self, seq: u32) {
        // SAFETY: `current()` is a writable position in `buf`.
        unsafe {
            ffi::nftnl_batch_end(self.current().cast(), seq);
        }
    }

    fn send_buffer(&mut self) -> &[u8] {
        // SAFETY: size is bytes used in `buf` tracked by the batch handle.
        let to_send = unsafe { ffi::mnl_nlmsg_batch_size(self.batch) };
        &self.buf[..to_send]
    }

    /// Write cursor for the next netlink message inside `buf`.
    fn current(&mut self) -> *mut c_void {
        // SAFETY: `batch` is live until Drop.
        unsafe { ffi::mnl_nlmsg_batch_current(self.batch) }
    }

    fn next(&mut self) -> bool {
        // SAFETY: `batch` is live until Drop.
        unsafe { ffi::mnl_nlmsg_batch_next(self.batch) }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        // SAFETY: frees the heap handle; `buf` drops afterward.
        unsafe {
            ffi::mnl_nlmsg_batch_stop(self.batch);
            self.batch = ptr::null_mut();
        }
    }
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
    let mut nl = open_netfilter_socket()?;
    let mut seq = next_seq();

    // SAFETY: batch buffer owns the messages; set/elem are dropped before ACK wait.
    unsafe {
        let mut s = alloc_set(table, set)?;
        let mut e = NftnlSetElem::alloc()?;
        let key = ipv4_key_bytes(ipv4);
        e.set(ffi::NFTNL_SET_ELEM_KEY as u16, &key)?;
        s.add_elem(e);

        let mut batch = Batch::build()?;

        batch.begin(seq);
        seq = seq.wrapping_add(1);
        if !batch.next() {
            return Err(BanSetError("nft batch full after begin".into()));
        }

        let nlh = ffi::nftnl_nlmsg_build_hdr(batch.current().cast(), msg_type, FAMILY, flags, seq);
        seq = seq.wrapping_add(1);
        if nlh.is_null() {
            return Err(BanSetError("nftnl_nlmsg_build_hdr failed".into()));
        }
        s.write_elements(nlh);
        if !batch.next() {
            return Err(BanSetError("nft batch full after setelem".into()));
        }

        batch.end(seq);
        if !batch.next() {
            return Err(BanSetError("nft batch full after end".into()));
        }

        if let Err(e) = nl.sendto(batch.send_buffer()) {
            return Err(BanSetError(format!("{op}: {e}")));
        }

        // Batch ACKs: examples pass seq=0 to skip strict demux.
        recv_until_done(&mut nl, 0, op, idempotent)
    }
}

fn alloc_set(table: &CString, set: &CString) -> Result<NftnlSet, BanSetError> {
    let mut s = NftnlSet::alloc()?;
    s.set_u32(ffi::NFTNL_SET_FAMILY as u16, u32::from(FAMILY));
    s.set_str(ffi::NFTNL_SET_TABLE as u16, table)?;
    s.set_str(ffi::NFTNL_SET_NAME as u16, set)?;
    Ok(s)
}

/// SAFETY: `nlh` is built at the start of `buf`; `(*nlh).nlmsg_len` must be `<= buf.len()`.
unsafe fn send_and_ack(
    nl: &mut NLSocket,
    buf: &[u8],
    nlh: *const ffi::nlmsghdr,
    seq: u32,
    op: &str,
    idempotent: Option<i32>,
) -> Result<(), BanSetError> {
    unsafe {
        let len = (*nlh).nlmsg_len as usize;
        nl.sendto(&buf[..len])
            .map_err(|e| BanSetError(format!("{op}: {e}")))?;
        recv_until_done(nl, seq, op, idempotent)
    }
}

/// SAFETY: `nl` is a bound netlink socket.
unsafe fn recv_until_done(
    nl: &mut NLSocket,
    seq: u32,
    op: &str,
    idempotent: Option<i32>,
) -> Result<(), BanSetError> {
    unsafe {
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        let portid = nl.obtain_portid();
        let mut ret = nl
            .recvfrom(&mut buf)
            .map_err(|e| BanSetError(format!("{op}: {e}")))?;
        while ret > 0 {
            let status =
                ffi::mnl_cb_run(buf.as_ptr().cast(), ret, seq, portid, None, ptr::null_mut());
            if status <= 0 {
                let os_errno = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                return map_mnl_status(op, status, os_errno, idempotent);
            }
            ret = nl
                .recvfrom(&mut buf)
                .map_err(|e| BanSetError(format!("{op}: {e}")))?;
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
