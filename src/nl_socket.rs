//! RAII wrapper around libmnl netlink sockets (`mnl_socket_*`).

use std::io;

use thiserror::Error;

use crate::nft::ffi;

/// Netlink socket open/bind/send/recv failure.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("{0}")]
pub struct NlSocketError(pub String);

impl From<NlSocketError> for crate::workflow::BanSetError {
    fn from(e: NlSocketError) -> Self {
        crate::workflow::BanSetError(e.0)
    }
}

/// Owned libmnl netlink socket; closed on drop.
pub struct NLSocket(*mut ffi::mnl_socket);

/// Open and bind a netlink socket on `bus` with auto-assigned port id.
pub fn open_nl_socket(bus: i32) -> Result<NLSocket, NlSocketError> {
    // SAFETY: open/bind/close follow libmnl socket lifecycle.
    unsafe {
        let nl = ffi::mnl_socket_open(bus);
        if nl.is_null() {
            return Err(NlSocketError(format!(
                "mnl_socket_open: {}",
                io::Error::last_os_error()
            )));
        }
        if ffi::mnl_socket_bind(nl, 0, ffi::MNL_SOCKET_AUTOPID as i32) < 0 {
            let err = io::Error::last_os_error();
            ffi::mnl_socket_close(nl);
            return Err(NlSocketError(format!("mnl_socket_bind: {err}")));
        }
        Ok(NLSocket(nl))
    }
}

/// Open a `NETLINK_NETFILTER` socket.
pub fn open_netfilter_socket() -> Result<NLSocket, NlSocketError> {
    open_nl_socket(ffi::NETLINK_NETFILTER as i32)
}

impl NLSocket {
    /// Return the bound netlink port id (`mnl_socket_get_portid`).
    pub fn obtain_portid(&mut self) -> u32 {
        // SAFETY: `.0` is a live bound socket owned by self.
        unsafe { ffi::mnl_socket_get_portid(self.0) }
    }

    /// Send a netlink message buffer to the kernel.
    pub fn sendto(&mut self, buf: &[u8]) -> Result<(), NlSocketError> {
        // SAFETY: `buf` is a live Rust slice; pointer/len are valid for this FFI call.
        unsafe {
            if ffi::mnl_socket_sendto(self.0, buf.as_ptr().cast(), buf.len()) < 0 {
                return Err(NlSocketError(format!(
                    "sendto: {}",
                    io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    }

    /// Receive the next netlink reply into `buf`; returns byte count (0 = no data).
    pub fn recvfrom(&mut self, buf: &mut [u8]) -> Result<usize, NlSocketError> {
        // SAFETY: `buf` is writable for the duration of recvfrom.
        unsafe {
            let ret = ffi::mnl_socket_recvfrom(self.0, buf.as_mut_ptr().cast(), buf.len());
            if ret < 0 {
                return Err(NlSocketError(format!(
                    "recvfrom: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(ret as usize)
        }
    }
}

impl Drop for NLSocket {
    fn drop(&mut self) {
        // SAFETY: `.0` was opened via mnl_socket_open and not yet closed.
        unsafe {
            ffi::mnl_socket_close(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_netfilter_socket_succeeds_and_drop_closes_cleanly() {
        let mut socket =
            open_netfilter_socket().unwrap_or_else(|e| panic!("open_netfilter_socket failed: {e}"));
        assert_ne!(
            socket.obtain_portid(),
            0,
            "AUTOPID bind should yield a non-zero portid"
        );
        // Drop closes the socket at end of scope.
    }
}
