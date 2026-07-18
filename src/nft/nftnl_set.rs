//! RAII wrappers around libnftnl set and set-element objects.

use std::ffi::CStr;
use std::os::raw::{c_int, c_void};

use crate::nft::ffi;
use crate::workflow::BanSetError;

/// Owned `nftnl_set`; freed on drop.
pub(crate) struct NftnlSet(*mut ffi::nftnl_set);

/// Owned `nftnl_set_elem`; freed on drop unless consumed by [`NftnlSet::add_elem`].
pub(crate) struct NftnlSetElem(*mut ffi::nftnl_set_elem);

impl NftnlSet {
    pub fn alloc() -> Result<Self, BanSetError> {
        // SAFETY: nftnl_set_alloc returns null on OOM.
        unsafe {
            let s = ffi::nftnl_set_alloc();
            if s.is_null() {
                return Err(BanSetError("nftnl_set_alloc failed".into()));
            }
            Ok(Self(s))
        }
    }

    pub fn set_u32(&mut self, attr: u16, val: u32) {
        // SAFETY: `self.0` is a live set object.
        unsafe {
            ffi::nftnl_set_set_u32(self.0, attr, val);
        }
    }

    pub fn set_str(&mut self, attr: u16, val: &CStr) -> Result<(), BanSetError> {
        // SAFETY: `val` outlives this call; `self.0` is a live set object.
        unsafe {
            if ffi::nftnl_set_set_str(self.0, attr, val.as_ptr()) < 0 {
                return Err(BanSetError(format!("nftnl_set_set_str attr={attr} failed")));
            }
        }
        Ok(())
    }

    pub fn parse_elems(&mut self, nlh: *const ffi::nlmsghdr) -> i32 {
        // SAFETY: caller guarantees `nlh` is valid for the duration of this call.
        unsafe { ffi::nftnl_set_elems_nlmsg_parse(nlh, self.0) }
    }

    pub fn write_into(&mut self, nlh: *mut ffi::nlmsghdr) {
        // SAFETY: caller guarantees `nlh` points at a writable message buffer.
        unsafe {
            ffi::nftnl_set_nlmsg_build_payload(nlh, self.0);
        }
    }

    pub fn write_elements(&mut self, nlh: *mut ffi::nlmsghdr) {
        // SAFETY: caller guarantees `nlh` points at a writable message buffer.
        unsafe {
            ffi::nftnl_set_elems_nlmsg_build_payload(nlh, self.0);
        }
    }

    pub fn foreach(
        &mut self,
        cb: Option<unsafe extern "C" fn(e: *mut ffi::nftnl_set_elem, data: *mut c_void) -> c_int>,
        data: *mut c_void,
    ) -> i32 {
        // SAFETY: `cb`/`data` lifetimes are caller-managed for the duration of foreach.
        unsafe { ffi::nftnl_set_elem_foreach(self.0, cb, data) }
    }

    pub fn add_elem(&mut self, elem: NftnlSetElem) {
        // SAFETY: set takes ownership of the element pointer from `into_raw`.
        unsafe {
            ffi::nftnl_set_elem_add(self.0, elem.into_raw());
        }
    }

    #[allow(dead_code)] // thin FFI accessors; used in unit tests and future call sites
    pub fn as_ptr(&self) -> *const ffi::nftnl_set {
        self.0
    }

    #[allow(dead_code)]
    pub fn as_mut_ptr(&mut self) -> *mut ffi::nftnl_set {
        self.0
    }
}

impl Drop for NftnlSet {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated via nftnl_set_alloc and not yet freed.
            unsafe {
                ffi::nftnl_set_free(self.0);
            }
        }
    }
}

impl NftnlSetElem {
    pub fn alloc() -> Result<Self, BanSetError> {
        // SAFETY: nftnl_set_elem_alloc returns null on OOM.
        unsafe {
            let e = ffi::nftnl_set_elem_alloc();
            if e.is_null() {
                return Err(BanSetError("nftnl_set_elem_alloc failed".into()));
            }
            Ok(Self(e))
        }
    }

    pub fn set(&mut self, attr: u16, value: &[u8]) -> Result<(), BanSetError> {
        // SAFETY: `value` outlives this call; `self.0` is a live element object.
        unsafe {
            if ffi::nftnl_set_elem_set(
                self.0,
                attr,
                value.as_ptr().cast::<c_void>(),
                value.len() as u32,
            ) < 0
            {
                return Err(BanSetError(format!(
                    "nftnl_set_elem_set attr={attr} failed"
                )));
            }
        }
        Ok(())
    }

    pub fn into_raw(mut self) -> *mut ffi::nftnl_set_elem {
        let ptr = self.0;
        self.0 = std::ptr::null_mut();
        ptr
    }

    #[allow(dead_code)]
    pub fn as_ptr(&self) -> *const ffi::nftnl_set_elem {
        self.0
    }

    #[allow(dead_code)]
    pub fn as_mut_ptr(&mut self) -> *mut ffi::nftnl_set_elem {
        self.0
    }
}

impl Drop for NftnlSetElem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated via nftnl_set_elem_alloc and not yet freed.
            unsafe {
                ffi::nftnl_set_elem_free(self.0);
            }
        }
    }
}

/// Read a 4-byte IPv4 element key from a live set element (dump callback helper).
///
/// # Safety
///
/// `e` must be a valid `nftnl_set_elem` for the duration of this call.
pub(crate) unsafe fn elem_key_ipv4(e: *mut ffi::nftnl_set_elem) -> Option<u32> {
    // SAFETY: caller guarantees `e` is a live element.
    unsafe {
        let mut len = 0u32;
        let key = ffi::nftnl_set_elem_get(e, ffi::NFTNL_SET_ELEM_KEY as u16, &mut len);
        if key.is_null() || len != 4 {
            return None;
        }
        let bytes = std::slice::from_raw_parts(key.cast::<u8>(), 4);
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

#[cfg(test)]
mod tests {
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
}
