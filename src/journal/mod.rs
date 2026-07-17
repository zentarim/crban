//! Safe systemd journal wrapper: unit filter + Journal Window + MESSAGE (SPEC §8).

mod ffi;

use crate::workflow::{JournalBackend, JournalError};
use std::ffi::{CStr, CString, c_int};
use std::io;
use std::os::raw::c_void;
use std::ptr;
use thiserror::Error;

const MESSAGE_PREFIX: &[u8] = b"MESSAGE=";
const MESSAGE_FIELD_NAME: &CStr = c"MESSAGE";

/// Live journal backend over libsystemd.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemJournal;

impl SystemJournal {
    /// Create a journal reader (opens the journal on each scan).
    pub fn new() -> Self {
        Self
    }
}

impl JournalBackend for SystemJournal {
    fn messages_in_window(
        &mut self,
        unit: &str,
        window_secs: u64,
        now: u64,
    ) -> Result<Vec<String>, JournalError> {
        let match_field = unit_match_cstring(unit)?;
        let (start_usec, end_usec) = window_usec_bounds(now, window_secs);
        let journal = journal_open()?;
        journal.add_match(match_field.to_str().unwrap(), start_usec)?;
        let mut out = Vec::new();
        while journal.next()? {
            let usec = journal.get_realtime_usec()?;
            if usec > end_usec {
                break;
            }
            if let Ok(msg) = journal.get_data() {
                out.push(msg);
            }
        }
        Ok(out)
    }
}

struct Journal(*mut ffi::sd_journal);

impl Journal {
    pub fn add_match(&self, match_field: &str, start_usec: u64) -> Result<(), JournalError> {
        let field_ptr = match_field.as_ptr().cast::<c_void>();
        let rc = unsafe { ffi::sd_journal_add_match(self.0, field_ptr, 0) };
        if rc < 0 {
            return Err(sd_err("sd_journal_add_match", rc));
        }
        let rc = unsafe { ffi::sd_journal_seek_realtime_usec(self.0, start_usec) };
        if rc < 0 {
            return Err(sd_err("sd_journal_seek_realtime_usec", rc));
        }
        Ok(())
    }

    fn next(&self) -> Result<bool, JournalError> {
        let rc = unsafe { ffi::sd_journal_next(self.0) };
        if rc < 0 {
            Err(sd_err("sd_journal_next", rc))
        } else {
            Ok(rc > 0)
        }
    }

    fn get_realtime_usec(&self) -> Result<u64, JournalError> {
        let mut usec: u64 = 0;
        let rc = unsafe { ffi::sd_journal_get_realtime_usec(self.0, &mut usec) };
        if rc < 0 {
            Err(sd_err("sd_journal_get_realtime_usec", rc))
        } else {
            Ok(usec)
        }
    }
    pub fn get_data(&self) -> Result<String, MessageReadFailure> {
        let mut data: *const c_void = ptr::null();
        let mut len: usize = 0;
        let rc = unsafe {
            ffi::sd_journal_get_data(self.0, MESSAGE_FIELD_NAME.as_ptr(), &mut data, &mut len)
        };
        if rc == -libc::ENOENT {
            return Err(MessageReadFailure::Empty);
        }
        if rc < 0 {
            return Err(MessageReadFailure::UnknownReadError(rc));
        }
        if data.is_null() || len == 0 {
            return Err(MessageReadFailure::Empty);
        }
        let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) };
        if let Some(rest) = message_payload(bytes) {
            Ok(rest.to_owned())
        } else {
            Err(MessageReadFailure::NoMessageField)
        }
    }
}

#[derive(Debug, Error)]
enum MessageReadFailure {
    #[error("No Message Field")]
    NoMessageField,

    #[error("Empty")]
    Empty,

    #[error("Unknown Read Error: {0}")]
    UnknownReadError(c_int),
}

fn journal_open() -> Result<Journal, JournalError> {
    let mut journal: *mut ffi::sd_journal = ptr::null_mut();
    let flags = (ffi::SD_JOURNAL_LOCAL_ONLY | ffi::SD_JOURNAL_SYSTEM) as i32;
    let rc = unsafe { ffi::sd_journal_open(&mut journal, flags) };
    if rc < 0 {
        return Err(sd_err("sd_journal_open", rc));
    }
    if journal.is_null() {
        return Err(JournalError("sd_journal_open returned null".into()));
    }
    Ok(Journal(journal))
}

impl Drop for Journal {
    fn drop(&mut self) {
        unsafe {
            ffi::sd_journal_close(self.0);
        }
    }
}

/// Journal Window as realtime microseconds: `[now - window, now]`.
pub fn window_usec_bounds(now_secs: u64, window_secs: u64) -> (u64, u64) {
    let end_usec = now_secs.saturating_mul(1_000_000);
    let start_usec = now_secs
        .saturating_sub(window_secs)
        .saturating_mul(1_000_000);
    (start_usec, end_usec)
}

/// Build the `_SYSTEMD_UNIT=<unit>` match string (NUL-terminated for size `0`).
pub fn unit_match_cstring(unit: &str) -> Result<CString, JournalError> {
    if unit.is_empty() {
        return Err(JournalError("journal unit must not be empty".into()));
    }
    if unit.contains('\0') {
        return Err(JournalError("journal unit contains NUL".into()));
    }
    CString::new(format!("_SYSTEMD_UNIT={unit}"))
        .map_err(|_| JournalError("journal unit match contains NUL".into()))
}

/// Strip the `MESSAGE=` prefix from `sd_journal_get_data` payload.
pub fn message_payload(field_data: &[u8]) -> Option<&str> {
    let rest = field_data.strip_prefix(MESSAGE_PREFIX)?;
    std::str::from_utf8(rest).ok()
}

fn sd_err(op: &str, rc: i32) -> JournalError {
    let errno = -rc;
    let detail = if errno > 0 {
        io::Error::from_raw_os_error(errno).to_string()
    } else {
        format!("code {rc}")
    };
    JournalError(format!("{op}: {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_usec_bounds_basic() {
        let (start, end) = window_usec_bounds(1_000, 10);
        assert_eq!(start, 990_000_000);
        assert_eq!(end, 1_000_000_000);
    }

    #[test]
    fn window_usec_bounds_saturates_when_window_exceeds_now() {
        let (start, end) = window_usec_bounds(5, 100);
        assert_eq!(start, 0);
        assert_eq!(end, 5_000_000);
    }

    #[test]
    fn unit_match_formats_systemd_field() {
        let s = unit_match_cstring("sshd.service").unwrap();
        assert_eq!(s.to_str().unwrap(), "_SYSTEMD_UNIT=sshd.service");
    }

    #[test]
    fn unit_match_rejects_empty_and_nul() {
        assert!(unit_match_cstring("").is_err());
        assert!(unit_match_cstring("bad\0unit").is_err());
    }

    #[test]
    fn message_payload_strips_prefix() {
        assert_eq!(
            message_payload(b"MESSAGE=Failed password for root"),
            Some("Failed password for root")
        );
        assert_eq!(message_payload(b"MESSAGE="), Some(""));
        assert_eq!(message_payload(b"PRIORITY=6"), None);
        assert_eq!(message_payload(b"MESSAGE=\xff"), None);
    }

    #[test]
    fn sd_err_maps_negative_errno() {
        let err = sd_err("op", -libc::EACCES);
        assert!(err.0.contains("op"));
        assert!(err.0.contains("Permission") || err.0.contains("os error 13"));
    }
}

/// Privileged / host journal integration tests.
///
/// Needs a readable system journal (often root, or membership in `systemd-journal` / `adm`).
/// Optional: `CRBAN_TEST_JOURNAL_UNIT` (default `systemd-journald.service`).
///
/// ```text
/// sudo env "PATH=$PATH" "HOME=$HOME" \
///   CRBAN_TEST_JOURNAL_UNIT=systemd-journald.service \
///   cargo test --features integration
/// ```
#[cfg(all(test, feature = "integration"))]
mod integration {
    use super::*;
    use std::env;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn messages_in_window_opens_and_scans() {
        let unit = env::var("CRBAN_TEST_JOURNAL_UNIT")
            .unwrap_or_else(|_| "systemd-journald.service".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();

        let mut journal = SystemJournal::new();
        let messages = journal
            .messages_in_window(&unit, 3_600, now)
            .expect("journal must be readable (root or systemd-journal group)");

        // Empty is fine; we only require a successful scan.
        for msg in &messages {
            assert!(!msg.contains('\0'));
        }
    }
}
