//! `DATE_FORMAT` env: display format for TSV time cells and Ban/Unban log lines.

use std::ffi::CString;
use std::mem::MaybeUninit;

use thiserror::Error;

/// Environment variable name for optional `strftime` patterns (host local).
const DATE_FORMAT_ENV: &str = "DATE_FORMAT";

/// Default `strftime` pattern when `DATE_FORMAT` is unset (local wall clock).
const DEFAULT_DATE_FORMAT: &str = "%Y-%m-%dT%H:%M:%S";

/// Escape hatch: raw Unix seconds (zone-independent), not via libc `strftime`.
const UNIX_SECONDS_FORMAT: &str = "%s";

/// Invalid or unusable `DATE_FORMAT` value.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("invalid DATE_FORMAT: {0}")]
pub struct TimeFormatError(pub String);

/// Read `DATE_FORMAT` from the environment.
///
/// Missing → default local wall-clock pattern. Empty / non-UTF-8 → error.
pub(crate) fn date_format_from_env() -> Result<String, TimeFormatError> {
    match std::env::var(DATE_FORMAT_ENV) {
        Ok(s) if s.is_empty() => Err(TimeFormatError("empty string".into())),
        Ok(s) => Ok(s),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_DATE_FORMAT.to_string()),
        Err(std::env::VarError::NotUnicode(_)) => Err(TimeFormatError("not valid UTF-8".into())),
    }
}

/// Format a Unix-seconds instant with a `strftime` pattern in **host local** time.
///
/// The pattern `%s` is handled as decimal Unix seconds (not via libc): portable
/// and zone-independent for scripts/parsers (ADR-0015).
pub(crate) fn format_time(unix_secs: i64, date_format: &str) -> Result<String, TimeFormatError> {
    if date_format == UNIX_SECONDS_FORMAT {
        Ok(unix_secs.to_string())
    } else {
        strftime_local(unix_secs, date_format)
    }
}

fn strftime_local(unix_secs: i64, fmt: &str) -> Result<String, TimeFormatError> {
    let c_fmt =
        CString::new(fmt).map_err(|_| TimeFormatError("pattern contains interior NUL".into()))?;

    // time_t is i64 on this project's Linux targets.
    let t = unix_secs as libc::time_t;
    let mut tm = MaybeUninit::<libc::tm>::uninit();
    let tm_ptr = unsafe { libc::localtime_r(&t, tm.as_mut_ptr()) };
    if tm_ptr.is_null() {
        return Err(TimeFormatError(format!(
            "localtime_r failed for unix_secs={unix_secs}"
        )));
    }

    // Grow on strftime truncation / failure (n == 0).
    let mut buflen = 64usize;
    for _ in 0..4 {
        let mut buf = vec![0u8; buflen];
        let n = unsafe {
            libc::strftime(
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                c_fmt.as_ptr(),
                tm.as_ptr(),
            )
        };
        if n > 0 {
            return Ok(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        buflen = buflen.saturating_mul(2);
    }
    Err(TimeFormatError(format!(
        "strftime failed for pattern {fmt:?} (invalid or empty result)"
    )))
}

#[cfg(test)]
mod tests;
