//! `DATE_FORMAT` env: Unix-seconds display for TSV cells and Ban/Unban log lines.

use std::ffi::CString;
use std::mem::MaybeUninit;

use thiserror::Error;

/// Environment variable name for optional `strftime` patterns (UTC).
pub const DATE_FORMAT_ENV: &str = "DATE_FORMAT";

/// Default `strftime` pattern when `DATE_FORMAT` is unset (Unix seconds).
pub const DEFAULT_DATE_FORMAT: &str = "%s";

/// Invalid or unusable `DATE_FORMAT` value.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("invalid DATE_FORMAT: {0}")]
pub struct TimeFormatError(pub String);

/// Read `DATE_FORMAT` from the environment.
///
/// Missing → `Ok("%s")` (Unix seconds). Empty / non-UTF-8 → error.
pub fn date_format_from_env() -> Result<String, TimeFormatError> {
    match std::env::var(DATE_FORMAT_ENV) {
        Ok(s) if s.is_empty() => Err(TimeFormatError("empty string".into())),
        Ok(s) => Ok(s),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_DATE_FORMAT.to_string()),
        Err(std::env::VarError::NotUnicode(_)) => Err(TimeFormatError("not valid UTF-8".into())),
    }
}

/// Format a Unix-seconds instant with a `strftime` pattern in UTC via libc.
///
/// The pattern `%s` is handled as decimal Unix seconds (not via libc): glibc's
/// `%s` after `gmtime_r` is not portable for UTC instants.
pub fn format_time(unix_secs: i64, date_format: &str) -> Result<String, TimeFormatError> {
    if date_format == DEFAULT_DATE_FORMAT {
        Ok(unix_secs.to_string())
    } else {
        strftime_utc(unix_secs, date_format)
    }
}

fn strftime_utc(unix_secs: i64, fmt: &str) -> Result<String, TimeFormatError> {
    let c_fmt =
        CString::new(fmt).map_err(|_| TimeFormatError("pattern contains interior NUL".into()))?;

    // time_t is i64 on this project's Linux targets.
    let t = unix_secs as libc::time_t;
    let mut tm = MaybeUninit::<libc::tm>::uninit();
    let tm_ptr = unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) };
    if tm_ptr.is_null() {
        return Err(TimeFormatError(format!(
            "gmtime_r failed for unix_secs={unix_secs}"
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
mod tests {
    use super::*;

    #[test]
    fn format_time_percent_s_is_unix_seconds() {
        assert_eq!(format_time(1_700_000_000, "%s").unwrap(), "1700000000");
        assert_eq!(format_time(0, "%s").unwrap(), "0");
    }

    #[test]
    fn format_time_strftime_utc() {
        // 2001-09-09 01:46:40 UTC
        let s = format_time(1_000_000_000, "%Y-%m-%dT%H:%M:%SZ").unwrap();
        assert_eq!(s, "2001-09-09T01:46:40Z");
    }

    #[test]
    fn format_time_invalid_pattern_errors() {
        let err = format_time(0, "").unwrap_err();
        assert!(matches!(err, TimeFormatError(_)), "{err}");
    }

    #[test]
    fn date_format_from_env_defaults_to_percent_s_when_unset() {
        assert_eq!(DEFAULT_DATE_FORMAT, "%s");
        if std::env::var_os(DATE_FORMAT_ENV).is_none() {
            assert_eq!(date_format_from_env().unwrap(), "%s");
        }
    }
}
