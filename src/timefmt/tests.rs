use super::*;
use std::sync::Mutex;

unsafe extern "C" {
    fn tzset();
}

/// Serializes `TZ` mutations across timefmt tests.
static TZ_LOCK: Mutex<()> = Mutex::new(());

fn with_tz<R>(tz: &str, f: impl FnOnce() -> R) -> R {
    let _guard = TZ_LOCK.lock().unwrap();
    let prev = std::env::var_os("TZ");
    // SAFETY: test-only; serialized by TZ_LOCK. TZ is process-global.
    unsafe {
        std::env::set_var("TZ", tz);
        tzset();
    }
    let out = f();
    unsafe {
        match prev {
            Some(v) => std::env::set_var("TZ", v),
            None => std::env::remove_var("TZ"),
        }
        tzset();
    }
    out
}

#[test]
fn format_time_percent_s_is_unix_seconds() {
    assert_eq!(format_time(1_700_000_000, "%s").unwrap(), "1700000000");
    assert_eq!(format_time(0, "%s").unwrap(), "0");
}

#[test]
fn format_time_default_pattern_shape() {
    let s = with_tz("UTC0", || {
        format_time(1_000_000_000, DEFAULT_DATE_FORMAT).unwrap()
    });
    assert_eq!(s, "2001-09-09T01:46:40");
}

#[test]
fn format_time_strftime_uses_local_tz() {
    // POSIX TZ: `UTC+5` means local = UTC − 5 hours.
    let s = with_tz("UTC+5", || {
        format_time(1_000_000_000, "%Y-%m-%dT%H:%M:%S").unwrap()
    });
    assert_eq!(s, "2001-09-08T20:46:40");
}

#[test]
fn format_time_invalid_pattern_errors() {
    let err = format_time(0, "").unwrap_err();
    assert!(matches!(err, TimeFormatError(_)), "{err}");
}

#[test]
fn date_format_from_env_defaults_to_local_wall_clock_when_unset() {
    assert_eq!(DEFAULT_DATE_FORMAT, "%Y-%m-%dT%H:%M:%S");
    if std::env::var_os(DATE_FORMAT_ENV).is_none() {
        assert_eq!(date_format_from_env().unwrap(), "%Y-%m-%dT%H:%M:%S");
    }
}
