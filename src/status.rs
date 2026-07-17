//! Status TSV commands: `active` and `history` (ADR-0006).

use std::collections::HashSet;
use std::ffi::CString;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use log::warn;
use thiserror::Error;

use crate::config::{Config, ConfigError};
use crate::ipv4::format_ipv4;
use crate::ledger::{BanLedger, LedgerError, LedgerRow};
use crate::lock::{InstanceLock, LockError};
use crate::workflow::{BanSetBackend, BanSetError};

const DATE_FORMAT_ENV: &str = "DATE_FORMAT";

/// Errors from status / TSV commands.
#[derive(Debug, Error)]
pub enum StatusError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error(transparent)]
    BanSet(#[from] BanSetError),
    #[error("invalid DATE_FORMAT: {0}")]
    DateFormat(String),
    #[error("system clock before Unix epoch: {0}")]
    Clock(std::time::SystemTimeError),
    #[error("write stdout: {0}")]
    Io(#[from] io::Error),
}

/// Seconds remaining until Ban Clock expiry; overdue Active Bans report `0`.
pub fn seconds_until_unban(ban_clock: i64, now: i64) -> i64 {
    (ban_clock - now).max(0)
}

fn unix_now_secs() -> Result<i64, StatusError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(StatusError::Clock)?
        .as_secs();
    Ok(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// Format a Unix-seconds instant for a TSV cell.
///
/// Default: decimal integer. If `DATE_FORMAT` is set, treat it as a `strftime`
/// pattern and render in UTC via libc.
pub fn format_time_cell(unix_secs: i64, date_format: Option<&str>) -> Result<String, StatusError> {
    match date_format {
        None => Ok(unix_secs.to_string()),
        Some(fmt) => strftime_utc(unix_secs, fmt),
    }
}

fn strftime_utc(unix_secs: i64, fmt: &str) -> Result<String, StatusError> {
    let c_fmt = CString::new(fmt)
        .map_err(|_| StatusError::DateFormat("pattern contains interior NUL".into()))?;

    // time_t is i64 on this project's Linux targets.
    let t = unix_secs as libc::time_t;
    let mut tm = MaybeUninit::<libc::tm>::uninit();
    let tm_ptr = unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) };
    if tm_ptr.is_null() {
        return Err(StatusError::DateFormat(format!(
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
    Err(StatusError::DateFormat(format!(
        "strftime failed for pattern {fmt:?} (invalid or empty result)"
    )))
}

fn date_format_from_env() -> Result<Option<String>, StatusError> {
    match std::env::var(DATE_FORMAT_ENV) {
        Ok(s) if s.is_empty() => Err(StatusError::DateFormat("empty string".into())),
        Ok(s) => Ok(Some(s)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(StatusError::DateFormat("not valid UTF-8".into()))
        }
    }
}

fn write_tsv_line(out: &mut impl Write, cols: &[&str]) -> Result<(), StatusError> {
    writeln!(out, "{}", cols.join("\t"))?;
    Ok(())
}

fn write_active_rows(
    out: &mut impl Write,
    rows: &[LedgerRow],
    now: i64,
    date_format: Option<&str>,
) -> Result<(), StatusError> {
    write_tsv_line(out, &["IPv4", "Violations", "Unban at", "Unban in"])?;
    for row in rows {
        let ip = format_ipv4(row.ipv4);
        let violations = row.violations_count.to_string();
        let when = format_time_cell(row.ban_clock, date_format)?;
        let unban_in = seconds_until_unban(row.ban_clock, now).to_string();
        write_tsv_line(out, &[&ip, &violations, &when, &unban_in])?;
    }
    Ok(())
}

fn write_history_rows(
    out: &mut impl Write,
    rows: &[LedgerRow],
    date_format: Option<&str>,
) -> Result<(), StatusError> {
    write_tsv_line(out, &["IPv4", "Violations", "Unbanned at"])?;
    for row in rows {
        let ip = format_ipv4(row.ipv4);
        let violations = row.violations_count.to_string();
        let when = format_time_cell(-row.ban_clock, date_format)?;
        write_tsv_line(out, &[&ip, &violations, &when])?;
    }
    Ok(())
}

/// `--command active`: list Active Bans; warn on missing Elements (ADR-0006).
pub fn run_active(
    cfg: &Config,
    ban_set: &mut impl BanSetBackend,
    out: &mut impl Write,
) -> Result<(), StatusError> {
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open_existing(&cfg.sqlite_path, &cfg.instance_name)?;
    ban_set.resolve()?;
    let elements = ban_set.list_elements()?;
    let rows = ledger.list_active_bans()?;
    let date_format = date_format_from_env()?;
    let now = unix_now_secs()?;
    // Print only after Ban Set+ledger succeeded (no partial TSV on failure).
    write_active_rows(out, &rows, now, date_format.as_deref())?;
    warn_missing_elements(&cfg.instance_name, &rows, &elements);
    Ok(())
}

/// `--command history`: list Unban History (Ban Ledger only).
pub fn run_history(config_path: &Path, out: &mut impl Write) -> Result<(), StatusError> {
    let cfg = Config::load(config_path)?;
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open_existing(&cfg.sqlite_path, &cfg.instance_name)?;
    let rows = ledger.list_unban_history()?;
    let date_format = date_format_from_env()?;
    write_history_rows(out, &rows, date_format.as_deref())?;
    Ok(())
}

fn warn_missing_elements(instance: &str, rows: &[LedgerRow], elements: &HashSet<u32>) {
    for ipv4 in missing_element_ips(rows, elements) {
        warn!(
            "Active Ban missing Element: instance={instance} ipv4={}",
            format_ipv4(ipv4)
        );
    }
}

/// Active Ban IPv4s with no Element in the Ban Set (drift).
fn missing_element_ips(rows: &[LedgerRow], elements: &HashSet<u32>) -> Vec<u32> {
    rows.iter()
        .map(|r| r.ipv4)
        .filter(|ip| !elements.contains(ip))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn format_time_default_is_decimal() {
        assert_eq!(format_time_cell(1_700_000_000, None).unwrap(), "1700000000");
        assert_eq!(format_time_cell(0, None).unwrap(), "0");
    }

    #[test]
    fn format_time_strftime_utc() {
        // 2001-09-09 01:46:40 UTC
        let s = format_time_cell(1_000_000_000, Some("%Y-%m-%dT%H:%M:%SZ")).unwrap();
        assert_eq!(s, "2001-09-09T01:46:40Z");
    }

    #[test]
    fn format_time_invalid_pattern_errors() {
        // Empty pattern → strftime returns 0 → error (no silent fallback).
        let err = format_time_cell(0, Some("")).unwrap_err();
        assert!(matches!(err, StatusError::DateFormat(_)), "{err}");
    }

    #[test]
    fn seconds_until_unban_remaining_and_overdue() {
        assert_eq!(seconds_until_unban(1_000, 900), 100);
        assert_eq!(seconds_until_unban(1_000, 1_000), 0);
        assert_eq!(seconds_until_unban(1_000, 1_050), 0);
    }

    #[test]
    fn write_active_tsv_shape() {
        let rows = vec![
            LedgerRow {
                ipv4: 0xc000_0201, // 192.0.2.1
                violations_count: 2,
                ban_clock: 100,
            },
            LedgerRow {
                ipv4: 0xc000_0202,
                violations_count: 1,
                ban_clock: 200,
            },
        ];
        let mut buf = Vec::new();
        write_active_rows(&mut buf, &rows, 90, None).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(
            text,
            "IPv4\tViolations\tUnban at\tUnban in\n192.0.2.1\t2\t100\t10\n192.0.2.2\t1\t200\t110\n"
        );
    }

    #[test]
    fn write_history_uses_negated_clock() {
        let rows = vec![LedgerRow {
            ipv4: 0x7f00_0001,
            violations_count: 3,
            ban_clock: -1_700_000_000,
        }];
        let mut buf = Vec::new();
        write_history_rows(&mut buf, &rows, None).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("127.0.0.1\t3\t1700000000\n"), "{text}");
    }

    #[test]
    fn missing_element_ips_filters_present() {
        let rows = vec![
            LedgerRow {
                ipv4: 1,
                violations_count: 1,
                ban_clock: 10,
            },
            LedgerRow {
                ipv4: 2,
                violations_count: 1,
                ban_clock: 20,
            },
        ];
        let mut elements = HashSet::new();
        elements.insert(1);
        assert_eq!(missing_element_ips(&rows, &elements), vec![2]);
    }
}

/// Privileged integration tests for `--command active` / `history`.
///
/// Requires `cargo test --features integration`, `CAP_NET_ADMIN` (or root), and
/// a precreated `ip` set (`CRBAN_TEST_NFT_TABLE` / `CRBAN_TEST_NFT_SET`).
#[cfg(all(test, feature = "integration"))]
mod integration {
    use super::*;
    use std::env;
    use std::fs;

    use crate::nft::NftTables;

    fn test_target() -> Option<(String, String)> {
        let table = env::var("CRBAN_TEST_NFT_TABLE").ok()?;
        let set = env::var("CRBAN_TEST_NFT_SET").ok()?;
        if table.is_empty() || set.is_empty() {
            return None;
        }
        Some((table, set))
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        config_path: std::path::PathBuf,
        active_ip: u32,
        history_ip: u32,
        table: String,
        set: String,
    }

    impl Fixture {
        fn create(table: String, set: String) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let sqlite_path = dir.path().join("crban.db");
            let config_path = dir.path().join("instance.toml");
            let instance = "crban_status_it";

            let toml = format!(
                r#"
instance_name = "{instance}"
firewall = "nft"
nft_table = "{table}"
nft_set = "{set}"
journal_unit = "systemd-journald.service"
journal_window_secs = 60
max_occurrence_count = 1
ban_time_secs = 60
ban_time_factor = 1.0
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "{sqlite}"
"#,
                instance = instance,
                table = table,
                set = set,
                sqlite = sqlite_path.display()
            );
            fs::write(&config_path, toml).unwrap();

            // TEST-NET-1 addresses reserved for documentation / tests.
            let active_ip = 0xc000_0215; // 192.0.2.21
            let history_ip = 0xc000_0216; // 192.0.2.22

            let ledger = BanLedger::open(&sqlite_path, instance).unwrap();
            ledger.upsert_ban(active_ip, 2, 1_800_000_000).unwrap();
            ledger.upsert_ban(history_ip, 3, 1_700_000_000).unwrap();
            ledger.record_unban(history_ip, 1_700_000_100).unwrap();

            Self {
                _dir: dir,
                config_path,
                active_ip,
                history_ip,
                table,
                set,
            }
        }
    }

    #[test]
    fn active_and_history_when_configured() {
        let Some((table, set)) = test_target() else {
            eprintln!(
                "skipping active_and_history_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
            );
            return;
        };

        let fx = Fixture::create(table, set);
        let cfg = Config::load(&fx.config_path).unwrap();
        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve()
            .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");

        // Ensure clean slate for our test addresses.
        let _ = nft.delete_element(fx.active_ip);
        let _ = nft.delete_element(fx.history_ip);

        nft.add_element(fx.active_ip)
            .expect("add Active Ban Element");

        let mut active_out = Vec::new();
        run_active(&cfg, &mut nft, &mut active_out).expect("active");
        let active_text = String::from_utf8(active_out).unwrap();
        assert!(
            active_text.starts_with("IPv4\tViolations\tUnban at\tUnban in\n"),
            "{active_text}"
        );
        assert!(
            active_text.contains("192.0.2.21\t2\t1800000000\t"),
            "{active_text}"
        );
        assert!(
            !active_text.contains("192.0.2.22"),
            "history row must not appear in active: {active_text}"
        );

        let mut history_out = Vec::new();
        run_history(&fx.config_path, &mut history_out).expect("history");
        let history_text = String::from_utf8(history_out).unwrap();
        assert!(
            history_text.starts_with("IPv4\tViolations\tUnbanned at\n"),
            "{history_text}"
        );
        assert!(
            history_text.contains("192.0.2.22\t3\t1700000100\n"),
            "{history_text}"
        );
        assert!(
            !history_text.contains("192.0.2.21"),
            "active row must not appear in history: {history_text}"
        );

        // Drift: Active Ban still listed when Element is absent; command succeeds.
        nft.delete_element(fx.active_ip)
            .expect("remove Element for drift case");
        let mut drift_out = Vec::new();
        run_active(&cfg, &mut nft, &mut drift_out).expect("active with drift");
        let drift_text = String::from_utf8(drift_out).unwrap();
        assert!(
            drift_text.contains("192.0.2.21\t2\t1800000000\t"),
            "{drift_text}"
        );

        // Cleanup.
        let _ = nft.delete_element(fx.active_ip);
        let _ = nft.delete_element(fx.history_ip);
    }

    #[test]
    fn active_fails_when_set_missing() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite_path = dir.path().join("crban.db");
        let config_path = dir.path().join("instance.toml");
        let instance = "crban_status_missing_set";

        BanLedger::open(&sqlite_path, instance).unwrap();

        let toml = format!(
            r#"
instance_name = "{instance}"
firewall = "nft"
nft_table = "crban_missing_table_zzz"
nft_set = "crban_missing_set_zzz"
journal_unit = "systemd-journald.service"
journal_window_secs = 60
max_occurrence_count = 1
ban_time_secs = 60
ban_time_factor = 1.0
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "{sqlite}"
"#,
            instance = instance,
            sqlite = sqlite_path.display()
        );
        fs::write(&config_path, toml).unwrap();

        let cfg = Config::load(&config_path).unwrap();
        let mut nft =
            NftTables::new("crban_missing_table_zzz", "crban_missing_set_zzz").expect("construct");
        let mut out = Vec::new();
        let err = run_active(&cfg, &mut nft, &mut out).unwrap_err();
        assert!(matches!(err, StatusError::BanSet(_)), "{err}");
        assert!(
            out.is_empty(),
            "no TSV on nft failure, got {}",
            String::from_utf8_lossy(&out)
        );
    }
}
