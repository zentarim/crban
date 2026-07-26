//! Status TSV commands: `active` and `history` (ADR-0006).

use std::collections::HashSet;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use log::warn;
use thiserror::Error;

use crate::config::{BanSetInstance, ConfigError, LedgerInstance};
use crate::ipv4::format_ipv4;
use crate::ledger::{BanLedger, LedgerError, LedgerRow};
use crate::lock::{InstanceLock, LockError};
use crate::timefmt::{TimeFormatError, date_format_from_env, format_time};
use crate::workflow::{BanSetBackend, BanSetError};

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
    #[error(transparent)]
    DateFormat(#[from] TimeFormatError),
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

fn write_tsv_line(out: &mut impl Write, cols: &[&str]) -> Result<(), StatusError> {
    writeln!(out, "{}", cols.join("\t"))?;
    Ok(())
}

fn write_active_rows(
    out: &mut impl Write,
    rows: &[LedgerRow],
    now: i64,
    date_format: &str,
) -> Result<(), StatusError> {
    write_tsv_line(out, &["IPv4", "Violations", "Unban at", "Unban in"])?;
    for row in rows {
        let ip = format_ipv4(row.ipv4);
        let violations = row.violations_count.to_string();
        let when = format_time(row.ban_clock, date_format)?;
        let unban_in = seconds_until_unban(row.ban_clock, now).to_string();
        write_tsv_line(out, &[&ip, &violations, &when, &unban_in])?;
    }
    Ok(())
}

fn write_history_rows(
    out: &mut impl Write,
    rows: &[LedgerRow],
    date_format: &str,
) -> Result<(), StatusError> {
    write_tsv_line(out, &["IPv4", "Violations", "Unbanned at"])?;
    for row in rows {
        let ip = format_ipv4(row.ipv4);
        let violations = row.violations_count.to_string();
        let when = format_time(-row.ban_clock, date_format)?;
        write_tsv_line(out, &[&ip, &violations, &when])?;
    }
    Ok(())
}

/// `--command active`: list Active Bans; warn on missing Elements (ADR-0006).
pub fn run_active(
    cfg: &BanSetInstance,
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
    write_active_rows(out, &rows, now, &date_format)?;
    warn_missing_elements(&cfg.instance_name, &rows, &elements);
    Ok(())
}

/// `--command history`: list Unban History (Ban Ledger only).
pub fn run_history(cfg: &LedgerInstance, out: &mut impl Write) -> Result<(), StatusError> {
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open_existing(&cfg.sqlite_path, &cfg.instance_name)?;
    let rows = ledger.list_unban_history()?;
    let date_format = date_format_from_env()?;
    write_history_rows(out, &rows, &date_format)?;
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
        write_active_rows(&mut buf, &rows, 90, "%s").unwrap();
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
        write_history_rows(&mut buf, &rows, "%s").unwrap();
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

    use crate::config::{BanSetInstance, Config, LedgerInstance};
    use crate::nft::NftTables;
    use crate::timefmt::{date_format_from_env, format_time};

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
        let ban_cfg = BanSetInstance::from(&cfg);
        let ledger_cfg = LedgerInstance::from(&cfg);
        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve()
            .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");

        // Ensure clean slate for our test addresses.
        let _ = nft.delete_element(fx.active_ip);
        let _ = nft.delete_element(fx.history_ip);

        nft.add_element(fx.active_ip)
            .expect("add Active Ban Element");

        let date_format = date_format_from_env().unwrap();
        let unban_at = format_time(1_800_000_000, &date_format).unwrap();
        let unbanned_at = format_time(1_700_000_100, &date_format).unwrap();

        let mut active_out = Vec::new();
        run_active(&ban_cfg, &mut nft, &mut active_out).expect("active");
        let active_text = String::from_utf8(active_out).unwrap();
        assert!(
            active_text.starts_with("IPv4\tViolations\tUnban at\tUnban in\n"),
            "{active_text}"
        );
        assert!(
            active_text.contains(&format!("192.0.2.21\t2\t{unban_at}\t")),
            "{active_text}"
        );
        assert!(
            !active_text.contains("192.0.2.22"),
            "history row must not appear in active: {active_text}"
        );

        let mut history_out = Vec::new();
        run_history(&ledger_cfg, &mut history_out).expect("history");
        let history_text = String::from_utf8(history_out).unwrap();
        assert!(
            history_text.starts_with("IPv4\tViolations\tUnbanned at\n"),
            "{history_text}"
        );
        assert!(
            history_text.contains(&format!("192.0.2.22\t3\t{unbanned_at}\n")),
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
        run_active(&ban_cfg, &mut nft, &mut drift_out).expect("active with drift");
        let drift_text = String::from_utf8(drift_out).unwrap();
        assert!(
            drift_text.contains(&format!("192.0.2.21\t2\t{unban_at}\t")),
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
        let ban_cfg = BanSetInstance::from(&cfg);
        let mut nft =
            NftTables::new("crban_missing_table_zzz", "crban_missing_set_zzz").expect("construct");
        let mut out = Vec::new();
        let err = run_active(&ban_cfg, &mut nft, &mut out).unwrap_err();
        assert!(matches!(err, StatusError::BanSet(_)), "{err}");
        assert!(
            out.is_empty(),
            "no TSV on nft failure, got {}",
            String::from_utf8_lossy(&out)
        );
    }
}
