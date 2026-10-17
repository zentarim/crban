//! Unban-then-Ban / Sync workflows with mockable Ban Set and journal backends (SPEC §10).

use std::collections::{HashMap, HashSet};

use log::{info, warn};
use thiserror::Error;

use crate::config::{BanSetInstance, Config};
use crate::duration::ban_duration_secs;
use crate::ipv4::{format_ipv4, parse_ipv4};
use crate::ledger::{BanLedger, LedgerError, unix_secs_to_i64};
use crate::timefmt::{TimeFormatError, date_format_from_env, format_time};

/// Stderr `info` line for one Ban (key=value; SPEC logging style).
fn ban_info_line(
    instance: &str,
    ipv4: u32,
    violations_count: u64,
    ban_clock: i64,
    duration_secs: u64,
    date_format: &str,
) -> Result<String, TimeFormatError> {
    let ban_clock_s = format_time(ban_clock, date_format)?;
    Ok(format!(
        "instance={instance} ban ipv4={} violations_count={violations_count} ban_clock={ban_clock_s} duration_secs={duration_secs}",
        format_ipv4(ipv4)
    ))
}

/// Stderr `info` line for one Unban (key=value; SPEC logging style).
fn unban_info_line(
    instance: &str,
    ipv4: u32,
    unbanned_at: u64,
    date_format: &str,
) -> Result<String, TimeFormatError> {
    let unbanned_at_i = i64::try_from(unbanned_at).unwrap_or(i64::MAX);
    let unbanned_at_s = format_time(unbanned_at_i, date_format)?;
    Ok(format!(
        "instance={instance} unban ipv4={} unbanned_at={unbanned_at_s}",
        format_ipv4(ipv4)
    ))
}

/// Stderr `info` line when manual Unban finds no Active Ban row (`ban_clock > 0`).
fn unban_not_banned_info_line(instance: &str, ipv4: u32) -> String {
    format!(
        "instance={instance} unban ipv4={} not_banned",
        format_ipv4(ipv4)
    )
}

/// Stderr `info` line for one Element restored from the Ban Ledger (ADR-0019).
fn restore_info_line(instance: &str, ipv4: u32) -> String {
    format!("instance={instance} restore ipv4={}", format_ipv4(ipv4))
}

/// Stderr `info` line when Ban is skipped for an Excluded Network.
fn exclude_info_line(instance: &str, ipv4: u32) -> String {
    format!("instance={instance} exclude ipv4={}", format_ipv4(ipv4))
}

fn is_excluded_network(cfg: &Config, addr: u32) -> bool {
    cfg.exclude_networks.iter().any(|cidr| cidr.contains(addr))
}

/// Ban Set backend used by the workflow (resolve, Ban add, Unban delete).
pub(crate) trait BanSetBackend {
    /// Ensure the Ban Set exists and is usable (ADR-0001: missing/invalid → error).
    fn resolve(&mut self) -> Result<(), BanSetError>;

    /// Add an IPv4 Element (idempotent: already present → Ok).
    fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError>;

    /// Delete an IPv4 Element (idempotent: already absent → Ok).
    fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError>;

    /// List IPv4 Elements currently in the resolved Ban Set.
    fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError>;
}

/// Journal backend: raw MESSAGE bytes in the Journal Window for one unit.
pub(crate) trait JournalBackend {
    fn messages_in_window(
        &mut self,
        unit: &str,
        window_secs: u64,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, JournalError>;
}

/// Ban Set backend operation failure.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("ban set: {0}")]
pub struct BanSetError(pub String);

/// Journal read failure.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("journal: {0}")]
pub struct JournalError(pub String);

/// Workflow-level errors.
#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error(transparent)]
    BanSet(#[from] BanSetError),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error(transparent)]
    DateFormat(#[from] TimeFormatError),
}

/// Summary counters for one `exec` workflow run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkflowStats {
    pub(crate) unbanned: u64,
    /// Currently banned rows whose missing Element was re-added (ADR-0019).
    pub(crate) restored: u64,
    pub(crate) banned: u64,
}

/// Summary counters for one Sync run (ADR-0008).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SyncStats {
    pub(crate) unbanned: u64,
    /// Currently banned rows for which `add_element` was attempted (incl. already present).
    pub(crate) ensured: u64,
}

/// Run Restore, Unban, then Ban pass for one Instance (SPEC §10.2–§10.3, ADR-0019).
///
/// Callers must already hold the Instance lock and have opened the Ban Ledger.
/// `now` is Unix seconds at run start and is used consistently for the run.
pub(crate) fn run_passes(
    cfg: &Config,
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    journal: &mut impl JournalBackend,
    now: u64,
) -> Result<WorkflowStats, WorkflowError> {
    ban_set.resolve()?;
    let date_format = date_format_from_env()?;

    let restored = restore_pass(ledger, ban_set, now)?;
    let unbanned = unban_pass(ledger, ban_set, now, &date_format)?;
    let messages = journal.messages_in_window(&cfg.journal_unit, cfg.journal_window_secs, now)?;
    let banned = ban_pass(cfg, ledger, ban_set, messages, now, &date_format)?;
    Ok(WorkflowStats {
        unbanned,
        restored,
        banned,
    })
}

/// Manual Unban for one IPv4 (`--command unban`).
///
/// Callers must already hold the Instance lock, have opened the Ban Ledger, and
/// resolved the Ban Set. `now` is Unix seconds at run start.
pub(crate) fn run_manual_unban(
    cfg: &BanSetInstance,
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    ipv4: u32,
    now: u64,
) -> Result<(), WorkflowError> {
    let date_format = date_format_from_env()?;
    // ADR-0004: Ban Set first; on failure do not write Unban History.
    ban_set.delete_element(ipv4)?;

    let active_ban = ledger.get_row(ipv4)?.is_some_and(|row| row.ban_clock > 0);

    if active_ban {
        ledger.record_unban(ipv4, now)?;
        info!(
            "{}",
            unban_info_line(ledger.instance_name(), ipv4, now, &date_format)?
        );
    } else {
        info!("{}", unban_not_banned_info_line(&cfg.instance_name, ipv4));
    }

    Ok(())
}

/// Run Sync: Unban expired Active Bans, then ensure Elements for currently banned rows.
///
/// Callers must already hold the Instance lock and have opened the Ban Ledger.
/// Does not read the journal or mutate Ban Clock / `violations_count` on the ensure pass.
pub(crate) fn run_sync_passes(
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    now: u64,
) -> Result<SyncStats, WorkflowError> {
    ban_set.resolve()?;
    let date_format = date_format_from_env()?;

    let unbanned = unban_pass(ledger, ban_set, now, &date_format)?;
    let ensured = ensure_pass(ledger, ban_set, now)?;
    Ok(SyncStats { unbanned, ensured })
}

fn unban_pass(
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    now: u64,
    date_format: &str,
) -> Result<u64, WorkflowError> {
    let expired = ledger.expired_ipv4s(now)?;
    let mut unbanned = 0u64;
    for ipv4 in expired {
        // ADR-0004: Ban Set first; on failure do not write Unban History.
        ban_set.delete_element(ipv4)?;
        ledger.record_unban(ipv4, now)?;
        info!(
            "{}",
            unban_info_line(ledger.instance_name(), ipv4, now, date_format)?
        );
        unbanned += 1;
    }
    Ok(unbanned)
}

/// Re-add Elements missing for currently banned rows (ADR-0019); others are untouched.
///
/// Runs right after resolve, so an ipset backend can reuse the members it just dumped.
fn restore_pass(
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    now: u64,
) -> Result<u64, WorkflowError> {
    let present = ban_set.list_elements()?;
    let mut restored = 0u64;
    for ipv4 in ledger.currently_banned_ipv4s(now)? {
        if present.contains(&ipv4) {
            continue;
        }
        // Ban Ledger unchanged: Ban Clock and violations_count stay as recorded.
        ban_set.add_element(ipv4)?;
        info!("{}", restore_info_line(ledger.instance_name(), ipv4));
        restored += 1;
    }
    Ok(restored)
}

fn ensure_pass(
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    now: u64,
) -> Result<u64, WorkflowError> {
    let banned = ledger.currently_banned_ipv4s(now)?;
    let mut ensured = 0u64;
    for ipv4 in banned {
        // Idempotent Element add; Ban Ledger unchanged (ADR-0008).
        ban_set.add_element(ipv4)?;
        ensured += 1;
    }
    Ok(ensured)
}

fn ban_pass(
    cfg: &Config,
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    messages: Vec<Vec<u8>>,
    now: u64,
    date_format: &str,
) -> Result<u64, WorkflowError> {
    let mut counts: HashMap<u32, u64> = HashMap::new();
    let mut banned_this_run: HashSet<u32> = HashSet::new();
    let mut exclude_logged: HashSet<u32> = HashSet::new();
    let mut banned = 0u64;

    for message in messages {
        for caps in cfg.regexp.captures_iter(&message) {
            // Match errors (e.g. PCRE2 match/depth limit) skip the rest of this MESSAGE.
            let caps = match caps {
                Ok(caps) => caps,
                Err(e) => {
                    warn!(
                        "regexp match error: instance={} error={e}",
                        cfg.instance_name
                    );
                    break;
                }
            };
            let Some(m) = caps.name("ipv4") else {
                continue;
            };
            let Ok(s) = std::str::from_utf8(m.as_bytes()) else {
                continue;
            };
            let Ok(ip) = parse_ipv4(s) else {
                continue;
            };

            let count = counts.entry(ip).or_insert(0);
            *count = count.saturating_add(1);

            if banned_this_run.contains(&ip) {
                continue;
            }
            if *count < cfg.max_occurrence_count {
                continue;
            }

            if is_excluded_network(cfg, ip) {
                if exclude_logged.insert(ip) {
                    info!("{}", exclude_info_line(&cfg.instance_name, ip));
                }
                continue;
            }

            // Already banned in the ledger → skip (do not bump / refresh).
            if ledger.is_banned(ip, now)? {
                continue;
            }

            let mut violations_count = ledger.get_row(ip)?.map(|r| r.violations_count).unwrap_or(0);
            let duration = ban_duration_secs(
                cfg.ban_time_secs,
                cfg.ban_time_factor,
                violations_count,
                cfg.ban_time_max_secs,
            );
            violations_count = violations_count.saturating_add(1);
            let ban_clock = unix_secs_to_i64(
                now.saturating_add(duration),
                ledger.instance_name(),
                "ban_clock",
            );

            // ADR-0004: Ban Set first; on failure do not write ledger.
            ban_set.add_element(ip)?;
            ledger.upsert_ban(ip, violations_count, ban_clock)?;
            info!(
                "{}",
                ban_info_line(
                    &cfg.instance_name,
                    ip,
                    violations_count,
                    ban_clock,
                    duration,
                    date_format,
                )?
            );
            banned_this_run.insert(ip);
            banned += 1;
        }
    }

    Ok(banned)
}

#[cfg(test)]
mod tests;

/// Privileged integration tests for `--command sync` / `unban` (ADR-0008, ADR-0011).
///
/// Requires `cargo test --features integration`, `CAP_NET_ADMIN` (or root), and
/// a precreated `ip` set (`CRBAN_TEST_NFT_TABLE` / `CRBAN_TEST_NFT_SET`).
#[cfg(all(test, feature = "integration"))]
mod integration {
    use std::env;

    use super::BanSetBackend;
    use crate::config::{BanSetInstance, Config};
    use crate::ledger::BanLedger;
    use crate::nft::NftTables;
    use crate::{RunError, run_sync, run_unban};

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
        cfg: Config,
        sqlite_path: std::path::PathBuf,
        instance: &'static str,
        expired_ip: u32,
        banned_ip: u32,
        orphan_ip: u32,
        table: String,
        set: String,
    }

    impl Fixture {
        fn create(table: String, set: String) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let sqlite_path = dir.path().join("crban.db");
            let instance = "crban_sync_it";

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
            let cfg = Config::parse(&toml).unwrap();

            // TEST-NET-1 addresses reserved for documentation / tests.
            let expired_ip = 0xc000_021f; // 192.0.2.31
            let banned_ip = 0xc000_0220; // 192.0.2.32
            let orphan_ip = 0xc000_0221; // 192.0.2.33

            Self {
                _dir: dir,
                cfg,
                sqlite_path,
                instance,
                expired_ip,
                banned_ip,
                orphan_ip,
                table,
                set,
            }
        }

        fn cleanup_elements(&self) {
            let mut nft = NftTables::new(&self.table, &self.set).expect("construct");
            nft.resolve()
                .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");
            let _ = nft.delete_element(self.expired_ip);
            let _ = nft.delete_element(self.banned_ip);
            let _ = nft.delete_element(self.orphan_ip);
        }
    }

    #[test]
    fn sync_unbans_and_ensures_when_configured() {
        let Some((table, set)) = test_target() else {
            eprintln!(
                "skipping sync_unbans_and_ensures_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
            );
            return;
        };

        let fx = Fixture::create(table, set);
        fx.cleanup_elements();

        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        // Expired Active Ban (past expiry); currently banned far in the future.
        ledger.upsert_ban(fx.expired_ip, 2, 1_000_000_000).unwrap();
        ledger.upsert_ban(fx.banned_ip, 4, 1_800_000_000).unwrap();
        drop(ledger);

        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve().expect("resolve set");
        nft.add_element(fx.expired_ip)
            .expect("seed expired Element");
        nft.add_element(fx.orphan_ip).expect("seed orphan Element");
        // currently banned Element deliberately absent (drift / flushed set).
        drop(nft);

        let ban_cfg = BanSetInstance::from(&fx.cfg);
        let stats = run_sync(&ban_cfg).expect("sync");
        assert_eq!(stats.unbanned, 1, "{stats:?}");
        assert_eq!(stats.ensured, 1, "{stats:?}");

        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        let expired_row = ledger.get_row(fx.expired_ip).unwrap().unwrap();
        assert!(
            expired_row.ban_clock < 0,
            "expected Unban History, got {}",
            expired_row.ban_clock
        );
        assert_eq!(expired_row.violations_count, 2);

        let banned_row = ledger.get_row(fx.banned_ip).unwrap().unwrap();
        assert_eq!(banned_row.ban_clock, 1_800_000_000);
        assert_eq!(banned_row.violations_count, 4);

        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve().expect("resolve set");
        let elems = nft.list_elements().expect("list elements");
        assert!(
            !elems.contains(&fx.expired_ip),
            "expired must be removed: {elems:?}"
        );
        assert!(
            elems.contains(&fx.banned_ip),
            "currently banned must be ensured: {elems:?}"
        );
        assert!(
            elems.contains(&fx.orphan_ip),
            "orphan Element must remain: {elems:?}"
        );

        // Idempotent second Sync: no further Unbans; ensure still attempted once.
        let ban_cfg = BanSetInstance::from(&fx.cfg);
        let stats2 = run_sync(&ban_cfg).expect("sync again");
        assert_eq!(stats2.unbanned, 0, "{stats2:?}");
        assert_eq!(stats2.ensured, 1, "{stats2:?}");

        fx.cleanup_elements();
    }

    #[test]
    fn sync_fails_when_set_missing() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite_path = dir.path().join("crban.db");
        let instance = "crban_sync_missing_set";

        let ledger = BanLedger::open(&sqlite_path, instance).unwrap();
        ledger.upsert_ban(0xc000_0222, 1, 1_800_000_000).unwrap(); // 192.0.2.34
        drop(ledger);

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
        let cfg = Config::parse(&toml).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
        let err = run_sync(&ban_cfg).unwrap_err();
        assert!(matches!(err, RunError::Workflow(_)), "{err}");
    }

    /// Fixture for `--command unban` integration (distinct TEST-NET-1 hosts).
    struct UnbanFixture {
        _dir: tempfile::TempDir,
        cfg: Config,
        sqlite_path: std::path::PathBuf,
        instance: &'static str,
        /// 192.0.2.41 — used for Active Ban Unban.
        active_ip: u32,
        /// 192.0.2.42 — used for not-banned Unban.
        idle_ip: u32,
        table: String,
        set: String,
    }

    impl UnbanFixture {
        fn create(table: String, set: String) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let sqlite_path = dir.path().join("crban.db");
            let instance = "crban_unban_it";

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
            let cfg = Config::parse(&toml).unwrap();

            Self {
                _dir: dir,
                cfg,
                sqlite_path,
                instance,
                active_ip: 0xc000_0229, // 192.0.2.41
                idle_ip: 0xc000_022a,   // 192.0.2.42
                table,
                set,
            }
        }

        fn cleanup_elements(&self) {
            let mut nft = NftTables::new(&self.table, &self.set).expect("construct");
            nft.resolve()
                .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");
            let _ = nft.delete_element(self.active_ip);
            let _ = nft.delete_element(self.idle_ip);
        }
    }

    #[test]
    fn manual_unban_existing_ban_when_configured() {
        let Some((table, set)) = test_target() else {
            eprintln!(
                "skipping manual_unban_existing_ban_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
            );
            return;
        };

        let fx = UnbanFixture::create(table, set);
        fx.cleanup_elements();

        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        ledger.upsert_ban(fx.active_ip, 3, 1_800_000_000).unwrap();
        drop(ledger);

        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve().expect("resolve set");
        nft.add_element(fx.active_ip)
            .expect("seed Active Ban Element");
        drop(nft);

        let ban_cfg = BanSetInstance::from(&fx.cfg);
        run_unban(&ban_cfg, fx.active_ip).expect("unban existing");

        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        let row = ledger.get_row(fx.active_ip).unwrap().unwrap();
        assert!(
            row.ban_clock < 0,
            "expected Unban History, got {}",
            row.ban_clock
        );
        assert_eq!(row.violations_count, 3);

        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve().expect("resolve set");
        let elems = nft.list_elements().expect("list");
        assert!(
            !elems.contains(&fx.active_ip),
            "Element must be removed: {elems:?}"
        );

        fx.cleanup_elements();
    }

    #[test]
    fn manual_unban_nonexistent_ban_when_configured() {
        let Some((table, set)) = test_target() else {
            eprintln!(
                "skipping manual_unban_nonexistent_ban_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
            );
            return;
        };

        let fx = UnbanFixture::create(table, set);
        fx.cleanup_elements();

        // Bootstrap empty Ban Ledger; no row for idle_ip.
        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        assert!(ledger.get_row(fx.idle_ip).unwrap().is_none());
        drop(ledger);

        let ban_cfg = BanSetInstance::from(&fx.cfg);
        run_unban(&ban_cfg, fx.idle_ip).expect("unban not banned");

        let ledger = BanLedger::open(&fx.sqlite_path, fx.instance).unwrap();
        assert!(
            ledger.get_row(fx.idle_ip).unwrap().is_none(),
            "not-banned path must not invent a ledger row"
        );

        let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
        nft.resolve().expect("resolve set");
        let elems = nft.list_elements().expect("list");
        assert!(
            !elems.contains(&fx.idle_ip),
            "idle address must remain absent: {elems:?}"
        );

        fx.cleanup_elements();
    }

    /// Privileged integration tests for `exclude_networks` Ban gate (ADR-0012).
    mod exclude {
        use super::test_target;
        use crate::config::Config;
        use crate::ipv4::format_ipv4;
        use crate::ledger::BanLedger;
        use crate::nft::NftTables;
        use crate::workflow::{BanSetBackend, JournalBackend, JournalError, run_passes};

        /// 192.0.2.51 — covered by fixture `exclude_networks`.
        const EXCLUDED_IP: u32 = 0xc000_0233;
        /// 192.0.2.52 — outside fixture `exclude_networks`.
        const ALLOWED_IP: u32 = 0xc000_0234;
        const NOW: u64 = 1_000_000;

        struct StubJournal {
            messages: Vec<Vec<u8>>,
        }

        impl StubJournal {
            fn for_ip(ip: u32, count: usize) -> Self {
                let line = format!("from {}", format_ipv4(ip));
                Self {
                    messages: vec![line.into_bytes(); count],
                }
            }
        }

        impl JournalBackend for StubJournal {
            fn messages_in_window(
                &mut self,
                _unit: &str,
                _window_secs: u64,
                _now: u64,
            ) -> Result<Vec<Vec<u8>>, JournalError> {
                Ok(self.messages.clone())
            }
        }

        struct ExcludeFixture {
            _dir: tempfile::TempDir,
            cfg: Config,
            sqlite_path: std::path::PathBuf,
            table: String,
            set: String,
        }

        impl ExcludeFixture {
            fn create(table: String, set: String) -> Self {
                let dir = tempfile::tempdir().unwrap();
                let sqlite_path = dir.path().join("crban.db");
                let toml = format!(
                    r#"
instance_name = "crban_exclude_it"
firewall = "nft"
nft_table = "{table}"
nft_set = "{set}"
journal_unit = "systemd-journald.service"
journal_window_secs = 600
max_occurrence_count = 2
ban_time_secs = 3600
ban_time_factor = 1.0
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "{sqlite}"
exclude_networks = ["192.0.2.51/32"]
"#,
                    table = table,
                    set = set,
                    sqlite = sqlite_path.display()
                );
                let cfg = Config::parse(&toml).unwrap();
                Self {
                    _dir: dir,
                    cfg,
                    sqlite_path,
                    table,
                    set,
                }
            }

            fn cleanup_elements(&self) {
                let mut nft = NftTables::new(&self.table, &self.set).expect("construct");
                nft.resolve()
                    .expect("resolve precreated set (need CAP_NET_ADMIN and existing set)");
                let _ = nft.delete_element(EXCLUDED_IP);
                let _ = nft.delete_element(ALLOWED_IP);
            }
        }

        #[test]
        fn exclude_networks_skips_ban_when_configured() {
            let Some((table, set)) = test_target() else {
                eprintln!(
                    "skipping exclude_networks_skips_ban_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
                );
                return;
            };

            let fx = ExcludeFixture::create(table, set);
            fx.cleanup_elements();

            let ledger = BanLedger::open(&fx.sqlite_path, &fx.cfg.instance_name).unwrap();
            let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
            let mut journal = StubJournal::for_ip(EXCLUDED_IP, 2);

            let stats = run_passes(&fx.cfg, &ledger, &mut nft, &mut journal, NOW).expect("exec");
            assert_eq!(stats.banned, 0, "{stats:?}");

            assert!(
                ledger.get_row(EXCLUDED_IP).unwrap().is_none(),
                "excluded address must not get a ledger row"
            );
            assert!(
                !ledger.is_banned(EXCLUDED_IP, NOW).unwrap(),
                "excluded address must not be Active Banned"
            );

            nft.resolve().expect("resolve set");
            let elems = nft.list_elements().expect("list elements");
            assert!(
                !elems.contains(&EXCLUDED_IP),
                "excluded address must not be in Ban Set: {elems:?}"
            );

            fx.cleanup_elements();
        }

        #[test]
        fn exclude_networks_allows_ban_outside_list_when_configured() {
            let Some((table, set)) = test_target() else {
                eprintln!(
                    "skipping exclude_networks_allows_ban_outside_list_when_configured: set CRBAN_TEST_NFT_TABLE and CRBAN_TEST_NFT_SET"
                );
                return;
            };

            let fx = ExcludeFixture::create(table, set);
            fx.cleanup_elements();

            let ledger = BanLedger::open(&fx.sqlite_path, &fx.cfg.instance_name).unwrap();
            let mut nft = NftTables::new(&fx.table, &fx.set).expect("construct");
            let mut journal = StubJournal::for_ip(ALLOWED_IP, 2);

            let stats = run_passes(&fx.cfg, &ledger, &mut nft, &mut journal, NOW).expect("exec");
            assert_eq!(stats.banned, 1, "{stats:?}");

            let row = ledger.get_row(ALLOWED_IP).unwrap().unwrap();
            assert!(
                row.ban_clock > i64::try_from(NOW).unwrap(),
                "expected Active Ban, got ban_clock={}",
                row.ban_clock
            );
            assert!(ledger.is_banned(ALLOWED_IP, NOW).unwrap());

            nft.resolve().expect("resolve set");
            let elems = nft.list_elements().expect("list elements");
            assert!(
                elems.contains(&ALLOWED_IP),
                "allowed address must be in Ban Set: {elems:?}"
            );

            fx.cleanup_elements();
        }
    }
}
