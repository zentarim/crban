//! Unban-then-Ban / Sync workflows with mockable Ban Set and journal backends (SPEC §10).

use std::collections::{HashMap, HashSet};

use log::info;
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

/// Stderr `info` line when Ban is skipped for an Excluded Network.
fn exclude_info_line(instance: &str, ipv4: u32) -> String {
    format!("instance={instance} exclude ipv4={}", format_ipv4(ipv4))
}

fn is_excluded_network(cfg: &Config, addr: u32) -> bool {
    cfg.exclude_networks.iter().any(|cidr| cidr.contains(addr))
}

/// Ban Set backend used by the workflow (resolve, Ban add, Unban delete).
pub trait BanSetBackend {
    /// Ensure the Ban Set exists and is usable (ADR-0001: missing/invalid → error).
    fn resolve(&mut self) -> Result<(), BanSetError>;

    /// Add an IPv4 Element (idempotent: already present → Ok).
    fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError>;

    /// Delete an IPv4 Element (idempotent: already absent → Ok).
    fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError>;

    /// List IPv4 Elements currently in the resolved Ban Set.
    fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError>;
}

/// Journal backend: MESSAGE strings in the Journal Window for one unit.
pub trait JournalBackend {
    fn messages_in_window(
        &mut self,
        unit: &str,
        window_secs: u64,
        now: u64,
    ) -> Result<Vec<String>, JournalError>;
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
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkflowStats {
    pub unbanned: u64,
    pub banned: u64,
}

/// Summary counters for one Sync run (ADR-0008).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncStats {
    pub unbanned: u64,
    /// Currently banned rows for which `add_element` was attempted (incl. already present).
    pub ensured: u64,
}

/// Run Unban pass then Ban pass for one Instance (SPEC §10.2–§10.3).
///
/// Callers must already hold the Instance lock and have opened the Ban Ledger.
/// `now` is Unix seconds at run start and is used consistently for the run.
pub fn run_passes(
    cfg: &Config,
    ledger: &BanLedger,
    ban_set: &mut impl BanSetBackend,
    journal: &mut impl JournalBackend,
    now: u64,
) -> Result<WorkflowStats, WorkflowError> {
    ban_set.resolve()?;
    let date_format = date_format_from_env()?;

    let unbanned = unban_pass(ledger, ban_set, now, &date_format)?;
    let messages = journal.messages_in_window(&cfg.journal_unit, cfg.journal_window_secs, now)?;
    let banned = ban_pass(cfg, ledger, ban_set, messages, now, &date_format)?;
    Ok(WorkflowStats { unbanned, banned })
}

/// Manual Unban for one IPv4 (`--command unban`).
///
/// Callers must already hold the Instance lock, have opened the Ban Ledger, and
/// resolved the Ban Set. `now` is Unix seconds at run start.
pub fn run_manual_unban(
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
pub fn run_sync_passes(
    _cfg: &BanSetInstance,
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
    messages: Vec<String>,
    now: u64,
    date_format: &str,
) -> Result<u64, WorkflowError> {
    let mut counts: HashMap<u32, u64> = HashMap::new();
    let mut banned_this_run: HashSet<u32> = HashSet::new();
    let mut exclude_logged: HashSet<u32> = HashSet::new();
    let mut banned = 0u64;

    for message in messages {
        for caps in cfg.regexp.captures_iter(&message) {
            let Some(m) = caps.name("ipv4") else {
                continue;
            };
            let Ok(ip) = parse_ipv4(m.as_str()) else {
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
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::ipv4::format_ipv4;

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum BanSetOp {
        Resolve,
        Add(u32),
        Delete(u32),
    }

    struct MockBanSet {
        resolve_ok: bool,
        elements: HashSet<u32>,
        fail_add: Option<u32>,
        fail_delete: Option<u32>,
        ops: Vec<BanSetOp>,
    }

    impl MockBanSet {
        fn new() -> Self {
            Self {
                resolve_ok: true,
                elements: HashSet::new(),
                fail_add: None,
                fail_delete: None,
                ops: Vec::new(),
            }
        }
    }

    impl BanSetBackend for MockBanSet {
        fn resolve(&mut self) -> Result<(), BanSetError> {
            self.ops.push(BanSetOp::Resolve);
            if self.resolve_ok {
                Ok(())
            } else {
                Err(BanSetError("set missing".into()))
            }
        }

        fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
            self.ops.push(BanSetOp::Add(ipv4));
            if self.fail_add == Some(ipv4) {
                return Err(BanSetError(format!("add failed for {ipv4}")));
            }
            self.elements.insert(ipv4);
            Ok(())
        }

        fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
            self.ops.push(BanSetOp::Delete(ipv4));
            if self.fail_delete == Some(ipv4) {
                return Err(BanSetError(format!("delete failed for {ipv4}")));
            }
            self.elements.remove(&ipv4);
            Ok(())
        }

        fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError> {
            Ok(self.elements.clone())
        }
    }

    struct MockJournal {
        messages: Vec<String>,
        fail: bool,
        calls: u32,
    }

    impl MockJournal {
        fn new(messages: Vec<String>) -> Self {
            Self {
                messages,
                fail: false,
                calls: 0,
            }
        }
    }

    impl JournalBackend for MockJournal {
        fn messages_in_window(
            &mut self,
            _unit: &str,
            _window_secs: u64,
            _now: u64,
        ) -> Result<Vec<String>, JournalError> {
            self.calls += 1;
            if self.fail {
                return Err(JournalError("journal unavailable".into()));
            }
            Ok(self.messages.clone())
        }
    }

    fn fixture(dir: &tempfile::TempDir, max_occurrence_count: u64) -> (Config, BanLedger) {
        fixture_with_exclude(dir, max_occurrence_count, &[])
    }

    fn fixture_with_exclude(
        dir: &tempfile::TempDir,
        max_occurrence_count: u64,
        exclude_networks: &[&str],
    ) -> (Config, BanLedger) {
        let sqlite = dir.path().join("crban.db");
        let exclude_toml = if exclude_networks.is_empty() {
            String::new()
        } else {
            let entries = exclude_networks
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!("exclude_networks = [{entries}]\n")
        };
        let toml = format!(
            r#"
instance_name = "ssh"
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = {max_occurrence_count}
ban_time_secs = 3600
ban_time_factor = 2.0
ban_time_max_secs = 86400
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "{}"
{exclude_toml}"#,
            sqlite.display()
        );
        let cfg = Config::parse(&toml).unwrap();
        let ledger = BanLedger::open(&sqlite, &cfg.instance_name).unwrap();
        (cfg, ledger)
    }

    fn ip(dotted: &str) -> u32 {
        parse_ipv4(dotted).unwrap()
    }

    fn ban_inst(cfg: &Config) -> BanSetInstance {
        BanSetInstance::from(cfg)
    }

    #[test]
    fn missing_set_fails_before_unban_or_journal() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let ip1 = ip("192.0.2.1");
        ledger.upsert_ban(ip1, 1, 50).unwrap(); // would be expired at now=100

        let mut ban_set = MockBanSet::new();
        ban_set.resolve_ok = false;
        let mut journal = MockJournal::new(vec!["from 192.0.2.9".into()]);

        let err = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert_eq!(ban_set.ops, vec![BanSetOp::Resolve]);
        assert_eq!(journal.calls, 0);
        // Ledger unchanged (still expired / banned clock set).
        assert_eq!(ledger.get_row(ip1).unwrap().unwrap().ban_clock, 50);
    }

    #[test]
    fn unban_runs_before_ban_and_records_history() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let expired = ip("198.51.100.1");
        let to_ban = ip("203.0.113.1");
        ledger.upsert_ban(expired, 3, 90).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(expired);
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(to_ban)),
            format!("from {}", format_ipv4(to_ban)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.unbanned, 1);
        assert_eq!(stats.banned, 1);
        assert_eq!(ledger.get_row(expired).unwrap().unwrap().ban_clock, -100);
        assert_eq!(
            ledger.get_row(expired).unwrap().unwrap().violations_count,
            3
        );
        assert!(ledger.is_banned(to_ban, 100).unwrap());
        assert!(ban_set.elements.contains(&to_ban));
        assert!(!ban_set.elements.contains(&expired));
        assert_eq!(ban_set.ops[0], BanSetOp::Resolve);
        assert_eq!(ban_set.ops[1], BanSetOp::Delete(expired));
        assert!(ban_set.ops.iter().any(|op| op == &BanSetOp::Add(to_ban)));
        let delete_pos = ban_set
            .ops
            .iter()
            .position(|op| op == &BanSetOp::Delete(expired))
            .unwrap();
        let add_pos = ban_set
            .ops
            .iter()
            .position(|op| op == &BanSetOp::Add(to_ban))
            .unwrap();
        assert!(delete_pos < add_pos);
    }

    #[test]
    fn unban_ban_set_failure_leaves_ledger_ban_clock() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 5);
        let expired = ip("192.0.2.10");
        ledger.upsert_ban(expired, 2, 80).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.fail_delete = Some(expired);
        let mut journal = MockJournal::new(vec![]);

        let err = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert_eq!(ledger.get_row(expired).unwrap().unwrap().ban_clock, 80);
        assert_eq!(journal.calls, 0);
    }

    #[test]
    fn ban_ban_set_failure_does_not_write_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.20");
        let mut ban_set = MockBanSet::new();
        ban_set.fail_add = Some(target);
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let err = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert!(ledger.get_row(target).unwrap().is_none());
        assert!(!ban_set.elements.contains(&target));
    }

    #[test]
    fn already_banned_skips_without_bumping_violations() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.30");
        ledger.upsert_ban(target, 4, 5_000).unwrap(); // still banned at now=1000
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(target);
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
        assert_eq!(stats.banned, 0);
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.violations_count, 4);
        assert_eq!(row.ban_clock, 5_000);
        assert!(!ban_set.ops.iter().any(|op| matches!(op, BanSetOp::Add(_))));
    }

    #[test]
    fn ban_info_line_includes_instance_ip_and_clock() {
        let line = ban_info_line("ssh", ip("192.0.2.77"), 3, 1_000 + 7_200, 7_200, "%s").unwrap();
        assert_eq!(
            line,
            "instance=ssh ban ipv4=192.0.2.77 violations_count=3 ban_clock=8200 duration_secs=7200"
        );
    }

    #[test]
    fn ban_info_line_honors_date_format() {
        let ts = 1_000_000_000_i64;
        let fmt = "%Y-%m-%dT%H:%M:%S";
        let clock = format_time(ts, fmt).unwrap();
        let line = ban_info_line("ssh", ip("192.0.2.77"), 1, ts, 3600, fmt).unwrap();
        assert_eq!(
            line,
            format!(
                "instance=ssh ban ipv4=192.0.2.77 violations_count=1 ban_clock={clock} duration_secs=3600"
            )
        );
    }

    #[test]
    fn unban_info_line_includes_instance_ip_and_unbanned_at() {
        let line = unban_info_line("ssh", ip("198.51.100.1"), 100, "%s").unwrap();
        assert_eq!(line, "instance=ssh unban ipv4=198.51.100.1 unbanned_at=100");
    }

    #[test]
    fn unban_info_line_honors_date_format() {
        let ts = 1_000_000_000_i64;
        let fmt = "%Y-%m-%dT%H:%M:%S";
        let when = format_time(ts, fmt).unwrap();
        let line = unban_info_line("ssh", ip("198.51.100.1"), ts as u64, fmt).unwrap();
        assert_eq!(
            line,
            format!("instance=ssh unban ipv4=198.51.100.1 unbanned_at={when}")
        );
    }

    #[test]
    fn banned_this_run_bans_at_most_once() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.40");
        let mut ban_set = MockBanSet::new();
        // Five occurrences → would exceed threshold repeatedly without banned_this_run.
        let mut journal = MockJournal::new(
            (0..5)
                .map(|_| format!("from {}", format_ipv4(target)))
                .collect(),
        );

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
        assert_eq!(stats.banned, 1);
        assert_eq!(
            ban_set
                .ops
                .iter()
                .filter(|op| matches!(op, BanSetOp::Add(_)))
                .count(),
            1
        );
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.violations_count, 1);
        // ban_time_secs * 2^0 = 3600
        assert_eq!(row.ban_clock, 1_000 + 3_600);
    }

    #[test]
    fn invalid_ipv4_capture_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        // Custom regexp that can capture garbage as "ipv4".
        let sqlite = dir.path().join("crban.db");
        let cfg = Config::parse(&format!(
            r#"
instance_name = "ssh"
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 1
ban_time_secs = 60
ban_time_factor = 1.0
regexp = 'from (?<ipv4>\S+)'
sqlite_path = "{}"
"#,
            sqlite.display()
        ))
        .unwrap();
        let ledger = BanLedger::open(&sqlite, &cfg.instance_name).unwrap();
        let mut ban_set = MockBanSet::new();
        let mut journal = MockJournal::new(vec![
            "from not-an-ip".into(),
            "from 999.0.0.1".into(),
            format!("from {}", format_ipv4(ip("192.0.2.50"))),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.banned, 1);
        assert!(ledger.get_row(ip("192.0.2.50")).unwrap().is_some());
        assert_eq!(ban_set.elements.len(), 1);
    }

    #[test]
    fn one_message_can_yield_multiple_occurrences() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let a = ip("192.0.2.60");
        let b = ip("192.0.2.61");
        let mut ban_set = MockBanSet::new();
        let mut journal = MockJournal::new(vec![format!(
            "from {} and from {}",
            format_ipv4(a),
            format_ipv4(b)
        )]);
        // Only one occurrence each → neither banned yet.
        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.banned, 0);

        // Second message pushes both over threshold.
        let mut journal = MockJournal::new(vec![
            format!("from {} and from {}", format_ipv4(a), format_ipv4(b)),
            format!("from {} and from {}", format_ipv4(a), format_ipv4(b)),
        ]);
        let mut ban_set = MockBanSet::new();
        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.banned, 2);
    }

    #[test]
    fn unban_idempotent_when_element_already_absent() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 5);
        let expired = ip("192.0.2.70");
        ledger.upsert_ban(expired, 1, 50).unwrap();
        let mut ban_set = MockBanSet::new(); // element not in set
        let mut journal = MockJournal::new(vec![]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.unbanned, 1);
        assert_eq!(ledger.get_row(expired).unwrap().unwrap().ban_clock, -100);
        assert_eq!(
            ban_set.ops,
            vec![BanSetOp::Resolve, BanSetOp::Delete(expired)]
        );
    }

    #[test]
    fn journal_failure_propagates() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let mut ban_set = MockBanSet::new();
        let mut journal = MockJournal::new(vec![]);
        journal.fail = true;
        let err = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::Journal(_)));
    }

    #[test]
    fn expired_then_reban_same_address_in_one_run() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.80");
        ledger.upsert_ban(target, 2, 50).unwrap(); // expired at now=100
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(target);
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
        assert_eq!(stats.unbanned, 1);
        assert_eq!(stats.banned, 1);
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.violations_count, 3);
        assert!(row.ban_clock > 100);
        assert!(ban_set.elements.contains(&target));
    }

    #[test]
    fn fixture_sqlite_path_is_under_temp() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = fixture(&dir, 1);
        assert!(cfg.sqlite_path.starts_with(dir.path()));
        let _: PathBuf = cfg.sqlite_path.clone();
    }

    #[test]
    fn sync_unbans_expired_then_ensures_currently_banned() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let expired = ip("198.51.100.1");
        let still = ip("203.0.113.1");
        let orphan = ip("192.0.2.99");
        ledger.upsert_ban(expired, 2, 90).unwrap();
        ledger.upsert_ban(still, 3, 500).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(expired);
        ban_set.elements.insert(orphan); // Ban-Set-only; Sync must leave alone

        let stats = run_sync_passes(&ban_inst(&cfg), &ledger, &mut ban_set, 100).unwrap();
        assert_eq!(stats.unbanned, 1);
        assert_eq!(stats.ensured, 1);
        assert_eq!(ledger.get_row(expired).unwrap().unwrap().ban_clock, -100);
        let still_row = ledger.get_row(still).unwrap().unwrap();
        assert_eq!(still_row.ban_clock, 500);
        assert_eq!(still_row.violations_count, 3);
        assert!(!ban_set.elements.contains(&expired));
        assert!(ban_set.elements.contains(&still));
        assert!(ban_set.elements.contains(&orphan));
        assert_eq!(ban_set.ops[0], BanSetOp::Resolve);
        assert_eq!(ban_set.ops[1], BanSetOp::Delete(expired));
        assert_eq!(ban_set.ops[2], BanSetOp::Add(still));
    }

    #[test]
    fn sync_ensure_counts_already_present_elements() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let still = ip("203.0.113.2");
        ledger.upsert_ban(still, 1, 200).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(still);

        let stats = run_sync_passes(&ban_inst(&cfg), &ledger, &mut ban_set, 100).unwrap();
        assert_eq!(stats.unbanned, 0);
        assert_eq!(stats.ensured, 1);
        assert_eq!(ban_set.ops, vec![BanSetOp::Resolve, BanSetOp::Add(still)]);
        assert_eq!(ledger.get_row(still).unwrap().unwrap().ban_clock, 200);
    }

    #[test]
    fn sync_ensure_ban_set_failure_is_fail_fast() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let a = ip("192.0.2.1");
        let b = ip("192.0.2.2");
        ledger.upsert_ban(a, 1, 200).unwrap();
        ledger.upsert_ban(b, 1, 300).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.fail_add = Some(a);

        let err = run_sync_passes(&ban_inst(&cfg), &ledger, &mut ban_set, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert!(!ban_set.elements.contains(&a));
        assert!(!ban_set.elements.contains(&b));
        assert!(!ban_set.ops.iter().any(|op| op == &BanSetOp::Add(b)));
    }

    #[test]
    fn sync_missing_set_fails_before_unban_or_ensure() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let still = ip("192.0.2.1");
        ledger.upsert_ban(still, 1, 50).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.resolve_ok = false;

        let err = run_sync_passes(&ban_inst(&cfg), &ledger, &mut ban_set, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert_eq!(ban_set.ops, vec![BanSetOp::Resolve]);
        assert_eq!(ledger.get_row(still).unwrap().unwrap().ban_clock, 50);
    }

    #[test]
    fn manual_unban_active_ban_deletes_and_records_history() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.100");
        ledger.upsert_ban(target, 4, 5_000).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(target);

        run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, target, 1_000).unwrap();

        assert_eq!(ban_set.ops, vec![BanSetOp::Delete(target)]);
        assert!(!ban_set.elements.contains(&target));
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.ban_clock, -1_000);
        assert_eq!(row.violations_count, 4);
    }

    #[test]
    fn manual_unban_not_banned_missing_row_leaves_ledger_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.101");
        let mut ban_set = MockBanSet::new();

        run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, target, 100).unwrap();

        assert_eq!(ban_set.ops, vec![BanSetOp::Delete(target)]);
        assert!(ledger.get_row(target).unwrap().is_none());
    }

    #[test]
    fn manual_unban_not_banned_unban_history_leaves_ledger_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.102");
        ledger.upsert_ban(target, 2, 50).unwrap();
        ledger.record_unban(target, 100).unwrap();
        let mut ban_set = MockBanSet::new();

        run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, target, 200).unwrap();

        assert_eq!(ban_set.ops, vec![BanSetOp::Delete(target)]);
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.ban_clock, -100);
        assert_eq!(row.violations_count, 2);
    }

    #[test]
    fn manual_unban_orphan_element_deletes_without_ledger_write() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let orphan = ip("192.0.2.103");
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(orphan);

        run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, orphan, 100).unwrap();

        assert_eq!(ban_set.ops, vec![BanSetOp::Delete(orphan)]);
        assert!(!ban_set.elements.contains(&orphan));
        assert!(ledger.get_row(orphan).unwrap().is_none());
    }

    #[test]
    fn manual_unban_ban_set_delete_failure_leaves_ledger_ban_clock() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture(&dir, 2);
        let target = ip("192.0.2.104");
        ledger.upsert_ban(target, 3, 500).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(target);
        ban_set.fail_delete = Some(target);

        let err =
            run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, target, 100).unwrap_err();
        assert!(matches!(err, WorkflowError::BanSet(_)));
        assert_eq!(ledger.get_row(target).unwrap().unwrap().ban_clock, 500);
        assert_eq!(ledger.get_row(target).unwrap().unwrap().violations_count, 3);
    }

    #[test]
    fn unban_not_banned_info_line_includes_instance_and_ipv4() {
        let line = unban_not_banned_info_line("ssh", ip("192.0.2.105"));
        assert_eq!(line, "instance=ssh unban ipv4=192.0.2.105 not_banned");
    }

    #[test]
    fn exclude_info_line_includes_instance_and_ipv4() {
        let line = exclude_info_line("ssh", ip("192.0.2.50"));
        assert_eq!(line, "instance=ssh exclude ipv4=192.0.2.50");
    }

    #[test]
    fn excluded_ip_at_threshold_is_never_banned() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture_with_exclude(&dir, 2, &["192.0.2.0/24"]);
        let target = ip("192.0.2.50");
        let mut ban_set = MockBanSet::new();
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
        assert_eq!(stats.banned, 0);
        assert!(ledger.get_row(target).unwrap().is_none());
        assert!(!ban_set.elements.contains(&target));
        assert!(!ban_set.ops.iter().any(|op| matches!(op, BanSetOp::Add(_))));
    }

    #[test]
    fn non_excluded_ip_still_banned_when_exclude_list_present() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture_with_exclude(&dir, 2, &["192.0.2.0/24"]);
        let target = ip("203.0.113.1");
        let mut ban_set = MockBanSet::new();
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
        assert_eq!(stats.banned, 1);
        assert!(ledger.is_banned(target, 1_000).unwrap());
        assert!(ban_set.elements.contains(&target));
        assert!(ban_set.ops.iter().any(|op| op == &BanSetOp::Add(target)));
    }

    #[test]
    fn already_banned_and_excluded_skips_without_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, ledger) = fixture_with_exclude(&dir, 2, &["192.0.2.0/24"]);
        let target = ip("192.0.2.30");
        ledger.upsert_ban(target, 4, 5_000).unwrap();
        let mut ban_set = MockBanSet::new();
        ban_set.elements.insert(target);
        let mut journal = MockJournal::new(vec![
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
            format!("from {}", format_ipv4(target)),
        ]);

        let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
        assert_eq!(stats.banned, 0);
        let row = ledger.get_row(target).unwrap().unwrap();
        assert_eq!(row.violations_count, 4);
        assert_eq!(row.ban_clock, 5_000);
        assert!(!ban_set.ops.iter().any(|op| matches!(op, BanSetOp::Add(_))));
    }
}

/// Privileged integration tests for `--command sync` / `unban` (ADR-0008, ADR-0011).
///
/// Requires `cargo test --features integration`, `CAP_NET_ADMIN` (or root), and
/// a precreated `ip` set (`CRBAN_TEST_NFT_TABLE` / `CRBAN_TEST_NFT_SET`).
#[cfg(all(test, feature = "integration"))]
mod integration {
    use std::env;
    use std::fs;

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
        config_path: std::path::PathBuf,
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
            let config_path = dir.path().join("instance.toml");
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
            fs::write(&config_path, toml).unwrap();

            // TEST-NET-1 addresses reserved for documentation / tests.
            let expired_ip = 0xc000_021f; // 192.0.2.31
            let banned_ip = 0xc000_0220; // 192.0.2.32
            let orphan_ip = 0xc000_0221; // 192.0.2.33

            Self {
                _dir: dir,
                config_path,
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

        let cfg = Config::load(&fx.config_path).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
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
        let cfg = Config::load(&fx.config_path).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
        let stats2 = run_sync(&ban_cfg).expect("sync again");
        assert_eq!(stats2.unbanned, 0, "{stats2:?}");
        assert_eq!(stats2.ensured, 1, "{stats2:?}");

        fx.cleanup_elements();
    }

    #[test]
    fn sync_fails_when_set_missing() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite_path = dir.path().join("crban.db");
        let config_path = dir.path().join("instance.toml");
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
        fs::write(&config_path, toml).unwrap();

        let cfg = Config::load(&config_path).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
        let err = run_sync(&ban_cfg).unwrap_err();
        assert!(matches!(err, RunError::Workflow(_)), "{err}");
    }

    /// Fixture for `--command unban` integration (distinct TEST-NET-1 hosts).
    struct UnbanFixture {
        _dir: tempfile::TempDir,
        config_path: std::path::PathBuf,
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
            let config_path = dir.path().join("instance.toml");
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
            fs::write(&config_path, toml).unwrap();

            Self {
                _dir: dir,
                config_path,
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

        let cfg = Config::load(&fx.config_path).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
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

        let cfg = Config::load(&fx.config_path).unwrap();
        let ban_cfg = BanSetInstance::from(&cfg);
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
            messages: Vec<String>,
        }

        impl StubJournal {
            fn for_ip(ip: u32, count: usize) -> Self {
                let line = format!("from {}", format_ipv4(ip));
                Self {
                    messages: vec![line; count],
                }
            }
        }

        impl JournalBackend for StubJournal {
            fn messages_in_window(
                &mut self,
                _unit: &str,
                _window_secs: u64,
                _now: u64,
            ) -> Result<Vec<String>, JournalError> {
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
