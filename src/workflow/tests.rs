use super::*;
use std::path::{Path, PathBuf};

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
    messages: Vec<Vec<u8>>,
    fail: bool,
    calls: u32,
}

impl MockJournal {
    fn new(messages: Vec<String>) -> Self {
        Self::from_bytes(messages.into_iter().map(String::into_bytes).collect())
    }

    fn from_bytes(messages: Vec<Vec<u8>>) -> Self {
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
    ) -> Result<Vec<Vec<u8>>, JournalError> {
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
ban_time_factor = 2.5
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
    // ban_time_secs * 2.5^0 = 3600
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

fn fixture_with_regexp(dir: &tempfile::TempDir, regexp: &str) -> (Config, BanLedger) {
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
regexp = '{regexp}'
sqlite_path = "{}"
"#,
        sqlite.display()
    ))
    .unwrap();
    let ledger = BanLedger::open(&sqlite, &cfg.instance_name).unwrap();
    (cfg, ledger)
}

#[test]
fn pcre2_lookahead_excludes_user() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture_with_regexp(
        &dir,
        r"Failed password for (?:invalid user )?(?!user_name)\w+ from (?<ipv4>\d+\.\d+\.\d+\.\d+) port \d+",
    );
    let mut ban_set = MockBanSet::new();
    let mut journal = MockJournal::new(vec![
        "Failed password for user_name from 192.0.2.80 port 22 ssh2".into(),
        "Failed password for invalid user user_namex from 192.0.2.81 port 22 ssh2".into(),
        "Failed password for root from 192.0.2.82 port 22 ssh2".into(),
        "Failed password for invalid user sha from 192.0.2.83 port 22 ssh2".into(),
    ]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!(stats.banned, 2);
    assert!(ledger.get_row(ip("192.0.2.80")).unwrap().is_none());
    assert!(ledger.get_row(ip("192.0.2.81")).unwrap().is_none());
    assert!(ledger.get_row(ip("192.0.2.82")).unwrap().is_some());
    assert!(ledger.get_row(ip("192.0.2.83")).unwrap().is_some());
}

#[test]
fn match_error_skips_message_without_failing_run() {
    let dir = tempfile::tempdir().unwrap();
    // Catastrophic backtracking on the first MESSAGE hits the PCRE2 match limit.
    let (cfg, ledger) = fixture_with_regexp(&dir, r"^(a+)+$|from (?<ipv4>\S+)");
    let mut ban_set = MockBanSet::new();
    let pathological = format!("{}b", "a".repeat(40));
    assert!(cfg.regexp.captures(pathological.as_bytes()).is_err());
    let mut journal = MockJournal::new(vec![pathological, "from 192.0.2.90".into()]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!(stats.banned, 1);
    assert!(ledger.get_row(ip("192.0.2.90")).unwrap().is_some());
}

#[test]
fn invalid_utf8_message_still_matches() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture_with_regexp(&dir, r"user .+ from (?<ipv4>\S+)");
    let mut ban_set = MockBanSet::new();
    let mut journal = MockJournal::from_bytes(vec![b"user \xff\xfeadm from 192.0.2.96".to_vec()]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!(stats.banned, 1);
    assert!(ledger.get_row(ip("192.0.2.96")).unwrap().is_some());
}

#[test]
fn utf_opt_in_skips_invalid_utf8_message() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture_with_regexp(&dir, r"(*UTF)from (?<ipv4>\S+)");
    let mut ban_set = MockBanSet::new();
    let mut journal = MockJournal::from_bytes(vec![
        b"\xff from 192.0.2.97".to_vec(),
        b"from 192.0.2.98".to_vec(),
    ]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!(stats.banned, 1);
    assert!(ledger.get_row(ip("192.0.2.97")).unwrap().is_none());
}

#[test]
fn non_ascii_literal_matches_in_byte_mode() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture_with_regexp(&dir, r"пользователь ё с (?<ipv4>\S+)");
    let mut ban_set = MockBanSet::new();
    let mut journal = MockJournal::new(vec!["пользователь ё с 192.0.2.95".into()]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!(stats.banned, 1);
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
    let (_, ledger) = fixture(&dir, 2);
    let expired = ip("198.51.100.1");
    let still = ip("203.0.113.1");
    let orphan = ip("192.0.2.99");
    ledger.upsert_ban(expired, 2, 90).unwrap();
    ledger.upsert_ban(still, 3, 500).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.elements.insert(expired);
    ban_set.elements.insert(orphan); // Ban-Set-only; Sync must leave alone

    let stats = run_sync_passes(&ledger, &mut ban_set, 100).unwrap();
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
    let (_, ledger) = fixture(&dir, 2);
    let still = ip("203.0.113.2");
    ledger.upsert_ban(still, 1, 200).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.elements.insert(still);

    let stats = run_sync_passes(&ledger, &mut ban_set, 100).unwrap();
    assert_eq!(stats.unbanned, 0);
    assert_eq!(stats.ensured, 1);
    assert_eq!(ban_set.ops, vec![BanSetOp::Resolve, BanSetOp::Add(still)]);
    assert_eq!(ledger.get_row(still).unwrap().unwrap().ban_clock, 200);
}

#[test]
fn sync_ensure_ban_set_failure_is_fail_fast() {
    let dir = tempfile::tempdir().unwrap();
    let (_, ledger) = fixture(&dir, 2);
    let a = ip("192.0.2.1");
    let b = ip("192.0.2.2");
    ledger.upsert_ban(a, 1, 200).unwrap();
    ledger.upsert_ban(b, 1, 300).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.fail_add = Some(a);

    let err = run_sync_passes(&ledger, &mut ban_set, 100).unwrap_err();
    assert!(matches!(err, WorkflowError::BanSet(_)));
    assert!(!ban_set.elements.contains(&a));
    assert!(!ban_set.elements.contains(&b));
    assert!(!ban_set.ops.iter().any(|op| op == &BanSetOp::Add(b)));
}

#[test]
fn sync_missing_set_fails_before_unban_or_ensure() {
    let dir = tempfile::tempdir().unwrap();
    let (_, ledger) = fixture(&dir, 2);
    let still = ip("192.0.2.1");
    ledger.upsert_ban(still, 1, 50).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.resolve_ok = false;

    let err = run_sync_passes(&ledger, &mut ban_set, 100).unwrap_err();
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

    let err = run_manual_unban(&ban_inst(&cfg), &ledger, &mut ban_set, target, 100).unwrap_err();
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

#[test]
fn exec_restores_missing_element_without_touching_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture(&dir, 2);
    let still = ip("203.0.113.5");
    ledger.upsert_ban(still, 3, 5_000).unwrap();
    let mut ban_set = MockBanSet::new(); // emptied, e.g. by a reboot
    let mut journal = MockJournal::new(vec![]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
    assert_eq!(stats.restored, 1);
    assert_eq!(stats.banned, 0);
    assert!(ban_set.elements.contains(&still));
    let row = ledger.get_row(still).unwrap().unwrap();
    assert_eq!((row.violations_count, row.ban_clock), (3, 5_000));
    assert_eq!(journal.calls, 1);
}

#[test]
fn restore_adds_only_missing_and_leaves_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture(&dir, 2);
    let present = ip("203.0.113.6");
    let missing = ip("203.0.113.7");
    let orphan = ip("192.0.2.99");
    ledger.upsert_ban(present, 1, 5_000).unwrap();
    ledger.upsert_ban(missing, 1, 5_000).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.elements.insert(present);
    ban_set.elements.insert(orphan);
    let mut journal = MockJournal::new(vec![]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap();
    assert_eq!(stats.restored, 1);
    assert_eq!(ban_set.ops, vec![BanSetOp::Resolve, BanSetOp::Add(missing)]);
    assert!(ban_set.elements.contains(&orphan));
}

#[test]
fn restore_skips_expired_rows_and_runs_before_unban() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture(&dir, 2);
    let expired = ip("198.51.100.8");
    let still = ip("203.0.113.8");
    ledger.upsert_ban(expired, 2, 90).unwrap();
    ledger.upsert_ban(still, 2, 500).unwrap();
    let mut ban_set = MockBanSet::new();
    let mut journal = MockJournal::new(vec![]);

    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 100).unwrap();
    assert_eq!((stats.restored, stats.unbanned), (1, 1));
    assert_eq!(
        ban_set.ops,
        vec![
            BanSetOp::Resolve,
            BanSetOp::Add(still),
            BanSetOp::Delete(expired)
        ]
    );
    assert!(!ban_set.elements.contains(&expired));
}

#[test]
fn restore_ban_set_failure_is_fail_fast() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, ledger) = fixture(&dir, 2);
    let still = ip("203.0.113.9");
    let expired = ip("198.51.100.9");
    ledger.upsert_ban(still, 1, 5_000).unwrap();
    ledger.upsert_ban(expired, 1, 90).unwrap();
    let mut ban_set = MockBanSet::new();
    ban_set.fail_add = Some(still);
    let mut journal = MockJournal::new(vec![]);

    let err = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, 1_000).unwrap_err();
    assert!(matches!(err, WorkflowError::BanSet(_)));
    assert_eq!(journal.calls, 0);
    assert_eq!(ledger.get_row(expired).unwrap().unwrap().ban_clock, 90);
}

#[test]
fn restore_info_line_includes_instance_and_ipv4() {
    assert_eq!(
        restore_info_line("ssh", ip("192.0.2.5")),
        "instance=ssh restore ipv4=192.0.2.5"
    );
}

// Kernel `perf_event_attr` flag word on little-endian: bit 0 disabled,
// bit 5 exclude_kernel, bit 6 exclude_hv. Size is PERF_ATTR_SIZE_VER0.
const PERF_ATTR_SIZE_VER0: u32 = 64;
const PERF_FLAG_DISABLED: u64 = 1 << 0;
const PERF_FLAG_EXCLUDE_KERNEL: u64 = 1 << 5;
const PERF_FLAG_EXCLUDE_HV: u64 = 1 << 6;
const PERF_IOC_ENABLE: libc::Ioctl = libc::_IO(b'$' as u32, 0);
const PERF_IOC_DISABLE: libc::Ioctl = libc::_IO(b'$' as u32, 1);
const PERF_IOC_RESET: libc::Ioctl = libc::_IO(b'$' as u32, 3);

#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup: u32,
    bp_type: u32,
    bp_addr: u64,
}

const _: () = assert!(std::mem::size_of::<PerfEventAttr>() == PERF_ATTR_SIZE_VER0 as usize);

struct UserCycleCounter {
    fd: libc::c_int,
}

impl UserCycleCounter {
    fn open() -> Self {
        let mut attr = PerfEventAttr {
            type_: 0, // PERF_TYPE_HARDWARE
            size: PERF_ATTR_SIZE_VER0,
            config: 0, // PERF_COUNT_HW_CPU_CYCLES
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: PERF_FLAG_DISABLED | PERF_FLAG_EXCLUDE_KERNEL | PERF_FLAG_EXCLUDE_HV,
            wakeup: 0,
            bp_type: 0,
            bp_addr: 0,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &mut attr as *mut PerfEventAttr,
                0 as libc::pid_t,
                -1 as libc::c_int,
                -1 as libc::c_int,
                0 as libc::c_ulong,
            )
        };
        if rc < 0 {
            panic!("perf_event_open: {}", std::io::Error::last_os_error());
        }
        let fd = libc::c_int::try_from(rc).expect("perf fd fits in c_int");
        Self { fd }
    }

    /// Reset and enable around `f` only. The caller builds the ledger outside.
    fn time<R>(&self, f: impl FnOnce() -> R) -> (u64, R) {
        self.ioctl(PERF_IOC_RESET);
        self.ioctl(PERF_IOC_ENABLE);
        let disarm = DisableOnDrop(self);
        let result = f();
        drop(disarm);
        (self.read_count(), result)
    }

    fn ioctl(&self, request: libc::Ioctl) {
        let rc = unsafe { libc::ioctl(self.fd, request) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    fn read_count(&self) -> u64 {
        let mut count = 0u64;
        let n = unsafe {
            libc::read(
                self.fd,
                &mut count as *mut u64 as *mut libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        assert_eq!(
            n,
            std::mem::size_of::<u64>() as libc::ssize_t,
            "{}",
            std::io::Error::last_os_error()
        );
        count
    }
}

impl Drop for UserCycleCounter {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

struct DisableOnDrop<'a>(&'a UserCycleCounter);

impl Drop for DisableOnDrop<'_> {
    fn drop(&mut self) {
        self.0.ioctl(PERF_IOC_DISABLE);
    }
}

struct PreparedPass {
    ledger: BanLedger,
    ban_set: MockBanSet,
    journal: MockJournal,
}

fn cycle_message(addr: u32) -> Vec<u8> {
    format!("from {}", format_ipv4(addr)).into_bytes()
}

/// 4084 addresses appear once (under the threshold). Four addresses appear
/// three times, so each pass bans those four.
fn cycle_messages() -> Vec<Vec<u8>> {
    const ONCE: u32 = 4084;
    const BAN_BASE: u32 = 0x0A00_0001;
    const BAN_ADDRS: u32 = 4;
    let once_base = BAN_BASE + BAN_ADDRS;
    let mut messages = Vec::with_capacity((ONCE + BAN_ADDRS * 3) as usize);
    for n in 0..ONCE {
        messages.push(cycle_message(once_base + n));
    }
    for _ in 0..3 {
        for n in 0..BAN_ADDRS {
            messages.push(cycle_message(BAN_BASE + n));
        }
    }
    messages
}

fn cycle_config(dir: &tempfile::TempDir) -> Config {
    let sqlite = dir.path().join("unused.db");
    let toml = format!(
        r#"
instance_name = "ssh"
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 3
ban_time_secs = 3600
ban_time_factor = 2.5
ban_time_max_secs = 86400
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "{}"
"#,
        sqlite.display()
    );
    let cfg = Config::parse(&toml).unwrap();
    assert_eq!(cfg.max_occurrence_count, 3);
    cfg
}

fn prepare_pass(dir: &Path, seq: &mut u32, instance: &str, messages: &[Vec<u8>]) -> PreparedPass {
    let n = *seq;
    *seq += 1;
    let ledger = BanLedger::open(&dir.join(format!("pass-{n}.db")), instance).unwrap();
    PreparedPass {
        ledger,
        ban_set: MockBanSet::new(),
        journal: MockJournal::from_bytes(messages.to_vec()),
    }
}

fn run_prepared(cfg: &Config, pass: &mut PreparedPass) -> WorkflowStats {
    const NOW: u64 = 1_700_000_000;
    run_passes(cfg, &pass.ledger, &mut pass.ban_set, &mut pass.journal, NOW).unwrap()
}

#[ignore]
#[test]
fn exec_pass_user_cycles() {
    assert!(
        std::env::var_os("CRBAN_TEST_NO_JIT").is_none(),
        "CRBAN_TEST_NO_JIT disables PCRE2 JIT; leave it unset"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = cycle_config(&dir);
    let messages = cycle_messages();
    let counter = UserCycleCounter::open();
    let mut seq = 0u32;

    for _ in 0..3 {
        let mut pass = prepare_pass(dir.path(), &mut seq, &cfg.instance_name, &messages);
        let stats = run_prepared(&cfg, &mut pass);
        assert_eq!(stats.banned, 4);
    }

    let mut samples = Vec::with_capacity(11);
    for _ in 0..11 {
        let mut pass = prepare_pass(dir.path(), &mut seq, &cfg.instance_name, &messages);
        let (cycles, stats) = counter.time(|| run_prepared(&cfg, &mut pass));
        assert_eq!(stats.banned, 4);
        samples.push(cycles);
    }

    samples.sort_unstable();
    let min = samples[0];
    let median = samples[samples.len() / 2];
    let max = samples[samples.len() - 1];
    println!("exec_pass_user_cycles min={min} median={median} max={max}");
}
