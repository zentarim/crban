use super::*;
use std::cell::RefCell;

fn open_temp(instance: &str) -> (tempfile::TempDir, BanLedger) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crban.db");
    let ledger = BanLedger::open(&path, instance).unwrap();
    (dir, ledger)
}

#[test]
fn bootstrap_creates_table() {
    let (_dir, ledger) = open_temp("sshd");
    let count: i64 = ledger
        .conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sshd'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let cols: String = ledger
        .conn
        .query_row(
            "SELECT group_concat(name) FROM pragma_table_info('sshd')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(cols.contains("ban_clock"), "{cols}");
    assert!(!cols.contains("unban_at"), "{cols}");
}

#[test]
fn upsert_get_and_record_unban() {
    let (_dir, ledger) = open_temp("sshd");
    let ip = 0xc0a8_0001; // 192.168.0.1
    ledger.upsert_ban(ip, 1, 1_700_000_000).unwrap();
    let row = ledger.get_row(ip).unwrap().unwrap();
    assert_eq!(
        row,
        LedgerRow {
            ipv4: ip,
            violations_count: 1,
            ban_clock: 1_700_000_000,
        }
    );
    ledger.record_unban(ip, 1_700_000_100).unwrap();
    let row = ledger.get_row(ip).unwrap().unwrap();
    assert_eq!(row.ban_clock, -1_700_000_100);
    assert_eq!(row.violations_count, 1);
}

#[test]
fn upsert_overwrites_existing() {
    let (_dir, ledger) = open_temp("sshd");
    let ip = 1;
    ledger.upsert_ban(ip, 1, 100).unwrap();
    ledger.upsert_ban(ip, 2, 200).unwrap();
    let row = ledger.get_row(ip).unwrap().unwrap();
    assert_eq!(row.violations_count, 2);
    assert_eq!(row.ban_clock, 200);
}

#[test]
fn upsert_overwrites_unban_history() {
    let (_dir, ledger) = open_temp("sshd");
    let ip = 1;
    ledger.upsert_ban(ip, 1, 100).unwrap();
    ledger.record_unban(ip, 150).unwrap();
    assert_eq!(ledger.get_row(ip).unwrap().unwrap().ban_clock, -150);
    ledger.upsert_ban(ip, 2, 300).unwrap();
    assert_eq!(ledger.get_row(ip).unwrap().unwrap().ban_clock, 300);
}

#[test]
fn is_banned_gating() {
    let (_dir, ledger) = open_temp("sshd");
    let ip = 2;
    assert!(!ledger.is_banned(ip, 50).unwrap());
    ledger.upsert_ban(ip, 1, 100).unwrap();
    assert!(ledger.is_banned(ip, 50).unwrap());
    assert!(!ledger.is_banned(ip, 100).unwrap());
    assert!(!ledger.is_banned(ip, 101).unwrap());
    ledger.record_unban(ip, 120).unwrap();
    assert!(!ledger.is_banned(ip, 50).unwrap());
    assert!(!ledger.is_banned(ip, 200).unwrap());
}

#[test]
fn expired_ipv4s_selects_due_rows() {
    let (_dir, ledger) = open_temp("sshd");
    ledger.upsert_ban(10, 1, 50).unwrap();
    ledger.upsert_ban(20, 1, 100).unwrap();
    ledger.upsert_ban(30, 1, 0).unwrap(); // sentinel: not expired
    ledger.upsert_ban(40, 1, 200).unwrap(); // still banned at now=100
    ledger.upsert_ban(50, 1, 80).unwrap();
    ledger.record_unban(50, 90).unwrap(); // Unban History: not expired
    let expired = ledger.expired_ipv4s(100).unwrap();
    assert_eq!(expired, vec![10, 20]);
}

#[test]
fn currently_banned_ipv4s_selects_still_banned() {
    let (_dir, ledger) = open_temp("sshd");
    ledger.upsert_ban(10, 1, 50).unwrap(); // expired at now=100
    ledger.upsert_ban(20, 1, 100).unwrap(); // expired at now=100 (clock == now)
    ledger.upsert_ban(30, 1, 0).unwrap();
    ledger.upsert_ban(40, 1, 200).unwrap(); // currently banned
    ledger.upsert_ban(50, 1, 80).unwrap();
    ledger.record_unban(50, 90).unwrap();
    let banned = ledger.currently_banned_ipv4s(100).unwrap();
    assert_eq!(banned, vec![40]);
}

#[test]
fn unban_history_ban_clock_negates_now() {
    assert_eq!(unban_history_ban_clock(42, "sshd"), -42);
    assert_eq!(unban_history_ban_clock(0, "sshd"), 0);
}

#[test]
fn write_clamp_stores_i64_max_for_violations() {
    let (_dir, ledger) = open_temp("sshd");
    let ip = 99;
    ledger.upsert_ban(ip, u64::MAX, i64::MAX).unwrap();
    let row = ledger.get_row(ip).unwrap().unwrap();
    assert_eq!(row.violations_count, i64::MAX as u64);
    assert_eq!(row.ban_clock, i64::MAX);
}

#[test]
fn write_clamp_emits_warning() {
    capture_log();
    let (_dir, ledger) = open_temp("sshd");
    clear_captured();
    ledger.upsert_ban(1, u64::MAX, 1).unwrap();
    let msgs = captured_messages();
    assert!(
        msgs.iter().any(|m| m.contains("Ban Ledger write clamp")
            && m.contains("violations_count")
            && m.contains("original=")),
        "messages: {msgs:?}"
    );
}

#[test]
fn write_clamp_on_unban_history_now() {
    capture_log();
    clear_captured();
    let clock = unban_history_ban_clock(u64::MAX, "sshd");
    assert_eq!(clock, -i64::MAX);
    let msgs = captured_messages();
    assert!(
        msgs.iter()
            .any(|m| m.contains("Ban Ledger write clamp") && m.contains("ban_clock")),
        "messages: {msgs:?}"
    );
}

#[test]
fn invalid_negative_violations_fails_with_repair_hint() {
    let (_dir, ledger) = open_temp("sshd");
    let ip: u32 = 0x0a00_0001;
    ledger
        .conn
        .execute(
            "INSERT INTO \"sshd\" (ipv4, violations_count, ban_clock) VALUES (?1, ?2, ?3)",
            params![i64::from(ip), -1i64, 0i64],
        )
        .unwrap();
    let err = ledger.get_row(ip).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("instance=sshd"), "{msg}");
    assert!(msg.contains("column=violations_count"), "{msg}");
    assert!(msg.contains("raw_i64=-1"), "{msg}");
    assert!(msg.contains(&format_ipv4(ip)), "{msg}");
    assert!(msg.contains("UPDATE \"sshd\""), "{msg}");
    assert!(msg.contains("DELETE FROM \"sshd\""), "{msg}");
    assert!(msg.contains(&format!("WHERE ipv4 = {ip}")), "{msg}");
}

#[test]
fn negative_ban_clock_is_valid_unban_history() {
    let (_dir, ledger) = open_temp("sshd");
    let ip: u32 = 0x0a00_0002;
    ledger
        .conn
        .execute(
            "INSERT INTO \"sshd\" (ipv4, violations_count, ban_clock) VALUES (?1, 3, ?2)",
            params![i64::from(ip), -1_234i64],
        )
        .unwrap();
    let row = ledger.get_row(ip).unwrap().unwrap();
    assert_eq!(row.ban_clock, -1_234);
    assert_eq!(row.violations_count, 3);
    assert!(!ledger.is_banned(ip, 9_999).unwrap());
}

#[test]
fn invalid_ipv4_primary_key_shows_n_a() {
    let (_dir, ledger) = open_temp("sshd");
    ledger
        .conn
        .execute(
            "INSERT INTO \"sshd\" (ipv4, violations_count, ban_clock) VALUES (?1, 1, 1)",
            params![-5i64],
        )
        .unwrap();
    let err = ledger.expired_ipv4s(10).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ipv4_key=n/a"), "{msg}");
    assert!(msg.contains("raw_i64=-5"), "{msg}");
    assert!(msg.contains("DELETE FROM \"sshd\""), "{msg}");
}

#[test]
fn ipv4_above_u32_max_fails() {
    let (_dir, ledger) = open_temp("sshd");
    let too_big = i64::from(u32::MAX) + 1;
    ledger
        .conn
        .execute(
            "INSERT INTO \"sshd\" (ipv4, violations_count, ban_clock) VALUES (?1, 1, 1)",
            params![too_big],
        )
        .unwrap();
    let err = ledger.expired_ipv4s(10).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("column=ipv4"), "{msg}");
    assert!(msg.contains(&format!("raw_i64={too_big}")), "{msg}");
}

#[test]
fn open_existing_missing_db() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nope.db");
    match BanLedger::open_existing(&path, "sshd") {
        Err(LedgerError::MissingDatabase { .. }) => {}
        Err(err) => panic!("expected MissingDatabase, got {err}"),
        Ok(_) => panic!("expected MissingDatabase, got Ok"),
    }
}

#[test]
fn open_existing_missing_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crban.db");
    Connection::open(&path).unwrap();
    match BanLedger::open_existing(&path, "sshd") {
        Err(LedgerError::MissingTable { .. }) => {}
        Err(err) => panic!("expected MissingTable, got {err}"),
        Ok(_) => panic!("expected MissingTable, got Ok"),
    }
}

#[test]
fn list_active_and_history_order() {
    let (_dir, ledger) = open_temp("sshd");
    ledger.upsert_ban(30, 1, 300).unwrap();
    ledger.upsert_ban(10, 2, 100).unwrap();
    ledger.upsert_ban(20, 3, 200).unwrap();
    ledger.record_unban(30, 50).unwrap(); // history -50
    ledger.upsert_ban(40, 4, 400).unwrap();
    ledger.record_unban(40, 90).unwrap(); // history -90 (more recent)

    let active = ledger.list_active_bans().unwrap();
    assert_eq!(
        active
            .iter()
            .map(|r| (r.ipv4, r.ban_clock, r.violations_count))
            .collect::<Vec<_>>(),
        vec![(10, 100, 2), (20, 200, 3)]
    );

    let history = ledger.list_unban_history().unwrap();
    assert_eq!(
        history
            .iter()
            .map(|r| (r.ipv4, r.ban_clock))
            .collect::<Vec<_>>(),
        vec![(40, -90), (30, -50)]
    );
}

// --- test log capture (requires --test-threads=1 / RUST_TEST_THREADS=1) ---
//
// CaptureLogger is process-global and writes to thread-local storage with no
// locks. Do not raise test parallelism above 1: parallel tests can race on
// the global logger and the capture buffer and flake.

thread_local! {
    static CAPTURED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct CaptureLogger;

impl log::Log for CaptureLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            CAPTURED.with(|c| c.borrow_mut().push(record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

fn capture_log() {
    let _ = log::set_boxed_logger(Box::new(CaptureLogger));
    log::set_max_level(log::LevelFilter::Warn);
    clear_captured();
}

fn clear_captured() {
    CAPTURED.with(|c| c.borrow_mut().clear());
}

fn captured_messages() -> Vec<String> {
    CAPTURED.with(|c| c.borrow().clone())
}
