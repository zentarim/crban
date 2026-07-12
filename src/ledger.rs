//! Ban Ledger (SQLite) — schema, queries, and INTEGER boundary (SPEC §6 / ADR-0003 / ADR-0005).

use std::path::{Path, PathBuf};

use log::warn;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use thiserror::Error;

use crate::ipv4::format_ipv4;

/// One Ban Ledger row in domain types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerRow {
    pub ipv4: u32,
    pub violations_count: u64,
    /// Ban Clock: `> 0` expiry, `< 0` Unban History, `0` neither (read-time only).
    pub ban_clock: i64,
}

/// Ban Ledger errors.
#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("Ban Ledger SQLite error ({sqlite_path}): {source}")]
    Sqlite {
        sqlite_path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error("{0}")]
    InvalidInteger(String),
    #[error("Ban Ledger database missing ({sqlite_path})")]
    MissingDatabase { sqlite_path: PathBuf },
    #[error("Ban Ledger table missing: instance={instance_name} sqlite_path={sqlite_path}")]
    MissingTable {
        instance_name: String,
        sqlite_path: PathBuf,
    },
}

/// Open Ban Ledger for one Instance; creates DB/table/indexes if missing.
pub struct BanLedger {
    conn: Connection,
    instance_name: String,
    sqlite_path: PathBuf,
}

impl BanLedger {
    /// Open (or create) the SQLite Ban Ledger and bootstrap the Instance table.
    pub fn open(sqlite_path: &Path, instance_name: &str) -> Result<Self, LedgerError> {
        let conn = Connection::open(sqlite_path).map_err(|source| LedgerError::Sqlite {
            sqlite_path: sqlite_path.to_owned(),
            source,
        })?;
        let ledger = Self {
            conn,
            instance_name: instance_name.to_owned(),
            sqlite_path: sqlite_path.to_owned(),
        };
        ledger.bootstrap()?;
        Ok(ledger)
    }

    /// Open an existing Ban Ledger for read commands; does not create DB or table.
    pub fn open_existing(sqlite_path: &Path, instance_name: &str) -> Result<Self, LedgerError> {
        if !sqlite_path.exists() {
            return Err(LedgerError::MissingDatabase {
                sqlite_path: sqlite_path.to_owned(),
            });
        }
        let conn = Connection::open_with_flags(sqlite_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|source| LedgerError::Sqlite {
                sqlite_path: sqlite_path.to_owned(),
                source,
            })?;
        let ledger = Self {
            conn,
            instance_name: instance_name.to_owned(),
            sqlite_path: sqlite_path.to_owned(),
        };
        if !ledger.table_exists()? {
            return Err(LedgerError::MissingTable {
                instance_name: instance_name.to_owned(),
                sqlite_path: sqlite_path.to_owned(),
            });
        }
        Ok(ledger)
    }

    /// Instance table name (validated config identity).
    pub fn instance_name(&self) -> &str {
        &self.instance_name
    }

    /// Path to the SQLite database file.
    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    fn bootstrap(&self) -> Result<(), LedgerError> {
        let table = self.quoted_table();
        let idx = format!("idx_{}_ban_clock", self.instance_name);
        let sql = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {table} (
              ipv4 INTEGER PRIMARY KEY NOT NULL,
              violations_count INTEGER NOT NULL,
              ban_clock INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "{idx}" ON {table} (ban_clock);
            "#
        );
        self.conn
            .execute_batch(&sql)
            .map_err(|source| self.sqlite_err(source))
    }

    fn table_exists(&self) -> Result<bool, LedgerError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![self.instance_name.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|source| self.sqlite_err(source))?;
        Ok(found.is_some())
    }

    fn quoted_table(&self) -> String {
        format!("\"{}\"", self.instance_name)
    }

    fn sqlite_err(&self, source: rusqlite::Error) -> LedgerError {
        LedgerError::Sqlite {
            sqlite_path: self.sqlite_path.clone(),
            source,
        }
    }

    /// Load a row by IPv4, if present.
    pub fn get_row(&self, ipv4: u32) -> Result<Option<LedgerRow>, LedgerError> {
        let table = self.quoted_table();
        let sql = format!("SELECT ipv4, violations_count, ban_clock FROM {table} WHERE ipv4 = ?1");
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|source| self.sqlite_err(source))?;
        let row = stmt
            .query_row(params![i64::from(ipv4)], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .optional()
            .map_err(|source| self.sqlite_err(source))?;

        match row {
            None => Ok(None),
            Some((raw_ipv4, raw_violations, ban_clock)) => {
                let ipv4 = self.decode_ipv4(raw_ipv4)?;
                let violations_count = self.decode_u64(raw_violations, "violations_count", ipv4)?;
                Ok(Some(LedgerRow {
                    ipv4,
                    violations_count,
                    ban_clock,
                }))
            }
        }
    }

    /// True iff a row exists with `ban_clock > now` (active ban expiry).
    pub fn is_banned(&self, ipv4: u32, now: u64) -> Result<bool, LedgerError> {
        let now_i = unix_secs_to_i64(now, &self.instance_name, "now");
        match self.get_row(ipv4)? {
            Some(row) => Ok(row.ban_clock > now_i),
            None => Ok(false),
        }
    }

    /// IPv4 addresses with `0 < ban_clock <= now` (expired bans).
    pub fn expired_ipv4s(&self, now: u64) -> Result<Vec<u32>, LedgerError> {
        self.ipv4s_where(
            "ban_clock > 0 AND ban_clock <= ?1",
            unix_secs_to_i64(now, &self.instance_name, "now"),
        )
    }

    /// IPv4 addresses currently banned (`ban_clock > now`).
    pub fn currently_banned_ipv4s(&self, now: u64) -> Result<Vec<u32>, LedgerError> {
        self.ipv4s_where(
            "ban_clock > ?1",
            unix_secs_to_i64(now, &self.instance_name, "now"),
        )
    }

    fn ipv4s_where(&self, where_sql: &str, bind: i64) -> Result<Vec<u32>, LedgerError> {
        let table = self.quoted_table();
        let sql = format!("SELECT ipv4 FROM {table} WHERE {where_sql} ORDER BY ipv4");
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|source| self.sqlite_err(source))?;
        let rows = stmt
            .query_map(params![bind], |r| r.get::<_, i64>(0))
            .map_err(|source| self.sqlite_err(source))?;

        let mut out = Vec::new();
        for raw in rows {
            let raw_ipv4 = raw.map_err(|source| self.sqlite_err(source))?;
            out.push(self.decode_ipv4(raw_ipv4)?);
        }
        Ok(out)
    }

    /// Upsert ban state after a successful nft Ban (final domain values).
    pub fn upsert_ban(
        &self,
        ipv4: u32,
        violations_count: u64,
        ban_clock: i64,
    ) -> Result<(), LedgerError> {
        let table = self.quoted_table();
        let sql = format!(
            r#"
            INSERT INTO {table} (ipv4, violations_count, ban_clock)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(ipv4) DO UPDATE SET
              violations_count = excluded.violations_count,
              ban_clock = excluded.ban_clock
            "#
        );
        let ipv4_i = i64::from(ipv4);
        let violations_i =
            unix_secs_to_i64(violations_count, &self.instance_name, "violations_count");
        self.conn
            .execute(&sql, params![ipv4_i, violations_i, ban_clock])
            .map_err(|source| self.sqlite_err(source))?;
        Ok(())
    }

    /// Record Unban History (`ban_clock = -now`) after a successful nft Unban.
    /// Leaves `violations_count` unchanged.
    pub fn record_unban(&self, ipv4: u32, now: u64) -> Result<(), LedgerError> {
        let table = self.quoted_table();
        let ban_clock = unban_history_ban_clock(now, &self.instance_name);
        let sql = format!("UPDATE {table} SET ban_clock = ?1 WHERE ipv4 = ?2");
        self.conn
            .execute(&sql, params![ban_clock, i64::from(ipv4)])
            .map_err(|source| self.sqlite_err(source))?;
        Ok(())
    }

    /// Active Bans: `ban_clock > 0`, ordered by Ban Clock ascending then IPv4 ascending.
    pub fn list_active_bans(&self) -> Result<Vec<LedgerRow>, LedgerError> {
        let table = self.quoted_table();
        let sql = format!(
            "SELECT ipv4, violations_count, ban_clock FROM {table} \
             WHERE ban_clock > 0 ORDER BY ban_clock ASC, ipv4 ASC"
        );
        self.query_rows(&sql)
    }

    /// Unban History: `ban_clock < 0`, most recent Unban first (Ban Clock ascending).
    pub fn list_unban_history(&self) -> Result<Vec<LedgerRow>, LedgerError> {
        let table = self.quoted_table();
        let sql = format!(
            "SELECT ipv4, violations_count, ban_clock FROM {table} \
             WHERE ban_clock < 0 ORDER BY ban_clock ASC, ipv4 ASC"
        );
        self.query_rows(&sql)
    }

    fn query_rows(&self, sql: &str) -> Result<Vec<LedgerRow>, LedgerError> {
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|source| self.sqlite_err(source))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|source| self.sqlite_err(source))?;

        let mut out = Vec::new();
        for row in rows {
            let (raw_ipv4, raw_violations, ban_clock) =
                row.map_err(|source| self.sqlite_err(source))?;
            let ipv4 = self.decode_ipv4(raw_ipv4)?;
            let violations_count = self.decode_u64(raw_violations, "violations_count", ipv4)?;
            out.push(LedgerRow {
                ipv4,
                violations_count,
                ban_clock,
            });
        }
        Ok(out)
    }

    fn decode_ipv4(&self, raw: i64) -> Result<u32, LedgerError> {
        if raw < 0 || raw > i64::from(u32::MAX) {
            return Err(self.invalid_integer("ipv4", None, raw, "0..=4294967295 (u32 IPv4)"));
        }
        Ok(raw as u32)
    }

    fn decode_u64(&self, raw: i64, column: &str, ipv4: u32) -> Result<u64, LedgerError> {
        if raw < 0 {
            return Err(self.invalid_integer(column, Some(ipv4), raw, ">= 0 (u64 domain)"));
        }
        Ok(raw as u64)
    }

    fn invalid_integer(
        &self,
        column: &str,
        ipv4_key: Option<u32>,
        raw_i64: i64,
        expected: &str,
    ) -> LedgerError {
        let ipv4_display = match ipv4_key {
            Some(ip) => format_ipv4(ip),
            None => "n/a".to_owned(),
        };
        let table = &self.instance_name;
        let path = self.sqlite_path.display();
        let hint = match ipv4_key {
            Some(ip) => format!(
                "Repair hint: UPDATE \"{table}\" SET {column} = <valid> WHERE ipv4 = {ip};\n\
                 Or delete the row: DELETE FROM \"{table}\" WHERE ipv4 = {ip};"
            ),
            None => format!(
                "Repair hint: DELETE FROM \"{table}\" WHERE ipv4 = {raw_i64}; -- invalid primary key"
            ),
        };
        LedgerError::InvalidInteger(format!(
            "Ban Ledger invalid INTEGER: instance={table} sqlite_path={path} \
             table=\"{table}\" column={column} ipv4_key={ipv4_display} \
             raw_i64={raw_i64} expected={expected}\n{hint}"
        ))
    }
}

/// Convert Unix seconds (or other `u64` domain) to SQLite / Ban Clock `i64`, clamping on overflow.
pub fn unix_secs_to_i64(value: u64, instance: &str, column: &str) -> i64 {
    if value > i64::MAX as u64 {
        warn!(
            "Ban Ledger write clamp: instance={instance} column={column} original={value} clamped={}",
            i64::MAX
        );
        i64::MAX
    } else {
        value as i64
    }
}

/// Unban History Ban Clock: `-now` (ADR-0005).
pub fn unban_history_ban_clock(now: u64, instance: &str) -> i64 {
    -unix_secs_to_i64(now, instance, "ban_clock")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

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
        let _log = capture_log();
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
        let _log = capture_log();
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

    // --- test log capture (process-global; serialized) ---

    static LOG_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    static CAPTURED: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

    struct CaptureLogger;

    impl log::Log for CaptureLogger {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Warn
        }

        fn log(&self, record: &log::Record) {
            if self.enabled(record.metadata()) {
                CAPTURED
                    .get_or_init(|| Mutex::new(Vec::new()))
                    .lock()
                    .unwrap()
                    .push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    fn capture_log() -> MutexGuard<'static, ()> {
        let guard = LOG_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
        let _ = log::set_boxed_logger(Box::new(CaptureLogger));
        log::set_max_level(log::LevelFilter::Warn);
        clear_captured();
        guard
    }

    fn clear_captured() {
        if let Some(m) = CAPTURED.get() {
            m.lock().unwrap().clear();
        }
    }

    fn captured_messages() -> Vec<String> {
        CAPTURED
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .unwrap()
            .clone()
    }
}
