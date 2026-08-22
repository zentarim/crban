//! Ban Ledger (SQLite) — schema, queries, and INTEGER boundary (SPEC §6 / ADR-0003 / ADR-0005).

use std::path::{Path, PathBuf};

use log::warn;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use thiserror::Error;

use crate::ipv4::format_ipv4;

/// One Ban Ledger row in domain types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LedgerRow {
    pub(crate) ipv4: u32,
    pub(crate) violations_count: u64,
    /// Ban Clock: `> 0` expiry, `< 0` Unban History, `0` neither (read-time only).
    pub(crate) ban_clock: i64,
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
pub(crate) struct BanLedger {
    conn: Connection,
    instance_name: String,
    sqlite_path: PathBuf,
}

impl BanLedger {
    /// Open (or create) the SQLite Ban Ledger and bootstrap the Instance table.
    pub(crate) fn open(sqlite_path: &Path, instance_name: &str) -> Result<Self, LedgerError> {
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
    pub(crate) fn open_existing(
        sqlite_path: &Path,
        instance_name: &str,
    ) -> Result<Self, LedgerError> {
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
    pub(crate) fn instance_name(&self) -> &str {
        &self.instance_name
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
    pub(crate) fn get_row(&self, ipv4: u32) -> Result<Option<LedgerRow>, LedgerError> {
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
    pub(crate) fn is_banned(&self, ipv4: u32, now: u64) -> Result<bool, LedgerError> {
        let now_i = unix_secs_to_i64(now, &self.instance_name, "now");
        match self.get_row(ipv4)? {
            Some(row) => Ok(row.ban_clock > now_i),
            None => Ok(false),
        }
    }

    /// IPv4 addresses with `0 < ban_clock <= now` (expired bans).
    pub(crate) fn expired_ipv4s(&self, now: u64) -> Result<Vec<u32>, LedgerError> {
        self.ipv4s_where(
            "ban_clock > 0 AND ban_clock <= ?1",
            unix_secs_to_i64(now, &self.instance_name, "now"),
        )
    }

    /// IPv4 addresses currently banned (`ban_clock > now`).
    pub(crate) fn currently_banned_ipv4s(&self, now: u64) -> Result<Vec<u32>, LedgerError> {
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

    /// Upsert ban state after a successful Ban Set Element add (final domain values).
    pub(crate) fn upsert_ban(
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

    /// Record Unban History (`ban_clock = -now`) after a successful Ban Set Element delete.
    /// Leaves `violations_count` unchanged.
    pub(crate) fn record_unban(&self, ipv4: u32, now: u64) -> Result<(), LedgerError> {
        let table = self.quoted_table();
        let ban_clock = unban_history_ban_clock(now, &self.instance_name);
        let sql = format!("UPDATE {table} SET ban_clock = ?1 WHERE ipv4 = ?2");
        self.conn
            .execute(&sql, params![ban_clock, i64::from(ipv4)])
            .map_err(|source| self.sqlite_err(source))?;
        Ok(())
    }

    /// Active Bans: `ban_clock > 0`, ordered by Ban Clock ascending then IPv4 ascending.
    pub(crate) fn list_active_bans(&self) -> Result<Vec<LedgerRow>, LedgerError> {
        let table = self.quoted_table();
        let sql = format!(
            "SELECT ipv4, violations_count, ban_clock FROM {table} \
             WHERE ban_clock > 0 ORDER BY ban_clock ASC, ipv4 ASC"
        );
        self.query_rows(&sql)
    }

    /// Unban History: `ban_clock < 0`, most recent Unban first (Ban Clock ascending).
    pub(crate) fn list_unban_history(&self) -> Result<Vec<LedgerRow>, LedgerError> {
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
pub(crate) fn unix_secs_to_i64(value: u64, instance: &str, column: &str) -> i64 {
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
fn unban_history_ban_clock(now: u64, instance: &str) -> i64 {
    -unix_secs_to_i64(now, instance, "ban_clock")
}

#[cfg(test)]
mod tests;
