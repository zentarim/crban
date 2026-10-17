//! crban library: config, duration, ipv4, lock, Ban Ledger, workflow, nl_socket, nft, ipset, journal, status, timefmt.

pub(crate) mod argv;
pub(crate) mod config;
pub(crate) mod duration;
pub(crate) mod ipset;
pub(crate) mod ipv4;
pub(crate) mod journal;
pub(crate) mod ledger;
pub(crate) mod lock;
pub(crate) mod nft;
pub(crate) mod nl_socket;
pub(crate) mod status;
pub(crate) mod timefmt;
pub(crate) mod workflow;

use std::collections::HashSet;
use std::io::{self, Write};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use log::{info, warn};
use thiserror::Error;

pub use argv::{ArgvError, ParseOutcome, ParsedArgv, help_text, parse_args, version_text};
pub use config::{
    BanSetInstance, BanSetTarget, Config, ConfigError, LedgerInstance, OptionBag, ValidatedConfig,
};
pub use ipv4::{Ipv4Cidr, ParseIpv4CidrError, ParseIpv4Error, parse_ipv4};
pub use ledger::LedgerError;
pub use lock::LockError;
pub use status::StatusError;
pub use timefmt::TimeFormatError;
pub use workflow::{BanSetError, JournalError, WorkflowError};

use ipset::IpsetBanSet;
use journal::SystemJournal;
use ledger::BanLedger;
use lock::InstanceLock;
use nft::NftTables;
use workflow::{
    BanSetBackend, SyncStats, WorkflowStats, run_manual_unban, run_passes, run_sync_passes,
};

/// CLI `--command` values (ADR-0006, ADR-0008).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Ban/Unban oneshot pipeline.
    Exec,
    /// Sync: Unban expired + ensure Elements for currently banned (ADR-0008).
    Sync,
    /// List Active Bans (`ban_clock > 0`) with Ban Set Element checks.
    Active,
    /// List Unban History (`ban_clock < 0`).
    History,
    /// Manually Unban one IPv4 address.
    Unban,
}

impl FromStr for Command {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "exec" => Ok(Self::Exec),
            "sync" => Ok(Self::Sync),
            "active" => Ok(Self::Active),
            "history" => Ok(Self::History),
            "unban" => Ok(Self::Unban),
            _ => Err(()),
        }
    }
}

/// Top-level run error.
#[derive(Debug, Error)]
pub enum RunError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error(transparent)]
    BanSet(#[from] BanSetError),
    #[error(transparent)]
    Workflow(#[from] WorkflowError),
    #[error(transparent)]
    Status(#[from] StatusError),
    #[error("system clock before Unix epoch: {0}")]
    Clock(std::time::SystemTimeError),
    #[error("write stdout: {0}")]
    Io(#[from] io::Error),
}

/// Live Ban Set backend selected from Instance config (ADR-0010).
enum LiveBanSet {
    Nft(NftTables),
    Ipset(IpsetBanSet),
}

impl BanSetBackend for LiveBanSet {
    fn resolve(&mut self) -> Result<(), BanSetError> {
        match self {
            Self::Nft(b) => b.resolve(),
            Self::Ipset(b) => b.resolve(),
        }
    }

    fn add_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        match self {
            Self::Nft(b) => b.add_element(ipv4),
            Self::Ipset(b) => b.add_element(ipv4),
        }
    }

    fn delete_element(&mut self, ipv4: u32) -> Result<(), BanSetError> {
        match self {
            Self::Nft(b) => b.delete_element(ipv4),
            Self::Ipset(b) => b.delete_element(ipv4),
        }
    }

    fn list_elements(&mut self) -> Result<HashSet<u32>, BanSetError> {
        match self {
            Self::Nft(b) => b.list_elements(),
            Self::Ipset(b) => b.list_elements(),
        }
    }
}

fn open_ban_set(target: &BanSetTarget) -> Result<LiveBanSet, RunError> {
    match target {
        BanSetTarget::Nft { table, set } => Ok(LiveBanSet::Nft(NftTables::new(table, set)?)),
        BanSetTarget::Ipset { name } => Ok(LiveBanSet::Ipset(IpsetBanSet::new(name)?)),
    }
}

/// Dispatch a mandatory `--command` (ADR-0006, ADR-0008).
///
/// `ipv4` is required when `command` is [`Command::Unban`] and must be `None` otherwise.
pub fn run_command(
    command: Command,
    cfg: ValidatedConfig,
    ipv4: Option<u32>,
) -> Result<(), RunError> {
    match (command, cfg) {
        (Command::Exec, ValidatedConfig::Exec(cfg)) => {
            run_exec(&cfg)?;
            Ok(())
        }
        (Command::Sync, ValidatedConfig::BanSet(cfg)) => {
            run_sync(&cfg)?;
            Ok(())
        }
        (Command::Active, ValidatedConfig::BanSet(cfg)) => {
            let mut ban_set = open_ban_set(&cfg.ban_set)?;
            let mut out = io::stdout().lock();
            status::run_active(&cfg, &mut ban_set, &mut out)?;
            out.flush()?;
            Ok(())
        }
        (Command::History, ValidatedConfig::Ledger(cfg)) => {
            let mut out = io::stdout().lock();
            status::run_history(&cfg, &mut out)?;
            out.flush()?;
            Ok(())
        }
        (Command::Unban, ValidatedConfig::BanSet(cfg)) => {
            let ipv4 = ipv4.expect("unban requires parsed ipv4");
            run_unban(&cfg, ipv4)?;
            Ok(())
        }
        _ => Err(ConfigError::MissingKey("command/config mismatch").into()),
    }
}

/// Run one Instance: config → lock → Ban Ledger → Ban Set → Restore → Unban → journal → Ban.
pub(crate) fn run_exec(cfg: &Config) -> Result<WorkflowStats, RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut ban_set = open_ban_set(&cfg.ban_set)?;
    let mut journal = SystemJournal::new();
    let stats = run_passes(cfg, &ledger, &mut ban_set, &mut journal, now)?;
    if stats.restored > 0 {
        // Ban Set lost Elements since the last run (reboot, flush, reload).
        warn!(
            "instance={} restored={} missing Elements",
            cfg.instance_name, stats.restored
        );
    }
    info!(
        "instance={} unbanned={} restored={} banned={}",
        cfg.instance_name, stats.unbanned, stats.restored, stats.banned
    );
    Ok(stats)
}

/// Manually Unban one IPv4: config → lock → Ban Ledger → Ban Set → workflow.
pub(crate) fn run_unban(cfg: &BanSetInstance, ipv4: u32) -> Result<(), RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut ban_set = open_ban_set(&cfg.ban_set)?;
    ban_set.resolve()?;
    run_manual_unban(cfg, &ledger, &mut ban_set, ipv4, now)?;
    Ok(())
}

/// Sync one Instance: config → lock → Ban Ledger → Unban expired → ensure Elements.
pub(crate) fn run_sync(cfg: &BanSetInstance) -> Result<SyncStats, RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut ban_set = open_ban_set(&cfg.ban_set)?;
    let stats = run_sync_passes(&ledger, &mut ban_set, now)?;
    info!(
        "instance={} unbanned={} ensured={}",
        cfg.instance_name, stats.unbanned, stats.ensured
    );
    Ok(stats)
}
