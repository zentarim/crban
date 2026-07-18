//! crban library: config, duration, ipv4, lock, Ban Ledger, workflow, nl_socket, nft, ipset, journal, status.

pub mod config;
pub mod duration;
pub mod ipset;
pub mod ipv4;
pub mod journal;
pub mod ledger;
pub mod lock;
pub mod nft;
pub mod nl_socket;
pub mod status;
pub mod workflow;

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use log::info;
use thiserror::Error;

pub use config::{BanSetTarget, Config, ConfigError, Firewall};
pub use duration::ban_duration_secs;
pub use ipset::IpsetBanSet;
pub use ipv4::{Ipv4, ParseIpv4Error, format_ipv4, parse_ipv4};
pub use journal::SystemJournal;
pub use ledger::{BanLedger, LedgerError, LedgerRow};
pub use lock::{InstanceLock, LockError, lock_path};
pub use nft::NftTables;
pub use status::StatusError;
pub use workflow::{
    BanSetBackend, BanSetError, JournalBackend, JournalError, SyncStats, WorkflowError,
    WorkflowStats, run_passes, run_sync_passes,
};

/// CLI `--command` values (ADR-0006, ADR-0008).
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Command {
    /// Ban/Unban oneshot pipeline.
    Exec,
    /// Sync: Unban expired + ensure Elements for currently banned (ADR-0008).
    Sync,
    /// List Active Bans (`ban_clock > 0`) with Ban Set Element checks.
    Active,
    /// List Unban History (`ban_clock < 0`).
    History,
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

fn open_ban_set(cfg: &Config) -> Result<LiveBanSet, RunError> {
    match &cfg.ban_set {
        BanSetTarget::Nft { table, set } => Ok(LiveBanSet::Nft(NftTables::new(table, set)?)),
        BanSetTarget::Ipset { name } => Ok(LiveBanSet::Ipset(IpsetBanSet::new(name)?)),
    }
}

/// Dispatch a mandatory `--command` (ADR-0006, ADR-0008).
pub fn run_command(command: Command, config_path: &Path) -> Result<(), RunError> {
    match command {
        Command::Exec => {
            run_exec(config_path)?;
            Ok(())
        }
        Command::Sync => {
            run_sync(config_path)?;
            Ok(())
        }
        Command::Active => {
            let cfg = Config::load(config_path)?;
            let mut ban_set = open_ban_set(&cfg)?;
            let mut out = io::stdout().lock();
            status::run_active(&cfg, &mut ban_set, &mut out)?;
            out.flush()?;
            Ok(())
        }
        Command::History => {
            let mut out = io::stdout().lock();
            status::run_history(config_path, &mut out)?;
            out.flush()?;
            Ok(())
        }
    }
}

/// Run one Instance: config → lock → Ban Ledger → Ban Set → Unban → journal → Ban.
pub fn run_exec(config_path: &Path) -> Result<WorkflowStats, RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let cfg = Config::load(config_path)?;
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut ban_set = open_ban_set(&cfg)?;
    let mut journal = SystemJournal::new();
    let stats = run_passes(&cfg, &ledger, &mut ban_set, &mut journal, now)?;
    info!(
        "instance={} unbanned={} banned={}",
        cfg.instance_name, stats.unbanned, stats.banned
    );
    Ok(stats)
}

/// Sync one Instance: config → lock → Ban Ledger → Unban expired → ensure Elements.
pub fn run_sync(config_path: &Path) -> Result<SyncStats, RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let cfg = Config::load(config_path)?;
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut ban_set = open_ban_set(&cfg)?;
    let stats = run_sync_passes(&cfg, &ledger, &mut ban_set, now)?;
    info!(
        "instance={} unbanned={} ensured={}",
        cfg.instance_name, stats.unbanned, stats.ensured
    );
    Ok(stats)
}
