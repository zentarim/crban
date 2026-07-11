//! crban library: config, duration, ipv4, lock, Ban Ledger, workflow, nft, journal.

pub mod config;
pub mod duration;
pub mod ipv4;
pub mod journal;
pub mod ledger;
pub mod lock;
pub mod nft;
pub mod workflow;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use log::info;
use thiserror::Error;

pub use config::{Config, ConfigError};
pub use duration::ban_duration_secs;
pub use ipv4::{Ipv4, ParseIpv4Error, format_ipv4, parse_ipv4};
pub use journal::SystemJournal;
pub use ledger::{BanLedger, LedgerError, LedgerRow};
pub use lock::{InstanceLock, LockError, lock_path};
pub use nft::NftTables;
pub use workflow::{
    JournalBackend, JournalError, NftBackend, NftError, WorkflowError, WorkflowStats, run_passes,
};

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
    Workflow(#[from] WorkflowError),
    #[error("system clock before Unix epoch: {0}")]
    Clock(std::time::SystemTimeError),
}

/// Run one Instance: config → lock → Ban Ledger → Nft Set → Unban → journal → Ban.
pub fn run(config_path: &Path) -> Result<WorkflowStats, RunError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(RunError::Clock)?
        .as_secs();

    let cfg = Config::load(config_path)?;
    let _lock = InstanceLock::acquire(&cfg.sqlite_path, &cfg.instance_name)?;
    let ledger = BanLedger::open(&cfg.sqlite_path, &cfg.instance_name)?;
    let mut nft = NftTables::new();
    let mut journal = SystemJournal::new();
    let stats = run_passes(&cfg, &ledger, &mut nft, &mut journal, now)?;
    info!(
        "instance={} unbanned={} banned={}",
        cfg.instance_name, stats.unbanned, stats.banned
    );
    Ok(stats)
}
