//! Instance TOML load and validation (SPEC §4 / §10.1).

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

use crate::Command;
use crate::ipv4::{Ipv4Cidr, ParseIpv4CidrError};

/// Maximum length of `instance_name` (SPEC §4).
pub const INSTANCE_NAME_MAX_LEN: usize = 64;

/// Which Ban Set realization an Instance uses (ADR-0010).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Firewall {
    Nft,
    Ipset,
}

/// Validated Ban Set identity from config (ADR-0010).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BanSetTarget {
    Nft { table: String, set: String },
    Ipset { name: String },
}

impl BanSetTarget {
    /// Firewall realization implied by this target.
    pub fn firewall(&self) -> Firewall {
        match self {
            Self::Nft { .. } => Firewall::Nft,
            Self::Ipset { .. } => Firewall::Ipset,
        }
    }
}

/// Ledger-only Instance identity (`history`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerInstance {
    pub instance_name: String,
    pub sqlite_path: PathBuf,
}

/// Ban Set + ledger Instance identity (`sync` / `active` / `unban`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BanSetInstance {
    pub instance_name: String,
    pub sqlite_path: PathBuf,
    pub ban_set: BanSetTarget,
}

/// Command-scoped validated config after argv/TOML merge (ADR-0014).
#[derive(Clone, Debug)]
pub enum ValidatedConfig {
    Exec(Config),
    BanSet(BanSetInstance),
    Ledger(LedgerInstance),
}

impl From<&Config> for LedgerInstance {
    fn from(cfg: &Config) -> Self {
        Self {
            instance_name: cfg.instance_name.clone(),
            sqlite_path: cfg.sqlite_path.clone(),
        }
    }
}

impl From<&Config> for BanSetInstance {
    fn from(cfg: &Config) -> Self {
        Self {
            instance_name: cfg.instance_name.clone(),
            sqlite_path: cfg.sqlite_path.clone(),
            ban_set: cfg.ban_set.clone(),
        }
    }
}

/// Validated Instance configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub instance_name: String,
    pub ban_set: BanSetTarget,
    pub journal_unit: String,
    pub journal_window_secs: u64,
    pub max_occurrence_count: u64,
    pub ban_time_secs: u64,
    pub ban_time_factor: f64,
    pub ban_time_max_secs: Option<u64>,
    pub regexp: Regex,
    pub sqlite_path: PathBuf,
    pub exclude_networks: Vec<Ipv4Cidr>,
}

/// Required keys for a full Instance document (presence and scalar types only).
#[derive(Deserialize)]
#[allow(dead_code)]
struct FullConfigPresence {
    instance_name: String,
    firewall: String,
    journal_unit: String,
    journal_window_secs: u64,
    max_occurrence_count: u64,
    ban_time_secs: u64,
    ban_time_factor: f64,
    regexp: String,
    sqlite_path: String,
}

/// Raw TOML shape before validation (all fields optional for partial patches).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawConfig {
    instance_name: Option<String>,
    firewall: Option<String>,
    nft_table: Option<String>,
    nft_set: Option<String>,
    ipset: Option<String>,
    journal_unit: Option<String>,
    journal_window_secs: Option<u64>,
    max_occurrence_count: Option<u64>,
    ban_time_secs: Option<u64>,
    ban_time_factor: Option<f64>,
    ban_time_max_secs: Option<u64>,
    regexp: Option<String>,
    sqlite_path: Option<String>,
    exclude_networks: Option<Vec<String>>,
}

/// Accumulated Instance config from argv and TOML patches (present keys only).
#[derive(Default, Debug, Clone)]
pub struct OptionBag {
    pub instance_name: Option<String>,
    pub firewall: Option<String>,
    pub nft_table: Option<String>,
    pub nft_set: Option<String>,
    pub ipset: Option<String>,
    pub journal_unit: Option<String>,
    pub journal_window_secs: Option<u64>,
    pub max_occurrence_count: Option<u64>,
    pub ban_time_secs: Option<u64>,
    pub ban_time_factor: Option<f64>,
    pub ban_time_max_secs: Option<u64>,
    pub regexp: Option<String>,
    pub sqlite_path: Option<String>,
    pub exclude_networks: Option<Vec<String>>,
    /// After TOML assigns `exclude_networks`, the next CLI push replaces the list.
    exclude_networks_cli_replace_next: bool,
}

impl OptionBag {
    /// Parse TOML text and merge only keys present in the document.
    pub fn apply_toml_text(&mut self, text: &str) -> Result<(), ConfigError> {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed == "{}" {
            return Ok(());
        }
        let raw: RawConfig = toml::from_str(text)?;
        self.apply_raw(raw);
        Ok(())
    }

    /// Merge only `Some` fields from a parsed raw config.
    pub(crate) fn apply_raw(&mut self, raw: RawConfig) {
        if let Some(v) = raw.instance_name {
            self.instance_name = Some(v);
        }
        if let Some(v) = raw.firewall {
            self.firewall = Some(v);
        }
        if let Some(v) = raw.nft_table {
            self.nft_table = Some(v);
        }
        if let Some(v) = raw.nft_set {
            self.nft_set = Some(v);
        }
        if let Some(v) = raw.ipset {
            self.ipset = Some(v);
        }
        if let Some(v) = raw.journal_unit {
            self.journal_unit = Some(v);
        }
        if let Some(v) = raw.journal_window_secs {
            self.journal_window_secs = Some(v);
        }
        if let Some(v) = raw.max_occurrence_count {
            self.max_occurrence_count = Some(v);
        }
        if let Some(v) = raw.ban_time_secs {
            self.ban_time_secs = Some(v);
        }
        if let Some(v) = raw.ban_time_factor {
            self.ban_time_factor = Some(v);
        }
        if let Some(v) = raw.ban_time_max_secs {
            self.ban_time_max_secs = Some(v);
        }
        if let Some(v) = raw.regexp {
            self.regexp = Some(v);
        }
        if let Some(v) = raw.sqlite_path {
            self.sqlite_path = Some(v);
        }
        if let Some(v) = raw.exclude_networks {
            self.exclude_networks = Some(v);
            self.exclude_networks_cli_replace_next = true;
        }
    }

    pub fn set_instance_name(&mut self, v: String) {
        self.instance_name = Some(v);
    }

    pub fn set_firewall(&mut self, v: String) {
        self.firewall = Some(v);
    }

    pub fn set_nft_table(&mut self, v: String) {
        self.nft_table = Some(v);
    }

    pub fn set_nft_set(&mut self, v: String) {
        self.nft_set = Some(v);
    }

    pub fn set_ipset(&mut self, v: String) {
        self.ipset = Some(v);
    }

    pub fn set_journal_unit(&mut self, v: String) {
        self.journal_unit = Some(v);
    }

    pub fn set_journal_window_secs(&mut self, v: u64) {
        self.journal_window_secs = Some(v);
    }

    pub fn set_max_occurrence_count(&mut self, v: u64) {
        self.max_occurrence_count = Some(v);
    }

    pub fn set_ban_time_secs(&mut self, v: u64) {
        self.ban_time_secs = Some(v);
    }

    pub fn set_ban_time_factor(&mut self, v: f64) {
        self.ban_time_factor = Some(v);
    }

    pub fn set_ban_time_max_secs(&mut self, v: u64) {
        self.ban_time_max_secs = Some(v);
    }

    pub fn set_regexp(&mut self, v: String) {
        self.regexp = Some(v);
    }

    pub fn set_sqlite_path(&mut self, v: String) {
        self.sqlite_path = Some(v);
    }

    /// Append a CIDR; after TOML assigned `exclude_networks`, the first push replaces the list.
    pub fn push_exclude_network(&mut self, cidr: String) {
        if self.exclude_networks_cli_replace_next {
            self.exclude_networks = Some(vec![cidr]);
            self.exclude_networks_cli_replace_next = false;
        } else {
            self.exclude_networks
                .get_or_insert_with(Vec::new)
                .push(cidr);
        }
    }

    /// Finalize merged argv/TOML for a specific `--command` (ADR-0014).
    pub fn finalize(&self, command: Command) -> Result<ValidatedConfig, ConfigError> {
        match command {
            Command::Exec => Ok(ValidatedConfig::Exec(Config::from_option_bag(self)?)),
            Command::History => Ok(ValidatedConfig::Ledger(self.finalize_ledger()?)),
            Command::Sync | Command::Active | Command::Unban => {
                Ok(ValidatedConfig::BanSet(self.finalize_ban_set()?))
            }
        }
    }

    fn finalize_ledger(&self) -> Result<LedgerInstance, ConfigError> {
        let instance_name = self
            .instance_name
            .clone()
            .ok_or(ConfigError::MissingKey("instance_name"))?;
        validate_instance_name(&instance_name)?;
        let sqlite_path = self
            .sqlite_path
            .clone()
            .ok_or(ConfigError::MissingKey("sqlite_path"))?;
        if sqlite_path.is_empty() {
            return Err(ConfigError::EmptySqlitePath);
        }
        Ok(LedgerInstance {
            instance_name,
            sqlite_path: PathBuf::from(sqlite_path),
        })
    }

    fn finalize_ban_set(&self) -> Result<BanSetInstance, ConfigError> {
        let ledger = self.finalize_ledger()?;
        let firewall = self
            .firewall
            .as_deref()
            .ok_or(ConfigError::MissingKey("firewall"))?;
        let ban_set = ban_set_from_raw(
            firewall,
            self.nft_table.as_deref(),
            self.nft_set.as_deref(),
            self.ipset.as_deref(),
        )?;
        Ok(BanSetInstance {
            instance_name: ledger.instance_name,
            sqlite_path: ledger.sqlite_path,
            ban_set,
        })
    }
}

/// Configuration load / validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error(
        "invalid instance_name {name:?}: must match ^[A-Za-z_][A-Za-z0-9_]*$ and be at most {INSTANCE_NAME_MAX_LEN} characters"
    )]
    InstanceName { name: String },
    #[error("journal_window_secs must be >= 1, got {0}")]
    JournalWindowSecs(u64),
    #[error("max_occurrence_count must be >= 1, got {0}")]
    MaxOccurrenceCount(u64),
    #[error("ban_time_secs must be >= 1, got {0}")]
    BanTimeSecs(u64),
    #[error("ban_time_factor must be >= 1.0, got {0}")]
    BanTimeFactor(f64),
    #[error("ban_time_max_secs must be >= 1 when set, got {0}")]
    BanTimeMaxSecs(u64),
    #[error("invalid regexp: {0}")]
    Regexp(#[from] regex::Error),
    #[error("regexp must define named capture group `ipv4`")]
    MissingIpv4Group,
    #[error("firewall must be \"nft\" or \"ipset\", got {0:?}")]
    InvalidFirewall(String),
    #[error("firewall = \"nft\" requires non-empty nft_table and nft_set")]
    MissingNftKeys,
    #[error("firewall = \"ipset\" requires non-empty ipset")]
    MissingIpsetKey,
    #[error("nft_table must not be empty")]
    EmptyNftTable,
    #[error("nft_set must not be empty")]
    EmptyNftSet,
    #[error("ipset must not be empty")]
    EmptyIpset,
    #[error("journal_unit must not be empty")]
    EmptyJournalUnit,
    #[error("sqlite_path must not be empty")]
    EmptySqlitePath,
    #[error("invalid exclude_networks entry {entry:?}: {source}")]
    ExcludeNetwork {
        entry: String,
        #[source]
        source: ParseIpv4CidrError,
    },
    #[error("missing required config key: {0}")]
    MissingKey(&'static str),
}

fn config_path_is_stdin(path: &Path) -> bool {
    path.as_os_str() == "-"
}

impl Config {
    /// Load and validate an Instance config from a TOML file or stdin when `path` is `-`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if config_path_is_stdin(path) {
            return Self::load_from_reader(io::stdin(), path);
        }
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    fn load_from_reader(mut reader: impl Read, path: &Path) -> Result<Self, ConfigError> {
        let mut text = String::new();
        reader
            .read_to_string(&mut text)
            .map_err(|source| ConfigError::Io {
                path: path.to_owned(),
                source,
            })?;
        Self::parse(&text)
    }

    /// Parse and validate Instance config TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let _: FullConfigPresence = toml::from_str(text)?;
        let raw: RawConfig = toml::from_str(text)?;
        Self::from_raw(raw)
    }

    /// Build a full Instance config from a merged [`OptionBag`] (all exec fields required).
    pub fn from_option_bag(bag: &OptionBag) -> Result<Self, ConfigError> {
        let raw = RawConfig {
            instance_name: bag.instance_name.clone(),
            firewall: bag.firewall.clone(),
            nft_table: bag.nft_table.clone(),
            nft_set: bag.nft_set.clone(),
            ipset: bag.ipset.clone(),
            journal_unit: bag.journal_unit.clone(),
            journal_window_secs: bag.journal_window_secs,
            max_occurrence_count: bag.max_occurrence_count,
            ban_time_secs: bag.ban_time_secs,
            ban_time_factor: bag.ban_time_factor,
            ban_time_max_secs: bag.ban_time_max_secs,
            regexp: bag.regexp.clone(),
            sqlite_path: bag.sqlite_path.clone(),
            exclude_networks: bag.exclude_networks.clone(),
        };
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let instance_name = raw
            .instance_name
            .ok_or(ConfigError::MissingKey("instance_name"))?;
        let firewall = raw.firewall.ok_or(ConfigError::MissingKey("firewall"))?;
        let journal_unit = raw
            .journal_unit
            .ok_or(ConfigError::MissingKey("journal_unit"))?;
        let journal_window_secs = raw
            .journal_window_secs
            .ok_or(ConfigError::MissingKey("journal_window_secs"))?;
        let max_occurrence_count = raw
            .max_occurrence_count
            .ok_or(ConfigError::MissingKey("max_occurrence_count"))?;
        let ban_time_secs = raw
            .ban_time_secs
            .ok_or(ConfigError::MissingKey("ban_time_secs"))?;
        let ban_time_factor = raw
            .ban_time_factor
            .ok_or(ConfigError::MissingKey("ban_time_factor"))?;
        let regexp_str = raw.regexp.ok_or(ConfigError::MissingKey("regexp"))?;
        let sqlite_path = raw
            .sqlite_path
            .ok_or(ConfigError::MissingKey("sqlite_path"))?;
        let ban_time_max_secs = raw.ban_time_max_secs;
        let exclude_networks = raw.exclude_networks.unwrap_or_default();

        validate_instance_name(&instance_name)?;

        if journal_unit.is_empty() {
            return Err(ConfigError::EmptyJournalUnit);
        }
        if sqlite_path.is_empty() {
            return Err(ConfigError::EmptySqlitePath);
        }

        if journal_window_secs < 1 {
            return Err(ConfigError::JournalWindowSecs(journal_window_secs));
        }
        if max_occurrence_count < 1 {
            return Err(ConfigError::MaxOccurrenceCount(max_occurrence_count));
        }
        if ban_time_secs < 1 {
            return Err(ConfigError::BanTimeSecs(ban_time_secs));
        }
        if !ban_time_factor.is_finite() || ban_time_factor < 1.0 {
            return Err(ConfigError::BanTimeFactor(ban_time_factor));
        }
        if let Some(max) = ban_time_max_secs
            && max < 1
        {
            return Err(ConfigError::BanTimeMaxSecs(max));
        }

        let regexp = Regex::new(&regexp_str)?;
        if !has_named_group(&regexp, "ipv4") {
            return Err(ConfigError::MissingIpv4Group);
        }

        let ban_set = ban_set_from_raw(
            &firewall,
            raw.nft_table.as_deref(),
            raw.nft_set.as_deref(),
            raw.ipset.as_deref(),
        )?;
        let exclude_networks = parse_exclude_networks(&exclude_networks)?;

        Ok(Self {
            instance_name,
            ban_set,
            journal_unit,
            journal_window_secs,
            max_occurrence_count,
            ban_time_secs,
            ban_time_factor,
            ban_time_max_secs,
            regexp,
            sqlite_path: PathBuf::from(sqlite_path),
            exclude_networks,
        })
    }
}

/// Build Ban Set from final `firewall`; opposite-backend keys are ignored (ADR-0014).
fn ban_set_from_raw(
    firewall: &str,
    nft_table: Option<&str>,
    nft_set: Option<&str>,
    ipset: Option<&str>,
) -> Result<BanSetTarget, ConfigError> {
    match firewall {
        "nft" => match (nft_table, nft_set) {
            (None, _) | (_, None) => Err(ConfigError::MissingNftKeys),
            (Some(""), _) => Err(ConfigError::EmptyNftTable),
            (_, Some("")) => Err(ConfigError::EmptyNftSet),
            (Some(table), Some(set)) => Ok(BanSetTarget::Nft {
                table: table.to_owned(),
                set: set.to_owned(),
            }),
        },
        "ipset" => match ipset {
            None => Err(ConfigError::MissingIpsetKey),
            Some("") => Err(ConfigError::EmptyIpset),
            Some(name) => Ok(BanSetTarget::Ipset {
                name: name.to_owned(),
            }),
        },
        other => Err(ConfigError::InvalidFirewall(other.to_owned())),
    }
}

fn validate_instance_name(name: &str) -> Result<(), ConfigError> {
    let valid = name.len() <= INSTANCE_NAME_MAX_LEN
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InstanceName {
            name: name.to_owned(),
        })
    }
}

fn has_named_group(re: &Regex, name: &str) -> bool {
    re.capture_names().flatten().any(|n| n == name)
}

fn parse_exclude_networks(entries: &[String]) -> Result<Vec<Ipv4Cidr>, ConfigError> {
    entries
        .iter()
        .map(|entry| {
            Ipv4Cidr::parse(entry).map_err(|source| ConfigError::ExcludeNetwork {
                entry: entry.clone(),
                source,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
