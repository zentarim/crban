//! Instance TOML load and validation (SPEC §4 / §10.1).

use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

/// Maximum length of `instance_name` (SPEC §4).
pub const INSTANCE_NAME_MAX_LEN: usize = 64;

/// Validated Instance configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub instance_name: String,
    pub nft_table: String,
    pub nft_set: String,
    pub journal_unit: String,
    pub journal_window_secs: u64,
    pub max_occurrence_count: u64,
    pub ban_time_secs: u64,
    pub ban_time_factor: f64,
    pub ban_time_max_secs: Option<u64>,
    pub regexp: Regex,
    pub sqlite_path: PathBuf,
}

/// Raw TOML shape before validation.
#[derive(Debug, Deserialize)]
struct RawConfig {
    instance_name: String,
    nft_table: String,
    nft_set: String,
    journal_unit: String,
    journal_window_secs: u64,
    max_occurrence_count: u64,
    ban_time_secs: u64,
    ban_time_factor: f64,
    ban_time_max_secs: Option<u64>,
    regexp: String,
    sqlite_path: String,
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
    #[error("nft_table must not be empty")]
    EmptyNftTable,
    #[error("nft_set must not be empty")]
    EmptyNftSet,
    #[error("journal_unit must not be empty")]
    EmptyJournalUnit,
    #[error("sqlite_path must not be empty")]
    EmptySqlitePath,
}

impl Config {
    /// Load and validate an Instance config from a TOML file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Parse and validate Instance config TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        validate_instance_name(&raw.instance_name)?;

        if raw.nft_table.is_empty() {
            return Err(ConfigError::EmptyNftTable);
        }
        if raw.nft_set.is_empty() {
            return Err(ConfigError::EmptyNftSet);
        }
        if raw.journal_unit.is_empty() {
            return Err(ConfigError::EmptyJournalUnit);
        }
        if raw.sqlite_path.is_empty() {
            return Err(ConfigError::EmptySqlitePath);
        }

        if raw.journal_window_secs < 1 {
            return Err(ConfigError::JournalWindowSecs(raw.journal_window_secs));
        }
        if raw.max_occurrence_count < 1 {
            return Err(ConfigError::MaxOccurrenceCount(raw.max_occurrence_count));
        }
        if raw.ban_time_secs < 1 {
            return Err(ConfigError::BanTimeSecs(raw.ban_time_secs));
        }
        if !raw.ban_time_factor.is_finite() || raw.ban_time_factor < 1.0 {
            return Err(ConfigError::BanTimeFactor(raw.ban_time_factor));
        }
        if let Some(max) = raw.ban_time_max_secs
            && max < 1
        {
            return Err(ConfigError::BanTimeMaxSecs(max));
        }

        let regexp = Regex::new(&raw.regexp)?;
        if !has_named_group(&regexp, "ipv4") {
            return Err(ConfigError::MissingIpv4Group);
        }

        Ok(Self {
            instance_name: raw.instance_name,
            nft_table: raw.nft_table,
            nft_set: raw.nft_set,
            journal_unit: raw.journal_unit,
            journal_window_secs: raw.journal_window_secs,
            max_occurrence_count: raw.max_occurrence_count,
            ban_time_secs: raw.ban_time_secs,
            ban_time_factor: raw.ban_time_factor,
            ban_time_max_secs: raw.ban_time_max_secs,
            regexp,
            sqlite_path: PathBuf::from(raw.sqlite_path),
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> String {
        r#"
instance_name = "sshd"
nft_table = "filter"
nft_set = "crban_sshd"
journal_unit = "sshd.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.0
ban_time_max_secs = 86400
regexp = 'Failed password for .* from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "/var/lib/crban/crban.db"
"#
        .to_owned()
    }

    #[test]
    fn parse_valid_example() {
        let cfg = Config::parse(&valid_toml()).unwrap();
        assert_eq!(cfg.instance_name, "sshd");
        assert_eq!(cfg.nft_table, "filter");
        assert_eq!(cfg.nft_set, "crban_sshd");
        assert_eq!(cfg.journal_unit, "sshd.service");
        assert_eq!(cfg.journal_window_secs, 600);
        assert_eq!(cfg.max_occurrence_count, 5);
        assert_eq!(cfg.ban_time_secs, 3600);
        assert!((cfg.ban_time_factor - 2.0).abs() < f64::EPSILON);
        assert_eq!(cfg.ban_time_max_secs, Some(86400));
        assert_eq!(cfg.sqlite_path, PathBuf::from("/var/lib/crban/crban.db"));
        assert!(has_named_group(&cfg.regexp, "ipv4"));
    }

    #[test]
    fn parse_without_optional_cap() {
        let mut text = valid_toml();
        text = text.replace("ban_time_max_secs = 86400\n", "");
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.ban_time_max_secs, None);
    }

    #[test]
    fn load_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshd.toml");
        fs::write(&path, valid_toml()).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.instance_name, "sshd");
    }

    #[test]
    fn reject_missing_file() {
        let err = Config::load(Path::new("/no/such/crban-config.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    #[test]
    fn reject_bad_instance_names() {
        for name in ["", "1bad", "has-dash", "has.dot", "has space", "a/b"] {
            let text = valid_toml().replace("sshd", name);
            let err = Config::parse(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::InstanceName { .. }),
                "expected InstanceName for {name:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn reject_instance_name_too_long() {
        let long = "a".repeat(INSTANCE_NAME_MAX_LEN + 1);
        let text = valid_toml().replace("sshd", &long);
        assert!(matches!(
            Config::parse(&text).unwrap_err(),
            ConfigError::InstanceName { .. }
        ));
    }

    #[test]
    fn accept_boundary_instance_name() {
        let name = format!("_{}", "a".repeat(INSTANCE_NAME_MAX_LEN - 1));
        assert_eq!(name.len(), INSTANCE_NAME_MAX_LEN);
        let text = valid_toml().replace("sshd", &name);
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.instance_name, name);
    }

    fn with_field(key: &str, value_line: &str) -> String {
        let mut text = valid_toml();
        for line in valid_toml().lines() {
            if line.trim_start().starts_with(key) {
                text = text.replace(line, value_line);
                break;
            }
        }
        text
    }

    #[test]
    fn reject_zero_journal_window() {
        let err = Config::parse(&with_field(
            "journal_window_secs",
            "journal_window_secs = 0",
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::JournalWindowSecs(0)));
    }

    #[test]
    fn reject_zero_max_occurrence() {
        let err = Config::parse(&with_field(
            "max_occurrence_count",
            "max_occurrence_count = 0",
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::MaxOccurrenceCount(0)));
    }

    #[test]
    fn reject_zero_ban_time() {
        let err = Config::parse(&with_field("ban_time_secs", "ban_time_secs = 0")).unwrap_err();
        assert!(matches!(err, ConfigError::BanTimeSecs(0)));
    }

    #[test]
    fn reject_zero_ban_time_max() {
        let err =
            Config::parse(&with_field("ban_time_max_secs", "ban_time_max_secs = 0")).unwrap_err();
        assert!(matches!(err, ConfigError::BanTimeMaxSecs(0)));
    }

    #[test]
    fn reject_ban_time_factor_below_one() {
        let text = with_field("ban_time_factor", "ban_time_factor = 0.9");
        assert!(matches!(
            Config::parse(&text).unwrap_err(),
            ConfigError::BanTimeFactor(_)
        ));
    }

    #[test]
    fn reject_nan_ban_time_factor() {
        let text = with_field("ban_time_factor", "ban_time_factor = nan");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn reject_regexp_without_ipv4_group() {
        let text = with_field(
            "regexp",
            "regexp = 'Failed password for .* from (?<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)'",
        );
        assert!(matches!(
            Config::parse(&text).unwrap_err(),
            ConfigError::MissingIpv4Group
        ));
    }

    #[test]
    fn reject_invalid_regexp() {
        let text = with_field("regexp", "regexp = '(?<ipv4>['");
        assert!(matches!(
            Config::parse(&text).unwrap_err(),
            ConfigError::Regexp(_)
        ));
    }

    #[test]
    fn reject_empty_nft_table() {
        let err = Config::parse(&with_field("nft_table", "nft_table = \"\"")).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyNftTable));
    }

    #[test]
    fn reject_empty_nft_set() {
        let err = Config::parse(&with_field("nft_set", "nft_set = \"\"")).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyNftSet));
    }

    #[test]
    fn reject_empty_journal_unit() {
        let err = Config::parse(&with_field("journal_unit", "journal_unit = \"\"")).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyJournalUnit));
    }

    #[test]
    fn reject_empty_sqlite_path() {
        let err = Config::parse(&with_field("sqlite_path", "sqlite_path = \"\"")).unwrap_err();
        assert!(matches!(err, ConfigError::EmptySqlitePath));
    }
}
