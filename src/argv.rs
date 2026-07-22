//! Left-to-right argv walker for positional config merge (ADR-0014).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};

use thiserror::Error;

use crate::Command;
use crate::config::{ConfigError, OptionBag};

/// Outcome of parsing argv (before building a full [`crate::config::Config`]).
#[derive(Debug, Clone)]
pub enum ParseOutcome {
    Help,
    Version,
    Parsed(Box<ParsedArgv>),
}

/// Merged argv state after a successful walk.
#[derive(Debug, Clone)]
pub struct ParsedArgv {
    pub command: Command,
    pub ipv4: Option<String>,
    pub bag: OptionBag,
}

/// argv parse errors.
#[derive(Debug, Error)]
pub enum ArgvError {
    #[error("unknown flag: {0}")]
    UnknownFlag(String),
    #[error("missing value for flag {0}")]
    MissingValue(String),
    #[error("--command is required")]
    MissingCommand,
    #[error("invalid --command value: {0}")]
    InvalidCommand(String),
    #[error("--ipv4 is only valid with --command unban")]
    Ipv4WithNonUnban,
    #[error("--ipv4 is required with --command unban")]
    MissingIpv4,
    #[error("at most one --config - (stdin) per invocation")]
    StdinConfigTwice,
    #[error("invalid numeric value for {flag}: {value}")]
    InvalidNumber { flag: String, value: String },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("failed to read config {path}: {source}")]
    ConfigIo {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Walk argv left-to-right and merge into an [`OptionBag`].
///
/// Reads process stdin when `--config -` appears. Prefer
/// [`parse_args_with_stdin`] in tests so they do not block on a pipe.
pub fn parse_args<I>(args: I) -> Result<ParseOutcome, ArgvError>
where
    I: IntoIterator<Item = OsString>,
{
    parse_args_with_stdin(args, io::stdin())
}

/// Like [`parse_args`], but reads `--config -` from `stdin` instead of process stdin.
pub fn parse_args_with_stdin<I, R>(args: I, mut stdin: R) -> Result<ParseOutcome, ArgvError>
where
    I: IntoIterator<Item = OsString>,
    R: Read,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let mut command = None;
    let mut ipv4 = None;
    let mut bag = OptionBag::default();
    let mut stdin_config_used = false;

    while let Some(arg_os) = iter.next() {
        let arg = arg_os.to_string_lossy();
        if arg == "-h" || arg == "--help" {
            return Ok(ParseOutcome::Help);
        }
        if arg == "--version" {
            return Ok(ParseOutcome::Version);
        }
        if !arg.starts_with("--") {
            return Err(ArgvError::UnknownFlag(arg.into_owned()));
        }

        let (name, inline_value) = split_long_flag(&arg);
        if !is_known_flag(name) {
            return Err(ArgvError::UnknownFlag(format!("--{name}")));
        }
        let value = match inline_value {
            Some(v) => v.to_owned(),
            None => next_value(&mut iter, name)?.to_string_lossy().into_owned(),
        };

        match name {
            "command" => {
                command = Some(parse_command(&value)?);
            }
            "ipv4" => {
                ipv4 = Some(value);
            }
            "config" => {
                if value == "-" {
                    if stdin_config_used {
                        return Err(ArgvError::StdinConfigTwice);
                    }
                    stdin_config_used = true;
                    let text = read_config_from(&mut stdin)?;
                    bag.apply_toml_text(&text)?;
                } else {
                    let text =
                        fs::read_to_string(&value).map_err(|source| ArgvError::ConfigIo {
                            path: value.clone(),
                            source,
                        })?;
                    bag.apply_toml_text(&text)?;
                }
            }
            "instance_name" => bag.set_instance_name(value),
            "firewall" => bag.set_firewall(value),
            "nft_table" => bag.set_nft_table(value),
            "nft_set" => bag.set_nft_set(value),
            "ipset" => bag.set_ipset(value),
            "journal_unit" => bag.set_journal_unit(value),
            "journal_window_secs" => {
                bag.set_journal_window_secs(parse_u64(name, &value)?);
            }
            "max_occurrence_count" => {
                bag.set_max_occurrence_count(parse_u64(name, &value)?);
            }
            "ban_time_secs" => {
                bag.set_ban_time_secs(parse_u64(name, &value)?);
            }
            "ban_time_factor" => {
                bag.set_ban_time_factor(parse_f64(name, &value)?);
            }
            "ban_time_max_secs" => {
                bag.set_ban_time_max_secs(parse_u64(name, &value)?);
            }
            "regexp" => bag.set_regexp(value),
            "sqlite_path" => bag.set_sqlite_path(value),
            "exclude_networks" => bag.push_exclude_network(value),
            _ => unreachable!("validated by is_known_flag"),
        }
    }

    let command = command.ok_or(ArgvError::MissingCommand)?;
    if ipv4.is_some() && command != Command::Unban {
        return Err(ArgvError::Ipv4WithNonUnban);
    }
    if command == Command::Unban && ipv4.is_none() {
        return Err(ArgvError::MissingIpv4);
    }

    Ok(ParseOutcome::Parsed(Box::new(ParsedArgv {
        command,
        ipv4,
        bag,
    })))
}

/// Help text printed for `--help` / `-h`.
pub fn help_text() -> &'static str {
    concat!(
        "crban — timer-driven IPv4 ban agent for nftables or ipset Ban Sets\n",
        "\n",
        "Usage: crban --command <exec|sync|active|history|unban> [options]\n",
        "\n",
        "Options:\n",
        "  --command <NAME>           Command to run (required)\n",
        "  --config <PATH>            TOML patch (optional, repeatable; `-` reads stdin once)\n",
        "  --ipv4 <ADDR>              IPv4 to unban (required with --command unban)\n",
        "  --instance_name <NAME>     Instance name\n",
        "  --firewall <nft|ipset>     Ban Set backend\n",
        "  --nft_table <TABLE>        nftables table (firewall=nft)\n",
        "  --nft_set <SET>            nftables set (firewall=nft)\n",
        "  --ipset <NAME>             ipset name (firewall=ipset)\n",
        "  --journal_unit <UNIT>      systemd journal unit\n",
        "  --journal_window_secs <N>  Journal lookback window\n",
        "  --max_occurrence_count <N> Occurrences before ban\n",
        "  --ban_time_secs <N>        Base ban duration\n",
        "  --ban_time_factor <N>      Ban duration multiplier\n",
        "  --ban_time_max_secs <N>    Maximum ban duration\n",
        "  --regexp <PATTERN>         Journal match regexp (named `ipv4` group)\n",
        "  --sqlite_path <PATH>       Ban Ledger SQLite path\n",
        "  --exclude_networks <CIDR>  Excluded network (repeatable)\n",
        "  -h, --help                 Print help\n",
        "  --version                  Print version\n",
    )
}

/// Version string for `--version`.
pub fn version_text() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn is_known_flag(name: &str) -> bool {
    matches!(
        name,
        "command"
            | "ipv4"
            | "config"
            | "instance_name"
            | "firewall"
            | "nft_table"
            | "nft_set"
            | "ipset"
            | "journal_unit"
            | "journal_window_secs"
            | "max_occurrence_count"
            | "ban_time_secs"
            | "ban_time_factor"
            | "ban_time_max_secs"
            | "regexp"
            | "sqlite_path"
            | "exclude_networks"
    )
}

fn split_long_flag(arg: &str) -> (&str, Option<&str>) {
    let body = &arg[2..];
    match body.find('=') {
        Some(eq) => (&body[..eq], Some(&body[eq + 1..])),
        None => (body, None),
    }
}

fn next_value<I>(iter: &mut I, flag: &str) -> Result<OsString, ArgvError>
where
    I: Iterator<Item = OsString>,
{
    iter.next()
        .ok_or_else(|| ArgvError::MissingValue(format!("--{flag}")))
}

fn parse_command(value: &str) -> Result<Command, ArgvError> {
    value
        .parse()
        .map_err(|()| ArgvError::InvalidCommand(value.to_owned()))
}

fn parse_u64(flag: &str, value: &str) -> Result<u64, ArgvError> {
    value.parse().map_err(|_| ArgvError::InvalidNumber {
        flag: format!("--{flag}"),
        value: value.to_owned(),
    })
}

fn parse_f64(flag: &str, value: &str) -> Result<f64, ArgvError> {
    value.parse().map_err(|_| ArgvError::InvalidNumber {
        flag: format!("--{flag}"),
        value: value.to_owned(),
    })
}

fn read_config_from(reader: &mut impl Read) -> Result<String, ArgvError> {
    let mut text = String::new();
    reader
        .read_to_string(&mut text)
        .map_err(|source| ArgvError::ConfigIo {
            path: "-".to_owned(),
            source,
        })?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml_body() -> String {
        r#"
instance_name = "ssh"
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.0
regexp = 'authentication failure; .* rhost=(?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "/var/lib/crban/ssh.db"
"#
        .to_owned()
    }

    fn write_config(dir: &std::path::Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn parse(args: &[&str]) -> ParsedArgv {
        let mut os_args = vec![OsString::from("crban")];
        os_args.extend(args.iter().map(|s| OsString::from(*s)));
        match parse_args(os_args).unwrap() {
            ParseOutcome::Parsed(parsed) => *parsed,
            other => panic!("expected Parsed, got {other:?}"),
        }
    }

    fn parse_and_finalize(args: &[&str]) -> (ParsedArgv, crate::config::ValidatedConfig) {
        let parsed = parse(args);
        let validated = parsed.bag.finalize(parsed.command).unwrap();
        (parsed, validated)
    }

    #[test]
    fn flag_after_config_overrides_toml_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "base.toml", &valid_toml_body());

        let parsed = parse(&[
            "--command",
            "exec",
            "--config",
            &path,
            "--instance_name",
            "cli_override",
        ]);
        assert_eq!(parsed.bag.instance_name.as_deref(), Some("cli_override"));
        assert_eq!(parsed.bag.firewall.as_deref(), Some("nft"));
    }

    #[test]
    fn flag_before_config_loses_to_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "base.toml", &valid_toml_body());

        let parsed = parse(&[
            "--command",
            "exec",
            "--instance_name",
            "cli_loser",
            "--config",
            &path,
        ]);
        assert_eq!(parsed.bag.instance_name.as_deref(), Some("ssh"));
    }

    #[test]
    fn multiple_config_last_wins_per_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = write_config(dir.path(), "first.toml", r#"instance_name = "first""#);
        let second = write_config(dir.path(), "second.toml", r#"instance_name = "second""#);

        let parsed = parse(&["--command", "exec", "--config", &first, "--config", &second]);
        assert_eq!(parsed.bag.instance_name.as_deref(), Some("second"));
    }

    #[test]
    fn second_stdin_config_errors() {
        // Injected stdin: real process stdin blocks under `cargo test`.
        let err = parse_args_with_stdin(
            [
                OsString::from("crban"),
                OsString::from("--command"),
                OsString::from("exec"),
                OsString::from("--config"),
                OsString::from("-"),
                OsString::from("--config"),
                OsString::from("-"),
            ],
            io::Cursor::new(b""),
        )
        .unwrap_err();
        assert!(matches!(err, ArgvError::StdinConfigTwice));
    }

    #[test]
    fn unknown_flag_errors() {
        let err = parse_args([
            OsString::from("crban"),
            OsString::from("--command"),
            OsString::from("exec"),
            OsString::from("--not-a-flag"),
        ])
        .unwrap_err();
        assert!(matches!(err, ArgvError::UnknownFlag(_)));
    }

    #[test]
    fn exclude_networks_replace_then_append_after_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut body = valid_toml_body();
        body.push_str(
            r#"exclude_networks = ["10.0.0.0/8", "192.0.2.0/24"]
"#,
        );
        let path = write_config(dir.path(), "with_exclude.toml", &body);

        let parsed = parse(&[
            "--command",
            "exec",
            "--config",
            &path,
            "--exclude_networks",
            "203.0.113.0/24",
            "--exclude_networks",
            "198.51.100.0/24",
        ]);
        assert_eq!(
            parsed.bag.exclude_networks,
            Some(vec!["203.0.113.0/24".into(), "198.51.100.0/24".into(),])
        );
    }

    #[test]
    fn flag_equals_form_sets_scalar() {
        let parsed = parse(&["--command=exec", "--instance_name=from_eq"]);
        assert_eq!(parsed.bag.instance_name.as_deref(), Some("from_eq"));
    }

    #[test]
    fn missing_command_errors() {
        let err = parse_args([
            OsString::from("crban"),
            OsString::from("--instance_name"),
            OsString::from("x"),
        ])
        .unwrap_err();
        assert!(matches!(err, ArgvError::MissingCommand));
    }

    #[test]
    fn ipv4_only_valid_with_unban() {
        let err = parse_args([
            OsString::from("crban"),
            OsString::from("--command"),
            OsString::from("exec"),
            OsString::from("--ipv4"),
            OsString::from("192.0.2.1"),
        ])
        .unwrap_err();
        assert!(matches!(err, ArgvError::Ipv4WithNonUnban));
    }

    #[test]
    fn unban_requires_ipv4() {
        let err = parse_args([
            OsString::from("crban"),
            OsString::from("--command"),
            OsString::from("unban"),
        ])
        .unwrap_err();
        assert!(matches!(err, ArgvError::MissingIpv4));
    }

    #[test]
    fn help_and_version_outcomes() {
        assert!(matches!(
            parse_args([OsString::from("crban"), OsString::from("--help")]).unwrap(),
            ParseOutcome::Help
        ));
        assert!(matches!(
            parse_args([OsString::from("crban"), OsString::from("-h")]).unwrap(),
            ParseOutcome::Help
        ));
        assert!(matches!(
            parse_args([OsString::from("crban"), OsString::from("--version")]).unwrap(),
            ParseOutcome::Version
        ));
    }

    #[test]
    fn parse_and_finalize_lean_history_succeeds() {
        let (_, validated) = parse_and_finalize(&[
            "--command",
            "history",
            "--instance_name",
            "ssh",
            "--sqlite_path",
            "/var/lib/crban/ssh.db",
        ]);
        match validated {
            crate::config::ValidatedConfig::Ledger(ledger) => {
                assert_eq!(ledger.instance_name, "ssh");
                assert_eq!(
                    ledger.sqlite_path,
                    std::path::PathBuf::from("/var/lib/crban/ssh.db")
                );
            }
            other => panic!("expected Ledger, got {other:?}"),
        }
    }

    #[test]
    fn parse_and_finalize_lean_unban_succeeds() {
        let (_, validated) = parse_and_finalize(&[
            "--command",
            "unban",
            "--instance_name",
            "ssh",
            "--firewall",
            "nft",
            "--nft_table",
            "filter",
            "--nft_set",
            "crban_ssh",
            "--sqlite_path",
            "/var/lib/crban/ssh.db",
            "--ipv4",
            "192.0.2.1",
        ]);
        match validated {
            crate::config::ValidatedConfig::BanSet(inst) => {
                assert_eq!(inst.instance_name, "ssh");
                assert_eq!(
                    inst.ban_set,
                    crate::config::BanSetTarget::Nft {
                        table: "filter".into(),
                        set: "crban_ssh".into(),
                    }
                );
            }
            other => panic!("expected BanSet, got {other:?}"),
        }
    }

    #[test]
    fn parse_and_finalize_exec_cli_overrides_config_journal_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "exec.toml", &valid_toml_body());

        let (_, validated) = parse_and_finalize(&[
            "--command",
            "exec",
            "--config",
            &path,
            "--journal_window_secs",
            "900",
        ]);
        match validated {
            crate::config::ValidatedConfig::Exec(cfg) => {
                assert_eq!(cfg.journal_window_secs, 900);
                assert_eq!(cfg.instance_name, "ssh");
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    #[test]
    fn parse_and_finalize_partial_second_config_overrides_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_config(dir.path(), "base.toml", &valid_toml_body());
        let patch = write_config(
            dir.path(),
            "patch.toml",
            r#"ban_time_secs = 7200
"#,
        );

        let (_, validated) =
            parse_and_finalize(&["--command", "exec", "--config", &base, "--config", &patch]);
        match validated {
            crate::config::ValidatedConfig::Exec(cfg) => {
                assert_eq!(cfg.ban_time_secs, 7200);
                assert_eq!(cfg.journal_window_secs, 600);
                assert_eq!(cfg.instance_name, "ssh");
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    #[test]
    fn parse_and_finalize_stale_opposite_ban_set_keys_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut body = valid_toml_body();
        body.push_str("ipset = \"stale_ipset\"\n");
        let path = write_config(dir.path(), "with_stale_ipset.toml", &body);

        let (_, validated) = parse_and_finalize(&["--command", "sync", "--config", &path]);
        match validated {
            crate::config::ValidatedConfig::BanSet(inst) => {
                assert_eq!(
                    inst.ban_set,
                    crate::config::BanSetTarget::Nft {
                        table: "filter".into(),
                        set: "crban_ssh".into(),
                    }
                );
            }
            other => panic!("expected BanSet, got {other:?}"),
        }
    }

    #[test]
    fn help_text_lists_important_flags() {
        let help = help_text();
        for flag in [
            "--command",
            "--config",
            "--ipv4",
            "--instance_name",
            "--firewall",
            "--nft_table",
            "--nft_set",
            "--ipset",
            "--journal_unit",
            "--journal_window_secs",
            "--sqlite_path",
            "--exclude_networks",
            "--help",
            "--version",
        ] {
            assert!(help.contains(flag), "help missing {flag}");
        }
    }
}
