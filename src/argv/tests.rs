use super::*;

fn valid_toml_body() -> String {
    r#"
instance_name = "ssh"
ban_set = "nft:filter,crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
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
    assert_eq!(parsed.bag.ban_set.as_deref(), Some("nft:filter,crban_ssh"));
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

    let err = parse_args([
        OsString::from("crban"),
        OsString::from("--command"),
        OsString::from("exec"),
        OsString::from("--firewall"),
        OsString::from("nft"),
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
        "--ban_set",
        "nft:filter,crban_ssh",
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
fn later_ban_set_flag_replaces_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(dir.path(), "base.toml", &valid_toml_body());

    let (_, validated) = parse_and_finalize(&[
        "--command",
        "sync",
        "--config",
        &path,
        "--ban_set",
        "ipset:crban_ssh",
    ]);
    match validated {
        crate::config::ValidatedConfig::BanSet(inst) => {
            assert_eq!(
                inst.ban_set,
                crate::config::BanSetTarget::Ipset {
                    name: "crban_ssh".into(),
                }
            );
        }
        other => panic!("expected BanSet, got {other:?}"),
    }
}

#[test]
fn history_ignores_malformed_ban_set() {
    let (_, validated) = parse_and_finalize(&[
        "--command",
        "history",
        "--instance_name",
        "ssh",
        "--sqlite_path",
        "/var/lib/crban/ssh.db",
        "--ban_set",
        "nft",
    ]);
    assert!(matches!(
        validated,
        crate::config::ValidatedConfig::Ledger(_)
    ));
}

#[test]
fn help_text_lists_important_flags() {
    let help = help_text();
    for flag in [
        "--command",
        "--config",
        "--ipv4",
        "--instance_name",
        "--ban_set",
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
