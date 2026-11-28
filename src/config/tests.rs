use super::*;

fn valid_toml() -> String {
    r#"
instance_name = "ssh"
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
ban_time_max_secs = 86400
regexp = 'authentication failure; .* rhost=(?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "/var/lib/crban/ssh.db"
"#
    .to_owned()
}

fn valid_ipset_toml() -> String {
    r#"
instance_name = "ssh"
firewall = "ipset"
ipset = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
ban_time_max_secs = 86400
regexp = 'authentication failure; .* rhost=(?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "/var/lib/crban/ssh.db"
"#
    .to_owned()
}

#[test]
fn parse_valid_nft_example() {
    let cfg = Config::parse(&valid_toml()).unwrap();
    assert_eq!(cfg.instance_name, "ssh");
    assert_eq!(
        cfg.ban_set,
        BanSetTarget::Nft {
            table: "filter".into(),
            set: "crban_ssh".into(),
        }
    );
    assert_eq!(cfg.journal_unit, "ssh.service");
    assert_eq!(cfg.journal_window_secs, 600);
    assert_eq!(cfg.max_occurrence_count, 5);
    assert_eq!(cfg.ban_time_secs, 3600);
    assert!((cfg.ban_time_factor - 2.5).abs() < f64::EPSILON);
    assert_eq!(cfg.ban_time_max_secs, Some(86400));
    assert_eq!(cfg.sqlite_path, PathBuf::from("/var/lib/crban/ssh.db"));
    assert!(has_named_group(&cfg.regexp, "ipv4"));
    assert!(cfg.exclude_networks.is_empty());
}

#[test]
fn parse_ipset_firewall() {
    let cfg = Config::parse(&valid_ipset_toml()).unwrap();
    assert_eq!(
        cfg.ban_set,
        BanSetTarget::Ipset {
            name: "crban_ssh".into(),
        }
    );
}

#[test]
fn shipped_ssh_examples_parse_and_match_failed_password() {
    let nft = include_str!("../../examples/ssh-nft.toml");
    let ipset = include_str!("../../examples/ssh-ipset.toml");
    let half_day = include_str!("../../examples/ssh-ipset-half-day.toml");
    let hour = include_str!("../../examples/ssh-ipset-hour.toml");
    let cfg = Config::parse(nft).expect("ssh-nft.toml");
    let ipset_cfg = Config::parse(ipset).expect("ssh-ipset.toml");
    let half_day_cfg = Config::parse(half_day).expect("ssh-ipset-half-day.toml");
    let hour_cfg = Config::parse(hour).expect("ssh-ipset-hour.toml");
    assert_eq!(cfg.instance_name, "crban");
    assert_eq!(ipset_cfg.instance_name, "crban");
    assert_eq!(half_day_cfg.instance_name, "crban");
    assert_eq!(hour_cfg.instance_name, "crban");
    assert!((cfg.ban_time_factor - 2.5).abs() < f64::EPSILON);
    assert!((ipset_cfg.ban_time_factor - 2.5).abs() < f64::EPSILON);
    assert!((half_day_cfg.ban_time_factor - 2.5).abs() < f64::EPSILON);
    assert!((hour_cfg.ban_time_factor - 2.5).abs() < f64::EPSILON);
    assert_eq!(hour_cfg.journal_window_secs, 3600);
    assert_eq!(hour_cfg.max_occurrence_count, 1);
    assert_eq!(hour_cfg.ban_time_secs, 86400);
    assert_eq!(hour_cfg.ban_time_max_secs, Some(604800));
    assert_eq!(
        hour_cfg.sqlite_path,
        PathBuf::from("/var/lib/crban/ssh-hour.db")
    );
    assert_eq!(
        hour_cfg.ban_set,
        BanSetTarget::Ipset {
            name: "crban_ssh_hour".into(),
        }
    );
    assert!(hour_cfg.exclude_networks.is_empty());
    let line = "Failed password for root from 176.53.159.197 port 1758 ssh2";
    let caps = cfg
        .regexp
        .captures(line.as_bytes())
        .expect("match")
        .expect("Failed password line");
    assert_eq!(&caps["ipv4"], b"176.53.159.197");
    let hour_caps = hour_cfg
        .regexp
        .captures(line.as_bytes())
        .expect("match")
        .expect("Failed password line");
    assert_eq!(&hour_caps["ipv4"], b"176.53.159.197");
    assert!(
            cfg.regexp
                .captures(
                    b"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.148.10.157  user=root"
                )
                .expect("match")
                .is_none(),
            "PAM authentication failure lines must not match"
        );
}

#[test]
fn parse_without_optional_cap() {
    let mut text = valid_toml();
    text = text.replace("ban_time_max_secs = 86400\n", "");
    let cfg = Config::parse(&text).unwrap();
    assert_eq!(cfg.ban_time_max_secs, None);
}

#[test]
fn reject_bad_instance_names() {
    for name in ["", "1bad", "has-dash", "has.dot", "has space", "a/b"] {
        let text = valid_toml().replace("ssh", name);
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
    let text = valid_toml().replace("ssh", &long);
    assert!(matches!(
        Config::parse(&text).unwrap_err(),
        ConfigError::InstanceName { .. }
    ));
}

#[test]
fn accept_boundary_instance_name() {
    let name = format!("_{}", "a".repeat(INSTANCE_NAME_MAX_LEN - 1));
    assert_eq!(name.len(), INSTANCE_NAME_MAX_LEN);
    let text = valid_toml().replace("ssh", &name);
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
    let err = Config::parse(&with_field("ban_time_max_secs", "ban_time_max_secs = 0")).unwrap_err();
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
fn accept_pcre2_only_regexp_syntax() {
    for (pattern, line, want) in [
        (
            r"(?<=from )(?<ipv4>\d+(?:\.\d+){3}) port",
            "Failed password for root from 192.0.2.7 port 22",
            "192.0.2.7",
        ),
        (
            r"for (?!admin)\w+ from (?P<ipv4>\S+)",
            "Failed password for root from 192.0.2.8 port 22",
            "192.0.2.8",
        ),
    ] {
        let text = with_field("regexp", &format!("regexp = '{pattern}'"));
        let cfg = Config::parse(&text).expect(pattern);
        let caps = cfg
            .regexp
            .captures(line.as_bytes())
            .expect("match")
            .expect(pattern);
        assert_eq!(&caps["ipv4"], want.as_bytes());
    }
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

#[test]
fn reject_invalid_firewall() {
    let err = Config::parse(&with_field("firewall", "firewall = \"iptables\"")).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidFirewall(_)));
}

#[test]
fn reject_missing_firewall() {
    let text = valid_toml().replace("firewall = \"nft\"\n", "");
    assert!(matches!(
        Config::parse(&text).unwrap_err(),
        ConfigError::MissingKey("firewall")
    ));
}

#[test]
fn opposite_backend_keys_ignored_for_nft() {
    let mut text = valid_toml();
    text.insert_str(text.find("nft_table").unwrap(), "ipset = \"crban_ssh\"\n");
    let cfg = Config::parse(&text).unwrap();
    assert_eq!(
        cfg.ban_set,
        BanSetTarget::Nft {
            table: "filter".into(),
            set: "crban_ssh".into(),
        }
    );
}

#[test]
fn opposite_backend_keys_ignored_for_ipset() {
    let mut text = valid_ipset_toml();
    text.push_str("nft_table = \"filter\"\nnft_set = \"crban_ssh\"\n");
    let cfg = Config::parse(&text).unwrap();
    assert_eq!(
        cfg.ban_set,
        BanSetTarget::Ipset {
            name: "crban_ssh".into(),
        }
    );
}

#[test]
fn reject_missing_ipset_when_firewall_ipset() {
    let text = valid_ipset_toml().replace("ipset = \"crban_ssh\"\n", "");
    assert!(matches!(
        Config::parse(&text).unwrap_err(),
        ConfigError::MissingIpsetKey
    ));
}

#[test]
fn reject_empty_ipset_name() {
    let text = valid_ipset_toml().replace("ipset = \"crban_ssh\"", "ipset = \"\"");
    assert!(matches!(
        Config::parse(&text).unwrap_err(),
        ConfigError::EmptyIpset
    ));
}

#[test]
fn reject_missing_nft_keys_when_firewall_nft() {
    let text = r#"
instance_name = "ssh"
firewall = "nft"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
regexp = 'from (?<ipv4>\d+\.\d+\.\d+\.\d+)'
sqlite_path = "/var/lib/crban/ssh.db"
"#;
    assert!(matches!(
        Config::parse(text).unwrap_err(),
        ConfigError::MissingNftKeys
    ));
}

#[test]
fn exclude_networks_defaults_empty() {
    let cfg = Config::parse(&valid_toml()).unwrap();
    assert!(cfg.exclude_networks.is_empty());

    let mut text = valid_toml();
    text.push_str("exclude_networks = []\n");
    let cfg = Config::parse(&text).unwrap();
    assert!(cfg.exclude_networks.is_empty());
}

#[test]
fn parse_exclude_networks_valid() {
    let mut text = valid_toml();
    text.push_str(
        r#"exclude_networks = ["192.0.2.0/24", "10.0.0.0/8", "203.0.113.9/32"]
"#,
    );
    let cfg = Config::parse(&text).unwrap();
    assert_eq!(cfg.exclude_networks.len(), 3);
    assert!(cfg.exclude_networks[0].contains(crate::ipv4::parse_ipv4("192.0.2.44").unwrap()));
    assert!(cfg.exclude_networks[1].contains(crate::ipv4::parse_ipv4("10.1.2.3").unwrap()));
    assert!(cfg.exclude_networks[2].contains(crate::ipv4::parse_ipv4("203.0.113.9").unwrap()));
}

#[test]
fn reject_invalid_exclude_networks() {
    let mut text = valid_toml();
    text.push_str(
        r#"exclude_networks = ["192.0.2.1/24"]
"#,
    );
    let err = Config::parse(&text).unwrap_err();
    assert!(matches!(err, ConfigError::ExcludeNetwork { .. }));

    let mut text = valid_toml();
    text.push_str(
        r#"exclude_networks = ["192.0.2.1"]
"#,
    );
    let err = Config::parse(&text).unwrap_err();
    assert!(matches!(err, ConfigError::ExcludeNetwork { .. }));
}

#[test]
fn option_bag_apply_toml_present_keys_only() {
    let mut bag = OptionBag::default();
    bag.set_instance_name("base".into());
    bag.set_firewall("nft".into());
    bag.set_journal_window_secs(300);

    bag.apply_toml_text(
        r#"
instance_name = "patched"
ban_time_secs = 7200
"#,
    )
    .unwrap();

    assert_eq!(bag.instance_name.as_deref(), Some("patched"));
    assert_eq!(bag.firewall.as_deref(), Some("nft"));
    assert_eq!(bag.journal_window_secs, Some(300));
    assert_eq!(bag.ban_time_secs, Some(7200));
    assert!(bag.regexp.is_none());
}

#[test]
fn option_bag_apply_empty_toml_no_changes() {
    let mut bag = OptionBag::default();
    bag.set_instance_name("keep".into());
    bag.set_ban_time_secs(3600);

    bag.apply_toml_text("").unwrap();
    bag.apply_toml_text("{}").unwrap();
    bag.apply_toml_text("   \n  ").unwrap();

    assert_eq!(bag.instance_name.as_deref(), Some("keep"));
    assert_eq!(bag.ban_time_secs, Some(3600));
}

#[test]
fn option_bag_scalar_set_replaces() {
    let mut bag = OptionBag::default();
    bag.set_instance_name("first".into());
    bag.set_instance_name("second".into());
    assert_eq!(bag.instance_name.as_deref(), Some("second"));
}

#[test]
fn option_bag_exclude_networks_cli_append_without_toml() {
    let mut bag = OptionBag::default();
    bag.push_exclude_network("10.0.0.0/8".into());
    bag.push_exclude_network("192.0.2.0/24".into());
    assert_eq!(
        bag.exclude_networks,
        Some(vec!["10.0.0.0/8".into(), "192.0.2.0/24".into(),])
    );
}

#[test]
fn option_bag_exclude_networks_toml_then_cli_replace_then_append() {
    let mut bag = OptionBag::default();
    bag.apply_toml_text(
        r#"exclude_networks = ["10.0.0.0/8", "192.0.2.0/24"]
"#,
    )
    .unwrap();
    assert_eq!(
        bag.exclude_networks,
        Some(vec!["10.0.0.0/8".into(), "192.0.2.0/24".into(),])
    );

    bag.push_exclude_network("203.0.113.0/24".into());
    assert_eq!(bag.exclude_networks, Some(vec!["203.0.113.0/24".into()]));

    bag.push_exclude_network("198.51.100.0/24".into());
    assert_eq!(
        bag.exclude_networks,
        Some(vec!["203.0.113.0/24".into(), "198.51.100.0/24".into(),])
    );
}

#[test]
fn option_bag_exclude_networks_toml_empty_then_cli_replace() {
    let mut bag = OptionBag::default();
    bag.apply_toml_text(
        r#"exclude_networks = []
"#,
    )
    .unwrap();
    assert_eq!(bag.exclude_networks, Some(vec![]));

    bag.push_exclude_network("10.0.0.0/8".into());
    assert_eq!(bag.exclude_networks, Some(vec!["10.0.0.0/8".into()]));
}

#[test]
fn option_bag_sequential_toml_patches_last_wins() {
    let mut bag = OptionBag::default();
    bag.apply_toml_text(
        r#"instance_name = "first"
"#,
    )
    .unwrap();
    bag.apply_toml_text(
        r#"instance_name = "second"
"#,
    )
    .unwrap();
    assert_eq!(bag.instance_name.as_deref(), Some("second"));
}

fn lean_ban_set_bag() -> OptionBag {
    let mut bag = OptionBag::default();
    bag.set_instance_name("ssh".into());
    bag.set_firewall("nft".into());
    bag.set_nft_table("filter".into());
    bag.set_nft_set("crban_ssh".into());
    bag.set_sqlite_path("/var/lib/crban/ssh.db".into());
    bag
}

#[test]
fn finalize_history_requires_only_ledger_fields() {
    let mut bag = OptionBag::default();
    bag.set_instance_name("ssh".into());
    bag.set_sqlite_path("/var/lib/crban/ssh.db".into());
    bag.set_firewall("nft".into());
    bag.set_journal_unit("ssh.service".into());

    let validated = bag.finalize(crate::Command::History).unwrap();
    match validated {
        ValidatedConfig::Ledger(ledger) => {
            assert_eq!(ledger.instance_name, "ssh");
            assert_eq!(ledger.sqlite_path, PathBuf::from("/var/lib/crban/ssh.db"));
        }
        other => panic!("expected Ledger, got {other:?}"),
    }
}

#[test]
fn finalize_unban_succeeds_without_journal_or_regexp() {
    let bag = lean_ban_set_bag();
    let validated = bag.finalize(crate::Command::Unban).unwrap();
    match validated {
        ValidatedConfig::BanSet(inst) => {
            assert_eq!(inst.instance_name, "ssh");
            assert_eq!(
                inst.ban_set,
                BanSetTarget::Nft {
                    table: "filter".into(),
                    set: "crban_ssh".into(),
                }
            );
        }
        other => panic!("expected BanSet, got {other:?}"),
    }
}

#[test]
fn finalize_sync_succeeds_without_journal_or_regexp() {
    let bag = lean_ban_set_bag();
    assert!(matches!(
        bag.finalize(crate::Command::Sync).unwrap(),
        ValidatedConfig::BanSet(_)
    ));
}

#[test]
fn finalize_exec_requires_full_fields() {
    let bag = lean_ban_set_bag();
    let err = bag.finalize(crate::Command::Exec).unwrap_err();
    assert!(matches!(err, ConfigError::MissingKey("journal_unit")));
}

#[test]
fn finalize_ignores_stale_nft_keys_when_firewall_ipset() {
    let mut bag = OptionBag::default();
    bag.set_instance_name("ssh".into());
    bag.set_firewall("ipset".into());
    bag.set_ipset("crban_ssh".into());
    bag.set_nft_table("filter".into());
    bag.set_nft_set("stale".into());
    bag.set_sqlite_path("/var/lib/crban/ssh.db".into());

    let validated = bag.finalize(crate::Command::Sync).unwrap();
    match validated {
        ValidatedConfig::BanSet(inst) => {
            assert_eq!(
                inst.ban_set,
                BanSetTarget::Ipset {
                    name: "crban_ssh".into(),
                }
            );
        }
        other => panic!("expected BanSet, got {other:?}"),
    }
}

#[test]
fn finalize_ignores_stale_ipset_key_when_firewall_nft() {
    let mut bag = lean_ban_set_bag();
    bag.set_ipset("stale".into());

    let validated = bag.finalize(crate::Command::Active).unwrap();
    match validated {
        ValidatedConfig::BanSet(inst) => {
            assert_eq!(
                inst.ban_set,
                BanSetTarget::Nft {
                    table: "filter".into(),
                    set: "crban_ssh".into(),
                }
            );
        }
        other => panic!("expected BanSet, got {other:?}"),
    }
}

#[test]
fn finalize_missing_required_key_is_named() {
    let mut bag = lean_ban_set_bag();
    bag.firewall = None;
    let err = bag.finalize(crate::Command::Unban).unwrap_err();
    assert!(matches!(err, ConfigError::MissingKey("firewall")));
}

fn toml_without_instance_name() -> String {
    valid_toml().replace("instance_name = \"ssh\"\n", "")
}

#[test]
fn omitted_instance_name_defaults_to_crban() {
    let mut history = OptionBag::default();
    history.set_sqlite_path("/var/lib/crban/ssh.db".into());
    match history.finalize(crate::Command::History).unwrap() {
        ValidatedConfig::Ledger(ledger) => assert_eq!(ledger.instance_name, "crban"),
        other => panic!("expected Ledger, got {other:?}"),
    }

    let mut sync = lean_ban_set_bag();
    sync.instance_name = None;
    match sync.finalize(crate::Command::Sync).unwrap() {
        ValidatedConfig::BanSet(inst) => assert_eq!(inst.instance_name, "crban"),
        other => panic!("expected BanSet, got {other:?}"),
    }

    let mut exec = OptionBag::default();
    exec.apply_toml_text(&toml_without_instance_name()).unwrap();
    match exec.finalize(crate::Command::Exec).unwrap() {
        ValidatedConfig::Exec(cfg) => assert_eq!(cfg.instance_name, "crban"),
        other => panic!("expected Exec, got {other:?}"),
    }
}

#[test]
fn parse_omitted_instance_name_defaults_to_crban() {
    let cfg = Config::parse(&toml_without_instance_name()).unwrap();
    assert_eq!(cfg.instance_name, "crban");
}

#[test]
fn reject_explicit_empty_instance_name() {
    let text = valid_toml().replace("instance_name = \"ssh\"", "instance_name = \"\"");
    let err = Config::parse(&text).unwrap_err();
    assert!(matches!(err, ConfigError::InstanceName { .. }));

    let mut bag = lean_ban_set_bag();
    bag.set_instance_name(String::new());
    let err = bag.finalize(crate::Command::History).unwrap_err();
    assert!(matches!(err, ConfigError::InstanceName { .. }));
}
