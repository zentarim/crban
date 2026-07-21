//! crban CLI entry point.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use log::error;

use crban::{Command, parse_ipv4, run_command};

#[derive(Debug, Parser)]
#[command(
    name = "crban",
    about = "Ban runner for Ban Sets (nftables or ipset) from journal matches"
)]
struct Cli {
    /// Command to run (`exec`, `sync`, `active`, `history`, or `unban`)
    #[arg(long, value_enum)]
    command: Command,

    /// Filesystem path to the Instance TOML, or `-` to read from stdin
    #[arg(long, value_name = "PATH")]
    config: PathBuf,

    /// IPv4 address to Unban (required with `--command unban`)
    #[arg(long, value_name = "ADDR", required_if_eq("command", "unban"))]
    ipv4: Option<String>,
}

fn main() -> ExitCode {
    // Compact lines for journald/systemd, which already stamp each record.
    // Default write style is never: journal capture does not want ANSI codes.
    env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("info")
            .default_write_style_or("never"),
    )
    .target(env_logger::Target::Stderr)
    .format(|buf, record| {
        let style = buf.default_level_style(record.level());
        writeln!(buf, "{style}{}{style:#}: {}", record.level(), record.args())
    })
    .init();

    let cli = Cli::parse();
    if cli.ipv4.is_some() && cli.command != Command::Unban {
        error!("--ipv4 is only valid with --command unban");
        return ExitCode::FAILURE;
    }

    let ipv4 = match cli.ipv4 {
        None => None,
        Some(s) => match parse_ipv4(&s) {
            Ok(n) => Some(n),
            Err(err) => {
                error!("{err}");
                return ExitCode::FAILURE;
            }
        },
    };

    match run_command(cli.command, &cli.config, ipv4) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}
