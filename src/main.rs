//! crban CLI entry point.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use log::error;

use crban::{Command, run_command};

#[derive(Debug, Parser)]
#[command(
    name = "crban",
    about = "Ban runner for Ban Sets (nftables or ipset) from journal matches"
)]
struct Cli {
    /// Command to run (`exec`, `sync`, `active`, or `history`)
    #[arg(long, value_enum)]
    command: Command,

    /// Filesystem path to the Instance TOML, or `-` to read from stdin
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

fn main() -> ExitCode {
    // Compact lines for journald/systemd, which already stamp each record.
    // Default write style is never: journal capture does not want ANSI codes.
    env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("warn")
            .default_write_style_or("never"),
    )
    .target(env_logger::Target::Stderr)
    .format(|buf, record| {
        let style = buf.default_level_style(record.level());
        writeln!(buf, "{style}{}{style:#}: {}", record.level(), record.args())
    })
    .init();

    let cli = Cli::parse();
    match run_command(cli.command, &cli.config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}
