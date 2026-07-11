//! crban CLI entry point.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use log::error;

use crban::run;

#[derive(Debug, Parser)]
#[command(
    name = "crban",
    about = "Ban runner for nftables sets from journal matches"
)]
struct Cli {
    /// Path to the Instance TOML config file
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .target(env_logger::Target::Stderr)
        .init();

    let cli = Cli::parse();
    match run(&cli.config) {
        Ok(_stats) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}
