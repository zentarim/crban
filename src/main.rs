//! crban CLI entry point.

use std::io::Write;
use std::process::ExitCode;

use log::error;

use crban::{ParseOutcome, help_text, parse_args, parse_ipv4, run_command, version_text};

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

    let parsed = match parse_args(std::env::args_os()) {
        Ok(ParseOutcome::Help) => {
            let _ = writeln!(std::io::stdout(), "{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version) => {
            let _ = writeln!(std::io::stdout(), "crban {}", version_text());
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Parsed(parsed)) => *parsed,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let ipv4 = match parsed.ipv4 {
        None => None,
        Some(s) => match parse_ipv4(&s) {
            Ok(n) => Some(n),
            Err(err) => {
                error!("{err}");
                return ExitCode::FAILURE;
            }
        },
    };

    let validated = match parsed.bag.finalize(parsed.command) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    match run_command(parsed.command, validated, ipv4) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}
