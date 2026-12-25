use std::process::ExitCode;

use clap::Parser;

/// Same convention as `env` and `docker run`: 125 means the wrapper itself
/// failed, so it is not confused with an exit code of the wrapped command.
const WRAPPER_FAILED: u8 = 125;

fn main() -> ExitCode {
    match seatbelt::run(seatbelt::cli::Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("seatbelt: {error:#}");
            ExitCode::from(WRAPPER_FAILED)
        }
    }
}
