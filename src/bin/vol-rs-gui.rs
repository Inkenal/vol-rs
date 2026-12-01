//! Local desktop interface for vol-rs.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::process::ExitCode;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();

    // Scans run in a separate instance of this executable. Besides allowing
    // cancellation, this isolates the CLI's process-global caches and logger.
    // It also keeps the GUI distributable as a single executable.
    if args.first().is_some_and(|arg| arg == "--cli-worker") {
        args.remove(0);
        return match vol_rs::cli::run_cli(&args) {
            Ok(code) => ExitCode::from(code as u8),
            Err(vol_rs::VolatilityError::Unsatisfied(paths)) => {
                let listed: Vec<String> = paths.iter().map(|path| format!("'{path}'")).collect();
                eprintln!(
                    "Unable to validate the plugin requirements: [{}]",
                    listed.join(", ")
                );
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        };
    }

    match vol_rs::gui::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let message = format!("Could not start vol-rs: {error}");
            eprintln!("{message}");
            rfd::MessageDialog::new()
                .set_title("vol-rs could not start")
                .set_description(&message)
                .set_level(rfd::MessageLevel::Error)
                .show();
            ExitCode::FAILURE
        }
    }
}
