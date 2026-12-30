//! `dpi-service` — privileged engine service.
//!
//! Subcommands:
//!   run       start as a Windows service entry point (called by the SCM)
//!   console   run the same stack in the current console (needs Admin)
//!   verify    verify the SHA-256 of the bundled WinDivert files and exit
//!   version   print version and WinDivert version

use std::process::ExitCode;

fn usage() -> ! {
    eprintln!(
        "dpi-service {}\n\nusage: dpi-service <command>\n\n  run         run as Windows service (Service Control Manager)\n  console     run in the foreground (Administrator terminal)\n  verify      check WinDivert.dll / WinDivert64.sys hashes next to this exe\n  version     print version information",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    match cmd.as_str() {
        "version" | "--version" | "-V" => {
            println!("dpi-service {} (WinDivert {})", env!("CARGO_PKG_VERSION"), dpi_service::WINDIVERT_VERSION);
            ExitCode::SUCCESS
        }
        "verify" => {
            let dir = dpi_service::paths::exe_dir();
            match dpi_service::verify_windivert_files(&dir) {
                Ok(()) => {
                    println!("WinDivert files OK in {}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(windows)]
        "run" => match dpi_service::win::service::dispatcher_main() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(windows)]
        "console" => {
            let code = dpi_service::win::runtime::run_console();
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(code as u8)
            }
        }
        "" | "help" | "--help" | "-h" => usage(),
        other => {
            eprintln!("unknown command: {other}");
            usage()
        }
    }
}
