//! `dpi-gui` — unprivileged desktop front end. The GUI never touches packets:
//! it talks to the privileged `dpi-service` over an access-controlled named
//! pipe and shows status, settings, diagnostics and auto-tune results.

pub mod ui_model;

#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    {
        // Per-monitor DPI-unaware is fine for a small utility; the window is
        // laid out in pixels at 96 DPI.
        let code = win::app::run();
        std::process::exit(code);
    }
    #[cfg(not(windows))]
    {
        eprintln!("dpi-gui is a Windows desktop application. The platform-independent logic is covered by `cargo test -p dpi-gui`.");
        std::process::exit(1);
    }
}
