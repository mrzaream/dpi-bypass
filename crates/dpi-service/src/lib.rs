//! Service half of the application: capture pipeline, control plane and the
//! Windows-only glue (WinDivert IO, named pipe server, SCM integration).
//!
//! The platform-independent modules are unit-tested on any host; the
//! `win` module is only compiled on Windows.

pub mod config_store;
pub mod control;
pub mod doh;
pub mod logger;
pub mod paths;
pub mod probe;
pub mod runner;

#[cfg(windows)]
pub mod win;

/// The official signed WinDivert release these sources were built against.
pub const WINDIVERT_VERSION: &str = "2.2.2 (A)";
/// SHA-256 of the official x64 WinDivert.dll from WinDivert-2.2.2-A.zip.
pub const WINDIVERT_DLL_SHA256: &str = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
/// SHA-256 of the official x64 WinDivert64.sys from WinDivert-2.2.2-A.zip.
pub const WINDIVERT_SYS_SHA256: &str = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

/// Verify the SHA-256 of the WinDivert files next to `exe_dir`. Returns the
/// paths that do not match or are missing.
pub fn verify_windivert_files(dir: &std::path::Path) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    for (name, expected) in [("WinDivert.dll", WINDIVERT_DLL_SHA256), ("WinDivert64.sys", WINDIVERT_SYS_SHA256)] {
        let path = dir.join(name);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: cannot read ({e})", path.display()))?;
        let digest = Sha256::digest(&bytes);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if hex != expected {
            return Err(format!(
                "{}: SHA-256 mismatch.\n  expected {expected}\n  found    {hex}\nThe file is not the official WinDivert release. Reinstall the application.",
                path.display()
            ));
        }
    }
    Ok(())
}
