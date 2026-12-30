//! Well-known filesystem locations used by the service.

use std::path::PathBuf;

/// Directory holding config.json and logs. On Windows this is
/// `%ProgramData%\DpiBypass`; `DPI_BYPASS_DATA_DIR` overrides it (used by
/// tests and portable runs).
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("DPI_BYPASS_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            if !pd.trim().is_empty() {
                return PathBuf::from(pd).join("DpiBypass");
            }
        }
        return PathBuf::from(r"C:\ProgramData\DpiBypass");
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(base).join("dpi-bypass")
    }
}

/// Directory containing the running executable.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| PathBuf::from("."))
}
