//! Local-only log file with rotation and an in-memory tail for the GUI.
//!
//! Privacy: the logger itself never receives domain names unless the engine's
//! `log_domains` flag is on (the engine strips them before emitting events).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 1024 * 1024;
const RING_CAP: usize = 400;
/// Longest message kept, in characters.
const MAX_LINE_CHARS: usize = 2000;

/// Open log file plus the bytes written to it so far; the counter replaces a
/// `metadata()` system call per line.
struct OpenLog {
    file: File,
    written: u64,
}

pub struct Logger {
    path: Option<PathBuf>,
    file: Mutex<Option<OpenLog>>,
    ring: Mutex<VecDeque<String>>,
}

impl Logger {
    /// File logger writing to `dir/dpi-bypass.log` (rotated to `.1` at 1 MiB).
    pub fn to_dir(dir: &std::path::Path) -> Self {
        let path = dir.join("dpi-bypass.log");
        Self { path: Some(path), file: Mutex::new(None), ring: Mutex::new(VecDeque::with_capacity(RING_CAP)) }
    }

    /// Memory-only logger (tests).
    pub fn memory() -> Self {
        Self { path: None, file: Mutex::new(None), ring: Mutex::new(VecDeque::with_capacity(RING_CAP)) }
    }

    /// Append one line. The line is built once and then moved into the ring
    /// after it has been written to the file; newlines inside `msg` are
    /// replaced so every entry stays on one line, and long messages are cut
    /// at a character boundary.
    pub fn log(&self, level: &str, msg: &str) {
        let mut line = String::with_capacity(msg.len().min(2000) + 40);
        line.push_str(&utc_timestamp());
        line.push_str(" [");
        line.push_str(level);
        line.push_str("] ");
        for c in msg.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).take(MAX_LINE_CHARS) {
            line.push(c);
        }

        if let Some(path) = &self.path {
            let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                *guard = OpenOptions::new().create(true).append(true).open(path).ok().map(|file| OpenLog { file, written: 0 });
            }
            if let Some(open) = guard.as_mut() {
                let _ = writeln!(open.file, "{line}");
                // A failed write still counts: the bound is approximate by design.
                open.written += line.len() as u64 + 1;
                if open.written > MAX_LOG_BYTES {
                    // Close first so the rename cannot race an open handle.
                    *guard = None;
                    let rotated = path.with_extension("log.1");
                    let _ = fs::rename(path, &rotated);
                }
            }
        }

        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= RING_CAP {
            ring.pop_front();
        }
        ring.push_back(line);
    }

    pub fn info(&self, msg: &str) {
        self.log("INFO", msg);
    }
    pub fn warn(&self, msg: &str) {
        self.log("WARN", msg);
    }
    pub fn error(&self, msg: &str) {
        self.log("ERROR", msg);
    }

    /// Last `n` lines (newest last).
    pub fn tail(&self, n: usize) -> Vec<String> {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let n = n.min(ring.len());
        ring.iter().skip(ring.len() - n).cloned().collect()
    }

    pub fn clear(&self) {
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.clear();
        if let Some(path) = &self.path {
            let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
            let _ = fs::remove_file(path);
        }
    }
}

fn utc_timestamp() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = now.as_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_log_tail_and_cap() {
        let log = Logger::memory();
        for i in 0..450 {
            log.info(&format!("line {i}"));
        }
        let tail = log.tail(10);
        assert_eq!(tail.len(), 10);
        assert!(tail[9].ends_with("line 449"));
        assert!(tail[0].ends_with("line 440"));
        log.clear();
        assert!(log.tail(5).is_empty());
    }

    #[test]
    fn file_log_rotates() {
        let dir = std::env::temp_dir().join(format!("dpi-bypass-logtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = Logger::to_dir(&dir);
        let big = "x".repeat(1000);
        for _ in 0..1200 {
            log.info(&big);
        }
        assert!(dir.join("dpi-bypass.log.1").exists(), "expected rotation");
        log.clear();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timestamp_shape() {
        let ts = utc_timestamp();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
    }
}
