//! Persistent config file: atomic writes, tolerant loads.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use dpi_core::Config;

pub struct ConfigStore {
    dir: PathBuf,
}

impl ConfigStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    /// Load the config. A missing file yields defaults; a corrupt file is
    /// moved aside to `config.json.bad` and defaults are returned.
    pub fn load(&self) -> Config {
        let path = self.config_path();
        match fs::read_to_string(&path) {
            Ok(text) => match Config::from_json(&text) {
                Ok(c) => c,
                Err(_) => {
                    let _ = fs::rename(&path, self.dir.join("config.json.bad"));
                    Config::default()
                }
            },
            Err(_) => Config::default(),
        }
    }

    /// Write the config atomically (temp file + rename).
    pub fn save(&self, cfg: &Config) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("config.json.tmp");
        let final_path = self.config_path();
        let clean = cfg.clone().sanitized();
        fs::write(&tmp, clean.to_json())?;
        // On Windows rename over an existing file works with fs::rename.
        match fs::rename(&tmp, &final_path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dpi-bypass-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn missing_and_corrupt_files() {
        let dir = temp_dir("store1");
        let store = ConfigStore::new(&dir);
        let c = store.load();
        assert_eq!(c, Config::default());
        assert!(!store.config_path().exists());

        fs::write(store.config_path(), "{ not json").unwrap();
        let c = store.load();
        assert_eq!(c, Config::default());
        assert!(dir.join("config.json.bad").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = temp_dir("store2");
        let store = ConfigStore::new(&dir);
        let mut c = Config::default();
        c.quic_block = false;
        c.exclude_domains = vec!["bank.example".into()];
        store.save(&c).unwrap();
        let back = store.load();
        assert_eq!(back, c.sanitized());
        assert!(!dir.join("config.json.tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
