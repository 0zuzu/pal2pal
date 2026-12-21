use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use toml;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const FILE_HEADER: &str = "\
# Pal2Pal settings. Only edit this while the app is closed.
# If anything breaks, delete this file and Pal2Pal will use its defaults.

";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32, // keep plain values above nested sections (TOML requirement)
    pub network: NetworkConfig,
    pub files: FilesConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            network: NetworkConfig::default(),
            files: FilesConfig::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct NetworkConfig {
    /// 0 = let the OS choose. Otherwise 1024-65535.
    #[serde(alias = "preferred_port_ipv4")]
    pub preferred_port: u16,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            preferred_port: 24680,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct FilesConfig {
    /// None = use the platform's default downloads folder.
    pub download_dir: Option<PathBuf>,
    /// Resume unfinished downloads when the transfer service starts.
    pub auto_resume_downloads: bool,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            download_dir: None,
            auto_resume_downloads: true,
        }
    }
}

impl Config {
    fn parse(text: &str) -> anyhow::Result<Self> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.migrate();
        cfg.validate()?;
        Ok(cfg)
    }

    fn migrate(&mut self) {
        if self.schema_version < CURRENT_SCHEMA_VERSION {
            // if self.schema_version < 2 { ...upgrade old fields here... }
            self.schema_version = CURRENT_SCHEMA_VERSION;
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let port = self.network.preferred_port;
        if port != 0 && port < 1024 {
            bail!("Port must be 0 (automatic) or 1024-65535, got {port}");
        }
        if let Some(dir) = &self.files.download_dir {
            ensure!(
                dir.is_absolute(),
                "download folder must be an absolute path"
            );
        }
        Ok(())
    }
}

/// What happened when the config was loaded, so the front end can tell the user.
#[derive(Debug)]
pub enum LoadStatus {
    Loaded,
    /// No file yet. Nothing is written until the first change.
    Defaults,
    /// File was unreadable or invalid. It was moved to `backup`; defaults are in use.
    Recovered {
        backup: PathBuf,
        reason: String,
    },
}

pub struct ConfigStore {
    path: PathBuf,
    tx: watch::Sender<Arc<Config>>,
    write_lock: Mutex<()>, // serializes concurrent updates
}

impl ConfigStore {
    /// Never fails: a missing or broken file just means defaults.
    pub fn load(path: PathBuf) -> (Self, LoadStatus) {
        let (config, status) = match fs::read_to_string(&path) {
            Ok(text) => match Config::parse(&text) {
                Ok(cfg) => (cfg, LoadStatus::Loaded),
                Err(e) => Self::recover(&path, format!("{e:#}")),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                (Config::default(), LoadStatus::Defaults)
            }
            Err(e) => Self::recover(&path, e.to_string()),
        };
        // Dropping the receiver is fine: get() and send_replace() don't need one.
        let (tx, _rx) = watch::channel(Arc::new(config));
        (
            Self {
                path,
                tx,
                write_lock: Mutex::new(()),
            },
            status,
        )
    }

    fn recover(path: &Path, reason: String) -> (Config, LoadStatus) {
        let backup = path.with_extension("toml.bak");
        let reason = match fs::rename(path, &backup) {
            Ok(()) => reason,
            Err(error) => format!(
                "{reason}; failed to move the invalid file to {}: {error}",
                backup.display()
            ),
        };
        (Config::default(), LoadStatus::Recovered { backup, reason })
    }

    pub fn get(&self) -> Arc<Config> {
        self.tx.borrow().clone()
    }
    pub fn subscribe(&self) -> watch::Receiver<Arc<Config>> {
        self.tx.subscribe()
    }

    pub fn update(&self, f: impl FnOnce(&mut Config)) -> anyhow::Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        let mut next = (*self.get()).clone();
        f(&mut next);
        next.validate()?;
        save_atomic(&self.path, &next)?;
        self.tx.send_replace(Arc::new(next)); // only after the disk write succeeded
        Ok(())
    }

    pub fn reset(&self) -> anyhow::Result<()> {
        self.update(|c| *c = Config::default())
    }
}

fn save_atomic(path: &Path, config: &Config) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let body = format!("{FILE_HEADER}{}", toml::to_string_pretty(config)?);
    let tmp = path.with_extension("toml.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?; // make sure bytes are on disk before the rename
    }
    fs::rename(&tmp, path)?; // replaces the old file in one step
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    fn test_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "pal2pal-config-test-{}-{}",
                std::process::id(),
                NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed)
            ))
            .join("config.toml")
    }

    #[test]
    fn load_reads_settings_from_path() {
        let path = test_path();
        let mut config = Config::default();
        config.network.preferred_port = 30001;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

        let (store, status) = ConfigStore::load(path.clone());

        assert!(matches!(status, LoadStatus::Loaded));
        assert_eq!(store.get().network.preferred_port, 30001);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn old_network_settings_keep_the_ipv4_port() {
        let config =
            Config::parse("[network]\npreferred_port_ipv4 = 30001\npreferred_port_ipv6 = 30002\n")
                .unwrap();

        assert_eq!(config.network.preferred_port, 30001);
        let serialized = toml::to_string(&config).unwrap();
        assert!(serialized.contains("preferred_port = 30001"));
        assert!(!serialized.contains("preferred_port_ipv4"));
        assert!(!serialized.contains("preferred_port_ipv6"));
    }

    #[test]
    fn unfinished_downloads_resume_by_default_and_in_older_settings_files() {
        assert!(Config::default().files.auto_resume_downloads);

        let config = Config::parse("[files]\nauto_reinstate_offers = false\n").unwrap();
        assert!(config.files.auto_resume_downloads);
    }

    #[test]
    fn updates_persist_and_notify_subscribers() {
        let path = test_path();
        let (store, status) = ConfigStore::load(path.clone());
        assert!(matches!(status, LoadStatus::Defaults));
        let receiver = store.subscribe();

        store
            .update(|config| config.network.preferred_port = 30002)
            .unwrap();
        store
            .update(|config| config.network.preferred_port = 30003)
            .unwrap();

        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow().network.preferred_port, 30003);
        let (reloaded, status) = ConfigStore::load(path.clone());
        assert!(matches!(status, LoadStatus::Loaded));
        assert_eq!(reloaded.get().network.preferred_port, 30003);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
