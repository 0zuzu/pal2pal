use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::{
    address_cache::{PeerAddressCache, unix_now},
    identity,
    pal_id::PalId,
};

const PALS_FILE_NAME: &str = "pals-v2.json";
const MAX_DISPLAY_NAME_LEN: usize = 32;
const MAX_ABOUT_ME_LEN: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PalProfile {
    pub display_name: String,
    pub about_me: String,
    /// Unix timestamp in seconds.
    #[serde(default)]
    pub created_at: u64,
}

impl PalProfile {
    pub fn validate(&self) -> Result<()> {
        if self.display_name.trim().is_empty() {
            bail!("display name cannot be empty");
        }
        if self.display_name.chars().count() > MAX_DISPLAY_NAME_LEN {
            bail!("display name is too long (max {MAX_DISPLAY_NAME_LEN} characters)");
        }
        if self.about_me.chars().count() > MAX_ABOUT_ME_LEN {
            bail!("about-me text is too long (max {MAX_ABOUT_ME_LEN} characters)");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Pal {
    pub pal_id: PalId,
    // Relay addresses are discovered via DNS/PKARR address lookup.
    pub endpoint_id: EndpointId,
    #[serde(flatten)]
    pub profile: PalProfile,
}

#[derive(Debug, Deserialize, Serialize)]
struct PalsFile {
    pals: Vec<Pal>,
}

#[derive(Debug)]
pub struct Pals {
    path: PathBuf,
    pals: Vec<Pal>,
}

impl Pals {
    pub fn load() -> Result<Self> {
        Self::open(identity::app_data_dir()?.join(PALS_FILE_NAME))
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let contents = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    pals: Vec::new(),
                });
            }
            Err(error) => {
                return Err(
                    anyhow::Error::new(error).context(format!("failed to read {}", path.display()))
                );
            }
        };

        let data: PalsFile = serde_json::from_str(&contents)
            .with_context(|| format!("Pal database {} is corrupt", path.display()))?;
        Ok(Self {
            path,
            pals: data.pals,
        })
    }

    pub fn list(&self) -> &[Pal] {
        &self.pals
    }

    pub fn get(&self, endpoint_id: &EndpointId) -> Option<&Pal> {
        self.pals.iter().find(|pal| &pal.endpoint_id == endpoint_id)
    }

    pub fn get_by_id(&self, pal_id: &PalId) -> Option<&Pal> {
        self.pals.iter().find(|pal| &pal.pal_id == pal_id)
    }

    pub fn id_for_endpoint(&self, endpoint_id: &EndpointId) -> Option<PalId> {
        self.get(endpoint_id).map(|pal| pal.pal_id)
    }

    fn validate_identity_mapping(&self, pal_id: PalId, endpoint_id: EndpointId) -> Result<()> {
        if self
            .get(&endpoint_id)
            .is_some_and(|existing| existing.pal_id != pal_id)
            || self
                .get_by_id(&pal_id)
                .is_some_and(|existing| existing.endpoint_id != endpoint_id)
        {
            bail!("Pal identity is already associated with a different endpoint");
        }
        Ok(())
    }

    pub fn contains(&self, endpoint_id: &EndpointId) -> bool {
        self.get(endpoint_id).is_some()
    }

    pub fn add(&mut self, pal: Pal) -> Result<()> {
        pal.profile.validate()?;
        if self.contains(&pal.endpoint_id) || self.get_by_id(&pal.pal_id).is_some() {
            bail!("Pal {} already exists", pal.endpoint_id);
        }

        let mut next = self.pals.clone();
        next.push(pal);
        self.save(&next)?;
        self.pals = next;
        Ok(())
    }

    pub fn upsert(&mut self, pal: Pal) -> Result<()> {
        pal.profile.validate()?;
        self.validate_identity_mapping(pal.pal_id, pal.endpoint_id)?;
        let mut next = self.pals.clone();
        if let Some(existing) = next.iter_mut().find(|existing| {
            existing.endpoint_id == pal.endpoint_id || existing.pal_id == pal.pal_id
        }) {
            if existing.endpoint_id != pal.endpoint_id || existing.pal_id != pal.pal_id {
                bail!("Pal identity is already associated with a different endpoint");
            }
            *existing = pal;
        } else {
            next.push(pal);
        }
        self.save(&next)?;
        self.pals = next;
        Ok(())
    }

    pub fn update_about_me(&mut self, endpoint_id: &EndpointId, about_me: String) -> Result<()> {
        let mut next = self.pals.clone();
        let pal = next
            .iter_mut()
            .find(|pal| &pal.endpoint_id == endpoint_id)
            .ok_or_else(|| anyhow!("Pal {endpoint_id} does not exist"))?;
        pal.profile.about_me = about_me;
        pal.profile.validate()?;
        self.save(&next)?;
        self.pals = next;
        Ok(())
    }

    pub fn remove(&mut self, endpoint_id: &EndpointId) -> Result<bool> {
        let mut next = self.pals.clone();
        let original_len = next.len();
        next.retain(|pal| &pal.endpoint_id != endpoint_id);
        if next.len() == original_len {
            return Ok(false);
        }

        self.save(&next)?;
        self.pals = next;
        Ok(true)
    }

    fn save(&self, pals: &[Pal]) -> Result<()> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create folder {}", parent.display()))?;
        }

        let file = PalsFile {
            pals: pals.to_vec(),
        };
        let contents = serde_json::to_string_pretty(&file)?;
        let temporary_path = self.path.with_extension("json.tmp");
        let write_result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary_path)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary_path, &self.path)?;
            Ok::<_, anyhow::Error>(())
        })();
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temporary_path);
            return Err(error).with_context(|| format!("failed to update {}", self.path.display()));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct PalDirectory {
    local_pal_id: PalId,
    local_endpoint_id: EndpointId,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    resume_downloads: Arc<dyn Fn(EndpointId) -> Result<()> + Send + Sync>,
    changes: Arc<Mutex<()>>,
}

impl PalDirectory {
    pub(crate) fn new(
        local_pal_id: PalId,
        local_endpoint_id: EndpointId,
        pals: Arc<RwLock<Pals>>,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        resume_downloads: Arc<dyn Fn(EndpointId) -> Result<()> + Send + Sync>,
    ) -> Self {
        Self {
            local_pal_id,
            local_endpoint_id,
            pals,
            address_cache,
            resume_downloads,
            changes: Arc::new(Mutex::new(())),
        }
    }

    pub(crate) async fn add_pal(
        &self,
        pal_id: PalId,
        profile: PalProfile,
        addr: EndpointAddr,
    ) -> Result<PalId> {
        let _changes = self.changes.lock().await;
        let endpoint_id = addr.id;
        if pal_id == self.local_pal_id {
            bail!("cannot add your own Pal identity");
        }
        if endpoint_id == self.local_endpoint_id {
            bail!("cannot add your own endpoint as a Pal");
        }
        profile.validate()?;
        self.pals
            .read()
            .await
            .validate_identity_mapping(pal_id, endpoint_id)?;
        self.address_cache
            .write()
            .await
            .merge_from_addr(&endpoint_id, &addr, unix_now()?);
        self.address_cache
            .read()
            .await
            .persist()
            .await
            .context("Pal address cache could not be persisted")?;
        self.pals.write().await.upsert(Pal {
            pal_id,
            endpoint_id,
            profile,
        })?;
        (self.resume_downloads)(endpoint_id)
            .map_err(|error| error.context("failed to resume downloads from the new Pal"))?;
        Ok(pal_id)
    }

    pub(crate) async fn remove_pal(&self, endpoint_id: EndpointId) -> Result<bool> {
        let _changes = self.changes.lock().await;
        let removed = self.pals.write().await.remove(&endpoint_id)?;
        if removed {
            self.address_cache.write().await.remove(&endpoint_id);
            self.address_cache
                .read()
                .await
                .persist()
                .await
                .context("Pal was removed but its cached addresses could not be cleared")?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_cache::PeerAddressCache;
    use iroh::SecretKey;
    use std::sync::Mutex as StdMutex;

    #[tokio::test]
    async fn pal_directory_persists_address_changes_and_runs_resume_hook() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-directory-test-{}-{}",
            std::process::id(),
            SecretKey::generate().public()
        ));
        let local = SecretKey::generate().public();
        let local_pal_id = PalId::new();
        let remote = SecretKey::generate().public();
        let pals = Arc::new(RwLock::new(Pals::open(root.join("pals.json")).unwrap()));
        let cache = Arc::new(RwLock::new(
            PeerAddressCache::open(root.join("addresses.json")).unwrap(),
        ));
        let resumed = Arc::new(StdMutex::new(Vec::new()));
        let resumed_hook = resumed.clone();
        let directory = PalDirectory::new(
            local_pal_id,
            local,
            pals.clone(),
            cache.clone(),
            Arc::new(move |endpoint_id| {
                resumed_hook.lock().unwrap().push(endpoint_id);
                Ok(())
            }),
        );
        let profile = PalProfile {
            display_name: "Remote".to_owned(),
            about_me: "A test Pal".to_owned(),
            created_at: 1,
        };
        let addr =
            EndpointAddr::new(remote).with_relay_url("https://relay.example".parse().unwrap());
        let pal_id = PalId::new();

        assert_eq!(
            directory.add_pal(pal_id, profile, addr).await.unwrap(),
            pal_id
        );
        assert!(pals.read().await.contains(&remote));
        assert_eq!(
            pals.read().await.get_by_id(&pal_id).unwrap().endpoint_id,
            remote
        );
        assert!(
            cache
                .read()
                .await
                .get(&remote, unix_now().unwrap())
                .is_some()
        );
        assert_eq!(*resumed.lock().unwrap(), vec![remote]);

        assert!(directory.remove_pal(remote).await.unwrap());
        assert!(!pals.read().await.contains(&remote));
        assert!(
            cache
                .read()
                .await
                .get(&remote, unix_now().unwrap())
                .is_none()
        );
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn pal_directory_rejects_the_local_pal_identity() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-self-directory-test-{}-{}",
            std::process::id(),
            SecretKey::generate().public()
        ));
        let local = SecretKey::generate().public();
        let remote = SecretKey::generate().public();
        let pals = Arc::new(RwLock::new(Pals::open(root.join("pals.json")).unwrap()));
        let cache = Arc::new(RwLock::new(
            PeerAddressCache::open(root.join("addresses.json")).unwrap(),
        ));
        let local_pal_id = PalId::new();
        let directory = PalDirectory::new(
            local_pal_id,
            local,
            pals.clone(),
            cache,
            Arc::new(|_| Ok(())),
        );
        let profile = PalProfile {
            display_name: "Remote".to_owned(),
            about_me: String::new(),
            created_at: 1,
        };
        let addr = EndpointAddr::new(remote);

        assert!(
            directory
                .add_pal(local_pal_id, profile, addr)
                .await
                .unwrap_err()
                .to_string()
                .contains("own Pal identity")
        );
        assert!(pals.read().await.list().is_empty());
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}
