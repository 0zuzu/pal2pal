use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use crate::identity;

const PALS_FILE_NAME: &str = "pals.json";
const MAX_DISPLAY_NAME_LEN: usize = 32;
const MAX_ABOUT_ME_LEN: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PalProfile {
    pub display_name: String,
    pub about_me: String,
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

    pub fn contains(&self, endpoint_id: &EndpointId) -> bool {
        self.get(endpoint_id).is_some()
    }

    pub fn add(&mut self, pal: Pal) -> Result<()> {
        pal.profile.validate()?;
        if self.contains(&pal.endpoint_id) {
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
        let mut next = self.pals.clone();
        if let Some(existing) = next
            .iter_mut()
            .find(|existing| existing.endpoint_id == pal.endpoint_id)
        {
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
