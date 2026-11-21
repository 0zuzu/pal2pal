use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};

const APP_DIR_NAME: &str = "Pal2pal";
const IDENTITY_FILE_NAME: &str = "identity.json";
const MAX_DISPLAY_NAME_LEN: usize = 32;

pub struct Identity {
    /// The display name.
    pub display_name: String,
    /// Timestamp in UTC seconds when the identity was created.
    pub created_at: u64,
    /// TODO: Encrypt secret key on local user.
    pub secret_key: SecretKey,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    display_name: String,
    created_at: u64,
    secret_key_hex: String,
}

impl IdentityFile {
    fn from_identity(identity: &Identity) -> Self {
        Self {
            display_name: identity.display_name.clone(),
            created_at: identity.created_at,
            secret_key_hex: hex::encode(identity.secret_key.to_bytes()),
        }
    }

    fn into_identity(self) -> Result<Identity> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(&self.secret_key_hex, &mut bytes)
            .context("the secret key in the identity file is not valid 32-byte hex")?;

        Ok(Identity {
            display_name: self.display_name,
            created_at: self.created_at,
            secret_key: SecretKey::from_bytes(&bytes),
        })
    }
}

pub fn app_data_dir() -> Result<PathBuf> {
    let local_dir = dirs::data_local_dir()
        .ok_or_else(|| anyhow!("could not determine the OS user data folder"))?;
    Ok(local_dir.join(APP_DIR_NAME))
}

fn identity_path() -> Result<PathBuf> {
    Ok(app_data_dir()?.join(IDENTITY_FILE_NAME))
}

pub fn load_identity() -> Result<Option<Identity>> {
    let path = identity_path()?;
    let contents = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("failed to read {}", path.display())));
        }
    };
    let file: IdentityFile = serde_json::from_str(&contents)
        .with_context(|| format!("identity file {} is corrupt", path.display()))?;

    Ok(Some(file.into_identity()?))
}

pub fn create_identity(display_name: &str) -> Result<Identity> {
    let display_name = display_name.trim();
    if display_name.is_empty() {
        bail!("display name cannot be empty");
    }
    if display_name.chars().count() > MAX_DISPLAY_NAME_LEN {
        bail!("display name is too long (max {MAX_DISPLAY_NAME_LEN} characters)");
    }
    // Once we have a valid name we create the identity.
    let identity = Identity {
        display_name: display_name.to_string(),
        created_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        secret_key: SecretKey::generate(),
    };
    save_identity(&identity)?;
    Ok(identity)
}

fn save_identity(identity: &Identity) -> Result<()> {
    let path = identity_path()?;
    // Make sure the app folder exists.
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create folder {}", dir.display()))?;
    }
    let json = serde_json::to_string_pretty(&IdentityFile::from_identity(identity))?;
    let mut options = OpenOptions::new();
    // create_new fails if the file already exists, so this can never overwrite.
    options.write(true).create_new(true);
    // On Linux/macOS, make the file readable by the owner only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            anyhow!("an identity already exists at {}", path.display())
        } else {
            anyhow::Error::new(e).context(format!("failed to create {}", path.display()))
        }
    })?;
    // If writing fails halfway, remove the empty/partial file. Otherwise the
    // next run would find a corrupt file and refuse to create a new identity.
    if let Err(e) = file.write_all(json.as_bytes()) {
        let _ = fs::remove_file(&path);
        return Err(anyhow::Error::new(e).context("failed to write the identity file"));
    }

    Ok(())
}
