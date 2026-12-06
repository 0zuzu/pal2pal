use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use iroh::SecretKey;
use keyring::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};

const APP_DIR_NAME: &str = "Pal2Pal";
const IDENTITY_FILE_NAME: &str = "identity.json";
const KEYRING_SERVICE: &str = "com.pal2pal.identity";
const KEYRING_ACCOUNT: &str = "default";
const MAX_DISPLAY_NAME_LEN: usize = 32;

pub struct Identity {
    /// The display name.
    pub display_name: String,
    /// Timestamp in UTC seconds when the identity was created.
    pub created_at: u64,
    /// Kept in memory only; persistent storage uses the OS keyring.
    pub secret_key: SecretKey,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    display_name: String,
    created_at: u64,
}

impl IdentityFile {
    fn from_identity(identity: &Identity) -> Self {
        Self {
            display_name: identity.display_name.clone(),
            created_at: identity.created_at,
        }
    }

    fn into_identity(self, secret_key: SecretKey) -> Identity {
        Identity {
            display_name: self.display_name,
            created_at: self.created_at,
            secret_key,
        }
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
    let Some(secret_key) = load_secret_key()? else {
        return Ok(None);
    };
    let path = identity_path()?;
    let contents = fs::read_to_string(&path).with_context(|| {
        format!(
            "an iroh key exists in the OS keyring, but identity metadata could not be read from {}",
            path.display()
        )
    })?;
    let file: IdentityFile = serde_json::from_str(&contents)
        .with_context(|| format!("identity file {} is corrupt", path.display()))?;

    Ok(Some(file.into_identity(secret_key)))
}

pub fn has_identity() -> Result<bool> {
    Ok(load_secret_key()?.is_some())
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
    if load_secret_key()?.is_some() {
        bail!("an identity key already exists in the OS keyring");
    }
    let entry = keyring_entry()?;
    entry
        .set_password(&hex::encode(identity.secret_key.to_bytes()))
        .context("failed to store the iroh key in the OS keyring")?;
    if let Err(error) = save_identity(&identity) {
        if let Err(cleanup_error) = entry.delete_credential() {
            return Err(error).context(format!(
                "failed to save identity metadata; also failed to remove the unused keyring entry: {cleanup_error}"
            ));
        }
        return Err(error);
    }
    Ok(identity)
}

fn save_identity(identity: &Identity) -> Result<()> {
    let path = identity_path()?;
    // Make sure the app folder exists.
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create folder {}", dir.display()))?;
    }
    write_identity_file(&path, &IdentityFile::from_identity(identity))
}

fn write_identity_file(path: &Path, identity: &IdentityFile) -> Result<()> {
    let json = serde_json::to_string_pretty(identity)?;
    let temporary_path = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| {
        let mut file = options.open(&temporary_path)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary_path, path)?;
        Ok::<_, anyhow::Error>(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary_path);
        return Err(error).with_context(|| format!("failed to update {}", path.display()));
    }

    Ok(())
}

fn keyring_entry() -> Result<Entry> {
    Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).context("failed to open the OS keyring entry")
}

fn load_secret_key() -> Result<Option<SecretKey>> {
    match keyring_entry()?.get_password() {
        Ok(encoded) => decode_secret_key(&encoded)
            .context("the iroh key in the OS keyring is invalid")
            .map(Some),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(error).context("failed to read the iroh key from the OS keyring"),
    }
}

fn decode_secret_key(encoded: &str) -> Result<SecretKey> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(encoded, &mut bytes)?;
    Ok(SecretKey::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_metadata_does_not_serialize_the_private_key() {
        let identity = Identity {
            display_name: "test".to_owned(),
            created_at: 1,
            secret_key: SecretKey::from_bytes(&[7; 32]),
        };

        let serialized = serde_json::to_string(&IdentityFile::from_identity(&identity)).unwrap();

        assert!(!serialized.contains("secret_key"));
        assert!(!serialized.contains(&hex::encode(identity.secret_key.to_bytes())));
    }

    #[test]
    fn legacy_plaintext_key_is_ignored_in_identity_metadata() {
        let file: IdentityFile = serde_json::from_str(
            r#"{"display_name":"old","created_at":1,"secret_key_hex":"0101010101010101010101010101010101010101010101010101010101010101"}"#,
        )
        .unwrap();

        assert_eq!(file.display_name, "old");
    }
}
