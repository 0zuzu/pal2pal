use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use iroh::SecretKey;
use keyring::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};

use crate::pal_id::PalId;

const APP_DIR_NAME: &str = "Pal2Pal";
const KEYRING_SERVICE: &str = "com.pal2pal.identity";
const KEYRING_ACCOUNT: &str = "default";
const MAX_DISPLAY_NAME_LEN: usize = 32;
const MAX_ABOUT_ME_LEN: usize = 4096;
const IDENTITY_SCHEMA_VERSION: u32 = 2;

#[derive(Clone)]
pub struct Identity {
    /// The display name.
    pub display_name: String,
    /// A short profile description.
    pub about_me: String,
    /// Timestamp in UTC seconds when the identity was created.
    pub created_at: u64,
    /// Stable public identity, independent of the current transport key.
    pub pal_id: PalId,
    /// Persistent storage uses the OS keyring.
    pub secret_key: SecretKey,
}

#[derive(Serialize, Deserialize)]
struct KeyringIdentity {
    schema_version: u32,
    #[serde(default)]
    pal_id: Option<PalId>,
    display_name: String,
    #[serde(default)]
    about_me: String,
    created_at: u64,
    secret_key_hex: String,
}

impl KeyringIdentity {
    fn from_identity(identity: &Identity) -> Self {
        Self {
            schema_version: IDENTITY_SCHEMA_VERSION,
            pal_id: Some(identity.pal_id),
            display_name: identity.display_name.clone(),
            about_me: identity.about_me.clone(),
            created_at: identity.created_at,
            secret_key_hex: hex::encode(identity.secret_key.to_bytes()),
        }
    }

    fn into_identity(self) -> Result<(Identity, bool)> {
        if self.schema_version != 1 && self.schema_version != IDENTITY_SCHEMA_VERSION {
            bail!(
                "unsupported identity schema version {}",
                self.schema_version
            );
        }
        let upgraded = self.schema_version != IDENTITY_SCHEMA_VERSION || self.pal_id.is_none();
        let identity = Identity {
            display_name: self.display_name,
            about_me: self.about_me,
            created_at: self.created_at,
            pal_id: self.pal_id.unwrap_or_default(),
            secret_key: decode_secret_key(&self.secret_key_hex)?,
        };
        validate_identity(&identity)?;
        Ok((identity, upgraded))
    }
}

pub fn app_data_dir() -> Result<PathBuf> {
    let local_dir = dirs::data_local_dir()
        .ok_or_else(|| anyhow!("could not determine the OS user data folder"))?;
    Ok(local_dir.join(APP_DIR_NAME))
}

pub fn load_identity() -> Result<Option<Identity>> {
    let Some(encoded) = load_keyring_value()? else {
        return Ok(None);
    };

    if !encoded.trim_start().starts_with('{') {
        bail!(
            "this identity uses an unsupported legacy format; remove the Pal2Pal identity credential from your OS keyring to create a new identity"
        );
    }
    let stored: KeyringIdentity =
        serde_json::from_str(&encoded).context("identity data in the OS keyring is corrupt")?;
    let (identity, upgraded) = stored.into_identity()?;
    if upgraded {
        keyring_entry()?
            .set_password(&serde_json::to_string(&KeyringIdentity::from_identity(
                &identity,
            ))?)
            .context("failed to persist the stable Pal identity")?;
    }
    Ok(Some(identity))
}

pub fn has_identity() -> Result<bool> {
    Ok(load_identity()?.is_some())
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
        about_me: String::new(),
        created_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        pal_id: PalId::new(),
        secret_key: SecretKey::generate(),
    };
    validate_identity(&identity)?;
    if load_keyring_value()?.is_some() {
        bail!(
            "an identity credential already exists; remove it from your OS keyring before creating a new identity"
        );
    }
    let entry = keyring_entry()?;
    entry
        .set_password(&serde_json::to_string(&KeyringIdentity::from_identity(
            &identity,
        ))?)
        .context("failed to store the identity in the OS keyring")?;
    Ok(identity)
}

fn keyring_entry() -> Result<Entry> {
    Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).context("failed to open the OS keyring entry")
}

fn load_keyring_value() -> Result<Option<String>> {
    match keyring_entry()?.get_password() {
        Ok(encoded) => Ok(Some(encoded)),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(error).context("failed to read the identity from the OS keyring"),
    }
}

fn decode_secret_key(encoded: &str) -> Result<SecretKey> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(encoded, &mut bytes)?;
    Ok(SecretKey::from_bytes(&bytes))
}

fn validate_identity(identity: &Identity) -> Result<()> {
    let display_name = identity.display_name.trim();
    if display_name.is_empty() {
        bail!("display name cannot be empty");
    }
    if display_name.chars().count() > MAX_DISPLAY_NAME_LEN {
        bail!("display name is too long (max {MAX_DISPLAY_NAME_LEN} characters)");
    }
    if identity.about_me.chars().count() > MAX_ABOUT_ME_LEN {
        bail!("about-me text is too long (max {MAX_ABOUT_ME_LEN} characters)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrading_legacy_identity_preserves_the_key_and_stable_id() {
        let secret_key = SecretKey::generate();
        let legacy = KeyringIdentity {
            schema_version: 1,
            pal_id: None,
            display_name: "Pal".to_owned(),
            about_me: String::new(),
            created_at: 1,
            secret_key_hex: hex::encode(secret_key.to_bytes()),
        };

        let (upgraded, did_upgrade) = legacy.into_identity().unwrap();
        assert!(did_upgrade);
        assert_eq!(upgraded.secret_key.public(), secret_key.public());

        let persisted = serde_json::to_string(&KeyringIdentity::from_identity(&upgraded)).unwrap();
        let stored: KeyringIdentity = serde_json::from_str(&persisted).unwrap();
        let (reloaded, did_upgrade) = stored.into_identity().unwrap();
        assert!(!did_upgrade);
        assert_eq!(reloaded.pal_id, upgraded.pal_id);
        assert_eq!(reloaded.secret_key.public(), secret_key.public());
    }
}
