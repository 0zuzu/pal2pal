use anyhow::Result;
use hkdf::Hkdf;
use iroh::SecretKey;
use sha2::Sha256;

const STORAGE_KEY_INFO: &[u8] = b"pal2pal/storage/v1";

#[derive(Clone)]
pub(crate) struct StorageKey([u8; 32]);

impl StorageKey {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(crate) fn derive_storage_key(secret_key: &SecretKey) -> Result<StorageKey> {
    let secret_key_bytes = secret_key.to_bytes();
    let hkdf = Hkdf::<Sha256>::new(None, &secret_key_bytes);
    let mut storage_key = [0; 32];
    hkdf.expand(STORAGE_KEY_INFO, &mut storage_key)
        .map_err(|_| anyhow::anyhow!("failed to derive the chat storage key"))?;
    Ok(StorageKey(storage_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_key_is_stable_and_identity_specific() {
        let first_identity = SecretKey::generate();
        let another_identity = SecretKey::generate();
        let first_key = derive_storage_key(&first_identity).unwrap();
        let same_key = derive_storage_key(&first_identity).unwrap();
        let another_key = derive_storage_key(&another_identity).unwrap();

        assert_eq!(first_key.as_bytes(), same_key.as_bytes());
        assert_ne!(first_key.as_bytes(), another_key.as_bytes());
    }
}
