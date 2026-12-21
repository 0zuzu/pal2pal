use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh_blobs::Hash;
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::pal_id::PalId;

/// Random 16-byte id of an offer.
pub type OfferId = [u8; 16];
pub type GrantId = OfferId;

pub const MAX_CHAT_PREVIEW_BYTES: usize = 48 * 1024;
pub const MAX_CHAT_IMAGE_PIXELS: u64 = 40_000_000;
pub const MAX_PASTED_MEDIA_BYTES: usize = 16 * 1024 * 1024;
pub const AUTO_DOWNLOAD_MEDIA_LIMIT: u64 = 10 * 1024 * 1024;

/// Prefix of the copy/paste form of an offer (just a sanity check when parsing).
const TICKET_PREFIX: &str = "offer2";
const MAX_TICKET_LEN: usize = 4096;

/// "Here is a file you can ask me for."
///
/// Later, you can add a `transport` field (e.g. `OfferTransport::IrohBlobs { hash } | ...`)
/// so the offer creator chooses the transport and non-BLAKE3 transports aren't forced
/// to carry a BLAKE3 `Hash` at the top level.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Offer {
    pub id: OfferId,
    /// BLAKE3 hash of the file's content: its identity for `iroh-blobs`.
    pub hash: Hash,
    pub size: u64,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatAttachment {
    pub grant_id: GrantId,
    pub hash: Hash,
    pub name: String,
    pub size: u64,
    pub media_type: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub preview: Option<Vec<u8>>,
}

impl ChatAttachment {
    pub fn from_offer(
        offer: Offer,
        media_type: impl Into<String>,
        width: Option<u32>,
        height: Option<u32>,
        preview: Option<Vec<u8>>,
    ) -> Self {
        Self {
            grant_id: offer.id,
            hash: offer.hash,
            name: offer.name,
            size: offer.size,
            media_type: media_type.into(),
            width,
            height,
            preview,
        }
    }

    pub fn offer(&self) -> Offer {
        Offer {
            id: self.grant_id,
            hash: self.hash,
            size: self.size,
            name: self.name.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.chars().count() > 255 {
            bail!("chat attachment filename is invalid");
        }
        if self.media_type.len() > 128 {
            bail!("chat attachment media type is too long");
        }
        if self.width.is_some() != self.height.is_some()
            || self
                .width
                .is_some_and(|width| width == 0 || width > 100_000)
            || self
                .height
                .is_some_and(|height| height == 0 || height > 100_000)
            || self.width.zip(self.height).is_some_and(|(width, height)| {
                u64::from(width) * u64::from(height) > MAX_CHAT_IMAGE_PIXELS
            })
        {
            bail!("chat attachment dimensions are invalid");
        }
        if self
            .preview
            .as_ref()
            .is_some_and(|preview| preview.len() > MAX_CHAT_PREVIEW_BYTES)
        {
            bail!("chat attachment preview exceeds the size limit");
        }
        if self.preview.as_ref().is_some_and(|preview| {
            preview.len() < 12 || &preview[..4] != b"RIFF" || &preview[8..12] != b"WEBP"
        }) {
            bail!("chat attachment preview is not a valid WebP image");
        }
        Ok(())
    }

    pub fn auto_downloadable(&self) -> bool {
        self.size <= AUTO_DOWNLOAD_MEDIA_LIMIT
            && matches!(
                self.media_type.as_str(),
                "image/jpeg" | "image/png" | "image/gif" | "image/webp"
            )
    }
}

/// An offer paired with its sender's stable Pal ID for persisted downloads.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OfferTicket {
    pub from: PalId,
    pub offer: Offer,
}

impl OfferTicket {
    /// `offer2` followed by the hex of the postcard-encoded ticket.
    pub fn encode(&self) -> String {
        let bytes = postcard::to_allocvec(self).expect("a ticket always serializes");
        format!("{TICKET_PREFIX}{}", hex::encode(bytes))
    }

    pub fn decode(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.len() > MAX_TICKET_LEN {
            bail!("offer ticket is too long");
        }
        let hex_part = text
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| anyhow!("not an offer ticket (it should start with {TICKET_PREFIX})"))?;
        let bytes = hex::decode(hex_part).context("offer ticket is not valid hex")?;
        postcard::from_bytes(&bytes).context("offer ticket is damaged or from a different version")
    }
}

/// An offer we made, as kept in the registry.
#[derive(Clone, Debug)]
pub struct OutgoingOffer {
    pub offer: Offer,
    /// The original file (the store references it in place).
    pub path: PathBuf,
    /// Name of the store tag that keeps the file alive while it is shared.
    pub tag: String,
    /// Size and modification time when we hashed it. The file is shared in place, so before
    /// serving it we check that it is still what we hashed.
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub recipients: HashSet<PalId>,
}

impl OutgoingOffer {
    pub fn new(
        offer: Offer,
        path: PathBuf,
        tag: String,
        len: u64,
        modified: Option<SystemTime>,
    ) -> Self {
        Self {
            offer,
            path,
            tag,
            len,
            modified,
            recipients: HashSet::new(),
        }
    }

    pub fn add_recipient(&mut self, pal_id: PalId) {
        self.recipients.insert(pal_id);
    }

    pub fn file_unchanged(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|meta| {
            meta.is_file() && meta.len() == self.len && meta.modified().ok() == self.modified
        })
    }
}

/// Thread-safe registry of active outgoing offers.
#[derive(Clone, Debug, Default)]
pub struct OfferRegistry {
    inner: Arc<Mutex<HashMap<OfferId, OutgoingOffer>>>,
}

impl OfferRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `offer` if no active offer already shares the same content `hash`.
    /// Returns `Ok(())` when inserted, or `Err(existing_offer_id)` on duplicate content.
    pub fn insert_if_unique_hash(&self, offer: OutgoingOffer) -> std::result::Result<(), OfferId> {
        let mut map = self.lock();
        if let Some(existing) = map
            .values()
            .find(|existing| existing.offer.hash == offer.offer.hash)
            .map(|existing| existing.offer.id)
        {
            return Err(existing);
        }
        map.insert(offer.offer.id, offer);
        Ok(())
    }

    pub fn find_by_path(&self, path: &Path) -> Option<OfferId> {
        self.lock()
            .values()
            .find(|offer| offer.path == path)
            .map(|offer| offer.offer.id)
    }

    pub fn find_by_hash(&self, hash: &Hash) -> Option<OutgoingOffer> {
        self.lock()
            .values()
            .find(|offer| &offer.offer.hash == hash)
            .cloned()
    }

    pub fn find_authorized_by_hash(&self, hash: &Hash, pal_id: PalId) -> Option<OutgoingOffer> {
        self.lock()
            .values()
            .find(|offer| &offer.offer.hash == hash && offer.recipients.contains(&pal_id))
            .cloned()
    }

    pub fn find_by_id(&self, id: &OfferId) -> Option<OutgoingOffer> {
        self.lock().get(id).cloned()
    }

    pub fn add_recipient(&self, id: &OfferId, pal_id: PalId) -> Result<()> {
        let mut map = self.lock();
        let offer = map
            .get_mut(id)
            .ok_or_else(|| anyhow!("offer is no longer active"))?;
        offer.add_recipient(pal_id);
        Ok(())
    }

    pub fn list(&self) -> Vec<OutgoingOffer> {
        self.lock().values().cloned().collect()
    }

    /// Removes a single offer whose hex id starts with `id_prefix`.
    pub fn remove_by_prefix(&self, id_prefix: &str) -> Result<OutgoingOffer> {
        let prefix = id_prefix.trim().to_ascii_lowercase();
        if prefix.is_empty() {
            bail!("usage: unshare <offer-id>");
        }
        let mut map = self.lock();
        let matches: Vec<OfferId> = map
            .keys()
            .filter(|id| hex::encode(id).starts_with(&prefix))
            .copied()
            .collect();
        match matches.as_slice() {
            [] => bail!("no active offer starts with '{prefix}'"),
            [id] => Ok(map.remove(id).expect("id came from the map")),
            _ => bail!("'{prefix}' matches several offers; type more of the id"),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<OfferId, OutgoingOffer>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub fn new_offer_id() -> OfferId {
    let mut id = [0u8; 16];
    rand::rng().fill(&mut id[..]);
    id
}

pub fn offer_tag(id: &OfferId) -> String {
    format!("offer/{}", hex::encode(id))
}

/// First 8 hex characters of an offer id: enough to tell offers apart on screen.
pub fn short_id(id: &OfferId) -> String {
    hex::encode(&id[..4])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_attachment(size: u64, media_type: &str, preview: Option<Vec<u8>>) -> ChatAttachment {
        ChatAttachment::from_offer(
            Offer {
                id: [1; 16],
                hash: Hash::new(b"image"),
                size,
                name: "image.png".to_owned(),
            },
            media_type,
            Some(320),
            Some(240),
            preview,
        )
    }

    #[test]
    fn auto_download_is_limited_to_supported_images_under_the_cap() {
        assert!(image_attachment(AUTO_DOWNLOAD_MEDIA_LIMIT, "image/png", None).auto_downloadable());
        assert!(
            !image_attachment(AUTO_DOWNLOAD_MEDIA_LIMIT + 1, "image/png", None).auto_downloadable()
        );
        assert!(!image_attachment(1, "video/mp4", None).auto_downloadable());
    }

    #[test]
    fn image_previews_must_be_bounded_webp_data() {
        let valid_preview = b"RIFF\0\0\0\0WEBP".to_vec();
        assert!(
            image_attachment(1, "image/png", Some(valid_preview))
                .validate()
                .is_ok()
        );
        assert!(
            image_attachment(1, "image/png", Some(vec![0; 12]))
                .validate()
                .is_err()
        );
        assert!(
            image_attachment(1, "image/png", Some(vec![0; MAX_CHAT_PREVIEW_BYTES + 1]))
                .validate()
                .is_err()
        );
        assert!(image_attachment(1, "image/png", None).validate().is_ok());
        let mut oversized = image_attachment(1, "image/png", None);
        oversized.width = Some(40_001);
        oversized.height = Some(1_000);
        assert!(oversized.validate().is_err());
    }
}
