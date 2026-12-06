use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::EndpointId;
use iroh_blobs::Hash;
use rand::RngExt;
use serde::{Deserialize, Serialize};

/// Random 16-byte id of an offer.
pub type OfferId = [u8; 16];

/// Prefix of the copy/paste form of an offer (just a sanity check when parsing).
const TICKET_PREFIX: &str = "offer1";
const MAX_TICKET_LEN: usize = 4096;

/// "Here is a file you can ask me for."
///
/// Later, you can add a `transport` field (e.g. `OfferTransport::IrohBlobs { hash } | ...`)
/// so the offer creator chooses the transport and non-BLAKE3 transports aren't forced
/// to carry a BLAKE3 `Hash` at the top level.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Offer {
    pub id: OfferId,
    /// BLAKE3 hash of the file's content: its identity for `iroh-blobs`.
    pub hash: Hash,
    pub size: u64,
    pub name: String,
}

/// An offer plus who made it: the copy/paste form used on the CLI.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OfferTicket {
    pub from: EndpointId,
    pub offer: Offer,
}

impl OfferTicket {
    /// `offer1` followed by the hex of the postcard-encoded ticket.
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
        }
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
