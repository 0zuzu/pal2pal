//! File transfer between Pals.
//!
//! The bytes move with iroh-blobs; this module is the glue around it.
//!
//! * **Main store**: one persistent iroh-blobs `FsStore` that only knows the files WE share
//!   (hashes and hash trees, never copies of the files). Files are identified by their
//!   BLAKE3 hash, and data is verified while it streams in.
//! * **Sharing** (sender): `share` hashes the file and registers an *offer*. Offer metadata
//!   and paths are persisted in the blob-store folder; Pal-specific grants are persisted in
//!   the encrypted message database. With `ImportMode::TryReference` the store points at your
//!   original file instead of copying it, so the file must stay where it is, unchanged, while shared.
//! * **Offer**: a small description (id, hash, size, name) sent as a chat attachment.
//! * **Gate** (sender): the blobs protocol is open to Pals only. On top of that,
//!   `offer_gate` answers only when the requesting Pal has a persisted grant for an active
//!   offer, so `unshare` really stops the sharing.
//! * **Downloading** (receiver): `get` runs a background task. Each download gets its own
//!   small temporary store, placed so that the finished file can be MOVED (renamed, not
//!   copied) into place: inside the app's own `partial` folder when the destination is on
//!   the same disk, otherwise in a hidden `.pal2pal-<id>` folder next to the destination
//!   (a rename can't cross disks, and a copy would be slow and need twice the space).
//!   The temporary folder is deleted when the download completes. Interrupted downloads
//!   retry with backoff and keep verified chunks; unfinished transfers are persisted and
//!   resume on startup by default, or when their sender is added again.
//! * **No duplicates**: the same file (same hash) can't be offered twice, and can't be
//!   downloaded twice at the same time.
//! * **Relay limit**: public relays are shared infrastructure, so a file bigger than
//!   `RELAY_MAX_BYTES` only moves over a DIRECT connection. Both sides enforce this: before
//!   the transfer (after giving iroh a few seconds to find a direct path) and during it (a
//!   direct connection that falls back to a relay is cut). Whoever refuses closes the
//!   connection with an application code and a plain-text reason, and the other side shows
//!   that reason to its user. The same mechanism explains other refusals ("not shared any
//!   more", "the file changed").
//! * **Download folder**: files go to the Downloads folder unless the user picks a folder.
//!   The current folder is never used (an app started from a shortcut can have
//!   `C:\Windows\System32` as its current folder), and the folder is tested for write access
//!   BEFORE the download starts.
//!   Set `PAL2PAL_DOWNLOAD_DIR` to override it, or `PAL2PAL_BLOB_STORE_DIR` to override the
//!   blob store location. Relative override paths are resolved from the user's home folder.
//!
//! In the main store, tags are how the store knows what to keep: `offer/<id>` protects a
//! shared file's hash data while it is shared, and everything untagged is garbage-collected.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, ConnectionError, QuicTransportConfig, VarInt},
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_blobs::{
    BlobFormat, BlobsProtocol, Hash, HashAndFormat,
    api::{
        blobs::{AddPathOptions, ExportMode, ExportOptions, ImportMode},
        remote::GetProgressItem,
    },
    provider::events::{AbortReason, EventMask, EventSender, ProviderMessage, RequestMode},
    store::{
        GcConfig,
        fs::{FsStore, options::Options},
    },
};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::{
    io::AsyncWriteExt,
    sync::watch,
    sync::{Mutex as AsyncMutex, RwLock},
};

use crate::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    identity,
    monitor::Monitor,
    offers::{
        MAX_PASTED_MEDIA_BYTES, Offer, OfferRegistry, OutgoingOffer, new_offer_id, offer_tag,
    },
    pal_id::PalId,
    pals::Pals,
    protocol_guard::is_peer_authorization_rejection,
    storage::MessageStore,
    task_supervisor::TaskSupervisor,
};

pub use crate::offers::{OfferId, OfferTicket, short_id, short_id as short_offer_id};

pub(crate) struct TransferStartOptions<'a> {
    pub(crate) endpoint: Endpoint,
    pub(crate) local_pal_id: PalId,
    pub(crate) pals: Arc<RwLock<Pals>>,
    pub(crate) address_cache: Arc<RwLock<PeerAddressCache>>,
    pub(crate) message_store: Arc<MessageStore>,
    pub(crate) monitor: Monitor,
    pub(crate) store_dir: &'a Path,
    pub(crate) configured_download_dir: Option<&'a Path>,
    pub(crate) auto_resume_downloads: bool,
    pub(crate) task_supervisor: Arc<TaskSupervisor>,
}

/// How long to wait for the sender before giving up on connecting.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// How often the store removes data that no tag protects any more.
const GC_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Longest file name we create on disk (in characters).
const MAX_NAME_LEN: usize = 200;
const BLOB_STORE_DIR_ENV: &str = "PAL2PAL_BLOB_STORE_DIR";
const DOWNLOAD_DIR_ENV: &str = "PAL2PAL_DOWNLOAD_DIR";
const OFFER_MANIFEST_FILE_NAME: &str = "offers.json";
const OFFER_MANIFEST_VERSION: u32 = 1;
const DOWNLOAD_MANIFEST_FILE_NAME: &str = "downloads-v2.json";
const DOWNLOAD_MANIFEST_VERSION: u32 = 1;
const DOWNLOAD_RETRY_BACKOFF_SECS: [u64; 6] = [2, 5, 15, 30, 60, 300];

/// Largest file allowed over a relay. Public relays are shared infrastructure, so bigger
/// files must go over a direct connection.
pub const RELAY_MAX_BYTES: u64 = 99999 * 1024 * 1024; // Temporary high threshold while path detection is unreliable.
/// iroh usually starts on a relay and switches to a direct path a moment later. For files
/// over the limit we wait this long for that switch before treating the connection as
/// relayed, and a direct connection that falls back to a relay for this long is cut.
const DIRECT_PATH_GRACE: Duration = Duration::from_secs(10);
/// How often the connection's current path is looked at.
const PATH_POLL: Duration = Duration::from_millis(500);

// When we refuse a transfer we close the connection with one of these application codes
// and a short human-readable reason, so the other side can tell its user exactly why.
const CLOSE_NOT_SHARED: u32 = 0x7001;
const CLOSE_FILE_CHANGED: u32 = 0x7002;
const CLOSE_RELAY_LIMIT: u32 = 0x7003;
/// The range of codes above, as the other side sees them.
const REFUSAL_CODES: std::ops::RangeInclusive<u64> = 0x7001..=0x70ff;
/// QUIC limits the size of a close reason; stay well below it.
const MAX_REASON_LEN: usize = 180;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedOffer {
    offer: Offer,
    path: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
struct OfferManifest {
    version: u32,
    offers: Vec<PersistedOffer>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedDownload {
    ticket: OfferTicket,
    dest: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
struct DownloadManifest {
    version: u32,
    downloads: Vec<PersistedDownload>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct DownloadKey {
    from: PalId,
    offer_id: OfferId,
}

impl From<&PersistedDownload> for DownloadKey {
    fn from(download: &PersistedDownload) -> Self {
        Self {
            from: download.ticket.from,
            offer_id: download.ticket.offer.id,
        }
    }
}

#[derive(Debug)]
enum DownloadFailure {
    Retryable(anyhow::Error),
    Permanent(anyhow::Error),
}

impl DownloadFailure {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Retryable(error) | Self::Permanent(error) => error,
        }
    }
}

impl From<anyhow::Error> for DownloadFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::Permanent(error)
    }
}

impl std::fmt::Display for DownloadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retryable(error) | Self::Permanent(error) => write!(formatter, "{error:#}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadState {
    /// Created, not connected yet.
    Starting,
    /// Bytes are arriving.
    Downloading,
    /// Everything arrived and was verified; moving it into place.
    Exporting,
    Completed,
    Failed(String),
}

impl DownloadState {
    /// Still running (as opposed to finished or failed)?
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Downloading | Self::Exporting)
    }
}

/// One download, as shown by the `transfers` command.
#[derive(Clone, Debug)]
pub struct DownloadInfo {
    pub id: u64,
    pub from: PalId,
    remote_endpoint: EndpointId,
    pub offer: Offer,
    pub dest: PathBuf,
    /// Bytes we have so far (includes data from earlier attempts).
    pub done: u64,
    pub state: DownloadState,
    pub speed_bytes_per_sec: u64,
    pub path_kind: PathKind,
    pub rtt: Option<Duration>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedDownloadInfo {
    pub id: String,
    pub offer_id: String,
    pub from: PalId,
    pub name: String,
    pub size: u64,
    pub destination: PathBuf,
    pub ticket: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedOfferInfo {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub path: PathBuf,
    pub available: bool,
    pub recipients: Vec<PalId>,
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

pub struct TransferService {
    endpoint: Endpoint,
    local_pal_id: PalId,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    message_store: Arc<MessageStore>,
    monitor: Monitor,
    task_supervisor: Arc<TaskSupervisor>,
    shutdown: watch::Sender<bool>,
    store: FsStore,
    /// The blobs protocol handler wrapped with our relay policy and refusal reporting.
    protocol: TransferProtocol,
    /// Where files go when the user doesn't pick a folder.
    download_dir: PathBuf,
    /// Where temporary download stores go when the destination is on the same disk.
    partial_root: PathBuf,
    /// Files we are sharing.
    offers: OfferRegistry,
    offer_manifest_path: PathBuf,
    offer_state_lock: AsyncMutex<()>,
    download_manifest_path: PathBuf,
    pending_downloads: AsyncMutex<HashMap<DownloadKey, PersistedDownload>>,
    /// Every download since the app started, by transfer id.
    downloads: Mutex<BTreeMap<u64, DownloadInfo>>,
    outgoing_connections: Connections,
    next_transfer_id: AtomicU64,
}

async fn read_offer_manifest(path: &Path) -> Result<Vec<PersistedOffer>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("cannot read offer manifest {}", path.display()));
        }
    };
    let manifest: OfferManifest =
        serde_json::from_slice(&bytes).context("offer manifest is invalid")?;
    ensure!(
        manifest.version == OFFER_MANIFEST_VERSION,
        "unsupported offer manifest version {}",
        manifest.version
    );
    Ok(manifest.offers)
}

async fn write_offer_manifest(path: &Path, offers: &[PersistedOffer]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("offer manifest path has no parent"))?;
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("cannot create offer manifest folder {}", parent.display()))?;
    let contents = serde_json::to_vec_pretty(&OfferManifest {
        version: OFFER_MANIFEST_VERSION,
        offers: offers.to_vec(),
    })
    .context("cannot serialize offer manifest")?;
    let temp_path = path.with_extension("json.tmp");
    let mut file = tokio::fs::File::create(&temp_path)
        .await
        .with_context(|| format!("cannot create {}", temp_path.display()))?;
    file.write_all(&contents)
        .await
        .with_context(|| format!("cannot write {}", temp_path.display()))?;
    file.sync_all()
        .await
        .with_context(|| format!("cannot flush {}", temp_path.display()))?;
    drop(file);
    tokio::fs::rename(&temp_path, path)
        .await
        .with_context(|| format!("cannot replace offer manifest {}", path.display()))?;
    Ok(())
}

async fn read_download_manifest(path: &Path) -> Result<Vec<PersistedDownload>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("cannot read download manifest {}", path.display()));
        }
    };
    let value = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(value) => value,
        Err(error) => {
            let reason = format!("download manifest is invalid: {error}");
            return Err(discard_download_manifest(path, reason).await);
        }
    };
    let version = value.get("version").and_then(serde_json::Value::as_u64);
    if version != Some(u64::from(DOWNLOAD_MANIFEST_VERSION)) {
        let reason = format!(
            "unsupported or missing download manifest version {}",
            version.map_or_else(|| "unknown".to_owned(), |version| version.to_string())
        );
        return Err(discard_download_manifest(path, reason).await);
    }
    let Some(entries) = value.get("downloads").and_then(serde_json::Value::as_array) else {
        return Err(discard_download_manifest(
            path,
            "download manifest has no downloads list".to_owned(),
        )
        .await);
    };

    let mut downloads = Vec::with_capacity(entries.len());
    let mut invalid_count = 0;
    let mut first_invalid = None;
    for entry in entries {
        match serde_json::from_value(entry.clone()) {
            Ok(download) => downloads.push(download),
            Err(error) => {
                invalid_count += 1;
                first_invalid.get_or_insert(error);
            }
        }
    }
    if invalid_count > 0 {
        let first_invalid = first_invalid.expect("invalid count is nonzero");
        write_download_manifest(path, &downloads)
            .await
            .with_context(|| {
                format!(
                    "could not remove {invalid_count} invalid persisted download ticket(s): {first_invalid}"
                )
            })?;
        bail!(
            "download manifest contained {invalid_count} invalid persisted download ticket(s); removed them from storage (first error: {first_invalid})"
        );
    }
    Ok(downloads)
}

async fn discard_download_manifest(path: &Path, reason: String) -> anyhow::Error {
    match tokio::fs::remove_file(path).await {
        Ok(()) => anyhow!("{reason}; removed the invalid manifest from storage"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow!("{reason}; the invalid manifest was already absent from storage")
        }
        Err(error) => anyhow!("{reason}; could not remove the invalid manifest: {error}"),
    }
}

pub async fn saved_downloads(store_dir: &Path) -> Result<Vec<SavedDownloadInfo>> {
    let downloads = read_download_manifest(&store_dir.join(DOWNLOAD_MANIFEST_FILE_NAME)).await?;
    Ok(downloads
        .into_iter()
        .map(|download| SavedDownloadInfo {
            id: format!(
                "{}-{}",
                download.ticket.from,
                short_id(&download.ticket.offer.id)
            ),
            offer_id: hex::encode(download.ticket.offer.id),
            from: download.ticket.from,
            name: download.ticket.offer.name.clone(),
            size: download.ticket.offer.size,
            destination: download.dest,
            ticket: download.ticket.encode(),
        })
        .collect())
}

pub(crate) async fn saved_offers(
    store_dir: &Path,
    message_store: &MessageStore,
) -> Result<Vec<SavedOfferInfo>> {
    let offers = read_offer_manifest(&store_dir.join(OFFER_MANIFEST_FILE_NAME)).await?;
    let mut recipients = HashMap::<OfferId, Vec<PalId>>::new();
    for grant in message_store.file_grants().await? {
        recipients
            .entry(grant.grant_id)
            .or_default()
            .push(grant.pal_id);
    }
    let mut saved = Vec::with_capacity(offers.len());
    for offer in offers {
        let Some(recipients) = recipients.remove(&offer.offer.id) else {
            continue;
        };
        let available = match tokio::fs::metadata(&offer.path).await {
            Ok(metadata) => metadata.is_file() && metadata.len() == offer.offer.size,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot inspect shared file {}", offer.path.display())
                });
            }
        };
        saved.push(SavedOfferInfo {
            id: short_id(&offer.offer.id),
            name: offer.offer.name.clone(),
            size: offer.offer.size,
            path: offer.path,
            available,
            recipients,
        });
    }
    Ok(saved)
}

async fn write_download_manifest(path: &Path, downloads: &[PersistedDownload]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("download manifest path has no parent"))?;
    tokio::fs::create_dir_all(parent).await.with_context(|| {
        format!(
            "cannot create download manifest folder {}",
            parent.display()
        )
    })?;
    let contents = serde_json::to_vec_pretty(&DownloadManifest {
        version: DOWNLOAD_MANIFEST_VERSION,
        downloads: downloads.to_vec(),
    })
    .context("cannot serialize download manifest")?;
    let temp_path = path.with_extension("json.tmp");
    let mut file = tokio::fs::File::create(&temp_path)
        .await
        .with_context(|| format!("cannot create {}", temp_path.display()))?;
    file.write_all(&contents)
        .await
        .with_context(|| format!("cannot write {}", temp_path.display()))?;
    file.sync_all()
        .await
        .with_context(|| format!("cannot flush {}", temp_path.display()))?;
    drop(file);
    tokio::fs::rename(&temp_path, path)
        .await
        .with_context(|| format!("cannot replace download manifest {}", path.display()))?;
    Ok(())
}

async fn restore_offer(store: &FsStore, persisted: &PersistedOffer) -> Result<OutgoingOffer> {
    let before = tokio::fs::metadata(&persisted.path)
        .await
        .with_context(|| format!("cannot read {}", persisted.path.display()))?;
    ensure!(
        before.is_file(),
        "{} is no longer a file",
        persisted.path.display()
    );
    let tag = offer_tag(&persisted.offer.id);
    let content = store
        .blobs()
        .add_path_with_opts(AddPathOptions {
            path: persisted.path.clone(),
            format: BlobFormat::Raw,
            mode: ImportMode::TryReference,
        })
        .with_named_tag(&tag)
        .await
        .with_context(|| format!("cannot rehash {}", persisted.path.display()))?;
    let after = tokio::fs::metadata(&persisted.path)
        .await
        .with_context(|| format!("cannot read {}", persisted.path.display()))?;
    ensure!(
        before.len() == after.len() && before.modified().ok() == after.modified().ok(),
        "{} changed while its offer was being restored",
        persisted.path.display()
    );
    ensure!(
        content.hash == persisted.offer.hash && after.len() == persisted.offer.size,
        "{} no longer matches its saved offer",
        persisted.path.display()
    );
    Ok(OutgoingOffer::new(
        persisted.offer.clone(),
        persisted.path.clone(),
        tag,
        after.len(),
        after.modified().ok(),
    ))
}

impl TransferService {
    pub(crate) async fn start_with_download_dir_and_supervisor(
        options: TransferStartOptions<'_>,
    ) -> Result<Arc<Self>> {
        let TransferStartOptions {
            endpoint,
            local_pal_id,
            pals,
            address_cache,
            message_store,
            monitor,
            store_dir,
            configured_download_dir,
            auto_resume_downloads,
            task_supervisor,
        } = options;
        tokio::fs::create_dir_all(store_dir)
            .await
            .with_context(|| format!("cannot create {}", store_dir.display()))?;

        let mut options = Options::new(store_dir);
        options.gc = Some(GcConfig {
            interval: GC_INTERVAL,
            add_protected: None,
        });
        let store = FsStore::load_with_opts(store_dir.join("blobs.db"), options)
            .await
            .context("cannot open the blob store")?;

        let offer_manifest_path = store_dir.join(OFFER_MANIFEST_FILE_NAME);
        let persisted_offers = read_offer_manifest(&offer_manifest_path).await?;
        let mut grant_recipients: HashMap<OfferId, HashSet<PalId>> = HashMap::new();
        for grant in message_store.file_grants().await? {
            grant_recipients
                .entry(grant.grant_id)
                .or_default()
                .insert(grant.pal_id);
        }
        let download_manifest_path = store_dir.join(DOWNLOAD_MANIFEST_FILE_NAME);
        let pending_downloads = read_download_manifest(&download_manifest_path)
            .await?
            .into_iter()
            .map(|download| (DownloadKey::from(&download), download))
            .collect();

        // Clear stale tags before restoring the offers that are still valid.
        store.tags().delete_prefix("offer/").await?;
        // Earlier versions downloaded into this store and protected the data with `dl/`
        // tags. Downloads live next to their destination now, so release that old data too.
        store.tags().delete_prefix("dl/").await?;

        // Sibling of the main store folder: `<app folder>/partial/<download id>`.
        let partial_root = store_dir.parent().unwrap_or(store_dir).join("partial");
        tokio::fs::create_dir_all(&partial_root)
            .await
            .with_context(|| format!("cannot create {}", partial_root.display()))?;

        let offers = OfferRegistry::new();
        let mut granted_offers = Vec::new();
        for persisted in persisted_offers {
            let recipients = grant_recipients.remove(&persisted.offer.id);
            let Some(recipients) = recipients.filter(|recipients| !recipients.is_empty()) else {
                store.tags().delete(&offer_tag(&persisted.offer.id)).await?;
                continue;
            };
            let id = hex::encode(persisted.offer.id);
            match restore_offer(&store, &persisted).await {
                Ok(mut outgoing) => {
                    for recipient in recipients {
                        outgoing.add_recipient(recipient);
                    }
                    if let Err(existing) = offers.insert_if_unique_hash(outgoing.clone()) {
                        store.tags().delete(&outgoing.tag).await?;
                        message_store.remove_file_grant(persisted.offer.id).await?;
                        monitor.log(format!(
                            "skipped restored offer={} because its content duplicates offer={}",
                            id,
                            hex::encode(existing)
                        ));
                    } else {
                        granted_offers.push(persisted);
                        monitor.log(format!("restored file offer={id}"));
                    }
                }
                Err(error) => {
                    store.tags().delete(&offer_tag(&persisted.offer.id)).await?;
                    granted_offers.push(persisted.clone());
                    monitor.log(format!(
                        "could not restore file offer={} path={} error={error:#}",
                        id,
                        persisted.path.display()
                    ));
                }
            }
        }
        for orphaned_offer_id in grant_recipients.keys().copied().collect::<Vec<_>>() {
            message_store.remove_file_grant(orphaned_offer_id).await?;
        }
        write_offer_manifest(&offer_manifest_path, &granted_offers).await?;

        let download_dir = match configured_download_dir {
            Some(path) => path.to_path_buf(),
            None => default_download_dir(store_dir.parent().unwrap_or(store_dir))?,
        };

        let connections: Connections = Arc::default();
        let outgoing_connections: Connections = Arc::default();
        let (shutdown, _) = watch::channel(false);
        let blobs = BlobsProtocol::new(
            &store,
            Some(offer_gate(
                offers.clone(),
                connections.clone(),
                pals.clone(),
                monitor.clone(),
                task_supervisor.clone(),
            )),
        );
        let protocol = TransferProtocol {
            inner: blobs,
            connections,
            monitor: monitor.clone(),
            pals: pals.clone(),
        };

        let service = Arc::new(Self {
            endpoint,
            local_pal_id,
            pals,
            address_cache,
            message_store,
            monitor,
            task_supervisor,
            shutdown,
            store,
            protocol,
            download_dir,
            partial_root,
            offers,
            offer_manifest_path,
            offer_state_lock: AsyncMutex::new(()),
            download_manifest_path,
            pending_downloads: AsyncMutex::new(pending_downloads),
            downloads: Mutex::new(BTreeMap::new()),
            outgoing_connections,
            next_transfer_id: AtomicU64::new(1),
        });
        if auto_resume_downloads {
            service.resume_saved_downloads(None).await;
        }
        Ok(service)
    }

    /// The handler to register on the Router under `iroh_blobs::ALPN`.
    pub fn protocol(&self) -> TransferProtocol {
        self.protocol.clone()
    }

    /// Where files are saved when the user doesn't choose a folder.
    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    /// Stops running downloads (called on app shutdown, before the Router closes the store).
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
        for download in lock(&self.downloads).values_mut() {
            if download.state.is_active() {
                download.state = DownloadState::Failed("stopped".to_owned());
                download.speed_bytes_per_sec = 0;
            }
        }
        close_connections(&self.outgoing_connections, None);
        close_connections(&self.protocol.connections, None);
    }

    pub fn remove_peer(&self, remote: EndpointId) {
        for download in lock(&self.downloads)
            .values_mut()
            .filter(|download| download.remote_endpoint == remote && download.state.is_active())
        {
            download.state =
                DownloadState::Failed("the sender is no longer an authorized Pal".to_owned());
            download.speed_bytes_per_sec = 0;
        }

        close_connections(&self.outgoing_connections, Some(remote));
        close_connections(&self.protocol.connections, Some(remote));
    }

    // -----------------------------------------------------------------------
    // Sender side
    // -----------------------------------------------------------------------

    /// Grants one Pal access to a file, reusing an existing offer for identical content.
    pub async fn share_to(&self, path: &Path, recipient: PalId) -> Result<OfferTicket> {
        let path = std::path::absolute(path)
            .with_context(|| format!("invalid path {}", path.display()))?;
        let meta = tokio::fs::metadata(&path)
            .await
            .with_context(|| format!("cannot read {}", path.display()))?;
        if !meta.is_file() {
            bail!(
                "{} is not a file (folders are not supported yet)",
                path.display()
            );
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;

        if let Some(existing_id) = self.offers.find_by_path(&path) {
            let _offer_state = self.offer_state_lock.lock().await;
            let existing = self
                .offers
                .find_by_id(&existing_id)
                .ok_or_else(|| anyhow!("file offer disappeared while sharing"))?;
            ensure!(
                existing.file_unchanged(),
                "{} changed after it was shared; revoke the old grant before sharing it again",
                path.display()
            );
            self.message_store
                .add_file_grant(existing.offer.id, recipient)
                .await?;
            self.offers.add_recipient(&existing.offer.id, recipient)?;
            return Ok(OfferTicket {
                from: self.local_pal_id,
                offer: existing.offer,
            });
        }

        // Hash the file. The store keeps a reference to it instead of copying it.
        // The named tag protects it from garbage collection until we `unshare`.
        let id = new_offer_id();
        let tag = offer_tag(&id);
        let content = self
            .store
            .blobs()
            .add_path_with_opts(AddPathOptions {
                path: path.clone(),
                format: BlobFormat::Raw,
                mode: ImportMode::TryReference,
            })
            .with_named_tag(&tag)
            .await
            .with_context(|| format!("failed to hash {}", path.display()))?;
        let hashed_meta = match tokio::fs::metadata(&path).await {
            Ok(meta) => meta,
            Err(error) => {
                self.store.tags().delete(&tag).await?;
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        if hashed_meta.len() != meta.len() {
            self.store.tags().delete(&tag).await?;
            bail!("{} changed size while it was being shared", path.display());
        }

        let offer = Offer {
            id,
            hash: content.hash,
            size: hashed_meta.len(),
            name,
        };

        let _offer_state = self.offer_state_lock.lock().await;
        if let Some(existing) = self.offers.find_by_path(&path) {
            self.store.tags().delete(&tag).await?;
            let existing = self
                .offers
                .find_by_id(&existing)
                .ok_or_else(|| anyhow!("file offer disappeared while sharing"))?;
            ensure!(
                existing.file_unchanged(),
                "{} changed after it was shared; revoke the old grant before sharing it again",
                path.display()
            );
            self.message_store
                .add_file_grant(existing.offer.id, recipient)
                .await?;
            self.offers.add_recipient(&existing.offer.id, recipient)?;
            return Ok(OfferTicket {
                from: self.local_pal_id,
                offer: existing.offer,
            });
        }

        if let Some(existing) = self.offers.find_by_hash(&offer.hash) {
            self.store.tags().delete(&tag).await?;
            ensure!(
                existing.file_unchanged(),
                "{} changed after it was shared; revoke the old grant before sharing it again",
                existing.path.display()
            );
            self.message_store
                .add_file_grant(existing.offer.id, recipient)
                .await?;
            self.offers.add_recipient(&existing.offer.id, recipient)?;
            return Ok(OfferTicket {
                from: self.local_pal_id,
                offer: existing.offer,
            });
        }

        let mut outgoing = OutgoingOffer::new(
            offer.clone(),
            path.clone(),
            tag.clone(),
            hashed_meta.len(),
            hashed_meta.modified().ok(),
        );
        outgoing.add_recipient(recipient);
        self.message_store
            .add_file_grant(offer.id, recipient)
            .await?;
        if let Err(existing) = self.offers.insert_if_unique_hash(outgoing) {
            self.message_store.remove_file_grant(offer.id).await?;
            self.store.tags().delete(&tag).await?;
            let existing = self
                .offers
                .find_by_id(&existing)
                .ok_or_else(|| anyhow!("file offer disappeared while sharing"))?;
            ensure!(
                existing.file_unchanged(),
                "{} changed after it was shared; revoke the old grant before sharing it again",
                existing.path.display()
            );
            self.message_store
                .add_file_grant(existing.offer.id, recipient)
                .await?;
            self.offers.add_recipient(&existing.offer.id, recipient)?;
            return Ok(OfferTicket {
                from: self.local_pal_id,
                offer: existing.offer,
            });
        }
        if let Err(error) = self.persist_offers().await {
            let registry_cleanup = self
                .offers
                .remove_by_prefix(&hex::encode(offer.id))
                .map(|_| ());
            let grant_cleanup = self.message_store.remove_file_grant(offer.id).await;
            let tag_cleanup = self.store.tags().delete(&tag).await;
            let cleanup_errors = [
                registry_cleanup.err().map(|error| error.to_string()),
                grant_cleanup.err().map(|error| format!("{error:#}")),
                tag_cleanup.err().map(|error| format!("{error:#}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
            if cleanup_errors.is_empty() {
                return Err(error).context("could not persist file offer");
            }
            return Err(anyhow!(
                "could not persist file offer ({error:#}); rollback also failed: {}",
                cleanup_errors.join("; ")
            ));
        }

        self.monitor.log(format!(
            "transfer shared offer={} hash={} size={} path={}",
            hex::encode(offer.id),
            offer.hash,
            offer.size,
            path.display(),
        ));
        Ok(OfferTicket {
            from: self.local_pal_id,
            offer,
        })
    }

    pub async fn share_bytes_to(
        &self,
        name: &str,
        bytes: &[u8],
        recipient: PalId,
    ) -> Result<OfferTicket> {
        ensure!(!bytes.is_empty(), "media file cannot be empty");
        ensure!(
            bytes.len() <= MAX_PASTED_MEDIA_BYTES,
            "pasted media exceeds the {} MiB limit",
            MAX_PASTED_MEDIA_BYTES / (1024 * 1024)
        );
        let hash = Hash::new(bytes);
        if let Some(existing) = self.offers.find_by_hash(&hash) {
            return self.share_to(&existing.path, recipient).await;
        }

        let store_dir = self
            .offer_manifest_path
            .parent()
            .ok_or_else(|| anyhow!("offer manifest path has no parent"))?;
        let directory = store_dir
            .join("outgoing-media")
            .join(hex::encode(hash.as_bytes()));
        tokio::fs::create_dir_all(&directory)
            .await
            .with_context(|| format!("cannot create media cache {}", directory.display()))?;
        let path = directory.join(sanitize_file_name(name));
        match tokio::fs::read(&path).await {
            Ok(existing) if Hash::new(&existing) == hash => {}
            Ok(_) => bail!(
                "saved media path {} contains unexpected content",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::write(&path, bytes)
                    .await
                    .with_context(|| format!("cannot save pasted media to {}", path.display()))?;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot inspect media cache {}", path.display()));
            }
        }
        self.share_to(&path, recipient).await
    }

    /// Our active offers, oldest first is not guaranteed.
    pub fn offers(&self) -> Vec<OutgoingOffer> {
        self.offers.list()
    }

    async fn persist_offers(&self) -> Result<()> {
        let persisted = self
            .offers
            .list()
            .into_iter()
            .map(|outgoing| PersistedOffer {
                offer: outgoing.offer,
                path: outgoing.path,
            })
            .collect::<Vec<_>>();
        write_offer_manifest(&self.offer_manifest_path, &persisted).await
    }

    async fn persist_pending_download(&self, download: PersistedDownload) -> Result<()> {
        let key = DownloadKey::from(&download);
        let mut pending = self.pending_downloads.lock().await;
        let previous = pending.insert(key, download);
        let snapshot = pending.values().cloned().collect::<Vec<_>>();
        if let Err(error) = write_download_manifest(&self.download_manifest_path, &snapshot).await {
            if let Some(previous) = previous {
                pending.insert(key, previous);
            } else {
                pending.remove(&key);
            }
            return Err(error).context("could not persist pending download");
        }
        Ok(())
    }

    async fn forget_pending_download(&self, key: DownloadKey) -> Result<()> {
        let mut pending = self.pending_downloads.lock().await;
        let Some(removed) = pending.remove(&key) else {
            return Ok(());
        };
        let snapshot = pending.values().cloned().collect::<Vec<_>>();
        if let Err(error) = write_download_manifest(&self.download_manifest_path, &snapshot).await {
            pending.insert(key, removed);
            return Err(error).context("could not remove completed download from manifest");
        }
        Ok(())
    }

    async fn resume_saved_downloads(self: &Arc<Self>, remote: Option<EndpointId>) {
        let pals = self.pals.read().await;
        let saved = self
            .pending_downloads
            .lock()
            .await
            .values()
            .filter(|download| {
                remote.is_none_or(|remote| {
                    pals.get_by_id(&download.ticket.from)
                        .is_some_and(|pal| pal.endpoint_id == remote)
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        drop(pals);
        for download in saved {
            if self
                .pals
                .read()
                .await
                .get_by_id(&download.ticket.from)
                .is_none()
            {
                continue;
            }
            match self
                .get(download.ticket.clone(), Some(&download.dest))
                .await
            {
                Ok(id) => self.monitor.log(format!(
                    "resuming file transfer #{id} from {}",
                    download.ticket.from
                )),
                Err(error) => self.monitor.log(format!(
                    "could not resume file transfer from {}: {error:#}",
                    download.ticket.from
                )),
            }
        }
    }

    pub async fn resume_downloads_from(self: &Arc<Self>, remote: EndpointId) {
        self.resume_saved_downloads(Some(remote)).await;
    }

    /// Revokes an offer. New blob requests are refused immediately; active transfers may finish.
    pub async fn unshare(&self, id_prefix: &str) -> Result<OutgoingOffer> {
        let _offer_state = self.offer_state_lock.lock().await;
        let removed = self.offers.remove_by_prefix(id_prefix)?;
        if let Err(error) = self.message_store.remove_file_grant(removed.offer.id).await {
            if let Err(existing) = self.offers.insert_if_unique_hash(removed.clone()) {
                return Err(anyhow!(
                    "could not persist grant revocation ({error:#}) or restore offer {}; duplicate offer {} exists",
                    short_id(&removed.offer.id),
                    short_id(&existing)
                ));
            }
            return Err(error).context("could not persist grant revocation");
        }
        let manifest_result = self.persist_offers().await;
        let tag_result = self.store.tags().delete(&removed.tag).await;
        manifest_result.context("grant was revoked, but offer metadata could not be persisted")?;
        tag_result.context("grant was revoked, but its blob tag could not be removed")?;
        self.monitor.log(format!(
            "transfer unshared offer={}",
            hex::encode(removed.offer.id)
        ));
        Ok(removed)
    }

    // -----------------------------------------------------------------------
    // Receiver side
    // -----------------------------------------------------------------------

    /// Starts downloading an offer in the background. Returns the transfer id.
    /// `dest` is a folder or a file path (a relative one is relative to the download folder);
    /// without it the file goes in the download folder.
    pub async fn get(self: &Arc<Self>, ticket: OfferTicket, dest: Option<&Path>) -> Result<u64> {
        let OfferTicket { from, offer } = ticket;
        if from == self.local_pal_id {
            bail!("that is your own offer");
        }
        let remote_endpoint = self
            .pals
            .read()
            .await
            .get_by_id(&from)
            .map(|pal| pal.endpoint_id)
            .ok_or_else(|| anyhow!("the sender is not an authorized Pal (use `meet` first)"))?;
        let dest = resolve_destination(dest, &offer.name, &self.download_dir)?;
        check_destination_allowed(&dest)?;
        // Find out NOW if the folder can't be written, not after downloading everything.
        ensure_writable(dest.parent().unwrap_or(&self.download_dir)).await?;

        // Register the download. Everything that must not happen twice is checked in the
        // same critical section as the insert, so two `get`s can't both slip through.
        let id = self.next_transfer_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut downloads = lock(&self.downloads);
            for other in downloads.values().filter(|d| d.state.is_active()) {
                if other.offer.hash == offer.hash {
                    bail!(
                        "this file is already being downloaded (transfer #{})",
                        other.id
                    );
                }
                if other.dest == dest {
                    bail!(
                        "transfer #{} is already writing to {}",
                        other.id,
                        dest.display()
                    );
                }
            }
            downloads.insert(
                id,
                DownloadInfo {
                    id,
                    from,
                    remote_endpoint,
                    offer: offer.clone(),
                    dest: dest.clone(),
                    done: 0,
                    state: DownloadState::Starting,
                    speed_bytes_per_sec: 0,
                    path_kind: PathKind::Unknown,
                    rtt: None,
                },
            );
        }

        let persisted = PersistedDownload {
            ticket: OfferTicket {
                from,
                offer: offer.clone(),
            },
            dest: dest.clone(),
        };
        let key = DownloadKey::from(&persisted);
        if let Err(error) = self.persist_pending_download(persisted).await {
            lock(&self.downloads).remove(&id);
            return Err(error);
        }

        let service = self.clone();
        if !self
            .task_supervisor
            .spawn(async move { service.run_download(id).await })
        {
            lock(&self.downloads).remove(&id);
            self.forget_pending_download(key).await?;
            bail!("transfer service is shutting down");
        }
        Ok(id)
    }

    pub async fn get_ticket(self: &Arc<Self>, ticket: &str, dest: Option<&Path>) -> Result<u64> {
        let ticket = OfferTicket::decode(ticket)?;
        self.get(ticket, dest).await
    }

    /// A snapshot of all downloads, for the `transfers` command.
    pub fn downloads(&self) -> Vec<DownloadInfo> {
        lock(&self.downloads).values().cloned().collect()
    }

    /// Background task of one download: runs it and records how it ended.
    async fn run_download(self: Arc<Self>, id: u64) {
        let Some(info) = lock(&self.downloads).get(&id).cloned() else {
            return;
        };
        let mut backoff_index = 0usize;
        let result = loop {
            if !lock(&self.downloads)
                .get(&id)
                .is_some_and(|download| download.state.is_active())
            {
                return;
            }
            match self.download(&info).await {
                Ok(path) => break Ok(path),
                Err(DownloadFailure::Permanent(error)) => break Err(error),
                Err(DownloadFailure::Retryable(error))
                    if is_peer_authorization_rejection(&error) =>
                {
                    break Err(error.context("the sender rejected this Pal's authorization"));
                }
                Err(DownloadFailure::Retryable(error)) => {
                    if !self.pals.read().await.contains(&info.remote_endpoint) {
                        break Err(error.context("the sender is no longer an authorized Pal"));
                    }
                    self.monitor
                        .log(format!("transfer #{id} interrupted; retrying: {error:#}"));
                    self.update_download(id, |download| {
                        if download.state.is_active() {
                            download.state = DownloadState::Starting;
                            download.speed_bytes_per_sec = 0;
                        }
                    });
                    let seconds = DOWNLOAD_RETRY_BACKOFF_SECS
                        [backoff_index.min(DOWNLOAD_RETRY_BACKOFF_SECS.len() - 1)];
                    backoff_index = backoff_index.saturating_add(1);
                    let mut shutdown = self.shutdown.subscribe();
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {}
                    }
                }
            }
        };

        let (state, line) = match result {
            Ok(saved_to) => (
                DownloadState::Completed,
                format!(
                    "Transfer #{id} complete: {} -> {}",
                    info.offer.name,
                    saved_to.display()
                ),
            ),
            Err(error) => (
                DownloadState::Failed(format!("{error:#}")),
                format!(
                    "Transfer #{id} failed: {error:#}\n(run `get` with the same ticket to resume)"
                ),
            ),
        };
        let completed = state == DownloadState::Completed;
        let mut recorded = false;
        self.update_download(id, |download| {
            if !download.state.is_active() {
                return;
            }
            if state == DownloadState::Completed {
                download.done = download.offer.size;
            }
            download.state = state.clone();
            recorded = true;
        });
        if recorded {
            self.monitor.log(format!("transfer {line}"));
            println!("\n{line}");
            if completed {
                let key = DownloadKey {
                    from: info.from,
                    offer_id: info.offer.id,
                };
                if let Err(error) = self.forget_pending_download(key).await {
                    self.monitor.log(format!(
                        "completed transfer #{id} remains in the resume manifest: {error:#}"
                    ));
                }
            }
        }
    }

    /// Downloads the file next to its destination, then moves it into place.
    /// Returns the path the file was finally saved to.
    async fn download(&self, info: &DownloadInfo) -> std::result::Result<PathBuf, DownloadFailure> {
        let content = HashAndFormat {
            hash: info.offer.hash,
            format: BlobFormat::Raw,
        };

        // The last step is a rename, which is instant only if the store and destination
        // are on the same disk (see `partial_dir_for`).
        let folder = info
            .dest
            .parent()
            .ok_or_else(|| anyhow!("{} has no folder", info.dest.display()))?;
        tokio::fs::create_dir_all(folder)
            .await
            .with_context(|| format!("cannot create {}", folder.display()))?;
        let partial_dir = partial_dir_for(&self.partial_root, &info.dest, &info.offer.hash);
        tokio::fs::create_dir_all(&partial_dir)
            .await
            .with_context(|| format!("cannot create {}", partial_dir.display()))?;
        #[cfg(windows)]
        if partial_dir.parent() == Some(folder) {
            hide_folder(&partial_dir).await?;
        }
        let partial = open_partial_store(&partial_dir).await?;

        let result = self.fetch_and_move(&partial, info, content).await;

        // Closing the store flushes any verified chunks so a later `get` can resume.
        let result = match (
            result,
            partial
                .shutdown()
                .await
                .context("cannot close the temporary download store"),
        ) {
            (Ok(path), Ok(())) => Ok(path),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => Err(DownloadFailure::Permanent(error)),
            (Err(error), Err(close_error)) => {
                Err(DownloadFailure::Permanent(error.into_error().context(
                    format!("also failed to close the temporary download store: {close_error:#}"),
                )))
            }
        };
        if result.is_ok() {
            if let Err(error) = tokio::fs::remove_dir_all(&partial_dir).await {
                self.monitor.log(format!(
                    "transfer could not remove {}: {error}",
                    partial_dir.display()
                ));
            }
        }
        result
    }

    /// The two steps of a download: fetch what's missing, then move the file into place.
    async fn fetch_and_move(
        &self,
        partial: &FsStore,
        info: &DownloadInfo,
        content: HashAndFormat,
    ) -> std::result::Result<PathBuf, DownloadFailure> {
        // What do we already have from an earlier attempt? Only the rest gets requested.
        let local = partial
            .remote()
            .local(content)
            .await
            .map_err(|error| DownloadFailure::Permanent(anyhow!("{error:#}")))?;
        let already = local.local_bytes();
        self.monitor.log(format!(
            "transfer #{} start hash={} already_have={already}",
            info.id, info.offer.hash
        ));
        self.update_download(info.id, |d| {
            d.state = DownloadState::Downloading;
            d.done = already;
        });

        if !local.is_complete() {
            let connection = self
                .dial(info.remote_endpoint)
                .await
                .map_err(DownloadFailure::Retryable)?;
            let _registration = self.track_outgoing_connection(&connection);
            if !lock(&self.downloads)
                .get(&info.id)
                .is_some_and(|download| download.state.is_active())
            {
                connection.close(403u32.into(), b"transfer is no longer active");
                return Err(anyhow!("transfer is no longer active").into());
            }

            // Big files must not go over a relay. iroh often starts on a relay and switches
            // to a direct path a moment later, so give it time before deciding.
            let big = info.offer.size > RELAY_MAX_BYTES;
            if big && !wait_for_direct(&connection, DIRECT_PATH_GRACE).await {
                let reason = relay_limit_reason(&info.offer.name, info.offer.size);
                // Closing with a reason is how the sender finds out why we hung up.
                close_with_reason(&connection, CLOSE_RELAY_LIMIT, &reason);
                return Err(anyhow!("not downloading: {reason}").into());
            }
            let started = tokio::time::Instant::now();
            let path = path_snapshot(&connection);
            self.update_download(info.id, |download| {
                download.path_kind = path.kind;
                download.rtt = path.rtt;
            });
            self.monitor.log(format!(
                "transfer #{} fetching path={:?} rtt={:?}",
                info.id, path.kind, path.rtt
            ));

            let mut progress = partial.remote().fetch(connection.clone(), content).stream();
            let pull = async {
                let mut finished = false;
                let mut last_reported_bytes = 0u64;
                let mut last_reported_total = already;
                let mut last_reported_at = Instant::now();
                while let Some(item) = progress.next().await {
                    match item {
                        // Bytes received by THIS request; throttle updates to every 256 KiB to avoid lock contention.
                        GetProgressItem::Progress(bytes) => {
                            let now = Instant::now();
                            if bytes == 0
                                || bytes.saturating_sub(last_reported_bytes) >= 256 * 1024
                                || now.duration_since(last_reported_at)
                                    >= Duration::from_millis(500)
                            {
                                let elapsed = now
                                    .duration_since(last_reported_at)
                                    .as_secs_f64()
                                    .max(0.001);
                                last_reported_bytes = bytes;
                                last_reported_at = now;
                                let total_done = already.saturating_add(bytes);
                                let speed = (total_done.saturating_sub(last_reported_total) as f64
                                    / elapsed) as u64;
                                last_reported_total = total_done;
                                let path = path_snapshot(&connection);
                                self.update_download(info.id, |download| {
                                    download.speed_bytes_per_sec = speed;
                                    download.done = total_done;
                                    download.path_kind = path.kind;
                                    download.rtt = path.rtt;
                                });
                            }
                        }
                        GetProgressItem::Done(_) => {
                            finished = true;
                            break;
                        }
                        GetProgressItem::Error(error) => {
                            // If the sender hung up on purpose it said why: show that
                            // instead of a generic error.
                            return Err(match peer_refusal(&connection).await {
                                Some(reason) => DownloadFailure::Permanent(anyhow!(
                                    "the sender stopped the transfer: {reason}"
                                )),
                                None => DownloadFailure::Retryable(
                                    anyhow::Error::new(error).context("download interrupted"),
                                ),
                            });
                        }
                    }
                }
                if finished {
                    Ok(())
                } else {
                    Err(DownloadFailure::Retryable(anyhow!("download ended early")))
                }
            };
            if big {
                // Also watch the path DURING the transfer: if a direct connection falls
                // back to a relay for too long, stop.
                tokio::select! {
                    result = pull => result?,
                    _ = relay_trip(&connection, DIRECT_PATH_GRACE) => {
                        let reason = relay_limit_reason(&info.offer.name, info.offer.size);
                        close_with_reason(&connection, CLOSE_RELAY_LIMIT, &reason);
                        return Err(anyhow!("transfer stopped: {reason}").into());
                    }
                }
            } else {
                pull.await?;
            }

            // A speed line for the monitor, with the path and round-trip time: this is what
            // tells you whether a slow transfer is a network or a configuration problem.
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let fetched = info.offer.size.saturating_sub(already);
            let path = path_snapshot(&connection);
            self.update_download(info.id, |download| {
                download.speed_bytes_per_sec = (fetched as f64 / secs) as u64;
                download.path_kind = path.kind;
                download.rtt = path.rtt;
            });
            self.monitor.log(format!(
                "transfer #{} fetched {} in {secs:.1}s = {}/s, path={:?} rtt={:?}",
                info.id,
                format_size(fetched),
                format_size((fetched as f64 / secs) as u64),
                path.kind,
                path.rtt
            ));
        }

        self.update_download(info.id, |d| {
            d.state = DownloadState::Exporting;
            d.done = d.offer.size;
        });
        // Export to a sibling staging file, then rename it into its final name so a
        // partially written file is never visible at the destination.
        let target = unique_path(info.dest.clone());
        let mut part = target.clone().into_os_string();
        part.push(".part");
        let part = PathBuf::from(part);
        match tokio::fs::remove_file(&part).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DownloadFailure::Permanent(
                    anyhow::Error::new(error).context(format!("cannot remove {}", part.display())),
                ));
            }
        }
        partial
            .blobs()
            .export_with_opts(ExportOptions {
                hash: info.offer.hash,
                mode: ExportMode::TryReference,
                target: part.clone(),
            })
            .await
            .with_context(|| format!("cannot write {}", part.display()))?;
        tokio::fs::rename(&part, &target)
            .await
            .with_context(|| format!("cannot move the file to {}", target.display()))?;
        self.update_download(info.id, |d| d.dest = target.clone());

        Ok(target)
    }

    /// Opens a connection to a Pal for the blobs protocol.
    async fn dial(&self, remote: EndpointId) -> Result<Connection> {
        let pal = self
            .pals
            .read()
            .await
            .get(&remote)
            .cloned()
            .ok_or_else(|| anyhow!("the sender is no longer an authorized Pal"))?;
        let addr = PalAddressBuilder::build(&pal, &*self.address_cache.read().await, unix_now()?);
        let connecting = self.endpoint.connect(addr, iroh_blobs::ALPN);
        let mut shutdown = self.shutdown.subscribe();
        let connection = tokio::select! {
            _ = shutdown.changed() => bail!("transfer service is shutting down"),
            result = tokio::time::timeout(CONNECT_TIMEOUT, connecting) => {
                result
                    .map_err(|_| anyhow!("timed out connecting to the sender (are they online?)"))?
                    .context("could not connect to the sender")?
            }
        };
        if !self.pals.read().await.contains(&remote) || *self.shutdown.borrow() {
            connection.close(403u32.into(), b"Pal authorization is no longer active");
            bail!("the sender is no longer an authorized Pal");
        }
        Ok(connection)
    }

    fn update_download(&self, id: u64, change: impl FnOnce(&mut DownloadInfo)) {
        if let Some(download) = lock(&self.downloads).get_mut(&id) {
            change(download);
        }
    }

    fn track_outgoing_connection(&self, connection: &Connection) -> ConnectionRegistration {
        let id = connection.stable_id() as u64;
        lock(&self.outgoing_connections).insert(id, connection.clone());
        ConnectionRegistration {
            id,
            connections: self.outgoing_connections.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Relay policy and refusals
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    Direct,
    Relay,
    /// No path selected yet (the connection is still being set up).
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PathSnapshot {
    pub(crate) kind: PathKind,
    pub(crate) rtt: Option<Duration>,
}

/// What kind of path is the connection using right now?
///
/// This is the only place that touches iroh's multipath API. Note it reads the SELECTED
/// path: after hole-punching iroh keeps the relay path open as a standby, so "is any
/// path a relay" would wrongly report relayed.
pub(crate) fn path_snapshot(connection: &Connection) -> PathSnapshot {
    // iroh 1.x: `paths()` is a list. On iroh 0.98 it is a watcher instead: use
    // `connection.paths().get()` there (with `use iroh::Watcher;`).
    let paths = connection.paths();
    match paths.iter().find(|path| path.is_selected()) {
        Some(path) => PathSnapshot {
            kind: if path.is_relay() {
                PathKind::Relay
            } else {
                PathKind::Direct
            },
            rtt: Some(path.rtt()),
        },
        None => PathSnapshot {
            kind: PathKind::Unknown,
            rtt: None,
        },
    }
}

/// Waits until the connection uses a direct path. False if it still doesn't after `grace`
/// (relay, or no path decided yet: we refuse when in doubt, to protect the relays).
async fn wait_for_direct(connection: &Connection, grace: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        if path_snapshot(connection).kind == PathKind::Direct {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::select! {
            _ = connection.closed() => return false,
            _ = tokio::time::sleep(PATH_POLL) => {}
        }
    }
}

/// Completes once the connection has been on a relay for `grace` in a row. If the
/// connection closes first it returns immediately.
async fn relay_trip(connection: &Connection, grace: Duration) {
    let mut relayed_since: Option<tokio::time::Instant> = None;
    loop {
        match path_snapshot(connection).kind {
            PathKind::Relay => {
                let since = *relayed_since.get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= grace {
                    return;
                }
            }
            PathKind::Direct => relayed_since = None,
            PathKind::Unknown => {}
        }
        tokio::select! {
            _ = connection.closed() => return,
            _ = tokio::time::sleep(PATH_POLL) => {}
        }
    }
}

/// Sender side: while a big file is being served, cut the connection if it ends up on a relay.
async fn relay_guard(connection: Connection, name: String, size: u64, monitor: Monitor) {
    tokio::select! {
        _ = relay_trip(&connection, DIRECT_PATH_GRACE) => {
            let reason = relay_limit_reason(&name, size);
            monitor.log(format!("transfer cut a relayed transfer: {reason}"));
            println!("\ntransfer: stopped sending: {reason}");
            close_with_reason(&connection, CLOSE_RELAY_LIMIT, &reason);
        }
        _ = connection.closed() => {}
    }
}

/// One sentence that works whichever side says it.
fn relay_limit_reason(name: &str, size: u64) -> String {
    format!(
        "'{}' is {} and files over {} can't be sent over a relay; no direct connection was available",
        clip_name(name),
        format_size(size),
        format_size(RELAY_MAX_BYTES)
    )
}

fn clip_name(name: &str) -> String {
    name.chars().take(40).collect()
}

/// Closes the connection and tells the other side why (see the `CLOSE_*` codes).
fn close_with_reason(connection: &Connection, code: u32, reason: &str) {
    let reason: String = reason.chars().take(MAX_REASON_LEN).collect();
    connection.close(code.into(), reason.as_bytes());
}

/// If the other side closed the connection on purpose, with one of our codes, its reason.
fn refusal_text(error: &ConnectionError) -> Option<String> {
    let ConnectionError::ApplicationClosed(close) = error else {
        return None;
    };
    REFUSAL_CODES
        .contains(&u64::from(close.error_code))
        .then(|| String::from_utf8_lossy(&close.reason).into_owned())
}

/// Waits briefly for the connection to be closed and returns the other side's reason, if
/// it gave one.
async fn peer_refusal(connection: &Connection) -> Option<String> {
    let error = tokio::time::timeout(Duration::from_secs(1), connection.closed())
        .await
        .ok()?;
    refusal_text(&error)
}

struct Refusal {
    code: u32,
    reason: String,
}

impl Refusal {
    fn new(code: u32, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

/// May this request be served? Ok(Some(..)) means yes, and the (name, size) is of a big
/// file whose connection must be watched for the rest of the transfer.
async fn judge_request(
    offers: &OfferRegistry,
    pals: &RwLock<Pals>,
    connection: Option<&Connection>,
    hash: Hash,
    is_blob: bool,
) -> Result<Option<(String, u64)>, Refusal> {
    let pal_id = match connection {
        Some(connection) => pals
            .read()
            .await
            .get(&connection.remote_id())
            .map(|pal| pal.pal_id),
        None => None,
    };
    let offer = if is_blob {
        pal_id.and_then(|pal_id| offers.find_authorized_by_hash(&hash, pal_id))
    } else {
        None
    };
    let Some(offer) = offer else {
        return Err(Refusal::new(
            CLOSE_NOT_SHARED,
            "this file is not being shared (any more)",
        ));
    };
    // The file is shared in place; make sure it is still what we hashed.
    if !offer.file_unchanged() {
        return Err(Refusal::new(
            CLOSE_FILE_CHANGED,
            format!(
                "'{}' was changed or moved after it was shared; the sender must share it again",
                clip_name(&offer.offer.name)
            ),
        ));
    }
    if offer.offer.size <= RELAY_MAX_BYTES {
        return Ok(None);
    }
    match connection {
        Some(connection) if wait_for_direct(connection, DIRECT_PATH_GRACE).await => {
            Ok(Some((offer.offer.name, offer.offer.size)))
        }
        _ => Err(Refusal::new(
            CLOSE_RELAY_LIMIT,
            relay_limit_reason(&offer.offer.name, offer.offer.size),
        )),
    }
}

/// The blobs connections that are open right now, by iroh-blobs' connection id (which is
/// the connection's QUIC `stable_id`). The gate needs the connection itself to look at its
/// path and to close it with a reason.
type Connections = Arc<Mutex<HashMap<u64, Connection>>>;

struct ConnectionRegistration {
    id: u64,
    connections: Connections,
}

impl Drop for ConnectionRegistration {
    fn drop(&mut self) {
        lock(&self.connections).remove(&self.id);
    }
}

fn close_connections(connections: &Connections, remote: Option<EndpointId>) {
    let active = lock(connections)
        .values()
        .filter(|connection| remote.is_none_or(|remote| connection.remote_id() == remote))
        .cloned()
        .collect::<Vec<_>>();
    for connection in active {
        match remote {
            Some(_) => connection.close(403u32.into(), b"Pal authorization was removed"),
            None => connection.close(0u32.into(), b"application is shutting down"),
        }
    }
}

/// Decides, for every incoming request, whether it may be served. Runs for the whole life
/// of the app. Refusals close the connection with a code and a reason.
fn offer_gate(
    offers: OfferRegistry,
    connections: Connections,
    pals: Arc<RwLock<Pals>>,
    monitor: Monitor,
    task_supervisor: Arc<TaskSupervisor>,
) -> EventSender {
    let mask = EventMask {
        // Ask us about every get request.
        get: RequestMode::Intercept,
        // Batch requests could sidestep the hash check, so refuse them outright.
        get_many: RequestMode::Disabled,
        // Push and observe requests stay disabled: Pals can't write into our store.
        ..EventMask::DEFAULT
    };
    let (events, mut requests) = EventSender::channel(32, mask);
    let gate_supervisor = task_supervisor.clone();
    let startup_monitor = monitor.clone();
    let mut shutdown = task_supervisor.subscribe();
    if !task_supervisor.spawn(async move {
        loop {
            let message = tokio::select! {
                _ = shutdown.changed() => break,
                message = requests.recv() => match message {
                    Some(message) => message,
                    None => break,
                },
            };
            let ProviderMessage::GetRequestReceived(request) = message else {
                continue;
            };
            let (offers, connections, pals, monitor) = (
                offers.clone(),
                connections.clone(),
                pals.clone(),
                monitor.clone(),
            );
            let request_monitor = monitor.clone();
            let mut request_shutdown = gate_supervisor.subscribe();
            let request_supervisor = gate_supervisor.clone();
            // Each request is judged in its own task: waiting for a direct path can take
            // seconds and must not hold up other requests.
            if !gate_supervisor.spawn(async move {
                let connection = lock(&connections).get(&request.connection_id).cloned();
                let hash = request.request.hash;
                let is_blob = request.request.ranges.is_blob();
                let result = tokio::select! {
                    _ = request_shutdown.changed() => return,
                    result = judge_request(&offers, &pals, connection.as_ref(), hash, is_blob) => result,
                };
                match result {
                    Ok(watch) => {
                        request.tx.send(Ok(())).await.ok();
                        if let (Some((name, size)), Some(connection)) = (watch, connection) {
                            let relay_connection = connection.clone();
                            if !request_supervisor
                                .spawn(relay_guard(connection, name, size, monitor))
                            {
                                relay_connection
                                    .close(0u32.into(), b"application is shutting down");
                            }
                        }
                    }
                    Err(refusal) => {
                        let who = connection
                            .as_ref()
                            .map(|c| short_endpoint(&c.remote_id()))
                            .unwrap_or_else(|| "unknown".to_owned());
                        monitor.log(format!(
                            "transfer refused a request from {who}: {}",
                            refusal.reason
                        ));
                        println!(
                            "\ntransfer: refused a request from {who}: {}",
                            refusal.reason
                        );
                        // Close first, so the other side sees our reason rather than a
                        // generic stream error.
                        if let Some(connection) = &connection {
                            close_with_reason(connection, refusal.code, &refusal.reason);
                        }
                        request.tx.send(Err(AbortReason::Permission)).await.ok();
                    }
                }
            }) {
                request_monitor.log("skipped transfer request: app is shutting down");
            }
        }
    }) {
        startup_monitor.log("skipped transfer offer gate: app is shutting down");
    }
    events
}

/// The blobs protocol handler, wrapped so that we get to see every incoming connection
/// (for the gate above) and can report why a peer hung up on us.
#[derive(Clone, Debug)]
pub struct TransferProtocol {
    inner: BlobsProtocol,
    connections: Connections,
    monitor: Monitor,
    pals: Arc<RwLock<Pals>>,
}

impl ProtocolHandler for TransferProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let id = connection.stable_id() as u64;
        let remote = connection.remote_id();
        if !self.pals.read().await.contains(&remote) {
            connection.close(403u32.into(), b"endpoint is not an authorized Pal");
            return Ok(());
        }
        lock(&self.connections).insert(id, connection.clone());
        if !self.pals.read().await.contains(&remote) {
            lock(&self.connections).remove(&id);
            connection.close(403u32.into(), b"endpoint is not an authorized Pal");
            return Ok(());
        }
        let result = self.inner.accept(connection.clone()).await;
        lock(&self.connections).remove(&id);

        // The other side may have hung up on purpose and said why (for example: "that file
        // is too big for a relay"). Make sure our user hears about it.
        if let Some(reason) = peer_refusal(&connection).await {
            let line = format!(
                "transfer: {} stopped a transfer: {reason}",
                short_endpoint(&connection.remote_id())
            );
            self.monitor.log(line.clone());
            println!("\n{line}");
        }
        result
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

/// Configures QUIC flow control windows. Pass to `Endpoint::builder(..)`.
///
/// Uses BBR3 congestion control with larger flow-control windows for file transfers.
pub fn quic_transport_config() -> QuicTransportConfig {
    const MIB: u64 = 1024 * 1024;
    const STREAM_WINDOW: u64 = 32 * MIB;
    const CONNECTION_WINDOW: u64 = 64 * MIB;

    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u64(STREAM_WINDOW).unwrap())
        .receive_window(VarInt::from_u64(CONNECTION_WINDOW).unwrap())
        .send_window(CONNECTION_WINDOW) // generous outgoing window
        .build()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Locks a mutex, ignoring poisoning (a panic elsewhere shouldn't take the app down).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// First 8 characters of an endpoint id, enough to recognise a Pal in a log line.
fn short_endpoint(id: &EndpointId) -> String {
    id.to_string().chars().take(8).collect()
}

/// Where a download's temporary store goes. Reusing the hash-derived name lets `get`
/// resume after an interruption when given the same ticket and destination folder.
fn partial_dir_for(partial_root: &Path, dest: &Path, hash: &Hash) -> PathBuf {
    let id = hex::encode(&hash.as_bytes()[..6]);
    if same_volume(partial_root, dest) {
        partial_root.join(id)
    } else {
        let folder = dest.parent().unwrap_or_else(|| Path::new("."));
        folder.join(format!(".pal2pal-{id}"))
    }
}

/// When the volume cannot be determined, use the destination's folder so the final move
/// cannot cross volumes.
fn same_volume(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let device = |path: &Path| std::fs::metadata(path).ok().map(|meta| meta.dev());
        matches!((device(a), device(b)), (Some(x), Some(y)) if x == y)
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let drive = |path: &Path| match std::path::absolute(path).ok()?.components().next()? {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    Some(letter.to_ascii_uppercase())
                }
                _ => None,
            },
            _ => None,
        };
        matches!((drive(a), drive(b)), (Some(x), Some(y)) if x == y)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
}

#[cfg(windows)]
async fn hide_folder(dir: &Path) -> Result<()> {
    use std::process::Stdio;
    let status = tokio::process::Command::new("attrib")
        .arg("+h")
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .with_context(|| format!("cannot hide {}", dir.display()))?;
    if !status.success() {
        bail!("cannot hide {}", dir.display());
    }
    Ok(())
}

async fn open_partial_store(dir: &Path) -> Result<FsStore> {
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("cannot create {}", dir.display()))?;
    FsStore::load_with_opts(dir.join("download.db"), Options::new(dir))
        .await
        .context("cannot open the temporary download store")
}

/// "1.5 GiB", "300 KiB", ...
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Where the blob store lives by default.
pub fn default_store_dir() -> Result<PathBuf> {
    if let Some(path) = configured_directory(BLOB_STORE_DIR_ENV)? {
        return Ok(path);
    }
    Ok(identity::app_data_dir()?.join("blobs"))
}

/// Where files are saved when the user doesn't pick a folder: the Downloads folder.
///
/// Never the current folder: an app started from a shortcut without a "Start in" folder, or
/// with "Run as administrator", has `C:\Windows\System32` as its current folder.
/// `dirs` asks Windows for the real Downloads folder (people move it, e.g. into OneDrive).
pub fn default_download_dir(app_dir: &Path) -> Result<PathBuf> {
    Ok(configured_directory(DOWNLOAD_DIR_ENV)?.unwrap_or_else(|| {
        dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|home| home.join("Downloads")))
            .unwrap_or_else(|| app_dir.join("downloads"))
    }))
}

fn configured_directory(variable: &str) -> Result<Option<PathBuf>> {
    let Some(value) = std::env::var_os(variable) else {
        return Ok(None);
    };
    resolve_configured_directory(PathBuf::from(value), variable, dirs::home_dir()).map(Some)
}

fn resolve_configured_directory(
    path: PathBuf,
    variable: &str,
    home: Option<PathBuf>,
) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("{variable} must not be empty");
    }
    if path.is_absolute() {
        return Ok(path);
    }
    let home =
        home.ok_or_else(|| anyhow!("cannot resolve relative {variable} without a home directory"))?;
    Ok(home.join(path))
}

/// Works out the full path to write to. `dest` may be a folder, a file path, or nothing;
/// a relative one is relative to the download folder, never to the current folder.
/// Existing files are never overwritten.
fn resolve_destination(
    dest: Option<&Path>,
    offered_name: &str,
    download_dir: &Path,
) -> Result<PathBuf> {
    let file_name = sanitize_file_name(offered_name);
    let looks_like_folder =
        |path: &Path| path.is_dir() || path.to_string_lossy().ends_with(['/', '\\']);

    match dest {
        None => Ok(unique_path(download_dir.join(file_name))),
        Some(path) => {
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                download_dir.join(path)
            };
            if looks_like_folder(&path) {
                Ok(unique_path(path.join(file_name)))
            } else if path.exists() {
                bail!("{} already exists", path.display());
            } else {
                Ok(path)
            }
        }
    }
}

/// Refuses folders no download should ever go to. (Without this, an app running as
/// administrator would happily write into the Windows folder.)
fn check_destination_allowed(dest: &Path) -> Result<()> {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        let lower = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
        if lower(dest).starts_with(lower(Path::new(&root))) {
            bail!("refusing to download into the Windows folder; choose another folder");
        }
    }
    let _ = dest;
    Ok(())
}

/// Checks that we can create files in `folder` (creating it if needed) by writing and
/// deleting a tiny test file.
async fn ensure_writable(folder: &Path) -> Result<()> {
    tokio::fs::create_dir_all(folder)
        .await
        .with_context(|| format!("cannot create {}", folder.display()))?;
    let probe = folder.join(format!(
        ".pal2pal-write-test-{}",
        hex::encode(new_offer_id())
    ));
    tokio::fs::File::create(&probe).await.with_context(|| {
        format!(
            "cannot write to {} (pick another folder with `get <ticket> <folder>`)",
            folder.display()
        )
    })?;
    tokio::fs::remove_file(&probe)
        .await
        .with_context(|| format!("cannot remove write test file {}", probe.display()))?;
    Ok(())
}

/// `name.ext` if free, otherwise `name (1).ext`, `name (2).ext`, ...
fn unique_path(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
    (1..)
        .map(|n| folder.join(format!("{stem} ({n}){extension}")))
        .find(|candidate| !candidate.exists())
        .expect("an unbounded range always yields a free name")
}

/// Turns a name received from the network into a safe single file name: no folders,
/// no characters Windows rejects, no reserved device names (CON, NUL, ...).
pub(crate) fn sanitize_file_name(name: &str) -> String {
    // Keep only the last path component, whichever separator the sender's system uses.
    let last = name
        .rsplit(|c| c == '/' || c == '\\')
        .find(|part| !part.trim().is_empty())
        .unwrap_or("");

    let cleaned: String = last
        .chars()
        .scan(0, |units, c| {
            let c = match c {
                '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
                c if c.is_control() => '_',
                c => c,
            };
            let len = c.len_utf16();
            if *units + len > MAX_NAME_LEN {
                return None;
            }
            *units += len;
            Some(c)
        })
        .collect();
    // Windows silently drops trailing dots and spaces, so don't create them.
    let cleaned = cleaned.trim_end_matches(['.', ' ']).trim_start().to_owned();
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        return "download".to_owned();
    }

    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_folders_and_bad_characters() {
        assert_eq!(sanitize_file_name("movie.mkv"), "movie.mkv");
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("C:\\Users\\x\\secret.txt"), "secret.txt");
        assert_eq!(sanitize_file_name("a<b>c:d|e?.txt"), "a_b_c_d_e_.txt");
        assert_eq!(
            sanitize_file_name("tricky\u{0007}name.txt"),
            "tricky_name.txt"
        );
        assert_eq!(sanitize_file_name("trailing. . "), "trailing");
    }

    #[test]
    fn sanitize_handles_reserved_and_empty_names() {
        assert_eq!(sanitize_file_name("CON"), "_CON");
        assert_eq!(sanitize_file_name("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_file_name("COM1.log"), "_COM1.log");
        assert_eq!(sanitize_file_name("COM0.log"), "COM0.log");
        assert_eq!(sanitize_file_name(""), "download");
        assert_eq!(sanitize_file_name(".."), "download");
        assert_eq!(sanitize_file_name("///"), "download");
    }

    #[test]
    fn sanitize_limits_length() {
        let long = "a".repeat(500);
        assert_eq!(sanitize_file_name(&long).chars().count(), MAX_NAME_LEN);

        let long = "\u{1f600}".repeat(150);
        assert!(sanitize_file_name(&long).encode_utf16().count() <= MAX_NAME_LEN);
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn ticket_round_trips_and_rejects_garbage() {
        let from = PalId::new();
        let ticket = OfferTicket {
            from,
            offer: Offer {
                id: [9u8; 16],
                hash: Hash::new(b"hello"),
                size: 5,
                name: "hello.txt".to_owned(),
            },
        };
        let encoded = ticket.encode();
        assert!(encoded.starts_with("offer2"));
        assert!(OfferTicket::decode(&encoded.replacen("offer2", "offer1", 1)).is_err());
        let decoded = OfferTicket::decode(&encoded).unwrap();
        assert_eq!(decoded.from, from);
        assert_eq!(decoded.offer.id, [9u8; 16]);
        assert_eq!(decoded.offer.hash, Hash::new(b"hello"));
        assert_eq!(decoded.offer.size, 5);
        assert_eq!(decoded.offer.name, "hello.txt");

        assert!(OfferTicket::decode("nonsense").is_err());
        assert!(OfferTicket::decode("offer2zz").is_err());
        assert!(OfferTicket::decode("offer2abcd").is_err());
        assert!(OfferTicket::decode(&"x".repeat(4097)).is_err());
    }

    #[tokio::test]
    async fn file_gate_hides_ungranted_and_missing_files_the_same_way() {
        let recipient = PalId::new();
        let hash = Hash::new(b"private file");
        let mut outgoing = OutgoingOffer::new(
            Offer {
                id: [5; 16],
                hash,
                size: 12,
                name: "private.txt".to_owned(),
            },
            PathBuf::from("private.txt"),
            "offer/test".to_owned(),
            12,
            None,
        );
        outgoing.add_recipient(recipient);
        let offers = OfferRegistry::new();
        offers.insert_if_unique_hash(outgoing).unwrap();
        assert!(
            offers
                .find_authorized_by_hash(&hash, PalId::new())
                .is_none()
        );
        assert!(offers.find_authorized_by_hash(&hash, recipient).is_some());

        let root = std::env::temp_dir().join(format!(
            "pal2pal-file-gate-test-{}",
            hex::encode(new_offer_id())
        ));
        let pals = RwLock::new(Pals::open(&root).unwrap());
        let ungranted = judge_request(&offers, &pals, None, hash, true)
            .await
            .unwrap_err();
        let missing = judge_request(&offers, &pals, None, Hash::new(b"missing file"), true)
            .await
            .unwrap_err();
        assert_eq!(ungranted.reason, missing.reason);
        assert_eq!(ungranted.reason, "this file is not being shared (any more)");
    }

    #[tokio::test]
    async fn sharing_deduplicates_content_and_revoke_removes_persisted_grants() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-file-grants-test-{}",
            hex::encode(new_offer_id())
        ));
        let store_dir = root.join("blobs");
        let download_dir = root.join("downloads");
        let first_path = root.join("first.txt");
        let second_path = root.join("second.txt");
        tokio::fs::create_dir_all(&store_dir).await.unwrap();
        tokio::fs::write(&first_path, b"shared bytes")
            .await
            .unwrap();
        tokio::fs::write(&second_path, b"shared bytes")
            .await
            .unwrap();

        let pals = Arc::new(RwLock::new(Pals::open(root.join("pals.json")).unwrap()));
        let address_cache = Arc::new(RwLock::new(
            PeerAddressCache::open(root.join("addresses.json")).unwrap(),
        ));
        let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
            .secret_key(iroh::SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let storage_key = crate::crypto::derive_storage_key(&iroh::SecretKey::generate()).unwrap();
        let message_store = MessageStore::open(root.join("messages"), storage_key.clone())
            .await
            .unwrap();
        let task_supervisor = Arc::new(TaskSupervisor::new());
        let service =
            TransferService::start_with_download_dir_and_supervisor(TransferStartOptions {
                endpoint: endpoint.clone(),
                local_pal_id: PalId::new(),
                pals,
                address_cache,
                message_store: message_store.clone(),
                monitor: Monitor::default(),
                store_dir: &store_dir,
                configured_download_dir: Some(&download_dir),
                auto_resume_downloads: false,
                task_supervisor: task_supervisor.clone(),
            })
            .await
            .unwrap();

        let first_pal = PalId::new();
        let second_pal = PalId::new();
        let first = service.share_to(&first_path, first_pal).await.unwrap();
        let second = service.share_to(&second_path, second_pal).await.unwrap();
        assert_eq!(first.offer.id, second.offer.id);
        assert_eq!(
            service.offers().into_iter().next().unwrap().recipients,
            HashSet::from([first_pal, second_pal])
        );
        assert_eq!(message_store.file_grants().await.unwrap().len(), 2);
        assert_eq!(
            saved_offers(&store_dir, &message_store)
                .await
                .unwrap()
                .len(),
            1
        );

        service.shutdown();
        task_supervisor.cancel();
        task_supervisor
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        endpoint.close().await;
        drop(service);
        message_store.close().await.unwrap();
        drop(message_store);

        let message_store = MessageStore::open(root.join("messages"), storage_key)
            .await
            .unwrap();
        let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
            .secret_key(iroh::SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let task_supervisor = Arc::new(TaskSupervisor::new());
        let service =
            TransferService::start_with_download_dir_and_supervisor(TransferStartOptions {
                endpoint: endpoint.clone(),
                local_pal_id: PalId::new(),
                pals: Arc::new(RwLock::new(Pals::open(root.join("pals.json")).unwrap())),
                address_cache: Arc::new(RwLock::new(
                    PeerAddressCache::open(root.join("addresses.json")).unwrap(),
                )),
                message_store: message_store.clone(),
                monitor: Monitor::default(),
                store_dir: &store_dir,
                configured_download_dir: Some(&download_dir),
                auto_resume_downloads: false,
                task_supervisor: task_supervisor.clone(),
            })
            .await
            .unwrap();
        let restored = service.offers();
        assert_eq!(restored.len(), 1);
        assert_eq!(
            restored[0].recipients,
            HashSet::from([first_pal, second_pal])
        );
        assert!(
            service
                .offers
                .find_authorized_by_hash(&first.offer.hash, first_pal)
                .is_some()
        );

        service.unshare(&short_id(&first.offer.id)).await.unwrap();
        assert!(service.offers().is_empty());
        assert!(message_store.file_grants().await.unwrap().is_empty());

        service.shutdown();
        task_supervisor.cancel();
        task_supervisor
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        endpoint.close().await;
        drop(service);
        message_store.close().await.unwrap();
        drop(message_store);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn offer_manifest_persists_offer_details_and_replaces_old_state() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-offer-manifest-test-{}",
            hex::encode(new_offer_id())
        ));
        let path = root.join(OFFER_MANIFEST_FILE_NAME);
        let saved = PersistedOffer {
            offer: Offer {
                id: [4u8; 16],
                hash: Hash::new(b"shared bytes"),
                size: 12,
                name: "shared.txt".to_owned(),
            },
            path: root.join("shared.txt"),
        };

        write_offer_manifest(&path, std::slice::from_ref(&saved))
            .await
            .unwrap();
        let loaded = read_offer_manifest(&path).await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].offer.id, saved.offer.id);
        assert_eq!(loaded[0].offer.hash, saved.offer.hash);
        assert_eq!(loaded[0].offer.size, saved.offer.size);
        assert_eq!(loaded[0].offer.name, saved.offer.name);
        assert_eq!(loaded[0].path, saved.path);

        write_offer_manifest(&path, &[]).await.unwrap();
        assert!(read_offer_manifest(&path).await.unwrap().is_empty());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn download_manifest_persists_the_ticket_and_destination() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-download-manifest-test-{}",
            hex::encode(new_offer_id())
        ));
        let path = root.join(DOWNLOAD_MANIFEST_FILE_NAME);
        let ticket = OfferTicket {
            from: PalId::new(),
            offer: Offer {
                id: [8; 16],
                hash: Hash::new(b"unfinished download"),
                size: 19,
                name: "unfinished.txt".to_owned(),
            },
        };
        let saved = PersistedDownload {
            ticket: ticket.clone(),
            dest: root.join("downloads").join("unfinished.txt"),
        };

        write_download_manifest(&path, std::slice::from_ref(&saved))
            .await
            .unwrap();
        let loaded = read_download_manifest(&path).await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].ticket.from, ticket.from);
        assert_eq!(loaded[0].ticket.offer.id, ticket.offer.id);
        assert_eq!(loaded[0].ticket.offer.hash, ticket.offer.hash);
        assert_eq!(loaded[0].dest, saved.dest);

        write_download_manifest(&path, &[]).await.unwrap();
        assert!(read_download_manifest(&path).await.unwrap().is_empty());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn invalid_persisted_download_tickets_are_removed_and_reported_once() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-invalid-download-manifest-test-{}",
            hex::encode(new_offer_id())
        ));
        let path = root.join(DOWNLOAD_MANIFEST_FILE_NAME);
        let good = PersistedDownload {
            ticket: OfferTicket {
                from: PalId::new(),
                offer: Offer {
                    id: [8; 16],
                    hash: Hash::new(b"valid ticket"),
                    size: 12,
                    name: "valid.txt".to_owned(),
                },
            },
            dest: root.join("valid.txt"),
        };
        let contents = serde_json::json!({
            "version": DOWNLOAD_MANIFEST_VERSION,
            "downloads": [
                serde_json::to_value(&good).unwrap(),
                { "ticket": "malformed", "dest": "broken.txt" }
            ]
        });
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(&path, serde_json::to_vec(&contents).unwrap())
            .await
            .unwrap();

        let error = read_download_manifest(&path).await.unwrap_err();
        assert!(format!("{error:#}").contains("removed them from storage"));
        let recovered = read_download_manifest(&path).await.unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].ticket.offer.id, good.ticket.offer.id);

        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn invalid_download_manifest_is_deleted_and_reported() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-corrupt-download-manifest-test-{}",
            hex::encode(new_offer_id())
        ));
        let path = root.join(DOWNLOAD_MANIFEST_FILE_NAME);
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(&path, b"{").await.unwrap();

        let error = read_download_manifest(&path).await.unwrap_err();
        assert!(format!("{error:#}").contains("removed the invalid manifest"));
        assert!(tokio::fs::metadata(&path).await.is_err());
        assert!(read_download_manifest(&path).await.unwrap().is_empty());

        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn startup_resumes_saved_downloads_for_authorized_pals() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-download-resume-test-{}",
            hex::encode(new_offer_id())
        ));
        let store_dir = root.join("blobs");
        let download_dir = root.join("downloads");
        tokio::fs::create_dir_all(&store_dir).await.unwrap();

        let remote = iroh::SecretKey::generate().public();
        let remote_pal_id = PalId::new();
        let local_pal_id = PalId::new();
        let mut stored_pals = Pals::open(root.join("pals.json")).unwrap();
        let sender = crate::pals::Pal {
            pal_id: remote_pal_id,
            endpoint_id: remote,
            profile: crate::pals::PalProfile {
                display_name: "Sender".to_owned(),
                about_me: String::new(),
                created_at: 0,
            },
        };
        stored_pals.add(sender.clone()).unwrap();
        let pals = Arc::new(RwLock::new(stored_pals));
        let address_cache = Arc::new(RwLock::new(
            PeerAddressCache::open(root.join("addresses.json")).unwrap(),
        ));
        let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
            .secret_key(iroh::SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let storage_key = crate::crypto::derive_storage_key(&iroh::SecretKey::generate()).unwrap();
        let message_store = MessageStore::open(root.join("messages"), storage_key)
            .await
            .unwrap();
        let saved = PersistedDownload {
            ticket: OfferTicket {
                from: remote_pal_id,
                offer: Offer {
                    id: [9; 16],
                    hash: Hash::new(b"resume on startup"),
                    size: 16,
                    name: "resume.txt".to_owned(),
                },
            },
            dest: download_dir.join("resume.txt"),
        };
        write_download_manifest(
            &store_dir.join(DOWNLOAD_MANIFEST_FILE_NAME),
            std::slice::from_ref(&saved),
        )
        .await
        .unwrap();

        let service =
            TransferService::start_with_download_dir_and_supervisor(TransferStartOptions {
                endpoint: endpoint.clone(),
                local_pal_id,
                pals: pals.clone(),
                address_cache,
                message_store,
                monitor: Monitor::default(),
                store_dir: &store_dir,
                configured_download_dir: Some(&download_dir),
                auto_resume_downloads: true,
                task_supervisor: Arc::new(TaskSupervisor::new()),
            })
            .await
            .unwrap();

        assert_eq!(service.downloads().len(), 1);
        pals.write().await.remove(&remote).unwrap();
        service.remove_peer(remote);
        pals.write().await.add(sender).unwrap();
        service.resume_downloads_from(remote).await;
        let downloads = service.downloads();
        assert_eq!(downloads.len(), 2);
        assert!(!downloads[0].state.is_active());
        assert!(downloads[1].state.is_active());

        service.shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        endpoint.close().await;
        service.message_store.close().await.unwrap();
        drop(service);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn saved_offer_is_restored_only_when_the_file_still_matches() {
        let root = std::env::temp_dir().join(format!(
            "pal2pal-offer-restore-test-{}",
            hex::encode(new_offer_id())
        ));
        let store_dir = root.join("store");
        let file_path = root.join("shared.txt");
        let contents = b"shared bytes";
        tokio::fs::create_dir_all(&store_dir).await.unwrap();
        tokio::fs::write(&file_path, contents).await.unwrap();
        let store = FsStore::load_with_opts(store_dir.join("blobs.db"), Options::new(&store_dir))
            .await
            .unwrap();
        let saved = PersistedOffer {
            offer: Offer {
                id: [5u8; 16],
                hash: Hash::new(contents),
                size: contents.len() as u64,
                name: "shared.txt".to_owned(),
            },
            path: file_path.clone(),
        };

        let restored = restore_offer(&store, &saved).await.unwrap();
        assert!(restored.file_unchanged());

        tokio::fs::write(&file_path, b"changed data").await.unwrap();
        let changed = PersistedOffer {
            offer: Offer {
                id: [6u8; 16],
                ..saved.offer
            },
            path: file_path,
        };
        assert!(restore_offer(&store, &changed).await.is_err());
        store.tags().delete(&restored.tag).await.unwrap();
        store
            .tags()
            .delete(&offer_tag(&changed.offer.id))
            .await
            .unwrap();
        store.shutdown().await.unwrap();
        drop(store);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn destinations_never_depend_on_the_current_folder() {
        let downloads = std::env::temp_dir().join("pal2pal-test-downloads-does-not-exist");

        // No destination: the download folder.
        let path = resolve_destination(None, "movie.mkv", &downloads).unwrap();
        assert_eq!(path, downloads.join("movie.mkv"));

        // A relative folder or file name is relative to the download folder.
        let path =
            resolve_destination(Some(Path::new("videos/")), "movie.mkv", &downloads).unwrap();
        assert_eq!(path, downloads.join("videos/").join("movie.mkv"));
        let path =
            resolve_destination(Some(Path::new("copy.mkv")), "movie.mkv", &downloads).unwrap();
        assert_eq!(path, downloads.join("copy.mkv"));

        // An absolute path is used as it is.
        let absolute = std::env::temp_dir().join("pal2pal-test-absolute.bin");
        let path = resolve_destination(Some(&absolute), "movie.mkv", &downloads).unwrap();
        assert_eq!(path, absolute);
    }

    #[test]
    fn the_default_download_folder_is_the_downloads_folder() {
        let app_dir = Path::new("app-folder");
        let expected = configured_directory(DOWNLOAD_DIR_ENV)
            .unwrap()
            .unwrap_or_else(|| {
                dirs::download_dir()
                    .or_else(|| dirs::home_dir().map(|home| home.join("Downloads")))
                    .unwrap_or_else(|| app_dir.join("downloads"))
            });
        assert_eq!(default_download_dir(app_dir).unwrap(), expected);
    }

    #[test]
    fn configured_relative_directories_are_resolved_from_home() {
        let home = std::env::temp_dir().join("pal2pal-test-home");
        let configured = resolve_configured_directory(
            PathBuf::from("downloads"),
            DOWNLOAD_DIR_ENV,
            Some(home.clone()),
        )
        .unwrap();
        assert_eq!(configured, home.join("downloads"));
    }

    #[test]
    fn refusal_reasons_are_clipped_and_names_shortened() {
        let reason = relay_limit_reason(&"x".repeat(500), 50 * 1024 * 1024);
        assert!(reason.len() < MAX_REASON_LEN + 100);
        assert!(reason.contains("50.0 MiB"));
        assert!(reason.contains(&format_size(RELAY_MAX_BYTES)));
        assert_eq!(clip_name(&"y".repeat(100)).chars().count(), 40);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn partial_store_falls_back_next_to_destination_when_volume_is_unknown_or_different() {
        let hash = Hash::new(b"partial-store-location");
        #[cfg(windows)]
        let (partial_root, dest) = (
            Path::new(r"C:\Users\user\AppData\Local\Pal2pal\partial"),
            Path::new(r"D:\downloads\file.bin"),
        );
        #[cfg(unix)]
        let (partial_root, dest) = (
            Path::new("/missing-app-folder/partial"),
            Path::new("/missing-destination-folder/file.bin"),
        );

        assert_eq!(
            partial_dir_for(partial_root, dest, &hash),
            dest.parent()
                .unwrap()
                .join(format!(".pal2pal-{}", hex::encode(&hash.as_bytes()[..6])))
        );
    }

    #[cfg(windows)]
    #[test]
    fn partial_store_uses_app_folder_when_drive_letters_match() {
        let hash = Hash::new(b"partial-store-location");
        let partial_root = Path::new(r"C:\Users\user\AppData\Local\Pal2pal\partial");
        let dest = Path::new(r"C:\downloads\file.bin");

        assert_eq!(
            partial_dir_for(partial_root, dest, &hash),
            partial_root.join(hex::encode(&hash.as_bytes()[..6]))
        );
    }
}
