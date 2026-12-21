use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use iroh::{
    Endpoint, EndpointId,
    endpoint::presets,
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use serde::Serialize;
use tokio::sync::RwLock;

use crate::{
    address_cache::{
        LanAddressLookup, PeerAddressCache, is_lan, lan_address_family_filter, unix_now,
    },
    authorization::AuthorizationHook,
    bench,
    chat::{self, ChatEvent, ChatService},
    config::{ConfigStore, LoadStatus},
    crypto,
    identity::{self, Identity},
    instance::InstanceGuard,
    media,
    meeting::{MeetingDependencies, MeetingEvent, MeetingService},
    monitor::Monitor,
    offers::{AUTO_DOWNLOAD_MEDIA_LIMIT, ChatAttachment, Offer},
    pal_id::PalId,
    pals::{Pal, PalDirectory, PalProfile, Pals},
    protocol_guard::{ProtocolGuard, ProtocolGuardControl},
    storage::{ChatMessage, MessageDirection, MessageStore, default_storage_dir},
    task_supervisor::TaskSupervisor,
    transfer::{self, TransferService, TransferStartOptions},
};

const APP_NAME: &str = "pal2pal";
const CONFIG_FILE_NAME: &str = "config.toml";
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const CORE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PalSummary {
    pub pal_id: PalId,
    pub display_name: String,
    pub about_me: String,
    pub created_at: u64,
    pub last_message_preview: Option<String>,
    pub last_message_direction: Option<MessageDirection>,
    /// Unix timestamp in milliseconds.
    pub last_message_at: Option<u64>,
    pub latest_local_seq: Option<i64>,
    pub unread_count: u64,
}

#[derive(Debug)]
struct PingProtocol {
    monitor: Monitor,
}

impl ProtocolHandler for PingProtocol {
    async fn accept(&self, connection: iroh::endpoint::Connection) -> Result<(), AcceptError> {
        self.monitor.log(format!(
            "connection accepted from {}",
            connection.remote_id()
        ));

        let (mut send, mut recv) = connection.accept_bi().await?;
        let request = recv.read_to_end(4).await.map_err(AcceptError::from_err)?;
        if request.as_slice() != b"PING" {
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid ping request",
            )));
        }

        send.write_all(b"PONG")
            .await
            .map_err(AcceptError::from_err)?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}

pub struct LocalSession {
    _instance: InstanceGuard,
    pub identity: Identity,
    pub local_profile: PalProfile,
    pub pals: Arc<RwLock<Pals>>,
    pub address_cache: Arc<RwLock<PeerAddressCache>>,
    pub monitor: Monitor,
    pub config: Arc<ConfigStore>,
    message_store: Arc<MessageStore>,
    store_dir: std::path::PathBuf,
}

impl LocalSession {
    pub async fn open(display_name: Option<&str>, monitor: Monitor) -> Result<Self> {
        let instance = InstanceGuard::acquire()?;
        let identity = match identity::load_identity()? {
            Some(identity) => identity,
            None => {
                let display_name = display_name
                    .ok_or_else(|| anyhow!("no identity exists; a display name is required"))?;
                identity::create_identity(display_name)?
            }
        };

        let app_data_dir = identity::app_data_dir()?;
        let local_endpoint_id = identity.secret_key.public();
        let message_store = MessageStore::open(
            default_storage_dir(&app_data_dir, local_endpoint_id),
            crypto::derive_storage_key(&identity.secret_key)?,
        )
        .await?;
        let (config, config_status) = ConfigStore::load(app_data_dir.join(CONFIG_FILE_NAME));
        let config = Arc::new(config);
        match config_status {
            LoadStatus::Loaded => {}
            LoadStatus::Defaults => monitor.log("using default settings"),
            LoadStatus::Recovered { backup, reason } => monitor.log(format!(
                "settings file was invalid ({reason}); defaults are in use; backup: {}",
                backup.display()
            )),
        }

        let local_profile = PalProfile {
            display_name: identity.display_name.clone(),
            about_me: identity.about_me.clone(),
            created_at: identity.created_at,
        };
        local_profile.validate()?;

        Ok(Self {
            _instance: instance,
            identity,
            local_profile,
            pals: Arc::new(RwLock::new(Pals::load()?)),
            address_cache: Arc::new(RwLock::new(PeerAddressCache::load()?)),
            monitor,
            config,
            message_store,
            store_dir: transfer::default_store_dir()?,
        })
    }

    pub async fn list_pals(&self) -> Vec<Pal> {
        self.pals.read().await.list().to_vec()
    }

    pub async fn list_pal_summaries(&self) -> Result<Vec<PalSummary>> {
        let pals = self.pals.read().await.list().to_vec();
        let summaries = self
            .message_store
            .summaries(pals.iter().map(|pal| pal.endpoint_id).collect())
            .await?;
        Ok(pals
            .into_iter()
            .map(|pal| {
                let summary = summaries.get(&pal.endpoint_id);
                PalSummary {
                    pal_id: pal.pal_id,
                    display_name: pal.profile.display_name,
                    about_me: pal.profile.about_me,
                    created_at: pal.profile.created_at,
                    last_message_preview: summary
                        .map(|summary| summary.last_message_preview.clone()),
                    last_message_direction: summary.map(|summary| summary.last_message_direction),
                    last_message_at: summary.map(|summary| summary.last_message_at),
                    latest_local_seq: summary.map(|summary| summary.latest_local_seq),
                    unread_count: summary.map_or(0, |summary| summary.unread_count),
                }
            })
            .collect())
    }

    pub async fn chat_history(
        &self,
        remote: EndpointId,
        before_local_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        self.message_store
            .history(remote, before_local_seq, limit)
            .await
    }

    pub async fn chat_history_for_pal(
        &self,
        pal_id: PalId,
        before_local_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        let endpoint_id = self.endpoint_id_for_pal_id(pal_id).await?;
        self.chat_history(endpoint_id, before_local_seq, limit)
            .await
    }

    pub async fn mark_chat_read(&self, remote: EndpointId, through_local_seq: i64) -> Result<i64> {
        self.message_store
            .mark_read(remote, through_local_seq)
            .await
    }

    pub async fn mark_chat_read_for_pal(
        &self,
        pal_id: PalId,
        through_local_seq: i64,
    ) -> Result<i64> {
        let endpoint_id = self.endpoint_id_for_pal_id(pal_id).await?;
        self.mark_chat_read(endpoint_id, through_local_seq).await
    }

    pub async fn endpoint_id_for_pal_id(&self, pal_id: PalId) -> Result<EndpointId> {
        self.pals
            .read()
            .await
            .get_by_id(&pal_id)
            .map(|pal| pal.endpoint_id)
            .ok_or_else(|| anyhow!("Pal ID is not in the local Pal list"))
    }

    pub async fn pal_id_for_endpoint_id(&self, endpoint_id: EndpointId) -> Result<PalId> {
        self.pals
            .read()
            .await
            .id_for_endpoint(&endpoint_id)
            .ok_or_else(|| anyhow!("endpoint is not in the local Pal list"))
    }

    pub async fn saved_downloads(&self) -> Result<Vec<transfer::SavedDownloadInfo>> {
        transfer::saved_downloads(&self.store_dir).await
    }

    pub async fn saved_offers(&self) -> Result<Vec<transfer::SavedOfferInfo>> {
        transfer::saved_offers(&self.store_dir, &self.message_store).await
    }
}

fn incoming_media_cache_path(
    store_dir: &Path,
    pal_id: PalId,
    attachment: &ChatAttachment,
) -> PathBuf {
    let extension = media::extension_for_media_type(&attachment.media_type);
    store_dir
        .join("media-cache")
        .join(pal_id.to_string())
        .join(format!(
            "{}.{}",
            hex::encode(attachment.grant_id),
            extension
        ))
}

pub struct Core {
    _local: Arc<LocalSession>,
    pub identity: Identity,
    pub endpoint: Endpoint,
    pub local_profile: PalProfile,
    pub pals: Arc<RwLock<Pals>>,
    pub address_cache: Arc<RwLock<PeerAddressCache>>,
    pal_directory: PalDirectory,
    pub monitor: Monitor,
    pub config: Arc<ConfigStore>,
    used_automatic_port_fallback: bool,
    pub chat: Arc<ChatService>,
    pub meeting: MeetingService,
    pub transfers: Arc<TransferService>,
    router: Router,
    task_supervisor: Arc<TaskSupervisor>,
    protocol_guards: Vec<ProtocolGuardControl>,
    event_receivers: Option<CoreEventReceivers>,
}

pub struct CoreEventReceivers {
    pub monitor: tokio::sync::broadcast::Receiver<String>,
    pub chat: tokio::sync::broadcast::Receiver<ChatEvent>,
    pub meeting: tokio::sync::broadcast::Receiver<MeetingEvent>,
}

impl Core {
    /// Loads persistent state and starts the shared networking and service layer.
    /// `display_name` is used only when this is the first run and no identity exists.
    pub async fn start(display_name: Option<&str>) -> Result<Self> {
        Self::start_with_monitor(display_name, Monitor::default()).await
    }

    pub async fn start_with_monitor(display_name: Option<&str>, monitor: Monitor) -> Result<Self> {
        let local = Arc::new(LocalSession::open(display_name, monitor).await?);
        Self::start_network(local).await
    }

    pub async fn start_network(local: Arc<LocalSession>) -> Result<Self> {
        let monitor_events = local.monitor.subscribe();
        let task_supervisor = Arc::new(TaskSupervisor::new());
        let identity = local.identity.clone();
        let local_endpoint_id = identity.secret_key.public();
        let pending_chat_peers = local.message_store.pending_peers().await?;
        let meeting_store = local.message_store.meeting_store();
        let settings = local.config.get();
        let store_dir = &local.store_dir;
        let local_profile = local.local_profile.clone();
        let pals = local.pals.clone();
        let address_cache = local.address_cache.clone();
        let monitor = local.monitor.clone();
        let config = local.config.clone();
        let mdns = MdnsAddressLookup::builder()
            .service_name(APP_NAME)
            .addr_filter(lan_address_family_filter())
            .build(local_endpoint_id)?;
        let build_endpoint = |port| {
            Endpoint::builder(presets::N0)
                .secret_key(identity.secret_key.clone())
                .address_lookup(LanAddressLookup::new(mdns.clone()))
                .transport_config(transfer::quic_transport_config())
                .hooks(AuthorizationHook::new(
                    local_endpoint_id,
                    pals.clone(),
                    address_cache.clone(),
                    vec![
                        iroh_ping::ALPN.to_vec(),
                        chat::ALPN.to_vec(),
                        iroh_blobs::ALPN.to_vec(),
                        bench::ALPN.to_vec(),
                    ],
                    monitor.clone(),
                    task_supervisor.clone(),
                ))
                .bind_addr(format!("0.0.0.0:{port}").as_str())?
                .bind_addr(format!("[::]:{port}").as_str())
        };
        let mut used_automatic_port_fallback = false;
        let endpoint = match build_endpoint(settings.network.preferred_port)?
            .bind()
            .await
        {
            Ok(endpoint) => endpoint,
            Err(iroh::endpoint::BindError::Sockets { source, .. })
                if source.kind() == std::io::ErrorKind::AddrInUse
                    && settings.network.preferred_port != 0 =>
            {
                monitor.log(format!(
                    "preferred endpoint port {} is occupied; using automatic port selection",
                    settings.network.preferred_port
                ));
                used_automatic_port_fallback = true;
                build_endpoint(0)?.bind().await?
            }
            Err(error) => return Err(error.into()),
        };

        let mut mdns_events = mdns.subscribe().await;
        let mdns_pals = pals.clone();
        let mdns_cache = address_cache.clone();
        let mdns_monitor = monitor.clone();
        let mut mdns_shutdown = task_supervisor.subscribe();
        ensure!(
            task_supervisor.spawn(async move {
                loop {
                    let event = tokio::select! {
                        _ = mdns_shutdown.changed() => break,
                        event = mdns_events.next() => match event {
                            Some(event) => event,
                            None => break,
                        },
                    };
                    match &event {
                        DiscoveryEvent::Discovered { endpoint_info, .. } => {
                            let endpoint_id = endpoint_info.endpoint_id;
                            if mdns_pals.read().await.contains(&endpoint_id) {
                                let addrs: Vec<_> = endpoint_info
                                    .ip_addrs()
                                    .filter(|addr| is_lan(addr))
                                    .copied()
                                    .collect();
                                if !addrs.is_empty() {
                                    mdns_cache.write().await.remember_lan_addresses(
                                        endpoint_id,
                                        addrs,
                                        Instant::now(),
                                    );
                                }
                            }
                        }
                        DiscoveryEvent::Expired { endpoint_id } => {
                            mdns_cache.write().await.remove_lan_address(endpoint_id);
                        }
                        _ => {}
                    }
                    mdns_monitor.log(format!("mDNS address lookup event: {event:?}"));
                }
            }),
            "task supervisor stopped during startup"
        );

        ensure!(
            {
                let periodic_endpoint = endpoint.clone();
                let periodic_pals = pals.clone();
                let periodic_cache = address_cache.clone();
                let periodic_monitor = monitor.clone();
                let mut shutdown = task_supervisor.subscribe();
                task_supervisor.spawn(async move {
                let mut resolve_ticks = 0u32;
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => {}
                    }
                    let now = match unix_now() {
                        Ok(now) => now,
                        Err(error) => {
                            periodic_monitor.log(format!("address cache clock error: {error:#}"));
                            continue;
                        }
                    };
                    let ids: Vec<_> = periodic_pals
                        .read()
                        .await
                        .list()
                        .iter()
                        .map(|pal| pal.endpoint_id)
                        .collect();
                    for endpoint_id in ids {
                        if *shutdown.borrow() {
                            return;
                        }
                        let needs_resolve = {
                            let cache = periodic_cache.read().await;
                            !cache.has_fresh_fallback(&endpoint_id, now)
                        };
                        if needs_resolve {
                            if let Ok(services) = periodic_endpoint.address_lookup() {
                                let mut stream = services.resolve(endpoint_id);
                                let drain = async {
                                    while let Some(result) = stream.next().await {
                                        if let Ok(Ok(item)) = result {
                                            let addr = item.to_endpoint_addr();
                                            periodic_cache.write().await.merge_from_resolve(
                                                &endpoint_id,
                                                &addr,
                                                now,
                                            );
                                            if let Err(error) =
                                                periodic_cache.read().await.persist().await
                                            {
                                                periodic_monitor.log(format!(
                                                    "failed to refresh address cache remote={endpoint_id} error={error:#}"
                                                ));
                                            }
                                            break;
                                        }
                                    }
                                };
                                tokio::select! {
                                    _ = shutdown.changed() => return,
                                    _ = tokio::time::timeout(RESOLVE_TIMEOUT, drain) => {}
                                }
                            }
                        }
                    }
                    resolve_ticks = resolve_ticks.wrapping_add(1);
                    if resolve_ticks % 4 == 0 {
                        periodic_cache.write().await.prune(now);
                        if let Err(error) = periodic_cache.read().await.persist().await {
                            periodic_monitor
                                .log(format!("failed to prune address cache: {error:#}"));
                        }
                    }
                }
            })
            },
            "task supervisor stopped during startup"
        );

        let chat = Arc::new(ChatService::new(
            endpoint.clone(),
            pals.clone(),
            address_cache.clone(),
            local.message_store.clone(),
            monitor.clone(),
            task_supervisor.clone(),
        ));
        let chat_events = chat.subscribe();
        let transfers =
            match TransferService::start_with_download_dir_and_supervisor(TransferStartOptions {
                endpoint: endpoint.clone(),
                local_pal_id: identity.pal_id,
                pals: pals.clone(),
                address_cache: address_cache.clone(),
                message_store: local.message_store.clone(),
                monitor: monitor.clone(),
                store_dir,
                configured_download_dir: settings.files.download_dir.as_deref(),
                auto_resume_downloads: settings.files.auto_resume_downloads,
                task_supervisor: task_supervisor.clone(),
            })
            .await
            {
                Ok(transfers) => transfers,
                Err(error) => {
                    task_supervisor.cancel();
                    chat.shutdown();
                    let deadline = tokio::time::Instant::now() + CORE_SHUTDOWN_TIMEOUT;
                    if let Err(cleanup_error) = task_supervisor.shutdown_until(deadline).await {
                        monitor.log(format!("startup task cleanup failed: {cleanup_error:#}"));
                    }
                    if tokio::time::timeout_at(deadline, endpoint.close())
                        .await
                        .is_err()
                    {
                        monitor.log("endpoint close timed out during startup cleanup");
                    }
                    monitor.stop();
                    return Err(error).context("starting the transfer service");
                }
            };
        let (ping, ping_control) = ProtocolGuard::new(
            PingProtocol {
                monitor: monitor.clone(),
            },
            monitor.clone(),
        );
        let (chat_protocol, chat_control) = ProtocolGuard::new(chat.protocol(), monitor.clone());
        let (transfer_protocol, transfer_control) =
            ProtocolGuard::new(transfers.protocol(), monitor.clone());
        let (bench_protocol, bench_control) =
            ProtocolGuard::new(bench::BenchProtocol, monitor.clone());
        let protocol_guards = vec![ping_control, chat_control, transfer_control, bench_control];
        let resume_transfers = transfers.clone();
        let resume_chat = chat.clone();
        let pal_tasks = task_supervisor.clone();
        let resume_monitor = monitor.clone();
        let pal_directory = PalDirectory::new(
            identity.pal_id,
            local_endpoint_id,
            pals.clone(),
            address_cache.clone(),
            Arc::new(move |remote| {
                let transfers = resume_transfers.clone();
                let chat = resume_chat.clone();
                let monitor = resume_monitor.clone();
                ensure!(
                    pal_tasks.spawn(async move {
                        transfers.resume_downloads_from(remote).await;
                        if let Err(error) = chat.resume_peer(remote).await {
                            monitor.log(format!(
                                "failed to resume chat with newly added Pal remote={remote} error={error:#}"
                            ));
                        }
                    }),
                    "task supervisor stopped while adding a Pal"
                );
                Ok(())
            }),
        );
        let meeting = match MeetingService::start(MeetingDependencies {
            store: meeting_store,
            local_secret_key: identity.secret_key.clone(),
            local_pal_id: identity.pal_id,
            main_endpoint: endpoint.clone(),
            local_profile: local_profile.clone(),
            pal_directory: pal_directory.clone(),
            monitor: monitor.clone(),
            task_supervisor: task_supervisor.clone(),
        })
        .await
        {
            Ok(meeting) => meeting,
            Err(error) => {
                for guard in &protocol_guards {
                    guard.stop();
                }
                chat.shutdown();
                transfers.shutdown();
                task_supervisor.cancel();
                let deadline = tokio::time::Instant::now() + CORE_SHUTDOWN_TIMEOUT;
                if tokio::time::timeout_at(deadline, endpoint.close())
                    .await
                    .is_err()
                {
                    monitor.log("endpoint close timed out during startup cleanup");
                }
                if let Err(cleanup_error) = task_supervisor.shutdown_until(deadline).await {
                    monitor.log(format!("startup task cleanup failed: {cleanup_error:#}"));
                }
                monitor.stop();
                return Err(error).context("starting the meeting service");
            }
        };
        let meeting_events = meeting.subscribe();
        let router = Router::builder(endpoint.clone())
            .accept(iroh_ping::ALPN, ping)
            .accept(chat::ALPN, chat_protocol)
            .accept(iroh_blobs::ALPN, transfer_protocol)
            .accept(bench::ALPN, bench_protocol)
            .spawn();
        chat.resume_pending(pending_chat_peers).await;

        Ok(Self {
            _local: local,
            identity,
            endpoint,
            local_profile,
            pals,
            address_cache,
            pal_directory,
            monitor,
            config,
            used_automatic_port_fallback,
            chat,
            meeting,
            transfers,
            router,
            task_supervisor,
            protocol_guards,
            event_receivers: Some(CoreEventReceivers {
                monitor: monitor_events,
                chat: chat_events,
                meeting: meeting_events,
            }),
        })
    }

    pub fn used_automatic_port_fallback(&self) -> bool {
        self.used_automatic_port_fallback
    }

    pub fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.monitor.subscribe()
    }

    pub fn take_event_receivers(&mut self) -> Result<CoreEventReceivers> {
        self.event_receivers
            .take()
            .ok_or_else(|| anyhow!("core event receivers were already taken"))
    }

    pub async fn remove_pal(&self, remote: EndpointId) -> Result<bool> {
        if !self.pals.read().await.contains(&remote) {
            return Ok(false);
        }
        let meeting_result = self.meeting.remove_peer(remote).await;
        let removal = self.pal_directory.remove_pal(remote).await;
        self.chat.remove_peer(remote);
        self.transfers.remove_peer(remote);
        for guard in &self.protocol_guards {
            guard.close_peer(remote);
        }
        let removed = removal?;
        if removed {
            self.monitor.log(format!("removed Pal remote={remote}"));
            meeting_result?;
        }
        Ok(removed)
    }

    pub async fn remove_pal_id(&self, pal_id: PalId) -> Result<bool> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        self.remove_pal(endpoint_id).await
    }

    pub async fn start_chat_with_pal(&self, pal_id: PalId) -> Result<()> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        self.chat.start_conversation(endpoint_id).await
    }

    pub async fn send_chat_message_to_pal(
        &self,
        pal_id: PalId,
        body: String,
    ) -> Result<ChatMessage> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        self.chat.send_message(endpoint_id, body).await
    }

    pub async fn send_file_attachment_to_pal(
        &self,
        pal_id: PalId,
        path: &Path,
    ) -> Result<ChatMessage> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let ticket = self.transfers.share_to(path, pal_id).await?;
        let path = path.to_path_buf();
        let preview = tokio::task::spawn_blocking(move || media::image_preview(&path))
            .await
            .context("image preview task failed")?;
        let media_type = preview.as_ref().map_or_else(
            || media::media_type_for_name(&ticket.offer.name),
            |preview| preview.media_type,
        );
        let attachment = ChatAttachment::from_offer(
            ticket.offer,
            media_type,
            preview.as_ref().map(|preview| preview.width),
            preview.as_ref().map(|preview| preview.height),
            preview.map(|preview| preview.bytes),
        );
        attachment.validate()?;
        self.chat.send_attachment(endpoint_id, attachment).await
    }

    pub async fn send_media_attachment_to_pal(
        &self,
        pal_id: PalId,
        name: String,
        media_type: String,
        bytes: Vec<u8>,
        width: Option<u32>,
        height: Option<u32>,
        preview: Option<Vec<u8>>,
    ) -> Result<ChatMessage> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let name = transfer::sanitize_file_name(&name);
        let sample = ChatAttachment::from_offer(
            Offer {
                id: [0; 16],
                hash: iroh_blobs::Hash::new(&bytes),
                size: bytes.len() as u64,
                name: name.clone(),
            },
            media_type.clone(),
            width,
            height,
            preview.clone(),
        );
        sample.validate()?;
        let ticket = self.transfers.share_bytes_to(&name, &bytes, pal_id).await?;
        let attachment =
            ChatAttachment::from_offer(ticket.offer, media_type, width, height, preview);
        self.chat.send_attachment(endpoint_id, attachment).await
    }

    pub async fn download_chat_attachment_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
        destination: Option<&Path>,
    ) -> Result<u64> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let offer = self
            .chat
            .incoming_attachment(endpoint_id, message_id)
            .await?
            .ok_or_else(|| anyhow!("chat message has no downloadable attachment"))?;
        self.transfers
            .get(
                transfer::OfferTicket {
                    from: pal_id,
                    offer: offer.offer(),
                },
                destination,
            )
            .await
    }

    pub async fn auto_download_chat_media_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<Option<u64>> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let Some(attachment) = self
            .chat
            .incoming_attachment(endpoint_id, message_id)
            .await?
        else {
            return Ok(None);
        };
        if !attachment.auto_downloadable() || attachment.size > AUTO_DOWNLOAD_MEDIA_LIMIT {
            return Ok(None);
        }
        let destination = self.incoming_media_cache_path(pal_id, &attachment);
        if self
            .cached_attachment_exists(&destination, attachment.size)
            .await?
        {
            return Ok(None);
        }
        tokio::fs::create_dir_all(destination.parent().unwrap_or(&self._local.store_dir))
            .await
            .with_context(|| {
                format!(
                    "cannot create media cache folder for {}",
                    destination.display()
                )
            })?;
        self.transfers
            .get(
                transfer::OfferTicket {
                    from: pal_id,
                    offer: attachment.offer(),
                },
                Some(&destination),
            )
            .await
            .map(Some)
    }

    pub async fn read_outgoing_chat_media_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<Option<Vec<u8>>> {
        const MAX_VIEW_BYTES: u64 = 64 * 1024 * 1024;
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let Some(attachment) = self
            .chat
            .outgoing_attachment(endpoint_id, message_id)
            .await?
        else {
            return Ok(None);
        };
        ensure!(
            attachment.media_type.starts_with("image/"),
            "chat attachment is not an image"
        );
        if attachment.size > MAX_VIEW_BYTES {
            return Ok(None);
        }
        let Some(offer) = self.transfers.offers().into_iter().find(|offer| {
            offer.offer.id == attachment.grant_id && offer.recipients.contains(&pal_id)
        }) else {
            return Ok(None);
        };
        ensure!(
            offer.file_unchanged(),
            "shared image changed after it was sent"
        );
        let bytes = tokio::fs::read(&offer.path)
            .await
            .with_context(|| format!("cannot read shared image {}", offer.path.display()))?;
        ensure!(
            bytes.len() as u64 == attachment.size
                && iroh_blobs::Hash::new(&bytes) == attachment.hash,
            "shared image no longer matches the sent attachment"
        );
        Ok(Some(bytes))
    }

    pub async fn read_incoming_chat_media_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<Option<Vec<u8>>> {
        const MAX_VIEW_BYTES: u64 = 64 * 1024 * 1024;
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let Some(attachment) = self
            .chat
            .incoming_attachment(endpoint_id, message_id)
            .await?
        else {
            return Ok(None);
        };
        ensure!(
            attachment.media_type.starts_with("image/"),
            "chat attachment is not an image"
        );
        if attachment.size > MAX_VIEW_BYTES {
            return Ok(None);
        }
        let path = self.incoming_media_cache_path(pal_id, &attachment);
        if !self
            .cached_attachment_exists(&path, attachment.size)
            .await?
        {
            return Ok(None);
        }
        let bytes = tokio::fs::read(&path)
            .await
            .with_context(|| format!("cannot read cached chat image {}", path.display()))?;
        ensure!(
            bytes.len() as u64 == attachment.size
                && iroh_blobs::Hash::new(&bytes) == attachment.hash,
            "cached chat image does not match the received attachment"
        );
        Ok(Some(bytes))
    }

    pub async fn has_cached_chat_attachment_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<bool> {
        Ok(self
            .chat_attachment_cache_path_for_pal(pal_id, message_id)
            .await?
            .is_some())
    }

    pub async fn download_chat_media_to_cache_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<Option<u64>> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let Some(attachment) = self
            .chat
            .incoming_attachment(endpoint_id, message_id)
            .await?
        else {
            return Ok(None);
        };
        ensure!(
            attachment.media_type.starts_with("image/"),
            "chat attachment is not an image"
        );

        let destination = self.incoming_media_cache_path(pal_id, &attachment);
        if self
            .cached_attachment_exists(&destination, attachment.size)
            .await?
        {
            return Ok(None);
        }
        tokio::fs::create_dir_all(destination.parent().unwrap_or(&self._local.store_dir))
            .await
            .with_context(|| {
                format!(
                    "cannot create media cache folder for {}",
                    destination.display()
                )
            })?;
        self.transfers
            .get(
                transfer::OfferTicket {
                    from: pal_id,
                    offer: attachment.offer(),
                },
                Some(&destination),
            )
            .await
            .map(Some)
    }

    pub async fn chat_attachment_cache_path_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
    ) -> Result<Option<PathBuf>> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        let Some(attachment) = self
            .chat
            .incoming_attachment(endpoint_id, message_id)
            .await?
        else {
            return Ok(None);
        };
        let path = self.incoming_media_cache_path(pal_id, &attachment);
        if self
            .cached_attachment_exists(&path, attachment.size)
            .await?
        {
            Ok(Some(path))
        } else {
            Ok(None)
        }
    }

    pub async fn save_chat_attachment_for_pal(
        &self,
        pal_id: PalId,
        message_id: &str,
        destination: &Path,
    ) -> Result<Option<u64>> {
        if let Some(source) = self
            .chat_attachment_cache_path_for_pal(pal_id, message_id)
            .await?
        {
            if source == destination {
                return Ok(None);
            }
            tokio::fs::copy(&source, destination)
                .await
                .with_context(|| {
                    format!("cannot save chat attachment to {}", destination.display())
                })?;
            return Ok(None);
        }
        self.download_chat_attachment_for_pal(pal_id, message_id, Some(destination))
            .await
            .map(Some)
    }

    pub async fn share_cached_chat_attachment_to_pal(
        &self,
        source_pal_id: PalId,
        message_id: &str,
        target_pal_id: PalId,
    ) -> Result<ChatMessage> {
        let source = self
            .chat_attachment_cache_path_for_pal(source_pal_id, message_id)
            .await?
            .ok_or_else(|| anyhow!("download this media before sharing it"))?;
        self.send_file_attachment_to_pal(target_pal_id, &source)
            .await
    }

    async fn cached_attachment_exists(&self, path: &Path, size: u64) -> Result<bool> {
        match tokio::fs::metadata(path).await {
            Ok(metadata) => Ok(metadata.is_file() && metadata.len() == size),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
        }
    }

    fn incoming_media_cache_path(&self, pal_id: PalId, attachment: &ChatAttachment) -> PathBuf {
        incoming_media_cache_path(&self._local.store_dir, pal_id, attachment)
    }

    pub async fn retry_chat_message_for_pal(&self, pal_id: PalId, id: &str) -> Result<()> {
        let endpoint_id = self._local.endpoint_id_for_pal_id(pal_id).await?;
        self.chat.retry_message(endpoint_id, id).await
    }

    pub async fn pal_id_for_endpoint_id(&self, endpoint_id: EndpointId) -> Result<PalId> {
        self._local.pal_id_for_endpoint_id(endpoint_id).await
    }

    pub async fn shutdown(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + CORE_SHUTDOWN_TIMEOUT;
        for guard in &self.protocol_guards {
            guard.stop();
        }
        self.chat.shutdown();
        self.transfers.shutdown();
        self.task_supervisor.cancel();

        let mut errors = Vec::new();
        match tokio::time::timeout_at(deadline, self.meeting.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(format!("meeting shutdown failed: {error:#}")),
            Err(_) => errors.push("meeting shutdown exceeded the shutdown deadline".to_owned()),
        }
        match tokio::time::timeout_at(deadline, self.router.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(format!("protocol router shutdown failed: {error:#}")),
            Err(_) => {
                errors.push("protocol router shutdown exceeded the shutdown deadline".to_owned())
            }
        }
        if tokio::time::timeout_at(deadline, self.endpoint.close())
            .await
            .is_err()
        {
            errors.push("endpoint close exceeded the shutdown deadline".to_owned());
        }
        match self.task_supervisor.shutdown_until(deadline).await {
            Ok(aborted) if aborted > 0 => self.monitor.log(format!(
                "aborted {aborted} supervised task(s) at shutdown deadline"
            )),
            Ok(_) => {}
            Err(error) => errors.push(format!("supervised task shutdown failed: {error:#}")),
        }
        self.monitor.stop();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }
}
