use std::{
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
use tokio::sync::RwLock;

use crate::{
    address_cache::{
        LanAddressLookup, PeerAddressCache, is_lan, lan_address_family_filter, unix_now,
    },
    authorization::AuthorizationHook,
    bench,
    chat::{self, ChatService},
    config::{ConfigStore, LoadStatus},
    crypto,
    identity::{self, Identity},
    instance::InstanceGuard,
    meeting::{MeetingDependencies, MeetingService},
    monitor::Monitor,
    pals::{PalDirectory, PalProfile, Pals},
    protocol_guard::{ProtocolGuard, ProtocolGuardControl},
    storage::{MessageStore, default_storage_dir},
    task_supervisor::TaskSupervisor,
    transfer::{self, TransferService, TransferStartOptions},
};

const APP_NAME: &str = "pal2pal";
const CONFIG_FILE_NAME: &str = "config.toml";
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const CORE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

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

pub struct Core {
    _instance: InstanceGuard,
    pub identity: Identity,
    pub endpoint: Endpoint,
    pub local_profile: PalProfile,
    pub pals: Arc<RwLock<Pals>>,
    pub address_cache: Arc<RwLock<PeerAddressCache>>,
    pal_directory: PalDirectory,
    pub monitor: Monitor,
    pub config: Arc<ConfigStore>,
    pub chat: Arc<ChatService>,
    pub meeting: MeetingService,
    pub transfers: Arc<TransferService>,
    router: Router,
    task_supervisor: Arc<TaskSupervisor>,
    protocol_guards: Vec<ProtocolGuardControl>,
}

impl Core {
    /// Loads persistent state and starts the shared networking and service layer.
    /// `display_name` is used only when this is the first run and no identity exists.
    pub async fn start(display_name: Option<&str>) -> Result<Self> {
        Self::start_with_monitor(display_name, Monitor::default()).await
    }

    pub async fn start_with_monitor(display_name: Option<&str>, monitor: Monitor) -> Result<Self> {
        let task_supervisor = Arc::new(TaskSupervisor::new());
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
        let pending_chat_peers = message_store.pending_peers().await?;
        let meeting_store = message_store.meeting_store();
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
        let settings = config.get();
        let store_dir = transfer::default_store_dir()?;

        let local_profile = PalProfile {
            display_name: identity.display_name.clone(),
            about_me: identity.about_me.clone(),
            created_at: identity.created_at,
        };
        local_profile.validate()?;

        let pals = Arc::new(RwLock::new(Pals::load()?));
        let address_cache = Arc::new(RwLock::new(PeerAddressCache::load()?));
        let mdns = MdnsAddressLookup::builder()
            .service_name(APP_NAME)
            .addr_filter(lan_address_family_filter())
            .build(local_endpoint_id)?;
        let endpoint = Endpoint::builder(presets::N0)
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
            .bind_addr(format!("0.0.0.0:{}", settings.network.preferred_port_ipv4).as_str())?
            .bind_addr(format!("[::]:{}", settings.network.preferred_port_ipv6).as_str())?
            .bind()
            .await?;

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
            message_store,
            monitor.clone(),
            task_supervisor.clone(),
        ));
        let transfers =
            match TransferService::start_with_download_dir_and_supervisor(TransferStartOptions {
                endpoint: endpoint.clone(),
                pals: pals.clone(),
                address_cache: address_cache.clone(),
                monitor: monitor.clone(),
                store_dir: &store_dir,
                configured_download_dir: settings.files.download_dir.as_deref(),
                auto_reinstate_offers: settings.files.auto_reinstate_offers,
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
        let router = Router::builder(endpoint.clone())
            .accept(iroh_ping::ALPN, ping)
            .accept(chat::ALPN, chat_protocol)
            .accept(iroh_blobs::ALPN, transfer_protocol)
            .accept(bench::ALPN, bench_protocol)
            .spawn();
        let protocol_guards = vec![ping_control, chat_control, transfer_control, bench_control];
        chat.resume_pending(pending_chat_peers).await;
        let resume_transfers = transfers.clone();
        let resume_chat = chat.clone();
        let pal_tasks = task_supervisor.clone();
        let resume_monitor = monitor.clone();
        let pal_directory = PalDirectory::new(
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
                match tokio::time::timeout_at(deadline, router.shutdown()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(cleanup_error)) => monitor.log(format!(
                        "protocol router startup cleanup failed: {cleanup_error:#}"
                    )),
                    Err(_) => monitor.log("protocol router startup cleanup timed out"),
                }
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

        Ok(Self {
            _instance: instance,
            identity,
            endpoint,
            local_profile,
            pals,
            address_cache,
            pal_directory,
            monitor,
            config,
            chat,
            meeting,
            transfers,
            router,
            task_supervisor,
            protocol_guards,
        })
    }

    pub fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.monitor.subscribe()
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
