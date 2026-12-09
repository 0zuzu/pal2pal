use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointId,
    endpoint::presets,
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use tokio::{sync::RwLock, task::JoinHandle};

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
    meeting::MeetingService,
    monitor::Monitor,
    pals::{PalProfile, Pals},
    storage::{MessageStore, default_storage_dir},
    transfer::{self, TransferService},
};

const APP_NAME: &str = "pal2pal";
const CONFIG_FILE_NAME: &str = "config.toml";
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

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
    pub monitor: Monitor,
    pub config: Arc<ConfigStore>,
    pub chat: Arc<ChatService>,
    pub meeting: MeetingService,
    pub transfers: Arc<TransferService>,
    router: Router,
    mdns_task: JoinHandle<()>,
    maintenance_task: JoinHandle<()>,
}

impl Core {
    /// Loads persistent state and starts the shared networking and service layer.
    /// `display_name` is used only when this is the first run and no identity exists.
    pub async fn start(display_name: Option<&str>) -> Result<Self> {
        Self::start_with_monitor(display_name, Monitor::default()).await
    }

    pub async fn start_with_monitor(display_name: Option<&str>, monitor: Monitor) -> Result<Self> {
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
            ))
            .bind_addr(format!("0.0.0.0:{}", settings.network.preferred_port_ipv4).as_str())?
            .bind_addr(format!("[::]:{}", settings.network.preferred_port_ipv6).as_str())?
            .bind()
            .await?;

        let mut mdns_events = mdns.subscribe().await;
        let mdns_pals = pals.clone();
        let mdns_cache = address_cache.clone();
        let mdns_monitor = monitor.clone();
        let mdns_task = tokio::spawn(async move {
            while let Some(event) = mdns_events.next().await {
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
        });

        let maintenance_task = {
            let periodic_endpoint = endpoint.clone();
            let periodic_pals = pals.clone();
            let periodic_cache = address_cache.clone();
            let periodic_monitor = monitor.clone();
            tokio::spawn(async move {
                let mut resolve_ticks = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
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
                                let _ = tokio::time::timeout(RESOLVE_TIMEOUT, drain).await;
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
        };

        let chat = Arc::new(ChatService::new(
            endpoint.clone(),
            pals.clone(),
            address_cache.clone(),
            message_store,
            monitor.clone(),
        ));
        let transfers = match TransferService::start_with_download_dir(
            endpoint.clone(),
            pals.clone(),
            address_cache.clone(),
            monitor.clone(),
            &store_dir,
            settings.files.download_dir.as_deref(),
            settings.files.auto_reinstate_offers,
            settings.files.auto_resume_downloads,
        )
        .await
        {
            Ok(transfers) => transfers,
            Err(error) => {
                monitor.stop();
                mdns_task.abort();
                maintenance_task.abort();
                chat.shutdown();
                return Err(error).context("starting the transfer service");
            }
        };
        let router = Router::builder(endpoint.clone())
            .accept(
                iroh_ping::ALPN,
                PingProtocol {
                    monitor: monitor.clone(),
                },
            )
            .accept(chat::ALPN, chat.protocol())
            .accept(iroh_blobs::ALPN, transfers.protocol())
            .accept(bench::ALPN, bench::BenchProtocol)
            .spawn();
        chat.resume_pending(pending_chat_peers).await;
        let meeting = MeetingService::start(
            meeting_store,
            local_endpoint_id,
            identity.secret_key.clone(),
            endpoint.clone(),
            local_profile.clone(),
            pals.clone(),
            address_cache.clone(),
            transfers.clone(),
            monitor.clone(),
        )
        .await?;

        Ok(Self {
            _instance: instance,
            identity,
            endpoint,
            local_profile,
            pals,
            address_cache,
            monitor,
            config,
            chat,
            meeting,
            transfers,
            router,
            mdns_task,
            maintenance_task,
        })
    }

    pub fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.monitor.subscribe()
    }

    pub async fn remove_pal(&self, remote: EndpointId) -> Result<bool> {
        let removed = self.pals.write().await.remove(&remote)?;
        self.chat.remove_peer(remote);
        self.transfers.remove_peer(remote);
        if removed {
            self.address_cache.write().await.remove(&remote);
            self.address_cache
                .read()
                .await
                .persist()
                .await
                .context("Pal was removed but its cached addresses could not be cleared")?;
            self.monitor.log(format!("removed Pal remote={remote}"));
        }
        Ok(removed)
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.monitor.stop();
        self.mdns_task.abort();
        self.maintenance_task.abort();
        let meeting_shutdown = self.meeting.shutdown().await;
        self.chat.shutdown();
        self.transfers.shutdown();
        self.endpoint.close().await;
        let router_shutdown = self
            .router
            .shutdown()
            .await
            .context("shutting down protocol router");
        meeting_shutdown?;
        router_shutdown
    }
}
