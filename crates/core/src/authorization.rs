use std::sync::Arc;

use iroh::{
    EndpointAddr, EndpointId, TransportAddr,
    endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, Side},
};
use n0_future::StreamExt;
use tokio::sync::RwLock;

use crate::{
    address_cache::{PeerAddressCache, unix_now},
    monitor::Monitor,
    pals::Pals,
    task_supervisor::TaskSupervisor,
};

#[derive(Debug)]
pub struct AuthorizationHook {
    local_endpoint_id: EndpointId,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    allowed_alpns: Vec<Vec<u8>>,
    monitor: Monitor,
    task_supervisor: Arc<TaskSupervisor>,
}

impl AuthorizationHook {
    pub(crate) fn new(
        local_endpoint_id: EndpointId,
        pals: Arc<RwLock<Pals>>,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        allowed_alpns: Vec<Vec<u8>>,
        monitor: Monitor,
        task_supervisor: Arc<TaskSupervisor>,
    ) -> Self {
        Self {
            local_endpoint_id,
            pals,
            address_cache,
            allowed_alpns,
            monitor,
            task_supervisor,
        }
    }

    fn outgoing_rejection_reason(
        &self,
        remote_endpoint_id: &EndpointId,
        alpn: &[u8],
        is_pal: bool,
    ) -> Option<&'static str> {
        if remote_endpoint_id == &self.local_endpoint_id {
            return Some("cannot connect to this endpoint");
        }

        if !self.allowed_alpns.iter().any(|allowed| allowed == alpn) {
            return Some("unauthorized ALPN");
        }
        if !is_pal {
            return Some("endpoint is not an authorized Pal");
        }
        None
    }

    async fn cache_selected_direct_path(
        connection: &Connection,
        remote_id: EndpointId,
        address_cache: &Arc<RwLock<PeerAddressCache>>,
        monitor: &Monitor,
    ) {
        let addrs: Vec<_> = connection
            .paths()
            .iter()
            .filter(|path| path.is_selected() && !path.is_relay())
            .filter_map(|path| match path.remote_addr() {
                TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            })
            .collect();
        if addrs.is_empty() {
            return;
        }

        let now = match unix_now() {
            Ok(now) => now,
            Err(error) => {
                monitor.log(format!(
                    "address cache clock error remote={remote_id} error={error:#}"
                ));
                return;
            }
        };
        address_cache
            .write()
            .await
            .merge_from_paths(&remote_id, &addrs, now);
        if let Err(error) = address_cache.read().await.persist().await {
            monitor.log(format!(
                "failed to update address cache remote={remote_id} error={error:#}"
            ));
        }
    }

    fn watch_paths(
        connection: &Connection,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        monitor: Monitor,
        task_supervisor: Arc<TaskSupervisor>,
    ) {
        let remote = connection.remote_id().fmt_short();
        let remote_id = connection.remote_id();
        let mut path_events = connection.path_events();
        let handle = connection.weak_handle();
        let mut shutdown = task_supervisor.subscribe();
        let startup_monitor = monitor.clone();

        if !task_supervisor.spawn(async move {
            loop {
                let event = tokio::select! {
                    _ = shutdown.changed() => break,
                    event = path_events.next() => match event {
                        Some(event) => event,
                        None => break,
                    },
                };
                monitor.log(format!(
                    "connection path event remote={remote} event={event:?}"
                ));
                if let Some(connection) = handle.upgrade() {
                    Self::cache_selected_direct_path(
                        &connection,
                        remote_id,
                        &address_cache,
                        &monitor,
                    )
                    .await;
                    for path in connection.paths().iter() {
                        monitor.log(format!(
                            "connection path state remote={remote} destination={:?} received_bytes={}",
                            path.remote_addr(),
                            path.stats().udp_rx.bytes
                        ));
                    }
                }
            }
            monitor.log(format!("connection closed remote={remote}"));
        }) {
            startup_monitor.log(format!(
                "skipped path watcher for remote={remote}: app is shutting down"
            ));
        }
    }
}

impl EndpointHooks for AuthorizationHook {
    async fn before_connect(
        &self,
        remote_addr: &EndpointAddr,
        alpn: &[u8],
    ) -> BeforeConnectOutcome {
        self.monitor.log(format!(
            "attempting outgoing connection remote_addr={remote_addr:?} alpn={alpn:?}"
        ));
        let is_pal = self.pals.read().await.contains(&remote_addr.id);
        if let Some(reason) = self.outgoing_rejection_reason(&remote_addr.id, alpn, is_pal) {
            self.monitor.log(format!(
                "rejecting outgoing connection remote={} alpn={alpn:?} reason={reason}",
                remote_addr.id
            ));
            return BeforeConnectOutcome::Reject;
        }

        BeforeConnectOutcome::Accept
    }

    async fn after_handshake(&self, connection: &Connection) -> AfterHandshakeOutcome {
        let remote_id = connection.remote_id();
        let alpn = connection.alpn();
        let side = connection.side();

        self.monitor.log(format!(
            "connection established remote={} alpn={alpn:?} side={side:?}",
            remote_id.fmt_short()
        ));

        if side == Side::Server {
            if !self.allowed_alpns.iter().any(|allowed| allowed == alpn) {
                self.monitor.log(format!(
                    "rejecting incoming connection with unauthorized ALPN remote={remote_id} alpn={alpn:?}"
                ));
                return AfterHandshakeOutcome::Reject {
                    error_code: 403u32.into(),
                    reason: b"unauthorized ALPN".to_vec(),
                };
            }

            if !self.pals.read().await.contains(&remote_id) {
                self.monitor.log(format!(
                    "rejecting incoming connection from unauthorized endpoint remote={remote_id} alpn={alpn:?}"
                ));
                return AfterHandshakeOutcome::Reject {
                    error_code: 403u32.into(),
                    reason: b"unauthorized endpoint".to_vec(),
                };
            }
        }

        if self.pals.read().await.contains(&remote_id) {
            Self::watch_paths(
                connection,
                self.address_cache.clone(),
                self.monitor.clone(),
                self.task_supervisor.clone(),
            );
            Self::cache_selected_direct_path(
                connection,
                remote_id,
                &self.address_cache,
                &self.monitor,
            )
            .await;
        }
        AfterHandshakeOutcome::Accept
    }
}
