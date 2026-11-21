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
};

#[derive(Debug)]
pub struct AuthorizationHook {
    local_endpoint_id: EndpointId,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    allowed_alpns: Vec<Vec<u8>>,
    monitor: Monitor,
}

impl AuthorizationHook {
    pub fn new(
        local_endpoint_id: EndpointId,
        pals: Arc<RwLock<Pals>>,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        allowed_alpns: Vec<Vec<u8>>,
        monitor: Monitor,
    ) -> Self {
        Self {
            local_endpoint_id,
            pals,
            address_cache,
            allowed_alpns,
            monitor,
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

        // Meeting peers are authenticated by the invitation ticket and its secret.
        if alpn == crate::meeting::ALPN {
            return None;
        }
        if !self.allowed_alpns.iter().any(|allowed| allowed == alpn) {
            return Some("unauthorized ALPN");
        }
        if !is_pal {
            return Some("endpoint is not an authorized Pal");
        }
        None
    }

    fn watch_paths(connection: &Connection, monitor: Monitor) {
        let remote = connection.remote_id().fmt_short();
        let mut path_events = connection.path_events();
        let handle = connection.weak_handle();

        tokio::spawn(async move {
            while let Some(event) = path_events.next().await {
                monitor.log(format!(
                    "connection path event remote={remote} event={event:?}"
                ));
                if let Some(connection) = handle.upgrade() {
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
        });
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
        let is_pal = if alpn == crate::meeting::ALPN {
            false
        } else {
            self.pals.read().await.contains(&remote_addr.id)
        };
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

        if alpn != crate::meeting::ALPN && self.pals.read().await.contains(&remote_id) {
            let mut addrs = Vec::new();
            for path in connection.paths().iter() {
                if let TransportAddr::Ip(addr) = path.remote_addr() {
                    addrs.push(*addr);
                }
            }
            if let Ok(now) = unix_now() {
                if let Err(error) = self
                    .address_cache
                    .write()
                    .await
                    .merge_from_paths(&remote_id, &addrs, now)
                {
                    self.monitor.log(format!(
                        "failed to update address cache remote={remote_id} error={error:#}"
                    ));
                }
            }
        }

        if self.monitor.is_active() {
            Self::watch_paths(connection, self.monitor.clone());
        }
        AfterHandshakeOutcome::Accept
    }
}
