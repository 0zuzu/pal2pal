use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Error as AnyhowError;
use iroh::{
    endpoint::{Connection, ConnectionError},
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::time::timeout;

use crate::monitor::Monitor;

const SHUTDOWN_CLOSE_CODE: u32 = 0;
const PEER_REMOVED_CLOSE_CODE: u32 = 403;
const PROTOCOL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) fn is_peer_authorization_rejection(error: &AnyhowError) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ConnectionError>()
            .is_some_and(is_authorization_close)
    })
}

pub(crate) fn is_authorization_close(reason: &ConnectionError) -> bool {
    matches!(
        reason,
        ConnectionError::ApplicationClosed(close)
            if close.error_code == PEER_REMOVED_CLOSE_CODE.into()
    )
}

#[derive(Clone)]
pub(crate) struct ProtocolGuardControl {
    inner: Arc<GuardState>,
}

struct GuardState {
    stopping: AtomicBool,
    connections: Mutex<HashMap<u64, Connection>>,
    monitor: Monitor,
}

pub(crate) struct ProtocolGuard<P> {
    inner: P,
    control: ProtocolGuardControl,
}

impl<P> ProtocolGuard<P> {
    pub(crate) fn new(inner: P, monitor: Monitor) -> (Self, ProtocolGuardControl) {
        let control = ProtocolGuardControl {
            inner: Arc::new(GuardState {
                stopping: AtomicBool::new(false),
                connections: Mutex::new(HashMap::new()),
                monitor,
            }),
        };
        (
            Self {
                inner,
                control: control.clone(),
            },
            control,
        )
    }
}

impl ProtocolGuardControl {
    pub(crate) fn stop(&self) {
        self.inner.stopping.store(true, Ordering::Release);
        let connections = std::mem::take(&mut *lock(&self.inner.connections));
        for connection in connections.into_values() {
            connection.close(SHUTDOWN_CLOSE_CODE.into(), b"application is shutting down");
        }
    }

    pub(crate) fn close_peer(&self, remote: iroh::EndpointId) {
        let connections = lock(&self.inner.connections)
            .values()
            .filter(|connection| connection.remote_id() == remote)
            .cloned()
            .collect::<Vec<_>>();
        for connection in connections {
            connection.close(
                PEER_REMOVED_CLOSE_CODE.into(),
                b"Pal authorization was removed",
            );
        }
    }

    fn register(&self, connection: &Connection) -> bool {
        let mut connections = lock(&self.inner.connections);
        if self.inner.stopping.load(Ordering::Acquire) {
            return false;
        }
        connections.insert(connection.stable_id() as u64, connection.clone());
        true
    }

    fn remove(&self, connection: &Connection) {
        lock(&self.inner.connections).remove(&(connection.stable_id() as u64));
    }
}

impl<P: fmt::Debug> fmt::Debug for ProtocolGuard<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolGuard")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<P: ProtocolHandler> ProtocolHandler for ProtocolGuard<P> {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        if !self.control.register(&connection) {
            connection.close(SHUTDOWN_CLOSE_CODE.into(), b"application is shutting down");
            return Ok(());
        }
        let result = self.inner.accept(connection.clone()).await;
        self.control.remove(&connection);
        result
    }

    async fn shutdown(&self) {
        self.control.stop();
        if timeout(PROTOCOL_SHUTDOWN_TIMEOUT, self.inner.shutdown())
            .await
            .is_err()
        {
            self.control
                .inner
                .monitor
                .log("protocol handler exceeded its shutdown timeout; continuing app shutdown");
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
