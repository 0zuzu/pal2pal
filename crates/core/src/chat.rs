//! Direct messages between trusted Pals.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc, watch};

use crate::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    monitor::Monitor,
    offers::ChatAttachment,
    pals::Pals,
    protocol_guard::{is_authorization_close, is_peer_authorization_rejection},
    storage::{MessageStatus, MessageStore},
    task_supervisor::TaskSupervisor,
    wire::{self, MAX_FRAME_LEN},
};

pub use crate::storage::ChatMessage;

pub const ALPN: &[u8] = b"pal2pal/chat/3";

const MAX_HISTORY_MESSAGES: usize = 1000;
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
const RECONNECT_BACKOFF_SECS: [u64; 6] = [2, 5, 15, 30, 60, 300];
const RECONNECT_STABLE: Duration = Duration::from_secs(30);

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
type MessageId = [u8; 16];

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum ChatEvent {
    NewMessage(ChatMessage),
    StatusChanged(ChatMessage),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum Frame {
    Message {
        id: MessageId,
        body: String,
        attachment: Option<ChatAttachment>,
    },
    Ack {
        id: MessageId,
    },
    Receipt {
        id: MessageId,
    },
    SyncRequest,
}

struct Session {
    send: SendStream,
    in_flight: HashSet<MessageId>,
}

#[derive(Debug)]
struct LiveSession {
    id: u64,
    dialed_by_us: bool,
    connection: Connection,
}

struct PeerWorker {
    id: u64,
    cancel: watch::Sender<bool>,
}

pub struct ChatService {
    endpoint: Endpoint,
    pals: Arc<tokio::sync::RwLock<Pals>>,
    address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
    monitor: Monitor,
    store: Arc<MessageStore>,
    task_supervisor: Arc<TaskSupervisor>,
    events: broadcast::Sender<ChatEvent>,
    workers: Mutex<HashMap<EndpointId, PeerWorker>>,
    outbox_wakers: Mutex<HashMap<EndpointId, Arc<Notify>>>,
    sessions: Mutex<HashMap<EndpointId, LiveSession>>,
    authorization_denied: Mutex<HashSet<EndpointId>>,
    shutdown: watch::Sender<bool>,
}

impl ChatService {
    pub(crate) fn new(
        endpoint: Endpoint,
        pals: Arc<tokio::sync::RwLock<Pals>>,
        address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
        store: Arc<MessageStore>,
        monitor: Monitor,
        task_supervisor: Arc<TaskSupervisor>,
    ) -> Self {
        let (events, _) = broadcast::channel(256);
        let (shutdown, _) = watch::channel(false);
        Self {
            endpoint,
            pals,
            address_cache,
            monitor,
            store,
            task_supervisor,
            events,
            workers: Mutex::new(HashMap::new()),
            outbox_wakers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            authorization_denied: Mutex::new(HashSet::new()),
            shutdown,
        }
    }

    pub fn protocol(self: &Arc<Self>) -> ChatProtocol {
        ChatProtocol {
            service: self.clone(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ChatEvent> {
        self.events.subscribe()
    }

    pub async fn start_conversation(self: &Arc<Self>, remote: EndpointId) -> Result<()> {
        self.validate_peer(remote).await?;
        if self.clear_authorization_denial(remote) {
            self.cancel_worker(remote);
        }
        self.ensure_worker(remote);
        self.outbox_waker(remote).notify_one();
        Ok(())
    }

    pub fn remove_peer(&self, remote: EndpointId) {
        if let Some(worker) = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&remote)
        {
            worker.cancel.send_replace(true);
        }
        if self.clear_authorization_denial(remote) {
            self.cancel_worker(remote);
        }
        if let Some(session) = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&remote)
        {
            session
                .connection
                .close(403u32.into(), b"Pal authorization was removed");
        }
    }

    pub async fn send_message(
        self: &Arc<Self>,
        remote: EndpointId,
        body: String,
    ) -> Result<ChatMessage> {
        self.validate_peer(remote).await?;
        if body.trim().is_empty() {
            bail!("message cannot be empty");
        }
        if body.len() > MAX_FRAME_LEN / 2 {
            bail!("message is too long");
        }

        let message = self
            .store
            .insert_outgoing(remote, new_message_id(), body)
            .await?;
        self.queue_message(remote, message).await
    }

    pub async fn send_attachment(
        self: &Arc<Self>,
        remote: EndpointId,
        attachment: ChatAttachment,
    ) -> Result<ChatMessage> {
        self.validate_peer(remote).await?;
        let message = self
            .store
            .insert_outgoing_with_attachment(
                remote,
                new_message_id(),
                String::new(),
                Some(attachment),
            )
            .await?;
        self.queue_message(remote, message).await
    }

    async fn queue_message(
        self: &Arc<Self>,
        remote: EndpointId,
        message: ChatMessage,
    ) -> Result<ChatMessage> {
        let _ = self.events.send(ChatEvent::NewMessage(message.clone()));
        self.monitor.log(format!(
            "chat queued message remote={remote} id={}",
            message.id
        ));
        self.ensure_worker(remote);
        self.outbox_waker(remote).notify_one();
        Ok(message)
    }

    pub async fn history(
        &self,
        remote: EndpointId,
        before_local_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        if !(1..=MAX_HISTORY_MESSAGES).contains(&limit) {
            bail!("message history limit must be between 1 and {MAX_HISTORY_MESSAGES}");
        }
        self.store.history(remote, before_local_seq, limit).await
    }

    pub(crate) async fn incoming_attachment(
        &self,
        remote: EndpointId,
        message_id: &str,
    ) -> Result<Option<ChatAttachment>> {
        self.store.incoming_attachment(remote, message_id).await
    }

    pub(crate) async fn outgoing_attachment(
        &self,
        remote: EndpointId,
        message_id: &str,
    ) -> Result<Option<ChatAttachment>> {
        self.store.outgoing_attachment(remote, message_id).await
    }

    pub async fn retry_message(self: &Arc<Self>, remote: EndpointId, id: &str) -> Result<()> {
        self.validate_peer(remote).await?;
        let message = self
            .store
            .retry_failed(remote, id)
            .await?
            .ok_or_else(|| anyhow!("chat message is not in a failed state"))?;
        self.clear_authorization_denial(remote);
        self.cancel_worker(remote);
        let _ = self.events.send(ChatEvent::StatusChanged(message));
        self.ensure_worker(remote);
        self.outbox_waker(remote).notify_one();
        Ok(())
    }

    pub(crate) async fn resume_pending(self: &Arc<Self>, peers: Vec<EndpointId>) {
        for remote in peers {
            if self.pals.read().await.contains(&remote) {
                self.ensure_worker(remote);
            }
        }
    }

    pub(crate) async fn resume_peer(self: &Arc<Self>, remote: EndpointId) -> Result<()> {
        if !self.pals.read().await.contains(&remote) {
            return Ok(());
        }
        self.clear_authorization_denial(remote);
        if self.store.pending_peers().await?.contains(&remote) {
            self.ensure_worker(remote);
            self.outbox_waker(remote).notify_one();
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for worker in workers.values() {
            worker.cancel.send_replace(true);
        }
        drop(workers);
        let sessions = std::mem::take(
            &mut *self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for (_, session) in sessions {
            session
                .connection
                .close(0u32.into(), b"application is shutting down");
        }
    }

    async fn validate_peer(&self, remote: EndpointId) -> Result<()> {
        if remote == self.endpoint.id() {
            bail!("cannot start a conversation with this endpoint");
        }
        if !self.pals.read().await.contains(&remote) {
            bail!("endpoint is not an authorized Pal");
        }
        Ok(())
    }

    fn ensure_worker(self: &Arc<Self>, remote: EndpointId) {
        if self
            .authorization_denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&remote)
        {
            return;
        }
        let worker_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let (peer_cancel_sender, mut peer_cancel) = watch::channel(false);
        {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if workers.contains_key(&remote) {
                return;
            }
            workers.insert(
                remote,
                PeerWorker {
                    id: worker_id,
                    cancel: peer_cancel_sender,
                },
            );
        }

        let service = self.clone();
        let mut cancel = self.shutdown.subscribe();
        if !self.task_supervisor.spawn(async move {
            service
                .clone()
                .run_peer(remote, &mut cancel, &mut peer_cancel)
                .await;
            let mut workers = service
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if workers
                .get(&remote)
                .is_some_and(|worker| worker.id == worker_id)
            {
                workers.remove(&remote);
            }
        }) {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if workers
                .get(&remote)
                .is_some_and(|worker| worker.id == worker_id)
            {
                workers.remove(&remote);
            }
        }
    }

    fn outbox_waker(&self, remote: EndpointId) -> Arc<Notify> {
        self.outbox_wakers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(remote)
            .or_default()
            .clone()
    }

    async fn run_peer(
        self: Arc<Self>,
        remote: EndpointId,
        cancel: &mut watch::Receiver<bool>,
        peer_cancel: &mut watch::Receiver<bool>,
    ) {
        let mut retry_index = 0usize;
        loop {
            if *cancel.borrow()
                || *peer_cancel.borrow()
                || self.is_authorization_denied(remote)
                || !self.pals.read().await.contains(&remote)
            {
                return;
            }

            let attempt = tokio::select! {
                _ = cancel.changed() => return,
                _ = peer_cancel.changed() => return,
                result = self.get_or_dial(remote) => result,
            };

            let delay = match attempt {
                Ok(connection) => {
                    self.monitor
                        .log(format!("chat peer connected remote={remote}"));
                    let connected_at = std::time::Instant::now();
                    let reason = tokio::select! {
                        _ = cancel.changed() => return,
                        _ = peer_cancel.changed() => return,
                        reason = connection.closed() => reason,
                    };
                    self.monitor.log(format!(
                        "chat connection closed remote={remote} reason={reason}"
                    ));
                    if is_authorization_close(&reason) {
                        if let Err(error) = self
                            .fail_pending(
                                remote,
                                format!("Pal rejected this conversation: {reason}"),
                            )
                            .await
                        {
                            self.monitor.log(format!(
                                "failed to persist chat failures remote={remote} error={error:#}"
                            ));
                        }
                        self.mark_authorization_denied(remote, &reason);
                        return;
                    }
                    if let Err(error) = self
                        .emit_pending_state(remote, MessageStatus::Retrying)
                        .await
                    {
                        self.monitor.log(format!(
                            "failed to update pending chat status remote={remote} error={error:#}"
                        ));
                    }
                    if connected_at.elapsed() >= RECONNECT_STABLE {
                        retry_index = 0;
                    }
                    next_reconnect_delay(&mut retry_index)
                }
                Err(error) => {
                    self.monitor
                        .log(format!("chat dial failed remote={remote} error={error:#}"));
                    if is_peer_authorization_rejection(&error) {
                        if let Err(failure_error) = self
                            .fail_pending(
                                remote,
                                format!("Pal rejected this conversation: {error:#}"),
                            )
                            .await
                        {
                            self.monitor.log(format!(
                                "failed to persist chat failures remote={remote} error={failure_error:#}"
                            ));
                        }
                        self.mark_authorization_denied(remote, &error);
                        return;
                    }
                    if let Err(status_error) = self
                        .emit_pending_state(remote, MessageStatus::Retrying)
                        .await
                    {
                        self.monitor.log(format!(
                            "failed to update pending chat status remote={remote} error={status_error:#}"
                        ));
                    }
                    next_reconnect_delay(&mut retry_index)
                }
            };

            if !sleep_unless_cancelled(cancel, peer_cancel, delay).await {
                return;
            }
        }
    }

    fn is_authorization_denied(&self, remote: EndpointId) -> bool {
        self.authorization_denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&remote)
    }

    fn clear_authorization_denial(&self, remote: EndpointId) -> bool {
        self.authorization_denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&remote)
    }

    fn cancel_worker(&self, remote: EndpointId) {
        if let Some(worker) = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&remote)
        {
            worker.cancel.send_replace(true);
        }
    }

    fn mark_authorization_denied(&self, remote: EndpointId, reason: &(dyn std::fmt::Display + '_)) {
        self.authorization_denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(remote);
        self.monitor.log(format!(
            "chat paused remote={remote}: peer rejected authorization ({reason})"
        ));
    }

    async fn get_or_dial(self: &Arc<Self>, remote: EndpointId) -> Result<Connection> {
        if let Some(connection) = self.live_connection(remote) {
            return Ok(connection);
        }

        let connection = self.dial(remote).await?;
        let service = self.clone();
        let session_connection = connection.clone();
        if !self.task_supervisor.spawn(async move {
            if let Err(error) = service
                .run_connection(remote, session_connection, true)
                .await
            {
                service.monitor.log(format!(
                    "chat connection ended remote={remote} error={error:#}"
                ));
            }
        }) {
            connection.close(0u32.into(), b"application is shutting down");
        }
        Ok(connection)
    }

    async fn dial(&self, remote: EndpointId) -> Result<Connection> {
        let pal = self
            .pals
            .read()
            .await
            .get(&remote)
            .cloned()
            .ok_or_else(|| anyhow!("endpoint is not an authorized Pal"))?;
        let addr = PalAddressBuilder::build(&pal, &*self.address_cache.read().await, unix_now()?);
        let mut shutdown = self.shutdown.subscribe();
        let connection = tokio::select! {
            _ = shutdown.changed() => bail!("chat service is shutting down"),
            result = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(addr, ALPN)) => {
                result
                    .map_err(|_| anyhow!("timed out connecting to Pal"))??
            }
        };
        if !self.pals.read().await.contains(&remote) || *self.shutdown.borrow() {
            connection.close(403u32.into(), b"Pal authorization is no longer active");
            bail!("endpoint is not an authorized Pal");
        }
        Ok(connection)
    }

    fn live_connection(&self, remote: EndpointId) -> Option<Connection> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&remote)
            .map(|session| session.connection.clone())
    }

    fn claim_slot(
        &self,
        remote: EndpointId,
        connection: &Connection,
        dialed_by_us: bool,
    ) -> Option<u64> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(existing) = sessions.get(&remote) {
            let we_are_lower = self.endpoint.id().as_bytes() < remote.as_bytes();
            if keep_existing(we_are_lower, existing.dialed_by_us, dialed_by_us) {
                return None;
            }
            existing
                .connection
                .close(0u32.into(), b"replaced by another connection");
        }

        let id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        sessions.insert(
            remote,
            LiveSession {
                id,
                dialed_by_us,
                connection: connection.clone(),
            },
        );
        Some(id)
    }

    fn release_slot(&self, remote: EndpointId, session_id: u64) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sessions
            .get(&remote)
            .is_some_and(|session| session.id == session_id)
        {
            sessions.remove(&remote);
        }
    }

    async fn run_connection(
        self: &Arc<Self>,
        remote: EndpointId,
        connection: Connection,
        dialed_by_us: bool,
    ) -> Result<()> {
        if !self.pals.read().await.contains(&remote) {
            connection.close(403u32.into(), b"endpoint is not an authorized Pal");
            return Ok(());
        }
        let Some(session_id) = self.claim_slot(remote, &connection, dialed_by_us) else {
            self.monitor
                .log(format!("chat duplicate connection dropped remote={remote}"));
            connection.close(0u32.into(), b"duplicate connection");
            return Ok(());
        };
        if !self.pals.read().await.contains(&remote) {
            self.release_slot(remote, session_id);
            connection.close(403u32.into(), b"endpoint is not an authorized Pal");
            return Ok(());
        }
        self.monitor.log(format!(
            "chat connection up remote={remote} dialed_by_us={dialed_by_us}"
        ));

        let result = self.run_stream(remote, &connection, dialed_by_us).await;
        self.release_slot(remote, session_id);
        connection.close(0u32.into(), b"chat session ended");
        result
    }

    async fn run_stream(
        self: &Arc<Self>,
        remote: EndpointId,
        connection: &Connection,
        dialed_by_us: bool,
    ) -> Result<()> {
        let (send, receive) = if dialed_by_us {
            connection
                .open_bi()
                .await
                .context("failed to open chat stream")?
        } else {
            connection
                .accept_bi()
                .await
                .context("failed to accept chat stream")?
        };

        let (frames_tx, frames) = mpsc::channel(32);
        let reader = tokio::spawn(read_frames(receive, frames_tx));
        let session = Session {
            send,
            in_flight: HashSet::new(),
        };
        let result = self.session_loop(remote, session, frames).await;
        reader.abort();
        result
    }

    async fn session_loop(
        self: &Arc<Self>,
        remote: EndpointId,
        mut session: Session,
        mut frames: mpsc::Receiver<Result<Frame>>,
    ) -> Result<()> {
        let outbox_waker = self.outbox_waker(remote);
        send_frame(&mut session.send, &Frame::SyncRequest).await?;
        self.send_pending(remote, &mut session).await?;

        loop {
            tokio::select! {
                _ = outbox_waker.notified() => self.send_pending(remote, &mut session).await?,
                frame = frames.recv() => {
                    let frame = frame.ok_or_else(|| anyhow!("chat reader stopped"))??;
                    self.handle_frame(remote, frame, &mut session).await?;
                }
            }
        }
    }

    async fn send_pending(&self, remote: EndpointId, session: &mut Session) -> Result<()> {
        for message in self.store.pending(remote).await? {
            let id = decode_message_id(&message.id)?;
            if session.in_flight.contains(&id) {
                continue;
            }
            let mut sending = message.clone();
            sending.status = MessageStatus::Sending;
            let _ = self.events.send(ChatEvent::StatusChanged(sending));
            send_frame(
                &mut session.send,
                &Frame::Message {
                    id,
                    body: message.body,
                    attachment: message.attachment,
                },
            )
            .await?;
            session.in_flight.insert(id);
            self.monitor.log(format!(
                "chat sent message remote={remote} id={}",
                hex::encode(id)
            ));
        }
        Ok(())
    }

    async fn emit_pending_state(&self, remote: EndpointId, status: MessageStatus) -> Result<()> {
        for mut message in self.store.pending(remote).await? {
            message.status = status;
            let _ = self.events.send(ChatEvent::StatusChanged(message));
        }
        Ok(())
    }

    async fn fail_pending(&self, remote: EndpointId, reason: String) -> Result<()> {
        for message in self.store.pending(remote).await? {
            if let Some(failed) = self
                .store
                .mark_failed(remote, &message.id, reason.clone())
                .await?
            {
                let _ = self.events.send(ChatEvent::StatusChanged(failed));
            }
        }
        Ok(())
    }

    async fn handle_frame(
        self: &Arc<Self>,
        remote: EndpointId,
        frame: Frame,
        session: &mut Session,
    ) -> Result<()> {
        match frame {
            Frame::Message {
                id,
                body,
                attachment,
            } => {
                if let Some(attachment) = &attachment {
                    attachment.validate()?;
                }
                let (message, inserted) = self
                    .store
                    .insert_incoming_with_attachment(remote, id, body, attachment)
                    .await?;
                if inserted {
                    let _ = self.events.send(ChatEvent::NewMessage(message));
                    send_frame(&mut session.send, &Frame::Receipt { id }).await?;
                }
                send_frame(&mut session.send, &Frame::Ack { id }).await?;
            }
            Frame::Ack { id } => {
                session.in_flight.remove(&id);
                if let Some(message) = self.store.mark_delivered(remote, &hex::encode(id)).await? {
                    let _ = self.events.send(ChatEvent::StatusChanged(message));
                    self.monitor.log(format!(
                        "chat delivered message remote={remote} id={}",
                        hex::encode(id)
                    ));
                }
            }
            Frame::Receipt { id } => {
                self.monitor.log(format!(
                    "chat receipt remote={remote} message={}",
                    hex::encode(id)
                ));
            }
            Frame::SyncRequest => self.send_pending(remote, session).await?,
        }
        Ok(())
    }
}

impl std::fmt::Debug for ChatService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChatService")
            .field("endpoint_id", &self.endpoint.id())
            .finish_non_exhaustive()
    }
}

fn keep_existing(we_are_lower: bool, existing_dialed_by_us: bool, new_dialed_by_us: bool) -> bool {
    let collision = existing_dialed_by_us != new_dialed_by_us;
    let existing_dialed_by_lower = existing_dialed_by_us == we_are_lower;
    collision && existing_dialed_by_lower
}

#[derive(Debug)]
pub struct ChatProtocol {
    service: Arc<ChatService>,
}

impl ProtocolHandler for ChatProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote = connection.remote_id();
        if connection.alpn() != ALPN {
            self.service
                .monitor
                .log(format!("chat unsupported ALPN remote={remote}"));
            return Ok(());
        }
        if let Err(error) = self.service.run_connection(remote, connection, false).await {
            self.service.monitor.log(format!(
                "chat connection ended remote={remote} error={error:#}"
            ));
        }
        Ok(())
    }
}

fn next_reconnect_delay(retry_index: &mut usize) -> Duration {
    let seconds = RECONNECT_BACKOFF_SECS[*retry_index];
    *retry_index = (*retry_index + 1).min(RECONNECT_BACKOFF_SECS.len() - 1);
    Duration::from_secs(seconds)
}

async fn sleep_unless_cancelled(
    cancel: &mut watch::Receiver<bool>,
    peer_cancel: &mut watch::Receiver<bool>,
    delay: Duration,
) -> bool {
    tokio::select! {
        _ = cancel.changed() => false,
        _ = peer_cancel.changed() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

async fn read_frames(mut receive: RecvStream, frames: mpsc::Sender<Result<Frame>>) {
    loop {
        let frame = read_frame(&mut receive).await;
        let failed = frame.is_err();
        if frames.send(frame).await.is_err() || failed {
            return;
        }
    }
}

async fn send_frame(send: &mut SendStream, frame: &Frame) -> Result<()> {
    wire::send(send, frame).await
}

#[cfg(test)]
fn encode_frame(frame: &Frame) -> Result<Vec<u8>> {
    wire::encode(frame).context("failed to encode chat frame")
}

async fn read_frame(receive: &mut RecvStream) -> Result<Frame> {
    wire::receive(receive)
        .await
        .context("failed to read chat frame")
}

#[cfg(test)]
fn decode_frame(bytes: &[u8]) -> Result<Frame> {
    wire::decode(bytes).context("failed to decode chat frame")
}

fn new_message_id() -> MessageId {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

fn decode_message_id(encoded: &str) -> Result<MessageId> {
    let mut id = [0; 16];
    hex::decode_to_slice(encoded, &mut id).context("invalid message id in chat database")?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offers::Offer;
    use iroh_blobs::Hash;

    #[test]
    fn postcard_frames_round_trip_all_variants() {
        let attachment = ChatAttachment::from_offer(
            Offer {
                id: [8; 16],
                hash: Hash::new(b"chat attachment"),
                size: 15,
                name: "attachment.txt".to_owned(),
            },
            "text/plain",
            None,
            None,
            None,
        );
        let frames = [
            Frame::Message {
                id: [7; 16],
                body: "hello".to_owned(),
                attachment: None,
            },
            Frame::Message {
                id: [8; 16],
                body: String::new(),
                attachment: Some(attachment),
            },
            Frame::Ack { id: [7; 16] },
            Frame::Receipt { id: [7; 16] },
            Frame::SyncRequest,
        ];

        for frame in frames {
            let encoded = encode_frame(&frame).unwrap();
            assert_eq!(decode_frame(&encoded).unwrap(), frame);
        }
    }

    #[test]
    fn message_ids_use_uuid_v4_bits_and_are_fresh() {
        let first = new_message_id();
        let second = new_message_id();

        assert_eq!(first[6] >> 4, 4);
        assert_eq!(first[8] >> 6, 2);
        assert_ne!(first, second);
    }

    #[test]
    fn both_pals_keep_the_same_connection_when_they_dial_each_other() {
        assert!(keep_existing(true, true, false));
        assert!(!keep_existing(true, false, true));
        assert!(keep_existing(false, false, true));
        assert!(!keep_existing(false, true, false));
    }

    #[test]
    fn a_newer_connection_in_the_same_direction_replaces_the_old_one() {
        assert!(!keep_existing(true, false, false));
        assert!(!keep_existing(false, true, true));
    }

    #[test]
    fn reconnect_delay_grows_for_repeated_short_lived_connections() {
        let mut retry_index = 0;
        let delays = (0..8)
            .map(|_| next_reconnect_delay(&mut retry_index).as_secs())
            .collect::<Vec<_>>();
        assert_eq!(delays, [2, 5, 15, 30, 60, 300, 300, 300]);
    }
}
