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
    pals::Pals,
    storage::MessageStore,
};

pub use crate::storage::ChatMessage;

pub const ALPN: &[u8] = b"pal2pal/chat/1";

const MAX_FRAME_LEN: usize = 64 * 1024;
const MAX_HISTORY_MESSAGES: usize = 1000;
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(10);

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
    Message { id: MessageId, body: String },
    Ack { id: MessageId },
    Receipt { id: MessageId },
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

pub struct ChatService {
    endpoint: Endpoint,
    pals: Arc<tokio::sync::RwLock<Pals>>,
    address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
    monitor: Monitor,
    store: Arc<MessageStore>,
    events: broadcast::Sender<ChatEvent>,
    workers: Mutex<HashSet<EndpointId>>,
    outbox_wakers: Mutex<HashMap<EndpointId, Arc<Notify>>>,
    sessions: Mutex<HashMap<EndpointId, LiveSession>>,
    shutdown: watch::Sender<bool>,
}

impl ChatService {
    pub(crate) fn new(
        endpoint: Endpoint,
        pals: Arc<tokio::sync::RwLock<Pals>>,
        address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
        store: Arc<MessageStore>,
        monitor: Monitor,
    ) -> Self {
        let (events, _) = broadcast::channel(256);
        let (shutdown, _) = watch::channel(false);
        Self {
            endpoint,
            pals,
            address_cache,
            monitor,
            store,
            events,
            workers: Mutex::new(HashSet::new()),
            outbox_wakers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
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
        self.ensure_worker(remote);
        self.outbox_waker(remote).notify_one();
        Ok(())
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
        let _ = self.events.send(ChatEvent::NewMessage(message.clone()));
        self.monitor.log(format!(
            "chat queued message remote={remote} id={}",
            message.id
        ));
        self.ensure_worker(remote);
        self.outbox_waker(remote).notify_one();
        Ok(message)
    }

    pub async fn history(&self, remote: EndpointId, limit: usize) -> Result<Vec<ChatMessage>> {
        if !(1..=MAX_HISTORY_MESSAGES).contains(&limit) {
            bail!("message history limit must be between 1 and {MAX_HISTORY_MESSAGES}");
        }
        self.store.history(remote, limit).await
    }

    pub(crate) async fn resume_pending(self: &Arc<Self>, peers: Vec<EndpointId>) {
        for remote in peers {
            if self.pals.read().await.contains(&remote) {
                self.ensure_worker(remote);
            }
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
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
        let started = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(remote);
        if !started {
            return;
        }

        let service = self.clone();
        let mut cancel = self.shutdown.subscribe();
        tokio::spawn(async move {
            service.clone().run_peer(remote, &mut cancel).await;
            service
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&remote);
        });
    }

    fn outbox_waker(&self, remote: EndpointId) -> Arc<Notify> {
        self.outbox_wakers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(remote)
            .or_default()
            .clone()
    }

    async fn run_peer(self: Arc<Self>, remote: EndpointId, cancel: &mut watch::Receiver<bool>) {
        let mut delay = RECONNECT_MIN;
        loop {
            if *cancel.borrow() || !self.pals.read().await.contains(&remote) {
                return;
            }

            let attempt = tokio::select! {
                _ = cancel.changed() => return,
                result = self.get_or_dial(remote) => result,
            };

            match attempt {
                Ok(connection) => {
                    self.monitor
                        .log(format!("chat peer connected remote={remote}"));
                    tokio::select! {
                        _ = cancel.changed() => return,
                        reason = connection.closed() => {
                            self.monitor.log(format!(
                                "chat connection closed remote={remote} reason={reason}"
                            ));
                        }
                    }
                    delay = RECONNECT_MIN;
                }
                Err(error) => {
                    self.monitor
                        .log(format!("chat dial failed remote={remote} error={error:#}"));
                }
            }

            if !sleep_unless_cancelled(cancel, delay).await {
                return;
            }
            delay = (delay * 2).min(RECONNECT_MAX);
        }
    }

    async fn get_or_dial(self: &Arc<Self>, remote: EndpointId) -> Result<Connection> {
        if let Some(connection) = self.live_connection(remote) {
            return Ok(connection);
        }

        let connection = self.dial(remote).await?;
        let service = self.clone();
        let session_connection = connection.clone();
        tokio::spawn(async move {
            if let Err(error) = service
                .run_connection(remote, session_connection, true)
                .await
            {
                service.monitor.log(format!(
                    "chat connection ended remote={remote} error={error:#}"
                ));
            }
        });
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
        Ok(self.endpoint.connect(addr, ALPN).await?)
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
        let Some(session_id) = self.claim_slot(remote, &connection, dialed_by_us) else {
            self.monitor
                .log(format!("chat duplicate connection dropped remote={remote}"));
            connection.close(0u32.into(), b"duplicate connection");
            return Ok(());
        };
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
            send_frame(
                &mut session.send,
                &Frame::Message {
                    id,
                    body: message.body,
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

    async fn handle_frame(
        self: &Arc<Self>,
        remote: EndpointId,
        frame: Frame,
        session: &mut Session,
    ) -> Result<()> {
        match frame {
            Frame::Message { id, body } => {
                let (message, inserted) = self.store.insert_incoming(remote, id, body).await?;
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

async fn sleep_unless_cancelled(cancel: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        _ = cancel.changed() => false,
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
    let bytes = encode_frame(frame)?;
    let length = u32::try_from(bytes.len()).context("chat frame length overflow")?;
    send.write_all(&length.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

fn encode_frame(frame: &Frame) -> Result<Vec<u8>> {
    let bytes = postcard::to_allocvec(frame).context("failed to serialize chat frame")?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("chat frame is empty or too large");
    }
    Ok(bytes)
}

async fn read_frame(receive: &mut RecvStream) -> Result<Frame> {
    let mut length_bytes = [0u8; 4];
    receive
        .read_exact(&mut length_bytes)
        .await
        .context("failed to read chat frame length")?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_LEN {
        bail!("chat frame length is invalid");
    }
    let mut bytes = vec![0u8; length];
    receive
        .read_exact(&mut bytes)
        .await
        .context("failed to read chat frame payload")?;
    decode_frame(&bytes)
}

fn decode_frame(bytes: &[u8]) -> Result<Frame> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("chat frame length is invalid");
    }
    postcard::from_bytes(bytes).context("failed to deserialize chat frame")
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

    #[test]
    fn postcard_frames_round_trip_all_variants() {
        let frames = [
            Frame::Message {
                id: [7; 16],
                body: "hello".to_owned(),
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
}
