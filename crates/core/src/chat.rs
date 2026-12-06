//! Direct messages between two Pals.
//!
//! The pieces, from the network up to the screen:
//!
//! * **Connection**: at most ONE iroh (QUIC) connection exists per pair of Pals, no matter
//!   which side dialed it. `ChatService::sessions` tracks it (see `claim_slot`).
//! * **Stream**: the connection carries a single bidirectional stream. Both Pals write
//!   `Frame`s to it: a 4-byte length, then the frame encoded with postcard.
//! * **Outbox**: what you type goes into `pending` first and stays there until the peer
//!   acknowledges it. Nothing is lost if the peer is offline or the connection drops:
//!   every new stream starts by re-sending whatever is still pending.
//! * **Window**: a chat window (a separate console process on Windows) is only a *view*.
//!   It shows incoming messages and feeds typed lines into the outbox. While a window is
//!   open we make sure a connection exists (dialing if needed). Closing the window only
//!   stops that; it never touches an existing connection.
//!
//! Life of a message you send (each step is logged in the monitor console):
//!   queued  ->  sent (written to the stream)  ->  delivered (the peer's `Ack`)
//! and the peer also sends a `Receipt` once it has shown the message on screen.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{BufRead, BufReader, Write},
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
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, Notify, mpsc, watch},
};

use crate::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    monitor::Monitor,
    pals::Pals,
};

/// Protocol name
pub const ALPN: &[u8] = b"pal2pal/chat/1";

/// Largest encoded frame we accept; protects against a peer announcing a huge length.
const MAX_FRAME_LEN: usize = 64 * 1024; // 64 KiB

// When a connection attempt fails or a connection ends, wait before trying again.
// The wait starts at MIN and doubles after each failure, up to MAX.
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(10);

/// Gives every chat window a unique id (so an old window can't close a newer one).
static NEXT_CHAT_ID: AtomicU64 = AtomicU64::new(1);
/// Gives every connection session a unique id (so a finishing session only removes its own entry).
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Random 16-byte id chosen by the sender. It makes retries safe: the receiver
/// remembers ids it has seen and ignores repeats.
type MessageId = [u8; 16];

/// What the two Pals say to each other on the stream.
/// (Don't reorder the variants: postcard encodes the variant by its position.)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum Frame {
    /// A chat message.
    Message { id: MessageId, body: String },
    /// "I got message `id`": the sender can stop re-sending it.
    Ack { id: MessageId },
    /// "I showed message `id` on screen." Sent once per message; only logged for now.
    Receipt { id: MessageId },
    /// "Send me whatever you're holding for me." It is also the first frame on every
    /// stream: QUIC only tells the accepting side that a stream exists once data is
    /// written to it, so without this the other side's `accept_bi` could wait forever.
    SyncRequest,
}

/// A message we typed that the peer has not acknowledged yet.
#[derive(Clone, Debug)]
struct PendingMessage {
    id: MessageId,
    body: String,
}

/// The stream of one live connection, as seen by the loop that drives it.
/// `in_flight` remembers which pending messages were already written to THIS stream,
/// so they aren't sent twice. A new connection starts with an empty set, which is
/// exactly what re-sends unacknowledged messages after a reconnect.
struct Session {
    send: SendStream,
    in_flight: HashSet<MessageId>,
}

/// The one live connection to a peer, kept in `ChatService::sessions`.
#[derive(Debug)]
struct LiveSession {
    /// Lets a finishing session remove only its own entry (it may have been replaced).
    id: u64,
    /// True if we dialed this connection, false if the peer dialed us.
    dialed_by_us: bool,
    /// Kept so run_peer can wait for it to end and so a better connection can replace it.
    connection: Connection,
}

/// What we know about an open chat window.
#[derive(Debug)]
struct ChatWindow {
    id: u64,
    /// Lines sent here appear in the window.
    display: mpsc::Sender<String>,
    /// Setting this to true stops the tasks that belong to the window.
    cancel: watch::Sender<bool>,
}

#[derive(Debug)]
pub struct ChatService {
    endpoint: Endpoint,
    pals: Arc<tokio::sync::RwLock<Pals>>,
    address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
    monitor: Monitor,
    /// Open chat windows, by peer.
    windows: Mutex<HashMap<EndpointId, ChatWindow>>,
    /// The outbox: messages we typed that the peer hasn't acknowledged yet.
    pending: AsyncMutex<HashMap<EndpointId, VecDeque<PendingMessage>>>,
    /// Ids of messages we already showed, so re-sent copies are ignored.
    received: AsyncMutex<HashSet<(EndpointId, MessageId)>>,
    /// Per-peer doorbell: rung when a message is queued so the connection's loop sends it right away.
    outbox_wakers: Mutex<HashMap<EndpointId, Arc<Notify>>>,
    /// The single live connection to each peer (if any).
    sessions: Mutex<HashMap<EndpointId, LiveSession>>,
}

impl ChatService {
    pub fn new(
        endpoint: Endpoint,
        pals: Arc<tokio::sync::RwLock<Pals>>,
        address_cache: Arc<tokio::sync::RwLock<PeerAddressCache>>,
        monitor: Monitor,
    ) -> Self {
        Self {
            endpoint,
            pals,
            address_cache,
            monitor,
            windows: Mutex::new(HashMap::new()),
            pending: AsyncMutex::new(HashMap::new()),
            received: AsyncMutex::new(HashSet::new()),
            outbox_wakers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// The handler to register on the Router for incoming chat connections.
    pub fn protocol(self: &Arc<Self>) -> ChatProtocol {
        ChatProtocol {
            service: self.clone(),
        }
    }

    // ---------------------------------------------------------------------
    // Chat windows
    // ---------------------------------------------------------------------

    /// Opens a chat window for a trusted Pal (used by the `message` command, and
    /// automatically when a message arrives and no window is open).
    pub async fn open_chat(self: &Arc<Self>, remote: EndpointId) -> Result<()> {
        if remote == self.endpoint.id() {
            bail!("cannot open a chat with this endpoint");
        }
        if !self.pals.read().await.contains(&remote) {
            bail!("endpoint is not an authorized Pal");
        }

        let name = self.pal_name(remote).await;
        self.open_chat_window(remote, &name)
    }

    /// Starts the window and the three tasks that belong to it.
    fn open_chat_window(self: &Arc<Self>, remote: EndpointId, name: &str) -> Result<()> {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if windows.contains_key(&remote) {
            return Ok(());
        }

        let (child, display, user_messages) = open_chat_console(remote)?;
        let id = NEXT_CHAT_ID.fetch_add(1, Ordering::Relaxed);
        let (cancel, cancel_rx) = watch::channel(false);
        windows.insert(
            remote,
            ChatWindow {
                id,
                display: display.clone(),
                cancel: cancel.clone(),
            },
        );
        drop(windows);

        // Task 1: lines typed in the window -> outbox.
        let service = self.clone();
        let user_cancel = cancel_rx.clone();
        tokio::spawn(async move {
            service
                .handle_user_messages(remote, id, user_messages, user_cancel)
                .await;
        });

        // Task 2: while the window is open, make sure we have a connection to the peer.
        let service = self.clone();
        tokio::spawn(async move {
            service.run_peer(remote, cancel_rx).await;
        });

        // Task 3: notice when the window process exits (user closed it).
        let service = self.clone();
        tokio::task::spawn_blocking(move || {
            watch_chat_process(child);
            service.close_chat(remote, id);
        });

        self.display(remote, format!("Chat with {name}. Type /quit to close."));
        Ok(())
    }

    /// Stops every window's tasks (called when the app shuts down).
    pub fn shutdown(&self) {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, window) in windows.drain() {
            let _ = window.cancel.send(true);
        }
    }

    /// Forgets a window and stops its tasks. Existing connections are NOT touched.
    /// `id` makes sure we only close the window we meant, not a newer one for the same peer.
    fn close_chat(&self, remote: EndpointId, id: u64) {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if windows.get(&remote).is_some_and(|window| window.id == id) {
            if let Some(window) = windows.remove(&remote) {
                let _ = window.cancel.send(true);
            }
        }
    }

    /// Prints a line in the peer's chat window. Returns false if there is no open window.
    fn display(&self, remote: EndpointId, message: String) -> bool {
        let windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        windows
            .get(&remote)
            .is_some_and(|window| window.display.try_send(message).is_ok())
    }

    fn is_chat_open(&self, remote: EndpointId) -> bool {
        self.windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&remote)
    }

    /// The name shown in the chat window: the Pal's display name (endpoint ids are only
    /// for the CLI). Falls back to a short id if the Pal can't be found.
    async fn pal_name(&self, remote: EndpointId) -> String {
        match self.pals.read().await.get(&remote) {
            Some(pal) => pal.profile.display_name.clone(),
            None => remote.to_string().chars().take(8).collect(),
        }
    }

    // ---------------------------------------------------------------------
    // Outbox: what the user types
    // ---------------------------------------------------------------------

    /// Reads lines typed in the window until it closes.
    async fn handle_user_messages(
        self: Arc<Self>,
        remote: EndpointId,
        session_id: u64,
        mut user_messages: mpsc::Receiver<String>,
        mut cancel: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = cancel.changed() => break,
                message = user_messages.recv() => {
                    let Some(message) = message else { break };
                    if message.trim() == "/quit" {
                        self.close_chat(remote, session_id);
                        break;
                    }
                    if message.trim().is_empty() {
                        continue;
                    }
                    if let Err(error) = self.queue_message(remote, message).await {
                        self.display(remote, format!("Message was not queued: {error:#}"));
                    }
                }
            }
        }
    }

    /// Puts a message in the outbox and wakes the connection's loop to send it.
    async fn queue_message(&self, remote: EndpointId, body: String) -> Result<()> {
        if body.len() > MAX_FRAME_LEN / 2 {
            bail!("message is too long");
        }
        let id = new_message_id();
        self.pending
            .lock()
            .await
            .entry(remote)
            .or_default()
            .push_back(PendingMessage {
                id,
                body: body.clone(),
            });
        // The window already shows what you typed, so message status goes to the monitor only.
        self.monitor.log(format!(
            "chat queued message remote={remote} id={} body={body:?}",
            hex::encode(id)
        ));
        self.outbox_waker(remote).notify_one();
        Ok(())
    }

    /// The doorbell for a peer. `notify_one` remembers a ring that nobody heard yet, so
    /// a message queued while the loop is busy (or before a connection exists) isn't missed.
    fn outbox_waker(&self, remote: EndpointId) -> Arc<Notify> {
        self.outbox_wakers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(remote)
            .or_default()
            .clone()
    }

    // ---------------------------------------------------------------------
    // Connections: one per pair of Pals
    // ---------------------------------------------------------------------

    /// Runs while a chat window is open: keeps a connection to the peer, reconnecting
    /// with backoff. Closing the window stops THIS task but never ends the connection,
    /// which lives in its own task (see `get_or_dial`).
    async fn run_peer(self: Arc<Self>, remote: EndpointId, mut cancel: watch::Receiver<bool>) {
        let mut delay = RECONNECT_MIN;
        // The last connectivity state the window was told (None = nothing yet), so it
        // only gets a new line when the state actually changes.
        let mut told: Option<bool> = None;

        loop {
            if !self.pals.read().await.contains(&remote) {
                self.display(remote, "This Pal is no longer authorized.".to_owned());
                return;
            }

            let attempt = tokio::select! {
                _ = cancel.changed() => return,
                result = self.get_or_dial(remote) => result,
            };

            match attempt {
                Ok(connection) => {
                    if told != Some(true) {
                        told = Some(true);
                        self.display(remote, "Connected.".to_owned());
                    }
                    // Sit here until the connection ends (then loop around and reconnect)
                    // or the window closes (then stop; the connection keeps running).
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
                    // The details go to the monitor; the window just says we're offline.
                    self.monitor
                        .log(format!("chat dial failed remote={remote} error={error:#}"));
                    if told != Some(false) {
                        told = Some(false);
                        self.display(remote, "Offline; will keep retrying.".to_owned());
                    }
                }
            }

            if !sleep_unless_cancelled(&mut cancel, delay).await {
                return;
            }
            delay = (delay * 2).min(RECONNECT_MAX);
        }
    }

    /// Returns the live connection to `remote`, or dials a new one if there is none.
    async fn get_or_dial(self: &Arc<Self>, remote: EndpointId) -> Result<Connection> {
        // The peer may already have connected to us (e.g. they sent the first message).
        if let Some(connection) = self.live_connection(remote) {
            return Ok(connection);
        }

        let connection = self.dial(remote).await?;

        // The connection runs in its own task, so it doesn't depend on the chat window.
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

    /// Opens a new connection to `remote` using the addresses we know for them
    /// (saved ones, plus whatever address lookup such as mDNS finds).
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

    /// The connection currently registered for `remote`, if any.
    fn live_connection(&self, remote: EndpointId) -> Option<Connection> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&remote)
            .map(|session| session.connection.clone())
    }

    /// Tries to register `connection` as THE connection for `remote`.
    /// Returns its session id, or None if an existing connection should be kept instead.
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
            // The newcomer wins; close the old connection so its session ends.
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

    /// Removes a finished session, unless it was already replaced by a newer one.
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

    /// Drives one connection from start to finish. Used both for connections we dialed
    /// and for ones the peer dialed (`dialed_by_us` tells them apart).
    async fn run_connection(
        self: &Arc<Self>,
        remote: EndpointId,
        connection: Connection,
        dialed_by_us: bool,
    ) -> Result<()> {
        // Only one connection per peer may run. If we lose the tie-break, drop this one.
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
        // Make sure the connection is really closed so anyone waiting on `closed()` wakes up.
        connection.close(0u32.into(), b"chat session ended");
        result
    }

    /// Opens (dialer) or accepts (listener) the connection's single stream, then runs it.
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

        // A dedicated reader task owns the receive half and forwards whole frames over a
        // channel. Reading directly inside `select!` would be unsafe: `select!` can drop a
        // half-finished read, and the bytes already consumed would be lost.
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

    /// The heart of the chat: reacts to "new message queued" and "frame received".
    /// Returns (with an error) when the connection fails.
    async fn session_loop(
        self: &Arc<Self>,
        remote: EndpointId,
        mut session: Session,
        mut frames: mpsc::Receiver<Result<Frame>>,
    ) -> Result<()> {
        let outbox_waker = self.outbox_waker(remote);

        // Say hello (also makes the stream visible to the peer, see `Frame::SyncRequest`)
        // and send everything the peer hasn't acknowledged yet.
        send_frame(&mut session.send, &Frame::SyncRequest).await?;
        self.send_pending(remote, &mut session).await?;

        loop {
            tokio::select! {
                // A message was queued: send it now.
                _ = outbox_waker.notified() => self.send_pending(remote, &mut session).await?,
                // The peer sent us something.
                frame = frames.recv() => {
                    let frame = frame.ok_or_else(|| anyhow!("chat reader stopped"))??;
                    self.handle_frame(remote, frame, &mut session).await?;
                }
            }
        }
    }

    /// Writes every outbox message that this stream hasn't sent yet.
    /// Messages stay in the outbox until the peer's `Ack` arrives.
    async fn send_pending(&self, remote: EndpointId, session: &mut Session) -> Result<()> {
        // Copy the unsent messages out first so the outbox lock isn't held while writing.
        let unsent: Vec<PendingMessage> = self
            .pending
            .lock()
            .await
            .get(&remote)
            .map(|queue| {
                queue
                    .iter()
                    .filter(|message| !session.in_flight.contains(&message.id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        for message in unsent {
            send_frame(
                &mut session.send,
                &Frame::Message {
                    id: message.id,
                    body: message.body,
                },
            )
            .await?;
            session.in_flight.insert(message.id);
            self.monitor.log(format!(
                "chat sent message remote={remote} id={}",
                hex::encode(message.id)
            ));
        }
        Ok(())
    }

    /// Reacts to one frame from the peer.
    async fn handle_frame(
        self: &Arc<Self>,
        remote: EndpointId,
        frame: Frame,
        session: &mut Session,
    ) -> Result<()> {
        match frame {
            Frame::Message { id, body } => {
                // Make sure there is a window to show it in (opens one if needed).
                if !self.is_chat_open(remote)
                    && let Err(error) = self.open_chat(remote).await
                {
                    self.monitor.log(format!(
                        "could not open incoming chat remote={remote} error={error:#}"
                    ));
                }
                // Re-sent copies of a message we already showed are acknowledged but not shown again.
                let first_time = !self.received.lock().await.contains(&(remote, id));
                if first_time {
                    let name = self.pal_name(remote).await;
                    if !self.display(remote, format!("{name}: {body}")) {
                        // Nowhere to show it yet. Don't ack, so the sender keeps it in
                        // its outbox and offers it again on the next connection.
                        return Ok(());
                    }
                    self.received.lock().await.insert((remote, id));
                    send_frame(&mut session.send, &Frame::Receipt { id }).await?;
                }
                send_frame(&mut session.send, &Frame::Ack { id }).await?;
            }
            Frame::Ack { id } => {
                // The peer has it: remove it from the outbox.
                session.in_flight.remove(&id);
                if let Some(messages) = self.pending.lock().await.get_mut(&remote) {
                    let old_len = messages.len();
                    messages.retain(|message| message.id != id);
                    if messages.len() != old_len {
                        self.monitor.log(format!(
                            "chat delivered message remote={remote} id={}",
                            hex::encode(id)
                        ));
                    }
                }
            }
            Frame::Receipt { id } => {
                self.monitor.log(format!(
                    "chat receipt remote={remote} message={}",
                    hex::encode(id)
                ));
            }
            // The peer asks for what we're holding for them.
            Frame::SyncRequest => self.send_pending(remote, session).await?,
        }
        Ok(())
    }
}

/// When two connections exist for the same pair of Pals, decides whether to keep the
/// existing one (true) or replace it with the new one (false).
///
/// The classic case is both Pals dialing each other at the same moment. Each side then
/// sees two connections, and both sides must keep the SAME one without talking to each
/// other. So we use a rule both can compute: keep the connection dialed by the Pal with
/// the smaller id. If both connections went the same direction (for example the peer
/// restarted and dialed again before we noticed the old one died), the newer one wins.
fn keep_existing(we_are_lower: bool, existing_dialed_by_us: bool, new_dialed_by_us: bool) -> bool {
    let collision = existing_dialed_by_us != new_dialed_by_us;
    let existing_dialed_by_lower = existing_dialed_by_us == we_are_lower;
    collision && existing_dialed_by_lower
}

/// Accepts incoming chat connections (registered on the Router for our ALPN).
#[derive(Debug)]
pub struct ChatProtocol {
    service: Arc<ChatService>,
}

impl ProtocolHandler for ChatProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // The authorization hook already refused anyone who isn't a Pal, so `remote` is trusted.
        let remote = connection.remote_id();
        if connection.alpn() != ALPN {
            self.service
                .monitor
                .log(format!("chat unsupported ALPN remote={remote}"));
            return Ok(());
        }

        // This must keep running for as long as the connection is in use: when `accept`
        // returns, `connection` is dropped and the peer is disconnected.
        if let Err(error) = self.service.run_connection(remote, connection, false).await {
            self.service.monitor.log(format!(
                "chat connection ended remote={remote} error={error:#}"
            ));
        }
        Ok(())
    }
}

/// Sleeps for `delay`. Returns false if the chat was cancelled in the meantime.
async fn sleep_unless_cancelled(cancel: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        _ = cancel.changed() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

/// Reads frames until the stream fails, forwarding each one (and the final error) to `frames`.
async fn read_frames(mut receive: RecvStream, frames: mpsc::Sender<Result<Frame>>) {
    loop {
        let frame = read_frame(&mut receive).await;
        let failed = frame.is_err();
        if frames.send(frame).await.is_err() || failed {
            return;
        }
    }
}

/// Writes one frame: a 4-byte big-endian length, then the postcard-encoded bytes.
async fn send_frame(send: &mut iroh::endpoint::SendStream, frame: &Frame) -> Result<()> {
    let bytes = encode_frame(frame)?;
    let length = u32::try_from(bytes.len()).context("chat frame length overflow")?;
    send.write_all(&length.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

/// Serializes a frame and enforces the size limit.
fn encode_frame(frame: &Frame) -> Result<Vec<u8>> {
    let bytes = postcard::to_allocvec(frame).context("failed to serialize chat frame")?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("chat frame is empty or too large");
    }
    Ok(bytes)
}

/// Reads one whole frame (length, then payload). Not cancel-safe: only call it from
/// `read_frames`, never inside `select!`.
async fn read_frame(receive: &mut iroh::endpoint::RecvStream) -> Result<Frame> {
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

/// Parses a frame, rejecting empty or oversized input.
fn decode_frame(bytes: &[u8]) -> Result<Frame> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("chat frame length is invalid");
    }
    postcard::from_bytes(bytes).context("failed to deserialize chat frame")
}

/// A random UUIDv4-style id (the version and variant bits are set so it is a valid UUID).
fn new_message_id() -> MessageId {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

/// Windows: opens the chat window as a second console running this same exe with `--chat`.
/// Returns the child process, a channel for lines to SHOW in the window (we write them to
/// its stdin), and a channel for lines the user TYPED in it (we read them from its stdout).
#[cfg(windows)]
fn open_chat_console(
    remote: EndpointId,
) -> Result<(
    std::process::Child,
    mpsc::Sender<String>,
    mpsc::Receiver<String>,
)> {
    use std::{os::windows::process::CommandExt, process::Stdio};

    const CREATE_NEW_CONSOLE: u32 = 0x00000010;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("--chat")
        .arg(remote.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .context("failed to open chat console")?;
    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("chat console input pipe was not created"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("chat console output pipe was not created"))?;
    let (display_tx, mut display_rx) = mpsc::channel::<String>(256);
    let (user_tx, user_rx) = mpsc::channel::<String>(64);

    tokio::task::spawn_blocking(move || {
        let mut stdin = child_stdin;
        while let Some(message) = display_rx.blocking_recv() {
            if writeln!(stdin, "{message}").is_err() {
                break;
            }
        }
    });
    tokio::task::spawn_blocking(move || {
        for line in BufReader::new(child_stdout).lines() {
            match line {
                Ok(line) => {
                    if user_tx.blocking_send(line).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    });

    Ok((child, display_tx, user_rx))
}

#[cfg(not(windows))]
fn open_chat_console(
    _remote: EndpointId,
) -> Result<(
    std::process::Child,
    mpsc::Sender<String>,
    mpsc::Receiver<String>,
)> {
    bail!("opening a separate chat console is currently supported only on Windows")
}

/// Windows: blocks until the chat window's process exits. Runs on a blocking thread.
#[cfg(windows)]
fn watch_chat_process(mut child: std::process::Child) {
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[cfg(not(windows))]
fn watch_chat_process(_child: std::process::Child) {}

/// Runs inside the chat window process (`--chat <id>`): prints the lines the main process
/// sends and forwards the lines typed here back to it. The window never touches the network.
pub async fn run_chat_console(endpoint_id: &str) -> Result<()> {
    // Only validates the argument. The main process sends everything to display,
    // including the Pal's name, so the window never shows endpoint ids.
    let _remote: EndpointId = endpoint_id
        .parse()
        .map_err(|error| anyhow!("invalid chat endpoint ID: {error}"))?;

    #[cfg(windows)]
    {
        use std::fs::OpenOptions;

        let mut console_out = OpenOptions::new()
            .write(true)
            .open("CONOUT$")
            .context("failed to open chat console output")?;

        let (input_tx, mut input_rx) = mpsc::channel::<String>(64);
        tokio::task::spawn_blocking(move || {
            let console_in = match OpenOptions::new().read(true).open("CONIN$") {
                Ok(console_in) => console_in,
                Err(_) => return,
            };
            let mut reader = BufReader::new(console_in);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = line.trim_end_matches(['\r', '\n']).to_owned();
                        if input_tx.blocking_send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let mut parent_messages = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        let mut parent_output = tokio::io::stdout();
        loop {
            tokio::select! {
                line = input_rx.recv() => {
                    let Some(line) = line else { break };
                    if line.trim() == "/quit" {
                        break;
                    }
                    parent_output.write_all(line.as_bytes()).await?;
                    parent_output.write_all(b"\n").await?;
                    parent_output.flush().await?;
                }
                line = parent_messages.next_line() => {
                    match line? {
                        Some(line) => {
                            writeln!(console_out, "{line}")?;
                            console_out.flush()?;
                        }
                        None => break,
                    }
                }
            }
        }
        return Ok(());
    }

    #[cfg(not(windows))]
    {
        bail!("chat consoles are currently supported only on Windows")
    }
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
        // Alice (smaller id) and Bob dial each other at the same time:
        // connection X is dialed by Alice, connection Y by Bob. Whatever order each
        // side sees them in, both must end up keeping X.

        // Alice's view (we_are_lower = true): X is dialed by us, Y is not.
        assert!(keep_existing(true, true, false)); // had X, Y arrives: keep X
        assert!(!keep_existing(true, false, true)); // had Y, X arrives: switch to X

        // Bob's view (we_are_lower = false): Y is dialed by us, X is not.
        assert!(keep_existing(false, false, true)); // had X, Y arrives: keep X
        assert!(!keep_existing(false, true, false)); // had Y, X arrives: switch to X
    }

    #[test]
    fn a_newer_connection_in_the_same_direction_replaces_the_old_one() {
        // e.g. the peer restarted and dialed again before we noticed the old one died.
        assert!(!keep_existing(true, false, false));
        assert!(!keep_existing(false, true, true));
    }

    #[test]
    fn frame_decoder_rejects_empty_or_oversized_payloads() {
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&vec![0; MAX_FRAME_LEN + 1]).is_err());
    }
}
