use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, Signature,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex, Notify, broadcast, watch},
    time::timeout,
};

use crate::{
    monitor::Monitor,
    pal_id::PalId,
    pals::{PalDirectory, PalProfile},
    protocol_guard::{ProtocolGuard, ProtocolGuardControl},
    storage::{
        DecisionResult, InsertRequestResult, MEETING_REQUEST_TTL_SECS, MeetingStore,
        OutgoingInvite, StoredRequest, StoredTicket,
    },
    task_supervisor::TaskSupervisor,
    wire,
};

pub const MEETING_ALPN: &[u8] = b"pal2pal/meeting/4";

const ENDPOINT_ID_TICKET_LEN: usize = 43;
const TICKET_SECRET_LEN: usize = 4;
const MAX_TICKET_LEN: usize = ENDPOINT_ID_TICKET_LEN + TICKET_SECRET_LEN + 13;
const MAX_PENDING_INVITES: usize = 64;
const ENDPOINT_ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const OUTGOING_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SUBMIT_WAIT: Duration = Duration::from_secs(9);
const SUBMIT_READ_TIMEOUT: Duration = Duration::from_secs(24);
const IDENTITY_SIGNATURE_DOMAIN: &[u8] = b"pal2pal/meeting/pal-identity-v1";
const AUTH_FAILURE_LIMIT: u32 = 60;
const AUTH_FAILURE_LOCKOUT: Duration = Duration::from_secs(60);
const OUTGOING_TTL: u64 = 25 * 60 * 60;
const MEETING_HANDLER_TIMEOUT: Duration = Duration::from_secs(60);
const MEETING_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);
const RECONCILE_RETRY_DELAY: Duration = Duration::from_secs(1);
const CLOSE_CODE_FORBIDDEN: u32 = 403;
const CLOSE_CODE_NORMAL: u32 = 0;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteTicket {
    pub endpoint_id: EndpointId,
    pub secret: String,
    pub expires_at: u64,
}

impl InviteTicket {
    pub fn encode(&self) -> Result<String> {
        if self.secret.len() != TICKET_SECRET_LEN
            || !self.secret.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            bail!("invalid meeting ticket secret");
        }
        let expiry_minute = self.expires_at / 60;
        if self.expires_at % 60 != 0 {
            bail!("meeting ticket expiration must be minute-aligned");
        }
        let mut encoded = URL_SAFE_NO_PAD.encode(self.endpoint_id.as_bytes());
        encoded.push_str(&self.secret);
        encoded.push_str(&encode_base36(expiry_minute));
        if encoded.len() > MAX_TICKET_LEN {
            bail!("meeting ticket is too long");
        }
        Ok(encoded)
    }

    pub fn decode(encoded: &str) -> Result<Self> {
        let encoded = encoded.trim();
        if encoded.len() <= ENDPOINT_ID_TICKET_LEN + TICKET_SECRET_LEN
            || encoded.len() > MAX_TICKET_LEN
            || !encoded.is_ascii()
        {
            bail!("invalid meeting ticket encoding");
        }
        let endpoint_text = &encoded[..ENDPOINT_ID_TICKET_LEN];
        let secret_text =
            &encoded[ENDPOINT_ID_TICKET_LEN..ENDPOINT_ID_TICKET_LEN + TICKET_SECRET_LEN];
        if !secret_text.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            bail!("invalid meeting ticket secret");
        }
        let expiry_text = &encoded[ENDPOINT_ID_TICKET_LEN + TICKET_SECRET_LEN..];
        let endpoint_bytes = URL_SAFE_NO_PAD.decode(endpoint_text)?;
        let endpoint_bytes: [u8; 32] = endpoint_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid meeting ticket endpoint ID"))?;
        let expiry_minute = decode_base36(expiry_text)?;
        let expires_at = expiry_minute
            .checked_mul(60)
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))?;
        Ok(Self {
            endpoint_id: EndpointId::from_bytes(&endpoint_bytes)?,
            secret: secret_text.to_owned(),
            expires_at,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketSummary {
    pub ticket_id: String,
    pub label: String,
    pub ticket: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub expired: bool,
    pub uses_total: u64,
    pub uses_consumed: u64,
    pub closed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenInvite {
    pub handle: String,
    pub profile: PalProfile,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRequestSummary {
    pub request_id: String,
    pub ticket_id: String,
    pub ticket_label: String,
    pub invitee_profile: PalProfile,
    pub created_at: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum MeetingEvent {
    NewRequest {
        request_id: String,
        ticket_id: String,
        ticket_label: String,
        invitee_profile: PalProfile,
    },
    InviteOutcome {
        request_id: String,
        outcome: String,
    },
    RequestExpired {
        request_id: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
enum Request {
    Open {
        secret: [u8; 4],
        request_id: [u8; 16],
    },
    Submit {
        secret: [u8; 4],
        request_id: [u8; 16],
        identity: SignedPalIdentity,
    },
    Ack {
        secret: [u8; 4],
        request_id: [u8; 16],
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
enum Response {
    Invite { identity: SignedPalIdentity },
    Pending,
    Accepted { identity: SignedPalIdentity },
    Declined,
    Ok,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct SignedPalIdentity {
    pal_id: PalId,
    profile: PalProfile,
    main_addr: EndpointAddr,
    signature: Signature,
}

#[derive(Clone)]
struct PendingInvite {
    ticket: InviteTicket,
    profile: PalProfile,
}

struct MeetingServer {
    endpoint: Endpoint,
    router: Router,
    protocol_guard: ProtocolGuardControl,
}

#[derive(Default)]
struct AuthFailures {
    failures: u32,
    locked_until: Option<Instant>,
}

type OutgoingTasks = HashMap<[u8; 16], (EndpointId, watch::Sender<bool>)>;

struct MeetingInner {
    store: MeetingStore,
    local_secret_key: SecretKey,
    local_pal_id: PalId,
    main_endpoint: Endpoint,
    local_profile: PalProfile,
    pal_directory: PalDirectory,
    monitor: Monitor,
    task_supervisor: Arc<TaskSupervisor>,
    shutdown: watch::Sender<bool>,
    server: Mutex<Option<MeetingServer>>,
    lifecycle_lock: Mutex<()>,
    outgoing_lifecycle_lock: Mutex<()>,
    reconcile_requested: Notify,
    inactive_tickets: StdMutex<HashMap<[u8; 16], TicketSummary>>,
    invites: Mutex<HashMap<[u8; 16], PendingInvite>>,
    request_changed: Notify,
    decision_lock: Mutex<()>,
    auth_failures: Mutex<AuthFailures>,
    outgoing_tasks: Mutex<OutgoingTasks>,
    events: broadcast::Sender<MeetingEvent>,
}

pub struct MeetingService {
    inner: Arc<MeetingInner>,
}

pub(crate) struct MeetingDependencies {
    pub(crate) store: MeetingStore,
    pub(crate) local_secret_key: SecretKey,
    pub(crate) local_pal_id: PalId,
    pub(crate) main_endpoint: Endpoint,
    pub(crate) local_profile: PalProfile,
    pub(crate) pal_directory: PalDirectory,
    pub(crate) monitor: Monitor,
    pub(crate) task_supervisor: Arc<TaskSupervisor>,
}

impl MeetingService {
    pub(crate) async fn start(dependencies: MeetingDependencies) -> Result<Self> {
        let MeetingDependencies {
            store,
            local_secret_key,
            local_pal_id,
            main_endpoint,
            local_profile,
            pal_directory,
            monitor,
            task_supervisor,
        } = dependencies;
        if local_secret_key.public() != main_endpoint.id() {
            bail!("meeting identity does not match the main endpoint");
        }
        let (events, _) = broadcast::channel(128);
        let (shutdown, _) = watch::channel(false);
        let inner = Arc::new(MeetingInner {
            store,
            local_secret_key,
            local_pal_id,
            main_endpoint,
            local_profile,
            pal_directory,
            monitor,
            task_supervisor,
            shutdown,
            server: Mutex::new(None),
            lifecycle_lock: Mutex::new(()),
            outgoing_lifecycle_lock: Mutex::new(()),
            reconcile_requested: Notify::new(),
            inactive_tickets: StdMutex::new(HashMap::new()),
            invites: Mutex::new(HashMap::new()),
            request_changed: Notify::new(),
            decision_lock: Mutex::new(()),
            auth_failures: Mutex::new(AuthFailures::default()),
            outgoing_tasks: Mutex::new(HashMap::new()),
            events,
        });

        if let Err(error) = reconcile(&inner).await {
            if let Err(cleanup_error) = shutdown_server(&inner).await {
                inner
                    .monitor
                    .log(format!("meeting startup cleanup failed: {cleanup_error:#}"));
            }
            return Err(error);
        }
        if let Err(error) = resume_outgoing(&inner).await {
            if let Err(cleanup_error) = shutdown_server(&inner).await {
                inner
                    .monitor
                    .log(format!("meeting startup cleanup failed: {cleanup_error:#}"));
            }
            return Err(error);
        }

        let maintenance_inner = inner.clone();
        let mut shutdown = inner.shutdown.subscribe();
        if !inner.task_supervisor.spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(MEETING_MAINTENANCE_INTERVAL) => {}
                    _ = maintenance_inner.reconcile_requested.notified() => {}
                }
                if let Err(error) = reconcile(&maintenance_inner).await {
                    maintenance_inner.monitor.log(format!(
                        "meeting lifecycle reconciliation failed: {error:#}"
                    ));
                }
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(RECONCILE_RETRY_DELAY) => {}
                }
            }
        }) {
            if let Err(error) = shutdown_server(&inner).await {
                inner
                    .monitor
                    .log(format!("meeting startup cleanup failed: {error:#}"));
            }
            bail!("task supervisor stopped during meeting startup");
        }

        Ok(Self { inner })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MeetingEvent> {
        self.inner.events.subscribe()
    }

    pub async fn create_ticket(&self, label: String, uses: u64, ttl: u64) -> Result<TicketSummary> {
        let label = label.trim().to_owned();
        if label.is_empty() {
            bail!("ticket label cannot be empty");
        }
        if uses == 0 || ttl == 0 {
            bail!("ticket uses and lifetime must be greater than zero");
        }
        let created_at = unix_now()?;
        let expiry_seconds = created_at
            .checked_add(ttl)
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))?;
        let expires_at = expiry_seconds
            .checked_add(59)
            .map(|seconds| seconds / 60)
            .and_then(|minute| minute.checked_mul(60))
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))?;

        let _lifecycle_lock = self.inner.lifecycle_lock.lock().await;
        let endpoint_addr = ensure_server(&self.inner, true)
            .await?
            .ok_or_else(|| anyhow!("meeting endpoint did not reach a relay within 10 seconds"))?;
        if *self.inner.shutdown.borrow() {
            bail!("meeting service is shutting down");
        }
        let mut ticket_id = [0; 16];
        rand::rng().fill_bytes(&mut ticket_id);
        let mut secret = None;
        for _ in 0..32 {
            let candidate = generate_secret();
            if !self.inner.store.meeting_secret_exists(candidate).await? {
                secret = Some(candidate);
                break;
            }
        }
        let secret =
            secret.ok_or_else(|| anyhow!("could not generate a unique meeting ticket secret"))?;
        let stored_ticket = StoredTicket {
            ticket_id,
            secret,
            label,
            created_at,
            expires_at,
            uses_total: uses,
            uses_consumed: 0,
            closed: false,
        };
        let summary = summarize_ticket(stored_ticket.clone(), Some(endpoint_addr.id), created_at)?;
        self.inner.store.create_ticket(stored_ticket).await?;
        reconcile_locked(&self.inner).await?;
        Ok(summary)
    }

    pub async fn list_tickets(&self) -> Result<Vec<TicketSummary>> {
        let tickets = self.inner.store.list_tickets().await?;
        let endpoint_id = self
            .inner
            .store
            .meeting_key()
            .await?
            .map(|key| SecretKey::from_bytes(&key).public());
        let now = unix_now()?;
        let mut summaries = tickets
            .into_iter()
            .filter(|ticket| ticket.is_openable(now))
            .map(|ticket| summarize_ticket(ticket, endpoint_id, now))
            .collect::<Result<Vec<_>>>()?;
        summaries.extend(
            self.inner
                .inactive_tickets
                .lock()
                .map_err(|_| anyhow!("inactive ticket cache mutex poisoned"))?
                .values()
                .cloned(),
        );
        summaries.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| left.ticket_id.cmp(&right.ticket_id))
        });
        Ok(summaries)
    }

    pub async fn cancel_ticket(&self, ticket_id: &str) -> Result<()> {
        let id = parse_id(ticket_id)?;
        let decision_lock = self.inner.decision_lock.lock().await;
        self.inner.store.cancel_ticket(id, unix_now()?).await?;
        self.inner.request_changed.notify_waiters();
        drop(decision_lock);
        reconcile(&self.inner).await
    }

    pub async fn pending_requests(&self) -> Result<Vec<PendingRequestSummary>> {
        Ok(self
            .inner
            .store
            .pending_requests()
            .await?
            .into_iter()
            .map(request_summary)
            .collect())
    }

    pub async fn accept(&self, request_id: &str) -> Result<Option<PalId>> {
        let id = parse_id(request_id)?;
        let outcome = {
            let _decision_lock = self.inner.decision_lock.lock().await;
            accept_locked(&self.inner, id).await
        };
        let reconcile_result = reconcile(&self.inner).await;
        let accepted_pal = match outcome? {
            AcceptOutcome::Accepted {
                pal_id,
                profile,
                addr,
            } => {
                self.inner
                    .pal_directory
                    .add_pal(pal_id, profile, addr)
                    .await?;
                Some(pal_id)
            }
            AcceptOutcome::AlreadyAccepted => None,
            AcceptOutcome::Expired => {
                reconcile_result?;
                bail!("meeting request has expired");
            }
            AcceptOutcome::TicketUnavailable => {
                reconcile_result?;
                bail!("meeting ticket has no uses remaining");
            }
        };
        reconcile_result.map(|()| accepted_pal)
    }

    pub async fn decline(&self, request_id: &str) -> Result<()> {
        let id = parse_id(request_id)?;
        let decision_lock = self.inner.decision_lock.lock().await;
        self.inner
            .store
            .decide_request(id, false, unix_now()?)
            .await?;
        self.inner.request_changed.notify_waiters();
        drop(decision_lock);
        reconcile(&self.inner).await
    }

    pub async fn open_invite(&self, encoded_ticket: &str) -> Result<OpenInvite> {
        let ticket = InviteTicket::decode(encoded_ticket)?;
        if ticket.expires_at <= unix_now()? {
            bail!("meeting invite has expired");
        }
        if *self.inner.shutdown.borrow() {
            bail!("meeting service is shutting down");
        }
        let mut shutdown = self.inner.shutdown.subscribe();
        let secret: [u8; 4] = ticket.secret.as_bytes().try_into()?;
        let endpoint = tokio::select! {
            _ = shutdown.changed() => bail!("meeting service is shutting down"),
            result = create_dialer_endpoint(self.inner.shutdown.subscribe(), None) => result?,
        };
        let mut request_id = [0; 16];
        rand::rng().fill_bytes(&mut request_id);
        let result = tokio::select! {
            _ = shutdown.changed() => Err(anyhow!("meeting service is shutting down")),
            result = async {
                let connection = tokio::time::timeout(
                    OUTGOING_CONNECT_TIMEOUT,
                    endpoint.connect(EndpointAddr::new(ticket.endpoint_id), MEETING_ALPN),
                )
                .await
                .map_err(|_| anyhow!("timed out connecting to the meeting endpoint"))?
                .context("failed to connect to the meeting endpoint")?;
                let (mut send, mut receive) = connection.open_bi().await?;
                send_frame(
                    &mut send,
                    &Request::Open {
                        secret,
                        request_id,
                    },
                )
                .await?;
                send.finish()?;
                let response = receive_frame(&mut receive).await?;
                match response {
                    Response::Invite { identity } => {
                        verify_identity(&identity, secret, request_id)?;
                        Ok(identity.profile)
                    }
                    Response::Rejected => bail!("meeting invite was rejected"),
                    _ => bail!("unexpected response to meeting invite"),
                }
            } => result,
        };
        let _ = timeout(SERVER_SHUTDOWN_TIMEOUT, endpoint.close()).await;
        let profile = result?;
        let now = unix_now()?;
        let mut invites = self.inner.invites.lock().await;
        invites.retain(|_, invite| invite.ticket.expires_at > now);
        if invites.len() >= MAX_PENDING_INVITES {
            bail!("too many meeting invites are open");
        }
        let mut handle = [0; 16];
        loop {
            rand::rng().fill_bytes(&mut handle);
            if !invites.contains_key(&handle) {
                break;
            }
        }
        invites.insert(
            handle,
            PendingInvite {
                ticket,
                profile: profile.clone(),
            },
        );
        Ok(OpenInvite {
            handle: hex::encode(handle),
            profile,
        })
    }

    pub async fn accept_invite(&self, handle: &str) -> Result<String> {
        if *self.inner.shutdown.borrow() {
            bail!("meeting service is shutting down");
        }
        let invite_id = parse_id(handle)?;
        let mut invites = self.inner.invites.lock().await;
        let invite = invites
            .get(&invite_id)
            .cloned()
            .ok_or_else(|| anyhow!("meeting invite is no longer open"))?;
        let created_at = unix_now()?;
        let give_up_at = created_at
            .checked_add(OUTGOING_TTL)
            .ok_or_else(|| anyhow!("outgoing invite expiration overflow"))?;
        let mut request_id = [0; 16];
        rand::rng().fill_bytes(&mut request_id);
        let row = OutgoingInvite {
            request_id,
            ticket: invite.ticket.encode()?,
            issuer_profile: invite.profile,
            created_at,
            give_up_at,
        };
        self.inner.store.save_outgoing_invite(row.clone()).await?;
        invites.remove(&invite_id);
        drop(invites);
        spawn_outgoing(&self.inner, row).await?;
        Ok(hex::encode(request_id))
    }

    pub async fn decline_invite(&self, handle: &str) -> Result<()> {
        let invite_id = parse_id(handle)?;
        self.inner
            .invites
            .lock()
            .await
            .remove(&invite_id)
            .ok_or_else(|| anyhow!("meeting invite is no longer open"))?;
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.inner.shutdown.send_replace(true);
        shutdown_server(&self.inner).await
    }

    pub async fn remove_peer(&self, remote: EndpointId) -> Result<()> {
        let _outgoing_lifecycle_lock = self.inner.outgoing_lifecycle_lock.lock().await;
        if let Some(server) = self.inner.server.lock().await.as_ref() {
            server.protocol_guard.close_peer(remote);
        }
        let mut tasks = self.inner.outgoing_tasks.lock().await;
        let active = tasks
            .iter()
            .filter(|(_, (endpoint_id, _))| *endpoint_id == remote)
            .map(|(request_id, _)| *request_id)
            .collect::<Vec<_>>();
        for request_id in active {
            if let Some((_, cancel)) = tasks.remove(&request_id) {
                cancel.send_replace(true);
            }
        }
        drop(tasks);
        let outgoing = self.inner.store.outgoing_invites().await?;
        let canceled = outgoing
            .into_iter()
            .filter(|invite| {
                InviteTicket::decode(&invite.ticket)
                    .is_ok_and(|ticket| ticket.endpoint_id == remote)
            })
            .map(|invite| invite.request_id)
            .collect::<Vec<_>>();
        for request_id in canceled {
            self.inner.store.delete_outgoing_invite(request_id).await?;
        }
        Ok(())
    }
}

enum AcceptOutcome {
    Accepted {
        pal_id: PalId,
        profile: PalProfile,
        addr: EndpointAddr,
    },
    AlreadyAccepted,
    Expired,
    TicketUnavailable,
}

async fn accept_locked(inner: &Arc<MeetingInner>, request_id: [u8; 16]) -> Result<AcceptOutcome> {
    let request = inner
        .store
        .get_request(request_id)
        .await?
        .ok_or_else(|| anyhow!("meeting request does not exist"))?;
    if request.state == "accepted" {
        return Ok(AcceptOutcome::AlreadyAccepted);
    }
    if request.state != "pending" {
        bail!("meeting request is no longer pending");
    }
    let now = unix_now()?;
    if now.saturating_sub(request.created_at) >= MEETING_REQUEST_TTL_SECS {
        emit_expired_requests(inner, now).await?;
        inner.request_changed.notify_waiters();
        return Ok(AcceptOutcome::Expired);
    }
    let ticket = inner
        .store
        .get_ticket(request.ticket_id)
        .await?
        .ok_or_else(|| anyhow!("meeting ticket does not exist"))?;
    if !ticket.is_openable(now) {
        inner.store.decide_request(request_id, false, now).await?;
        inner.request_changed.notify_waiters();
        return Ok(AcceptOutcome::TicketUnavailable);
    }
    match inner.store.decide_request(request_id, true, now).await? {
        DecisionResult::Decided | DecisionResult::AlreadyDecided => {
            inner.request_changed.notify_waiters();
            Ok(AcceptOutcome::Accepted {
                pal_id: request.invitee_pal_id,
                profile: request.invitee_profile,
                addr: request.invitee_main_addr,
            })
        }
        DecisionResult::Unavailable => {
            inner.request_changed.notify_waiters();
            Ok(AcceptOutcome::TicketUnavailable)
        }
    }
}

#[derive(Clone)]
struct MeetingProtocol {
    inner: Arc<MeetingInner>,
}

impl std::fmt::Debug for MeetingProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeetingProtocol")
            .finish_non_exhaustive()
    }
}

impl ProtocolHandler for MeetingProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let result = tokio::time::timeout(
            MEETING_HANDLER_TIMEOUT,
            handle_connection(&self.inner, &connection),
        )
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                self.inner
                    .monitor
                    .log(format!("meeting request failed: {error:#}"));
                connection.close(CLOSE_CODE_FORBIDDEN.into(), b"meeting request failed");
                Ok(())
            }
            Err(_) => {
                connection.close(CLOSE_CODE_NORMAL.into(), b"meeting request timed out");
                Ok(())
            }
        }
    }
}

async fn handle_connection(inner: &Arc<MeetingInner>, connection: &Connection) -> Result<()> {
    let (mut send, mut receive) = connection.accept_bi().await?;
    let request = receive_frame(&mut receive).await?;
    let response = match request {
        Request::Open { secret, request_id } => {
            if let Some(ticket) = authenticated_ticket(inner, secret).await? {
                if !ticket.is_openable(unix_now()?) {
                    Response::Rejected
                } else {
                    Response::Invite {
                        identity: signed_identity(inner, secret, request_id)?,
                    }
                }
            } else {
                Response::Rejected
            }
        }
        Request::Submit {
            secret,
            request_id,
            identity,
        } => submit_request(inner, secret, request_id, identity).await?,
        Request::Ack { secret, request_id } => {
            if let Some(ticket) = authenticated_ticket(inner, secret).await? {
                if inner
                    .store
                    .get_request(request_id)
                    .await?
                    .is_some_and(|request| request.ticket_id == ticket.ticket_id)
                {
                    inner.store.ack_request(request_id).await?;
                    Response::Ok
                } else {
                    Response::Rejected
                }
            } else {
                Response::Rejected
            }
        }
    };
    send_frame(&mut send, &response).await?;
    send.finish()?;
    connection.closed().await;
    Ok(())
}

async fn submit_request(
    inner: &Arc<MeetingInner>,
    secret: [u8; 4],
    request_id: [u8; 16],
    identity: SignedPalIdentity,
) -> Result<Response> {
    if verify_identity(&identity, secret, request_id).is_err() {
        return Ok(Response::Rejected);
    }
    if let Some(existing) = inner.store.get_request(request_id).await? {
        let Some(ticket) = authenticated_ticket(inner, secret).await? else {
            return Ok(Response::Rejected);
        };
        if existing.ticket_id != ticket.ticket_id
            || existing.invitee_pal_id != identity.pal_id
            || existing.invitee_main_addr.id != identity.main_addr.id
        {
            return Ok(Response::Rejected);
        }
        return wait_for_decision(inner, existing, secret).await;
    }

    let Some(ticket) = authenticated_ticket(inner, secret).await? else {
        return Ok(Response::Rejected);
    };
    if !ticket.is_openable(unix_now()?) {
        return Ok(Response::Rejected);
    }
    let ticket_id = ticket.ticket_id;
    let now = unix_now()?;
    match inner
        .store
        .insert_request(
            request_id,
            identity.pal_id,
            identity.profile.clone(),
            identity.main_addr.clone(),
            now,
            secret,
        )
        .await?
    {
        InsertRequestResult::Rejected | InsertRequestResult::Capped => {
            return Ok(Response::Rejected);
        }
        InsertRequestResult::Inserted => {
            let event = MeetingEvent::NewRequest {
                request_id: hex::encode(request_id),
                ticket_id: hex::encode(ticket_id),
                ticket_label: ticket.label,
                invitee_profile: identity.profile,
            };
            let _ = inner.events.send(event);
        }
        InsertRequestResult::Exists => {}
    }
    let request = inner
        .store
        .get_request(request_id)
        .await?
        .ok_or_else(|| anyhow!("meeting request disappeared after insertion"))?;
    wait_for_decision(inner, request, secret).await
}

async fn wait_for_decision(
    inner: &Arc<MeetingInner>,
    request: StoredRequest,
    secret: [u8; 4],
) -> Result<Response> {
    let request_id = request.request_id;
    let deadline = tokio::time::Instant::now() + SUBMIT_WAIT;
    loop {
        let notified = inner.request_changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let latest = inner
            .store
            .get_request(request_id)
            .await?
            .ok_or_else(|| anyhow!("meeting request disappeared"))?;
        if latest.state != "pending" {
            return decision_response(inner, latest, secret);
        }
        if tokio::time::timeout_at(deadline, &mut notified)
            .await
            .is_err()
        {
            return Ok(Response::Pending);
        }
    }
}

fn decision_response(
    inner: &MeetingInner,
    request: StoredRequest,
    secret: [u8; 4],
) -> Result<Response> {
    match request.state.as_str() {
        "accepted" => Ok(Response::Accepted {
            identity: signed_identity(inner, secret, request.request_id)?,
        }),
        "declined" => Ok(Response::Declined),
        _ => Ok(Response::Pending),
    }
}

async fn authenticated_ticket(
    inner: &MeetingInner,
    secret: [u8; 4],
) -> Result<Option<StoredTicket>> {
    let mut failures = inner.auth_failures.lock().await;
    if let Some(locked_until) = failures.locked_until {
        if Instant::now() < locked_until {
            let _ = [0; 4].ct_eq(&secret);
            return Ok(None);
        }
        failures.locked_until = None;
        failures.failures = 0;
    }
    let ticket = inner.store.get_ticket_by_secret(secret).await?;
    if let Some(ticket) = ticket {
        if bool::from(ticket.secret.ct_eq(&secret)) {
            failures.failures = 0;
            return Ok(Some(ticket));
        }
    }
    failures.failures = failures.failures.saturating_add(1);
    if failures.failures >= AUTH_FAILURE_LIMIT {
        failures.locked_until = Some(Instant::now() + AUTH_FAILURE_LOCKOUT);
        inner
            .monitor
            .log("meeting endpoint rate limit engaged after repeated invalid ticket secrets");
    }
    Ok(None)
}

impl StoredTicket {
    fn is_openable(&self, now: u64) -> bool {
        !self.closed && self.expires_at > now && self.uses_consumed < self.uses_total
    }

    fn to_invite(&self, endpoint_id: EndpointId) -> Result<InviteTicket> {
        Ok(InviteTicket {
            endpoint_id,
            secret: String::from_utf8(self.secret.to_vec())?,
            expires_at: self.expires_at,
        })
    }
}

fn summarize_ticket(
    ticket: StoredTicket,
    endpoint_id: Option<EndpointId>,
    now: u64,
) -> Result<TicketSummary> {
    let expired = ticket.expires_at <= now;
    let closed = ticket.closed || ticket.uses_consumed >= ticket.uses_total;
    let encoded_ticket = if !ticket.is_openable(now) {
        None
    } else {
        endpoint_id
            .map(|endpoint_id| ticket.to_invite(endpoint_id)?.encode())
            .transpose()?
    };
    Ok(TicketSummary {
        ticket_id: hex::encode(ticket.ticket_id),
        label: ticket.label,
        ticket: encoded_ticket,
        created_at: ticket.created_at,
        expires_at: ticket.expires_at,
        expired,
        uses_total: ticket.uses_total,
        uses_consumed: ticket.uses_consumed,
        closed,
    })
}

async fn reconcile(inner: &Arc<MeetingInner>) -> Result<()> {
    if *inner.shutdown.borrow() {
        return Ok(());
    }
    let Ok(_lifecycle_lock) = inner.lifecycle_lock.try_lock() else {
        inner.reconcile_requested.notify_one();
        return Ok(());
    };
    reconcile_locked(inner).await
}

async fn reconcile_locked(inner: &Arc<MeetingInner>) -> Result<()> {
    let now = unix_now()?;
    {
        let _decision_lock = inner.decision_lock.lock().await;
        emit_expired_requests(inner, now).await?;
    }
    if inner.store.should_serve(now).await? {
        let _ = ensure_server(inner, false).await?;
    } else {
        shutdown_server(inner).await?;
        inner.store.delete_meeting_key().await?;
    }
    Ok(())
}

async fn emit_expired_requests(inner: &Arc<MeetingInner>, now: u64) -> Result<()> {
    let expired_requests = inner.store.cleanup(now).await?;
    for request_id in &expired_requests {
        let _ = inner.events.send(MeetingEvent::RequestExpired {
            request_id: hex::encode(request_id),
        });
    }
    if !expired_requests.is_empty() {
        inner.request_changed.notify_waiters();
    }
    let inactive_tickets = inner.store.remove_inactive_tickets(now).await?;
    if !inactive_tickets.is_empty() {
        let summaries = inactive_tickets
            .into_iter()
            .map(|ticket| {
                let ticket_id = ticket.ticket_id;
                Ok((ticket_id, summarize_ticket(ticket, None, now)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut cached = inner
            .inactive_tickets
            .lock()
            .map_err(|_| anyhow!("inactive ticket cache mutex poisoned"))?;
        for (ticket_id, summary) in summaries {
            cached.insert(ticket_id, summary);
        }
    }
    Ok(())
}

async fn ensure_server(
    inner: &Arc<MeetingInner>,
    create_key: bool,
) -> Result<Option<EndpointAddr>> {
    if *inner.shutdown.borrow() {
        bail!("meeting service is shutting down");
    }
    {
        let server = inner.server.lock().await;
        if let Some(server) = server.as_ref() {
            return endpoint_relay_addr(&server.endpoint).map(Some);
        }
    }

    let persisted_key = if create_key {
        let mut generated_key = [0; 32];
        rand::rng().fill_bytes(&mut generated_key);
        inner.store.get_or_create_meeting_key(generated_key).await?
    } else {
        inner
            .store
            .meeting_key()
            .await?
            .ok_or_else(|| anyhow!("meeting key is missing while requests need serving"))?
    };
    let Some(endpoint) = bind_relay_endpoint(
        SecretKey::from_bytes(&persisted_key),
        Some(inner.shutdown.subscribe()),
        None,
    )
    .await
    .context("failed to bind relay-only meeting endpoint")?
    else {
        inner
            .monitor
            .log("meeting endpoint did not reach a relay within 10 seconds; will retry later");
        return Ok(None);
    };
    if *inner.shutdown.borrow() {
        let _ = timeout(SERVER_SHUTDOWN_TIMEOUT, endpoint.close()).await;
        bail!("meeting service is shutting down");
    }
    let addr = match endpoint_relay_addr(&endpoint) {
        Ok(addr) => addr,
        Err(error) => {
            endpoint.close().await;
            return Err(error);
        }
    };
    let (protocol, protocol_guard) = ProtocolGuard::new(
        MeetingProtocol {
            inner: inner.clone(),
        },
        inner.monitor.clone(),
    );
    let router = Router::builder(endpoint.clone())
        .accept(MEETING_ALPN, protocol)
        .spawn();

    let mut server = inner.server.lock().await;
    if *inner.shutdown.borrow() {
        drop(server);
        protocol_guard.stop();
        let router_result = timeout(SERVER_SHUTDOWN_TIMEOUT, router.shutdown()).await;
        let endpoint_result = timeout(SERVER_SHUTDOWN_TIMEOUT, endpoint.close()).await;
        if router_result.is_err() || endpoint_result.is_err() {
            inner
                .monitor
                .log("meeting endpoint cleanup exceeded its shutdown timeout");
        }
        bail!("meeting service is shutting down");
    }
    if let Some(existing) = server.as_ref() {
        let existing_addr = endpoint_relay_addr(&existing.endpoint);
        drop(server);
        protocol_guard.stop();
        let router_result = timeout(SERVER_SHUTDOWN_TIMEOUT, router.shutdown()).await;
        let endpoint_result = timeout(SERVER_SHUTDOWN_TIMEOUT, endpoint.close()).await;
        router_result
            .map_err(|_| anyhow!("duplicate meeting endpoint shutdown timed out"))?
            .context("failed to stop duplicate meeting endpoint")?;
        endpoint_result.map_err(|_| anyhow!("duplicate meeting endpoint close timed out"))?;
        return existing_addr.map(Some);
    }
    *server = Some(MeetingServer {
        endpoint,
        router,
        protocol_guard,
    });
    Ok(Some(addr))
}

async fn bind_relay_endpoint(
    secret_key: SecretKey,
    mut shutdown: Option<watch::Receiver<bool>>,
    mut peer_shutdown: Option<watch::Receiver<bool>>,
) -> Result<Option<Endpoint>> {
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .clear_ip_transports()
        .relay_mode(RelayMode::Default)
        .bind()
        .await?;
    let reached_relay = tokio::select! {
        result = tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint.online()) => result.is_ok(),
        _ = wait_for_cancel(&mut shutdown) => false,
        _ = wait_for_cancel(&mut peer_shutdown) => false,
    };
    if !reached_relay {
        let _ = timeout(SERVER_SHUTDOWN_TIMEOUT, endpoint.close()).await;
        return Ok(None);
    }
    Ok(Some(endpoint))
}

fn endpoint_relay_addr(endpoint: &Endpoint) -> Result<EndpointAddr> {
    let relay = endpoint
        .addr()
        .relay_urls()
        .next()
        .cloned()
        .ok_or_else(|| anyhow!("meeting endpoint has no home relay"))?;
    Ok(EndpointAddr::new(endpoint.id()).with_relay_url(relay))
}

async fn shutdown_server(inner: &Arc<MeetingInner>) -> Result<()> {
    let server = inner.server.lock().await.take();
    if let Some(server) = server {
        server.protocol_guard.stop();
        let router_result = timeout(SERVER_SHUTDOWN_TIMEOUT, server.router.shutdown()).await;
        let endpoint_result = timeout(SERVER_SHUTDOWN_TIMEOUT, server.endpoint.close()).await;
        let mut errors = Vec::new();
        match router_result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(format!("failed to stop meeting endpoint: {error:#}")),
            Err(_) => errors.push("meeting router shutdown timed out".to_owned()),
        }
        if endpoint_result.is_err() {
            errors.push("meeting endpoint close timed out".to_owned());
        }
        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }
    }
    Ok(())
}

async fn resume_outgoing(inner: &Arc<MeetingInner>) -> Result<()> {
    for invite in inner.store.outgoing_invites().await? {
        spawn_outgoing(inner, invite).await?;
    }
    Ok(())
}

async fn spawn_outgoing(inner: &Arc<MeetingInner>, invite: OutgoingInvite) -> Result<()> {
    let _outgoing_lifecycle_lock = inner.outgoing_lifecycle_lock.lock().await;
    if *inner.shutdown.borrow() {
        bail!("meeting service is shutting down");
    }
    if !inner
        .store
        .outgoing_invites()
        .await?
        .iter()
        .any(|pending| pending.request_id == invite.request_id)
    {
        return Ok(());
    }
    let ticket = match InviteTicket::decode(&invite.ticket) {
        Ok(ticket) => ticket,
        Err(error) => {
            inner
                .monitor
                .log(format!("stored outgoing invite is invalid: {error:#}"));
            return Ok(());
        }
    };
    let (cancel, mut peer_shutdown) = watch::channel(false);
    inner
        .outgoing_tasks
        .lock()
        .await
        .insert(invite.request_id, (ticket.endpoint_id, cancel));
    let task_inner = inner.clone();
    let task_id = invite.request_id;
    let task_supervisor = inner.task_supervisor.clone();
    let task_peer_shutdown = peer_shutdown.clone();
    let mut service_shutdown = inner.shutdown.subscribe();
    if !task_supervisor.spawn(async move {
        if *service_shutdown.borrow() || *peer_shutdown.borrow() {
            task_inner.outgoing_tasks.lock().await.remove(&task_id);
            return;
        }
        tokio::select! {
            _ = service_shutdown.changed() => {}
            _ = peer_shutdown.changed() => {}
            _ = run_outgoing(&task_inner, invite, task_peer_shutdown) => {}
        }
        task_inner.outgoing_tasks.lock().await.remove(&task_id);
    }) {
        inner.outgoing_tasks.lock().await.remove(&task_id);
        bail!("task supervisor stopped while starting an outgoing invite");
    }
    Ok(())
}

async fn run_outgoing(
    inner: &Arc<MeetingInner>,
    invite: OutgoingInvite,
    peer_shutdown: watch::Receiver<bool>,
) {
    let ticket = match InviteTicket::decode(&invite.ticket) {
        Ok(ticket) => ticket,
        Err(error) => {
            inner
                .monitor
                .log(format!("stored outgoing invite is invalid: {error:#}"));
            return;
        }
    };
    let mut endpoint = None;
    let backoffs = [2, 5, 15, 30, 60, 300];
    let mut backoff_index = 0usize;
    loop {
        let now = match unix_now() {
            Ok(now) => now,
            Err(error) => {
                inner.monitor.log(format!("invite clock error: {error:#}"));
                return;
            }
        };
        if now >= invite.give_up_at {
            finish_outgoing(inner, invite.request_id, "timed_out").await;
            return;
        }
        if endpoint.is_none() {
            match create_dialer_endpoint(inner.shutdown.subscribe(), Some(peer_shutdown.clone()))
                .await
            {
                Ok(created) => endpoint = Some(created),
                Err(error) => {
                    inner
                        .monitor
                        .log(format!("invite endpoint failed: {error:#}"));
                    sleep_backoff(&mut backoff_index, backoffs).await;
                    continue;
                }
            }
        }

        let started = Instant::now();
        let result = submit_once(
            endpoint.as_ref().expect("dialer endpoint was initialized"),
            inner,
            &ticket,
            invite.request_id,
        )
        .await;
        match result {
            Ok(Response::Pending) => {
                backoff_index = 0;
                if started.elapsed() < Duration::from_secs(1) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            Ok(Response::Accepted { identity }) => {
                match inner
                    .pal_directory
                    .add_pal(identity.pal_id, identity.profile, identity.main_addr)
                    .await
                {
                    Ok(_) => {
                        let _ = send_ack(
                            endpoint.as_ref().expect("dialer endpoint was initialized"),
                            &ticket,
                            invite.request_id,
                        )
                        .await;
                        finish_outgoing(inner, invite.request_id, "accepted").await;
                        return;
                    }
                    Err(error) => {
                        inner.monitor.log(format!(
                            "accepted invite could not be saved; will retry request_id={} error={error:#}",
                            hex::encode(invite.request_id)
                        ));
                        sleep_backoff(&mut backoff_index, backoffs).await;
                    }
                }
            }
            Ok(Response::Declined) => {
                finish_outgoing(inner, invite.request_id, "declined").await;
                return;
            }
            Ok(Response::Rejected) => {
                finish_outgoing(inner, invite.request_id, "rejected").await;
                return;
            }
            Ok(_) => {
                inner
                    .monitor
                    .log("unexpected response while submitting meeting request");
                sleep_backoff(&mut backoff_index, backoffs).await;
            }
            Err(error) => {
                inner.monitor.log(format!(
                    "meeting submission failed request_id={} error={error:#}",
                    hex::encode(invite.request_id)
                ));
                sleep_backoff(&mut backoff_index, backoffs).await;
            }
        }
    }
}

async fn submit_once(
    endpoint: &Endpoint,
    inner: &MeetingInner,
    ticket: &InviteTicket,
    request_id: [u8; 16],
) -> Result<Response> {
    let addr = EndpointAddr::new(ticket.endpoint_id);
    let secret: [u8; 4] = ticket.secret.as_bytes().try_into()?;
    let identity = signed_identity(inner, secret, request_id)?;
    let connection = timeout(
        OUTGOING_CONNECT_TIMEOUT,
        endpoint.connect(addr, MEETING_ALPN),
    )
    .await
    .map_err(|_| anyhow!("timed out connecting to meeting endpoint"))?
    .context("failed to connect to meeting endpoint")?;
    let response = async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send_frame(
            &mut send,
            &Request::Submit {
                secret,
                request_id,
                identity,
            },
        )
        .await?;
        send.finish()?;
        let response =
            receive_frame_with_timeout::<Response>(&mut receive, SUBMIT_READ_TIMEOUT).await?;
        if let Response::Accepted { identity } = &response {
            verify_identity(identity, secret, request_id)?;
        }
        Ok(response)
    }
    .await;
    connection.close(CLOSE_CODE_NORMAL.into(), b"meeting request complete");
    response
}

async fn send_ack(endpoint: &Endpoint, ticket: &InviteTicket, request_id: [u8; 16]) -> Result<()> {
    let addr = EndpointAddr::new(ticket.endpoint_id);
    let secret: [u8; 4] = ticket.secret.as_bytes().try_into()?;
    let connection = timeout(
        OUTGOING_CONNECT_TIMEOUT,
        endpoint.connect(addr, MEETING_ALPN),
    )
    .await
    .map_err(|_| anyhow!("timed out connecting to meeting endpoint"))??;
    let response = async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send_frame(&mut send, &Request::Ack { secret, request_id }).await?;
        send.finish()?;
        receive_frame(&mut receive).await
    }
    .await;
    connection.close(
        CLOSE_CODE_NORMAL.into(),
        b"meeting acknowledgement complete",
    );
    match response? {
        Response::Ok => Ok(()),
        _ => bail!("meeting acknowledgement was rejected"),
    }
}

async fn finish_outgoing(inner: &MeetingInner, request_id: [u8; 16], outcome: &str) {
    if let Err(error) = inner.store.delete_outgoing_invite(request_id).await {
        inner.monitor.log(format!(
            "failed to delete completed outgoing invite request_id={} error={error:#}",
            hex::encode(request_id)
        ));
        return;
    }
    let _ = inner.events.send(MeetingEvent::InviteOutcome {
        request_id: hex::encode(request_id),
        outcome: outcome.to_owned(),
    });
}

async fn sleep_backoff(index: &mut usize, backoffs: [u64; 6]) {
    let seconds = backoffs[*index];
    *index = (*index + 1).min(backoffs.len() - 1);
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

async fn create_dialer_endpoint(
    shutdown: watch::Receiver<bool>,
    peer_shutdown: Option<watch::Receiver<bool>>,
) -> Result<Endpoint> {
    bind_relay_endpoint(SecretKey::generate(), Some(shutdown), peer_shutdown)
        .await
        .context("failed to bind relay-only invite endpoint")?
        .ok_or_else(|| anyhow!("invite endpoint did not reach a relay within 10 seconds"))
}

async fn wait_for_cancel(receiver: &mut Option<watch::Receiver<bool>>) {
    let Some(receiver) = receiver else {
        return std::future::pending().await;
    };
    if *receiver.borrow() {
        return;
    }
    let _ = receiver.changed().await;
}

async fn send_frame(send: &mut iroh::endpoint::SendStream, message: &impl Serialize) -> Result<()> {
    wire::send(send, message)
        .await
        .context("failed to send meeting message")
}

async fn receive_frame<T: for<'de> Deserialize<'de>>(
    receive: &mut iroh::endpoint::RecvStream,
) -> Result<T> {
    receive_frame_with_timeout(receive, FRAME_READ_TIMEOUT).await
}

async fn receive_frame_with_timeout<T: for<'de> Deserialize<'de>>(
    receive: &mut iroh::endpoint::RecvStream,
    timeout: Duration,
) -> Result<T> {
    tokio::time::timeout(timeout, async {
        wire::receive(receive)
            .await
            .context("failed to receive meeting message")
    })
    .await
    .map_err(|_| anyhow!("meeting protocol read timed out"))?
}

fn signed_identity(
    inner: &MeetingInner,
    secret: [u8; 4],
    request_id: [u8; 16],
) -> Result<SignedPalIdentity> {
    let pal_id = inner.local_pal_id;
    let profile = inner.local_profile.clone();
    let main_addr = inner.main_endpoint.addr();
    let message = identity_signature_message(secret, request_id, pal_id, &profile, &main_addr)?;
    Ok(SignedPalIdentity {
        pal_id,
        profile,
        main_addr,
        signature: inner.local_secret_key.sign(&message),
    })
}

fn verify_identity(
    identity: &SignedPalIdentity,
    secret: [u8; 4],
    request_id: [u8; 16],
) -> Result<()> {
    identity.profile.validate()?;
    let message = identity_signature_message(
        secret,
        request_id,
        identity.pal_id,
        &identity.profile,
        &identity.main_addr,
    )?;
    identity
        .main_addr
        .id
        .verify(&message, &identity.signature)
        .context("meeting Pal identity signature is invalid")
}

fn identity_signature_message(
    secret: [u8; 4],
    request_id: [u8; 16],
    pal_id: PalId,
    profile: &PalProfile,
    main_addr: &EndpointAddr,
) -> Result<Vec<u8>> {
    let encoded = postcard::to_allocvec(&(pal_id, profile, main_addr))
        .context("failed to encode meeting Pal identity")?;
    let mut message = Vec::with_capacity(IDENTITY_SIGNATURE_DOMAIN.len() + 20 + encoded.len());
    message.extend_from_slice(IDENTITY_SIGNATURE_DOMAIN);
    message.extend_from_slice(&secret);
    message.extend_from_slice(&request_id);
    message.extend_from_slice(&encoded);
    Ok(message)
}

fn generate_secret() -> [u8; 4] {
    const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut secret = [0; 4];
    let mut filled = 0;
    let mut random = [0; 8];
    let mut rng = rand::rng();
    while filled < secret.len() {
        rng.fill_bytes(&mut random);
        for byte in random {
            if byte < 248 {
                secret[filled] = ALPHABET[(byte % ALPHABET.len() as u8) as usize];
                filled += 1;
                if filled == secret.len() {
                    break;
                }
            }
        }
    }
    secret
}

fn encode_base36(mut value: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut encoded = Vec::new();
    loop {
        encoded.push(DIGITS[(value % 36) as usize] as char);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    encoded.into_iter().rev().collect()
}

fn decode_base36(encoded: &str) -> Result<u64> {
    if encoded.is_empty()
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'z').contains(&byte))
    {
        bail!("invalid meeting ticket expiration");
    }
    encoded.bytes().try_fold(0u64, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'z' => u64::from(byte - b'a' + 10),
            _ => unreachable!(),
        };
        value
            .checked_mul(36)
            .and_then(|value| value.checked_add(digit))
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))
    })
}

fn generate_secret() -> [u8; 4] {
    const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut secret = [0; 4];
    let mut filled = 0;
    let mut random = [0; 8];
    let mut rng = rand::rng();
    while filled < secret.len() {
        rng.fill_bytes(&mut random);
        for byte in random {
            if byte < 248 {
                secret[filled] = ALPHABET[(byte % ALPHABET.len() as u8) as usize];
                filled += 1;
                if filled == secret.len() {
                    break;
                }
            }
        }
    }
    secret
}

fn encode_base36(mut value: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut encoded = Vec::new();
    loop {
        encoded.push(DIGITS[(value % 36) as usize] as char);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    encoded.into_iter().rev().collect()
}

fn decode_base36(encoded: &str) -> Result<u64> {
    if encoded.is_empty()
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'z').contains(&byte))
    {
        bail!("invalid meeting ticket expiration");
    }
    encoded.bytes().try_fold(0u64, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'z' => u64::from(byte - b'a' + 10),
            _ => unreachable!(),
        };
        value
            .checked_mul(36)
            .and_then(|value| value.checked_add(digit))
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))
    })
}

fn request_summary(request: StoredRequest) -> PendingRequestSummary {
    PendingRequestSummary {
        request_id: hex::encode(request.request_id),
        ticket_id: hex::encode(request.ticket_id),
        ticket_label: request.ticket_label,
        invitee_profile: request.invitee_profile,
        created_at: request.created_at,
    }
}

fn parse_id(text: &str) -> Result<[u8; 16]> {
    let mut id = [0; 16];
    hex::decode_to_slice(text, &mut id).context("invalid meeting ID")?;
    Ok(id)
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        address_cache::PeerAddressCache,
        pals::{PalDirectory, Pals},
        task_supervisor::TaskSupervisor,
    };
    use std::path::PathBuf;
    use tokio::sync::RwLock;

    fn test_paths() -> PathBuf {
        std::env::temp_dir().join(format!(
            "pal2pal-meeting-handler-test-{}-{}",
            std::process::id(),
            SecretKey::generate().public()
        ))
    }

    async fn test_inner() -> (Arc<MeetingInner>, PathBuf) {
        let root = test_paths();
        let main_secret_key = SecretKey::generate();
        let local_pal_id = PalId::new();
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(main_secret_key.clone())
            .clear_ip_transports()
            .bind()
            .await
            .unwrap();
        let profile = PalProfile {
            display_name: "Issuer".to_owned(),
            about_me: "A test issuer".to_owned(),
            created_at: 1,
        };
        let pals = Arc::new(RwLock::new(Pals::open(root.join("pals.json")).unwrap()));
        let cache = Arc::new(RwLock::new(
            PeerAddressCache::open(root.join("addresses.json")).unwrap(),
        ));
        let local_endpoint_id = main_secret_key.public();
        let pal_directory = PalDirectory::new(
            local_pal_id,
            local_endpoint_id,
            pals,
            cache,
            Arc::new(|_| Ok(())),
        );
        let task_supervisor = Arc::new(TaskSupervisor::new());
        let (shutdown, _) = watch::channel(false);
        let (events, _) = broadcast::channel(16);
        (
            Arc::new(MeetingInner {
                store: MeetingStore::open_in_memory().await.unwrap(),
                local_secret_key: main_secret_key,
                local_pal_id,
                main_endpoint: endpoint,
                local_profile: profile,
                pal_directory,
                monitor: Monitor::default(),
                task_supervisor,
                shutdown,
                server: Mutex::new(None),
                lifecycle_lock: Mutex::new(()),
                outgoing_lifecycle_lock: Mutex::new(()),
                reconcile_requested: Notify::new(),
                inactive_tickets: StdMutex::new(HashMap::new()),
                invites: Mutex::new(HashMap::new()),
                request_changed: Notify::new(),
                decision_lock: Mutex::new(()),
                auth_failures: Mutex::new(AuthFailures::default()),
                outgoing_tasks: Mutex::new(HashMap::new()),
                events,
            }),
            root,
        )
    }

    fn test_ticket(id: [u8; 16], secret: [u8; 4], expiry: u64) -> StoredTicket {
        StoredTicket {
            ticket_id: id,
            secret,
            label: "test".to_owned(),
            created_at: 1,
            expires_at: expiry,
            uses_total: 1,
            uses_consumed: 0,
            closed: false,
        }
    }

    fn test_signed_identity(
        secret_key: &SecretKey,
        pal_id: PalId,
        profile: PalProfile,
        main_addr: EndpointAddr,
        secret: [u8; 4],
        request_id: [u8; 16],
    ) -> Result<SignedPalIdentity> {
        let signature = secret_key.sign(&identity_signature_message(
            secret, request_id, pal_id, &profile, &main_addr,
        )?);
        Ok(SignedPalIdentity {
            pal_id,
            profile,
            main_addr,
            signature,
        })
    }

    async fn wait_until_request_is_registered(inner: &MeetingInner, id: [u8; 16]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if inner.store.get_request(id).await.unwrap().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn listing_tickets_does_not_wait_for_the_server_mutex() {
        let (inner, root) = test_inner().await;
        let service = MeetingService {
            inner: inner.clone(),
        };
        let _server_lock = inner.server.lock().await;
        let tickets = tokio::time::timeout(Duration::from_millis(100), service.list_tickets())
            .await
            .unwrap()
            .unwrap();
        assert!(tickets.is_empty());
        drop(_server_lock);
        inner.main_endpoint.close().await;
        drop(service);
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn declining_an_invite_only_removes_the_selected_handle() {
        let (inner, root) = test_inner().await;
        let service = MeetingService {
            inner: inner.clone(),
        };
        let profile = inner.local_profile.clone();
        let ticket = |secret: &str| InviteTicket {
            endpoint_id: inner.main_endpoint.id(),
            secret: secret.to_owned(),
            expires_at: 120,
        };
        inner.invites.lock().await.insert(
            [1; 16],
            PendingInvite {
                ticket: ticket("Ab12"),
                profile: profile.clone(),
            },
        );
        inner.invites.lock().await.insert(
            [2; 16],
            PendingInvite {
                ticket: ticket("Cd34"),
                profile,
            },
        );

        service.decline_invite(&hex::encode([1; 16])).await.unwrap();

        let invites = inner.invites.lock().await;
        assert!(!invites.contains_key(&[1; 16]));
        assert!(invites.contains_key(&[2; 16]));
        drop(invites);
        inner.main_endpoint.close().await;
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn reconcile_defers_instead_of_waiting_for_the_lifecycle_lock() {
        let (inner, root) = test_inner().await;
        let lifecycle_lock = inner.lifecycle_lock.lock().await;
        tokio::time::timeout(Duration::from_millis(100), reconcile(&inner))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(
            Duration::from_millis(100),
            inner.reconcile_requested.notified(),
        )
        .await
        .unwrap();
        drop(lifecycle_lock);
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[test]
    fn compact_ticket_round_trips_and_rejects_malformed_values() {
        let ticket = InviteTicket {
            endpoint_id: SecretKey::generate().public(),
            secret: "aB09".to_owned(),
            expires_at: 123_456_780,
        };
        let encoded = ticket.encode().unwrap();
        assert_eq!(
            encoded.len(),
            ENDPOINT_ID_TICKET_LEN
                + TICKET_SECRET_LEN
                + encode_base36(ticket.expires_at / 60).len()
        );
        assert_eq!(InviteTicket::decode(&encoded).unwrap(), ticket);
        assert!(InviteTicket::decode(&format!("{encoded}=")).is_err());
        assert!(
            InviteTicket::decode(&format!("{}bad!", &encoded[..ENDPOINT_ID_TICKET_LEN + 4]))
                .is_err()
        );
        assert!(
            InviteTicket::decode(&format!("{}aB09!", &encoded[..ENDPOINT_ID_TICKET_LEN])).is_err()
        );
        assert!(
            InviteTicket::decode(&format!(
                "{}aB09zzzzzzzzzzzz",
                &encoded[..ENDPOINT_ID_TICKET_LEN]
            ))
            .is_err()
        );
    }

    #[test]
    fn submit_signature_round_trips_and_is_bound_to_ticket_and_request() {
        let secret_key = SecretKey::generate();
        let secret = *b"Ab12";
        let request_id = [10; 16];
        let pal_id = PalId::new();
        let profile = PalProfile {
            display_name: "Invitee".to_owned(),
            about_me: String::new(),
            created_at: 1,
        };
        let main_addr = EndpointAddr::new(secret_key.public());
        let signature = secret_key.sign(
            &identity_signature_message(secret, request_id, pal_id, &profile, &main_addr).unwrap(),
        );
        let request = Request::Submit {
            secret,
            request_id,
            identity: SignedPalIdentity {
                pal_id,
                profile,
                main_addr,
                signature,
            },
        };
        let encoded = postcard::to_allocvec(&request).unwrap();
        let decoded: Request = postcard::from_bytes(&encoded).unwrap();
        let Request::Submit {
            secret: decoded_secret,
            request_id: decoded_request_id,
            identity,
            ..
        } = decoded
        else {
            panic!("expected a Submit request");
        };
        assert_eq!(decoded_secret, secret);
        assert_eq!(decoded_request_id, request_id);
        verify_identity(&identity, secret, request_id).unwrap();
        assert!(verify_identity(&identity, *b"Ab13", request_id).is_err());
        let mut modified = identity.clone();
        modified.pal_id = PalId::new();
        assert!(verify_identity(&modified, secret, request_id).is_err());
    }

    #[test]
    fn expired_ticket_summary_never_contains_a_ticket() {
        let summary = summarize_ticket(
            test_ticket([7; 16], *b"Abcd", 10),
            Some(SecretKey::generate().public()),
            10,
        )
        .unwrap();
        assert!(summary.expired);
        assert!(summary.ticket.is_none());
    }

    #[test]
    fn pending_request_event_uses_the_ui_payload_names() {
        let value = serde_json::to_value(MeetingEvent::NewRequest {
            request_id: "request".to_owned(),
            ticket_id: "ticket".to_owned(),
            ticket_label: "friends".to_owned(),
            invitee_profile: PalProfile {
                display_name: "Invitee".to_owned(),
                about_me: String::new(),
                created_at: 1,
            },
        })
        .unwrap();
        assert_eq!(value["kind"], "new_request");
        assert_eq!(value["ticketLabel"], "friends");
        assert_eq!(value["inviteeProfile"]["display_name"], "Invitee");
    }

    #[tokio::test]
    async fn issuer_rejects_bad_expired_and_exhausted_ticket_credentials() {
        let (inner, root) = test_inner().await;
        inner
            .store
            .create_ticket(test_ticket([1; 16], [2; 4], i64::MAX as u64))
            .await
            .unwrap();
        inner
            .store
            .create_ticket(test_ticket([3; 16], [4; 4], 1))
            .await
            .unwrap();
        inner
            .store
            .create_ticket(test_ticket([5; 16], [6; 4], i64::MAX as u64))
            .await
            .unwrap();

        assert!(
            authenticated_ticket(&inner, [9; 4])
                .await
                .unwrap()
                .is_none()
        );
        let expired = authenticated_ticket(&inner, [4; 4]).await.unwrap().unwrap();
        assert!(!expired.is_openable(2));
        let mut exhausted = authenticated_ticket(&inner, [6; 4]).await.unwrap().unwrap();
        exhausted.uses_consumed = 1;
        assert!(!exhausted.is_openable(2));
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn submit_requires_a_signature_from_the_claimed_endpoint() {
        let (inner, root) = test_inner().await;
        let now = unix_now().unwrap();
        let ticket_id = [41; 16];
        let request_id = [42; 16];
        inner
            .store
            .create_ticket(test_ticket(ticket_id, [43; 4], now + 60))
            .await
            .unwrap();

        let claimed_key = SecretKey::generate();
        let other_key = SecretKey::generate();
        let claimed_identity = test_signed_identity(
            &other_key,
            PalId::new(),
            PalProfile {
                display_name: "Claimed profile".to_owned(),
                about_me: String::new(),
                created_at: now,
            },
            EndpointAddr::new(claimed_key.public()),
            [43; 4],
            request_id,
        )
        .unwrap();
        let response = submit_request(&inner, [43; 4], request_id, claimed_identity)
            .await
            .unwrap();

        assert!(matches!(response, Response::Rejected));
        assert!(inner.store.get_request(request_id).await.unwrap().is_none());
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn bad_auth_attempts_do_not_lock_out_valid_tickets() {
        let (inner, root) = test_inner().await;
        let ticket_id = [21; 16];
        let ticket_secret = [22; 4];
        inner
            .store
            .create_ticket(test_ticket(
                ticket_id,
                ticket_secret,
                unix_now().unwrap() + 60,
            ))
            .await
            .unwrap();
        let server = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let router = Router::builder(server.clone())
            .accept(
                MEETING_ALPN,
                MeetingProtocol {
                    inner: inner.clone(),
                },
            )
            .spawn();
        let client = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::generate())
            .bind()
            .await
            .unwrap();

        let result = async {
            for attempt in 0..12u8 {
                let connection = client.connect(server.addr(), MEETING_ALPN).await.unwrap();
                let (mut send, mut receive) = connection.open_bi().await.unwrap();
                send_frame(
                    &mut send,
                    &Request::Open {
                        secret: [attempt; 4],
                        request_id: [attempt; 16],
                    },
                )
                .await
                .unwrap();
                send.finish().unwrap();
                let response: Response = receive_frame(&mut receive).await.unwrap();
                assert!(matches!(response, Response::Rejected));
                connection.close(CLOSE_CODE_NORMAL.into(), b"test complete");
            }

            let connection = client.connect(server.addr(), MEETING_ALPN).await.unwrap();
            let (mut send, mut receive) = connection.open_bi().await.unwrap();
            let request_id = [3; 16];
            send_frame(
                &mut send,
                &Request::Open {
                    secret: ticket_secret,
                    request_id,
                },
            )
            .await
            .unwrap();
            send.finish().unwrap();
            let response: Response = receive_frame(&mut receive).await.unwrap();
            let Response::Invite { identity } = response else {
                panic!("expected an invite identity");
            };
            verify_identity(&identity, ticket_secret, request_id).unwrap();
            assert_eq!(identity.pal_id, inner.local_pal_id);
            connection.close(CLOSE_CODE_NORMAL.into(), b"test complete");
        }
        .await;

        client.close().await;
        router.shutdown().await.unwrap();
        server.close().await;
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
        result
    }

    #[tokio::test]
    async fn submit_poll_is_idempotent_and_wakes_on_accept_and_decline() {
        let (inner, root) = test_inner().await;
        let now = unix_now().unwrap();
        let profile = PalProfile {
            display_name: "Invitee".to_owned(),
            about_me: String::new(),
            created_at: now,
        };
        let invitee_secret_key = SecretKey::generate();
        let invitee_pal_id = PalId::new();
        let addr = EndpointAddr::new(invitee_secret_key.public());

        for (ticket_id, request_id, accept, ticket_secret) in [
            ([11; 16], [12; 16], true, [15; 4]),
            ([13; 16], [14; 16], false, [16; 4]),
        ] {
            inner
                .store
                .create_ticket(test_ticket(ticket_id, ticket_secret, now + 60))
                .await
                .unwrap();
            let request_inner = inner.clone();
            let request_identity = test_signed_identity(
                &invitee_secret_key,
                invitee_pal_id,
                profile.clone(),
                addr.clone(),
                ticket_secret,
                request_id,
            )
            .unwrap();
            let mut request = tokio::spawn(async move {
                submit_request(&request_inner, ticket_secret, request_id, request_identity).await
            });
            wait_until_request_is_registered(&inner, request_id).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut request)
                    .await
                    .is_err()
            );
            inner.request_changed.notify_waiters();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut request)
                    .await
                    .is_err()
            );
            inner
                .store
                .decide_request(request_id, accept, unix_now().unwrap())
                .await
                .unwrap();
            inner.request_changed.notify_waiters();
            let response = tokio::time::timeout(Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            match (accept, response) {
                (true, Response::Accepted { identity }) => {
                    verify_identity(&identity, ticket_secret, request_id).unwrap();
                    assert_eq!(identity.pal_id, inner.local_pal_id);
                    assert!(matches!(
                        submit_request(
                            &inner,
                            ticket_secret,
                            request_id,
                            test_signed_identity(
                                &invitee_secret_key,
                                invitee_pal_id,
                                profile.clone(),
                                addr.clone(),
                                ticket_secret,
                                request_id,
                            )
                            .unwrap(),
                        )
                        .await
                        .unwrap(),
                        Response::Accepted { .. }
                    ));
                }
                (false, Response::Declined) => {}
                _ => panic!("unexpected meeting response"),
            }
        }
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}
