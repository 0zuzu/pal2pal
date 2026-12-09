use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, Signature,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex, Notify, RwLock, broadcast},
    task::JoinHandle,
};

use crate::{
    address_cache::PeerAddressCache,
    monitor::Monitor,
    pals::{Pal, PalProfile, Pals},
    storage::{
        DecisionResult, InsertRequestResult, MeetingStore, OutgoingInvite, StoredRequest,
        StoredTicket,
    },
    transfer::TransferService,
};

pub const MEETING_ALPN: &[u8] = b"pal2pal/meeting/2";

const TICKET_SCHEME: &str = "pal2pal://invite/";
const TICKET_VERSION: u8 = 1;
const MAX_ENCODED_TICKET_LEN: usize = 1024;
const MAX_FRAME_LEN: usize = 64 * 1024;
const ENDPOINT_ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SUBMIT_WAIT: Duration = Duration::from_secs(9);
const SUBMIT_READ_TIMEOUT: Duration = Duration::from_secs(24);
const SUBMIT_SIGNATURE_DOMAIN: &[u8] = b"pal2pal/meeting/submit-v1";
const OUTGOING_TTL: u64 = 25 * 60 * 60;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteTicket {
    pub v: u8,
    pub endpoint_id: EndpointId,
    pub relay: RelayUrl,
    pub ticket_id: [u8; 16],
    pub secret: [u8; 32],
    pub expires_at: u64,
}

impl InviteTicket {
    pub fn encode_link(&self) -> Result<String> {
        if self.v != TICKET_VERSION {
            bail!("unsupported meeting ticket version");
        }
        Ok(format!(
            "{TICKET_SCHEME}{}",
            base32_encode(&postcard::to_allocvec(self)?)
        ))
    }

    pub fn decode_link(link: &str) -> Result<Self> {
        let encoded = link
            .trim()
            .strip_prefix(TICKET_SCHEME)
            .ok_or_else(|| anyhow!("not a Pal2Pal invite link"))?;
        if encoded.is_empty()
            || encoded.len() > MAX_ENCODED_TICKET_LEN
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        {
            bail!("invalid meeting ticket encoding");
        }
        let ticket: Self = postcard::from_bytes(&base32_decode(encoded)?)?;
        if ticket.v != TICKET_VERSION {
            bail!("unsupported meeting ticket version");
        }
        Ok(ticket)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketSummary {
    pub ticket_id: String,
    pub label: String,
    pub link: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub expired: bool,
    pub uses_total: u64,
    pub uses_consumed: u64,
    pub closed: bool,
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
        ticket_id: [u8; 16],
        secret: [u8; 32],
        request_id: [u8; 16],
    },
    Submit {
        ticket_id: [u8; 16],
        secret: [u8; 32],
        request_id: [u8; 16],
        profile: PalProfile,
        main_addr: EndpointAddr,
        signature: Signature,
    },
    Ack {
        ticket_id: [u8; 16],
        secret: [u8; 32],
        request_id: [u8; 16],
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
enum Response {
    Invite { profile: PalProfile },
    Pending,
    Accepted { main_addr: EndpointAddr },
    Declined,
    Ok,
    Rejected,
}

#[derive(Clone)]
struct PendingInvite {
    ticket: InviteTicket,
    profile: PalProfile,
}

struct MeetingServer {
    endpoint: Endpoint,
    router: Router,
}

struct MeetingInner {
    store: MeetingStore,
    local_endpoint_id: EndpointId,
    local_secret_key: SecretKey,
    main_endpoint: Endpoint,
    local_profile: PalProfile,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    transfers: Option<Arc<TransferService>>,
    monitor: Monitor,
    server: Mutex<Option<MeetingServer>>,
    lifecycle_lock: Mutex<()>,
    inactive_tickets: Mutex<HashMap<[u8; 16], TicketSummary>>,
    invite: Mutex<Option<PendingInvite>>,
    waiters: Mutex<HashMap<[u8; 16], Arc<Notify>>>,
    decision_lock: Mutex<()>,
    outgoing_tasks: Mutex<Vec<JoinHandle<()>>>,
    events: broadcast::Sender<MeetingEvent>,
}

pub struct MeetingService {
    inner: Arc<MeetingInner>,
    maintenance: Mutex<Option<JoinHandle<()>>>,
}

impl MeetingService {
    pub(crate) async fn start(
        store: MeetingStore,
        local_endpoint_id: EndpointId,
        local_secret_key: SecretKey,
        main_endpoint: Endpoint,
        local_profile: PalProfile,
        pals: Arc<RwLock<Pals>>,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        transfers: Arc<TransferService>,
        monitor: Monitor,
    ) -> Result<Self> {
        let (events, _) = broadcast::channel(128);
        let inner = Arc::new(MeetingInner {
            store,
            local_endpoint_id,
            local_secret_key,
            main_endpoint,
            local_profile,
            pals,
            address_cache,
            transfers: Some(transfers),
            monitor,
            server: Mutex::new(None),
            lifecycle_lock: Mutex::new(()),
            inactive_tickets: Mutex::new(HashMap::new()),
            invite: Mutex::new(None),
            waiters: Mutex::new(HashMap::new()),
            decision_lock: Mutex::new(()),
            outgoing_tasks: Mutex::new(Vec::new()),
            events,
        });

        reconcile(&inner).await?;
        resume_outgoing(&inner).await?;

        let maintenance_inner = inner.clone();
        let maintenance = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if let Err(error) = reconcile(&maintenance_inner).await {
                    maintenance_inner.monitor.log(format!(
                        "meeting lifecycle reconciliation failed: {error:#}"
                    ));
                }
            }
        });

        Ok(Self {
            inner,
            maintenance: Mutex::new(Some(maintenance)),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MeetingEvent> {
        self.inner.events.subscribe()
    }

    pub async fn create_ticket(
        &self,
        label: String,
        uses: u64,
        ttl: u64,
    ) -> Result<(InviteTicket, String)> {
        let label = label.trim().to_owned();
        if label.is_empty() {
            bail!("ticket label cannot be empty");
        }
        if uses == 0 || ttl == 0 {
            bail!("ticket uses and lifetime must be greater than zero");
        }
        let created_at = unix_now()?;
        let expires_at = created_at
            .checked_add(ttl)
            .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))?;

        let _lifecycle_lock = self.inner.lifecycle_lock.lock().await;
        let endpoint_addr = self
            .ensure_server(true)
            .await?
            .ok_or_else(|| anyhow!("meeting endpoint did not reach a relay within 10 seconds"))?;
        let relay = endpoint_addr
            .relay_urls()
            .next()
            .cloned()
            .ok_or_else(|| anyhow!("meeting endpoint has no home relay"))?;
        let mut ticket_id = [0; 16];
        let mut secret = [0; 32];
        rand::rng().fill_bytes(&mut ticket_id);
        rand::rng().fill_bytes(&mut secret);
        let ticket = InviteTicket {
            v: TICKET_VERSION,
            endpoint_id: endpoint_addr.id,
            relay,
            ticket_id,
            secret,
            expires_at,
        };
        self.inner
            .store
            .create_ticket(StoredTicket {
                ticket_id,
                secret,
                relay_url: ticket.relay.clone(),
                label,
                created_at,
                expires_at,
                uses_total: uses,
                uses_consumed: 0,
                closed: false,
            })
            .await?;
        reconcile_locked(&self.inner).await?;
        let link = ticket.encode_link()?;
        Ok((ticket, link))
    }

    async fn ensure_server(&self, create_key: bool) -> Result<Option<EndpointAddr>> {
        let mut server = self.inner.server.lock().await;
        if let Some(server) = server.as_ref() {
            let relay = server
                .endpoint
                .addr()
                .relay_urls()
                .next()
                .cloned()
                .ok_or_else(|| anyhow!("meeting endpoint has no home relay"))?;
            return Ok(Some(
                EndpointAddr::new(server.endpoint.id()).with_relay_url(relay),
            ));
        }

        let persisted_key = if create_key {
            let mut generated_key = [0; 32];
            rand::rng().fill_bytes(&mut generated_key);
            self.inner
                .store
                .get_or_create_meeting_key(generated_key)
                .await?
        } else {
            self.inner
                .store
                .meeting_key()
                .await?
                .ok_or_else(|| anyhow!("meeting key is missing while requests need serving"))?
        };
        let key = SecretKey::from_bytes(&persisted_key);
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(key)
            .clear_ip_transports()
            .relay_mode(RelayMode::Default)
            .bind()
            .await
            .context("failed to bind relay-only meeting endpoint")?;
        if tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint.online())
            .await
            .is_err()
        {
            endpoint.close().await;
            self.inner
                .monitor
                .log("meeting endpoint did not reach a relay within 10 seconds; will retry later");
            return Ok(None);
        }
        let relay = endpoint
            .addr()
            .relay_urls()
            .next()
            .cloned()
            .ok_or_else(|| anyhow!("meeting endpoint is not connected to a relay"))?;
        let addr = EndpointAddr::new(endpoint.id()).with_relay_url(relay);
        let router = Router::builder(endpoint.clone())
            .accept(
                MEETING_ALPN,
                MeetingProtocol {
                    inner: self.inner.clone(),
                },
            )
            .spawn();
        *server = Some(MeetingServer { endpoint, router });
        Ok(Some(addr))
    }

    pub async fn list_tickets(&self) -> Result<Vec<TicketSummary>> {
        let tickets = self.inner.store.list_tickets().await?;
        let endpoint_id = self
            .inner
            .server
            .lock()
            .await
            .as_ref()
            .map(|server| server.endpoint.id());
        let now = unix_now()?;
        let mut summaries = tickets
            .into_iter()
            .filter(|ticket| {
                ticket.expires_at > now
                    && !ticket.closed
                    && ticket.uses_consumed < ticket.uses_total
            })
            .map(|ticket| summarize_ticket(ticket, endpoint_id, now))
            .collect::<Result<Vec<_>>>()?;
        summaries.extend(self.inner.inactive_tickets.lock().await.values().cloned());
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
        self.wake_request_waiters().await;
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

    pub async fn accept(&self, request_id: &str) -> Result<()> {
        let id = parse_id(request_id)?;
        let _decision_lock = self.inner.decision_lock.lock().await;
        let request = self
            .inner
            .store
            .get_request(id)
            .await?
            .ok_or_else(|| anyhow!("meeting request does not exist"))?;
        if request.state == "accepted" {
            return Ok(());
        }
        if request.state != "pending" {
            bail!("meeting request is no longer pending");
        }
        let now = unix_now()?;
        if now.saturating_sub(request.created_at) >= 24 * 60 * 60 {
            emit_expired_requests(&self.inner, now).await?;
            self.wake_request(id).await;
            drop(_decision_lock);
            reconcile(&self.inner).await?;
            bail!("meeting request has expired");
        }
        let ticket = self
            .inner
            .store
            .get_ticket(request.ticket_id)
            .await?
            .ok_or_else(|| anyhow!("meeting ticket does not exist"))?;
        if ticket.closed || ticket.uses_consumed >= ticket.uses_total {
            self.inner.store.decide_request(id, false, now).await?;
            self.wake_request_waiters().await;
            drop(_decision_lock);
            reconcile(&self.inner).await?;
            bail!("meeting ticket has no uses remaining");
        }

        self.add_pal(
            request.invitee_profile.clone(),
            request.invitee_main_addr.clone(),
        )
        .await?;
        match self.inner.store.decide_request(id, true, now).await? {
            DecisionResult::Decided | DecisionResult::AlreadyDecided => {}
            DecisionResult::Unavailable => bail!("meeting ticket has no uses remaining"),
        }
        self.resume_downloads_from(request.invitee_main_addr.id)
            .await;
        self.wake_request(id).await;
        self.wake_request_waiters().await;
        drop(_decision_lock);
        reconcile(&self.inner).await
    }

    pub async fn decline(&self, request_id: &str) -> Result<()> {
        let id = parse_id(request_id)?;
        let decision_lock = self.inner.decision_lock.lock().await;
        self.inner
            .store
            .decide_request(id, false, unix_now()?)
            .await?;
        self.wake_request(id).await;
        drop(decision_lock);
        reconcile(&self.inner).await
    }

    pub async fn open_invite(&self, link: &str) -> Result<PalProfile> {
        let ticket = InviteTicket::decode_link(link)?;
        if ticket.expires_at <= unix_now()? {
            bail!("meeting invite has expired");
        }
        let endpoint = create_dialer_endpoint().await?;
        let addr = EndpointAddr::new(ticket.endpoint_id).with_relay_url(ticket.relay.clone());
        let mut request_id = [0; 16];
        rand::rng().fill_bytes(&mut request_id);
        let result = async {
            let connection = endpoint
                .connect(addr, MEETING_ALPN)
                .await
                .context("failed to connect to the meeting endpoint")?;
            let (mut send, mut receive) = connection.open_bi().await?;
            send_frame(
                &mut send,
                &Request::Open {
                    ticket_id: ticket.ticket_id,
                    secret: ticket.secret,
                    request_id,
                },
            )
            .await?;
            send.finish()?;
            let response = receive_frame(&mut receive).await?;
            match response {
                Response::Invite { profile } => {
                    profile.validate()?;
                    Ok(profile)
                }
                Response::Rejected => bail!("meeting invite was rejected"),
                _ => bail!("unexpected response to meeting invite"),
            }
        }
        .await;
        endpoint.close().await;
        let profile = result?;
        *self.inner.invite.lock().await = Some(PendingInvite {
            ticket,
            profile: profile.clone(),
        });
        Ok(profile)
    }

    pub async fn accept_invite(&self) -> Result<String> {
        let mut pending_invite = self.inner.invite.lock().await;
        let invite = pending_invite
            .as_ref()
            .cloned()
            .ok_or_else(|| anyhow!("there is no open invite to accept"))?;
        let created_at = unix_now()?;
        let give_up_at = created_at
            .checked_add(OUTGOING_TTL)
            .ok_or_else(|| anyhow!("outgoing invite expiration overflow"))?;
        let mut request_id = [0; 16];
        rand::rng().fill_bytes(&mut request_id);
        let row = OutgoingInvite {
            request_id,
            ticket: invite.ticket.encode_link()?,
            issuer_profile: invite.profile,
            created_at,
            give_up_at,
        };
        self.inner.store.save_outgoing_invite(row.clone()).await?;
        pending_invite.take();
        drop(pending_invite);
        spawn_outgoing(&self.inner, row).await;
        Ok(hex::encode(request_id))
    }

    pub async fn decline_invite(&self) {
        self.inner.invite.lock().await.take();
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut errors = Vec::new();
        if let Some(task) = self.maintenance.lock().await.take() {
            task.abort();
            if let Err(error) = task.await {
                if !error.is_cancelled() {
                    errors.push(format!("meeting maintenance task failed: {error}"));
                }
            }
        }
        let outgoing_tasks = {
            let mut tasks = self.inner.outgoing_tasks.lock().await;
            std::mem::take(&mut *tasks)
        };
        for task in outgoing_tasks {
            task.abort();
            if let Err(error) = task.await {
                if !error.is_cancelled() {
                    errors.push(format!("outgoing invite task failed: {error}"));
                }
            }
        }
        let _lifecycle_lock = self.inner.lifecycle_lock.lock().await;
        if let Err(error) = shutdown_server(&self.inner).await {
            errors.push(format!("failed to stop meeting endpoint: {error:#}"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("{}", errors.join("; "))
        }
    }

    async fn add_pal(&self, profile: PalProfile, addr: EndpointAddr) -> Result<()> {
        let endpoint_id = addr.id;
        if endpoint_id == self.inner.local_endpoint_id {
            bail!("cannot add your own endpoint as a Pal");
        }
        profile.validate()?;
        self.inner.pals.write().await.upsert(Pal {
            endpoint_id,
            profile,
        })?;
        let now = unix_now()?;
        self.inner
            .address_cache
            .write()
            .await
            .merge_from_addr(&endpoint_id, &addr, now);
        self.inner.address_cache.read().await.persist().await?;
        Ok(())
    }

    async fn resume_downloads_from(&self, remote: EndpointId) {
        if let Some(transfers) = &self.inner.transfers {
            transfers.resume_downloads_from(remote).await;
        }
    }

    async fn wake_request(&self, id: [u8; 16]) {
        if let Some(waiter) = self.inner.waiters.lock().await.get(&id) {
            waiter.notify_waiters();
        }
    }

    async fn wake_request_waiters(&self) {
        for waiter in self.inner.waiters.lock().await.values() {
            waiter.notify_waiters();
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
            Duration::from_secs(60),
            handle_connection(&self.inner, &connection),
        )
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                self.inner
                    .monitor
                    .log(format!("meeting request failed: {error:#}"));
                connection.close(403u32.into(), b"meeting request failed");
                Ok(())
            }
            Err(_) => {
                connection.close(0u32.into(), b"meeting request timed out");
                Ok(())
            }
        }
    }
}

async fn handle_connection(inner: &Arc<MeetingInner>, connection: &Connection) -> Result<()> {
    let (mut send, mut receive) = connection.accept_bi().await?;
    let request = receive_frame(&mut receive).await?;
    let response = match request {
        Request::Open {
            ticket_id, secret, ..
        } => {
            if let Some(ticket) = authenticated_ticket(inner, ticket_id, secret).await? {
                if !ticket_is_openable(&ticket, unix_now()?) {
                    Response::Rejected
                } else {
                    Response::Invite {
                        profile: inner.local_profile.clone(),
                    }
                }
            } else {
                Response::Rejected
            }
        }
        Request::Submit {
            ticket_id,
            secret,
            request_id,
            profile,
            main_addr,
            signature,
        } => {
            submit_request(
                inner, ticket_id, secret, request_id, profile, main_addr, signature,
            )
            .await?
        }
        Request::Ack {
            ticket_id,
            secret,
            request_id,
        } => {
            if let Some(ticket) = authenticated_ticket(inner, ticket_id, secret).await? {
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
    ticket_id: [u8; 16],
    secret: [u8; 32],
    request_id: [u8; 16],
    profile: PalProfile,
    main_addr: EndpointAddr,
    signature: Signature,
) -> Result<Response> {
    if let Some(existing) = inner.store.get_request(request_id).await? {
        if existing.ticket_id != ticket_id
            || authenticated_ticket(inner, ticket_id, secret)
                .await?
                .is_none()
        {
            return Ok(Response::Rejected);
        }
        return wait_for_decision(inner, existing).await;
    }

    let Some(ticket) = authenticated_ticket(inner, ticket_id, secret).await? else {
        return Ok(Response::Rejected);
    };
    if !ticket_is_openable(&ticket, unix_now()?) {
        return Ok(Response::Rejected);
    }
    let message = submit_signature_message(ticket_id, request_id);
    if main_addr.id.verify(&message, &signature).is_err() {
        return Ok(Response::Rejected);
    }
    profile.validate()?;
    let now = unix_now()?;
    match inner
        .store
        .insert_request(
            request_id,
            ticket_id,
            profile.clone(),
            main_addr,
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
                invitee_profile: profile,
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
    wait_for_decision(inner, request).await
}

async fn wait_for_decision(inner: &Arc<MeetingInner>, request: StoredRequest) -> Result<Response> {
    let request_id = request.request_id;
    let waiter = {
        let mut waiters = inner.waiters.lock().await;
        waiters
            .entry(request_id)
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    };
    let response = async {
        let notified = waiter.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let latest = inner
            .store
            .get_request(request_id)
            .await?
            .unwrap_or(request);
        if latest.state != "pending" {
            return decision_response(inner, latest).await;
        }
        if tokio::time::timeout(SUBMIT_WAIT, &mut notified)
            .await
            .is_err()
        {
            return Ok(Response::Pending);
        }
        let latest = inner
            .store
            .get_request(latest.request_id)
            .await?
            .ok_or_else(|| anyhow!("meeting request disappeared"))?;
        decision_response(inner, latest).await
    }
    .await;
    let mut waiters = inner.waiters.lock().await;
    if waiters
        .get(&request_id)
        .is_some_and(|stored| Arc::ptr_eq(stored, &waiter) && Arc::strong_count(stored) == 2)
    {
        waiters.remove(&request_id);
    }
    response
}

async fn decision_response(inner: &Arc<MeetingInner>, request: StoredRequest) -> Result<Response> {
    match request.state.as_str() {
        "accepted" => Ok(Response::Accepted {
            main_addr: inner.main_endpoint.addr(),
        }),
        "declined" => Ok(Response::Declined),
        _ => Ok(Response::Pending),
    }
}

async fn authenticated_ticket(
    inner: &MeetingInner,
    ticket_id: [u8; 16],
    secret: [u8; 32],
) -> Result<Option<StoredTicket>> {
    let ticket = inner.store.get_ticket(ticket_id).await?;
    match ticket {
        Some(ticket) if bool::from(ticket.secret.ct_eq(&secret)) => Ok(Some(ticket)),
        Some(ticket) => {
            let _ = ticket.secret.ct_eq(&secret);
            Ok(None)
        }
        None => {
            let _ = [0; 32].ct_eq(&secret);
            Ok(None)
        }
    }
}

fn ticket_is_openable(ticket: &StoredTicket, now: u64) -> bool {
    !ticket.closed && ticket.expires_at > now && ticket.uses_consumed < ticket.uses_total
}

fn summarize_ticket(
    ticket: StoredTicket,
    endpoint_id: Option<EndpointId>,
    now: u64,
) -> Result<TicketSummary> {
    let expired = ticket.expires_at <= now;
    let closed = ticket.closed || ticket.uses_consumed >= ticket.uses_total;
    let link = if expired || closed {
        None
    } else {
        endpoint_id
            .map(|endpoint_id| {
                InviteTicket {
                    v: TICKET_VERSION,
                    endpoint_id,
                    relay: ticket.relay_url.clone(),
                    ticket_id: ticket.ticket_id,
                    secret: ticket.secret,
                    expires_at: ticket.expires_at,
                }
                .encode_link()
            })
            .transpose()?
    };
    Ok(TicketSummary {
        ticket_id: hex::encode(ticket.ticket_id),
        label: ticket.label,
        link,
        created_at: ticket.created_at,
        expires_at: ticket.expires_at,
        expired,
        uses_total: ticket.uses_total,
        uses_consumed: ticket.uses_consumed,
        closed,
    })
}

async fn reconcile(inner: &Arc<MeetingInner>) -> Result<()> {
    let _lifecycle_lock = inner.lifecycle_lock.lock().await;
    reconcile_locked(inner).await
}

async fn reconcile_locked(inner: &Arc<MeetingInner>) -> Result<()> {
    let now = unix_now()?;
    {
        let _decision_lock = inner.decision_lock.lock().await;
        emit_expired_requests(inner, now).await?;
    }
    for waiter in inner.waiters.lock().await.values() {
        waiter.notify_waiters();
    }
    if inner.store.should_serve(now).await? {
        let service = MeetingService {
            inner: inner.clone(),
            maintenance: Mutex::new(None),
        };
        let _ = service.ensure_server(false).await?;
    } else {
        shutdown_server(inner).await?;
        inner.store.delete_meeting_key().await?;
    }
    Ok(())
}

async fn emit_expired_requests(inner: &Arc<MeetingInner>, now: u64) -> Result<()> {
    for request_id in inner.store.cleanup(now).await? {
        let _ = inner.events.send(MeetingEvent::RequestExpired {
            request_id: hex::encode(request_id),
        });
    }
    let inactive_tickets = inner.store.remove_inactive_tickets(now).await?;
    if !inactive_tickets.is_empty() {
        let summaries = inactive_tickets
            .into_iter()
            .map(|ticket| summarize_ticket(ticket, None, now))
            .collect::<Result<Vec<_>>>()?;
        let mut cached = inner.inactive_tickets.lock().await;
        for summary in summaries {
            let ticket_id = parse_id(&summary.ticket_id)?;
            cached.insert(ticket_id, summary);
        }
    }
    Ok(())
}

async fn shutdown_server(inner: &Arc<MeetingInner>) -> Result<()> {
    let server = inner.server.lock().await.take();
    if let Some(server) = server {
        let result = server.router.shutdown().await;
        server.endpoint.close().await;
        result.context("failed to stop meeting endpoint")?;
    }
    Ok(())
}

async fn resume_outgoing(inner: &Arc<MeetingInner>) -> Result<()> {
    for invite in inner.store.outgoing_invites().await? {
        spawn_outgoing(inner, invite).await;
    }
    Ok(())
}

async fn spawn_outgoing(inner: &Arc<MeetingInner>, invite: OutgoingInvite) {
    let task_inner = inner.clone();
    let task = tokio::spawn(async move {
        run_outgoing(&task_inner, invite).await;
    });
    inner.outgoing_tasks.lock().await.push(task);
}

async fn run_outgoing(inner: &Arc<MeetingInner>, invite: OutgoingInvite) {
    let ticket = match InviteTicket::decode_link(&invite.ticket) {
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
            match create_dialer_endpoint().await {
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
            Ok(Response::Accepted { main_addr }) => {
                match add_pal_to_storage(inner, invite.issuer_profile.clone(), main_addr).await {
                    Ok(()) => {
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
    let addr = EndpointAddr::new(ticket.endpoint_id).with_relay_url(ticket.relay.clone());
    let main_addr = inner.main_endpoint.addr();
    if inner.local_secret_key.public() != main_addr.id {
        bail!("main endpoint identity does not match the signing key");
    }
    let signature = inner
        .local_secret_key
        .sign(&submit_signature_message(ticket.ticket_id, request_id));
    let connection = endpoint
        .connect(addr, MEETING_ALPN)
        .await
        .context("failed to connect to meeting endpoint")?;
    let response = async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send_frame(
            &mut send,
            &Request::Submit {
                ticket_id: ticket.ticket_id,
                secret: ticket.secret,
                request_id,
                profile: inner.local_profile.clone(),
                main_addr,
                signature,
            },
        )
        .await?;
        send.finish()?;
        receive_frame_with_timeout(&mut receive, SUBMIT_READ_TIMEOUT).await
    }
    .await;
    connection.close(0u32.into(), b"meeting request complete");
    response
}

async fn send_ack(endpoint: &Endpoint, ticket: &InviteTicket, request_id: [u8; 16]) -> Result<()> {
    let addr = EndpointAddr::new(ticket.endpoint_id).with_relay_url(ticket.relay.clone());
    let connection = endpoint.connect(addr, MEETING_ALPN).await?;
    let response = async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send_frame(
            &mut send,
            &Request::Ack {
                ticket_id: ticket.ticket_id,
                secret: ticket.secret,
                request_id,
            },
        )
        .await?;
        send.finish()?;
        receive_frame(&mut receive).await
    }
    .await;
    connection.close(0u32.into(), b"meeting acknowledgement complete");
    match response? {
        Response::Ok => Ok(()),
        _ => bail!("meeting acknowledgement was rejected"),
    }
}

async fn add_pal_to_storage(
    inner: &MeetingInner,
    profile: PalProfile,
    addr: EndpointAddr,
) -> Result<()> {
    let endpoint_id = addr.id;
    if endpoint_id == inner.local_endpoint_id {
        bail!("cannot add your own endpoint as a Pal");
    }
    profile.validate()?;
    inner.pals.write().await.upsert(Pal {
        endpoint_id,
        profile,
    })?;
    inner
        .address_cache
        .write()
        .await
        .merge_from_addr(&endpoint_id, &addr, unix_now()?);
    inner.address_cache.read().await.persist().await?;
    if let Some(transfers) = &inner.transfers {
        transfers.resume_downloads_from(endpoint_id).await;
    }
    Ok(())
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

async fn create_dialer_endpoint() -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(SecretKey::generate())
        .clear_ip_transports()
        .relay_mode(RelayMode::Default)
        .bind()
        .await
        .context("failed to bind relay-only invite endpoint")?;
    if tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint.online())
        .await
        .is_err()
    {
        endpoint.close().await;
        bail!("invite endpoint did not reach a relay within 10 seconds");
    }
    Ok(endpoint)
}

async fn send_frame(send: &mut iroh::endpoint::SendStream, message: &impl Serialize) -> Result<()> {
    let bytes = postcard::to_allocvec(message)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("meeting message is too large");
    }
    let len = u32::try_from(bytes.len()).context("meeting message is too large")?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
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
        let mut length_bytes = [0; 4];
        receive.read_exact(&mut length_bytes).await?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > MAX_FRAME_LEN {
            bail!("invalid meeting message size");
        }
        let mut bytes = vec![0; length];
        receive.read_exact(&mut bytes).await?;
        Ok(postcard::from_bytes(&bytes)?)
    })
    .await
    .map_err(|_| anyhow!("meeting protocol read timed out"))?
}

fn submit_signature_message(ticket_id: [u8; 16], request_id: [u8; 16]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SUBMIT_SIGNATURE_DOMAIN.len() + 32);
    message.extend_from_slice(SUBMIT_SIGNATURE_DOMAIN);
    message.extend_from_slice(&ticket_id);
    message.extend_from_slice(&request_id);
    message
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

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut output = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    output
}

fn base32_decode(encoded: &str) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for byte in encoded.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => bail!("invalid meeting ticket encoding"),
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        bail!("invalid meeting ticket padding");
    }
    Ok(output)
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
    use crate::{address_cache::PeerAddressCache, pals::Pals};
    use std::path::PathBuf;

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
        let (events, _) = broadcast::channel(16);
        (
            Arc::new(MeetingInner {
                store: MeetingStore::open_in_memory().await.unwrap(),
                local_endpoint_id: endpoint.id(),
                local_secret_key: main_secret_key,
                main_endpoint: endpoint,
                local_profile: profile,
                pals,
                address_cache: cache,
                transfers: None,
                monitor: Monitor::default(),
                server: Mutex::new(None),
                lifecycle_lock: Mutex::new(()),
                inactive_tickets: Mutex::new(HashMap::new()),
                invite: Mutex::new(None),
                waiters: Mutex::new(HashMap::new()),
                decision_lock: Mutex::new(()),
                outgoing_tasks: Mutex::new(Vec::new()),
                events,
            }),
            root,
        )
    }

    fn test_ticket(id: [u8; 16], secret: [u8; 32], expiry: u64) -> StoredTicket {
        StoredTicket {
            ticket_id: id,
            secret,
            relay_url: "https://relay.example".parse().unwrap(),
            label: "test".to_owned(),
            created_at: 1,
            expires_at: expiry,
            uses_total: 1,
            uses_consumed: 0,
            closed: false,
        }
    }

    async fn wait_until_request_is_registered(inner: &MeetingInner, id: [u8; 16]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if inner.store.get_request(id).await.unwrap().is_some()
                    && inner.waiters.lock().await.contains_key(&id)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn ticket_link_round_trips_with_relay_only_addressing() {
        let ticket = InviteTicket {
            v: TICKET_VERSION,
            endpoint_id: SecretKey::generate().public(),
            relay: "https://relay.example".parse().unwrap(),
            ticket_id: [3; 16],
            secret: [4; 32],
            expires_at: 123,
        };
        let link = ticket.encode_link().unwrap();
        assert!(link.starts_with(TICKET_SCHEME));
        assert!(
            link[TICKET_SCHEME.len()..]
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        );
        assert_eq!(InviteTicket::decode_link(&link).unwrap(), ticket);
        assert!(InviteTicket::decode_link(&format!("{link}=")).is_err());
    }

    #[test]
    fn submit_signature_round_trips_and_is_bound_to_ticket_and_request() {
        let secret_key = SecretKey::generate();
        let ticket_id = [9; 16];
        let request_id = [10; 16];
        let signature = secret_key.sign(&submit_signature_message(ticket_id, request_id));
        let request = Request::Submit {
            ticket_id,
            secret: [11; 32],
            request_id,
            profile: PalProfile {
                display_name: "Invitee".to_owned(),
                about_me: String::new(),
                created_at: 1,
            },
            main_addr: EndpointAddr::new(secret_key.public()),
            signature,
        };
        let encoded = postcard::to_allocvec(&request).unwrap();
        let decoded: Request = postcard::from_bytes(&encoded).unwrap();
        let Request::Submit {
            ticket_id: decoded_ticket_id,
            request_id: decoded_request_id,
            main_addr,
            signature,
            ..
        } = decoded
        else {
            panic!("expected a Submit request");
        };
        assert_eq!(decoded_ticket_id, ticket_id);
        assert_eq!(decoded_request_id, request_id);
        assert!(
            main_addr
                .id
                .verify(&submit_signature_message(ticket_id, request_id), &signature)
                .is_ok()
        );
        assert!(
            main_addr
                .id
                .verify(&submit_signature_message(ticket_id, [12; 16]), &signature)
                .is_err()
        );
    }

    #[test]
    fn expired_ticket_summary_never_contains_a_link() {
        let summary = summarize_ticket(
            test_ticket([7; 16], [8; 32], 10),
            Some(SecretKey::generate().public()),
            10,
        )
        .unwrap();
        assert!(summary.expired);
        assert!(summary.link.is_none());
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
            .create_ticket(test_ticket([1; 16], [2; 32], i64::MAX as u64))
            .await
            .unwrap();
        inner
            .store
            .create_ticket(test_ticket([3; 16], [4; 32], 1))
            .await
            .unwrap();
        inner
            .store
            .create_ticket(test_ticket([5; 16], [6; 32], i64::MAX as u64))
            .await
            .unwrap();

        assert!(
            authenticated_ticket(&inner, [1; 16], [9; 32])
                .await
                .unwrap()
                .is_none()
        );
        let expired = authenticated_ticket(&inner, [3; 16], [4; 32])
            .await
            .unwrap()
            .unwrap();
        assert!(!ticket_is_openable(&expired, 2));
        let mut exhausted = authenticated_ticket(&inner, [5; 16], [6; 32])
            .await
            .unwrap()
            .unwrap();
        exhausted.uses_consumed = 1;
        assert!(!ticket_is_openable(&exhausted, 2));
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
            .create_ticket(test_ticket(ticket_id, [43; 32], now + 60))
            .await
            .unwrap();

        let claimed_key = SecretKey::generate();
        let other_key = SecretKey::generate();
        let response = submit_request(
            &inner,
            ticket_id,
            [43; 32],
            request_id,
            PalProfile {
                display_name: "Claimed profile".to_owned(),
                about_me: String::new(),
                created_at: now,
            },
            EndpointAddr::new(claimed_key.public()),
            other_key.sign(&submit_signature_message(ticket_id, request_id)),
        )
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
        let ticket_secret = [22; 32];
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
                        ticket_id,
                        secret: [attempt; 32],
                        request_id: [attempt; 16],
                    },
                )
                .await
                .unwrap();
                send.finish().unwrap();
                let response: Response = receive_frame(&mut receive).await.unwrap();
                assert!(matches!(response, Response::Rejected));
                connection.close(0u32.into(), b"test complete");
            }

            let connection = client.connect(server.addr(), MEETING_ALPN).await.unwrap();
            let (mut send, mut receive) = connection.open_bi().await.unwrap();
            send_frame(
                &mut send,
                &Request::Open {
                    ticket_id,
                    secret: ticket_secret,
                    request_id: [3; 16],
                },
            )
            .await
            .unwrap();
            send.finish().unwrap();
            let response: Response = receive_frame(&mut receive).await.unwrap();
            assert!(matches!(response, Response::Invite { .. }));
            connection.close(0u32.into(), b"test complete");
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
        let addr = EndpointAddr::new(invitee_secret_key.public());

        for (ticket_id, request_id, accept) in
            [([11; 16], [12; 16], true), ([13; 16], [14; 16], false)]
        {
            inner
                .store
                .create_ticket(test_ticket(ticket_id, [15; 32], now + 60))
                .await
                .unwrap();
            let request_inner = inner.clone();
            let request_profile = profile.clone();
            let request_addr = addr.clone();
            let request_signature =
                invitee_secret_key.sign(&submit_signature_message(ticket_id, request_id));
            let request = tokio::spawn(async move {
                submit_request(
                    &request_inner,
                    ticket_id,
                    [15; 32],
                    request_id,
                    request_profile,
                    request_addr,
                    request_signature,
                )
                .await
            });
            wait_until_request_is_registered(&inner, request_id).await;
            inner
                .store
                .decide_request(request_id, accept, unix_now().unwrap())
                .await
                .unwrap();
            let waiter = inner.waiters.lock().await.get(&request_id).unwrap().clone();
            waiter.notify_waiters();
            waiter.notify_one();
            let response = tokio::time::timeout(Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(matches!(
                (accept, response),
                (true, Response::Accepted { .. }) | (false, Response::Declined)
            ));

            if accept {
                assert!(matches!(
                    submit_request(
                        &inner,
                        ticket_id,
                        [15; 32],
                        request_id,
                        profile.clone(),
                        addr.clone(),
                        invitee_secret_key.sign(&submit_signature_message(ticket_id, request_id)),
                    )
                    .await
                    .unwrap(),
                    Response::Accepted { .. }
                ));
            }
        }
        inner.main_endpoint.close().await;
        drop(inner);
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}
