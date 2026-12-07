use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_tickets::{Ticket, endpoint::EndpointTicket};
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

use crate::{
    address_cache::PeerAddressCache,
    monitor::Monitor,
    pals::{Pal, PalProfile, Pals},
};

pub const ALPN: &[u8] = b"pal2pal/meeting/1";

const TICKET_PREFIX: &str = "pal2pal:";
const TICKET_TTL_SECS: u64 = 3 * 60 * 60; // 3 hours
const MAX_TICKET_LEN: usize = 512;
const MAX_FRAME_LEN: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const REJECT_CODE: u32 = 403;

#[derive(Debug)]
struct MeetingRuntime {
    secret: [u8; 16],
    expires_at: u64,
    remaining_uses: u64,
    active_sessions: u64,
}

#[derive(Debug)]
pub struct MeetingService {
    endpoint: Endpoint,
    router: Router,
    runtime: Arc<Mutex<MeetingRuntime>>,
}

#[derive(Clone, Debug)]
struct MeetingTicket {
    endpoint_addr: EndpointAddr,
    secret: [u8; 16],
    expires_at: u64,
}

#[derive(Debug, Deserialize, Serialize)]
enum MeetingMessage {
    Request {
        secret_hex: String,
        endpoint_addr: EndpointAddr,
        profile: PalProfile,
    },
    Offer {
        endpoint_addr: EndpointAddr,
        profile: PalProfile,
    },
    Commit,
    Complete,
    Rejected {
        reason: String,
    },
}

#[derive(Debug)]
struct MeetingProtocol {
    local_endpoint_id: EndpointId,
    local_endpoint_addr: EndpointAddr,
    local_profile: PalProfile,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    runtime: Arc<Mutex<MeetingRuntime>>,
    monitor: Monitor,
}

impl MeetingService {
    pub async fn start(
        local_endpoint_id: EndpointId,
        local_endpoint_addr: EndpointAddr,
        local_profile: PalProfile,
        pals: Arc<RwLock<Pals>>,
        address_cache: Arc<RwLock<PeerAddressCache>>,
        uses: u64,
        monitor: Monitor,
    ) -> Result<Self> {
        local_profile.validate()?;
        if uses == 0 {
            bail!("meeting ticket uses must be greater than zero");
        }

        let runtime = Arc::new(Mutex::new(MeetingRuntime {
            secret: new_secret(),
            expires_at: ticket_expiration()?,
            remaining_uses: uses,
            active_sessions: 0,
        }));
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::generate())
            .clear_ip_transports()
            .relay_mode(RelayMode::Default)
            .bind()
            .await
            .context("failed to bind relay-only meeting endpoint")?;
        let protocol = MeetingProtocol {
            local_endpoint_id,
            local_endpoint_addr,
            local_profile,
            pals: pals.clone(),
            address_cache,
            runtime: runtime.clone(),
            monitor,
        };
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, protocol)
            .spawn();
        endpoint.online().await;
        let _relay_url = endpoint
            .addr()
            .relay_urls()
            .next()
            .ok_or_else(|| anyhow!("meeting endpoint is not connected to a relay"))?;

        Ok(Self {
            endpoint,
            router,
            runtime,
        })
    }

    pub async fn ticket(&self) -> Result<String> {
        let runtime = self.runtime.lock().await;
        if runtime.remaining_uses <= runtime.active_sessions || runtime.expires_at <= unix_now()? {
            bail!("the meeting ticket has expired or has no uses remaining");
        }
        encode_ticket(&MeetingTicket {
            endpoint_addr: self.endpoint.addr(),
            secret: runtime.secret,
            expires_at: runtime.expires_at,
        })
    }

    pub async fn remaining_uses(&self) -> u64 {
        self.runtime.lock().await.remaining_uses
    }

    pub async fn set_uses(&self, uses: u64) -> Result<()> {
        if uses == 0 {
            bail!("meeting ticket uses must be greater than zero");
        }
        let mut runtime = self.runtime.lock().await;
        if runtime.active_sessions != 0 {
            bail!("cannot replace the meeting ticket while a request is in progress");
        }
        runtime.secret = new_secret();
        runtime.expires_at = ticket_expiration()?;
        runtime.remaining_uses = uses;
        Ok(())
    }

    pub async fn shutdown(self) -> Result<()> {
        let router_result = self.router.shutdown().await;
        self.endpoint.close().await;
        router_result.context("failed to shut down meeting protocol router")?;
        Ok(())
    }
}

pub async fn join(
    endpoint: &Endpoint,
    ticket: &str,
    local_endpoint_id: EndpointId,
    local_profile: PalProfile,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    monitor: Monitor,
) -> Result<()> {
    let ticket = decode_ticket(ticket)?;
    if ticket.expires_at <= unix_now()? {
        bail!("meeting ticket has expired");
    }
    local_profile.validate()?;

    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        join_inner(
            endpoint,
            ticket,
            local_endpoint_id,
            local_profile,
            pals,
            address_cache,
            monitor,
        ),
    )
    .await
    .map_err(|_| anyhow!("meeting protocol timed out"))?
}

async fn join_inner(
    endpoint: &Endpoint,
    ticket: MeetingTicket,
    local_endpoint_id: EndpointId,
    local_profile: PalProfile,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    monitor: Monitor,
) -> Result<()> {
    let connection = endpoint
        .connect(ticket.endpoint_addr.clone(), ALPN)
        .await
        .context("failed to connect to the meeting endpoint")?;
    if connection.remote_id() != ticket.endpoint_addr.id {
        bail!("the authenticated endpoint ID does not match the ticket");
    }

    let (mut send, mut receive) = connection
        .open_bi()
        .await
        .context("failed to open meeting protocol stream")?;
    send_message(
        &mut send,
        &MeetingMessage::Request {
            secret_hex: hex::encode(ticket.secret),
            endpoint_addr: endpoint.addr(),
            profile: local_profile,
        },
    )
    .await?;

    let offer = receive_message(&mut receive).await?;
    let (remote_endpoint_addr, remote_profile) = match offer {
        MeetingMessage::Offer {
            endpoint_addr,
            profile,
        } => (endpoint_addr, profile),
        MeetingMessage::Rejected { reason } => bail!("meeting rejected: {reason}"),
        _ => bail!("unexpected response from meeting endpoint"),
    };
    let remote_endpoint_id = remote_endpoint_addr.id;
    if remote_endpoint_id == local_endpoint_id {
        bail!("cannot add your own endpoint as a Pal");
    }
    remote_profile.validate()?;

    send_message(&mut send, &MeetingMessage::Commit).await?;
    send.finish()?;
    match receive_message(&mut receive).await? {
        MeetingMessage::Complete => {
            pals.write().await.upsert(Pal {
                endpoint_id: remote_endpoint_id,
                profile: remote_profile,
            })?;
            address_cache.write().await.merge_from_addr(
                &remote_endpoint_id,
                &remote_endpoint_addr,
                unix_now()?,
            );
            address_cache.read().await.persist().await?;
            monitor.log(format!("meeting completed remote={remote_endpoint_id}"));
            connection.close(0u32.into(), b"meeting complete");
            Ok(())
        }
        MeetingMessage::Rejected { reason } => bail!("meeting rejected: {reason}"),
        _ => bail!("unexpected response from meeting endpoint"),
    }
}

impl ProtocolHandler for MeetingProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let mut reserved = false;
        let mut committed = false;
        let outcome = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            self.handle(&connection, &mut reserved, &mut committed),
        )
        .await;

        if reserved && !committed {
            self.release_reservation().await;
        }

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                self.monitor.log(format!(
                    "meeting protocol failed remote={} error={error}",
                    connection.remote_id()
                ));
                connection.close(REJECT_CODE.into(), b"meeting failed");
                Ok(())
            }
            Err(_) => {
                self.monitor.log(format!(
                    "meeting protocol timed out remote={}",
                    connection.remote_id()
                ));
                connection.close(REJECT_CODE.into(), b"meeting timed out");
                Ok(())
            }
        }
    }
}

impl MeetingProtocol {
    async fn handle(
        &self,
        connection: &Connection,
        reserved: &mut bool,
        committed: &mut bool,
    ) -> Result<()> {
        if connection.alpn() != ALPN {
            bail!("unsupported ALPN");
        }

        let (mut send, mut receive) = connection
            .accept_bi()
            .await
            .context("failed to accept meeting protocol stream")?;

        let remote_id = connection.remote_id();
        let request = receive_message(&mut receive).await?;
        let (secret_hex, remote_endpoint_addr, remote_profile) = match request {
            MeetingMessage::Request {
                secret_hex,
                endpoint_addr,
                profile,
            } => (secret_hex, endpoint_addr, profile),
            _ => bail!("expected meeting request"),
        };
        let remote_endpoint_id = remote_endpoint_addr.id;
        if remote_endpoint_id != remote_id {
            bail!("the advertised endpoint ID does not match the authenticated peer");
        }
        if remote_endpoint_id == self.local_endpoint_id {
            send_message(
                &mut send,
                &MeetingMessage::Rejected {
                    reason: "cannot meet your own endpoint".to_owned(),
                },
            )
            .await?;
            send.finish()?;
            return Ok(());
        }
        remote_profile.validate()?;

        let Some(secret) = decode_secret(&secret_hex) else {
            bail!("invalid meeting secret");
        };
        if !self.reserve(&secret).await? {
            self.monitor.log(format!(
                "rejected meeting with invalid ticket remote={remote_id}"
            ));
            send_message(
                &mut send,
                &MeetingMessage::Rejected {
                    reason: "invalid, expired, or exhausted meeting ticket".to_owned(),
                },
            )
            .await?;
            send.finish()?;
            return Ok(());
        }
        *reserved = true;

        send_message(
            &mut send,
            &MeetingMessage::Offer {
                endpoint_addr: self.local_endpoint_addr.clone(),
                profile: self.local_profile.clone(),
            },
        )
        .await?;
        // Server-side failures close the connection; Rejected is only sent before Offer.
        expect_message(&mut receive, "commit", |message| {
            matches!(message, MeetingMessage::Commit)
        })
        .await?;

        self.commit(remote_endpoint_id, remote_endpoint_addr, remote_profile)
            .await?;
        *committed = true;
        send_message(&mut send, &MeetingMessage::Complete).await?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }

    async fn reserve(&self, provided_secret: &[u8; 16]) -> Result<bool> {
        let mut runtime = self.runtime.lock().await;
        let secret_ok = bool::from(runtime.secret.ct_eq(provided_secret));
        let time_ok = runtime.expires_at > unix_now()?;
        let uses_ok = runtime.remaining_uses > runtime.active_sessions;
        if !(secret_ok && time_ok && uses_ok) {
            return Ok(false);
        }
        runtime.active_sessions += 1;
        Ok(true)
    }

    async fn release_reservation(&self) {
        let mut runtime = self.runtime.lock().await;
        runtime.active_sessions = runtime.active_sessions.saturating_sub(1);
    }

    async fn commit(
        &self,
        remote_id: EndpointId,
        remote_addr: EndpointAddr,
        profile: PalProfile,
    ) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        if runtime.expires_at <= unix_now()? {
            bail!("meeting ticket expired before confirmation");
        }
        self.pals.write().await.upsert(Pal {
            endpoint_id: remote_id,
            profile,
        })?;
        self.address_cache
            .write()
            .await
            .merge_from_addr(&remote_id, &remote_addr, unix_now()?);
        self.address_cache.read().await.persist().await?;

        runtime.remaining_uses -= 1;
        runtime.active_sessions = runtime.active_sessions.saturating_sub(1);
        self.monitor.log(format!(
            "Pal authorized through meeting remote={remote_id} remaining_uses={}",
            runtime.remaining_uses
        ));
        Ok(())
    }
}

async fn expect_message(
    receive: &mut iroh::endpoint::RecvStream,
    expected: &str,
    predicate: impl FnOnce(&MeetingMessage) -> bool,
) -> Result<()> {
    let message = receive_message(receive).await?;
    if predicate(&message) {
        return Ok(());
    }
    bail!("expected {expected} message");
}

async fn send_message(
    send: &mut iroh::endpoint::SendStream,
    message: &MeetingMessage,
) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.len() > MAX_FRAME_LEN {
        bail!("meeting message is too large");
    }
    let len = u32::try_from(bytes.len()).context("meeting message is too large")?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

async fn receive_message(receive: &mut iroh::endpoint::RecvStream) -> Result<MeetingMessage> {
    let mut length_bytes = [0; 4];
    receive.read_exact(&mut length_bytes).await?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_LEN {
        bail!("invalid meeting message size");
    }
    let mut bytes = vec![0; length];
    receive.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn encode_ticket(ticket: &MeetingTicket) -> Result<String> {
    let endpoint_ticket = EndpointTicket::new(ticket.endpoint_addr.clone()).to_string();
    Ok(format!(
        "{TICKET_PREFIX}{}|{}|{}",
        ticket.expires_at,
        hex::encode(ticket.secret),
        endpoint_ticket
    ))
}

fn decode_ticket(ticket: &str) -> Result<MeetingTicket> {
    let payload = ticket
        .strip_prefix(TICKET_PREFIX)
        .ok_or_else(|| anyhow!("not a Pal2pal meeting ticket"))?;
    if payload.len() > MAX_TICKET_LEN {
        bail!("invalid meeting ticket size");
    }
    let mut parts = payload.splitn(3, '|');
    let expires_at = parts
        .next()
        .ok_or_else(|| anyhow!("meeting ticket is missing its expiration"))?
        .parse()
        .context("invalid meeting ticket expiration")?;
    let secret_hex = parts
        .next()
        .ok_or_else(|| anyhow!("meeting ticket is missing its secret"))?;
    let secret =
        decode_secret(secret_hex).ok_or_else(|| anyhow!("invalid meeting ticket secret"))?;
    let endpoint_ticket = parts
        .next()
        .ok_or_else(|| anyhow!("meeting ticket is missing its endpoint address"))?;
    let endpoint_addr = EndpointTicket::decode_string(endpoint_ticket)
        .context("invalid endpoint ticket in meeting ticket")?
        .endpoint_addr()
        .clone();

    Ok(MeetingTicket {
        endpoint_addr,
        secret,
        expires_at,
    })
}

fn decode_secret(secret_hex: &str) -> Option<[u8; 16]> {
    let mut secret = [0; 16];
    match hex::decode_to_slice(secret_hex, &mut secret) {
        Ok(()) => Some(secret),
        Err(_) => None,
    }
}

/// 16-byte random secret included in the ticket to confirm that the incoming connections come from the ticket.
fn new_secret() -> [u8; 16] {
    let mut secret = [0u8; 16];
    rand::rng().fill_bytes(&mut secret);
    secret
}

fn ticket_expiration() -> Result<u64> {
    unix_now()?
        .checked_add(TICKET_TTL_SECS)
        .ok_or_else(|| anyhow!("meeting ticket expiration overflow"))
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
