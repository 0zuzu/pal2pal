use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pal2pal_core::{
    Core, CoreEventReceivers, LocalSession,
    chat::ChatMessage,
    config::Config,
    identity,
    meeting::{OpenInvite, PendingRequestSummary, TicketSummary},
    monitor::Monitor,
    pal_id::PalId,
    pals::PalProfile,
    storage::{MessageDirection, MessageStatus},
    transfer::{DownloadState, PathKind, SavedDownloadInfo},
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

const TAURI_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Default)]
struct AppState {
    local: Mutex<Option<Arc<LocalSession>>>,
    core: Mutex<Option<Arc<Core>>>,
    lifecycle: Mutex<()>,
    network_starting: AtomicBool,
    last_network_error: Mutex<Option<String>>,
    shutdown_started: AtomicBool,
    shutdown_complete: AtomicBool,
}

fn parse_pal_id(value: &str) -> Result<PalId, String> {
    value.parse().map_err(|_| "invalid Pal ID".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapSnapshot {
    profile: PalProfile,
    pals: Vec<pal2pal_core::app::PalSummary>,
    config: Config,
    auto_start_network: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkStatus {
    status: String,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkStartResult {
    started: bool,
    used_automatic_port_fallback: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ChatAttachmentRecord {
    grant_id: String,
    name: String,
    size: u64,
    media_type: String,
    width: Option<u32>,
    height: Option<u32>,
    preview_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ChatMessageRecord {
    id: String,
    pal_id: PalId,
    local_seq: i64,
    direction: MessageDirection,
    body: String,
    attachment: Option<ChatAttachmentRecord>,
    created_at: u64,
    status: MessageStatus,
    failure_reason: Option<String>,
}

impl ChatMessageRecord {
    fn new(message: ChatMessage, pal_id: PalId) -> Self {
        Self {
            id: message.id,
            pal_id,
            local_seq: message.local_seq,
            direction: message.direction,
            body: message.body,
            attachment: message.attachment.map(|attachment| ChatAttachmentRecord {
                grant_id: hex::encode(attachment.grant_id),
                name: attachment.name,
                size: attachment.size,
                media_type: attachment.media_type,
                width: attachment.width,
                height: attachment.height,
                preview_bytes: attachment.preview,
            }),
            created_at: message.created_at,
            status: message.status,
            failure_reason: message.failure_reason,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
enum ChatEventRecord {
    NewMessage(ChatMessageRecord),
    StatusChanged(ChatMessageRecord),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SharedOfferRecord {
    id: String,
    name: String,
    size: u64,
    path: String,
    available: bool,
    recipients: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TransferRecord {
    id: String,
    offer_id: String,
    from_pal_id: PalId,
    name: String,
    size: u64,
    done: Option<u64>,
    status: String,
    error: Option<String>,
    destination: String,
    speed_bytes_per_sec: u64,
    path: String,
    rtt_ms: Option<f64>,
    resumable: bool,
}

async fn running_local(state: &AppState) -> Result<Arc<LocalSession>, String> {
    state
        .local
        .lock()
        .await
        .as_ref()
        .cloned()
        .ok_or_else(|| "local session has not been loaded".to_owned())
}

async fn optional_core(state: &AppState) -> Option<Arc<Core>> {
    state.core.lock().await.as_ref().cloned()
}

async fn running_core(state: &AppState) -> Result<Arc<Core>, String> {
    optional_core(state)
        .await
        .ok_or_else(|| "Pal2Pal is offline; go online to use this action".to_owned())
}

async fn current_network_status(state: &AppState) -> NetworkStatus {
    if state.network_starting.load(Ordering::Acquire) {
        return NetworkStatus {
            status: "starting".to_owned(),
            error: None,
        };
    }
    if optional_core(state).await.is_some() {
        return NetworkStatus {
            status: "online".to_owned(),
            error: None,
        };
    }
    NetworkStatus {
        status: "offline".to_owned(),
        error: state.last_network_error.lock().await.clone(),
    }
}

async fn emit_network_status(app: &AppHandle, state: &AppState) {
    let status = current_network_status(state).await;
    let _ = app.emit("network-status", status);
}

fn forward_core_events(app: AppHandle, receivers: CoreEventReceivers, core: Arc<Core>) {
    let mut chat_events = receivers.chat;
    let chat_app = app.clone();
    let pals = core.pals.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            match chat_events.recv().await {
                Ok(event) => {
                    let (is_new, message) = match event {
                        pal2pal_core::chat::ChatEvent::NewMessage(message) => (true, message),
                        pal2pal_core::chat::ChatEvent::StatusChanged(message) => (false, message),
                    };
                    let pal_id = pals.read().await.id_for_endpoint(&message.peer);
                    let Some(pal_id) = pal_id else {
                        continue;
                    };
                    if is_new
                        && message.direction == MessageDirection::Incoming
                        && message
                            .attachment
                            .as_ref()
                            .is_some_and(|attachment| attachment.auto_downloadable())
                        && let Err(error) = core
                            .auto_download_chat_media_for_pal(pal_id, &message.id)
                            .await
                    {
                        core.monitor.log(format!(
                            "automatic media download failed pal={pal_id} message={} error={error:#}",
                            message.id
                        ));
                    }
                    let message = ChatMessageRecord::new(message, pal_id);
                    let event = if is_new {
                        ChatEventRecord::NewMessage(message)
                    } else {
                        ChatEventRecord::StatusChanged(message)
                    };
                    if chat_app.emit("chat-event", event).is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    let _ = chat_app.emit("chat-event-lagged", count);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let mut meeting_events = receivers.meeting;
    let meeting_app = app;
    tauri::async_runtime::spawn(async move {
        loop {
            match meeting_events.recv().await {
                Ok(event) => {
                    if meeting_app.emit("meeting-event", event).is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    let _ = meeting_app.emit("meeting-event-lagged", count);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

#[tauri::command]
async fn load_local_state(
    state: State<'_, AppState>,
    display_name: Option<String>,
) -> Result<Option<BootstrapSnapshot>, String> {
    let mut local_state = state.local.lock().await;
    if local_state.is_none() {
        let exists = identity::has_identity().map_err(|error| format!("{error:#}"))?;
        if !exists && display_name.is_none() {
            return Ok(None);
        }
        let local = LocalSession::open(display_name.as_deref(), Monitor::default())
            .await
            .map_err(|error| format!("{error:#}"))?;
        *local_state = Some(Arc::new(local));
    }
    let local = local_state
        .as_ref()
        .cloned()
        .ok_or_else(|| "local session failed to initialize".to_owned())?;
    drop(local_state);

    Ok(Some(BootstrapSnapshot {
        profile: local.local_profile.clone(),
        pals: local
            .list_pal_summaries()
            .await
            .map_err(|error| format!("{error:#}"))?,
        config: (*local.config.get()).clone(),
        auto_start_network: !(cfg!(debug_assertions)
            && std::env::var_os("PAL2PAL_OFFLINE_PREVIEW").is_some()),
    }))
}

#[tauri::command]
async fn start_network(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<NetworkStartResult, String> {
    let _lifecycle = state.lifecycle.lock().await;
    if optional_core(&state).await.is_some() {
        return Ok(NetworkStartResult {
            started: true,
            used_automatic_port_fallback: false,
        });
    }
    if state.shutdown_started.load(Ordering::Acquire) {
        return Err("application is shutting down".to_owned());
    }
    let local = running_local(&state).await?;
    state.network_starting.store(true, Ordering::Release);
    *state.last_network_error.lock().await = None;
    emit_network_status(&app, &state).await;

    match Core::start_network(local).await {
        Ok(mut core) => {
            let used_automatic_port_fallback = core.used_automatic_port_fallback();
            let event_receivers = match core.take_event_receivers() {
                Ok(receivers) => receivers,
                Err(error) => {
                    let error = format!("{error:#}");
                    let _ = core.shutdown().await;
                    state.network_starting.store(false, Ordering::Release);
                    *state.last_network_error.lock().await = Some(error.clone());
                    emit_network_status(&app, &state).await;
                    return Err(error);
                }
            };
            let core = Arc::new(core);
            forward_core_events(app.clone(), event_receivers, core.clone());
            *state.core.lock().await = Some(core);
            state.network_starting.store(false, Ordering::Release);
            emit_network_status(&app, &state).await;
            Ok(NetworkStartResult {
                started: true,
                used_automatic_port_fallback,
            })
        }
        Err(error) => {
            let error = format!("{error:#}");
            state.network_starting.store(false, Ordering::Release);
            *state.last_network_error.lock().await = Some(error.clone());
            emit_network_status(&app, &state).await;
            Err(error)
        }
    }
}

#[tauri::command]
async fn stop_network(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let _lifecycle = state.lifecycle.lock().await;
    state.network_starting.store(false, Ordering::Release);
    let core = state.core.lock().await.take();
    let result = if let Some(core) = core {
        core.shutdown().await.map_err(|error| format!("{error:#}"))
    } else {
        Ok(())
    };
    emit_network_status(&app, &state).await;
    result
}

#[tauri::command]
async fn get_network_status(state: State<'_, AppState>) -> Result<NetworkStatus, String> {
    Ok(current_network_status(&state).await)
}

#[tauri::command]
async fn list_pal_summaries(
    state: State<'_, AppState>,
) -> Result<Vec<pal2pal_core::app::PalSummary>, String> {
    running_local(&state)
        .await?
        .list_pal_summaries()
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn remove_pal(state: State<'_, AppState>, pal_id: String) -> Result<bool, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .remove_pal_id(pal_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn create_invite_ticket(
    state: State<'_, AppState>,
    label: String,
    uses: u64,
    ttl: u64,
) -> Result<TicketSummary, String> {
    running_core(&state)
        .await?
        .meeting
        .create_ticket(label, uses, ttl)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_invite_tickets(state: State<'_, AppState>) -> Result<Vec<TicketSummary>, String> {
    running_core(&state)
        .await?
        .meeting
        .list_tickets()
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn cancel_invite_ticket(state: State<'_, AppState>, ticket_id: String) -> Result<(), String> {
    running_core(&state)
        .await?
        .meeting
        .cancel_ticket(&ticket_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn pending_meeting_requests(
    state: State<'_, AppState>,
) -> Result<Vec<PendingRequestSummary>, String> {
    running_core(&state)
        .await?
        .meeting
        .pending_requests()
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn accept_meeting_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<Option<PalId>, String> {
    running_core(&state)
        .await?
        .meeting
        .accept(&request_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn decline_meeting_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<(), String> {
    running_core(&state)
        .await?
        .meeting
        .decline(&request_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn open_invite(state: State<'_, AppState>, ticket: String) -> Result<OpenInvite, String> {
    running_core(&state)
        .await?
        .meeting
        .open_invite(&ticket)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn accept_invite(state: State<'_, AppState>, handle: String) -> Result<String, String> {
    running_core(&state)
        .await?
        .meeting
        .accept_invite(&handle)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn decline_invite(state: State<'_, AppState>, handle: String) -> Result<(), String> {
    running_core(&state)
        .await?
        .meeting
        .decline_invite(&handle)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn start_chat(state: State<'_, AppState>, pal_id: String) -> Result<(), String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .start_chat_with_pal(pal_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn send_chat_message(
    state: State<'_, AppState>,
    pal_id: String,
    body: String,
) -> Result<ChatMessageRecord, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .send_chat_message_to_pal(pal_id, body)
        .await
        .map(|message| ChatMessageRecord::new(message, pal_id))
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn send_file_attachment(
    state: State<'_, AppState>,
    pal_id: String,
    path: String,
) -> Result<ChatMessageRecord, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .send_file_attachment_to_pal(pal_id, Path::new(&path))
        .await
        .map(|message| ChatMessageRecord::new(message, pal_id))
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn send_chat_media(
    state: State<'_, AppState>,
    pal_id: String,
    name: String,
    media_type: String,
    bytes: Vec<u8>,
    width: Option<u32>,
    height: Option<u32>,
    preview_bytes: Option<Vec<u8>>,
) -> Result<ChatMessageRecord, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .send_media_attachment_to_pal(
            pal_id,
            name,
            media_type,
            bytes,
            width,
            height,
            preview_bytes,
        )
        .await
        .map(|message| ChatMessageRecord::new(message, pal_id))
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn start_chat_attachment_download(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
    destination: Option<String>,
) -> Result<u64, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    let destination = destination
        .filter(|destination| !destination.trim().is_empty())
        .map(PathBuf::from);
    running_core(&state)
        .await?
        .download_chat_attachment_for_pal(pal_id, &message_id, destination.as_deref())
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn read_outgoing_chat_media(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
) -> Result<Option<Vec<u8>>, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .read_outgoing_chat_media_for_pal(pal_id, &message_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn read_incoming_chat_media(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
) -> Result<Option<Vec<u8>>, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .read_incoming_chat_media_for_pal(pal_id, &message_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn has_cached_chat_attachment(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
) -> Result<bool, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .has_cached_chat_attachment_for_pal(pal_id, &message_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn download_chat_media_to_cache(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
) -> Result<Option<u64>, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .download_chat_media_to_cache_for_pal(pal_id, &message_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn save_chat_attachment(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
    destination: String,
) -> Result<Option<u64>, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .save_chat_attachment_for_pal(pal_id, &message_id, Path::new(&destination))
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn share_chat_attachment(
    state: State<'_, AppState>,
    source_pal_id: String,
    message_id: String,
    target_pal_id: String,
) -> Result<ChatMessageRecord, String> {
    let source_pal_id = parse_pal_id(&source_pal_id)?;
    let target_pal_id = parse_pal_id(&target_pal_id)?;
    running_core(&state)
        .await?
        .share_cached_chat_attachment_to_pal(source_pal_id, &message_id, target_pal_id)
        .await
        .map(|message| ChatMessageRecord::new(message, target_pal_id))
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn retry_chat_message(
    state: State<'_, AppState>,
    pal_id: String,
    message_id: String,
) -> Result<(), String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_core(&state)
        .await?
        .retry_chat_message_for_pal(pal_id, &message_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn get_chat_history(
    state: State<'_, AppState>,
    pal_id: String,
    before_local_seq: Option<i64>,
    limit: usize,
) -> Result<Vec<ChatMessageRecord>, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_local(&state)
        .await?
        .chat_history_for_pal(pal_id, before_local_seq, limit)
        .await
        .map(|messages| {
            messages
                .into_iter()
                .map(|message| ChatMessageRecord::new(message, pal_id))
                .collect()
        })
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn mark_chat_read(
    state: State<'_, AppState>,
    pal_id: String,
    through_local_seq: i64,
) -> Result<i64, String> {
    let pal_id = parse_pal_id(&pal_id)?;
    running_local(&state)
        .await?
        .mark_chat_read_for_pal(pal_id, through_local_seq)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_file_offers(state: State<'_, AppState>) -> Result<Vec<SharedOfferRecord>, String> {
    let active_offer_ids = optional_core(&state).await.map(|core| {
        core.transfers
            .offers()
            .into_iter()
            .filter(|outgoing| outgoing.file_unchanged())
            .map(|outgoing| pal2pal_core::transfer::short_offer_id(&outgoing.offer.id))
            .collect::<HashSet<_>>()
    });
    let local = running_local(&state).await?;
    let saved = local
        .saved_offers()
        .await
        .map_err(|error| format!("{error:#}"))?;
    let pals = local.list_pals().await;
    Ok(saved
        .into_iter()
        .map(|offer| {
            let available = active_offer_ids
                .as_ref()
                .map_or(offer.available, |active| active.contains(&offer.id));
            SharedOfferRecord {
                id: offer.id,
                name: offer.name,
                size: offer.size,
                path: offer.path.display().to_string(),
                available,
                recipients: display_recipient_names(&offer.recipients, &pals),
            }
        })
        .collect())
}

fn display_recipient_names(recipients: &[PalId], pals: &[pal2pal_core::pals::Pal]) -> Vec<String> {
    let names = pals
        .iter()
        .map(|pal| (pal.pal_id, pal.profile.display_name.as_str()))
        .collect::<HashMap<_, _>>();
    recipients
        .iter()
        .map(|pal_id| {
            names
                .get(pal_id)
                .map(|name| (*name).to_owned())
                .unwrap_or_else(|| "Removed Pal".to_owned())
        })
        .collect()
}

#[tauri::command]
async fn revoke_file_offer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    running_core(&state)
        .await?
        .transfers
        .unshare(&id)
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_transfers(state: State<'_, AppState>) -> Result<Vec<TransferRecord>, String> {
    if let Some(core) = optional_core(&state).await {
        return Ok(core
            .transfers
            .downloads()
            .into_iter()
            .map(|download| {
                let (status, error) = match download.state {
                    DownloadState::Starting => ("starting", None),
                    DownloadState::Downloading => ("downloading", None),
                    DownloadState::Exporting => ("saving", None),
                    DownloadState::Completed => ("completed", None),
                    DownloadState::Failed(reason) => ("failed", Some(reason)),
                };
                let path = match download.path_kind {
                    PathKind::Direct => "direct",
                    PathKind::Relay => "relay",
                    PathKind::Unknown => "unknown",
                };
                TransferRecord {
                    id: download.id.to_string(),
                    offer_id: hex::encode(download.offer.id),
                    from_pal_id: download.from,
                    name: download.offer.name,
                    size: download.offer.size,
                    done: Some(download.done),
                    status: status.to_owned(),
                    error,
                    destination: download.dest.display().to_string(),
                    speed_bytes_per_sec: download.speed_bytes_per_sec,
                    path: path.to_owned(),
                    rtt_ms: download.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
                    resumable: status != "completed",
                }
            })
            .collect());
    }
    running_local(&state)
        .await?
        .saved_downloads()
        .await
        .map(|downloads| downloads.into_iter().map(TransferRecord::from).collect())
        .map_err(|error| format!("{error:#}"))
}

impl From<SavedDownloadInfo> for TransferRecord {
    fn from(download: SavedDownloadInfo) -> Self {
        Self {
            id: download.id,
            offer_id: download.offer_id,
            from_pal_id: download.from,
            name: download.name,
            size: download.size,
            done: None,
            status: "paused".to_owned(),
            error: None,
            destination: download.destination.display().to_string(),
            speed_bytes_per_sec: 0,
            path: "unknown".to_owned(),
            rtt_ms: None,
            resumable: true,
        }
    }
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<Config, String> {
    Ok((*running_local(&state).await?.config.get()).clone())
}

#[tauri::command]
async fn set_preferred_port(state: State<'_, AppState>, port: u16) -> Result<(), String> {
    let local = running_local(&state).await?;
    local
        .config
        .update(|config| config.network.preferred_port = port)
        .map_err(|error| format!("{error:#}"))
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                if let Err(error) = window.unminimize() {
                    eprintln!("failed to restore existing Pal2Pal window: {error}");
                }
                if let Err(error) = window.show() {
                    eprintln!("failed to show existing Pal2Pal window: {error}");
                }
                if let Err(error) = window.set_focus() {
                    eprintln!("failed to focus existing Pal2Pal window: {error}");
                }
            } else {
                eprintln!("could not find the existing Pal2Pal window");
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            load_local_state,
            start_network,
            stop_network,
            get_network_status,
            list_pal_summaries,
            remove_pal,
            create_invite_ticket,
            list_invite_tickets,
            cancel_invite_ticket,
            pending_meeting_requests,
            accept_meeting_request,
            decline_meeting_request,
            open_invite,
            accept_invite,
            decline_invite,
            start_chat,
            send_chat_message,
            send_file_attachment,
            send_chat_media,
            start_chat_attachment_download,
            read_outgoing_chat_media,
            read_incoming_chat_media,
            has_cached_chat_attachment,
            download_chat_media_to_cache,
            save_chat_attachment,
            share_chat_attachment,
            retry_chat_message,
            get_chat_history,
            mark_chat_read,
            list_file_offers,
            revoke_file_offer,
            list_transfers,
            get_config,
            set_preferred_port
        ])
        .build(tauri::generate_context!())
        .expect("failed to build Pal2Pal");
    app.run(|app_handle, event| {
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            let state = app_handle.state::<AppState>();
            if state.shutdown_complete.load(Ordering::Acquire) {
                return;
            }
            api.prevent_exit();
            if state
                .shutdown_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let app_handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app_handle.state::<AppState>();
                    let deadline = tokio::time::Instant::now() + TAURI_SHUTDOWN_TIMEOUT;
                    match tokio::time::timeout_at(deadline, async {
                        let core = state.core.lock().await.take();
                        if let Some(core) = core {
                            core.shutdown()
                                .await
                                .map_err(|error| format!("{error:#}"))?;
                        }
                        state.local.lock().await.take();
                        Ok::<(), String>(())
                    })
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            eprintln!("failed to shut down Pal2Pal core: {error}");
                        }
                        Err(_) => {
                            eprintln!("Pal2Pal shutdown exceeded its deadline");
                        }
                    }
                    state.shutdown_complete.store(true, Ordering::Release);
                    app_handle.exit(0);
                });
            }
        }
    });
}
