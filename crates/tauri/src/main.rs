use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use iroh::EndpointId;
use pal2pal_core::{
    Core,
    chat::ChatMessage,
    config::Config,
    identity,
    meeting::{OpenInvite, PendingRequestSummary, TicketSummary},
    monitor::Monitor,
    pals::Pal,
    transfer::{DownloadState, OfferTicket, PathKind},
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

const TAURI_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Default)]
struct AppState {
    core: Mutex<Option<Arc<Core>>>,
    shutdown_started: AtomicBool,
    shutdown_complete: AtomicBool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareFileResult {
    name: String,
    size: u64,
    ticket: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SharedOfferRecord {
    id: String,
    name: String,
    size: u64,
    path: String,
    ticket: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TransferRecord {
    id: u64,
    from: String,
    name: String,
    size: u64,
    done: u64,
    status: String,
    error: Option<String>,
    destination: String,
    speed_bytes_per_sec: u64,
    path: String,
    rtt_ms: Option<f64>,
}

async fn running_core(state: &AppState) -> Result<Arc<Core>, String> {
    state
        .core
        .lock()
        .await
        .as_ref()
        .cloned()
        .ok_or_else(|| "core has not been started".to_owned())
}

#[tauri::command]
async fn start_core(
    app: AppHandle,
    state: State<'_, AppState>,
    display_name: Option<String>,
) -> Result<String, String> {
    let mut core_state = state.core.lock().await;
    if core_state.is_none() {
        if state.shutdown_started.load(Ordering::Acquire) {
            return Err("application is shutting down".to_owned());
        }
        let monitor = Monitor::default();
        let mut events = monitor.subscribe();
        let core = Arc::new(
            Core::start_with_monitor(display_name.as_deref(), monitor)
                .await
                .map_err(|error| format!("{error:#}"))?,
        );
        if state.shutdown_started.load(Ordering::Acquire) {
            *core_state = Some(core);
            return Err("application is shutting down".to_owned());
        }
        let mut chat_events = core.chat.subscribe();
        let mut meeting_events = core.meeting.subscribe();
        let monitor_app = app.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(event) => {
                        if monitor_app.emit("core-event", event).is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                        let _ = monitor_app.emit("core-event-lagged", count);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        let meeting_app = app.clone();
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
        let chat_app = app.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                match chat_events.recv().await {
                    Ok(event) => {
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
        *core_state = Some(core);
    }

    core_state
        .as_ref()
        .map(|core| core.endpoint.id().to_string())
        .ok_or_else(|| "core failed to initialize".to_owned())
}

#[tauri::command]
fn identity_exists() -> Result<bool, String> {
    identity::has_identity().map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_pals(state: State<'_, AppState>) -> Result<Vec<Pal>, String> {
    let core = running_core(&state).await?;
    Ok(core.pals.read().await.list().to_vec())
}

#[tauri::command]
async fn remove_pal(state: State<'_, AppState>, endpoint_id: String) -> Result<bool, String> {
    let remote = endpoint_id
        .parse::<EndpointId>()
        .map_err(|error| error.to_string())?;
    let core = running_core(&state).await?;
    core.remove_pal(remote)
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
    let core = running_core(&state).await?;
    core.meeting
        .create_ticket(label, uses, ttl)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_invite_tickets(state: State<'_, AppState>) -> Result<Vec<TicketSummary>, String> {
    let core = running_core(&state).await?;
    core.meeting
        .list_tickets()
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn cancel_invite_ticket(state: State<'_, AppState>, ticket_id: String) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.meeting
        .cancel_ticket(&ticket_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn pending_meeting_requests(
    state: State<'_, AppState>,
) -> Result<Vec<PendingRequestSummary>, String> {
    let core = running_core(&state).await?;
    core.meeting
        .pending_requests()
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn accept_meeting_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.meeting
        .accept(&request_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn decline_meeting_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.meeting
        .decline(&request_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn open_invite(state: State<'_, AppState>, ticket: String) -> Result<OpenInvite, String> {
    let core = running_core(&state).await?;
    core.meeting
        .open_invite(&ticket)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn accept_invite(state: State<'_, AppState>, handle: String) -> Result<String, String> {
    let core = running_core(&state).await?;
    core.meeting
        .accept_invite(&handle)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn decline_invite(state: State<'_, AppState>, handle: String) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.meeting
        .decline_invite(&handle)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn start_chat(state: State<'_, AppState>, endpoint_id: String) -> Result<(), String> {
    let remote = endpoint_id
        .parse::<EndpointId>()
        .map_err(|error| error.to_string())?;
    let core = running_core(&state).await?;
    core.chat
        .start_conversation(remote)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn send_chat_message(
    state: State<'_, AppState>,
    endpoint_id: String,
    body: String,
) -> Result<ChatMessage, String> {
    let remote = endpoint_id
        .parse::<EndpointId>()
        .map_err(|error| error.to_string())?;
    let core = running_core(&state).await?;
    core.chat
        .send_message(remote, body)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn get_chat_history(
    state: State<'_, AppState>,
    endpoint_id: String,
    limit: usize,
) -> Result<Vec<ChatMessage>, String> {
    let remote = endpoint_id
        .parse::<EndpointId>()
        .map_err(|error| error.to_string())?;
    let core = running_core(&state).await?;
    core.chat
        .history(remote, limit)
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn share_file(state: State<'_, AppState>, path: String) -> Result<ShareFileResult, String> {
    let core = running_core(&state).await?;
    let ticket = core
        .transfers
        .share(Path::new(&path))
        .await
        .map_err(|error| format!("{error:#}"))?;
    Ok(ShareFileResult {
        name: ticket.offer.name.clone(),
        size: ticket.offer.size,
        ticket: ticket.encode(),
    })
}

#[tauri::command]
async fn list_file_offers(state: State<'_, AppState>) -> Result<Vec<SharedOfferRecord>, String> {
    let core = running_core(&state).await?;
    let from = core.endpoint.id();
    Ok(core
        .transfers
        .offers()
        .into_iter()
        .map(|outgoing| SharedOfferRecord {
            id: pal2pal_core::transfer::short_offer_id(&outgoing.offer.id),
            name: outgoing.offer.name.clone(),
            size: outgoing.offer.size,
            path: outgoing.path.display().to_string(),
            ticket: OfferTicket {
                from: from.clone(),
                offer: outgoing.offer,
            }
            .encode(),
        })
        .collect())
}

#[tauri::command]
async fn revoke_file_offer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.transfers
        .unshare(&id)
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn start_file_download(
    state: State<'_, AppState>,
    ticket: String,
    destination: Option<String>,
) -> Result<u64, String> {
    let ticket = OfferTicket::decode(&ticket).map_err(|error| format!("{error:#}"))?;
    let destination = destination
        .filter(|destination| !destination.trim().is_empty())
        .map(PathBuf::from);
    let core = running_core(&state).await?;
    core.transfers
        .get(ticket, destination.as_deref())
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn list_transfers(state: State<'_, AppState>) -> Result<Vec<TransferRecord>, String> {
    let core = running_core(&state).await?;
    Ok(core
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
                id: download.id,
                from: download.from.to_string(),
                name: download.offer.name,
                size: download.offer.size,
                done: download.done,
                status: status.to_owned(),
                error,
                destination: download.dest.display().to_string(),
                speed_bytes_per_sec: download.speed_bytes_per_sec,
                path: path.to_owned(),
                rtt_ms: download.rtt.map(|rtt: Duration| rtt.as_secs_f64() * 1000.0),
            }
        })
        .collect())
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<Config, String> {
    let core = running_core(&state).await?;
    Ok((*core.config.get()).clone())
}

#[tauri::command]
async fn set_preferred_ports(
    state: State<'_, AppState>,
    ipv4: u16,
    ipv6: u16,
) -> Result<(), String> {
    let core = running_core(&state).await?;
    core.config
        .update(|config| {
            config.network.preferred_port_ipv4 = ipv4;
            config.network.preferred_port_ipv6 = ipv6;
        })
        .map_err(|error| format!("{error:#}"))
}

fn main() {
    let app = tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            identity_exists,
            start_core,
            list_pals,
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
            get_chat_history,
            share_file,
            list_file_offers,
            revoke_file_offer,
            start_file_download,
            list_transfers,
            get_config,
            set_preferred_ports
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
