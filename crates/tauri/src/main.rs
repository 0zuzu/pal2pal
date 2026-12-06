use std::sync::Arc;

use pal2pal_core::{Core, config::Config, identity, monitor::Monitor, pals::Pal};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;

#[derive(Default)]
struct AppState {
    core: Mutex<Option<Arc<Core>>>,
}

#[tauri::command]
async fn start_core(
    app: AppHandle,
    state: State<'_, AppState>,
    display_name: Option<String>,
) -> Result<String, String> {
    let mut core_state = state.core.lock().await;
    if core_state.is_none() {
        let monitor = Monitor::default();
        let mut events = monitor.subscribe();
        let core = Arc::new(
            Core::start_with_monitor(display_name.as_deref(), monitor)
                .await
                .map_err(|error| format!("{error:#}"))?,
        );
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(event) => {
                        if app.emit("core-event", event).is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                        let _ = app.emit("core-event-lagged", count);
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
    let core_state = state.core.lock().await;
    let core = core_state
        .as_ref()
        .ok_or_else(|| "core has not been started".to_owned())?;
    Ok(core.pals.read().await.list().to_vec())
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<Config, String> {
    let core_state = state.core.lock().await;
    let core = core_state
        .as_ref()
        .ok_or_else(|| "core has not been started".to_owned())?;
    Ok((*core.config.get()).clone())
}

#[tauri::command]
async fn set_preferred_ports(
    state: State<'_, AppState>,
    ipv4: u16,
    ipv6: u16,
) -> Result<(), String> {
    let core_state = state.core.lock().await;
    let core = core_state
        .as_ref()
        .ok_or_else(|| "core has not been started".to_owned())?;
    core.config
        .update(|config| {
            config.network.preferred_port_ipv4 = ipv4;
            config.network.preferred_port_ipv6 = ipv6;
        })
        .map_err(|error| format!("{error:#}"))
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            identity_exists,
            start_core,
            list_pals,
            get_config,
            set_preferred_ports
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Pal2Pal");
}
