use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use tokio::sync::{
    broadcast,
    mpsc::{Sender, error::TrySendError},
};

#[cfg(windows)]
use anyhow::Context;
#[cfg(windows)]
use std::{
    io::Write,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
#[cfg(windows)]
use tokio::sync::mpsc::{self, Receiver};

#[cfg(windows)]
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
struct MonitorSession {
    id: u64,
    sender: Sender<String>,
}

#[derive(Clone, Debug)]
pub struct Monitor {
    sender: Arc<Mutex<Option<MonitorSession>>>,
    events: broadcast::Sender<String>,
}

impl Default for Monitor {
    fn default() -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            sender: Arc::default(),
            events,
        }
    }
}

impl Monitor {
    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.events.subscribe()
    }

    pub fn is_active(&self) -> bool {
        self.sender
            .lock()
            .map(|sender| sender.is_some())
            .unwrap_or_else(|poisoned| poisoned.into_inner().is_some())
    }

    pub fn log(&self, message: impl Into<String>) {
        let message = message.into();
        let _ = self.events.send(message.clone());
        let sender = match self.sender.lock() {
            Ok(sender) => sender.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let Some(session) = sender else {
            return;
        };

        if matches!(
            session.sender.try_send(message),
            Err(TrySendError::Closed(_))
        ) {
            clear_session(&self.sender, session.id);
        }
    }

    pub fn open_console(&self) -> Result<()> {
        let mut current_sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current_sender.is_some() {
            bail!("monitor console is already open");
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;

            const CREATE_NEW_CONSOLE: u32 = 0x00000010;
            let mut child = Command::new(std::env::current_exe()?)
                .arg("--monitor")
                .stdin(Stdio::piped())
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn()
                .context("failed to open the monitoring console")?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| anyhow::anyhow!("monitor console input pipe was not created"))?;
            let (sender, receiver) = mpsc::channel(256);
            let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
            *current_sender = Some(MonitorSession {
                id: session_id,
                sender,
            });
            drop(current_sender);

            let writer_state = Arc::clone(&self.sender);
            tokio::task::spawn_blocking(move || {
                write_monitor_logs(stdin, receiver);
                clear_session(&writer_state, session_id);
            });

            let watcher_state = Arc::clone(&self.sender);
            tokio::task::spawn_blocking(move || {
                watch_monitor_process(child);
                clear_session(&watcher_state, session_id);
            });
            self.log("connection monitoring started");
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = &mut current_sender;
            bail!("opening a separate monitoring console is currently supported only on Windows")
        }
    }

    pub fn stop(&self) {
        self.sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }
}

fn clear_session(state: &Mutex<Option<MonitorSession>>, session_id: u64) {
    let mut current = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if current
        .as_ref()
        .is_some_and(|session| session.id == session_id)
    {
        current.take();
    }
}

#[cfg(windows)]
fn write_monitor_logs(mut stdin: std::process::ChildStdin, mut receiver: Receiver<String>) {
    while let Some(message) = receiver.blocking_recv() {
        if writeln!(stdin, "{message}").is_err() {
            break;
        }
    }
}

#[cfg(windows)]
fn watch_monitor_process(mut child: Child) {
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

pub async fn run_monitor() -> Result<()> {
    use tokio::io::AsyncBufReadExt;

    println!("Pal2pal connection monitor");
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_messages_are_available_to_event_subscribers() {
        let monitor = Monitor::default();
        let mut events = monitor.subscribe();

        monitor.log("connected");

        assert_eq!(events.try_recv().unwrap(), "connected");
    }
}
