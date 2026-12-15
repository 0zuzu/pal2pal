use std::{
    future::Future,
    sync::{Mutex, MutexGuard},
};

use anyhow::{Result, anyhow};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, timeout_at},
};

#[derive(Debug)]
pub(crate) struct TaskSupervisor {
    shutdown: watch::Sender<bool>,
    tasks: Mutex<JoinSet<()>>,
    failures: Mutex<Vec<String>>,
}

impl TaskSupervisor {
    pub(crate) fn new() -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            shutdown,
            tasks: Mutex::new(JoinSet::new()),
            failures: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub(crate) fn cancel(&self) {
        self.shutdown.send_replace(true);
    }

    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) -> bool {
        let mut tasks = lock(&self.tasks);
        if *self.shutdown.borrow() {
            return false;
        }
        while let Some(result) = tasks.try_join_next() {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                lock(&self.failures).push(error.to_string());
            }
        }
        tasks.spawn(task);
        true
    }

    pub(crate) async fn shutdown_until(&self, deadline: Instant) -> Result<usize> {
        self.cancel();
        let mut tasks = std::mem::take(&mut *lock(&self.tasks));
        let mut aborted = 0;
        while !tasks.is_empty() {
            match timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) if error.is_cancelled() => {}
                Ok(Some(Err(error))) => lock(&self.failures).push(error.to_string()),
                Ok(None) => break,
                Err(_) => {
                    aborted = tasks.len();
                    tasks.abort_all();
                    break;
                }
            }
        }
        let failures = std::mem::take(&mut *lock(&self.failures));
        if failures.is_empty() {
            Ok(aborted)
        } else {
            Err(anyhow!(
                "supervised tasks failed during shutdown: {}",
                failures.join("; ")
            ))
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[tokio::test]
    async fn shutdown_cancels_cooperative_tasks_before_deadline() {
        let supervisor = TaskSupervisor::new();
        let completed = Arc::new(AtomicBool::new(false));
        let task_completed = completed.clone();
        let mut shutdown = supervisor.subscribe();
        assert!(supervisor.spawn(async move {
            let _ = shutdown.changed().await;
            task_completed.store(true, Ordering::Release);
        }));

        let aborted = supervisor
            .shutdown_until(Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(aborted, 0);
        assert!(completed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn shutdown_aborts_tasks_that_exceed_the_deadline() {
        let supervisor = TaskSupervisor::new();
        assert!(supervisor.spawn(std::future::pending()));

        let aborted = supervisor
            .shutdown_until(Instant::now() + std::time::Duration::from_millis(20))
            .await
            .unwrap();

        assert_eq!(aborted, 1);
    }
}
