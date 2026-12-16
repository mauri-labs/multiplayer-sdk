//! Dedicated single-thread Tokio runtime host for an async UDP endpoint.
//! Setup may `tokio::spawn` accept tasks; dropping the guard cancels the
//! runtime and joins the OS thread so sockets release deterministically.

use anyhow::{Result, anyhow};
use std::{
    future::Future,
    thread::{self, JoinHandle},
};
use tokio::sync::{oneshot, watch};

/// RAII host for a named, optionally CPU-pinned current-thread Tokio runtime.
#[derive(Debug)]
pub struct EndpointLoop {
    _worker: Worker,
}

#[derive(Debug)]
struct Worker {
    shutdown: Option<watch::Sender<bool>>,
    join: Option<JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl EndpointLoop {
    /// Spawn a named OS thread, optionally pin it, run `setup` on a
    /// current-thread runtime, then keep driving spawned tasks until drop.
    /// Ready is signaled only after `setup` completes successfully.
    pub async fn start<F, Fut>(name: String, cpu: Option<usize>, setup: F) -> Result<Self>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + 'static,
    {
        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let join = thread::Builder::new().name(name).spawn(move || {
            if let Some(cpu) = cpu {
                if let Err(e) = crate::affinity::pin(cpu) {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            }
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.into()));
                    return;
                }
            };
            rt.block_on(async move {
                let wait_shutdown = |mut rx: watch::Receiver<bool>| async move {
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    result = setup() => match result {
                        Ok(()) => {
                            if ready_tx.send(Ok(())).is_err() {
                                return;
                            }
                            wait_shutdown(shutdown_rx).await;
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                        }
                    },
                    _ = wait_shutdown(shutdown_rx.clone()) => {
                        let _ = ready_tx.send(Err(anyhow!(
                            "endpoint loop cancelled during startup"
                        )));
                    }
                }
            });
        })?;

        // Joins and signals cancel if this future is dropped before ready.
        let pending = Worker {
            shutdown: Some(shutdown_tx),
            join: Some(join),
        };

        match ready_rx.await {
            Ok(Ok(())) => Ok(Self { _worker: pending }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(anyhow!("endpoint loop thread exited before ready")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::Duration,
    };
    #[tokio::test]
    async fn ready_only_after_setup() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = done.clone();
        let ep = EndpointLoop::start("ep-ready".into(), None, move || {
            let flag = flag;
            async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                flag.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .unwrap();
        assert!(done.load(Ordering::SeqCst));
        drop(ep);
    }

    #[tokio::test]
    async fn setup_error_propagates() {
        let err = EndpointLoop::start("ep-err".into(), None, || async {
            anyhow::bail!("setup failed")
        })
        .await;
        assert!(err.unwrap_err().to_string().contains("setup failed"));
    }

    #[tokio::test]
    async fn pin_error_propagates() {
        let err = EndpointLoop::start("ep-pin".into(), Some(usize::MAX), || async { Ok(()) }).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn spawned_tasks_run_until_drop() {
        let ticks = Arc::new(AtomicU64::new(0));
        let counter = ticks.clone();
        let ep = EndpointLoop::start("ep-spawn".into(), None, move || {
            let counter = counter;
            async move {
                tokio::spawn(async move {
                    loop {
                        counter.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                });
                Ok(())
            }
        })
        .await
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while ticks.load(Ordering::SeqCst) == 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let before = ticks.load(Ordering::SeqCst);
        assert!(before > 0);
        drop(ep);
        let frozen = ticks.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), frozen);
    }

    #[tokio::test]
    async fn drop_joins_without_leak() {
        let alive = Arc::new(AtomicBool::new(false));
        for i in 0..3 {
            let flag = alive.clone();
            let ep = EndpointLoop::start(format!("ep-drop-{i}"), None, move || {
                let flag = flag;
                async move {
                    flag.store(true, Ordering::SeqCst);
                    tokio::spawn(async {
                        loop {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                    });
                    Ok(())
                }
            })
            .await
            .unwrap();
            assert!(alive.load(Ordering::SeqCst));
            drop(ep);
            alive.store(false, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn cancel_during_startup() {
        let (entered_tx, entered_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            EndpointLoop::start("ep-cancel".into(), None, move || async move {
                let _ = entered_tx.send(());
                std::future::pending::<()>().await;
                Ok(())
            })
            .await
        });
        entered_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        // Thread must have joined; a fresh loop can start immediately.
        let ep = EndpointLoop::start("ep-cancel-2".into(), None, || async { Ok(()) })
            .await
            .unwrap();
        drop(ep);
    }
}
