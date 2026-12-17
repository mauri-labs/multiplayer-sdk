use crate::metrics::Metrics;
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{sync::Arc, time::Instant};
pub trait Rules: Send + 'static {
    fn advance(&mut self, now_ms: u64, dt_us: u32, events: &Value) -> Result<Option<Value>>;
    fn view(&mut self, seat: u32) -> Result<Value>;
    fn save(&mut self) -> Result<Vec<u8>>;
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schedule {
    #[serde(default)]
    pub checkpoint: bool,
    pub realtime: bool,
    pub wake_at_ms: Option<u64>,
}

pub struct Step {
    pub schedule: Option<Schedule>,
    pub outcome: Option<Value>,
    pub views: Vec<(usize, Value)>,
    pub checkpoint: Option<Vec<u8>>,
    pub event_buffer: Vec<Value>,
    pub seat_buffer: Vec<usize>,
}

use std::{future::Future, pin::Pin};
use tokio::sync::{Semaphore, mpsc, oneshot};

type Start = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()>>> + Send>;
type Work<I> = Box<dyn FnOnce(&mut I) -> bool + Send>;

/// Each lane runs guests cooperatively on a single named OS thread. Only
/// messages cross threads. At most one request per match can be in flight.
pub struct SimulationPool<I> {
    lanes: Vec<mpsc::Sender<Start>>,
    slots: Arc<Semaphore>,
    guest: std::marker::PhantomData<fn() -> I>,
}

pub struct Simulation<I> {
    work: Option<mpsc::Sender<Work<I>>>,
    // Keep the command loop alive until the last session has closed.
    _lane: mpsc::Sender<Start>,
}

impl<I: Rules> SimulationPool<I> {
    pub fn new(threads: usize, max_sessions: usize, cores: &[usize]) -> Result<Self> {
        ensure!(
            threads > 0 && (cores.is_empty() || cores.len() == threads),
            "invalid simulation layout"
        );
        ensure!(
            (1..=Semaphore::MAX_PERMITS).contains(&max_sessions),
            "invalid simulation capacity"
        );
        let mut lanes = Vec::with_capacity(threads);
        for index in 0..threads {
            let cpu = cores.get(index).copied();
            let (tx, mut rx) = mpsc::channel::<Start>(max_sessions);
            let (ready, started) = std::sync::mpsc::sync_channel(1);
            std::thread::Builder::new()
                .name(format!("arena-sim-{index}"))
                .spawn(move || {
                    let setup = || -> Result<_> {
                        if let Some(cpu) = cpu {
                            crate::affinity::pin(cpu)?;
                        }
                        Ok(tokio::runtime::Builder::new_current_thread().build()?)
                    };
                    let rt = match setup() {
                        Ok(rt) => rt,
                        Err(e) => {
                            let _ = ready.send(Err(e));
                            return;
                        }
                    };
                    let local = tokio::task::LocalSet::new();
                    if ready.send(Ok(())).is_err() {
                        return;
                    }
                    local.block_on(&rt, async move {
                        while let Some(start) = rx.recv().await {
                            tokio::task::spawn_local(start());
                        }
                    });
                })?;
            started.recv()??;
            lanes.push(tx);
        }
        Ok(Self {
            lanes,
            slots: Arc::new(Semaphore::new(max_sessions)),
            guest: std::marker::PhantomData,
        })
    }

    pub async fn open(
        &self,
        key: u64,
        init: impl FnOnce() -> Result<I> + Send + 'static,
    ) -> Result<Simulation<I>> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("simulation capacity reached"))?;
        let lane = &self.lanes[(key % self.lanes.len() as u64) as usize];
        let (tx, mut rx) = mpsc::channel::<Work<I>>(1);
        let (ready, started) = oneshot::channel();
        lane.send(Box::new(move || {
            Box::pin(async move {
                let _permit = permit;
                if ready.is_closed() {
                    return;
                }
                let mut instance = match init() {
                    Ok(instance) => instance,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                if ready.send(Ok(())).is_err() {
                    return;
                }
                while let Some(work) = rx.recv().await {
                    if !work(&mut instance) {
                        break;
                    }
                }
            })
        }))
        .await
        .map_err(|_| anyhow::anyhow!("simulation lane stopped"))?;
        started
            .await
            .map_err(|_| anyhow::anyhow!("guest initialization stopped"))??;
        Ok(Simulation {
            work: Some(tx),
            _lane: lane.clone(),
        })
    }
}

impl<I: Rules> Simulation<I> {
    /// Cancellation poisons the handle. A caller must never continue with
    /// a guest whose last mutation may have run without returning a result.
    #[allow(clippy::too_many_arguments)]
    pub async fn step(
        &mut self,
        metrics: Arc<Metrics>,
        owns: impl FnOnce() -> bool + Send + 'static,
        clock: i64,
        dt: u32,
        events: Vec<Value>,
        advance: bool,
        view_seats: Vec<usize>,
        seats: usize,
        save: bool,
        allow_marker: bool,
    ) -> Result<Step> {
        let tx = self
            .work
            .take()
            .ok_or_else(|| anyhow::anyhow!("simulation no longer usable"))?;
        let (reply, result) = oneshot::channel();
        tx.try_send(Box::new(move |instance| {
            if reply.is_closed() {
                return false;
            }
            let run = || -> Result<Step> {
                ensure!(owns(), "match ownership lost before guest step");
                let input = Value::Array(events);
                let outcome = if advance {
                    {
                        let start = Instant::now();
                        let outcome = instance.advance((clock / 1000) as u64, dt, &input);
                        metrics.step(start.elapsed());
                        outcome?
                    }
                } else {
                    None
                };
                let Value::Array(mut events) = input else {
                    unreachable!()
                };
                events.clear();
                if events.capacity() > 4096 {
                    events.shrink_to_fit();
                }
                let (schedule, outcome): (Option<Schedule>, _) = match outcome {
                    Some(mut v) if v.get("$arena").is_some() => {
                        let arena = v["$arena"].take();
                        (Some(serde_json::from_value(arena)?), None)
                    }
                    other => (None, other),
                };
                let views = if outcome.is_some() {
                    (0..seats)
                        .map(|seat| Ok((seat, instance.view(seat as u32)?)))
                        .collect::<Result<_>>()?
                } else {
                    view_seats
                        .iter()
                        .map(|&seat| Ok((seat, instance.view(seat as u32)?)))
                        .collect::<Result<_>>()?
                };
                let marked = allow_marker && schedule.as_ref().is_some_and(|s| s.checkpoint);
                let checkpoint = if (save || marked) && outcome.is_none() {
                    Some(instance.save()?)
                } else {
                    None
                };
                Ok(Step {
                    schedule,
                    outcome,
                    views,
                    checkpoint,
                    event_buffer: events,
                    seat_buffer: view_seats,
                })
            };
            let step = run();
            let healthy = step.is_ok();
            reply.send(step).is_ok() && healthy
        }))
        .map_err(|_| anyhow::anyhow!("simulation queue unavailable"))?;
        let step = result
            .await
            .map_err(|_| anyhow::anyhow!("guest step stopped"))??;
        self.work = Some(tx);
        Ok(step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::{self, ThreadId};

    struct Guest(ThreadId, Option<oneshot::Sender<ThreadId>>);
    impl Guest {
        fn init() -> Result<Self> {
            Ok(Self(thread::current().id(), None))
        }
    }
    impl Drop for Guest {
        fn drop(&mut self) {
            if let Some(tx) = self.1.take() {
                let _ = tx.send(thread::current().id());
            }
        }
    }
    impl Rules for Guest {
        fn advance(&mut self, _: u64, _: u32, events: &Value) -> Result<Option<Value>> {
            assert_eq!(self.0, thread::current().id());
            Ok(events.get(0).cloned())
        }
        fn view(&mut self, seat: u32) -> Result<Value> {
            assert_eq!(self.0, thread::current().id());
            Ok(Value::from(seat))
        }
        fn save(&mut self) -> Result<Vec<u8>> {
            assert_eq!(self.0, thread::current().id());
            Ok(vec![7])
        }
    }
    async fn drive(sim: &mut Simulation<Guest>, owns: bool, final_step: bool) -> Result<Step> {
        sim.step(
            Default::default(),
            move || owns,
            1000,
            10,
            if final_step {
                vec![Value::Bool(true)]
            } else {
                vec![]
            },
            true,
            vec![1],
            2,
            true,
            false,
        )
        .await
    }
    #[tokio::test]
    async fn lanes_keep_instance_local_until_destroyed() {
        let pool = SimulationPool::new(2, 2, &[]).unwrap();
        let (tx, rx) = oneshot::channel();
        let mut sim = pool
            .open(2, move || Ok(Guest(thread::current().id(), Some(tx))))
            .await
            .unwrap();
        let mut other = pool.open(1, Guest::init).await.unwrap();
        assert!(pool.open(3, Guest::init).await.is_err());
        for _ in 0..4 {
            let step = drive(&mut sim, true, false).await.unwrap();
            assert_eq!(step.views, vec![(1, Value::from(1))]);
            assert_eq!(step.checkpoint, Some(vec![7]));
        }
        let last = drive(&mut other, true, true).await.unwrap();
        assert_eq!(last.views.len(), 2);
        assert!(last.checkpoint.is_none());
        let (send, recv) = oneshot::channel();
        other
            .step(
                Default::default(),
                move || send.send(thread::current().id()).is_ok(),
                0,
                0,
                vec![],
                false,
                vec![],
                2,
                false,
                false,
            )
            .await
            .unwrap();
        drop(sim);
        let first = rx.await.unwrap();
        assert_ne!(first, recv.await.unwrap());
        assert_ne!(first, thread::current().id());
    }

    #[tokio::test]
    async fn lease_lost_and_panics_do_not_kill_neighbor() {
        let pool = SimulationPool::new(1, 4, &[]).unwrap();
        let mut a = pool.open(0, Guest::init).await.unwrap();
        let mut b = pool.open(0, Guest::init).await.unwrap();
        assert!(drive(&mut a, false, false).await.is_err());
        assert!(drive(&mut a, true, false).await.is_err());
        assert!(pool.open(0, || panic!("guest startup")).await.is_err());
        drive(&mut b, true, false).await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_step_cannot_be_reused() {
        let pool = SimulationPool::new(1, 2, &[]).unwrap();
        let mut a = pool.open(0, Guest::init).await.unwrap();
        let (go, wait) = std::sync::mpsc::channel();
        let (entered, started) = oneshot::channel();
        let mut work = Box::pin(a.step(
            Default::default(),
            move || {
                let _ = entered.send(());
                wait.recv_timeout(std::time::Duration::from_secs(3)).is_ok()
            },
            0,
            0,
            vec![],
            true,
            vec![],
            2,
            false,
            false,
        ));
        tokio::select! { _=started=>(), _=&mut work=>panic!("premature return") }
        drop(work);
        go.send(()).unwrap();
        assert!(drive(&mut a, true, false).await.is_err());
        let mut b = pool.open(0, Guest::init).await.unwrap();
        drive(&mut b, true, false).await.unwrap();
    }

    #[tokio::test]
    async fn step_returns_cleared_empty_buffers() {
        let pool = SimulationPool::new(1, 2, &[]).unwrap();
        let mut sim = pool.open(0, Guest::init).await.unwrap();
        let step = sim
            .step(
                Default::default(),
                move || true,
                1000,
                10,
                vec![],
                true,
                vec![],
                2,
                false,
                false,
            )
            .await
            .unwrap();
        assert!(step.event_buffer.is_empty());
        assert!(step.seat_buffer.is_empty());
    }

    #[tokio::test]
    async fn step_returns_buffers_for_arena_reuse() {
        let pool = SimulationPool::new(1, 2, &[]).unwrap();
        let mut sim = pool.open(0, Guest::init).await.unwrap();
        let mut events = vec![Value::Bool(true)];
        events.reserve(5000);
        let mut seats = vec![1usize];
        seats.reserve(5000);
        let first = sim
            .step(
                Default::default(),
                move || true,
                1000,
                10,
                events,
                true,
                seats,
                2,
                false,
                false,
            )
            .await
            .unwrap();
        assert!(first.event_buffer.is_empty());
        assert!(first.event_buffer.capacity() <= 4096);
        assert_eq!(first.seat_buffer, [1]);
        assert!(first.seat_buffer.capacity() >= 5000);

        events = first.event_buffer;
        seats = first.seat_buffer;
        events.push(Value::Bool(false));
        seats.push(0);

        let second = sim
            .step(
                Default::default(),
                move || true,
                2000,
                10,
                events,
                false,
                seats,
                2,
                false,
                false,
            )
            .await
            .unwrap();
        assert!(second.event_buffer.is_empty());
        assert_eq!(second.seat_buffer, [1, 0]);
        assert_eq!(second.views, vec![(1, Value::from(1)), (0, Value::from(0))]);
    }
}
