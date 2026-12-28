//! Local process lanes for deterministic simulation. The gateway retains the
//! committed checkpoint. Each request includes all state, so losing a pipe
//! cannot lose accepted input or leave a writable replica behind.
use crate::authority::{Authority, Owner};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::Mutex,
    time::timeout,
};

const MAX: usize = 1024 * 1024;
const MAX_IPC_DEPTH: usize = 48;
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Step<S, C> {
    owner: Owner,
    tick: u64,
    sequence: u64,
    state: S,
    input: C,
}
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ResultFrame<S, R> {
    owner: Owner,
    tick: u64,
    sequence: u64,
    state: S,
    result: R,
}
pub(crate) fn length(n: usize) -> io::Result<u32> {
    if n > MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversize worker frame",
        ));
    }
    Ok(n as u32)
}
fn encode_named<T: Serialize + ?Sized>(value: &T) -> io::Result<Vec<u8>> {
    let bytes = rmp_serde::to_vec_named(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    length(bytes.len())?;
    Ok(bytes)
}
fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    length(bytes.len())?;
    let mut de = rmp_serde::Deserializer::new(std::io::Cursor::new(bytes));
    de.set_max_depth(MAX_IPC_DEPTH);
    let value = T::deserialize(&mut de)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if de.position() != bytes.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing messagepack bytes",
        ));
    }
    Ok(value)
}
/// Run in a dedicated child before starting network services. The callback
/// must be deterministic and side-effect free because a failed step can retry.
pub fn serve<S, C, R>(apply: fn(&mut S, C) -> R) -> io::Result<()>
where
    S: Serialize + DeserializeOwned,
    C: DeserializeOwned,
    R: Serialize,
{
    serve_frames(|bytes| {
        let Step {
            owner,
            tick,
            sequence,
            mut state,
            input,
        }: Step<S, C> = decode_exact(bytes)?;
        let result = apply(&mut state, input);
        encode_named(&ResultFrame {
            owner,
            tick,
            sequence,
            state,
            result,
        })
    })
}

pub(crate) fn serve_frames(mut reply: impl FnMut(&[u8]) -> io::Result<Vec<u8>>) -> io::Result<()> {
    let mut reader = io::stdin().lock();
    let mut writer = io::stdout().lock();
    let mut request = Vec::new();
    loop {
        let mut size = [0u8; 4];
        if reader.read(&mut size[..1])? == 0 {
            return Ok(());
        }
        reader.read_exact(&mut size[1..])?;
        let n = u32::from_be_bytes(size) as usize;
        length(n)?;
        request.resize(n, 0);
        reader.read_exact(&mut request)?;
        let bytes = reply(&request)?;
        writer.write_all(&length(bytes.len())?.to_be_bytes())?;
        writer.write_all(&bytes)?;
        writer.flush()?;
    }
}
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
enum Channel {
    Local(Child),
    #[cfg(feature = "remote")]
    Remote(Box<crate::remote::Socket>),
}
// Simulation requests carry a complete checkpoint. Equivalent sockets on
// the same host can process them independently. Dictionary traffic stays pinned.
#[derive(Default)]
struct Routes {
    groups: Vec<(Vec<u64>, AtomicU64)>,
}
impl Routes {
    #[cfg(any(feature = "remote", test))]
    fn new(addresses: &[String]) -> Self {
        let mut routes = Self::default();
        for (i, addr) in addresses.iter().enumerate() {
            let lanes = match routes
                .groups
                .iter_mut()
                .find(|(v, _)| addresses[v[0] as usize - 1] == *addr)
            {
                Some((v, _)) => v,
                None => {
                    routes.groups.push(Default::default());
                    &mut routes.groups.last_mut().unwrap().0
                }
            };
            lanes.push(i as u64 + 1);
        }
        routes
    }
    fn select(&self, owner: u64) -> u64 {
        if self.groups.is_empty() {
            return owner;
        }
        let Some((lanes, next)) = self.groups.get(owner.wrapping_sub(1) as usize) else {
            return 0;
        };
        lanes[next.fetch_add(1, Relaxed) as usize % lanes.len()]
    }
}
#[test]
fn simulation_routes_keep_endpoint_identity() {
    let r = Routes::new(&["a".into(), "b".into(), "a".into()]);
    assert_eq!(
        [
            r.select(1),
            r.select(2),
            r.select(1),
            r.select(1),
            r.select(3)
        ],
        [1, 2, 3, 1, 0]
    );
    assert_eq!(Routes::default().select(2), 2);
}
pub struct Pool {
    routes: Routes,
    #[cfg(feature = "remote")]
    remote: Vec<crate::remote::Lane>,
    counters: [AtomicU64; 6],
    simulation: [AtomicU64; 7],
    program: PathBuf,
    argument: String,
    lanes: Vec<Mutex<Option<(Channel, crate::dictionary::Dictionary)>>>,
    deadline: Duration,
}
struct SimulationSample<'a> {
    pool: &'a Pool,
    start: Instant,
    open: bool,
}
impl SimulationSample<'_> {
    fn new(pool: &Pool) -> SimulationSample<'_> {
        SimulationSample {
            pool,
            start: Instant::now(),
            open: true,
        }
    }
    fn close(&mut self) {
        if self.open {
            self.open = false;
            self.pool.simulation_latency(self.start.elapsed());
        }
    }
    fn success(&mut self, local: bool, request: usize, reply: usize) {
        self.pool.simulation[0].fetch_add(request as u64, Relaxed);
        self.pool.simulation[1].fetch_add(reply as u64, Relaxed);
        self.pool.simulation[if local { 2 } else { 3 }].fetch_add(1, Relaxed);
        self.close();
    }
}
impl Drop for SimulationSample<'_> {
    fn drop(&mut self) {
        if self.open {
            self.pool.simulation_failure();
            self.close();
        }
    }
}
impl Pool {
    pub fn new(program: PathBuf, argument: &str, count: usize, deadline: Duration) -> Self {
        Self {
            #[cfg(feature = "remote")]
            remote: Vec::new(),
            routes: Default::default(),
            counters: Default::default(),
            simulation: Default::default(),
            program,
            argument: argument.into(),
            lanes: (0..count).map(|_| Mutex::new(None)).collect(),
            deadline,
        }
    }
    /// One persistent, mutually authenticated channel per ordered endpoint.
    #[cfg(feature = "remote")]
    pub fn remote(
        endpoints: Vec<String>,
        connector: crate::remote::Connector,
        build: [u8; 32],
        role: &str,
        deadline: Duration,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !endpoints.is_empty() && endpoints.len() <= 64,
            "expected 1..64 remote lanes"
        );
        let mut pool = Self::new(PathBuf::new(), role, endpoints.len(), deadline);
        pool.routes = Routes::new(&endpoints);
        pool.remote = endpoints
            .into_iter()
            .map(|addr| crate::remote::Lane::new(addr, connector.clone(), build, role))
            .collect::<anyhow::Result<_>>()?;
        Ok(pool)
    }
    /// Aggregate successful request payload sizes and failures. No row content.
    pub fn take_delivery_stats(&self) -> serde_json::Value {
        let [raw, packed, timeouts, errors, queued, replies] =
            self.counters.each_ref().map(|v| v.swap(0, Relaxed));
        serde_json::json!({"rawBytes":raw,"packedBytes":packed,"replyBytes":replies,"timeouts":timeouts,"queueTimeouts":queued,"errors":errors})
    }
    /// Simulation request/reply bytes, child exchanges, failures and latency.
    /// Separate from delivery counters. No row content.
    pub fn take_simulation_stats(&self) -> serde_json::Value {
        let [request, reply, local, remote, failures, latency, samples] =
            self.simulation.each_ref().map(|v| v.swap(0, Relaxed));
        serde_json::json!({"requestBytes":request,"replyBytes":reply,"localExchanges":local,"remoteExchanges":remote,"failures":failures,"latencyMicros":latency,"latencySamples":samples})
    }
    fn simulation_failure(&self) {
        self.simulation[4].fetch_add(1, Relaxed);
    }
    fn simulation_latency(&self, elapsed: Duration) {
        self.simulation[5].fetch_add(
            elapsed.as_micros().min(u128::from(u64::MAX)) as u64,
            Relaxed,
        );
        self.simulation[6].fetch_add(1, Relaxed);
    }
    /// Number of distinct simulation owners for Stream::step. Repeating an
    /// endpoint adds transport capacity without changing its logical owner.
    pub fn simulation_count(&self) -> usize {
        if self.routes.groups.is_empty() {
            self.count()
        } else {
            self.routes.groups.len()
        }
    }
    pub fn count(&self) -> usize {
        self.lanes.len()
    }
    pub(crate) async fn exchange_timed(
        &self,
        worker: u64,
        bytes: &[u8],
        ends: &[usize],
    ) -> io::Result<Vec<u8>> {
        let result = match length(bytes.len()) {
            Err(e) => Err(e),
            Ok(_) => timeout(self.deadline, self.exchange(worker, bytes, Some(ends)))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
        };
        if let Err(e) = &result {
            self.counters[if e.kind() == io::ErrorKind::TimedOut {
                2
            } else {
                3
            }]
            .fetch_add(1, Relaxed);
        }
        result
    }
    async fn exchange(
        &self,
        worker: u64,
        bytes: &[u8],
        ends: Option<&[usize]>,
    ) -> io::Result<Vec<u8>> {
        let mut sample = ends.is_none().then(|| SimulationSample::new(self));
        let index = usize::try_from(worker)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| self.lanes.get(i))
            .ok_or(io::ErrorKind::InvalidInput)?;
        // Reserve at least half the deadline for the exchange. Expiring
        // before touching a pipe preserves the child and its dictionary.
        // Simulation has its own checkpoint and deadline policy.
        let mut lane = if ends.is_some() {
            timeout(self.deadline / 2, index.lock())
                .await
                .map_err(|_| {
                    self.counters[4].fetch_add(1, Relaxed);
                    io::Error::from(io::ErrorKind::TimedOut)
                })?
        } else {
            index.lock().await
        };
        // Take the pipe out of circulation until the full reply arrives.
        // Timeout or cancellation kills the child instead of reusing a partial frame.
        let (mut child, mut dictionary) = match lane.take() {
            Some(child) => child,
            #[cfg(feature = "remote")]
            None if !self.remote.is_empty() => (
                Channel::Remote(Box::new(self.remote[worker as usize - 1].connect().await?)),
                Default::default(),
            ),
            None => (
                Channel::Local(
                    Command::new(&self.program)
                        .arg(&self.argument)
                        .env_clear()
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .kill_on_drop(true)
                        .spawn()?,
                ),
                Default::default(),
            ),
        };
        let raw = bytes.len();
        let packed = ends.map(|e| dictionary.pack(bytes, e));
        let bytes = packed.as_deref().unwrap_or(bytes);
        async fn transfer(
            mut tx: impl tokio::io::AsyncWrite + Unpin,
            mut rx: impl tokio::io::AsyncRead + Unpin,
            bytes: &[u8],
        ) -> io::Result<Vec<u8>> {
            tx.write_u32(length(bytes.len())?).await?;
            tx.write_all(bytes).await?;
            tx.flush().await?;
            let n = rx.read_u32().await? as usize;
            length(n)?;
            let mut result = vec![0; n];
            rx.read_exact(&mut result).await?;
            Ok(result)
        }
        let result = match &mut child {
            Channel::Local(child) => {
                transfer(
                    child.stdin.as_mut().unwrap(),
                    child.stdout.as_mut().unwrap(),
                    bytes,
                )
                .await?
            }
            #[cfg(feature = "remote")]
            Channel::Remote(socket) => {
                let (rx, tx) = tokio::io::split(socket);
                transfer(tx, rx, bytes).await?
            }
        };
        if ends.is_some() {
            self.counters[0].fetch_add(raw as u64, Relaxed);
            self.counters[1].fetch_add(bytes.len() as u64, Relaxed);
            self.counters[5].fetch_add(result.len() as u64, Relaxed);
        }
        let local = match &child {
            Channel::Local(_) => true,
            #[cfg(feature = "remote")]
            Channel::Remote(_) => false,
        };
        *lane = Some((child, dictionary));
        if let Some(sample) = sample.as_mut() {
            sample.success(local, raw, result.len());
        }
        Ok(result)
    }
}
/// One stream per stable group. Lane zero runs locally. A candidate computes
/// the first next tick against a read-only checkpoint. Commit only after
/// validating its reply. On timeout retry locally from that same checkpoint.
pub struct Stream<S, C> {
    authority: Authority<S, C>,
    cooldown: u64,
}
pub struct Applied<R> {
    pub result: R,
    pub owner: Owner,
    pub failed_worker: Option<u64>,
}
impl<S: Clone + Serialize + DeserializeOwned, C: Clone + Serialize> Stream<S, C> {
    pub fn new(group: u64, state: S, cooldown: u64) -> Self {
        Self {
            authority: Authority::new(group, 0, state, 1),
            cooldown,
        }
    }
    pub fn owner(&self) -> Owner {
        self.authority.snapshot().owner
    }
    pub fn state(&self) -> &S {
        &self.authority.snapshot().state
    }
    /// Caller supplies monotonic milliseconds and serializes steps. Dropping
    /// an in-flight future also requires dropping the stream (session exit).
    pub async fn step<R: DeserializeOwned>(
        &mut self,
        pool: &Pool,
        desired: u64,
        now: u64,
        input: C,
        apply: fn(&mut S, C) -> R,
    ) -> Option<Applied<R>> {
        let old = self.owner();
        let tick = self.authority.snapshot().tick.checked_add(1)?;
        let sequence = self.authority.enqueue(input).ok()?;
        let deadline = now.saturating_add(pool.deadline.as_millis() as u64 + 1);
        let offer = if desired != old.worker {
            self.authority.prepare(old, desired, now, deadline).ok()
        } else {
            None
        };
        let candidate = offer.map_or(old, |o| o.target);
        let start = std::time::Instant::now();
        let remote = async {
            if candidate.worker == 0 {
                return None;
            }
            let input = &self
                .authority
                .snapshot()
                .pending
                .iter()
                .rev()
                .find(|i| i.sequence == sequence)?
                .command;
            let data = match encode_named(&Step {
                owner: candidate,
                tick,
                sequence,
                state: self.state(),
                input,
            }) {
                Ok(data) => data,
                Err(_) => {
                    pool.simulation_failure();
                    pool.simulation_latency(start.elapsed());
                    return None;
                }
            };
            let reply = pool
                .exchange(pool.routes.select(candidate.worker), &data, None)
                .await
                .ok()?;
            let r: ResultFrame<S, R> = match decode_exact(&reply) {
                Ok(r) => r,
                Err(_) => {
                    pool.simulation_failure();
                    return None;
                }
            };
            if r.owner == candidate && r.tick == tick && r.sequence == sequence {
                Some(r)
            } else {
                pool.simulation_failure();
                None
            }
        };
        let reply = timeout(pool.deadline, remote).await.ok().flatten();
        let end = now.saturating_add(start.elapsed().as_millis() as u64);
        let failed = candidate.worker != 0 && (reply.is_none() || end >= deadline);
        if candidate.worker != 0 && reply.is_some() && end >= deadline {
            pool.simulation_failure();
        }
        if failed {
            self.authority.recover(old, 0, end, self.cooldown).ok()?;
        } else if let Some(o) = offer {
            self.authority
                .commit(o, candidate.worker, tick - 1, end, self.cooldown)
                .ok()?;
        }
        let owner = self.owner();
        let (state, result) = match reply {
            Some(r) if !failed => (r.state, r.result),
            _ => {
                let mut state = self.state().clone();
                let input = self
                    .authority
                    .snapshot()
                    .pending
                    .iter()
                    .rev()
                    .find(|i| i.sequence == sequence)?
                    .command
                    .clone();
                let result = apply(&mut state, input);
                (state, result)
            }
        };
        self.authority.publish(owner, tick, sequence, state).ok()?;
        Some(Applied {
            result,
            owner,
            failed_worker: failed.then_some(candidate.worker),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn add(s: &mut u32, n: u32) -> u32 {
        *s += n;
        *s
    }
    #[tokio::test]
    async fn queue_expiry_does_not_start_or_replace_a_child() {
        let pool = super::Pool::new(
            "missing".into(),
            "unused",
            1,
            std::time::Duration::from_millis(80),
        );
        let lane = pool.lanes[0].lock().await;
        let err = pool.exchange_timed(1, b"test", &[]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(lane.is_none());
        let stats = pool.take_delivery_stats();
        assert_eq!(stats["queueTimeouts"], 1);
        assert_eq!(stats["timeouts"], 1);
        assert_eq!(pool.take_delivery_stats()["queueTimeouts"], 0);
    }
    #[tokio::test]
    async fn failed_lane_retries_once_and_cools_down() {
        let pool = Pool::new(
            PathBuf::from("/missing-worker-executable"),
            "",
            1,
            Duration::from_secs(1),
        );
        let mut stream = Stream::new(8, 0, 500);
        let first = stream.step(&pool, 1, 100, 2, add).await.unwrap();
        assert_eq!(first.failed_worker, Some(1));
        assert_eq!(first.owner.worker, 0);
        assert_eq!(first.result, 2);
        let second = stream.step(&pool, 1, 101, 3, add).await.unwrap();
        assert_eq!(second.owner, first.owner);
        assert_eq!(second.failed_worker, None);
        assert_eq!(second.result, 5);
    }
    #[test]
    fn step_result_msgpack_is_named_binary_and_roundtrips() {
        let step = Step {
            owner: Owner {
                group: 1,
                worker: 2,
                generation: 3,
            },
            tick: 4,
            sequence: 5,
            state: 6u32,
            input: 7u32,
        };
        let bytes = encode_named(&step).unwrap();
        // Named MessagePack map, not JSON text.
        assert_ne!(bytes.first().copied(), Some(b'{'));
        assert!(bytes.windows(5).any(|w| w == b"owner"));
        assert!(bytes.windows(5).any(|w| w == b"input"));
        let back: Step<u32, u32> = decode_exact(&bytes).unwrap();
        assert_eq!(back, step);

        let reply = ResultFrame {
            owner: step.owner,
            tick: step.tick,
            sequence: step.sequence,
            state: 13u32,
            result: 42u32,
        };
        let reply_bytes = encode_named(&reply).unwrap();
        assert!(reply_bytes.windows(6).any(|w| w == b"result"));
        let decoded: ResultFrame<u32, u32> = decode_exact(&reply_bytes).unwrap();
        assert_eq!(decoded, reply);
    }
    #[test]
    fn step_decode_skips_unknown_fields_rejects_trailing_and_maxima() {
        #[derive(Serialize)]
        struct StepExtra {
            owner: Owner,
            tick: u64,
            sequence: u64,
            state: u32,
            input: u32,
            skip_me: u8,
        }
        let owner = Owner {
            group: 9,
            worker: 0,
            generation: 1,
        };
        let wired = encode_named(&StepExtra {
            owner,
            tick: 1,
            sequence: 1,
            state: 2,
            input: 3,
            skip_me: 99,
        })
        .unwrap();
        let step: Step<u32, u32> = decode_exact(&wired).unwrap();
        assert_eq!(
            step,
            Step {
                owner,
                tick: 1,
                sequence: 1,
                state: 2,
                input: 3,
            }
        );

        let mut trailing = encode_named(&Step {
            owner,
            tick: 1,
            sequence: 1,
            state: 0u32,
            input: 0u32,
        })
        .unwrap();
        trailing.push(0xc0);
        assert!(decode_exact::<Step<u32, u32>>(&trailing).is_err());

        assert!(decode_exact::<Step<u32, u32>>(br#"{"tick":1}"#).is_err());
        assert!(length(MAX).is_ok());
        assert!(length(MAX + 1).is_err());
        assert!(decode_exact::<u32>(&vec![0u8; MAX + 1]).is_err());

        // Depth past MAX_IPC_DEPTH must fail before accepting a value.
        let mut deep = Vec::new();
        deep.extend(std::iter::repeat_n(0x91u8, MAX_IPC_DEPTH + 2));
        deep.push(0x00);
        assert!(decode_exact::<serde_json::Value>(&deep).is_err());
    }
    #[tokio::test]
    async fn simulation_stats_ignore_local_steps_and_delivery() {
        let pool = Pool::new(
            "missing".into(),
            "unused",
            1,
            Duration::from_millis(80),
        );
        let mut stream = Stream::new(8, 0, 500);
        let local = stream.step(&pool, 0, 100, 2, add).await.unwrap();
        assert_eq!(local.owner.worker, 0);
        assert_eq!(local.result, 2);
        let idle = pool.take_simulation_stats();
        assert_eq!(idle["requestBytes"], 0);
        assert_eq!(idle["replyBytes"], 0);
        assert_eq!(idle["localExchanges"], 0);
        assert_eq!(idle["remoteExchanges"], 0);
        assert_eq!(idle["failures"], 0);
        assert_eq!(idle["latencySamples"], 0);

        let lane = pool.lanes[0].lock().await;
        let err = pool.exchange_timed(1, b"test", &[]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(lane);
        let delivery = pool.take_delivery_stats();
        assert_eq!(delivery["queueTimeouts"], 1);
        assert_eq!(delivery["timeouts"], 1);
        let sim = pool.take_simulation_stats();
        assert_eq!(sim["failures"], 0);
        assert_eq!(sim["latencySamples"], 0);
        assert_eq!(sim["requestBytes"], 0);
    }
    #[tokio::test]
    async fn failed_remote_step_counts_simulation_failure_apart_from_delivery() {
        let pool = Pool::new(
            PathBuf::from("/missing-worker-executable"),
            "",
            1,
            Duration::from_secs(1),
        );
        let mut stream = Stream::new(8, 0, 500);
        let first = stream.step(&pool, 1, 100, 2, add).await.unwrap();
        assert_eq!(first.failed_worker, Some(1));
        assert_eq!(first.owner.worker, 0);
        assert_eq!(first.result, 2);
        let stats = pool.take_simulation_stats();
        assert_eq!(stats["failures"], 1);
        assert_eq!(stats["localExchanges"], 0);
        assert_eq!(stats["remoteExchanges"], 0);
        assert_eq!(stats["requestBytes"], 0);
        assert_eq!(stats["replyBytes"], 0);
        assert_eq!(stats["latencySamples"], 1);
        let delivery = pool.take_delivery_stats();
        assert_eq!(delivery["rawBytes"], 0);
        assert_eq!(delivery["packedBytes"], 0);
        assert_eq!(delivery["replyBytes"], 0);
        assert_eq!(delivery["timeouts"], 0);
        assert_eq!(delivery["queueTimeouts"], 0);
        assert_eq!(delivery["errors"], 0);
        assert_eq!(pool.take_simulation_stats()["failures"], 0);

        let second = stream.step(&pool, 1, 101, 3, add).await.unwrap();
        assert_eq!(second.failed_worker, None);
        assert_eq!(second.result, 5);
        let cooled = pool.take_simulation_stats();
        assert_eq!(cooled["failures"], 0);
        assert_eq!(cooled["localExchanges"], 0);
        assert_eq!(cooled["latencySamples"], 0);

        assert!(pool.exchange(1, b"step", None).await.is_err());
        let again = pool.take_simulation_stats();
        assert_eq!(again["failures"], 1);
        assert_eq!(again["latencySamples"], 1);
        assert_eq!(pool.take_delivery_stats()["errors"], 0);
    }
}
