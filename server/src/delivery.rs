//! Optional per-recipient delta encoding in private child processes.
//! Supply only authorized rows. Keep one Delivery per ordered socket, tied
//! to one pool. Drop it on cancelled publication or failed socket write.
use crate::{
    rows::{Field, RowStream},
    workers::{Pool, serve_frames},
};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
type Rows = Vec<Vec<Value>>;
static NEXT: AtomicU64 = AtomicU64::new(1);
#[derive(Default)]
pub struct Delivery {
    id: u64,
    serial: u64,
    local: RowStream<Field>,
    previous: RowStream<Field>,
    spare: Vec<Vec<Field>>,
    discard: bool,
    retry: Option<Instant>,
    remote: bool,
}
/// Reuse only empty storage from committed publications. No prior field,
/// including authorization-dependent values, is inherited by a new row.
pub struct FieldRows {
    rows: Vec<Vec<Field>>,
    used: usize,
}
impl FieldRows {
    pub fn push<const N: usize>(&mut self, fields: [Field; N]) {
        if self.used == self.rows.len() {
            self.rows.push(Vec::with_capacity(N));
        }
        self.rows[self.used].extend(fields);
        self.used += 1;
    }
    pub fn finish(mut self) -> Vec<Vec<Field>> {
        self.rows.truncate(self.used);
        self.rows
    }
}
/// A single recipient publication. The exclusive borrow prevents a baseline
/// change between checking a retained row and encoding the frame.
pub struct Publication<'a> {
    delivery: &'a mut Delivery,
    pool: &'a Pool,
    rows: FieldRows,
    reuse: bool,
}
impl Publication<'_> {
    /// Call once per currently authorized row. The predicate must compare
    /// every non-ID field, including revoked permissions. Returning false
    /// requests a freshly built row. A remote encoder always receives full rows.
    pub fn retain_if(&mut self, id: u32, same: impl FnOnce(&[Field]) -> bool) -> bool {
        if self.pool.count() != 0 {
            return false;
        }
        let Some(old) = self.delivery.local.rows.get(self.rows.used) else {
            return false;
        };
        if old.first().and_then(|v| v.value().as_u64()) != Some(id.into()) || !same(old) {
            return false;
        }
        self.rows.push::<0>([]);
        self.reuse = true;
        true
    }

    pub fn push<const N: usize>(&mut self, fields: [Field; N]) {
        assert!(N > 0, "row requires an ID");
        self.rows.push(fields);
    }

    pub async fn encode(self, column: usize) -> Result<Value, &'static str> {
        let rows = self.rows.finish();
        if !self.reuse {
            return self.delivery.encode_fields(self.pool, rows, column).await;
        }
        let (packet, old) = self
            .delivery
            .local
            .encode_snapshot(rows, Some(column), true)?;
        self.delivery.previous = old;
        self.delivery.remote = false;
        Ok(packet)
    }
}

/// Outcome of an ordered write. Both variants return ownership of the transport.
pub enum WriteOutcome<T> {
    Sent(T),
    Withheld(T),
}

impl Delivery {
    /// Finish the current encoded revision on a separate executor. Move the
    /// socket into the job, await durability and recheck permissions there.
    /// Withheld means no bytes were written. On cancellation or None drop
    /// this Delivery and reconnect: a partial write cannot be rolled back.
    pub async fn publish_on<T: Send + 'static>(
        &mut self,
        executor: &tokio::runtime::Handle,
        write: impl std::future::Future<Output = Option<WriteOutcome<T>>> + Send + 'static,
    ) -> Option<WriteOutcome<T>> {
        // Dropping a JoinHandle detaches a pending writer. JoinSet aborts it.
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn_on(write, executor);
        let outcome = jobs.join_next().await?.ok()??;
        match &outcome {
            WriteOutcome::Sent(_) => self.commit(),
            WriteOutcome::Withheld(_) => self.discard(),
        }
        Some(outcome)
    }

    pub fn publication<'a>(&'a mut self, pool: &'a Pool, count: usize) -> Publication<'a> {
        let rows = self.begin_rows(count);
        Publication {
            delivery: self,
            pool,
            rows,
            reuse: false,
        }
    }

    pub fn begin_rows(&mut self, count: usize) -> FieldRows {
        let mut rows = std::mem::take(&mut self.spare);
        if count < rows.capacity() / 4 {
            rows.truncate(count);
            rows.shrink_to_fit();
        }
        rows.reserve(count.saturating_sub(rows.len()));
        FieldRows { rows, used: 0 }
    }

    /// Call exactly once if the last encoded frame was withheld. The next
    /// delta must still refer to the last frame that reached the socket.
    pub fn discard(&mut self) {
        if self.remote {
            self.discard = true
        }
        for (old, new) in self.previous.rows.iter_mut().zip(&mut self.local.rows) {
            if old.is_empty() {
                std::mem::swap(old, new);
            }
        }
        self.local = std::mem::take(&mut self.previous);
    }
    /// Release the rollback baseline once the socket accepts the frame.
    /// Do not discard a committed publication.
    pub fn commit(&mut self) {
        self.spare = std::mem::take(&mut self.previous).rows;
        for row in &mut self.spare {
            row.clear();
        }
    }
    pub fn delegated(&self) -> bool {
        self.remote
    }
    pub async fn encode(
        &mut self,
        pool: &Pool,
        rows: Rows,
        column: usize,
    ) -> Result<Value, &'static str> {
        self.encode_fields(
            pool,
            rows.into_iter()
                .map(|r| r.into_iter().map(Field::Owned).collect())
                .collect(),
            column,
        )
        .await
    }
    /// Encode a mix of shared immutable columns and per-publication values.
    pub async fn encode_fields(
        &mut self,
        pool: &Pool,
        rows: Vec<Vec<Field>>,
        column: usize,
    ) -> Result<Value, &'static str> {
        if pool.count() > 0 && self.retry.is_none_or(|t| Instant::now() >= t) {
            if self.id == 0 {
                self.id = NEXT
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                    .map_err(|_| "stream IDs exhausted")?;
            }
            self.serial = self.serial.checked_add(1).ok_or("stream exhausted")?;
            let lane = 1 + (self.id - 1) % pool.count() as u64;
            let (request, ends) = request(
                self.id,
                self.serial,
                self.local.revision,
                std::mem::take(&mut self.discard),
                column,
                &rows,
            )?;
            if let Ok(bytes) = pool.exchange_timed(lane, &request, &ends).await {
                // Empty reply installs a checkpoint after a cache miss.
                // Bridge this frame locally against the actual socket baseline.
                if bytes.is_empty() {
                    self.remote = true;
                    let (packet, old) = self.local.encode_inner(rows, Some(column))?;
                    self.previous = old;
                    return Ok(packet);
                }
                // Parse once; malformed replies must not advance this delivery.
                if let Ok(packet) = serde_json::from_slice(&bytes) {
                    self.remote = true;
                    let revision = self.local.revision.wrapping_add(1);
                    self.previous =
                        std::mem::replace(&mut self.local, RowStream { revision, rows });
                    return Ok(packet);
                }
            }
            // A lost reply may already have advanced the child baseline.
            // A fresh ID installs a new checkpoint when delegation resumes.
            self.id = 0;
            self.serial = 0;
            self.retry = Some(Instant::now() + Duration::from_secs(1));
        }
        self.remote = false;
        let (packet, old) = self.local.encode_inner(rows, Some(column))?;
        self.previous = old;
        Ok(packet)
    }
}
#[derive(Default)]
struct Cache {
    streams: HashMap<u64, (u64, RowStream, usize, RowStream, usize)>,
    order: VecDeque<(u64, u64)>,
    bytes: usize,
}
impl Cache {
    fn reply(&mut self, bytes: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        let (id, n, base, discard, column, rows): (u64, u64, u32, bool, usize, Rows) =
            serde_json::from_slice(bytes)?;
        let mut stream = RowStream::default();
        let mut retained = 0;
        if let Some((last, old, size, prior, prior_size)) = self.streams.remove(&id) {
            self.bytes -= size + prior_size;
            if last.checked_add(1) == Some(n) {
                (stream, retained) = if discard {
                    (prior, prior_size)
                } else {
                    (old, size)
                }
            }
        }
        let (packet, previous) = if stream.revision != base {
            retained = 0;
            stream = RowStream {
                revision: base.wrapping_add(1),
                rows,
            };
            (Vec::new(), RowStream::default())
        } else {
            let (packet, previous) = stream
                .encode_inner(rows, Some(column))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            (serde_json::to_vec(&packet)?, previous)
        };
        self.bytes += bytes.len() + retained;
        self.streams
            .insert(id, (n, stream, bytes.len(), previous, retained));
        self.order.push_back((id, n));
        // Bound both serialized baseline weight and stale queue entries.
        while self.bytes > limit || self.order.len() > 8192 {
            let (key, version) = self.order.pop_front().unwrap();
            if self
                .streams
                .get(&key)
                .is_some_and(|entry| entry.0 == version)
            {
                let entry = self.streams.remove(&key).unwrap();
                self.bytes -= entry.2 + entry.4;
            }
        }
        Ok(packet)
    }
}
// Only explicitly selected fields travel. References match complete serialized
// values, including recipient-specific tokens, by exact equality on this pipe.
fn request(
    id: u64,
    n: u64,
    base: u32,
    discard: bool,
    column: usize,
    rows: &[Vec<Field>],
) -> Result<(Vec<u8>, Vec<usize>), &'static str> {
    let mut bytes = format!("[{id},{n},{base},{discard},{column},[").into_bytes();
    let mut ends = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            bytes.push(b',')
        }
        bytes.push(b'[');
        for (j, field) in row.iter().enumerate() {
            if j > 0 {
                bytes.push(b',')
            }
            let start = bytes.len();
            serde_json::to_writer(&mut bytes, field).map_err(|_| "invalid field")?;
            if bytes.len() - start >= 12 {
                ends.extend([start, bytes.len()]);
            }
        }
        bytes.push(b']');
    }
    bytes.extend(b"]]");
    Ok((bytes, ends))
}
pub fn serve() -> io::Result<()> {
    let mut dict = crate::dictionary::Dictionary::default();
    let mut cache = Cache::default();
    serve_frames(|bytes| cache.reply(&dict.unpack(bytes)?, 64 * 1024 * 1024))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn withheld_frames_never_advance_receiver() {
        let mut cache = Cache::default();
        for (n, discard, value) in [
            (1, false, "visible"),
            (2, false, "withheld"),
            (3, true, "also withheld"),
            (4, true, "visible"),
        ] {
            let b = serde_json::to_vec(&(
                7,
                n,
                if n == 1 { 0 } else { 1 },
                discard,
                1,
                vec![(1, value)],
            ))
            .unwrap();
            let p: Value = serde_json::from_slice(&cache.reply(&b, 1000).unwrap()).unwrap();
            if n == 4 {
                assert_eq!(p, serde_json::json!({"rev":2,"patch":[]}))
            }
        }
    }
    #[test]
    fn isolates_recipients_and_resets_on_gap_or_eviction() {
        let mut cache = Cache::default();
        let mut send = |id, n, name: &str, limit| {
            let b = serde_json::to_vec(&(id, n, n - 1, false, 1, vec![(7, name)])).unwrap();
            let reply = cache.reply(&b, limit).unwrap();
            if reply.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&reply).unwrap()
            }
        };
        assert_eq!(send(1, 1, "private", 1000)["rows"][0][1], "private");
        assert_eq!(send(2, 1, "public", 1000)["rows"][0][1], "public");
        assert_eq!(send(1, 2, "private", 1000)["patch"], serde_json::json!([]));
        assert!(send(2, 3, "public", 0).is_null());
        assert!(send(1, 3, "private", 1000).is_null());
        assert_eq!(
            send(1, 4, "private", 1000),
            serde_json::json!({"rev":4,"patch":[]})
        );
    }
}

#[test]
fn committed_storage_reuses_capacity_without_replaying_private_fields() {
    let mut delivery = Delivery::default();
    let mut rows = delivery.begin_rows(2);
    rows.push([Field::Owned(1.into()), Field::shared("private".into())]);
    rows.push([Field::Owned(2.into()), Field::Owned(Value::Null)]);
    delivery.previous.rows = rows.finish();
    let ptr = delivery.previous.rows[0].as_ptr();
    delivery.commit();
    let mut rows = delivery.begin_rows(1);
    rows.push([Field::Owned(3.into())]);
    let rows = rows.finish();
    assert_eq!(rows[0].as_ptr(), ptr);
    assert_eq!(
        serde_json::to_value(rows).unwrap(),
        serde_json::json!([[3]])
    );
}

#[tokio::test]
async fn publication_cancellation_drops_waiting_transport() {
    let mut delivery = Delivery::default();
    let (socket, closed) = tokio::sync::oneshot::channel::<()>();
    let (started, ready) = tokio::sync::oneshot::channel();
    let handle = tokio::runtime::Handle::current();
    tokio::select! {
        _ = delivery.publish_on(&handle, async move {
            started.send(()).unwrap();
            std::future::pending::<()>().await;
            Some(WriteOutcome::Sent(socket))
        }) => panic!("unexpected publication"),
        _ = ready => {}
    }
    assert!(tokio::time::timeout(Duration::from_secs(1), closed).await.unwrap().is_err());
}

#[tokio::test]
async fn retained_publications_preserve_rollback_revocation_and_membership() {
    let pool = Pool::new(Default::default(), "unused", 0, Duration::from_secs(1));
    let mut d = Delivery::default();
    let row = |id: u32, token: Value| [Field::Owned(id.into()), Field::Owned(token)];
    let mut p = d.publication(&pool, 2);
    p.push(row(1, "first".into()));
    p.push(row(2, "private".into()));
    p.encode(1).await.unwrap();
    let handle = tokio::runtime::Handle::current();
    assert!(matches!(d.publish_on(&handle, async { Some(WriteOutcome::Sent(7)) }).await, Some(WriteOutcome::Sent(7))));
    let ptr = d.local.rows[0].as_ptr();
    let mut p = d.publication(&pool, 2);
    assert!(p.retain_if(1, |r| r[1].value() == "first"));
    assert!(!p.retain_if(2, |r| r[1].value().is_null()));
    p.push(row(2, Value::Null));
    let packet = p.encode(1).await.unwrap();
    assert_eq!(packet, serde_json::json!({"rev":2,"patch":[[1,1,null]]}));
    assert_eq!(ptr, d.local.rows[0].as_ptr());
    assert!(matches!(d.publish_on(&handle, async { Some(WriteOutcome::Withheld(8)) }).await, Some(WriteOutcome::Withheld(8))));
    assert_eq!(ptr, d.local.rows[0].as_ptr());
    assert_eq!(d.local.rows[1][1].value(), "private");
    let mut p = d.publication(&pool, 1);
    assert!(p.retain_if(1, |_| true));
    let packet = p.encode(1).await.unwrap();
    assert_eq!(packet["rev"], 2);
    assert_eq!(packet["remove"], serde_json::json!([1]));
    d.commit();
    let mut p = d.publication(&pool, 1);
    assert!(!p.retain_if(2, |_| panic!("wrong identity")));
    assert!(p.retain_if(1, |_| true));
    let packet = p.encode(1).await.unwrap();
    assert_eq!(packet["patch"], serde_json::json!([]));
    d.commit();
    d.local.revision = u32::MAX;
    let mut p = d.publication(&pool, 1);
    assert!(p.retain_if(1, |_| true));
    let packet = p.encode(1).await.unwrap();
    assert_eq!(packet["rows"], serde_json::json!([[1, "first"]]));
}

#[tokio::test]
async fn retained_frames_match_full_rebuild_across_churn_and_withheld_writes() {
    let pool = Pool::new(Default::default(), "unused", 0, Duration::from_secs(1));
    let mut full = Delivery::default();
    let mut sparse = Delivery::default();
    for tick in 0..120u32 {
        let mut ids: Vec<_> = (1..=24).filter(|id| (id + tick / 7) % 17 != 0).collect();
        if tick % 23 == 0 {
            ids.reverse();
        }
        if tick == 65 {
            ids.clear();
        }
        let mut a = full.begin_rows(ids.len());
        let mut b = sparse.publication(&pool, ids.len());
        for id in ids {
            let pose = serde_json::json!([id, if id % 4 == 0 { tick } else { 0 }, 1.5]);
            let token = if (tick / 11 + id) % 5 == 0 {
                Value::from("allowed")
            } else {
                Value::Null
            };
            let row = [
                Field::Owned(id.into()),
                Field::shared(pose),
                Field::Owned(token),
            ];
            a.push(row.clone());
            if !b.retain_if(id, |old| old == row) {
                b.push(row);
            }
        }
        let expected = full.encode_fields(&pool, a.finish(), 1).await.unwrap();
        let actual = b.encode(1).await.unwrap();
        assert_eq!(actual, expected, "publication {tick}");
        if tick % 9 == 3 || tick % 9 == 4 {
            full.discard();
            sparse.discard();
        } else {
            full.commit();
            sparse.commit();
        }
        assert_eq!(sparse.local.rows, full.local.rows, "baseline {tick}");
    }
}

/// Exclusive per-recipient publication state. A running job owns the socket,
/// subscription and delta baseline. The simulation may keep accepting input.
/// Capture the frame and acknowledgement together before starting the job.
pub enum OrderedSlot<T> {
    Ready(T),
    Running(tokio::task::JoinSet<Option<T>>),
}

impl<T: Send + 'static> OrderedSlot<T> {
    pub fn start(
        executor: &tokio::runtime::Handle,
        work: impl std::future::Future<Output = Option<T>> + Send + 'static,
    ) -> Self {
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn_on(work, executor);
        Self::Running(jobs)
    }

    /// Cancellation safe in select. Dropping the slot aborts unfinished work.
    /// None is terminal: the caller must close the session.
    pub async fn finish(&mut self) -> Option<()> {
        let Self::Running(jobs) = self else { return Some(()) };
        let value = jobs.join_next().await?.ok()??;
        *self = Self::Ready(value);
        Some(())
    }
}

#[tokio::test]
async fn ordered_slot_freezes_ack_and_survives_interrupted_wait() {
    let mut accepted = 1;
    let captured = accepted;
    let (release, wait) = tokio::sync::oneshot::channel();
    let mut slot = OrderedSlot::start(&tokio::runtime::Handle::current(), async move {
        wait.await.ok()?;
        Some(captured)
    });
    tokio::select! {
        biased;
        _ = slot.finish() => panic!("unfinished frame"),
        _ = std::future::ready(()) => accepted += 1,
    }
    release.send(()).unwrap();
    slot.finish().await.unwrap();
    assert!(matches!(slot, OrderedSlot::Ready(1)));
    assert_eq!(accepted, 2);
}

#[tokio::test]
async fn ordered_slot_aborts_on_disconnect_and_propagates_failure() {
    let handle = tokio::runtime::Handle::current();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let slot = OrderedSlot::start(&handle, async move {
        std::future::pending::<()>().await;
        Some(tx)
    });
    drop(slot);
    assert!(tokio::time::timeout(Duration::from_secs(1), rx).await.unwrap().is_err());
    let mut failed = OrderedSlot::<()>::start(&handle, async { None });
    assert_eq!(failed.finish().await, None);
}

/// Shared admission before capturing recipient views. Each session keeps one
/// request alive across input polls. Release the permit after encoding, before
/// waiting for storage or socket writes.
#[derive(Clone)]
pub struct CaptureQueue(std::sync::Arc<tokio::sync::Semaphore>);

type Permit = tokio::sync::OwnedSemaphorePermit;
type Reservation = std::pin::Pin<Box<dyn std::future::Future<Output = Permit> + Send>>;

#[derive(Default)]
pub struct CaptureRequest(Option<(Instant, Reservation)>);

impl CaptureQueue {
    pub fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self(std::sync::Arc::new(tokio::sync::Semaphore::new(limit)))
    }

    /// Repeated ticks coalesce without losing the session's FIFO position.
    pub fn request(&self, request: &mut CaptureRequest) {
        request.0.get_or_insert_with(|| {
            let pool = self.0.clone();
            let wait: Reservation = Box::pin(async move {
                pool.acquire_owned().await.expect("private pool stays open")
            });
            (Instant::now(), wait)
        });
    }
}

impl CaptureRequest {
    /// Select alongside input. Pending until requested. Dropping just this
    /// future preserves the reservation. Dropping the request cancels it.
    pub async fn ready(&mut self) -> (Permit, Duration) {
        let Some((start, wait)) = &mut self.0 else {
            return std::future::pending().await;
        };
        let permit = wait.await;
        let elapsed = start.elapsed();
        self.0 = None;
        (permit, elapsed)
    }
}

#[tokio::test]
async fn capture_wait_survives_input_and_coalesces_ticks_in_order() {
    let pool = CaptureQueue::new(1);
    let mut first = CaptureRequest::default();
    let mut next = CaptureRequest::default();
    pool.request(&mut first);
    let (held, _) = first.ready().await;
    pool.request(&mut first);
    tokio::select! {
        biased;
        _ = first.ready() => panic!("over capacity"),
        _ = std::future::ready(()) => {}
    }
    pool.request(&mut next);
    tokio::select! {
        biased;
        _ = next.ready() => panic!("over capacity"),
        _ = std::future::ready(()) => {}
    }
    pool.request(&mut first);
    drop(held);
    tokio::select! {
        biased;
        _ = next.ready() => panic!("lost FIFO position"),
        _ = first.ready() => {}
    }
    drop(next);
    pool.request(&mut first);
    let _ = tokio::time::timeout(Duration::from_secs(1), first.ready()).await.unwrap();
    tokio::select! {
        biased;
        _ = first.ready() => panic!("duplicate tick"),
        _ = std::future::ready(()) => {}
    }
}
