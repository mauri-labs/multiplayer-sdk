//! Event-driven monotonic room clock, deadline queue, and reconnect scheduler.
//!
//! Callers sleep until [`RoomClock::next_wakeup`] or a transport event. The
//! scheduler never busy-waits and never idle-polls: an empty deadline set
//! reports no wakeup. Keepalives are one-shot transport deadlines, not state
//! queries.
//!
//! Contract defaults match `sdk/browser/peer-room.js`, `sdk/browser/grid.js`,
//! `sdk/browser/grid-survival.js`, and `sdk/browser/session.js`.

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

/// Peer-room admission timer (`AUTH_MS` in `peer-room.js`).
pub const AUTH_MS: u64 = 5_000;
/// Peer-room start timer (`START_MS` in `peer-room.js`).
pub const START_MS: u64 = 300_000;
/// Peer-room mesh timer (`MESH_MS` in `peer-room.js`).
pub const MESH_MS: u64 = 9_000;
/// Peer-room post-commit drain timer (`DRAIN_MS` in `peer-room.js`).
pub const DRAIN_MS: u64 = 9_000;
/// Peer-room owner lease (`leaseClock` in `peer-room.js`).
pub const LEASE_MS: u64 = 700;
/// Grid admission socket deadline (`grid.js`).
pub const GRID_CONNECT_MS: u64 = 10_000;
/// Grid recovery-socket deadline (`grid.js`, `saved ? 4000 : 10000`).
pub const GRID_SAVED_CONNECT_MS: u64 = 4_000;
/// Grid join deadline after a cold return (`grid.js`).
pub const GRID_JOIN_MS: u64 = 30_000;
/// Grid owner wall-clock liveness (`grid-survival.js`).
pub const OWNER_LIVENESS_MS: u64 = 1_600;
/// Grid authority-loss deadline after a dropped control link (`grid-survival.js`).
pub const AUTHORITY_LOSS_MS: u64 = 1_000;
/// Grid simulation rate used to convert tick liveness into wall time.
pub const GRID_HZ: u64 = 60;
/// Guest liveness in ticks (`tick()-last>=120` in `grid-survival.js`).
pub const LIVENESS_TICKS: u64 = 120;
/// Ack / `seen` cadence in ticks (`acked + 30` in `grid.js`).
pub const KEEPALIVE_TICKS: u64 = 30;
/// Guest liveness window: 120 ticks at 60 Hz.
pub const LIVENESS_MS: u64 = LIVENESS_TICKS * 1_000 / GRID_HZ;
/// Keepalive cadence: 30 ticks at 60 Hz.
pub const KEEPALIVE_MS: u64 = KEEPALIVE_TICKS * 1_000 / GRID_HZ;
/// First reconnect wait (`initialDelay` in `session.js`).
pub const RECONNECT_INITIAL_MS: u64 = 500;
/// Reconnect cap (`maxDelay` in `session.js`).
pub const RECONNECT_MAX_MS: u64 = 10_000;
/// Hard cap on pending one-shot deadlines.
pub const MAX_DEADLINES: usize = 256;

pub const AUTH_TIMEOUT: Duration = Duration::from_millis(AUTH_MS);
pub const START_TIMEOUT: Duration = Duration::from_millis(START_MS);
pub const MESH_TIMEOUT: Duration = Duration::from_millis(MESH_MS);
pub const DRAIN_TIMEOUT: Duration = Duration::from_millis(DRAIN_MS);
pub const LEASE_TIMEOUT: Duration = Duration::from_millis(LEASE_MS);
pub const GRID_CONNECT_TIMEOUT: Duration = Duration::from_millis(GRID_CONNECT_MS);
pub const GRID_SAVED_CONNECT_TIMEOUT: Duration = Duration::from_millis(GRID_SAVED_CONNECT_MS);
pub const GRID_JOIN_TIMEOUT: Duration = Duration::from_millis(GRID_JOIN_MS);
pub const OWNER_LIVENESS: Duration = Duration::from_millis(OWNER_LIVENESS_MS);
pub const AUTHORITY_LOSS: Duration = Duration::from_millis(AUTHORITY_LOSS_MS);
pub const LIVENESS_TIMEOUT: Duration = Duration::from_millis(LIVENESS_MS);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(KEEPALIVE_MS);
pub const RECONNECT_INITIAL: Duration = Duration::from_millis(RECONNECT_INITIAL_MS);
pub const RECONNECT_MAX: Duration = Duration::from_millis(RECONNECT_MAX_MS);

/// Monotonic instant used by every room deadline. Origin is clock-specific.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoInstant {
    nanos: u128,
}

impl MonoInstant {
    pub const ZERO: Self = Self { nanos: 0 };

    pub fn from_nanos(nanos: u128) -> Self {
        Self { nanos }
    }

    pub fn from_duration(elapsed: Duration) -> Self {
        Self {
            nanos: elapsed.as_nanos(),
        }
    }

    pub fn as_nanos(self) -> u128 {
        self.nanos
    }

    pub fn saturating_add(self, duration: Duration) -> Self {
        Self {
            nanos: self.nanos.saturating_add(duration.as_nanos()),
        }
    }

    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        let nanos = self.nanos.saturating_sub(earlier.nanos);
        duration_from_nanos(nanos)
    }

    pub fn duration_until(self, later: Self) -> Duration {
        later.saturating_duration_since(self)
    }
}

fn duration_from_nanos(nanos: u128) -> Duration {
    let secs = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let sub = (nanos % 1_000_000_000) as u32;
    if secs == u64::MAX {
        Duration::new(u64::MAX, 999_999_999)
    } else {
        Duration::new(secs, sub)
    }
}

/// Deterministic clock abstraction. Production uses [`SystemClock`]; tests use
/// [`ManualClock`].
pub trait Clock {
    fn now(&self) -> MonoInstant;
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now(&self) -> MonoInstant {
        (**self).now()
    }
}

/// Wall-monotonic clock backed by [`Instant`].
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> MonoInstant {
        MonoInstant::from_duration(self.origin.elapsed())
    }
}

/// Manually advanced clock for tests. Time never moves unless the test says so.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: Cell<MonoInstant>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self {
            now: Cell::new(MonoInstant::ZERO),
        }
    }

    pub fn from_instant(now: MonoInstant) -> Self {
        Self {
            now: Cell::new(now),
        }
    }

    pub fn set(&self, now: MonoInstant) {
        self.now.set(now);
    }

    pub fn advance(&self, duration: Duration) {
        self.now.set(self.now.get().saturating_add(duration));
    }

    pub fn advance_ms(&self, ms: u64) {
        self.advance(Duration::from_millis(ms));
    }
}

impl Clock for ManualClock {
    fn now(&self) -> MonoInstant {
        self.now.get()
    }
}

/// Opaque one-shot timer identity. Cancelled ids are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerId(u64);

impl TimerId {
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// Named room deadlines plus caller-defined slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimerKind {
    Auth,
    Start,
    Mesh,
    Drain,
    Lease,
    GridConnect,
    GridJoin,
    Keepalive,
    Liveness,
    OwnerLiveness,
    AuthorityLoss,
    Reconnect,
    Custom(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    pub id: TimerId,
    pub kind: TimerKind,
    pub due: MonoInstant,
}

#[derive(Clone, Debug)]
struct Slot {
    id: TimerId,
    kind: TimerKind,
    due: MonoInstant,
    seq: u64,
}

/// Ordered one-shot deadline queue. Earliest due time fires first; equal dues
/// keep insertion order. Cancelled timers never fire.
#[derive(Debug)]
pub struct DeadlineQueue {
    next_id: u64,
    next_seq: u64,
    by_due: BTreeMap<(MonoInstant, u64), TimerId>,
    by_id: HashMap<TimerId, Slot>,
}

impl Default for DeadlineQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl DeadlineQueue {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            next_seq: 1,
            by_due: BTreeMap::new(),
            by_id: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn contains(&self, id: TimerId) -> bool {
        self.by_id.contains_key(&id)
    }

    pub fn due_of(&self, id: TimerId) -> Option<MonoInstant> {
        self.by_id.get(&id).map(|slot| slot.due)
    }

    /// Earliest pending deadline, or `None` when the caller should wait only
    /// for transport events.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        self.by_due.keys().next().map(|(due, _)| *due)
    }

    pub fn arm(
        &mut self,
        kind: TimerKind,
        now: MonoInstant,
        timeout: Duration,
    ) -> Result<TimerId, ClockError> {
        if self.by_id.len() >= MAX_DEADLINES {
            return Err(ClockError::QueueFull);
        }
        let id = TimerId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let due = now.saturating_add(timeout);
        self.by_id.insert(id, Slot { id, kind, due, seq });
        self.by_due.insert((due, seq), id);
        Ok(id)
    }

    pub fn arm_at(
        &mut self,
        kind: TimerKind,
        due: MonoInstant,
    ) -> Result<TimerId, ClockError> {
        self.arm(kind, due, Duration::ZERO)
    }

    pub fn cancel(&mut self, id: TimerId) -> bool {
        let Some(slot) = self.by_id.remove(&id) else {
            return false;
        };
        self.by_due.remove(&(slot.due, slot.seq));
        true
    }

    /// Move an existing timer to `now + timeout`. The id is preserved.
    pub fn reset(
        &mut self,
        id: TimerId,
        now: MonoInstant,
        timeout: Duration,
    ) -> Result<(), ClockError> {
        let Some(slot) = self.by_id.get_mut(&id) else {
            return Err(ClockError::UnknownTimer);
        };
        self.by_due.remove(&(slot.due, slot.seq));
        slot.seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        slot.due = now.saturating_add(timeout);
        self.by_due.insert((slot.due, slot.seq), id);
        Ok(())
    }

    pub fn cancel_kind(&mut self, kind: TimerKind) -> usize {
        let ids: Vec<TimerId> = self
            .by_id
            .values()
            .filter(|slot| slot.kind == kind)
            .map(|slot| slot.id)
            .collect();
        let mut n = 0;
        for id in ids {
            if self.cancel(id) {
                n += 1;
            }
        }
        n
    }

    pub fn clear(&mut self) {
        self.by_due.clear();
        self.by_id.clear();
    }

    /// Peek the earliest pending timer without removing it.
    pub fn peek(&self) -> Option<Deadline> {
        let (&(due, _), &id) = self.by_due.iter().next()?;
        self.by_id.get(&id).map(|slot| Deadline {
            id: slot.id,
            kind: slot.kind,
            due,
        })
    }

    /// Remove and return the earliest pending timer.
    pub fn pop_next(&mut self) -> Option<Deadline> {
        let deadline = self.peek()?;
        self.cancel(deadline.id);
        Some(deadline)
    }

    /// Pop every timer whose due instant is `<= now`, in deadline order.
    pub fn drain_due(&mut self, now: MonoInstant) -> Vec<Deadline> {
        let mut fired = Vec::new();
        while let Some(deadline) = self.peek() {
            if deadline.due > now {
                break;
            }
            if let Some(fired_deadline) = self.pop_next() {
                fired.push(fired_deadline);
            } else {
                break;
            }
        }
        fired
    }
}

/// Bounded exponential reconnect backoff matching `socketSession`.
///
/// After each failure the next wait is the current delay, then the delay
/// doubles until [`RECONNECT_MAX`]. Admission success restores the initial
/// delay. The scheduler arms at most one reconnect deadline.
#[derive(Clone, Debug)]
pub struct ReconnectBackoff {
    initial: Duration,
    max: Duration,
    delay: Duration,
    timer: Option<TimerId>,
    attempts: u32,
    active: bool,
}

impl ReconnectBackoff {
    pub fn new() -> Self {
        Self::with_bounds(RECONNECT_INITIAL, RECONNECT_MAX)
    }

    pub fn with_bounds(initial: Duration, max: Duration) -> Self {
        let initial = if initial.is_zero() {
            RECONNECT_INITIAL
        } else {
            initial
        };
        let max = max.max(initial);
        Self {
            initial,
            max,
            delay: initial,
            timer: None,
            attempts: 0,
            active: false,
        }
    }

    pub fn delay(&self) -> Duration {
        self.delay
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn timer(&self) -> Option<TimerId> {
        self.timer
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn stop(&mut self, queue: &mut DeadlineQueue) {
        if let Some(id) = self.timer.take() {
            queue.cancel(id);
        }
        self.active = false;
    }

    pub fn reset_success(&mut self, queue: &mut DeadlineQueue) {
        self.stop(queue);
        self.delay = self.initial;
        self.attempts = 0;
    }

    /// Arm the next reconnect attempt after `delay`. Replaces any prior wait.
    pub fn arm_retry(
        &mut self,
        queue: &mut DeadlineQueue,
        now: MonoInstant,
    ) -> Result<TimerId, ClockError> {
        if let Some(id) = self.timer.take() {
            queue.cancel(id);
        }
        let wait = self.delay.min(self.max);
        let id = queue.arm(TimerKind::Reconnect, now, wait)?;
        self.timer = Some(id);
        self.active = true;
        self.attempts = self.attempts.saturating_add(1);
        self.delay = doubled(self.delay, self.max);
        Ok(id)
    }

    pub fn on_fired(&mut self, id: TimerId) -> bool {
        if self.timer == Some(id) {
            self.timer = None;
            true
        } else {
            false
        }
    }
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new()
    }
}

fn doubled(delay: Duration, max: Duration) -> Duration {
    delay.saturating_mul(2).min(max)
}

/// Per-peer keepalive and liveness. Activity resets the liveness deadline.
/// Keepalive is a one-shot send deadline, re-armed after each fire.
#[derive(Clone, Debug)]
pub struct PeerWatch {
    liveness: Duration,
    keepalive: Duration,
    owner_liveness: Duration,
    last_activity: MonoInstant,
    liveness_timer: Option<TimerId>,
    keepalive_timer: Option<TimerId>,
    owner_timer: Option<TimerId>,
    alive: bool,
}

impl PeerWatch {
    pub fn new() -> Self {
        Self::with_timeouts(LIVENESS_TIMEOUT, KEEPALIVE_INTERVAL, OWNER_LIVENESS)
    }

    pub fn with_timeouts(liveness: Duration, keepalive: Duration, owner_liveness: Duration) -> Self {
        Self {
            liveness,
            keepalive,
            owner_liveness,
            last_activity: MonoInstant::ZERO,
            liveness_timer: None,
            keepalive_timer: None,
            owner_timer: None,
            alive: false,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive
    }

    pub fn last_activity(&self) -> MonoInstant {
        self.last_activity
    }

    pub fn expired(&self, now: MonoInstant) -> bool {
        self.alive && now >= self.last_activity.saturating_add(self.liveness)
    }

    pub fn attach(
        &mut self,
        queue: &mut DeadlineQueue,
        now: MonoInstant,
    ) -> Result<(), ClockError> {
        self.detach(queue);
        self.alive = true;
        self.last_activity = now;
        match queue.arm(TimerKind::Liveness, now, self.liveness) {
            Ok(id) => self.liveness_timer = Some(id),
            Err(err) => {
                self.alive = false;
                return Err(err);
            }
        }
        match queue.arm(TimerKind::Keepalive, now, self.keepalive) {
            Ok(id) => self.keepalive_timer = Some(id),
            Err(err) => {
                self.detach(queue);
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn liveness_id(&self) -> Option<TimerId> {
        self.liveness_timer
    }

    pub fn keepalive_id(&self) -> Option<TimerId> {
        self.keepalive_timer
    }

    pub fn owner_id(&self) -> Option<TimerId> {
        self.owner_timer
    }

    pub fn owns(&self, id: TimerId) -> bool {
        self.liveness_id() == Some(id)
            || self.keepalive_id() == Some(id)
            || self.owner_id() == Some(id)
    }

    /// Drop bookkeeping for a timer cancelled by the room clock.
    pub fn forget(&mut self, id: TimerId) {
        if self.liveness_timer == Some(id) {
            self.liveness_timer = None;
            self.alive = false;
        }
        if self.keepalive_timer == Some(id) {
            self.keepalive_timer = None;
        }
        if self.owner_timer == Some(id) {
            self.owner_timer = None;
        }
    }

    pub fn detach(&mut self, queue: &mut DeadlineQueue) {
        if let Some(id) = self.liveness_timer.take() {
            queue.cancel(id);
        }
        if let Some(id) = self.keepalive_timer.take() {
            queue.cancel(id);
        }
        if let Some(id) = self.owner_timer.take() {
            queue.cancel(id);
        }
        self.alive = false;
    }

    /// Any inbound peer frame or keepalive reply counts as activity.
    pub fn note_activity(
        &mut self,
        queue: &mut DeadlineQueue,
        now: MonoInstant,
    ) -> Result<(), ClockError> {
        if !self.alive {
            return Ok(());
        }
        self.last_activity = now;
        if let Some(id) = self.liveness_timer {
            queue.reset(id, now, self.liveness)?;
        } else {
            self.liveness_timer = Some(queue.arm(TimerKind::Liveness, now, self.liveness)?);
        }
        Ok(())
    }

    pub fn arm_owner(
        &mut self,
        queue: &mut DeadlineQueue,
        now: MonoInstant,
    ) -> Result<TimerId, ClockError> {
        if let Some(id) = self.owner_timer.take() {
            queue.cancel(id);
        }
        let id = queue.arm(TimerKind::OwnerLiveness, now, self.owner_liveness)?;
        self.owner_timer = Some(id);
        Ok(id)
    }

    pub fn cancel_owner(&mut self, queue: &mut DeadlineQueue) {
        if let Some(id) = self.owner_timer.take() {
            queue.cancel(id);
        }
    }

    /// Re-arm the next keepalive after a send. Does not reset liveness.
    pub fn rearm_keepalive(
        &mut self,
        queue: &mut DeadlineQueue,
        now: MonoInstant,
    ) -> Result<TimerId, ClockError> {
        if !self.alive {
            return Err(ClockError::UnknownTimer);
        }
        if let Some(id) = self.keepalive_timer.take() {
            queue.cancel(id);
        }
        let id = queue.arm(TimerKind::Keepalive, now, self.keepalive)?;
        self.keepalive_timer = Some(id);
        Ok(id)
    }

    pub fn on_fired(&mut self, queue: &mut DeadlineQueue, deadline: Deadline) -> PeerEvent {
        if self.keepalive_timer == Some(deadline.id) {
            self.keepalive_timer = None;
            return PeerEvent::SendKeepalive;
        }
        if self.liveness_timer == Some(deadline.id) {
            self.liveness_timer = None;
            self.alive = false;
            if let Some(id) = self.keepalive_timer.take() {
                queue.cancel(id);
            }
            if let Some(id) = self.owner_timer.take() {
                queue.cancel(id);
            }
            return PeerEvent::Dead;
        }
        if self.owner_timer == Some(deadline.id) {
            self.owner_timer = None;
            return PeerEvent::OwnerSilent;
        }
        PeerEvent::Ignored
    }
}

impl Default for PeerWatch {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerEvent {
    SendKeepalive,
    Dead,
    OwnerSilent,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    QueueFull,
    UnknownTimer,
}

/// Combined room clock: monotonic time, deadline queue, named contract timers,
/// peer watch, and active reconnect backoff.
#[derive(Debug)]
pub struct RoomClock<C: Clock> {
    clock: C,
    queue: DeadlineQueue,
    reconnect: ReconnectBackoff,
    peer: PeerWatch,
    named: HashMap<TimerKind, TimerId>,
}

impl RoomClock<SystemClock> {
    pub fn system() -> Self {
        Self::new(SystemClock::new())
    }
}

impl<C: Clock> RoomClock<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            queue: DeadlineQueue::new(),
            reconnect: ReconnectBackoff::new(),
            peer: PeerWatch::new(),
            named: HashMap::new(),
        }
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn now(&self) -> MonoInstant {
        self.clock.now()
    }

    pub fn queue(&self) -> &DeadlineQueue {
        &self.queue
    }

    pub fn reconnect(&self) -> &ReconnectBackoff {
        &self.reconnect
    }

    pub fn peer(&self) -> &PeerWatch {
        &self.peer
    }

    /// Next instant the caller must wake for a deadline. `None` means wait
    /// only for I/O or session events — never sleep-poll.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        self.queue.next_wakeup()
    }

    /// Remaining wait until the next deadline. `None` is idle: no timer work.
    pub fn wait_duration(&self) -> Option<Duration> {
        let due = self.next_wakeup()?;
        let now = self.now();
        Some(if due <= now {
            Duration::ZERO
        } else {
            now.duration_until(due)
        })
    }

    pub fn arm(
        &mut self,
        kind: TimerKind,
        timeout: Duration,
    ) -> Result<TimerId, ClockError> {
        if is_named(kind) {
            if let Some(prev) = self.named.remove(&kind) {
                self.queue.cancel(prev);
            }
        }
        let id = self.queue.arm(kind, self.now(), timeout)?;
        if is_named(kind) {
            self.named.insert(kind, id);
        }
        Ok(id)
    }

    pub fn arm_auth(&mut self) -> Result<TimerId, ClockError> {
        self.arm(TimerKind::Auth, AUTH_TIMEOUT)
    }

    pub fn arm_start(&mut self) -> Result<TimerId, ClockError> {
        self.arm(TimerKind::Start, START_TIMEOUT)
    }

    pub fn arm_mesh(&mut self) -> Result<TimerId, ClockError> {
        self.arm(TimerKind::Mesh, MESH_TIMEOUT)
    }

    pub fn arm_drain(&mut self) -> Result<TimerId, ClockError> {
        self.arm(TimerKind::Drain, DRAIN_TIMEOUT)
    }

    pub fn arm_grid_connect(&mut self, saved: bool) -> Result<TimerId, ClockError> {
        let timeout = if saved {
            GRID_SAVED_CONNECT_TIMEOUT
        } else {
            GRID_CONNECT_TIMEOUT
        };
        self.arm(TimerKind::GridConnect, timeout)
    }

    pub fn arm_grid_join(&mut self) -> Result<TimerId, ClockError> {
        self.arm(TimerKind::GridJoin, GRID_JOIN_TIMEOUT)
    }

    pub fn cancel(&mut self, id: TimerId) -> bool {
        self.named.retain(|_, stored| *stored != id);
        if self.reconnect.timer() == Some(id) {
            self.reconnect.stop(&mut self.queue);
            return true;
        }
        if self.peer.owns(id) {
            let liveness = self.peer.liveness_id() == Some(id);
            self.peer.forget(id);
            let cancelled = self.queue.cancel(id);
            if liveness {
                self.peer.detach(&mut self.queue);
            }
            return cancelled;
        }
        self.queue.cancel(id)
    }

    pub fn cancel_kind(&mut self, kind: TimerKind) -> usize {
        if kind == TimerKind::Reconnect {
            let had = self.reconnect.timer().is_some();
            self.reconnect.stop(&mut self.queue);
            return usize::from(had);
        }
        if matches!(
            kind,
            TimerKind::Keepalive | TimerKind::Liveness | TimerKind::OwnerLiveness
        ) {
            if kind == TimerKind::Liveness && self.peer.liveness_id().is_some() {
                self.peer.detach(&mut self.queue);
                self.named.remove(&kind);
                return 1;
            }
            let id = match kind {
                TimerKind::Keepalive => self.peer.keepalive_id(),
                TimerKind::OwnerLiveness => self.peer.owner_id(),
                _ => None,
            };
            if let Some(id) = id {
                self.peer.forget(id);
                self.queue.cancel(id);
                self.named.remove(&kind);
                return 1;
            }
            return 0;
        }
        self.named.remove(&kind);
        self.queue.cancel_kind(kind)
    }

    pub fn reset(&mut self, id: TimerId, timeout: Duration) -> Result<(), ClockError> {
        self.queue.reset(id, self.now(), timeout)
    }

    pub fn attach_peer(&mut self) -> Result<(), ClockError> {
        let now = self.now();
        self.peer.attach(&mut self.queue, now)
    }

    pub fn note_peer_activity(&mut self) -> Result<(), ClockError> {
        let now = self.now();
        self.peer.note_activity(&mut self.queue, now)
    }

    pub fn rearm_keepalive(&mut self) -> Result<TimerId, ClockError> {
        let now = self.now();
        self.peer.rearm_keepalive(&mut self.queue, now)
    }

    pub fn arm_owner_liveness(&mut self) -> Result<TimerId, ClockError> {
        let now = self.now();
        self.peer.arm_owner(&mut self.queue, now)
    }

    pub fn detach_peer(&mut self) {
        self.peer.detach(&mut self.queue);
    }

    pub fn arm_reconnect(&mut self) -> Result<TimerId, ClockError> {
        let now = self.now();
        self.reconnect.arm_retry(&mut self.queue, now)
    }

    pub fn reconnect_succeeded(&mut self) {
        self.reconnect.reset_success(&mut self.queue);
    }

    pub fn stop_reconnect(&mut self) {
        self.reconnect.stop(&mut self.queue);
    }

    /// Fire due timers in order. Callers apply the returned deadlines, then
    /// recompute [`Self::next_wakeup`]. Each timer is popped immediately
    /// before it is handled so a liveness expiry can cancel a later keepalive
    /// that shares the same wakeup.
    pub fn drain_due(&mut self) -> Vec<Deadline> {
        let now = self.now();
        let mut fired = Vec::new();
        while let Some(deadline) = self.queue.peek() {
            if deadline.due > now {
                break;
            }
            let Some(deadline) = self.queue.pop_next() else {
                break;
            };
            self.named.retain(|_, id| *id != deadline.id);
            if deadline.kind == TimerKind::Reconnect {
                self.reconnect.on_fired(deadline.id);
            }
            if matches!(
                deadline.kind,
                TimerKind::Keepalive | TimerKind::Liveness | TimerKind::OwnerLiveness
            ) {
                let _ = self.peer.on_fired(&mut self.queue, deadline);
            }
            fired.push(deadline);
        }
        fired
    }
}

fn is_named(kind: TimerKind) -> bool {
    !matches!(
        kind,
        TimerKind::Custom(_)
            | TimerKind::Keepalive
            | TimerKind::Liveness
            | TimerKind::OwnerLiveness
            | TimerKind::Reconnect
    )
}

impl PartialOrd for Deadline {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Deadline {
    fn cmp(&self, other: &Self) -> Ordering {
        self.due.cmp(&other.due).then(self.id.cmp(&other.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain_kinds<C: Clock>(clock: &mut RoomClock<C>) -> Vec<TimerKind> {
        clock.drain_due().into_iter().map(|d| d.kind).collect()
    }

    #[test]
    fn contract_timer_defaults_match_browser() {
        assert_eq!(AUTH_MS, 5_000);
        assert_eq!(START_MS, 300_000);
        assert_eq!(MESH_MS, 9_000);
        assert_eq!(DRAIN_MS, 9_000);
        assert_eq!(AUTH_TIMEOUT, Duration::from_secs(5));
        assert_eq!(START_TIMEOUT, Duration::from_secs(300));
        assert_eq!(MESH_TIMEOUT, Duration::from_secs(9));
        assert_eq!(GRID_CONNECT_MS, 10_000);
        assert_eq!(GRID_SAVED_CONNECT_MS, 4_000);
        assert_eq!(GRID_JOIN_MS, 30_000);
        assert_eq!(LEASE_MS, 700);
        assert_eq!(LIVENESS_MS, 2_000);
        assert_eq!(KEEPALIVE_MS, 500);
        assert_eq!(OWNER_LIVENESS_MS, 1_600);
        assert_eq!(RECONNECT_INITIAL_MS, 500);
        assert_eq!(RECONNECT_MAX_MS, 10_000);
    }

    #[test]
    fn deadline_ordering_is_due_then_insertion() {
        let clock = ManualClock::new();
        let mut queue = DeadlineQueue::new();
        let now = clock.now();
        let late = queue
            .arm(TimerKind::Custom(1), now, Duration::from_millis(30))
            .unwrap();
        let early = queue
            .arm(TimerKind::Custom(2), now, Duration::from_millis(10))
            .unwrap();
        let mid_a = queue
            .arm(TimerKind::Custom(3), now, Duration::from_millis(20))
            .unwrap();
        let mid_b = queue
            .arm(TimerKind::Custom(4), now, Duration::from_millis(20))
            .unwrap();
        assert_eq!(
            queue.next_wakeup(),
            Some(now.saturating_add(Duration::from_millis(10)))
        );

        clock.advance_ms(10);
        let first = queue.drain_due(clock.now());
        assert_eq!(first.iter().map(|d| d.id).collect::<Vec<_>>(), vec![early]);

        clock.advance_ms(10);
        let second = queue.drain_due(clock.now());
        assert_eq!(
            second.iter().map(|d| d.id).collect::<Vec<_>>(),
            vec![mid_a, mid_b]
        );

        clock.advance_ms(10);
        let third = queue.drain_due(clock.now());
        assert_eq!(third.iter().map(|d| d.id).collect::<Vec<_>>(), vec![late]);
        assert!(queue.is_empty());
        assert_eq!(queue.next_wakeup(), None);
    }

    #[test]
    fn timer_cancellation_and_reset() {
        let clock = ManualClock::new();
        let mut queue = DeadlineQueue::new();
        let now = clock.now();
        let keep = queue
            .arm(TimerKind::Auth, now, AUTH_TIMEOUT)
            .unwrap();
        let drop = queue
            .arm(TimerKind::Start, now, START_TIMEOUT)
            .unwrap();
        assert!(queue.cancel(drop));
        assert!(!queue.cancel(drop));
        assert!(!queue.contains(drop));

        queue
            .reset(keep, now, Duration::from_millis(50))
            .unwrap();
        clock.advance_ms(49);
        assert!(queue.drain_due(clock.now()).is_empty());
        clock.advance_ms(1);
        let fired = queue.drain_due(clock.now());
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].id, keep);
        assert_eq!(fired[0].kind, TimerKind::Auth);

        let reset = queue
            .arm(TimerKind::Mesh, clock.now(), MESH_TIMEOUT)
            .unwrap();
        clock.advance_ms(8_000);
        queue
            .reset(reset, clock.now(), MESH_TIMEOUT)
            .unwrap();
        clock.advance_ms(8_999);
        assert!(queue.drain_due(clock.now()).is_empty());
        clock.advance_ms(1);
        assert_eq!(queue.drain_due(clock.now())[0].id, reset);
    }

    #[test]
    fn auth_start_mesh_fire_at_contract_defaults() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        let auth = room.arm_auth().unwrap();
        let start = room.arm_start().unwrap();
        let mesh = room.arm_mesh().unwrap();
        assert_eq!(
            room.queue().due_of(auth),
            Some(MonoInstant::from_duration(AUTH_TIMEOUT))
        );
        assert_eq!(
            room.queue().due_of(start),
            Some(MonoInstant::from_duration(START_TIMEOUT))
        );
        assert_eq!(
            room.queue().due_of(mesh),
            Some(MonoInstant::from_duration(MESH_TIMEOUT))
        );

        manual.advance_ms(AUTH_MS - 1);
        assert!(drain_kinds(&mut room).is_empty());
        manual.advance_ms(1);
        assert_eq!(drain_kinds(&mut room), vec![TimerKind::Auth]);

        manual.advance_ms(MESH_MS - AUTH_MS);
        assert_eq!(drain_kinds(&mut room), vec![TimerKind::Mesh]);

        manual.advance_ms(START_MS - MESH_MS);
        assert_eq!(drain_kinds(&mut room), vec![TimerKind::Start]);
        assert_eq!(room.next_wakeup(), None);
    }

    fn advance_rearming_keepalives(manual: &ManualClock, room: &mut RoomClock<&ManualClock>, ms: u64) {
        let target = manual.now().saturating_add(Duration::from_millis(ms));
        while manual.now() < target {
            let due = room.next_wakeup().expect("peer watch arms deadlines");
            if due >= target {
                manual.set(target);
                break;
            }
            manual.set(due);
            for deadline in room.drain_due() {
                if deadline.kind == TimerKind::Keepalive {
                    assert!(room.peer().is_alive());
                    room.rearm_keepalive().unwrap();
                }
            }
        }
    }

    #[test]
    fn dead_peer_expires_unless_activity_resets_liveness() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        room.attach_peer().unwrap();

        manual.advance_ms(KEEPALIVE_MS);
        let keep = room.drain_due();
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].kind, TimerKind::Keepalive);
        assert!(room.peer().is_alive());
        room.rearm_keepalive().unwrap();

        advance_rearming_keepalives(&manual, &mut room, LIVENESS_MS - KEEPALIVE_MS - 1);
        assert!(!room.peer().expired(room.now()));
        assert!(room.peer().is_alive());

        room.note_peer_activity().unwrap();
        advance_rearming_keepalives(&manual, &mut room, LIVENESS_MS - 1);
        assert!(!room.peer().expired(room.now()));
        assert!(room.peer().is_alive());

        manual.advance_ms(1);
        let fired = room.drain_due();
        assert!(fired.iter().any(|d| d.kind == TimerKind::Liveness));
        assert!(!fired.iter().any(|d| d.kind == TimerKind::Keepalive));
        assert!(!room.peer().is_alive());
        assert_eq!(room.next_wakeup(), None);
        assert!(room.rearm_keepalive().is_err());
    }

    #[test]
    fn late_drain_expires_peer_and_clears_wakeups() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        room.attach_peer().unwrap();
        manual.advance_ms(LIVENESS_MS);
        let fired = room.drain_due();
        assert!(fired.iter().any(|d| d.kind == TimerKind::Keepalive));
        assert!(fired.iter().any(|d| d.kind == TimerKind::Liveness));
        assert!(!room.peer().is_alive());
        assert_eq!(room.next_wakeup(), None);
    }

    #[test]
    fn equal_deadline_liveness_cancels_keepalive() {
        let clock = ManualClock::new();
        let mut queue = DeadlineQueue::new();
        let mut peer = PeerWatch::with_timeouts(
            Duration::from_millis(100),
            Duration::from_millis(100),
            OWNER_LIVENESS,
        );
        peer.attach(&mut queue, clock.now()).unwrap();
        clock.advance_ms(100);

        let mut fired = Vec::new();
        while let Some(deadline) = queue.peek() {
            if deadline.due > clock.now() {
                break;
            }
            let deadline = queue.pop_next().unwrap();
            peer.on_fired(&mut queue, deadline);
            fired.push(deadline.kind);
        }
        assert_eq!(fired, vec![TimerKind::Liveness]);
        assert!(!peer.is_alive());
        assert!(queue.is_empty());
        assert_eq!(queue.next_wakeup(), None);
    }

    #[test]
    fn reconnect_backoff_is_bounded_and_resets_on_success() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        let expected = [500_u64, 1_000, 2_000, 4_000, 8_000, 10_000, 10_000];
        let mut waits = Vec::new();
        for _ in 0..expected.len() {
            let before = room.reconnect().delay();
            waits.push(before.as_millis() as u64);
            room.arm_reconnect().unwrap();
            let due = room.next_wakeup().unwrap();
            assert_eq!(due.saturating_duration_since(room.now()), before);
            manual.advance(before);
            assert_eq!(drain_kinds(&mut room), vec![TimerKind::Reconnect]);
        }
        assert_eq!(waits, expected);
        assert_eq!(room.reconnect().delay(), RECONNECT_MAX);

        room.reconnect_succeeded();
        assert_eq!(room.reconnect().delay(), RECONNECT_INITIAL);
        assert_eq!(room.reconnect().attempts(), 0);
        assert_eq!(room.next_wakeup(), None);
    }

    #[test]
    fn stop_reconnect_cancels_pending_wakeup() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        room.arm_reconnect().unwrap();
        assert!(room.next_wakeup().is_some());
        room.stop_reconnect();
        assert_eq!(room.next_wakeup(), None);
        manual.advance_ms(RECONNECT_INITIAL_MS);
        assert!(room.drain_due().is_empty());
    }

    #[test]
    fn zero_idle_polling_wakeup() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        assert_eq!(room.next_wakeup(), None);
        assert_eq!(room.wait_duration(), None);

        room.arm_auth().unwrap();
        room.arm_mesh().unwrap();
        assert_eq!(
            room.wait_duration(),
            Some(AUTH_TIMEOUT),
            "caller waits until the earliest deadline, never a poll interval"
        );

        // Advancing to a time before any deadline produces no work.
        manual.advance_ms(100);
        assert!(room.drain_due().is_empty());
        assert_eq!(room.wait_duration(), Some(Duration::from_millis(AUTH_MS - 100)));

        room.cancel_kind(TimerKind::Auth);
        room.cancel_kind(TimerKind::Mesh);
        assert_eq!(room.next_wakeup(), None);
        assert_eq!(room.wait_duration(), None);

        // Idle advance does not invent a wakeup.
        manual.advance_ms(60_000);
        assert_eq!(room.next_wakeup(), None);
        assert!(room.drain_due().is_empty());
    }

    #[test]
    fn named_rearm_replaces_previous_timer() {
        let manual = ManualClock::new();
        let mut room = RoomClock::new(&manual);
        let first = room.arm_auth().unwrap();
        manual.advance_ms(1_000);
        let second = room.arm_auth().unwrap();
        assert_ne!(first, second);
        assert!(!room.queue().contains(first));
        manual.advance_ms(AUTH_MS - 1);
        assert!(room.drain_due().is_empty());
        manual.advance_ms(1);
        assert_eq!(room.drain_due()[0].id, second);
    }

    #[test]
    fn queue_rejects_unbounded_growth() {
        let mut queue = DeadlineQueue::new();
        let now = MonoInstant::ZERO;
        for i in 0..MAX_DEADLINES {
            queue
                .arm(TimerKind::Custom(i as u32), now, Duration::from_millis(1))
                .unwrap();
        }
        assert_eq!(
            queue.arm(TimerKind::Custom(0), now, Duration::from_millis(1)),
            Err(ClockError::QueueFull)
        );
    }

    #[test]
    fn system_clock_is_monotonic() {
        let clock = SystemClock::new();
        let a = clock.now();
        let b = clock.now();
        assert!(b >= a);
    }
}
