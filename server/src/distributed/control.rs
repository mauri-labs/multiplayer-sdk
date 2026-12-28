//! Control-event stream for one scope. Subscribe before snapshot. Deduplicate by
//! scope, epoch and revision. Applied revisions may lead durable revisions;
//! recovery starts from the durable cursor. Disconnect, revoke, expiry, a gap
//! and a missing final event fail closed. No polling: the caller schedules the
//! one-shot deadline returned by [`Follower::deadline`].

use std::collections::VecDeque;

/// Pending events held between subscribe and snapshot. Overflow fails closed.
pub const BUFFER: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Admission,
    Route,
    Transfer,
    Checkpoint,
    Revocation,
    Terminal,
}

impl Kind {
    fn closes(self) -> Option<Closed> {
        match self {
            Self::Revocation => Some(Closed::Revoked),
            Self::Terminal => Some(Closed::Terminal),
            Self::Admission | Self::Route | Self::Transfer | Self::Checkpoint => None,
        }
    }
}

/// Logical control event. The authenticated coordinator is the sole publisher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub scope: u64,
    pub epoch: u64,
    pub revision: u64,
    pub kind: Kind,
    pub tick: Option<u64>,
    pub expiry: u64,
}

/// Snapshot taken only after a subscription is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub scope: u64,
    pub epoch: u64,
    pub revision: u64,
    pub kind: Kind,
    pub tick: Option<u64>,
    pub expiry: u64,
    pub process_expiry: u64,
}

/// Durable cursor. Applied progress that is not yet durable is discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub scope: u64,
    pub epoch: u64,
    pub durable: u64,
    pub process_expiry: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    Revoked,
    Terminal,
    Disconnected,
    Expired,
    MissingFinal,
    Gap,
    Epoch,
    Buffer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    NotSubscribed,
    NeedSnapshot,
    WrongScope,
    StaleEpoch,
    Stale,
    Duplicate,
    Gap { expected: u64 },
    Expired,
    Closed,
    Invalid,
    BufferFull,
    Ahead,
    Exhausted,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Apply {
    Applied,
    Duplicate,
    Buffered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Subscribed,
    Live,
    Closed(Closed),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Live {
    epoch: u64,
    applied: u64,
    durable: u64,
    kind: Kind,
    tick: Option<u64>,
    expiry: u64,
}

/// Seat or host follower for one control scope.
#[derive(Clone, Debug)]
pub struct Follower {
    scope: u64,
    phase: Phase,
    live: Option<Live>,
    process_expiry: u64,
    pending: Vec<Event>,
    cursor: Option<Cursor>,
    replay: bool,
    observed_epoch: u64,
    closure_revision: u64,
}

impl Follower {
    pub fn new(scope: u64) -> Self {
        assert!(scope != 0);
        Self {
            scope,
            phase: Phase::Idle,
            live: None,
            process_expiry: 0,
            pending: Vec::new(),
            cursor: None,
            replay: false,
            observed_epoch: 0,
            closure_revision: 0,
        }
    }

    /// Restore the durable cursor after a restart. Applied work that was not
    /// committed is dropped. Subscribe before replay or snapshot.
    pub fn restore(scope: u64, cursor: Cursor) -> Self {
        let mut follower = Self::new(scope);
        if cursor.scope == scope && cursor.epoch != 0 && cursor.process_expiry != 0 {
            follower.cursor = Some(cursor);
            follower.observed_epoch = cursor.epoch;
            follower.process_expiry = cursor.process_expiry;
            follower.live = Some(Live {
                epoch: cursor.epoch,
                applied: cursor.durable,
                durable: cursor.durable,
                kind: Kind::Admission,
                tick: None,
                expiry: cursor.process_expiry,
            });
        }
        follower
    }

    pub fn scope(&self) -> u64 {
        self.scope
    }

    pub fn closed(&self) -> Option<Closed> {
        match self.phase {
            Phase::Closed(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn applied(&self) -> u64 {
        self.live.map_or(0, |live| live.applied)
    }

    pub fn durable(&self) -> u64 {
        self.live.map_or(0, |live| live.durable)
    }

    pub fn epoch(&self) -> Option<u64> {
        self.live.map(|live| live.epoch)
    }

    pub fn cursor(&self) -> Option<Cursor> {
        self.cursor
    }

    /// Next one-shot expiry, if rights are currently held or pending.
    pub fn deadline(&self) -> Option<u64> {
        match self.phase {
            Phase::Live => self.live.map(|live| live.expiry.min(self.process_expiry)),
            Phase::Subscribed if self.process_expiry != 0 => Some(self.process_expiry),
            _ => None,
        }
    }

    /// Protected delivery is allowed only while live, unexpired and certain.
    pub fn protected(&self, now: u64) -> bool {
        match (self.phase, self.live) {
            (Phase::Live, Some(live)) => {
                live.kind.closes().is_none()
                    && now < live.expiry
                    && now < self.process_expiry
                    && self.process_expiry != 0
            }
            _ => false,
        }
    }

    /// Open the event subscription. Required before snapshot or cursor replay.
    pub fn subscribe(&mut self) -> Result<(), Reject> {
        if matches!(self.phase, Phase::Closed(Closed::Terminal)) {
            return Err(Reject::Closed);
        }
        let previous = self.phase;
        self.pending.clear();
        self.phase = Phase::Subscribed;
        let resume = matches!(
            previous,
            Phase::Idle
                | Phase::Closed(
                    Closed::Gap | Closed::Disconnected | Closed::MissingFinal | Closed::Buffer
                )
        );
        self.replay = resume
            && self
                .cursor
                .is_some_and(|cursor| cursor.epoch == self.observed_epoch && cursor.durable != 0);
        if self.replay {
            let live = self.live.as_mut().ok_or(Reject::NeedSnapshot)?;
            live.applied = live.durable;
        }
        Ok(())
    }

    /// Install a snapshot. Events received after subscribe and newer than the
    /// snapshot revision are applied in order.
    pub fn snapshot(&mut self, snapshot: Snapshot, now: u64) -> Result<(), Reject> {
        if self.phase != Phase::Subscribed {
            return Err(Reject::NotSubscribed);
        }
        self.check_snapshot(snapshot, now)?;
        self.observe(snapshot.epoch, snapshot.revision, snapshot.kind);
        let durable = self
            .live
            .filter(|live| live.epoch == snapshot.epoch)
            .map_or(0, |live| live.durable.min(snapshot.revision));
        self.process_expiry = snapshot.process_expiry;
        self.live = Some(Live {
            epoch: snapshot.epoch,
            applied: snapshot.revision,
            durable,
            kind: snapshot.kind,
            tick: snapshot.tick,
            expiry: snapshot.expiry.min(snapshot.process_expiry),
        });
        self.cursor = Some(Cursor {
            scope: self.scope,
            epoch: snapshot.epoch,
            durable,
            process_expiry: snapshot.process_expiry,
        });
        self.replay = false;
        if let Some(reason) = snapshot.kind.closes() {
            self.pending.clear();
            self.phase = Phase::Closed(reason);
            return Ok(());
        }
        self.phase = Phase::Live;
        let pending = std::mem::take(&mut self.pending);
        for event in pending {
            if event.epoch < snapshot.epoch || event.revision <= snapshot.revision {
                continue;
            }
            self.apply_live(event, now)?;
        }
        Ok(())
    }

    /// Apply or buffer one event. Duplicates are ignored. A gap fails closed.
    pub fn apply(&mut self, event: Event, now: u64) -> Result<Apply, Reject> {
        if event.scope != self.scope {
            return Err(Reject::WrongScope);
        }
        if matches!(self.phase, Phase::Subscribed | Phase::Live) {
            if event.epoch == 0 || event.revision == 0 || event.expiry == 0 {
                return Err(Reject::Invalid);
            }
            if event.epoch < self.observed_epoch {
                return Err(Reject::StaleEpoch);
            }
            self.observe(event.epoch, event.revision, event.kind);
        }
        match self.phase {
            Phase::Idle => Err(Reject::NotSubscribed),
            Phase::Closed(_) => Err(Reject::Closed),
            Phase::Subscribed => self.buffer(event),
            Phase::Live => self.apply_live(event, now),
        }
    }

    /// Apply one durable history event. Live subscription events go through
    /// [`apply`](Self::apply) and remain buffered during catch-up.
    pub fn apply_replay(&mut self, event: Event) -> Result<Apply, Reject> {
        if self.phase != Phase::Subscribed || !self.replay {
            return Err(Reject::NeedSnapshot);
        }
        if event.scope != self.scope {
            return Err(Reject::WrongScope);
        }
        if event.epoch == 0 || event.revision == 0 || event.expiry == 0 {
            return Err(Reject::Invalid);
        }
        let live = self.live.ok_or(Reject::NeedSnapshot)?;
        self.observe(event.epoch, event.revision, event.kind);
        if event.epoch != live.epoch || event.epoch != self.observed_epoch {
            self.close(Closed::Epoch);
            return Err(Reject::StaleEpoch);
        }
        if event.revision <= live.applied {
            return Ok(Apply::Duplicate);
        }
        let expected = live.applied.checked_add(1).ok_or(Reject::Exhausted)?;
        if event.revision != expected {
            self.close(Closed::Gap);
            return Err(Reject::Gap { expected });
        }
        self.live = Some(Live {
            applied: event.revision,
            kind: event.kind,
            tick: event.tick,
            expiry: event.expiry,
            ..live
        });
        Ok(Apply::Applied)
    }

    /// Finish catch-up at an authenticated durable snapshot taken after
    /// subscribing. Protected delivery stays closed until this succeeds.
    pub fn complete_replay(&mut self, head: Snapshot, now: u64) -> Result<(), Reject> {
        if self.phase != Phase::Subscribed || !self.replay {
            return Err(Reject::NeedSnapshot);
        }
        let live = self.live.ok_or(Reject::NeedSnapshot)?;
        if live.epoch != head.epoch || live.applied != head.revision {
            return Err(Reject::NeedSnapshot);
        }
        self.snapshot(head, now)
    }

    /// Mark applied revisions durable. Durability cannot run ahead of apply.
    pub fn commit(&mut self, revision: u64) -> Result<(), Reject> {
        let Some(live) = self.live.as_mut() else {
            return Err(Reject::NeedSnapshot);
        };
        if revision < live.durable {
            return Err(Reject::Stale);
        }
        if revision > live.applied {
            return Err(Reject::Ahead);
        }
        live.durable = revision;
        self.cursor = Some(Cursor {
            scope: self.scope,
            epoch: live.epoch,
            durable: revision,
            process_expiry: self.process_expiry,
        });
        Ok(())
    }

    /// One-shot expiry at a known deadline. Does not read remote state.
    pub fn expire(&mut self, now: u64) -> Result<(), Reject> {
        if let Some(deadline) = self.deadline()
            && now >= deadline
        {
            self.close(Closed::Expired);
            return Err(Reject::Expired);
        }
        Ok(())
    }

    /// Transport or publisher disconnect. Rights become uncertain immediately.
    pub fn disconnect(&mut self) {
        if !matches!(
            self.phase,
            Phase::Closed(Closed::Revoked | Closed::Terminal | Closed::Expired)
        ) {
            self.close(Closed::Disconnected);
        }
    }

    /// Stream ended. A missing final revocation or terminal event fails closed.
    pub fn end(&mut self) {
        match (self.phase, self.live) {
            (Phase::Closed(_), _) => {}
            (Phase::Live, Some(live)) if live.kind.closes().is_some() => {
                self.close(live.kind.closes().unwrap());
            }
            _ => self.close(Closed::MissingFinal),
        }
    }

    fn check_snapshot(&self, snapshot: Snapshot, now: u64) -> Result<(), Reject> {
        if snapshot.scope != self.scope {
            return Err(Reject::WrongScope);
        }
        if snapshot.epoch == 0 || snapshot.revision == 0 || snapshot.process_expiry == 0 {
            return Err(Reject::Invalid);
        }
        if snapshot.expiry == 0 {
            return Err(Reject::Invalid);
        }
        if now >= snapshot.expiry || now >= snapshot.process_expiry {
            return Err(Reject::Expired);
        }
        if snapshot.epoch < self.observed_epoch {
            return Err(Reject::StaleEpoch);
        }
        if snapshot.epoch == self.observed_epoch
            && snapshot.revision < self.closure_revision
            && !self.pending.iter().any(|event| {
                event.epoch == snapshot.epoch
                    && event.revision == self.closure_revision
                    && event.kind.closes().is_some()
            })
        {
            return Err(Reject::Stale);
        }
        if let Some(live) = self.live
            && snapshot.epoch == live.epoch
            && snapshot.revision < live.durable
        {
            return Err(Reject::Stale);
        }
        Ok(())
    }

    fn observe(&mut self, epoch: u64, revision: u64, kind: Kind) {
        if epoch > self.observed_epoch {
            self.observed_epoch = epoch;
            self.closure_revision = 0;
        }
        if epoch == self.observed_epoch && kind.closes().is_some() {
            self.closure_revision = self.closure_revision.max(revision);
        }
    }

    fn buffer(&mut self, event: Event) -> Result<Apply, Reject> {
        if self.pending.iter().any(|held| {
            held.scope == event.scope
                && held.epoch == event.epoch
                && held.revision == event.revision
        }) {
            return Ok(Apply::Duplicate);
        }
        if self.pending.len() >= BUFFER {
            self.close(Closed::Buffer);
            return Err(Reject::BufferFull);
        }
        self.pending.push(event);
        Ok(Apply::Buffered)
    }

    fn apply_live(&mut self, event: Event, now: u64) -> Result<Apply, Reject> {
        if self.phase != Phase::Live {
            return Err(Reject::Closed);
        }
        let live = self.live.ok_or(Reject::NeedSnapshot)?;
        if event.epoch != live.epoch {
            if event.epoch < live.epoch {
                return Err(Reject::StaleEpoch);
            }
            self.close(Closed::Epoch);
            return Err(Reject::StaleEpoch);
        }
        if event.revision == 0 || event.expiry == 0 {
            return Err(Reject::Invalid);
        }
        if event.revision < live.applied {
            return Ok(Apply::Duplicate);
        }
        if event.revision == live.applied {
            return Ok(Apply::Duplicate);
        }
        let expected = live.applied.checked_add(1).ok_or(Reject::Exhausted)?;
        if event.revision != expected {
            self.close(Closed::Gap);
            return Err(Reject::Gap { expected });
        }
        if now >= event.expiry || now >= self.process_expiry {
            self.close(Closed::Expired);
            return Err(Reject::Expired);
        }
        let expiry = event.expiry.min(self.process_expiry);
        self.live = Some(Live {
            epoch: live.epoch,
            applied: event.revision,
            durable: live.durable,
            kind: event.kind,
            tick: event.tick.or(live.tick),
            expiry,
        });
        if let Some(reason) = event.kind.closes() {
            self.phase = Phase::Closed(reason);
        }
        Ok(Apply::Applied)
    }

    fn close(&mut self, reason: Closed) {
        self.pending.clear();
        self.phase = Phase::Closed(reason);
        self.replay = false;
    }
}

/// Sole publisher for one scope. Persist a published event with its delivery
/// intent before treating it as durable. Replay durable events even when the
/// last acknowledgement is lost.
#[derive(Clone, Debug)]
pub struct Publisher {
    scope: u64,
    epoch: u64,
    issued: u64,
    durable: u64,
    delivered: u64,
    process_expiry: u64,
    grant_ttl: u64,
    capacity: usize,
    log: VecDeque<Event>,
    last: Option<Event>,
}

impl Publisher {
    pub fn new(
        scope: u64,
        epoch: u64,
        process_expiry: u64,
        grant_ttl: u64,
        capacity: usize,
    ) -> Result<Self, Reject> {
        if scope == 0 || epoch == 0 || process_expiry == 0 || grant_ttl == 0 || capacity == 0 {
            return Err(Reject::Invalid);
        }
        Ok(Self {
            scope,
            epoch,
            issued: 0,
            durable: 0,
            delivered: 0,
            process_expiry,
            grant_ttl,
            capacity,
            log: VecDeque::new(),
            last: None,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn issued(&self) -> u64 {
        self.issued
    }

    pub fn durable(&self) -> u64 {
        self.durable
    }

    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    pub fn process_expiry(&self) -> u64 {
        self.process_expiry
    }

    /// Issue the next revision. The event is applied locally but not durable
    /// until [`commit`](Self::commit).
    pub fn publish(&mut self, kind: Kind, tick: Option<u64>, now: u64) -> Result<Event, Reject> {
        if now >= self.process_expiry {
            return Err(Reject::Expired);
        }
        let latest = self.log.back().copied().or(self.last);
        if latest.is_some_and(|event| event.kind == Kind::Terminal) {
            return Err(Reject::Closed);
        }
        if matches!(kind, Kind::Route | Kind::Transfer | Kind::Checkpoint) {
            let admitted = self
                .last
                .is_some_and(|event| event.kind.closes().is_none() && now < event.expiry);
            if !admitted || latest.is_some_and(|event| event.kind.closes().is_some()) {
                return Err(Reject::Closed);
            }
        }
        if self.log.len() >= self.capacity {
            return Err(Reject::Full);
        }
        let revision = self.issued.checked_add(1).ok_or(Reject::Exhausted)?;
        let expiry = now.saturating_add(self.grant_ttl).min(self.process_expiry);
        if expiry <= now {
            return Err(Reject::Expired);
        }
        let event = Event {
            scope: self.scope,
            epoch: self.epoch,
            revision,
            kind,
            tick,
            expiry,
        };
        self.issued = revision;
        self.log.push_back(event);
        Ok(event)
    }

    /// Persist issued revisions and their delivery intent together.
    pub fn commit(&mut self, revision: u64) -> Result<(), Reject> {
        if revision < self.durable {
            return Err(Reject::Stale);
        }
        if revision > self.issued {
            return Err(Reject::Ahead);
        }
        self.durable = revision;
        if let Some(event) = self
            .log
            .iter()
            .rev()
            .find(|event| event.revision == revision)
        {
            self.last = Some(*event);
        }
        Ok(())
    }

    /// Record subscriber acknowledgement. Lost acks do not drop durable events.
    pub fn ack(&mut self, scope: u64, epoch: u64, revision: u64) -> Result<(), Reject> {
        self.check_stream(scope, epoch)?;
        if revision < self.delivered {
            return Err(Reject::Stale);
        }
        if revision > self.durable {
            return Err(Reject::Ahead);
        }
        self.delivered = revision;
        self.drop_acked();
        Ok(())
    }

    /// Durable events after `after`, including a lost final event. A cursor
    /// older than the retained suffix requires a snapshot.
    pub fn replay(
        &self,
        scope: u64,
        epoch: u64,
        after: u64,
    ) -> Result<impl Iterator<Item = Event> + '_, Reject> {
        self.check_stream(scope, epoch)?;
        if after < self.delivered {
            return Err(Reject::NeedSnapshot);
        }
        if after > self.durable {
            return Err(Reject::Ahead);
        }
        Ok(self
            .log
            .iter()
            .copied()
            .filter(move |event| event.revision > after && event.revision <= self.durable))
    }

    /// Snapshot of the latest durable state. Caller must already be subscribed.
    pub fn snapshot(&self, now: u64) -> Result<Snapshot, Reject> {
        if now >= self.process_expiry {
            return Err(Reject::Expired);
        }
        let event = self.last.ok_or(Reject::NeedSnapshot)?;
        Ok(Snapshot {
            scope: self.scope,
            epoch: self.epoch,
            revision: event.revision,
            kind: event.kind,
            tick: event.tick,
            expiry: event.expiry,
            process_expiry: self.process_expiry,
        })
    }

    /// Restart with a new process epoch. Prior revisions cannot be reused.
    pub fn restart(&mut self, epoch: u64, process_expiry: u64) -> Result<(), Reject> {
        if epoch <= self.epoch || process_expiry == 0 {
            return Err(Reject::Invalid);
        }
        self.epoch = epoch;
        self.issued = 0;
        self.durable = 0;
        self.delivered = 0;
        self.process_expiry = process_expiry;
        self.log.clear();
        self.last = None;
        Ok(())
    }

    fn check_stream(&self, scope: u64, epoch: u64) -> Result<(), Reject> {
        if scope != self.scope {
            return Err(Reject::WrongScope);
        }
        if epoch != self.epoch {
            return Err(Reject::StaleEpoch);
        }
        Ok(())
    }

    fn drop_acked(&mut self) {
        while self
            .log
            .front()
            .is_some_and(|event| event.revision <= self.delivered)
        {
            self.log.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(revision: u64, kind: Kind, expiry: u64) -> Event {
        Event {
            scope: 7,
            epoch: 1,
            revision,
            kind,
            tick: Some(revision),
            expiry,
        }
    }

    fn snapshot(revision: u64, kind: Kind, expiry: u64, process_expiry: u64) -> Snapshot {
        Snapshot {
            scope: 7,
            epoch: 1,
            revision,
            kind,
            tick: Some(revision),
            expiry,
            process_expiry,
        }
    }

    fn live() -> Follower {
        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        follower
            .snapshot(snapshot(1, Kind::Admission, 50, 100), 10)
            .unwrap();
        follower
    }

    #[test]
    fn subscribe_before_snapshot_and_buffer_concurrent_events() {
        let mut follower = Follower::new(7);
        assert_eq!(
            follower.snapshot(snapshot(1, Kind::Admission, 50, 100), 10),
            Err(Reject::NotSubscribed)
        );
        assert_eq!(
            follower.apply(event(2, Kind::Route, 50), 10),
            Err(Reject::NotSubscribed)
        );
        follower.subscribe().unwrap();
        assert!(!follower.protected(10));
        assert_eq!(
            follower.apply(event(2, Kind::Route, 50), 10),
            Ok(Apply::Buffered)
        );
        assert_eq!(
            follower.apply(event(2, Kind::Route, 50), 10),
            Ok(Apply::Duplicate)
        );
        follower
            .snapshot(snapshot(1, Kind::Admission, 50, 100), 10)
            .unwrap();
        assert_eq!(follower.applied(), 2);
        assert!(follower.protected(10));
        assert_eq!(follower.durable(), 0);
    }

    #[test]
    fn dedup_gap_and_epoch_restart() {
        let mut follower = live();
        assert_eq!(
            follower.apply(event(1, Kind::Admission, 50), 11),
            Ok(Apply::Duplicate)
        );
        assert_eq!(
            follower.apply(event(3, Kind::Route, 50), 11),
            Err(Reject::Gap { expected: 2 })
        );
        assert_eq!(follower.closed(), Some(Closed::Gap));
        assert!(!follower.protected(11));

        let mut follower = live();
        let mut next = event(2, Kind::Route, 50);
        next.epoch = 2;
        assert_eq!(follower.apply(next, 11), Err(Reject::StaleEpoch));
        assert_eq!(follower.closed(), Some(Closed::Epoch));
        follower.subscribe().unwrap();
        let mut snap = snapshot(1, Kind::Admission, 80, 120);
        snap.epoch = 2;
        follower.snapshot(snap, 12).unwrap();
        assert_eq!(follower.epoch(), Some(2));
        assert!(follower.protected(12));
        let mut old = event(2, Kind::Route, 80);
        old.epoch = 1;
        assert_eq!(follower.apply(old, 12), Err(Reject::StaleEpoch));
    }

    #[test]
    fn expiry_process_lifetime_revoke_disconnect_and_missing_final() {
        let mut follower = live();
        assert_eq!(follower.deadline(), Some(50));
        follower.expire(49).unwrap();
        assert_eq!(follower.expire(50), Err(Reject::Expired));
        assert_eq!(follower.closed(), Some(Closed::Expired));
        assert!(!follower.protected(50));

        let mut follower = live();
        follower.apply(event(2, Kind::Route, 90), 20).unwrap();
        assert_eq!(follower.deadline(), Some(90));
        follower.expire(90).unwrap_err();
        assert!(!follower.protected(90));

        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        follower
            .snapshot(snapshot(1, Kind::Admission, 200, 40), 10)
            .unwrap();
        assert_eq!(follower.deadline(), Some(40));
        assert_eq!(follower.expire(40), Err(Reject::Expired));

        let mut follower = live();
        follower.apply(event(2, Kind::Revocation, 50), 12).unwrap();
        assert_eq!(follower.closed(), Some(Closed::Revoked));
        assert!(!follower.protected(12));
        assert_eq!(
            follower.apply(event(3, Kind::Route, 50), 12),
            Err(Reject::Closed)
        );

        let mut follower = live();
        follower.disconnect();
        assert_eq!(follower.closed(), Some(Closed::Disconnected));
        assert!(!follower.protected(12));

        let mut follower = live();
        follower.end();
        assert_eq!(follower.closed(), Some(Closed::MissingFinal));
        assert!(!follower.protected(12));

        let mut follower = live();
        follower.apply(event(2, Kind::Terminal, 50), 12).unwrap();
        follower.end();
        assert_eq!(follower.closed(), Some(Closed::Terminal));
        assert_eq!(follower.subscribe(), Err(Reject::Closed));

        let mut follower = live();
        follower.apply(event(2, Kind::Revocation, 50), 12).unwrap();
        follower.commit(2).unwrap();
        follower.subscribe().unwrap();
        assert!(!follower.protected(13));
        assert_eq!(
            follower.apply(event(3, Kind::Admission, 50), 13),
            Ok(Apply::Buffered)
        );
        assert!(!follower.protected(13));
        follower
            .snapshot(snapshot(3, Kind::Admission, 60, 100), 13)
            .unwrap();
        assert!(follower.protected(13));
    }

    #[test]
    fn applied_leads_durable_and_restore_replays_from_cursor() {
        let mut follower = live();
        follower.apply(event(2, Kind::Route, 50), 11).unwrap();
        follower.apply(event(3, Kind::Transfer, 50), 12).unwrap();
        assert_eq!(follower.applied(), 3);
        assert_eq!(follower.commit(2), Ok(()));
        assert_eq!(follower.durable(), 2);
        assert_eq!(follower.commit(4), Err(Reject::Ahead));
        assert_eq!(follower.commit(1), Err(Reject::Stale));

        let cursor = follower.cursor().unwrap();
        assert_eq!(
            cursor,
            Cursor {
                scope: 7,
                epoch: 1,
                durable: 2,
                process_expiry: 100
            }
        );
        let mut restored = Follower::restore(7, cursor);
        assert_eq!(restored.applied(), 2);
        assert_eq!(restored.durable(), 2);
        assert!(!restored.protected(13));
        restored.subscribe().unwrap();
        assert_eq!(
            restored.apply_replay(event(3, Kind::Transfer, 50)),
            Ok(Apply::Applied)
        );
        assert_eq!(restored.applied(), 3);
        assert!(!restored.protected(13));
        restored
            .complete_replay(snapshot(3, Kind::Transfer, 50, 100), 13)
            .unwrap();
        assert!(restored.protected(13));
        restored.commit(3).unwrap();
        assert_eq!(restored.durable(), 3);
    }

    #[test]
    fn publisher_replays_lost_final_event_and_restart_changes_epoch() {
        let mut publisher = Publisher::new(7, 1, 100, 20, 8).unwrap();
        let first = publisher.publish(Kind::Admission, Some(1), 10).unwrap();
        assert_eq!(first.revision, 1);
        assert_eq!(first.expiry, 30);
        publisher.commit(1).unwrap();
        let lost = publisher.publish(Kind::Revocation, Some(2), 11).unwrap();
        publisher.commit(2).unwrap();
        publisher.ack(7, 1, 1).unwrap();
        let replay: Vec<_> = publisher.replay(7, 1, 1).unwrap().collect();
        assert_eq!(replay, vec![lost]);
        publisher.ack(7, 1, 2).unwrap();
        assert!(matches!(
            publisher.replay(7, 1, 1),
            Err(Reject::NeedSnapshot)
        ));
        assert_eq!(publisher.snapshot(12).unwrap().kind, Kind::Revocation);

        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        let mut publisher = Publisher::new(7, 1, 100, 20, 8).unwrap();
        publisher.publish(Kind::Admission, Some(1), 10).unwrap();
        publisher.commit(1).unwrap();
        follower
            .snapshot(publisher.snapshot(10).unwrap(), 10)
            .unwrap();
        let route = publisher.publish(Kind::Route, Some(2), 11).unwrap();
        publisher.commit(2).unwrap();
        follower.apply(route, 11).unwrap();
        follower.commit(2).unwrap();
        assert!(follower.protected(11));

        publisher.restart(2, 200).unwrap();
        assert_eq!(publisher.epoch(), 2);
        assert_eq!(publisher.snapshot(12), Err(Reject::NeedSnapshot));
        follower.disconnect();
        assert!(!follower.protected(12));
        follower.subscribe().unwrap();
        publisher.publish(Kind::Admission, Some(3), 12).unwrap();
        publisher.commit(1).unwrap();
        follower
            .snapshot(publisher.snapshot(12).unwrap(), 12)
            .unwrap();
        assert_eq!(follower.epoch(), Some(2));
        assert!(follower.protected(12));
    }

    #[test]
    fn wrong_scope_expired_snapshot_and_buffer_overflow_fail_closed() {
        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        let mut snap = snapshot(1, Kind::Admission, 50, 100);
        snap.scope = 8;
        assert_eq!(follower.snapshot(snap, 10), Err(Reject::WrongScope));
        assert_eq!(
            follower.snapshot(snapshot(1, Kind::Admission, 10, 100), 10),
            Err(Reject::Expired)
        );
        follower
            .snapshot(snapshot(1, Kind::Admission, 50, 100), 10)
            .unwrap();
        let mut other = event(1, Kind::Route, 50);
        other.scope = 9;
        assert_eq!(follower.apply(other, 10), Err(Reject::WrongScope));

        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        for revision in 1..=BUFFER as u64 {
            follower
                .apply(event(revision, Kind::Route, 50), 10)
                .unwrap();
        }
        assert_eq!(
            follower.apply(event(BUFFER as u64 + 1, Kind::Route, 50), 10),
            Err(Reject::BufferFull)
        );
        assert_eq!(follower.closed(), Some(Closed::Buffer));
        assert!(!follower.protected(10));
    }

    #[test]
    fn reconnect_rewinds_and_keeps_access_closed_until_revocation_is_replayed() {
        let mut follower = live();
        follower.commit(1).unwrap();
        let route = event(2, Kind::Route, 12);
        follower.apply(route, 11).unwrap();
        follower.disconnect();
        follower.subscribe().unwrap();
        assert_eq!(follower.applied(), 1);
        assert_eq!(follower.apply_replay(route), Ok(Apply::Applied));
        assert!(!follower.protected(13));

        let head = snapshot(3, Kind::Revocation, 50, 100);
        assert_eq!(
            follower.complete_replay(head, 13),
            Err(Reject::NeedSnapshot)
        );
        follower
            .apply_replay(event(3, Kind::Revocation, 50))
            .unwrap();
        follower.complete_replay(head, 13).unwrap();
        assert_eq!(follower.closed(), Some(Closed::Revoked));
        assert!(!follower.protected(13));
    }

    #[test]
    fn newer_buffered_epoch_fences_older_snapshot_even_after_resubscribe() {
        let mut follower = Follower::new(7);
        follower.subscribe().unwrap();
        let mut revoked = event(1, Kind::Revocation, 50);
        revoked.epoch = 2;
        assert_eq!(follower.apply(revoked, 10), Ok(Apply::Buffered));
        let old = snapshot(1, Kind::Admission, 50, 100);
        assert_eq!(follower.snapshot(old, 10), Err(Reject::StaleEpoch));
        follower.disconnect();
        follower.subscribe().unwrap();
        assert_eq!(follower.snapshot(old, 11), Err(Reject::StaleEpoch));
        assert!(!follower.protected(11));

        let mut head = snapshot(1, Kind::Revocation, 50, 100);
        head.epoch = 2;
        follower.snapshot(head, 11).unwrap();
        assert_eq!(follower.closed(), Some(Closed::Revoked));
    }

    #[test]
    fn publisher_requires_admission_and_rejects_old_epoch_acknowledgements() {
        let mut publisher = Publisher::new(7, 1, 100, 20, 8).unwrap();
        assert_eq!(publisher.snapshot(10), Err(Reject::NeedSnapshot));
        assert_eq!(
            publisher.publish(Kind::Route, None, 10),
            Err(Reject::Closed)
        );
        publisher.publish(Kind::Admission, None, 10).unwrap();
        assert_eq!(publisher.snapshot(10), Err(Reject::NeedSnapshot));
        assert_eq!(
            publisher.publish(Kind::Transfer, None, 10),
            Err(Reject::Closed)
        );
        publisher.commit(1).unwrap();
        publisher.publish(Kind::Checkpoint, None, 11).unwrap();
        publisher.restart(2, 200).unwrap();
        assert_eq!(
            publisher.publish(Kind::Checkpoint, None, 12),
            Err(Reject::Closed)
        );
        publisher.publish(Kind::Admission, None, 12).unwrap();
        publisher.commit(1).unwrap();
        let revoked = publisher.publish(Kind::Revocation, None, 13).unwrap();
        assert_eq!(
            publisher.publish(Kind::Route, None, 13),
            Err(Reject::Closed)
        );
        publisher.commit(2).unwrap();
        assert_eq!(
            publisher.publish(Kind::Route, None, 14),
            Err(Reject::Closed)
        );
        assert_eq!(publisher.ack(7, 1, 2), Err(Reject::StaleEpoch));
        assert_eq!(publisher.ack(8, 2, 2), Err(Reject::WrongScope));
        assert!(matches!(publisher.replay(7, 1, 1), Err(Reject::StaleEpoch)));
        assert_eq!(
            publisher.replay(7, 2, 1).unwrap().collect::<Vec<_>>(),
            vec![revoked]
        );
    }
}
