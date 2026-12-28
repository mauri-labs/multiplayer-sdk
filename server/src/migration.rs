//! Trusted migration coordinator for one simulation group.
//! Persist the serialized record with compare-and-swap before acknowledging a
//! change. A copied checkpoint or standby receipt never grants write permission.
use crate::authority::{self, Authority, Offer, Owner};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Cursor as ByteCursor;

pub const MAX_CHECKPOINT: usize = 64 * 1024;
pub const MAX_COMMAND: usize = 16 * 1024;
pub const MAX_SUFFIX: usize = 512;
pub const MAX_SEATS: usize = 32;
pub const MAX_RECORD: usize = 1024 * 1024;
pub const MAX_RELEASE: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Stale,
    Busy,
    Expired,
    Behind,
    Full,
    Exhausted,
    Invalid,
    Gap { expected: u64 },
    Conflict,
    Unavailable,
    Oversize,
    Corrupt,
    Release,
    Terminal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub seat: u64,
    pub sequence: u64,
    pub global: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub processed: u64,
    pub durable: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub group: u64,
    pub revision: u64,
    pub seat: u64,
    pub generation: u64,
    pub deadline: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub global: u64,
    pub duplicate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub checkpoint: Vec<u8>,
    pub tick: u64,
    pub clock: u64,
    pub suffix: Vec<Command>,
    pub cursors: BTreeMap<u64, Cursor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standby {
    tick: u64,
    clock: u64,
    processed_global: u64,
    state: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seat {
    next: u64,
    processed: u64,
    durable: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inner {
    revision: u64,
    release: Vec<u8>,
    schema: Vec<u8>,
    sim_tick: u64,
    clock: u64,
    live_applied: u64,
    live_checkpoint: Vec<u8>,
    durable_tick: u64,
    durable_clock: u64,
    durable_applied: u64,
    durable_checkpoint: Vec<u8>,
    authority: Authority<Vec<u8>, Command>,
    offer: Option<Offer>,
    seats: BTreeMap<u64, Seat>,
    grants: BTreeMap<u64, Grant>,
    suffix: Vec<Command>,
    terminal: Option<Vec<u8>>,
}

pub struct Coordinator {
    inner: Inner,
    persisted: Option<Vec<u8>>,
    halted: bool,
}

fn map_auth(reject: authority::Reject) -> Reject {
    match reject {
        authority::Reject::Stale => Reject::Stale,
        authority::Reject::Busy => Reject::Busy,
        authority::Reject::Expired => Reject::Expired,
        authority::Reject::Behind => Reject::Behind,
        authority::Reject::Full => Reject::Full,
        authority::Reject::Exhausted => Reject::Exhausted,
        authority::Reject::Invalid => Reject::Invalid,
    }
}

fn bound_bytes(bytes: &[u8], max: usize) -> Result<(), Reject> {
    if bytes.len() > max {
        Err(Reject::Oversize)
    } else {
        Ok(())
    }
}

const MAX_RECORD_DEPTH: usize = 32;

fn encode(inner: &Inner) -> Result<Vec<u8>, Reject> {
    let bytes = rmp_serde::to_vec_named(inner).map_err(|_| Reject::Corrupt)?;
    bound_bytes(&bytes, MAX_RECORD)?;
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<Inner, Reject> {
    let mut cursor = ByteCursor::new(bytes);
    let mut de = rmp_serde::Deserializer::new(&mut cursor);
    de.set_max_depth(MAX_RECORD_DEPTH);
    let inner = Inner::deserialize(&mut de).map_err(|_| Reject::Corrupt)?;
    if cursor.position() != bytes.len() as u64 {
        return Err(Reject::Corrupt);
    }
    Ok(inner)
}

fn validate(inner: &Inner) -> Result<(), Reject> {
    if inner.revision == 0 || !inner.authority.consistent_record(inner.offer, MAX_SUFFIX) {
        return Err(Reject::Corrupt);
    }
    bound_bytes(&inner.release, MAX_RELEASE)?;
    bound_bytes(&inner.schema, MAX_RELEASE)?;
    bound_bytes(&inner.live_checkpoint, MAX_CHECKPOINT)?;
    bound_bytes(&inner.durable_checkpoint, MAX_CHECKPOINT)?;
    bound_bytes(&inner.authority.snapshot().state, MAX_CHECKPOINT)?;
    if inner.seats.is_empty() || inner.seats.len() > MAX_SEATS {
        return Err(Reject::Invalid);
    }
    if inner.suffix.len() > MAX_SUFFIX {
        return Err(Reject::Oversize);
    }
    if inner.sim_tick < inner.durable_tick
        || inner.live_applied < inner.durable_applied
        || inner.clock < inner.durable_clock
    {
        return Err(Reject::Corrupt);
    }
    if let Some(result) = &inner.terminal {
        bound_bytes(result, MAX_CHECKPOINT)?;
        if !inner.grants.is_empty() || inner.offer.is_some() {
            return Err(Reject::Corrupt);
        }
    }
    let snap = inner.authority.snapshot();
    if snap.tick != inner.sim_tick
        || snap.applied != inner.live_applied
        || snap.state != inner.live_checkpoint
    {
        return Err(Reject::Corrupt);
    }
    let generation = snap.owner.generation;
    let mut expected_global = inner.durable_applied;
    let mut pending_index = 0;
    for command in &inner.suffix {
        bound_bytes(&command.payload, MAX_COMMAND)?;
        expected_global = expected_global.checked_add(1).ok_or(Reject::Corrupt)?;
        if command.global != expected_global {
            return Err(Reject::Corrupt);
        }
        let Some(seat) = inner.seats.get(&command.seat) else {
            return Err(Reject::Corrupt);
        };
        if command.sequence == 0
            || command.sequence >= seat.next
            || command.sequence <= seat.durable
        {
            return Err(Reject::Corrupt);
        }
        if command.global <= inner.live_applied {
            if command.sequence > seat.processed {
                return Err(Reject::Corrupt);
            }
        } else {
            if command.sequence <= seat.processed {
                return Err(Reject::Corrupt);
            }
            let Some(input) = snap.pending.get(pending_index) else {
                return Err(Reject::Corrupt);
            };
            if input.sequence != command.global || input.command != *command {
                return Err(Reject::Corrupt);
            }
            pending_index += 1;
        }
    }
    if pending_index != snap.pending.len() {
        return Err(Reject::Corrupt);
    }
    if let Some(last) = inner.suffix.last() {
        if inner.live_applied > last.global {
            return Err(Reject::Corrupt);
        }
    } else if inner.live_applied != inner.durable_applied {
        return Err(Reject::Corrupt);
    }
    for (id, seat) in &inner.seats {
        if seat.durable > seat.processed || seat.processed >= seat.next {
            return Err(Reject::Corrupt);
        }
        let mut expected_seq = seat.durable;
        let mut saw_unprocessed = false;
        for command in inner.suffix.iter().filter(|command| command.seat == *id) {
            expected_seq = expected_seq.checked_add(1).ok_or(Reject::Corrupt)?;
            if command.sequence != expected_seq {
                return Err(Reject::Corrupt);
            }
            if command.sequence <= seat.processed {
                if saw_unprocessed {
                    return Err(Reject::Corrupt);
                }
            } else {
                saw_unprocessed = true;
            }
        }
        if seat.next != expected_seq.checked_add(1).ok_or(Reject::Corrupt)?
            || seat.processed > expected_seq
        {
            return Err(Reject::Corrupt);
        }
        if let Some(grant) = inner.grants.get(id)
            && (grant.seat != *id
                || grant.generation != generation
                || grant.group != inner.authority.snapshot().owner.group
                || grant.revision == 0
                || grant.revision > inner.revision
                || grant.deadline == 0)
        {
            return Err(Reject::Corrupt);
        }
    }
    if inner.grants.keys().any(|id| !inner.seats.contains_key(id)) {
        return Err(Reject::Corrupt);
    }
    Ok(())
}

fn recovery_of(inner: &Inner) -> Recovery {
    Recovery {
        checkpoint: inner.durable_checkpoint.clone(),
        tick: inner.durable_tick,
        clock: inner.durable_clock,
        suffix: inner
            .suffix
            .iter()
            .filter(|command| {
                inner
                    .seats
                    .get(&command.seat)
                    .is_some_and(|seat| command.sequence > seat.durable)
            })
            .cloned()
            .collect(),
        cursors: inner
            .seats
            .iter()
            .map(|(id, seat)| {
                (
                    *id,
                    Cursor {
                        processed: seat.processed,
                        durable: seat.durable,
                    },
                )
            })
            .collect(),
    }
}

/// Immutable rules binding and first complete host image for a new group.
pub struct Initial {
    pub release: Vec<u8>,
    pub schema: Vec<u8>,
    pub checkpoint: Vec<u8>,
    pub clock: u64,
}

impl Coordinator {
    /// Create and persist the first coordinator record. `cas` receives the
    /// previously durable bytes and the next serialization.
    pub fn create(
        group: u64,
        worker: u64,
        seats: &[u64],
        initial: Initial,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Self, Reject> {
        let Initial {
            release,
            schema,
            checkpoint,
            clock,
        } = initial;
        bound_bytes(&release, MAX_RELEASE)?;
        bound_bytes(&schema, MAX_RELEASE)?;
        bound_bytes(&checkpoint, MAX_CHECKPOINT)?;
        if seats.is_empty() || seats.len() > MAX_SEATS {
            return Err(Reject::Invalid);
        }
        let mut map = BTreeMap::new();
        for seat in seats {
            if map
                .insert(
                    *seat,
                    Seat {
                        next: 1,
                        processed: 0,
                        durable: 0,
                    },
                )
                .is_some()
            {
                return Err(Reject::Invalid);
            }
        }
        let inner = Inner {
            revision: 1,
            release,
            schema,
            sim_tick: 0,
            clock,
            live_applied: 0,
            live_checkpoint: checkpoint.clone(),
            durable_tick: 0,
            durable_clock: clock,
            durable_applied: 0,
            durable_checkpoint: checkpoint.clone(),
            authority: Authority::new(group, worker, checkpoint, MAX_SUFFIX),
            offer: None,
            seats: map,
            grants: BTreeMap::new(),
            suffix: Vec::new(),
            terminal: None,
        };
        validate(&inner)?;
        let bytes = encode(&inner)?;
        cas(None, &bytes)?;
        Ok(Self {
            inner,
            persisted: Some(bytes),
            halted: false,
        })
    }

    /// Restore from a durable record. Reject truncated, oversized, corrupt and
    /// wrong-release copies. Loading a copy does not grant write permission.
    pub fn restore(bytes: &[u8], release: &[u8], schema: &[u8]) -> Result<Self, Reject> {
        bound_bytes(bytes, MAX_RECORD)?;
        bound_bytes(release, MAX_RELEASE)?;
        bound_bytes(schema, MAX_RELEASE)?;
        let inner = decode(bytes)?;
        validate(&inner)?;
        if inner.release != release || inner.schema != schema {
            return Err(Reject::Release);
        }
        Ok(Self {
            inner,
            persisted: Some(bytes.to_vec()),
            halted: false,
        })
    }

    pub fn owner(&self) -> Owner {
        self.inner.authority.snapshot().owner
    }
    pub fn tick(&self) -> u64 {
        self.inner.sim_tick
    }
    pub fn clock(&self) -> u64 {
        self.inner.clock
    }
    pub fn checkpoint(&self) -> &[u8] {
        &self.inner.live_checkpoint
    }
    pub fn durable_checkpoint(&self) -> &[u8] {
        &self.inner.durable_checkpoint
    }
    pub fn suffix(&self) -> &[Command] {
        &self.inner.suffix
    }
    pub fn cursor(&self, seat: u64) -> Option<Cursor> {
        self.inner.seats.get(&seat).map(|seat| Cursor {
            processed: seat.processed,
            durable: seat.durable,
        })
    }
    pub fn grant_of(&self, seat: u64) -> Option<Grant> {
        self.inner.grants.get(&seat).copied()
    }
    pub fn terminal(&self) -> Option<&[u8]> {
        self.inner.terminal.as_deref()
    }
    pub fn halted(&self) -> bool {
        self.halted
    }
    pub fn persisted(&self) -> Option<&[u8]> {
        self.persisted.as_deref()
    }
    pub fn accepts(&self, owner: Owner) -> bool {
        !self.halted && self.inner.authority.accepts(owner)
    }

    fn transact<T>(
        &mut self,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
        f: impl FnOnce(&mut Inner) -> Result<T, Reject>,
    ) -> Result<T, Reject> {
        if self.halted {
            return Err(Reject::Unavailable);
        }
        let mut next = self.inner.clone();
        let out = f(&mut next)?;
        next.revision = next.revision.checked_add(1).ok_or(Reject::Exhausted)?;
        validate(&next)?;
        let bytes = encode(&next)?;
        match cas(self.persisted.as_deref(), &bytes) {
            Ok(()) => {
                self.inner = next;
                self.persisted = Some(bytes);
                Ok(out)
            }
            Err(reject) => {
                self.halted = true;
                Err(if reject == Reject::Stale {
                    Reject::Stale
                } else {
                    Reject::Unavailable
                })
            }
        }
    }

    fn live_grant(inner: &Inner, grant: Grant, now: u64) -> Result<(), Reject> {
        let Some(stored) = inner.grants.get(&grant.seat).copied() else {
            return Err(Reject::Stale);
        };
        if stored != grant || grant.generation != inner.authority.snapshot().owner.generation {
            return Err(Reject::Stale);
        }
        if now >= grant.deadline {
            return Err(Reject::Expired);
        }
        Ok(())
    }

    fn drain_authority(inner: &mut Inner, owner: Owner, applied: u64) -> Result<(), Reject> {
        let tick = inner
            .authority
            .snapshot()
            .tick
            .checked_add(1)
            .ok_or(Reject::Exhausted)?;
        let state = inner.live_checkpoint.clone();
        inner
            .authority
            .publish(owner, tick, applied, state)
            .map_err(map_auth)
    }

    /// Issue a seat grant bound to the current generation. Recipients drop it
    /// at `deadline`; this coordinator checks expiry on use.
    pub fn grant(
        &mut self,
        seat: u64,
        now: u64,
        lifetime: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Grant, Reject> {
        if lifetime == 0 {
            return Err(Reject::Invalid);
        }
        let deadline = now.checked_add(lifetime).ok_or(Reject::Exhausted)?;
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            if !inner.seats.contains_key(&seat) {
                return Err(Reject::Invalid);
            }
            let grant = Grant {
                group: inner.authority.snapshot().owner.group,
                revision: inner.revision.checked_add(1).ok_or(Reject::Exhausted)?,
                seat,
                generation: inner.authority.snapshot().owner.generation,
                deadline,
            };
            inner.grants.insert(seat, grant);
            Ok(grant)
        })
    }

    /// Invalidate only this admission. A delayed revoke must never
    /// invalidate a later grant, even if its deadline is identical.
    pub fn revoke(
        &mut self,
        grant: Grant,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<(), Reject> {
        self.transact(cas, |inner| {
            if inner.grants.get(&grant.seat) != Some(&grant) {
                return Err(Reject::Stale);
            }
            inner.grants.remove(&grant.seat);
            Ok(())
        })
    }

    /// Accept one seat command. A matching retry is idempotent. A gap is
    /// rejected with the expected sequence. The returned global id is the
    /// canonical suffix order across seats.
    pub fn accept(
        &mut self,
        grant: Grant,
        sequence: u64,
        payload: Vec<u8>,
        now: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Accepted, Reject> {
        if self.halted {
            return Err(Reject::Unavailable);
        }
        bound_bytes(&payload, MAX_COMMAND)?;
        if sequence == 0 {
            return Err(Reject::Invalid);
        }
        Self::live_grant(&self.inner, grant, now)?;
        if self.inner.terminal.is_some() {
            return Err(Reject::Terminal);
        }
        let seat = self.inner.seats.get(&grant.seat).ok_or(Reject::Invalid)?;
        if sequence < seat.next {
            if let Some(previous) = self
                .inner
                .suffix
                .iter()
                .find(|command| command.seat == grant.seat && command.sequence == sequence)
            {
                if previous.payload != payload {
                    return Err(Reject::Conflict);
                }
                return Ok(Accepted {
                    global: previous.global,
                    duplicate: true,
                });
            }
            if sequence <= seat.durable {
                return Ok(Accepted {
                    global: 0,
                    duplicate: true,
                });
            }
            return Err(Reject::Invalid);
        }
        if sequence != seat.next {
            return Err(Reject::Gap {
                expected: seat.next,
            });
        }
        self.transact(cas, |inner| {
            Self::live_grant(inner, grant, now)?;
            if inner.suffix.len() >= MAX_SUFFIX {
                return Err(Reject::Full);
            }
            let next_global = inner
                .authority
                .snapshot()
                .pending
                .back()
                .map_or(inner.authority.snapshot().applied, |input| input.sequence)
                .checked_add(1)
                .ok_or(Reject::Exhausted)?;
            let command = Command {
                seat: grant.seat,
                sequence,
                global: next_global,
                payload,
            };
            let assigned = inner.authority.enqueue(command.clone()).map_err(map_auth)?;
            if assigned != command.global {
                return Err(Reject::Corrupt);
            }
            inner.suffix.push(command.clone());
            let seat = inner.seats.get_mut(&grant.seat).ok_or(Reject::Invalid)?;
            seat.next = sequence.checked_add(1).ok_or(Reject::Exhausted)?;
            Ok(Accepted {
                global: command.global,
                duplicate: false,
            })
        })
    }

    /// Advance live processed state. Durable `ack` stays at the last recovery
    /// commit. Only the current owner may publish.
    pub fn publish(
        &mut self,
        owner: Owner,
        tick: u64,
        applied: u64,
        checkpoint: Vec<u8>,
        clock: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<(), Reject> {
        bound_bytes(&checkpoint, MAX_CHECKPOINT)?;
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            if !inner.authority.accepts(owner) {
                return Err(Reject::Stale);
            }
            if inner.sim_tick.checked_add(1) != Some(tick) {
                return Err(Reject::Invalid);
            }
            if clock < inner.clock {
                return Err(Reject::Invalid);
            }
            let previous = inner.authority.snapshot().applied;
            if applied < previous
                || applied
                    > inner
                        .suffix
                        .last()
                        .map_or(previous, |command| command.global)
            {
                return Err(Reject::Invalid);
            }
            inner.live_checkpoint = checkpoint;
            inner.sim_tick = tick;
            inner.clock = clock;
            inner.live_applied = applied;
            Self::drain_authority(inner, owner, applied)?;
            for command in inner
                .suffix
                .iter()
                .filter(|command| command.global <= applied)
            {
                let seat = inner.seats.get_mut(&command.seat).ok_or(Reject::Corrupt)?;
                if command.sequence == seat.processed + 1 {
                    seat.processed = command.sequence;
                } else if command.sequence > seat.processed + 1 {
                    return Err(Reject::Corrupt);
                }
            }
            Ok(())
        })
    }

    /// Trusted durable commit of the current live checkpoint. Advances every
    /// seat `ack` to `processedAck` and trims the durable prefix of the suffix.
    pub fn commit_recovery(
        &mut self,
        owner: Owner,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<(), Reject> {
        self.transact(cas, |inner| {
            if !inner.authority.accepts(owner) {
                return Err(Reject::Stale);
            }
            inner.durable_checkpoint = inner.live_checkpoint.clone();
            inner.durable_tick = inner.sim_tick;
            inner.durable_clock = inner.clock;
            inner.durable_applied = inner.live_applied;
            for seat in inner.seats.values_mut() {
                seat.durable = seat.processed;
            }
            inner.suffix.retain(|command| {
                inner
                    .seats
                    .get(&command.seat)
                    .is_some_and(|seat| command.sequence > seat.durable)
            });
            Ok(())
        })
    }

    pub fn prepare(
        &mut self,
        source: Owner,
        worker: u64,
        now: u64,
        deadline: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Offer, Reject> {
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            let offer = inner
                .authority
                .prepare(source, worker, now, deadline)
                .map_err(map_auth)?;
            inner.offer = Some(offer);
            Ok(offer)
        })
    }

    pub fn cancel(
        &mut self,
        offer: Offer,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<(), Reject> {
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            inner.authority.cancel(offer).map_err(map_auth)?;
            inner.offer = None;
            Ok(())
        })
    }

    /// One-shot expiry for a known offer or grant deadline. Call at that
    /// deadline; do not poll.
    pub fn expire(
        &mut self,
        now: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<(), Reject> {
        let expired_offer = self.inner.offer.is_some_and(|offer| now >= offer.deadline);
        let expired_grant = self
            .inner
            .grants
            .values()
            .any(|grant| now >= grant.deadline);
        if !expired_offer && !expired_grant {
            return Ok(());
        }
        self.transact(cas, |inner| {
            if let Some(offer) = inner.offer
                && now >= offer.deadline
            {
                inner.authority.cancel(offer).map_err(map_auth)?;
                inner.offer = None;
            }
            inner.grants.retain(|_, grant| now < grant.deadline);
            Ok(())
        })
    }

    /// Planned cutover. Destination must have installed the exact live tick.
    /// Old grants become stale with the new generation.
    pub fn commit(
        &mut self,
        offer: Offer,
        worker: u64,
        installed_tick: u64,
        now: u64,
        cooldown: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Owner, Reject> {
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            if inner.offer != Some(offer) {
                return Err(Reject::Stale);
            }
            if now >= offer.deadline {
                return Err(Reject::Expired);
            }
            if installed_tick != inner.sim_tick {
                return Err(Reject::Behind);
            }
            let authority_tick = inner.authority.snapshot().tick;
            inner
                .authority
                .commit(offer, worker, authority_tick, now, cooldown)
                .map_err(map_auth)?;
            inner.offer = None;
            inner.grants.clear();
            Ok(inner.authority.snapshot().owner)
        })
    }

    /// Fence the lost owner, restore the durable checkpoint and return the
    /// suffix to replay from each seat `ack`. Processed progress after that
    /// point is discarded until replay.
    pub fn recover(
        &mut self,
        failed: Owner,
        replacement: u64,
        now: u64,
        cooldown: u64,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Recovery, Reject> {
        self.transact(cas, |inner| {
            if inner.terminal.is_some() {
                return Err(Reject::Terminal);
            }
            inner
                .authority
                .recover(failed, replacement, now, cooldown)
                .map_err(map_auth)?;
            inner.offer = None;
            inner.live_checkpoint = inner.durable_checkpoint.clone();
            inner.sim_tick = inner.durable_tick;
            inner.clock = inner.durable_clock;
            inner.live_applied = inner.durable_applied;
            for seat in inner.seats.values_mut() {
                seat.processed = seat.durable;
            }
            inner.grants.clear();
            inner
                .authority
                .rewind(
                    inner.durable_tick,
                    inner.durable_applied,
                    inner.durable_checkpoint.clone(),
                    inner.suffix.clone(),
                )
                .map_err(map_auth)?;
            let mut recovery = recovery_of(inner);
            for cursor in recovery.cursors.values_mut() {
                cursor.processed = cursor.durable;
            }
            Ok(recovery)
        })
    }

    pub fn recovery(&self) -> Recovery {
        recovery_of(&self.inner)
    }

    pub fn standby(&self) -> Standby {
        Standby {
            tick: self.tick(),
            clock: self.clock(),
            processed_global: self.inner.live_applied,
            state: self.checkpoint().to_vec(),
        }
    }

    /// Record a terminal result once. A matching retry returns the stored bytes.
    pub fn finish(
        &mut self,
        owner: Owner,
        result: Vec<u8>,
        cas: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject>,
    ) -> Result<Vec<u8>, Reject> {
        if self.halted {
            return Err(Reject::Unavailable);
        }
        bound_bytes(&result, MAX_CHECKPOINT)?;
        if !self.inner.authority.accepts(owner) {
            return Err(Reject::Stale);
        }
        if let Some(existing) = &self.inner.terminal {
            return if existing == &result {
                Ok(existing.clone())
            } else {
                Err(Reject::Conflict)
            };
        }
        self.transact(cas, |inner| {
            if !inner.authority.accepts(owner) {
                return Err(Reject::Stale);
            }
            if let Some(offer) = inner.offer {
                inner.authority.cancel(offer).map_err(map_auth)?;
                inner.offer = None;
            }
            inner.terminal = Some(result.clone());
            inner.grants.clear();
            Ok(result)
        })
    }
}

impl Standby {
    pub fn tick(&self) -> u64 {
        self.tick
    }
    pub fn clock(&self) -> u64 {
        self.clock
    }
    pub fn processed_global(&self) -> u64 {
        self.processed_global
    }
    pub fn state(&self) -> &[u8] {
        &self.state
    }
    /// Execute one suffix command read-only. The receipt is not durable.
    pub fn apply(
        &mut self,
        command: &Command,
        clock: u64,
        step: impl FnOnce(&[u8], &Command) -> Result<Vec<u8>, Reject>,
    ) -> Result<(), Reject> {
        let expected = self
            .processed_global
            .checked_add(1)
            .ok_or(Reject::Exhausted)?;
        if command.global != expected {
            return Err(Reject::Gap { expected });
        }
        if clock < self.clock {
            return Err(Reject::Invalid);
        }
        let next = step(&self.state, command)?;
        bound_bytes(&next, MAX_CHECKPOINT)?;
        self.state = next;
        self.processed_global = command.global;
        self.clock = clock;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Store {
        bytes: Option<Vec<u8>>,
        fail: bool,
    }
    impl Store {
        fn cas(&mut self, expected: Option<&[u8]>, next: &[u8]) -> Result<(), Reject> {
            if self.fail {
                return Err(Reject::Unavailable);
            }
            if self.bytes.as_deref() != expected {
                return Err(Reject::Stale);
            }
            self.bytes = Some(next.to_vec());
            Ok(())
        }
    }

    fn cas<'a>(
        store: &'a mut Store,
    ) -> impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject> + 'a {
        move |expected, next| store.cas(expected, next)
    }

    fn boot(store: &mut Store) -> Coordinator {
        Coordinator::create(
            7,
            1,
            &[1, 2],
            Initial {
                release: b"rel-a".to_vec(),
                schema: b"sch-a".to_vec(),
                checkpoint: b"tick0".to_vec(),
                clock: 10,
            },
            &mut cas(store),
        )
        .unwrap()
    }

    fn grant(coord: &mut Coordinator, store: &mut Store, seat: u64) -> Grant {
        coord.grant(seat, 0, 50, &mut cas(store)).unwrap()
    }

    #[test]
    fn readmission_fences_revoked_and_cross_group_grants() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let old = grant(&mut coord, &mut store, 1);
        coord.revoke(old, &mut cas(&mut store)).unwrap();
        let current = grant(&mut coord, &mut store, 1);
        assert_ne!(old, current);
        assert_eq!(coord.revoke(old, &mut cas(&mut store)), Err(Reject::Stale));
        for denied in [
            old,
            Grant {
                group: 99,
                ..current
            },
        ] {
            assert_eq!(
                coord.accept(denied, 1, vec![1], 1, &mut cas(&mut store)),
                Err(Reject::Stale)
            );
        }
        coord
            .accept(current, 1, vec![1], 1, &mut cas(&mut store))
            .unwrap();
    }

    #[test]
    fn process_restore_replays_suffix_from_durable_ack() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let owner = coord.owner();
        let g1 = grant(&mut coord, &mut store, 1);
        let g2 = grant(&mut coord, &mut store, 2);
        for seq in 1..=2 {
            coord
                .accept(
                    g1,
                    seq,
                    format!("a{seq}").into_bytes(),
                    1,
                    &mut cas(&mut store),
                )
                .unwrap();
            coord
                .accept(
                    g2,
                    seq,
                    format!("b{seq}").into_bytes(),
                    1,
                    &mut cas(&mut store),
                )
                .unwrap();
        }
        coord
            .publish(owner, 1, 4, b"tick1".to_vec(), 11, &mut cas(&mut store))
            .unwrap();
        coord.commit_recovery(owner, &mut cas(&mut store)).unwrap();
        for seq in 3..=4 {
            coord
                .accept(
                    g1,
                    seq,
                    format!("a{seq}").into_bytes(),
                    2,
                    &mut cas(&mut store),
                )
                .unwrap();
            coord
                .accept(
                    g2,
                    seq,
                    format!("b{seq}").into_bytes(),
                    2,
                    &mut cas(&mut store),
                )
                .unwrap();
        }
        coord
            .publish(owner, 2, 8, b"tick2".to_vec(), 12, &mut cas(&mut store))
            .unwrap();
        assert_eq!(
            coord.cursor(1),
            Some(Cursor {
                processed: 4,
                durable: 2
            })
        );

        let bytes = store.bytes.clone().unwrap();
        let mut restored = Coordinator::restore(&bytes, b"rel-a", b"sch-a").unwrap();
        assert_eq!(restored.owner(), owner);
        assert_eq!(
            restored.cursor(1),
            Some(Cursor {
                processed: 4,
                durable: 2
            })
        );
        let recovery = restored
            .recover(owner, 9, 3, 1, &mut cas(&mut store))
            .unwrap();
        assert_eq!(recovery.checkpoint, b"tick1");
        assert_eq!(recovery.tick, 1);
        assert_eq!(restored.checkpoint(), b"tick1");
        assert_eq!(
            recovery.cursors.get(&1),
            Some(&Cursor {
                processed: 2,
                durable: 2
            })
        );
        assert_eq!(recovery.suffix.len(), 4);
        assert_eq!(recovery.suffix[0].payload, b"a3");
        assert_eq!(recovery.suffix[3].payload, b"b4");
        assert!(!restored.accepts(owner));
        assert_eq!(
            restored.accept(g1, 5, b"late".to_vec(), 4, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        let fresh = grant(&mut restored, &mut store, 1);
        assert_ne!(fresh.generation, g1.generation);
        let done = restored
            .finish(restored.owner(), b"win".to_vec(), &mut cas(&mut store))
            .unwrap();
        assert_eq!(
            restored
                .finish(restored.owner(), b"win".to_vec(), &mut cas(&mut store))
                .unwrap(),
            done
        );
        assert_eq!(
            restored.finish(restored.owner(), b"lose".to_vec(), &mut cas(&mut store)),
            Err(Reject::Conflict)
        );
    }

    #[test]
    fn split_brain_and_stale_writer_fail_closed() {
        let mut store = Store::default();
        let mut first = boot(&mut store);
        let bytes = store.bytes.clone().unwrap();
        let mut second = Coordinator::restore(&bytes, b"rel-a", b"sch-a").unwrap();
        let g = grant(&mut first, &mut store, 1);
        first
            .accept(g, 1, b"one".to_vec(), 1, &mut cas(&mut store))
            .unwrap();
        assert_eq!(
            second.grant(1, 0, 50, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        assert!(second.halted());
        assert_eq!(
            second.accept(g, 1, b"one".to_vec(), 1, &mut cas(&mut store)),
            Err(Reject::Unavailable)
        );
        let live = Coordinator::restore(store.bytes.as_ref().unwrap(), b"rel-a", b"sch-a").unwrap();
        assert_eq!(live.suffix().len(), 1);
        assert_eq!(
            first.publish(
                Owner {
                    worker: 99,
                    ..first.owner()
                },
                1,
                1,
                b"x".to_vec(),
                11,
                &mut cas(&mut store)
            ),
            Err(Reject::Stale)
        );
        assert!(!first.halted());
    }

    #[test]
    fn failed_commit_and_expired_offer_leave_source_owner() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let source = coord.owner();
        let offer = coord
            .prepare(source, 2, 1, 5, &mut cas(&mut store))
            .unwrap();
        let standby = coord.standby();
        assert_eq!(standby.state(), b"tick0");
        store.fail = true;
        assert_eq!(
            coord.commit(offer, 2, 0, 2, 1, &mut cas(&mut store)),
            Err(Reject::Unavailable)
        );
        assert!(coord.halted());
        assert_eq!(coord.owner(), source);
        store.fail = false;
        let mut restored =
            Coordinator::restore(store.bytes.as_ref().unwrap(), b"rel-a", b"sch-a").unwrap();
        assert_eq!(restored.owner(), source);
        restored.expire(5, &mut cas(&mut store)).unwrap();
        assert_eq!(
            restored.commit(offer, 2, 0, 5, 1, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        let offer = restored
            .prepare(source, 2, 5, 9, &mut cas(&mut store))
            .unwrap();
        let g = grant(&mut restored, &mut store, 1);
        restored
            .accept(g, 1, b"mv".to_vec(), 6, &mut cas(&mut store))
            .unwrap();
        restored
            .publish(source, 1, 1, b"tick1".to_vec(), 11, &mut cas(&mut store))
            .unwrap();
        assert_eq!(
            restored.commit(offer, 2, 0, 6, 1, &mut cas(&mut store)),
            Err(Reject::Behind)
        );
        let mut standby = restored.standby();
        assert_eq!(standby.state(), b"tick1");
        let cmd = restored.suffix()[0].clone();
        assert_eq!(
            standby.apply(&cmd, 11, |_, _| unreachable!()),
            Err(Reject::Gap { expected: 2 })
        );
        assert_eq!(standby.processed_global(), 1);
        let next = restored
            .commit(offer, 2, 1, 6, 1, &mut cas(&mut store))
            .unwrap();
        assert_eq!(next.worker, 2);
        assert_eq!(
            restored.publish(source, 2, 1, b"nope".to_vec(), 12, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        assert_eq!(
            restored.accept(g, 2, b"old".to_vec(), 6, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        assert_eq!(
            restored.commit(offer, 2, 1, 9, 1, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
    }

    #[test]
    fn gaps_and_idempotent_duplicates() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let g = grant(&mut coord, &mut store, 1);
        assert_eq!(
            coord.accept(g, 2, b"skip".to_vec(), 1, &mut cas(&mut store)),
            Err(Reject::Gap { expected: 1 })
        );
        let first = coord
            .accept(g, 1, b"one".to_vec(), 1, &mut cas(&mut store))
            .unwrap();
        let retry = coord
            .accept(g, 1, b"one".to_vec(), 1, &mut cas(&mut store))
            .unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.global, first.global);
        assert_eq!(
            coord.accept(g, 1, b"other".to_vec(), 1, &mut cas(&mut store)),
            Err(Reject::Conflict)
        );
        assert_eq!(coord.suffix().len(), 1);
        coord.expire(50, &mut cas(&mut store)).unwrap();
        assert_eq!(
            coord.accept(g, 2, b"two".to_vec(), 50, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
    }

    #[test]
    fn oversize_corrupt_and_wrong_release_are_rejected() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let g = grant(&mut coord, &mut store, 1);
        assert_eq!(
            coord.accept(g, 1, vec![0; MAX_COMMAND + 1], 1, &mut cas(&mut store)),
            Err(Reject::Oversize)
        );
        assert_eq!(
            coord.publish(
                coord.owner(),
                1,
                0,
                vec![1; MAX_CHECKPOINT + 1],
                11,
                &mut cas(&mut store)
            ),
            Err(Reject::Oversize)
        );
        let bytes = store.bytes.clone().unwrap();
        assert_eq!(
            Coordinator::restore(&bytes, b"rel-b", b"sch-a").err(),
            Some(Reject::Release)
        );
        assert_eq!(
            Coordinator::restore(&bytes[..bytes.len() / 2], b"rel-a", b"sch-a").err(),
            Some(Reject::Corrupt)
        );
        assert_eq!(
            Coordinator::restore(&vec![0; MAX_RECORD + 1], b"rel-a", b"sch-a").err(),
            Some(Reject::Oversize)
        );
        assert_eq!(
            Coordinator::create(
                7,
                1,
                &[1],
                Initial {
                    release: b"rel-a".to_vec(),
                    schema: b"sch-a".to_vec(),
                    checkpoint: vec![0; MAX_CHECKPOINT + 1],
                    clock: 0,
                },
                &mut cas(&mut Store::default()),
            )
            .err(),
            Some(Reject::Oversize)
        );
    }

    fn accept_pair(
        coord: &mut Coordinator,
        store: &mut Store,
        g1: Grant,
        g2: Grant,
        seq: u64,
        now: u64,
    ) {
        coord
            .accept(
                g1,
                seq,
                format!("a{seq}").into_bytes(),
                now,
                &mut cas(store),
            )
            .unwrap();
        coord
            .accept(
                g2,
                seq,
                format!("b{seq}").into_bytes(),
                now,
                &mut cas(store),
            )
            .unwrap();
    }

    #[test]
    fn consecutive_partial_replay_and_stale_grants() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let owner = coord.owner();
        let g1 = grant(&mut coord, &mut store, 1);
        let g2 = grant(&mut coord, &mut store, 2);
        for seq in 1..=2 {
            accept_pair(&mut coord, &mut store, g1, g2, seq, 1);
        }
        coord
            .publish(owner, 1, 4, b"tick1".to_vec(), 11, &mut cas(&mut store))
            .unwrap();
        coord.commit_recovery(owner, &mut cas(&mut store)).unwrap();
        for seq in 3..=4 {
            accept_pair(&mut coord, &mut store, g1, g2, seq, 2);
        }
        coord
            .publish(owner, 2, 8, b"tick2".to_vec(), 12, &mut cas(&mut store))
            .unwrap();

        let recovery = coord.recover(owner, 9, 3, 1, &mut cas(&mut store)).unwrap();
        assert_eq!(recovery.checkpoint, b"tick1");
        assert_eq!(recovery.suffix.len(), 4);
        assert_eq!(coord.checkpoint(), b"tick1");
        assert_eq!(
            coord.accept(g1, 5, b"late".to_vec(), 4, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        let replay = grant(&mut coord, &mut store, 1);
        assert_ne!(replay.generation, g1.generation);
        let first = coord.suffix()[0].global;
        coord
            .publish(
                coord.owner(),
                2,
                first,
                b"partial".to_vec(),
                13,
                &mut cas(&mut store),
            )
            .unwrap();
        assert_eq!(
            coord.cursor(1),
            Some(Cursor {
                processed: 3,
                durable: 2
            })
        );

        let owner = coord.owner();
        let recovery = coord.recover(owner, 8, 4, 1, &mut cas(&mut store)).unwrap();
        assert_eq!(recovery.checkpoint, b"tick1");
        assert_eq!(recovery.tick, 1);
        assert_eq!(recovery.suffix.len(), 4);
        assert_eq!(recovery.suffix[0].payload, b"a3");
        assert_eq!(
            coord.cursor(1),
            Some(Cursor {
                processed: 2,
                durable: 2
            })
        );
        assert_eq!(
            coord.accept(replay, 5, b"late".to_vec(), 5, &mut cas(&mut store)),
            Err(Reject::Stale)
        );
        let fresh = grant(&mut coord, &mut store, 1);
        let fresh2 = grant(&mut coord, &mut store, 2);
        coord
            .publish(
                coord.owner(),
                2,
                6,
                b"tick2a".to_vec(),
                14,
                &mut cas(&mut store),
            )
            .unwrap();
        coord
            .publish(
                coord.owner(),
                3,
                8,
                b"tick2b".to_vec(),
                15,
                &mut cas(&mut store),
            )
            .unwrap();
        assert_eq!(
            coord.cursor(1),
            Some(Cursor {
                processed: 4,
                durable: 2
            })
        );
        coord
            .accept(fresh, 5, b"a5".to_vec(), 6, &mut cas(&mut store))
            .unwrap();
        coord
            .accept(fresh2, 5, b"b5".to_vec(), 6, &mut cas(&mut store))
            .unwrap();
        assert_eq!(coord.suffix().len(), 6);
    }

    #[test]
    fn finish_rejects_stale_owner_and_blocks_terminal_transitions() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let owner = coord.owner();
        let offer = coord.prepare(owner, 2, 1, 8, &mut cas(&mut store)).unwrap();
        let done = coord
            .finish(owner, b"win".to_vec(), &mut cas(&mut store))
            .unwrap();
        assert_eq!(
            coord
                .finish(owner, b"win".to_vec(), &mut cas(&mut store))
                .unwrap(),
            done
        );
        assert_eq!(
            coord.finish(
                Owner {
                    worker: 99,
                    ..owner
                },
                b"win".to_vec(),
                &mut cas(&mut store)
            ),
            Err(Reject::Stale)
        );
        assert_eq!(
            coord.grant(1, 2, 10, &mut cas(&mut store)),
            Err(Reject::Terminal)
        );
        assert_eq!(
            coord.publish(owner, 1, 0, b"x".to_vec(), 11, &mut cas(&mut store)),
            Err(Reject::Terminal)
        );
        assert_eq!(
            coord.prepare(owner, 3, 2, 9, &mut cas(&mut store)),
            Err(Reject::Terminal)
        );
        assert_eq!(
            coord.commit(offer, 2, 0, 2, 1, &mut cas(&mut store)),
            Err(Reject::Terminal)
        );
        assert_eq!(
            coord.recover(owner, 4, 2, 1, &mut cas(&mut store)),
            Err(Reject::Terminal)
        );
        coord.commit_recovery(owner, &mut cas(&mut store)).unwrap();
    }

    #[test]
    fn clock_must_not_go_backwards() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let owner = coord.owner();
        assert_eq!(
            coord.publish(owner, 1, 0, b"tick1".to_vec(), 9, &mut cas(&mut store)),
            Err(Reject::Invalid)
        );
        coord
            .publish(owner, 1, 0, b"tick1".to_vec(), 11, &mut cas(&mut store))
            .unwrap();
        let mut standby = coord.standby();
        let g = grant(&mut coord, &mut store, 1);
        coord
            .accept(g, 1, b"mv".to_vec(), 1, &mut cas(&mut store))
            .unwrap();
        let cmd = coord.suffix()[0].clone();
        assert_eq!(
            standby.apply(&cmd, 10, |state, _| Ok(state.to_vec())),
            Err(Reject::Invalid)
        );
        standby
            .apply(&cmd, 11, |state, _| Ok(state.to_vec()))
            .unwrap();
        assert_eq!(standby.clock(), 11);
    }

    #[test]
    fn restore_rejects_inconsistent_suffix_and_authority() {
        let mut store = Store::default();
        let mut coord = boot(&mut store);
        let owner = coord.owner();
        let g1 = grant(&mut coord, &mut store, 1);
        let g2 = grant(&mut coord, &mut store, 2);
        accept_pair(&mut coord, &mut store, g1, g2, 1, 1);
        coord
            .publish(owner, 1, 2, b"tick1".to_vec(), 11, &mut cas(&mut store))
            .unwrap();
        let bytes = store.bytes.clone().unwrap();
        let restored = Coordinator::restore(&bytes, b"rel-a", b"sch-a").unwrap();
        assert_eq!(restored.suffix().len(), 2);
        assert_eq!(restored.suffix()[0].global, 1);
        assert_eq!(restored.tick(), 1);
        assert_eq!(restored.checkpoint(), b"tick1");

        let mut inner = decode(&bytes).unwrap();
        inner.suffix[0].global = 9;
        let tampered = encode(&inner).unwrap();
        assert_eq!(
            Coordinator::restore(&tampered, b"rel-a", b"sch-a").err(),
            Some(Reject::Corrupt)
        );

        let mut inner = decode(&bytes).unwrap();
        inner.live_applied = 0;
        let tampered = encode(&inner).unwrap();
        assert_eq!(
            Coordinator::restore(&tampered, b"rel-a", b"sch-a").err(),
            Some(Reject::Corrupt)
        );

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            Coordinator::restore(&trailing, b"rel-a", b"sch-a").err(),
            Some(Reject::Corrupt)
        );
    }
}
