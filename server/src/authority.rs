//! Single-writer transfer for an indivisible simulation group (including pairs).
//! The coordinator serializes these operations with publication and storage.
//! Worker identity comes from authenticated transport, never from game input.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub group: u64,
    pub worker: u64,
    pub generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub source: Owner,
    pub target: Owner,
    pub deadline: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input<C> {
    pub sequence: u64,
    pub command: C,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot<S, C> {
    pub owner: Owner,
    pub tick: u64,
    pub applied: u64,
    pub state: S,
    pub pending: VecDeque<Input<C>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Stale,
    Busy,
    Expired,
    Behind,
    Full,
    Exhausted,
    Invalid,
}
/// Persist the entire coordinator record atomically before acknowledging a
/// change. A snapshot alone omits allocated generations and is not a backup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Authority<S, C> {
    snapshot: Snapshot<S, C>,
    allocated: u64,
    offer: Option<Offer>,
    capacity: usize,
    move_after: u64,
}
impl<S, C> Authority<S, C> {
    /// Group IDs must be unique across restarts and may not be recycled.
    pub fn new(group: u64, worker: u64, state: S, capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            snapshot: Snapshot {
                owner: Owner {
                    group,
                    worker,
                    generation: 1,
                },
                tick: 0,
                applied: 0,
                state,
                pending: VecDeque::new(),
            },
            allocated: 1,
            offer: None,
            capacity,
            move_after: 0,
        }
    }
    pub fn snapshot(&self) -> &Snapshot<S, C> {
        &self.snapshot
    }
    pub fn accepts(&self, owner: Owner) -> bool {
        self.snapshot.owner == owner
    }

    pub(crate) fn consistent_record(&self, offer: Option<Offer>, capacity: usize) -> bool {
        let current = self.snapshot.owner;
        self.capacity == capacity && current.generation != 0
            && self.allocated >= current.generation && self.offer == offer
            && offer.is_none_or(|o| {
                o.source == current && o.target.group == current.group
                    && o.target.worker != current.worker && o.deadline > 0
                    && o.target.generation == self.allocated
                    && o.target.generation > current.generation
            })
    }

    /// Install the durable position and its contiguous replay suffix after
    /// recovery fenced the old writer. Never rewind the generation allocator.
    pub(crate) fn rewind(
        &mut self,
        tick: u64,
        applied: u64,
        state: S,
        pending: Vec<C>,
    ) -> Result<(), Reject> {
        let s = &self.snapshot;
        let end = s.pending.back().map_or(s.applied, |c| c.sequence);
        if self.offer.is_some()
            || tick > s.tick
            || applied > s.applied
            || pending.len() > self.capacity
            || applied.checked_add(pending.len() as u64) != Some(end)
        {
            return Err(Reject::Invalid);
        }
        self.snapshot = Snapshot {
            owner: s.owner,
            tick,
            applied,
            state,
            pending: pending.into_iter().enumerate().map(|(i, command)| Input {
                sequence: applied + i as u64 + 1,
                command,
            }).collect(),
        };
        Ok(())
    }
    fn allocate(&mut self, worker: u64) -> Result<Owner, Reject> {
        self.allocated = self.allocated.checked_add(1).ok_or(Reject::Exhausted)?;
        Ok(Owner {
            group: self.snapshot.owner.group,
            worker,
            generation: self.allocated,
        })
    }
    /// Sequence at the gateway, once per accepted input. Route retries with
    /// this same sequence. Pending inputs survive both cutover and recovery.
    pub fn enqueue(&mut self, command: C) -> Result<u64, Reject> {
        let s = &mut self.snapshot;
        if s.pending.len() >= self.capacity {
            return Err(Reject::Full);
        }
        let sequence = s
            .pending
            .back()
            .map_or(s.applied, |i| i.sequence)
            .checked_add(1)
            .ok_or(Reject::Exhausted)?;
        s.pending.push_back(Input { sequence, command });
        Ok(sequence)
    }
    /// Only a complete next simulation tick may advance the durable state.
    pub fn publish(
        &mut self,
        owner: Owner,
        tick: u64,
        applied: u64,
        state: S,
    ) -> Result<(), Reject> {
        if !self.accepts(owner) {
            return Err(Reject::Stale);
        }
        let s = &mut self.snapshot;
        if s.tick.checked_add(1) != Some(tick)
            || applied < s.applied
            || applied > s.pending.back().map_or(s.applied, |i| i.sequence)
        {
            return Err(Reject::Invalid);
        }
        while s.pending.front().is_some_and(|i| i.sequence <= applied) {
            s.pending.pop_front();
        }
        s.tick = tick;
        s.applied = applied;
        s.state = state;
        Ok(())
    }
    /// Times use a shared coordinator tick, independent of worker clocks.
    pub fn prepare(
        &mut self,
        source: Owner,
        worker: u64,
        now: u64,
        deadline: u64,
    ) -> Result<Offer, Reject> {
        if !self.accepts(source) {
            return Err(Reject::Stale);
        }
        if worker == source.worker || deadline <= now {
            return Err(Reject::Invalid);
        }
        if now < self.move_after || self.offer.is_some_and(|o| now < o.deadline) {
            return Err(Reject::Busy);
        }
        let offer = Offer {
            source,
            target: self.allocate(worker)?,
            deadline,
        };
        self.offer = Some(offer);
        Ok(offer)
    }
    pub fn cancel(&mut self, offer: Offer) -> Result<(), Reject> {
        if self.offer != Some(offer) {
            return Err(Reject::Stale);
        }
        self.offer = None;
        Ok(())
    }
    /// The destination acknowledges the exact checkpoint it installed. If
    /// the source advanced during transfer, refresh and retry. Deliver the
    /// returned pending suffix before routing new inputs to the new owner.
    pub fn commit(
        &mut self,
        offer: Offer,
        worker: u64,
        installed_tick: u64,
        now: u64,
        cooldown: u64,
    ) -> Result<&Snapshot<S, C>, Reject> {
        if self.offer != Some(offer) || worker != offer.target.worker || !self.accepts(offer.source)
        {
            return Err(Reject::Stale);
        }
        if now >= offer.deadline {
            return Err(Reject::Expired);
        }
        if installed_tick != self.snapshot.tick {
            return Err(Reject::Behind);
        }
        self.snapshot.owner = offer.target;
        self.offer = None;
        self.move_after = now.saturating_add(cooldown);
        Ok(&self.snapshot)
    }
    /// Coordinator-only failure recovery. Fence even a restarted worker
    /// using the same numeric identity. Never promote an uncommitted copy.
    pub fn recover(
        &mut self,
        failed: Owner,
        replacement: u64,
        now: u64,
        cooldown: u64,
    ) -> Result<&Snapshot<S, C>, Reject> {
        if !self.accepts(failed) {
            return Err(Reject::Stale);
        }
        self.snapshot.owner = self.allocate(replacement)?;
        self.offer = None;
        self.move_after = now.saturating_add(cooldown);
        Ok(&self.snapshot)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn moving_checkpoint_and_crash_preserve_pair_and_pending_inputs() {
        let mut a = Authority::new(42, 1, ([7, 9], 1200), 2);
        let old = a.snapshot().owner;
        let offer = a.prepare(old, 2, 0, 20).unwrap();
        assert_eq!(a.enqueue("walk"), Ok(1));
        a.publish(old, 1, 1, ([7, 9], 1300)).unwrap();
        assert_eq!(a.commit(offer, 2, 0, 1, 4), Err(Reject::Behind));
        assert_eq!(a.enqueue("release"), Ok(2));
        assert_eq!(a.commit(offer, 3, 1, 2, 4), Err(Reject::Stale));
        a.commit(offer, 2, 1, 2, 4).unwrap();
        assert_eq!(a.publish(old, 2, 2, ([0, 0], 0)), Err(Reject::Stale));
        assert_eq!(a.prepare(offer.target, 1, 3, 10), Err(Reject::Busy));
        let mut restored: Authority<([u32; 2], u64), String> =
            serde_json::from_slice(&serde_json::to_vec(&a).unwrap()).unwrap();
        let s = restored.recover(offer.target, 1, 4, 5).unwrap();
        assert_eq!(s.state, ([7, 9], 1300));
        assert_eq!(s.pending[0].command, "release");
        let current = s.owner;
        assert_ne!(current, old);
        assert!(!restored.accepts(offer.target));
        restored.publish(current, 2, 2, ([0, 0], 0)).unwrap();
        assert!(restored.snapshot().pending.is_empty());
        assert_eq!(
            restored.publish(current, 2, 2, ([7, 9], 1200)),
            Err(Reject::Invalid)
        );
    }
    #[test]
    fn abandoned_offers_never_authorize_late_writes() {
        let mut a = Authority::new(1, 1, 0, 1);
        let old = a.snapshot().owner;
        assert!(!a.accepts(Owner { group: 99, ..old }));
        let first = a.prepare(old, 2, 1, 3).unwrap();
        assert_eq!(a.commit(first, 2, 0, 3, 0), Err(Reject::Expired));
        let second = a.prepare(old, 2, 3, 5).unwrap();
        assert_ne!(first.target, second.target);
        assert_eq!(a.cancel(first), Err(Reject::Stale));
        a.cancel(second).unwrap();
        assert_eq!(a.commit(second, 2, 0, 4, 0), Err(Reject::Stale));
        assert_eq!(a.enqueue(1), Ok(1));
        assert_eq!(a.enqueue(2), Err(Reject::Full));
        assert_eq!(a.publish(old, 1, 2, 1), Err(Reject::Invalid));
        a.publish(old, 1, 1, 1).unwrap();
        assert_eq!(a.enqueue(2), Ok(2));
    }
}
