//! Prediction journal: pending inputs with explicit ack, no discard on overflow.

use alloc::collections::VecDeque;

/// Last confirmed tick is behind `ack` (no mutation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAck;

/// Maximum tick representable in JS `Number` (2^53 − 1).
pub const MAX_TICK: u64 = 9_007_199_254_740_991;

/// Ring of not-yet-acked inputs; capacity is a hard bound on pending count.
pub struct Journal<T> {
    capacity: usize,
    ack: u64,
    deque: VecDeque<T>,
}

impl<T> Journal<T> {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity >= 1);
        Self {
            capacity,
            ack: 0,
            deque: VecDeque::new(),
        }
    }

    /// Appends one input. Returns the one-based tick, or returns the input if full.
    pub fn append(&mut self, input: T) -> Result<u64, T> {
        if self.deque.len() >= self.capacity {
            return Err(input);
        }
        let next_tick = self.ack + self.deque.len() as u64 + 1;
        if next_tick > MAX_TICK {
            return Err(input);
        }
        self.deque.push_back(input);
        Ok(next_tick)
    }

    pub fn ack(&self) -> u64 {
        self.ack
    }

    pub fn pending(&self) -> usize {
        self.deque.len()
    }

    pub fn batch(&self, limit: usize) -> (u64, impl Iterator<Item = &T> + '_) {
        let n = limit.min(self.deque.len());
        (self.ack + 1, self.deque.iter().take(n))
    }

    /// Advances `ack` when `confirmed` is in `[ack, ack + pending]`.
    ///
    /// - `Ok(false)` only if stale (`confirmed < ack`); no mutation.
    /// - `Ok(true)` if `confirmed == ack` (same-tick server correction, including 0) or after
    ///   dropping the confirmed prefix.
    /// - `Err(InvalidAck)` if `confirmed` is ahead of the pending tail.
    pub fn reconcile(&mut self, confirmed: u64) -> Result<bool, InvalidAck> {
        if confirmed < self.ack {
            return Ok(false);
        }
        let tail = self.ack + self.deque.len() as u64;
        if confirmed > tail {
            return Err(InvalidAck);
        }
        if confirmed == self.ack {
            return Ok(true);
        }
        let drop = (confirmed - self.ack) as usize;
        for _ in 0..drop {
            self.deque.pop_front();
        }
        self.ack = confirmed;
        Ok(true)
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> + '_ {
        self.deque.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn append_batch_reconcile() {
        let mut j = Journal::new(3);
        assert_eq!(j.append(1), Ok(1));
        assert_eq!(j.append(2), Ok(2));
        assert_eq!(j.append(3), Ok(3));
        assert!(matches!(j.append(4), Err(4)));
        let (first, batch): (u64, _) = j.batch(2);
        assert_eq!(first, 1);
        assert_eq!(batch.copied().collect::<Vec<_>>(), alloc::vec![1, 2]);
        assert!(j.reconcile(1).unwrap());
        assert_eq!(j.ack(), 1);
        assert_eq!(j.pending(), 2);
        assert_eq!(j.append(4), Ok(4));
        assert!(!j.reconcile(0).unwrap());
        assert!(j.reconcile(4).unwrap());
        assert_eq!(j.pending(), 0);
    }

    #[test]
    fn same_tick_including_zero_is_ok() {
        let mut j = Journal::new(2);
        assert!(j.reconcile(0).unwrap());
        assert_eq!(j.ack(), 0);
        j.append(1).unwrap();
        j.append(2).unwrap();
        assert!(j.reconcile(0).unwrap());
        assert_eq!(j.pending(), 2);
        assert!(j.reconcile(1).unwrap());
        assert!(j.reconcile(1).unwrap());
        assert_eq!(j.ack(), 1);
        assert_eq!(j.pending(), 1);
    }

    #[test]
    fn stale_and_invalid_ack() {
        let mut j = Journal::new(3);
        j.append(1).unwrap();
        j.append(2).unwrap();
        assert!(j.reconcile(0).unwrap());
        assert_eq!(j.pending(), 2);
        assert_eq!(j.reconcile(99), Err(InvalidAck));
        assert_eq!(j.pending(), 2);
        j.reconcile(1).unwrap();
        assert!(j.reconcile(1).unwrap());
        assert!(!j.reconcile(0).unwrap());
    }

    #[test]
    fn wrap_ack_order() {
        let mut j = Journal::new(4);
        for i in [10u8, 20, 30, 40] {
            j.append(i).unwrap();
        }
        j.reconcile(2).unwrap();
        assert_eq!(j.ack(), 2);
        assert_eq!(j.pending(), 2);
        j.append(50).unwrap();
        j.append(60).unwrap();
        assert!(matches!(j.append(70), Err(70)));
        let (_, b): (_, _) = j.batch(10);
        assert_eq!(b.copied().collect::<Vec<_>>(), alloc::vec![30, 40, 50, 60]);
        j.reconcile(5).unwrap();
        assert_eq!(j.pending(), 1);
        j.reconcile(6).unwrap();
        assert_eq!(j.pending(), 0);
    }

    #[test]
    fn iter_exposes_pending_tail() {
        let mut j = Journal::new(5);
        j.append('a').unwrap();
        j.append('b').unwrap();
        j.reconcile(1).unwrap();
        j.append('c').unwrap();
        assert_eq!(j.iter().copied().collect::<Vec<_>>(), alloc::vec!['b', 'c']);
    }

    #[test]
    fn max_tick_rejects_append() {
        let mut j = Journal::new(1);
        j.ack = MAX_TICK;
        assert!(matches!(j.append(1u8), Err(1)));
    }
}
