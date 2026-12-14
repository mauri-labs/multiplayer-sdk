//! Bounded pre-WebSocket outbox: critical FIFO plus coalesced priority state.
use std::collections::{HashMap, VecDeque};

/// Generic bounded queue for messages waiting on a WebSocket.
///
/// Critical messages are strict FIFO with backpressure (never evicted).
/// State messages coalesce by `id`, order by priority `1..=4` (lower first),
/// and may evict only worse-priority entries when the state side is full.
pub struct Outbox<T> {
    critical_capacity: usize,
    state_capacity: usize,
    critical: VecDeque<T>,
    /// FIFO of ids per priority index `0..4` ↔ priority `1..=4`.
    state_order: [VecDeque<u64>; 4],
    state: HashMap<u64, StateEntry<T>>,
}

struct StateEntry<T> {
    priority: u8,
    value: T,
}

impl<T> Outbox<T> {
    pub fn new(critical_capacity: usize, state_capacity: usize) -> Self {
        Self {
            critical_capacity,
            state_capacity,
            critical: VecDeque::new(),
            state_order: std::array::from_fn(|_| VecDeque::new()),
            state: HashMap::new(),
        }
    }

    /// Enqueue a critical message. Never evicts; returns the value when full.
    pub fn critical(&mut self, value: T) -> Result<(), T> {
        if self.critical.len() >= self.critical_capacity {
            return Err(value);
        }
        self.critical.push_back(value);
        Ok(())
    }

    /// Enqueue or coalesce a state message.
    ///
    /// Priorities must be `1..=4` (lower number = higher priority). Same `id`
    /// keeps only the latest value. When at capacity, only entries with a
    /// worse (higher) priority may be evicted; otherwise the value is returned.
    pub fn state(&mut self, id: u64, priority: u8, value: T) -> Result<(), T> {
        if !(1..=4).contains(&priority) {
            return Err(value);
        }

        if let Some(old_priority) = self.state.get(&id).map(|e| e.priority) {
            if old_priority != priority {
                self.remove_from_order(old_priority, id);
                self.state_order[prio_index(priority)].push_back(id);
            }
            let entry = self.state.get_mut(&id).unwrap();
            entry.priority = priority;
            entry.value = value;
            return Ok(());
        }

        if self.state.len() >= self.state_capacity && !self.evict_worse_than(priority) {
            return Err(value);
        }

        self.state.insert(id, StateEntry { priority, value });
        self.state_order[prio_index(priority)].push_back(id);
        Ok(())
    }

    /// Pop the next message: all critical first, then best state priority, FIFO ties.
    pub fn pop(&mut self) -> Option<T> {
        if let Some(value) = self.critical.pop_front() {
            return Some(value);
        }
        for order in &mut self.state_order {
            if let Some(id) = order.pop_front() {
                let entry = self
                    .state
                    .remove(&id)
                    .expect("state order id must exist in map");
                return Some(entry.value);
            }
        }
        None
    }

    fn remove_from_order(&mut self, priority: u8, id: u64) {
        let q = &mut self.state_order[prio_index(priority)];
        if let Some(i) = q.iter().position(|&x| x == id) {
            q.remove(i);
        }
    }

    /// Evict one entry with strictly worse priority. Prefers the worst tier,
    /// oldest within that tier. Returns false if none can be evicted.
    fn evict_worse_than(&mut self, priority: u8) -> bool {
        for p in (priority + 1..=4).rev() {
            let q = &mut self.state_order[prio_index(p)];
            if let Some(id) = q.pop_front() {
                self.state.remove(&id);
                return true;
            }
        }
        false
    }
}

fn prio_index(priority: u8) -> usize {
    (priority - 1) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_is_fifo_and_backpressures_without_eviction() {
        let mut q = Outbox::new(2, 4);
        assert!(q.critical("a").is_ok());
        assert!(q.critical("b").is_ok());
        assert_eq!(q.critical("c"), Err("c"));
        assert_eq!(q.pop(), Some("a"));
        assert_eq!(q.pop(), Some("b"));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn pop_drains_critical_before_any_state() {
        let mut q = Outbox::new(2, 2);
        q.state(1, 1, "s1").unwrap();
        q.critical("c1").unwrap();
        q.state(2, 1, "s2").unwrap();
        q.critical("c2").unwrap();
        assert_eq!(q.pop(), Some("c1"));
        assert_eq!(q.pop(), Some("c2"));
        assert_eq!(q.pop(), Some("s1"));
        assert_eq!(q.pop(), Some("s2"));
    }

    #[test]
    fn state_orders_by_priority_then_fifo() {
        let mut q = Outbox::new(0, 4);
        q.state(10, 3, "p3a").unwrap();
        q.state(11, 1, "p1a").unwrap();
        q.state(12, 2, "p2a").unwrap();
        q.state(13, 1, "p1b").unwrap();
        assert_eq!(q.pop(), Some("p1a"));
        assert_eq!(q.pop(), Some("p1b"));
        assert_eq!(q.pop(), Some("p2a"));
        assert_eq!(q.pop(), Some("p3a"));
    }

    #[test]
    fn state_coalesces_latest_by_id_without_growing() {
        let mut q = Outbox::new(0, 1);
        q.state(7, 2, "old").unwrap();
        q.state(7, 2, "new").unwrap();
        assert_eq!(q.state(8, 4, "other"), Err("other"));
        assert_eq!(q.pop(), Some("new"));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn state_priority_change_moves_without_stale_duplicates() {
        let mut q = Outbox::new(0, 2);
        q.state(1, 3, "a").unwrap();
        q.state(2, 2, "b").unwrap();
        q.state(1, 1, "a-hi").unwrap();
        assert_eq!(q.pop(), Some("a-hi"));
        assert_eq!(q.pop(), Some("b"));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn state_evicts_only_worse_priority_when_full() {
        let mut q = Outbox::new(0, 2);
        q.state(1, 3, "mid").unwrap();
        q.state(2, 4, "low").unwrap();
        q.state(3, 2, "hi").unwrap();
        assert_eq!(q.pop(), Some("hi"));
        assert_eq!(q.pop(), Some("mid"));
        assert_eq!(q.pop(), None);

        let mut q = Outbox::new(0, 2);
        q.state(1, 2, "a").unwrap();
        q.state(2, 2, "b").unwrap();
        assert_eq!(q.state(3, 2, "c"), Err("c"));
        assert_eq!(q.state(3, 1, "c"), Ok(()));
        assert_eq!(q.pop(), Some("c"));
        assert_eq!(q.pop(), Some("b"));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn rejects_invalid_state_priority() {
        let mut q = Outbox::<&str>::new(0, 1);
        assert_eq!(q.state(1, 0, "x"), Err("x"));
        assert_eq!(q.state(1, 5, "y"), Err("y"));
        assert_eq!(q.pop(), None);
    }
}
