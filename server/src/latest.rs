//! Transport-agnostic latest-value slot: one sample per seat, sync, O(1).
//!
//! Single writer and single reader share a short `std` mutex. There is no
//! backlog, no wait for data, and no async task. Call `slot` once per
//! authenticated connection.

use std::sync::{Arc, Mutex};

struct Shared<T> {
    /// Highest sequence accepted by `publish`. Survives `take`.
    last_seq: u32,
    pending: Option<(u32, T)>,
}

/// Writes the latest sample into a seat slot.
pub struct Publisher<T> {
    shared: Arc<Mutex<Shared<T>>>,
}

/// Reads the unseen sample from a seat slot.
pub struct Subscriber<T> {
    shared: Arc<Mutex<Shared<T>>>,
}

/// Fresh empty slot for one authenticated connection (one writer, one reader).
pub fn slot<T>() -> (Publisher<T>, Subscriber<T>) {
    let shared = Arc::new(Mutex::new(Shared {
        last_seq: 0,
        pending: None,
    }));
    (
        Publisher {
            shared: Arc::clone(&shared),
        },
        Subscriber { shared },
    )
}

impl<T> Publisher<T> {
    /// Accept only a strictly newer nonzero `seq` (no wrap). Replaces any
    /// unread sample. Returns whether the value was stored.
    pub fn publish(&mut self, seq: u32, value: T) -> bool {
        if seq == 0 {
            return false;
        }
        let mut slot = self.shared.lock().expect("latest slot mutex");
        if seq <= slot.last_seq {
            return false;
        }
        slot.last_seq = seq;
        slot.pending = Some((seq, value));
        true
    }
}

impl<T> Subscriber<T> {
    /// Remove and return the unseen sample, if any. Does not block.
    pub fn take(&mut self) -> Option<(u32, T)> {
        self.shared
            .lock()
            .expect("latest slot mutex")
            .pending
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_reorder_gap_and_latest() {
        let (mut pub_, mut sub) = slot();
        assert!(!pub_.publish(0, "zero"));
        assert!(pub_.publish(1, "a"));
        assert!(!pub_.publish(1, "dup"));
        assert!(!pub_.publish(0, "zero-again"));
        assert!(pub_.publish(3, "c")); // gap past 2 is fine
        assert!(!pub_.publish(2, "reorder"));
        assert_eq!(sub.take(), Some((3, "c")));
        assert_eq!(sub.take(), None);
        // Watermark survives consumption: still need strictly newer than 3.
        assert!(!pub_.publish(3, "again"));
        assert!(pub_.publish(4, "d"));
        assert_eq!(sub.take(), Some((4, "d")));
    }

    #[test]
    fn reset_is_a_fresh_slot_per_connection() {
        let (mut pub_a, mut sub_a) = slot();
        assert!(pub_a.publish(5, "old"));
        assert_eq!(sub_a.take(), Some((5, "old")));

        // New authenticated connection → new slot; sequences start over.
        let (mut pub_b, mut sub_b) = slot();
        assert!(pub_b.publish(1, "fresh"));
        assert_eq!(sub_b.take(), Some((1, "fresh")));
        assert_eq!(sub_a.take(), None);
        assert!(!pub_a.publish(1, "stale-seat"));
        assert!(pub_a.publish(6, "continue"));
        assert_eq!(sub_a.take(), Some((6, "continue")));
    }

    #[test]
    fn retention_after_last_publisher_drop() {
        let (mut pub_, mut sub) = slot();
        assert!(pub_.publish(1, "keep"));
        drop(pub_);
        assert_eq!(sub.take(), Some((1, "keep")));
        assert_eq!(sub.take(), None);
    }

    #[test]
    fn bounded_drops_keep_only_latest_unread() {
        let (mut pub_, mut sub) = slot();
        assert!(pub_.publish(1, "a"));
        assert!(pub_.publish(2, "b"));
        assert!(pub_.publish(3, "c"));
        assert_eq!(sub.take(), Some((3, "c")));
        assert_eq!(sub.take(), None);
    }
}
