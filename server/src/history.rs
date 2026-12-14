//! Bounded undo entries for room snapshots. Hard-capped at 64.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const MAX: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct History<T> {
    limit: usize,
    entries: VecDeque<T>,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for History<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw<T> {
            limit: usize,
            entries: VecDeque<T>,
        }
        let mut raw = Raw::deserialize(deserializer)?;
        let limit = raw.limit.min(MAX);
        while raw.entries.len() > limit {
            raw.entries.pop_front();
        }
        Ok(Self {
            limit,
            entries: raw.entries,
        })
    }
}

impl<T> History<T> {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.min(MAX),
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, previous: T) {
        if self.limit == 0 {
            return;
        }
        if self.entries.len() >= self.limit {
            self.entries.pop_front();
        }
        self.entries.push_back(previous);
    }

    pub fn pop(&mut self) -> Option<T> {
        self.entries.pop_back()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_is_lifo_undo() {
        let mut h = History::new(3);
        assert!(h.is_empty());
        h.push("a");
        h.push("b");
        assert_eq!(h.len(), 2);
        assert_eq!(h.pop(), Some("b"));
        assert_eq!(h.pop(), Some("a"));
        assert_eq!(h.pop(), None);
        assert!(h.is_empty());
    }

    #[test]
    fn discards_oldest_beyond_limit() {
        let mut h = History::new(2);
        h.push(1);
        h.push(2);
        h.push(3);
        assert_eq!(h.len(), 2);
        assert_eq!(h.pop(), Some(3));
        assert_eq!(h.pop(), Some(2));
        assert_eq!(h.pop(), None);
    }

    #[test]
    fn new_clamps_limit_to_64() {
        let mut h = History::new(100);
        for i in 0..70 {
            h.push(i);
        }
        assert_eq!(h.len(), 64);
        assert_eq!(h.pop(), Some(69));
    }

    #[test]
    fn deserialize_caps_at_64_and_limit() {
        let json = r#"{"limit":200,"entries":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65]}"#;
        let mut h: History<u8> = serde_json::from_str(json).unwrap();
        assert_eq!(h.len(), 64);
        assert_eq!(h.pop(), Some(65));
        let round: History<u8> =
            serde_json::from_str(&serde_json::to_string(&History::<u8>::new(2)).unwrap()).unwrap();
        assert!(round.is_empty());
    }
}
