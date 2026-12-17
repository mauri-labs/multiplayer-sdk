//! Bounded undo entries for room snapshots. Hard-capped at 64.
use serde::{
    de::{Deserialize, Deserializer, SeqAccess, Visitor},
    Serialize,
};
use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;

const MAX: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct History<T> {
    limit: usize,
    entries: VecDeque<T>,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for History<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Raw<T> {
            limit: usize,
            entries: BoundedEntries<T>,
        }

        let raw = Raw::deserialize(deserializer)?;
        let limit = raw.limit.min(MAX);
        let mut entries = raw.entries.0;
        while entries.len() > limit {
            entries.pop_front();
        }
        entries.shrink_to_fit();
        Ok(Self { limit, entries })
    }
}

/// Retains only the last `MAX` elements while streaming a sequence.
struct BoundedEntries<T>(VecDeque<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for BoundedEntries<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedEntriesVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedEntriesVisitor<T> {
            type Value = BoundedEntries<T>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("History entries")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // Never trust size_hint — a hostile hint must not allocate unbounded.
                // Grow lazily; hard-cap at MAX without eagerly reserving MAX slots.
                let mut entries = VecDeque::new();
                while let Some(item) = seq.next_element()? {
                    if entries.len() >= MAX {
                        entries.pop_front();
                    }
                    entries.push_back(item);
                }
                Ok(BoundedEntries(entries))
            }
        }

        deserializer.deserialize_seq(BoundedEntriesVisitor(PhantomData))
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

    #[test]
    fn deserialize_limit_zero_discards_entries() {
        let h: History<u8> = serde_json::from_str(r#"{"limit":0,"entries":[1,2,3]}"#).unwrap();
        assert!(h.is_empty());
        let mut h = History::new(0);
        h.push(9);
        assert!(h.is_empty());
    }

    #[test]
    fn deserialize_inverted_key_order_keeps_last_within_limit() {
        let mut h: History<u8> =
            serde_json::from_str(r#"{"entries":[1,2,3,4,5],"limit":2}"#).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h.pop(), Some(5));
        assert_eq!(h.pop(), Some(4));
        assert_eq!(h.pop(), None);
        let h: History<u8> =
            serde_json::from_str(r#"{"entries":[9,8,7],"limit":0}"#).unwrap();
        assert!(h.is_empty());
    }

    #[test]
    fn deserialize_huge_sequence_retains_last_max() {
        let mut body = String::from(r#"{"limit":200,"entries":["#);
        for i in 0..10_000 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&i.to_string());
        }
        body.push_str("]}");
        let mut h: History<u32> = serde_json::from_str(&body).unwrap();
        assert_eq!(h.len(), 64);
        assert_eq!(h.pop(), Some(9999));
        assert_eq!(h.pop(), Some(9998));
        while h.len() > 1 {
            h.pop();
        }
        assert_eq!(h.pop(), Some(9936));
    }

    #[test]
    fn deserialize_sequence_struct_positional() {
        let mut h: History<u8> = serde_json::from_str(r#"[2,[1,2,3,4]]"#).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h.pop(), Some(4));
        assert_eq!(h.pop(), Some(3));
        assert_eq!(h.pop(), None);
    }

    #[test]
    fn deserialize_ignores_unknown_fields() {
        let mut h: History<u8> =
            serde_json::from_str(r#"{"limit":2,"extra":true,"entries":[9,8,7]}"#).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h.pop(), Some(7));
        assert_eq!(h.pop(), Some(8));
    }
}
