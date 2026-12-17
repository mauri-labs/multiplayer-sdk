//! Generic service presence over NATS with signed MessagePack frames.

mod bus;
mod state;

use bus::{follow_loop, publish_with_rx, source_channel};
use serde::{Deserialize, Serialize};
use state::{ReplicaCore, SourceCore};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// A presence visit. `until` is a Unix timestamp in seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub id: String,
    pub subject: String,
    pub instance: String,
    pub zone: String,
    pub until: u64,
}

/// Authoritative presence source. Cloneable and thread-safe.
#[derive(Clone)]
pub struct Source {
    core: Arc<SourceCore>,
    rx: Arc<Mutex<Option<mpsc::Receiver<state::Out>>>>,
}

impl Default for Source {
    fn default() -> Self {
        let (tx, rx) = source_channel();
        Self {
            core: SourceCore::new(tx),
            rx: Arc::new(Mutex::new(Some(rx))),
        }
    }
}

impl Source {
    pub fn set(&self, v: Visit) {
        self.core.set(v);
    }

    pub fn remove(&self, id: &str) {
        self.core.remove(id);
    }

    /// Connect and publish forever, reconnecting with retries on failure.
    pub async fn publish(self, url: String, prefix: String, key: Vec<u8>) {
        let rx = self
            .rx
            .lock()
            .expect("source rx")
            .take()
            .expect("Source::publish started once");
        publish_with_rx(self.core, rx, url, prefix, key).await;
    }
}

/// Presence replica. Cloneable; follow runs forever.
#[derive(Clone)]
pub struct Replica {
    core: Arc<ReplicaCore>,
}

impl Default for Replica {
    fn default() -> Self {
        Self {
            core: ReplicaCore::new(),
        }
    }
}

impl Replica {
    /// Connect and follow forever, recovering after broker loss or sync failure.
    pub async fn follow(self, url: String, prefix: String, key: Vec<u8>) {
        follow_loop(self.core, url, prefix, key).await;
    }

    /// Targeted notifications for one subject. Unused watchers are cleaned up.
    pub fn subscribe(&self, subject: &str) -> tokio::sync::watch::Receiver<u64> {
        self.core.subscribe(subject)
    }

    /// Current non-expired visits for `subject`, or empty while unavailable.
    pub fn visits(&self, subject: &str) -> Vec<Visit> {
        self.core.visits(subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{decode, encode, Body, Frame, WireChange};
    use crate::state::{unix_now, Authority, Change, ReplicaCore};
    use uuid::Uuid;

    #[test]
    fn visit_msgpack_roundtrip() {
        let v = Visit {
            id: "a".into(),
            subject: "s".into(),
            instance: "i".into(),
            zone: "z".into(),
            until: 42,
        };
        let bytes = rmp_serde::to_vec_named(&v).unwrap();
        let back: Visit = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(v, back);
    }

    #[test]
    fn source_default_set_remove_noop() {
        let src = Source::default();
        let v = Visit {
            id: "1".into(),
            subject: "s".into(),
            instance: "i".into(),
            zone: "z".into(),
            until: 99,
        };
        src.set(v.clone());
        src.set(v);
        src.remove("1");
        src.remove("1");
        let g = src.core.auth.lock().unwrap();
        assert!(g.visits.is_empty());
        assert_eq!(g.revision, 2);
    }

    #[test]
    fn replica_api_filters_expiry() {
        let r = Replica::default();
        let boot = Uuid::new_v4();
        let now = unix_now();
        assert!(r.core.apply_snapshot(
            boot,
            1,
            vec![
                Visit {
                    id: "old".into(),
                    subject: "s".into(),
                    instance: "i".into(),
                    zone: "z".into(),
                    until: now.saturating_sub(5),
                },
                Visit {
                    id: "new".into(),
                    subject: "s".into(),
                    instance: "i".into(),
                    zone: "z".into(),
                    until: now + 60,
                },
            ]
        ));
        let list = r.visits("s");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "new");
        assert!(r.visits("other").is_empty());
    }

    #[test]
    fn framed_event_matches_authority_revision() {
        let mut auth = Authority::new();
        let v = Visit {
            id: "1".into(),
            subject: "s".into(),
            instance: "i".into(),
            zone: "z".into(),
            until: 1,
        };
        let change = auth.set(v.clone()).unwrap();
        let key = b"test-key";
        let frame = Frame {
            namespace: "room".into(),
            boot: auth.boot,
            revision: auth.revision,
            body: Body::Event(WireChange::from(change)),
        };
        let bytes = encode(key, &frame).unwrap();
        let got = decode(key, &bytes).unwrap();
        assert_eq!(got.revision, 1);
        assert_eq!(got.namespace, "room");
        match got.body {
            Body::Event(WireChange::Upsert(x)) => assert_eq!(x, v),
            _ => panic!("expected upsert"),
        }
    }

    #[tokio::test]
    async fn subscribe_wakes_on_subject_change() {
        let r = ReplicaCore::new();
        let mut rx = r.subscribe("alice");
        let boot = Uuid::new_v4();
        assert!(r.apply_snapshot(boot, 1, vec![]));
        let _ = rx.borrow_and_update();
        assert_eq!(
            r.apply_change(
                boot,
                2,
                Change::Upsert(Visit {
                    id: "1".into(),
                    subject: "alice".into(),
                    instance: "i".into(),
                    zone: "z".into(),
                    until: unix_now() + 100,
                })
            ),
            Ok(true)
        );
        rx.changed().await.unwrap();
    }
}
