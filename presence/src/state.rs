//! Authoritative presence map, replica cache, and subject watchers.

use crate::Visit;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

pub const CHANGE_CAP: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Upsert(Visit),
    Remove { id: String },
}

#[derive(Clone, Debug)]
pub enum Out {
    Change {
        revision: u64,
        change: Change,
    },
    /// Internal channel lagged; receivers must resync from a beat/snapshot.
    Lagged {
        revision: u64,
    },
}

#[derive(Debug)]
pub struct Authority {
    pub boot: Uuid,
    pub revision: u64,
    pub visits: HashMap<String, Visit>,
    lagged: bool,
}

impl Authority {
    pub fn new() -> Self {
        Self {
            boot: Uuid::new_v4(),
            revision: 0,
            visits: HashMap::new(),
            lagged: false,
        }
    }

    /// Apply set; returns a change when the map actually changes.
    pub fn set(&mut self, v: Visit) -> Option<Change> {
        match self.visits.get(&v.id) {
            Some(prev) if prev == &v => None,
            _ => {
                self.visits.insert(v.id.clone(), v.clone());
                self.revision = self.revision.wrapping_add(1);
                Some(Change::Upsert(v))
            }
        }
    }

    /// Apply remove; returns a change when an entry was present.
    pub fn remove(&mut self, id: &str) -> Option<Change> {
        if self.visits.remove(id).is_some() {
            self.revision = self.revision.wrapping_add(1);
            Some(Change::Remove { id: id.to_string() })
        } else {
            None
        }
    }

    pub fn mark_lagged(&mut self) {
        self.lagged = true;
    }

    pub fn take_lagged(&mut self) -> bool {
        let v = self.lagged;
        self.lagged = false;
        v
    }

    pub fn snapshot_visits(&self) -> Vec<Visit> {
        self.visits.values().cloned().collect()
    }
}

pub struct SourceCore {
    pub auth: Mutex<Authority>,
    pub tx: mpsc::Sender<Out>,
}

impl SourceCore {
    pub fn new(tx: mpsc::Sender<Out>) -> Arc<Self> {
        Arc::new(Self {
            auth: Mutex::new(Authority::new()),
            tx,
        })
    }

    pub fn set(&self, v: Visit) {
        let mut g = self.auth.lock().expect("authority");
        if let Some(change) = g.set(v) {
            let revision = g.revision;
            Self::enqueue_locked(&mut g, &self.tx, Out::Change { revision, change });
        }
    }

    pub fn remove(&self, id: &str) {
        let mut g = self.auth.lock().expect("authority");
        if let Some(change) = g.remove(id) {
            let revision = g.revision;
            Self::enqueue_locked(&mut g, &self.tx, Out::Change { revision, change });
        }
    }

    /// Assign revision and enqueue under the same authority lock so concurrent
    /// publishers cannot reorder channel delivery relative to revision numbers.
    fn enqueue_locked(auth: &mut Authority, tx: &mpsc::Sender<Out>, msg: Out) {
        if tx.try_send(msg).is_err() {
            auth.mark_lagged();
            let revision = auth.revision;
            let _ = tx.try_send(Out::Lagged { revision });
        }
    }
}

struct SubjectWatch {
    tx: watch::Sender<u64>,
}

pub struct ReplicaCore {
    inner: Mutex<ReplicaInner>,
    /// Shared availability for lock-free empty reads after invalidate races.
    pub available: AtomicBool,
}

struct ReplicaInner {
    boot: Option<Uuid>,
    revision: u64,
    visits: HashMap<String, Visit>,
    /// Visit ids keyed by subject for O(k) `visits(subject)`.
    by_subject: HashMap<String, HashSet<String>>,
    /// Ordered `(until, id)` for expiry without a full scan.
    by_expiry: BTreeSet<(u64, String)>,
    watchers: HashMap<String, SubjectWatch>,
}

impl ReplicaCore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ReplicaInner {
                boot: None,
                revision: 0,
                visits: HashMap::new(),
                by_subject: HashMap::new(),
                by_expiry: BTreeSet::new(),
                watchers: HashMap::new(),
            }),
            available: AtomicBool::new(false),
        })
    }

    pub fn invalidate(&self) {
        let subjects: Vec<String> = {
            let mut g = self.inner.lock().expect("replica");
            let now = unix_now();
            // Only subjects that currently have live presence lose it.
            let mut subjects: Vec<String> = g
                .visits
                .values()
                .filter(|v| v.until > now)
                .map(|v| v.subject.clone())
                .collect();
            subjects.sort();
            subjects.dedup();
            g.boot = None;
            g.revision = 0;
            g.clear_presence();
            subjects
        };
        self.available.store(false, Ordering::Release);
        self.notify_subjects(&subjects);
    }

    pub fn subscribe(&self, subject: &str) -> watch::Receiver<u64> {
        let mut g = self.inner.lock().expect("replica");
        if let Some(w) = g.watchers.get(subject) {
            return w.tx.subscribe();
        }
        let (tx, rx) = watch::channel(0u64);
        g.watchers.insert(subject.to_string(), SubjectWatch { tx });
        rx
    }

    pub fn visits(&self, subject: &str) -> Vec<Visit> {
        if !self.available.load(Ordering::Acquire) {
            return Vec::new();
        }
        let now = unix_now();
        let g = self.inner.lock().expect("replica");
        let Some(ids) = g.by_subject.get(subject) else {
            return Vec::new();
        };
        ids.iter()
            .filter_map(|id| g.visits.get(id))
            .filter(|v| v.until > now)
            .cloned()
            .collect()
    }

    /// Install a full snapshot. Returns false if revision is stale for the same boot.
    pub fn apply_snapshot(&self, boot: Uuid, revision: u64, visits: Vec<Visit>) -> bool {
        let mut notified = Vec::new();
        {
            let mut g = self.inner.lock().expect("replica");
            if let Some(prev) = g.boot {
                if prev == boot && revision < g.revision {
                    return false;
                }
            }
            let old_subjects: Vec<String> = g.by_subject.keys().cloned().collect();
            g.boot = Some(boot);
            g.revision = revision;
            g.clear_presence();
            for v in visits {
                notified.push(v.subject.clone());
                g.insert_visit(v);
            }
            notified.extend(old_subjects);
        }
        self.available.store(true, Ordering::Release);
        self.notify_subjects(&notified);
        true
    }

    /// Apply a single revisioned change. Ok(true) applied; Ok(false) duplicate;
    /// Err(()) means gap / restart — caller must invalidate and resync.
    pub fn apply_change(&self, boot: Uuid, revision: u64, change: Change) -> Result<bool, ()> {
        if !self.available.load(Ordering::Acquire) {
            return Err(());
        }
        let mut notified = Vec::new();
        let applied = {
            let mut g = self.inner.lock().expect("replica");
            match g.boot {
                Some(b) if b == boot => {}
                // Other boot: ignore buffered frames after a resync; beats detect restart.
                Some(_) => return Ok(false),
                None => return Err(()),
            }
            if revision <= g.revision {
                return Ok(false);
            }
            if revision != g.revision.wrapping_add(1) {
                return Err(());
            }
            match change {
                Change::Upsert(v) => {
                    if let Some(prev) = g.visits.get(&v.id).cloned() {
                        if prev.subject != v.subject {
                            notified.push(prev.subject.clone());
                        }
                        g.unindex_visit(&prev);
                    }
                    notified.push(v.subject.clone());
                    g.insert_visit(v);
                }
                Change::Remove { id } => {
                    if let Some(prev) = g.remove_visit(&id) {
                        notified.push(prev.subject);
                    }
                }
            }
            g.revision = revision;
            true
        };
        if applied {
            self.notify_subjects(&notified);
        }
        Ok(applied)
    }

    /// Heartbeat / beat handling. Err means force resync (lag or restart).
    pub fn on_beat(&self, boot: Uuid, revision: u64) -> Result<(), ()> {
        if !self.available.load(Ordering::Acquire) {
            return Err(());
        }
        let g = self.inner.lock().expect("replica");
        match g.boot {
            Some(b) if b != boot => return Err(()),
            None => return Err(()),
            Some(_) => {}
        }
        if revision > g.revision {
            return Err(());
        }
        Ok(())
    }

    /// Drop expired visits and notify their subjects. Also periodically drops
    /// unused watchers (subscribe / change paths do not scan the watcher map).
    pub fn expire_due(&self) {
        let now = unix_now();
        let mut notified = Vec::new();
        {
            let mut g = self.inner.lock().expect("replica");
            g.cleanup_watchers();
            if !self.available.load(Ordering::Acquire) {
                return;
            }
            while let Some(&(until, _)) = g.by_expiry.first() {
                if until > now {
                    break;
                }
                let (_, id) = g.by_expiry.pop_first().expect("just peeked");
                if let Some(v) = g.visits.remove(&id) {
                    if let Some(set) = g.by_subject.get_mut(&v.subject) {
                        set.remove(&id);
                        if set.is_empty() {
                            g.by_subject.remove(&v.subject);
                        }
                    }
                    notified.push(v.subject);
                }
            }
        }
        self.notify_subjects(&notified);
    }

    fn notify_subjects(&self, subjects: &[String]) {
        if subjects.is_empty() {
            return;
        }
        let mut uniq = subjects.to_vec();
        uniq.sort();
        uniq.dedup();
        let g = self.inner.lock().expect("replica");
        for s in uniq {
            if let Some(w) = g.watchers.get(&s) {
                let next = w.tx.borrow().wrapping_add(1);
                let _ = w.tx.send(next);
            }
        }
    }
}

impl ReplicaInner {
    fn clear_presence(&mut self) {
        self.visits.clear();
        self.by_subject.clear();
        self.by_expiry.clear();
    }

    fn insert_visit(&mut self, v: Visit) {
        self.by_subject
            .entry(v.subject.clone())
            .or_default()
            .insert(v.id.clone());
        self.by_expiry.insert((v.until, v.id.clone()));
        self.visits.insert(v.id.clone(), v);
    }

    fn unindex_visit(&mut self, v: &Visit) {
        if let Some(set) = self.by_subject.get_mut(&v.subject) {
            set.remove(&v.id);
            if set.is_empty() {
                self.by_subject.remove(&v.subject);
            }
        }
        self.by_expiry.remove(&(v.until, v.id.clone()));
    }

    fn remove_visit(&mut self, id: &str) -> Option<Visit> {
        let v = self.visits.remove(id)?;
        self.unindex_visit(&v);
        Some(v)
    }

    fn cleanup_watchers(&mut self) {
        self.watchers.retain(|_, w| w.tx.receiver_count() > 0);
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(id: &str, subject: &str, until: u64) -> Visit {
        Visit {
            id: id.into(),
            subject: subject.into(),
            instance: "i".into(),
            zone: "z".into(),
            until,
        }
    }

    #[test]
    fn set_same_is_noop() {
        let mut a = Authority::new();
        let v = visit("1", "s", 9_999_999_999);
        assert!(a.set(v.clone()).is_some());
        assert_eq!(a.revision, 1);
        assert!(a.set(v).is_none());
        assert_eq!(a.revision, 1);
    }

    #[test]
    fn remove_missing_is_noop() {
        let mut a = Authority::new();
        assert!(a.remove("x").is_none());
        assert_eq!(a.revision, 0);
    }

    #[test]
    fn replica_gap_and_subject_notify() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        let mut rx_a = r.subscribe("a");
        let mut rx_b = r.subscribe("b");
        assert!(r.apply_snapshot(boot, 1, vec![visit("1", "a", 9_999_999_999)]));
        assert_eq!(r.visits("a").len(), 1);
        assert!(rx_a.has_changed().unwrap());
        let _ = rx_a.borrow_and_update();
        let _ = rx_b.borrow_and_update();

        assert_eq!(
            r.apply_change(boot, 2, Change::Upsert(visit("1", "b", 9_999_999_999))),
            Ok(true)
        );
        assert!(r.visits("a").is_empty());
        assert_eq!(r.visits("b").len(), 1);
        assert!(rx_a.has_changed().unwrap());
        assert!(rx_b.has_changed().unwrap());

        assert!(r
            .apply_change(boot, 4, Change::Remove { id: "1".into() })
            .is_err());
    }

    #[test]
    fn unavailable_visits_empty() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        assert!(r.apply_snapshot(boot, 1, vec![visit("1", "s", 9_999_999_999)]));
        r.invalidate();
        assert!(r.visits("s").is_empty());
    }

    #[test]
    fn beat_lag_forces_resync() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        assert!(r.apply_snapshot(boot, 1, vec![]));
        assert!(r.on_beat(boot, 1).is_ok());
        assert!(r.on_beat(boot, 2).is_err());
        assert!(r.on_beat(Uuid::new_v4(), 1).is_err());
    }

    #[test]
    fn expiry_filters_and_timer() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        let now = unix_now();
        assert!(r.apply_snapshot(
            boot,
            1,
            vec![
                visit("1", "s", now.saturating_sub(1)),
                visit("2", "s", now + 3600)
            ]
        ));
        assert_eq!(r.visits("s").len(), 1);
        r.expire_due();
        assert_eq!(r.visits("s").len(), 1);
        assert!(!r.inner.lock().unwrap().visits.contains_key("1"));
        assert!(!r
            .inner
            .lock()
            .unwrap()
            .by_expiry
            .iter()
            .any(|(_, id)| id == "1"));
    }

    #[test]
    fn unused_watchers_cleaned_on_expire_tick() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        assert!(r.apply_snapshot(boot, 1, vec![]));
        {
            let _rx = r.subscribe("s");
            assert_eq!(r.inner.lock().unwrap().watchers.len(), 1);
        }
        // subscribe / events do not scan; periodic expire_due cleans up.
        assert_eq!(r.inner.lock().unwrap().watchers.len(), 1);
        r.expire_due();
        assert!(r.inner.lock().unwrap().watchers.is_empty());
    }

    #[test]
    fn unused_watchers_cleaned_while_unavailable() {
        let r = ReplicaCore::new();
        {
            let _rx = r.subscribe("s");
            assert_eq!(r.inner.lock().unwrap().watchers.len(), 1);
        }
        r.expire_due();
        assert!(r.inner.lock().unwrap().watchers.is_empty());
    }

    #[test]
    fn subject_index_tracks_upsert_remove_and_subject_change() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        let until = 9_999_999_999u64;
        assert!(r.apply_snapshot(
            boot,
            1,
            vec![visit("1", "a", until), visit("2", "a", until)]
        ));
        {
            let g = r.inner.lock().unwrap();
            assert_eq!(g.by_subject.get("a").map(|s| s.len()), Some(2));
            assert!(!g.by_subject.contains_key("b"));
        }
        assert_eq!(
            r.apply_change(boot, 2, Change::Upsert(visit("1", "b", until))),
            Ok(true)
        );
        {
            let g = r.inner.lock().unwrap();
            assert_eq!(g.by_subject.get("a").map(|s| s.len()), Some(1));
            assert_eq!(g.by_subject.get("b").map(|s| s.len()), Some(1));
        }
        assert_eq!(
            r.apply_change(boot, 3, Change::Remove { id: "2".into() }),
            Ok(true)
        );
        {
            let g = r.inner.lock().unwrap();
            assert!(!g.by_subject.contains_key("a"));
            assert_eq!(g.by_subject.get("b").map(|s| s.len()), Some(1));
        }
        assert_eq!(r.visits("b").len(), 1);
        assert!(r.visits("a").is_empty());
    }

    #[test]
    fn repeated_invalidate_notifies_only_live_loss() {
        let r = ReplicaCore::new();
        let mut rx_live = r.subscribe("live");
        let mut rx_idle = r.subscribe("idle");
        let boot = Uuid::new_v4();
        assert!(r.apply_snapshot(boot, 1, vec![visit("1", "live", 9_999_999_999)]));
        let _ = rx_live.borrow_and_update();
        let _ = rx_idle.borrow_and_update();

        r.invalidate();
        assert!(rx_live.has_changed().unwrap());
        assert!(!rx_idle.has_changed().unwrap());
        let _ = rx_live.borrow_and_update();

        r.invalidate();
        assert!(!rx_live.has_changed().unwrap());
        assert!(!rx_idle.has_changed().unwrap());
    }

    #[test]
    fn source_enqueue_preserves_revision_order() {
        let (tx, mut rx) = mpsc::channel(CHANGE_CAP);
        let core = SourceCore::new(tx);
        for i in 0..50 {
            core.set(visit(&i.to_string(), "s", 99));
        }
        let mut expect = 1u64;
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Out::Change { revision, .. } => {
                    assert_eq!(revision, expect);
                    expect += 1;
                }
                Out::Lagged { .. } => panic!("unexpected lag"),
            }
        }
        assert_eq!(expect, 51);
    }

    #[test]
    fn source_full_channel_marks_lagged_under_lock() {
        let (tx, mut rx) = mpsc::channel(1);
        let core = SourceCore::new(tx);
        core.set(visit("1", "s", 99));
        core.set(visit("2", "s", 99));
        assert!(core.auth.lock().unwrap().take_lagged());
        // Queue is full. The flag, not a second queued message, drives repair.
        assert!(matches!(rx.try_recv(), Ok(Out::Change { revision: 1, .. })));
        let mut auth = core.auth.lock().unwrap();
        assert!(!auth.take_lagged());
        assert_eq!(auth.revision, 2);
        assert_eq!(auth.snapshot_visits().len(), 2);
    }

    #[test]
    fn expiry_index_pops_in_until_order() {
        let r = ReplicaCore::new();
        let boot = Uuid::new_v4();
        let now = unix_now();
        assert!(r.apply_snapshot(
            boot,
            1,
            vec![
                visit("late", "s", now.saturating_sub(1)),
                visit("early", "s", now.saturating_sub(10)),
                visit("ok", "s", now + 3600),
            ]
        ));
        r.expire_due();
        let g = r.inner.lock().unwrap();
        assert!(!g.visits.contains_key("early"));
        assert!(!g.visits.contains_key("late"));
        assert!(g.visits.contains_key("ok"));
        assert_eq!(g.by_expiry.len(), 1);
    }
}
