//! A cell is an index bucket, never an ownership or admission boundary.
use crate::presence::Pose;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub struct Interest {
    pub cell_size: f32,
    pub near: f32,
    pub enter: f32,
    pub leave: f32,
    pub far_interval: Duration,
}
impl Interest {
    pub(crate) fn valid(self) -> bool {
        [self.cell_size, self.near, self.enter, self.leave]
            .into_iter()
            .all(|n| n.is_finite() && n > 0.)
            && self.near <= self.enter
            && self.enter <= self.leave
            && self.leave / self.cell_size <= 64.
    }
}
pub(crate) type Cell = (i32, i32);
pub(crate) struct Grid {
    pub policy: Interest,
    cells: HashMap<Cell, crate::spatial::Bucket>,
    positions: HashMap<u32, Cell>,
    labels: HashMap<u32, String>,
    regions: HashMap<String, HashSet<u32>>,
    pub(crate) census: std::sync::Arc<()>,
}
impl Grid {
    pub fn new(policy: Interest) -> Self {
        assert!(policy.valid(), "Invalid spatial interest policy");
        Self {
            policy,
            cells: HashMap::new(),
            positions: HashMap::new(),
            labels: HashMap::new(),
            regions: HashMap::new(),
            census: Default::default(),
        }
    }
    fn cell(&self, x: f32, z: f32) -> Cell {
        let index = |v: f32| (f64::from(v) / f64::from(self.policy.cell_size)).floor() as i32;
        (index(x), index(z))
    }
    fn unlabel(&mut self, id: u32) {
        if let Some(label) = self.labels.remove(&id) {
            self.invalidate_census();
            let members = self.regions.get_mut(&label).unwrap();
            members.remove(&id);
            if members.is_empty() {
                self.regions.remove(&label);
            }
        }
    }
    pub(crate) fn invalidate_census(&mut self) {
        self.census = Default::default();
    }
    pub fn label(&mut self, id: u32, label: &str) {
        if !self.positions.contains_key(&id) || self.labels.get(&id).is_some_and(|s| s == label) {
            return;
        }
        self.unlabel(id);
        self.invalidate_census();
        self.labels.insert(id, label.into());
        self.regions.entry(label.into()).or_default().insert(id);
    }
    pub fn region(&self, id: u32) -> Option<(&str, &HashSet<u32>)> {
        let label = self.labels.get(&id)?;
        Some((label, self.regions.get(label)?))
    }
    pub fn remove(&mut self, id: u32) {
        self.unlabel(id);
        self.remove_cell(id);
    }
    fn remove_cell(&mut self, id: u32) {
        if let Some(old) = self.positions.remove(&id) {
            let bucket = self.cells.get_mut(&old).unwrap();
            if bucket.remove(id) {
                self.cells.remove(&old);
            }
        }
    }
    pub fn update(&mut self, id: u32, p: Pose) {
        let next = self.cell(p[0], p[2]);
        if self.positions.get(&id) == Some(&next) {
            self.cells.get_mut(&next).unwrap().put(id, p);
            return;
        }
        self.remove_cell(id);
        self.cells.entry(next).or_default().put(id, p);
        self.positions.insert(id, next);
    }
    pub fn candidates(&self, p: Pose) -> Vec<u32> {
        let mut ids: Vec<u32> = self.neighborhood(p).flat_map(|(_, b)| b.ids()).collect();
        // HashMap bucket order is not stable; callers expect deterministic IDs.
        ids.sort_unstable();
        ids
    }
    pub(crate) fn neighborhood(
        &self,
        p: Pose,
    ) -> impl Iterator<Item = (Cell, &crate::spatial::Bucket)> {
        let (x, z) = self.cell(p[0], p[2]);
        let n = (f64::from(self.policy.leave) / f64::from(self.policy.cell_size)).ceil() as i32;
        (x.saturating_sub(n)..=x.saturating_add(n)).flat_map(move |i| {
            (z.saturating_sub(n)..=z.saturating_add(n))
                .filter_map(move |j| self.cells.get(&(i, j)).map(|b| ((i, j), b)))
        })
    }
}
pub(crate) fn distance(a: Pose, b: Pose) -> f32 {
    (a[0] - b[0]).hypot(a[2] - b[2])
}

/// Keep one per recipient. Only coordinates are sampled less often. The host
/// must always re-evaluate authorization, actions and encounter proofs live.
#[derive(Default)]
pub struct Subscription {
    pub(crate) applied_selection: bool,
    pub(crate) repaired_selection: bool,
    pub(crate) windows: HashMap<u32, (Instant, Instant, [Pose; 2])>,
    owner: Option<u32>,
    members: Vec<u32>,
    pub(crate) census: Option<(u32, std::sync::Weak<()>, usize)>,
    focus: Option<u32>,
    fast_limit: Option<usize>,
    pub(crate) margin: f32,
    epoch: Option<Instant>,
    poses: HashMap<u32, (Pose, Instant, Duration)>,
}
impl Subscription {
    /// Whether the last snapshot used a current child geometry result.
    pub fn applied_selection(&self) -> bool {
        self.applied_selection
    }
    pub fn repaired_selection(&self) -> bool {
        self.repaired_selection
    }
    /// Requested sampling cadence of the latest visible pose. Zero means every publication.
    pub fn sample_interval(&self, id: u32) -> Option<Duration> {
        self.poses.get(&id).map(|p| p.2)
    }
    /// Request full cadence for one already visible target. Leaving interest
    /// or losing authorization clears it. This does not grant any action.
    pub fn focus(&mut self, id: Option<u32>) {
        self.focus = id;
    }
    pub(crate) fn focused(&self, id: u32) -> bool {
        self.focus == Some(id)
    }
    /// Select recipients for expensive per-peer data without trimming visibility.
    /// Supply each eligible ID once with its current score (lower is better).
    /// An eligible focus is included even outside the budget. Ties prefer lower
    /// IDs. Returns sorted IDs for binary search. Recompute on every snapshot.
    pub fn ranked_targets<K: Ord>(
        &self,
        limit: usize,
        eligible: impl IntoIterator<Item = (u32, K)>,
    ) -> Vec<u32> {
        let mut best = std::collections::BinaryHeap::new();
        let mut focus = None;
        for (id, score) in eligible {
            if self.focused(id) {
                focus = Some(id);
            }
            let candidate = (score, id);
            if best.len() < limit {
                best.push(candidate);
            } else if best.peek().is_some_and(|last| candidate < *last) {
                *best.peek_mut().unwrap() = candidate;
            }
        }
        let mut ids: Vec<_> = best.into_iter().map(|(_, id)| id).chain(focus).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Timing only for finite pair events authorized in the latest snapshot.
    pub fn pair_window(&self, sender: u32) -> Option<(Instant, Instant, [Pose; 2])> {
        self.windows.get(&sender).copied()
    }

    /// Limit full-rate nearby poses per viewer. Self and interaction partners
    /// bypass the limit. Membership and social events are never throttled.
    pub fn with_fast_limit(limit: usize) -> Self {
        Self {
            fast_limit: Some(limit),
            ..Self::default()
        }
    }
    /// Prefer previously full-rate neighbors by this distance when ranking
    /// within the near radius. Never changes visibility or the fast budget.
    pub fn with_priority_margin(mut self, margin: f32) -> Self {
        assert!(margin.is_finite() && margin >= 0.);
        self.margin = margin;
        self
    }
    pub(crate) fn fast_limit(&self) -> Option<usize> {
        self.fast_limit
    }

    pub(crate) fn bind(&mut self, id: u32) {
        if self.owner != Some(id) {
            if self.owner.is_some() {
                self.focus = None;
            }
            self.poses.clear();
            self.windows.clear();
            self.members.clear();
            self.epoch = None;
            self.owner = Some(id);
        }
    }
    pub(crate) fn contains(&self, id: u32) -> bool {
        self.poses.contains_key(&id)
    }
    /// Membership is freshly authorized and sorted by the room on every
    /// publication. Only the removal pass can be skipped for identical IDs.
    pub(crate) fn retain(&mut self, ids: &[u32]) {
        self.focus = self.focus.filter(|id| ids.binary_search(id).is_ok());
        // Pair windows are bounded by current membership; prune without
        // forcing a pose rebuild when the ID set is unchanged.
        if !self.windows.is_empty() {
            self.windows.retain(|id, _| ids.binary_search(id).is_ok());
        }
        if self.members == ids && self.poses.len() == ids.len() {
            return;
        }
        self.poses.retain(|id, _| ids.binary_search(id).is_ok());
        self.members.clear();
        self.members.extend_from_slice(ids);
    }
    pub(crate) fn sample(&mut self, id: u32, p: Pose, now: Instant, interval: Duration) -> Pose {
        let epoch = *self.epoch.get_or_insert(now);
        let entry = self.poses.entry(id).or_insert((p, now, interval));
        entry.2 = interval;
        // Spread slow samples across the interval, including after a mass join.
        // All clients still receive the first pose and discontinuities immediately.
        let period = interval.as_nanos();
        let phase = u128::from(
            id.wrapping_add(self.owner.unwrap_or_default())
                .wrapping_mul(2654435769),
        ) * period
            / (1u128 << 32);
        let due = || {
            (now.saturating_duration_since(epoch).as_nanos() + phase) / period
                != (entry.1.saturating_duration_since(epoch).as_nanos() + phase) / period
        };
        if period == 0
            || now < entry.1
            || distance(entry.0, p) > 4.
            || (entry.0[1] - p[1]).abs() > 3.
            || (if self.fast_limit.is_some() {
                due()
            } else {
                now.saturating_duration_since(entry.1) >= interval
            })
        {
            *entry = (p, now, interval);
        }
        entry.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranked_targets_never_promote_ineligible_focus_or_drop_tied_neighbors() {
        let mut s = Subscription::with_fast_limit(0);
        let rows = [(7, 9), (5, 2), (4, 2), (6, 1)];
        s.focus(Some(7));
        assert_eq!(s.ranked_targets(2, rows), [4, 6, 7]);
        assert_eq!(s.ranked_targets(0, rows), [7]);
        assert_eq!(s.ranked_targets(2, rows[1..].iter().copied()), [4, 6]);
        s.focus(Some(4));
        assert_eq!(s.ranked_targets(2, rows.into_iter().rev()), [4, 6]);
        s.focus(None);
        assert!(s.ranked_targets(0, rows).is_empty());
    }

    #[test]
    fn staggered_updates_keep_every_member_and_snap_teleports() {
        let mut s = Subscription::with_fast_limit(0);
        s.bind(9);
        let t = Instant::now();
        let period = Duration::from_millis(500);
        for id in 1..=100 {
            s.sample(id, [0.; 4], t, period);
        }
        for tick in 1..=5 {
            let mut fresh = 0;
            for id in 1..=100 {
                let p = s.sample(
                    id,
                    [0., 0., 0., tick as f32],
                    t + Duration::from_millis(tick * 100),
                    period,
                );
                if p[3] == tick as f32 {
                    fresh += 1;
                }
                if tick == 5 {
                    assert!(p[3] > 0.);
                }
            }
            assert!((17..=23).contains(&fresh));
        }
        assert_eq!(s.sample_interval(1), Some(period));
        assert_eq!(s.sample(1, [20.; 4], t + period, period), [20.; 4]);
        s.sample(1, [20.; 4], t + period, Duration::ZERO);
        assert_eq!(s.sample_interval(1), Some(Duration::ZERO));
        s.retain(&[]);
        assert_eq!(s.sample_interval(1), None);
    }

    #[test]
    fn membership_churn_evicts_poses_and_pair_windows() {
        let mut s = Subscription::default();
        s.bind(1);
        let t = Instant::now();
        s.sample(2, [0.; 4], t, Duration::ZERO);
        s.sample(3, [1.; 4], t, Duration::ZERO);
        s.windows
            .insert(2, (t, t, [[0.; 4], [1.; 4]]));
        s.windows
            .insert(3, (t, t, [[1.; 4], [0.; 4]]));
        s.retain(&[2]);
        assert!(s.contains(2));
        assert!(!s.contains(3));
        assert!(s.pair_window(2).is_some());
        assert!(s.pair_window(3).is_none());
        s.retain(&[2]);
        assert!(s.pair_window(2).is_some());
        s.bind(9);
        assert!(!s.contains(2));
        assert!(s.pair_window(2).is_none());
    }

    #[test]
    fn candidates_are_sorted_and_empty_cells_evict() {
        let mut g = Grid::new(Interest {
            cell_size: 10.,
            near: 5.,
            enter: 20.,
            leave: 30.,
            far_interval: Duration::ZERO,
        });
        g.update(3, [0., 0., 0., 0.]);
        g.update(1, [1., 0., 0., 0.]);
        g.update(2, [25., 0., 0., 0.]);
        assert_eq!(g.candidates([0.; 4]), [1, 2, 3]);
        g.remove(2);
        assert_eq!(g.candidates([0.; 4]), [1, 3]);
        g.remove(1);
        g.remove(3);
        assert!(g.candidates([0.; 4]).is_empty());
        assert!(g.cells.is_empty());
    }
}
