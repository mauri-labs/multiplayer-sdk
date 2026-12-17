//! Read-only geometry queries for private child processes. Only numeric IDs and
//! horizontal coordinates cross the pipe. Authorization stays with Rooms.
use crate::{
    cells::{Cell, Grid, Interest},
    presence::Pose,
    workers::{Pool, serve_frames},
};
use std::{
    cmp::Ordering,
    collections::HashMap,
    io,
    sync::{Arc, OnceLock},
};

#[derive(Default)]
pub(crate) struct Bucket {
    points: HashMap<u32, [f32; 2]>,
    frozen: OnceLock<Arc<Vec<u8>>>,
}
impl Bucket {
    pub fn put(&mut self, id: u32, p: Pose) {
        let point = [p[0], p[2]];
        if self.points.insert(id, point) != Some(point) {
            self.frozen.take();
        }
    }
    pub fn remove(&mut self, id: u32) -> bool {
        self.points.remove(&id);
        self.frozen.take();
        self.points.is_empty()
    }
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.points.keys().copied()
    }
    fn freeze(&self) -> Arc<Vec<u8>> {
        self.frozen
            .get_or_init(|| {
                // Sort (id, xz) pairs once; avoid a second HashMap probe per id.
                let mut entries: Vec<(u32, [f32; 2])> =
                    self.points.iter().map(|(&id, &p)| (id, p)).collect();
                entries.sort_unstable_by_key(|(id, _)| *id);
                let mut bytes = Vec::with_capacity(entries.len() * 12);
                for (id, point) in entries {
                    bytes.extend(id.to_le_bytes());
                    for x in point {
                        bytes.extend(x.to_le_bytes())
                    }
                }
                Arc::new(bytes)
            })
            .clone()
    }
}
pub struct Query {
    viewer: u32,
    origin: Pose,
    policy: Interest,
    cells: Vec<(Cell, Arc<Vec<u8>>)>,
}
pub struct Selection {
    query: Query,
    ranked: Vec<(u32, f32)>,
}
impl Grid {
    pub(crate) fn query(&self, viewer: u32, origin: Pose) -> Query {
        Query {
            viewer,
            origin,
            policy: self.policy,
            cells: self
                .neighborhood(origin)
                .map(|(k, b)| (k, b.freeze()))
                .collect(),
        }
    }
}
impl Selection {
    pub(crate) fn current(
        self,
        grid: &Grid,
        viewer: u32,
        origin: Pose,
    ) -> Option<(Vec<(u32, f32)>, bool)> {
        let q = self.query;
        if q.viewer != viewer
            || q.origin[0] != origin[0]
            || q.origin[2] != origin[2]
            || q.policy.leave != grid.policy.leave
        {
            return None;
        }
        let live = grid.query(viewer, origin);
        if q.cells.len() == live.cells.len()
            && q.cells
                .iter()
                .zip(&live.cells)
                .all(|((a, x), (b, y))| a == b && Arc::ptr_eq(x, y))
        {
            return Some((self.ranked, false));
        }
        // Diff only changed buckets. Neighborhood cells are sorted by key, so
        // a linear merge replaces per-cell binary searches. An ID may cross
        // between two dirty cells, so collect old positions before live ones.
        let mut old = HashMap::new();
        let mut fresh = Vec::new();
        let mut unchanged = false;
        let mut i = 0;
        let mut j = 0;
        while i < q.cells.len() || j < live.cells.len() {
            let cmp = match (q.cells.get(i).map(|c| c.0), live.cells.get(j).map(|c| c.0)) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match cmp {
                Ordering::Equal => {
                    let (_, old_bytes) = &q.cells[i];
                    let (_, new_bytes) = &live.cells[j];
                    if Arc::ptr_eq(old_bytes, new_bytes) {
                        unchanged = true;
                    } else {
                        for b in old_bytes.chunks_exact(12) {
                            old.insert(word(b), &b[4..]);
                        }
                        for b in new_bytes.chunks_exact(12) {
                            push_live(b, origin, grid.policy.leave, &mut old, &mut fresh, &mut unchanged);
                        }
                    }
                    i += 1;
                    j += 1;
                }
                Ordering::Less => {
                    for b in q.cells[i].1.chunks_exact(12) {
                        old.insert(word(b), &b[4..]);
                    }
                    i += 1;
                }
                Ordering::Greater => {
                    for b in live.cells[j].1.chunks_exact(12) {
                        push_live(b, origin, grid.policy.leave, &mut old, &mut fresh, &mut unchanged);
                    }
                    j += 1;
                }
            }
        }
        if !unchanged {
            return None;
        }
        let mut ranked = self.ranked;
        ranked.retain(|(id, _)| !old.contains_key(id));
        ranked.extend(fresh);
        ranked.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
        Some((ranked, true))
    }
}
fn push_live(
    b: &[u8],
    origin: Pose,
    leave: f32,
    old: &mut HashMap<u32, &[u8]>,
    fresh: &mut Vec<(u32, f32)>,
    unchanged: &mut bool,
) {
    let id = word(b);
    if old.get(&id).is_some_and(|prev| *prev == &b[4..]) {
        old.remove(&id);
        *unchanged = true;
        return;
    }
    let d = (origin[0] - number(&b[4..])).hypot(origin[2] - number(&b[8..]));
    if d <= leave {
        fresh.push((id, d));
    }
}
impl Query {
    fn wire(&self) -> (Vec<u8>, Vec<usize>) {
        let payload: usize = self.cells.iter().map(|(_, c)| c.len()).sum();
        let mut bytes = Vec::with_capacity(12 + payload);
        for x in [self.origin[0], self.origin[2], self.policy.leave] {
            bytes.extend(x.to_le_bytes())
        }
        // One dictionary slot per 80-record cell block; reserve ends up front.
        let slots = self
            .cells
            .iter()
            .map(|(_, c)| c.len().div_ceil(12 * 80))
            .sum::<usize>();
        let mut ends = Vec::with_capacity(1 + slots);
        ends.push(12);
        for (_, cell) in &self.cells {
            // Stable cell-local blocks fit one dictionary slot each.
            for chunk in cell.chunks(12 * 80) {
                bytes.extend(chunk);
                ends.push(bytes.len())
            }
        }
        (bytes, ends)
    }
    pub async fn run(self, pool: &Pool) -> Option<Selection> {
        if pool.count() == 0 {
            return None;
        }
        let lane = 1 + u64::from(self.viewer) % pool.count() as u64;
        let (bytes, ends) = self.wire();
        let reply = pool.exchange_timed(lane, &bytes, &ends).await.ok()?;
        let ranked = decode(&reply)?;
        Some(Selection {
            query: self,
            ranked,
        })
    }
}
fn word(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn number(b: &[u8]) -> f32 {
    f32::from_bits(word(b))
}
fn rank(bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.len() < 12 || bytes.len() % 12 != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let (x, z, r) = (number(bytes), number(&bytes[4..]), number(&bytes[8..]));
    let mut ranked = bytes[12..]
        .chunks_exact(12)
        .filter_map(|b| {
            let d = (x - number(&b[4..])).hypot(z - number(&b[8..]));
            (d <= r).then_some((word(b), d))
        })
        .collect::<Vec<_>>();
    ranked.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
    Ok(encode(&ranked))
}

// Distances are sorted nonnegative finite f32 values. Their bit patterns
// increase in the same order, so unsigned differences preserve every bit.
// Signed ID differences also compress ties and consecutive visit IDs.
use crate::varint::{put, take};
fn encode(ranked: &[(u32, f32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ranked.len() * 4);
    let (mut last, mut bits) = (0, 0);
    for &(id, d) in ranked {
        let diff = id.wrapping_sub(last) as i32;
        put(((diff << 1) ^ (diff >> 31)) as u32, &mut out);
        put(d.to_bits() - bits, &mut out);
        last = id;
        bits = d.to_bits();
    }
    out
}
fn decode(mut input: &[u8]) -> Option<Vec<(u32, f32)>> {
    let mut ranked = Vec::with_capacity(input.len() / 2);
    let (mut last, mut bits) = (0u32, 0u32);
    while !input.is_empty() {
        let z = take(&mut input)?;
        let id = last.wrapping_add((z >> 1) ^ 0u32.wrapping_sub(z & 1));
        let delta = take(&mut input)?;
        if delta == 0 && !ranked.is_empty() && id <= last {
            return None;
        }
        bits = bits.checked_add(delta)?;
        let d = f32::from_bits(bits);
        if !d.is_finite() || d.is_sign_negative() {
            return None;
        }
        ranked.push((id, d));
        last = id;
    }
    Some(ranked)
}
pub fn serve() -> io::Result<()> {
    let mut dict = crate::dictionary::Dictionary::default();
    serve_frames(|bytes| rank(&dict.unpack(bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranking_preserves_float_boundaries_and_wrapping_ids() {
        let ranks = [
            (1, 0.),
            (u32::MAX, 0.),
            (0x7fff_ffff, f32::from_bits(1)),
            (7, 48.),
            (2, f32::from_bits(48f32.to_bits() + 1)),
            (0, f32::MAX),
        ];
        assert_eq!(decode(&encode(&ranks)).unwrap(), ranks);
        assert_eq!(decode(&[]).unwrap(), vec![]);
        assert!(decode(&[2]).is_none());
        assert!(decode(&[2, 0, 0, 0]).is_none());
        assert!(decode(&[2, 255, 255, 255, 255, 16]).is_none());
        assert!(decode(&encode(&[(1, f32::INFINITY)])).is_none());
        let crowd = (1..=300).map(|id| (id, 0.)).collect::<Vec<_>>();
        assert_eq!(encode(&crowd).len(), 600);
    }
    #[test]
    fn frozen_cells_share_bytes_and_fence_horizontal_changes() {
        let mut g = Grid::new(Interest {
            cell_size: 24.,
            near: 18.,
            enter: 48.,
            leave: 56.,
            far_interval: std::time::Duration::ZERO,
        });
        let p = [0.; 4];
        g.update(1, p);
        g.update(3, [-1., 0., 0., 0.]);
        g.update(2, [1., 0., 0., 0.]);
        g.update(4, [58., 0., 0., 0.]);
        let q = g.query(1, p);
        let (bytes, ends) = q.wire();
        let mut tx = crate::dictionary::Dictionary::default();
        let mut rx = crate::dictionary::Dictionary::default();
        assert_eq!(rx.unpack(&tx.pack(&bytes, &ends)).unwrap(), bytes);
        let repeated = tx.pack(&bytes, &ends);
        assert!(repeated.len() < bytes.len());
        assert_eq!(rx.unpack(&repeated).unwrap(), bytes);
        let reply = rank(&bytes).unwrap();
        assert_eq!(
            decode(&reply)
                .unwrap()
                .into_iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        g.update(2, [1., 2., 0., 3.]);
        let result = |query: Query| {
            let reply = rank(&query.wire().0).unwrap();
            Selection {
                query,
                ranked: decode(&reply).unwrap(),
            }
        };
        assert!(!result(q).current(&g, 1, p).unwrap().1);
        let q = g.query(1, p);
        g.update(2, [-25., 2., 0., 3.]);
        g.update(4, [1., 0., 0., 0.]);
        g.update(5, [0., 0., 25., 0.]);
        g.remove(3);
        let (fixed, repaired) = result(q).current(&g, 1, p).unwrap();
        assert!(repaired);
        assert_eq!(fixed, vec![(1, 0.), (4, 1.), (2, 25.), (5, 25.)]);
        assert_eq!(fixed, result(g.query(1, p)).ranked);
        let q = g.query(1, p);
        g.update(1, [1., 0., 0., 0.]);
        assert!(result(q).current(&g, 1, [1., 0., 0., 0.]).is_none());
    }

    #[test]
    fn visibility_repair_stays_sorted_across_cell_churn() {
        let mut g = Grid::new(Interest {
            cell_size: 24.,
            near: 18.,
            enter: 48.,
            leave: 56.,
            far_interval: std::time::Duration::ZERO,
        });
        let origin = [0.; 4];
        for id in 1..=8 {
            g.update(id, [(id as f32 - 1.) * 3., 0., 0., 0.]);
        }
        let q = g.query(1, origin);
        let ranked = {
            let reply = rank(&q.wire().0).unwrap();
            decode(&reply).unwrap()
        };
        assert!(ranked.windows(2).all(|w| w[0].1 <= w[1].1));
        // Move one peer across a cell boundary and drop another so repair must
        // merge dirty buckets without a full re-rank when shared cells remain.
        g.update(8, [50., 0., 0., 0.]);
        g.remove(4);
        g.update(9, [2., 0., 0., 0.]);
        let selection = Selection { query: q, ranked };
        let (fixed, repaired) = selection.current(&g, 1, origin).unwrap();
        assert!(repaired);
        assert!(fixed.windows(2).all(|w| {
            w[0].1 < w[1].1 || (w[0].1 == w[1].1 && w[0].0 < w[1].0)
        }));
        assert!(!fixed.iter().any(|(id, _)| *id == 4));
        assert!(fixed.iter().any(|(id, _)| *id == 9));
        let full = decode(&rank(&g.query(1, origin).wire().0).unwrap()).unwrap();
        assert_eq!(fixed, full);
    }
}
