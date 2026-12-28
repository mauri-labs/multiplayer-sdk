//! A trusted worker keeps state between ticks. Send small boundary projections
//! to neighbors and install full images only on recovery or ownership change.
//! The coordinator fences every publication using the authenticated owner.
//! Group changes are plans for an atomic store transaction at a tick barrier.
use crate::authority::{Owner, Reject};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image<S> {
    pub owner: Owner,
    pub tick: u64,
    pub applied: u64,
    pub state: S,
}
#[derive(Clone, Debug)]
pub struct Boundary<B> {
    pub owner: Owner,
    pub tick: u64,
    pub view: B,
}

pub struct Resident<S, B> {
    image: Image<S>,
    neighbors: BTreeMap<u64, Boundary<B>>,
    active: bool,
}
impl<S, B> Resident<S, B> {
    /// Install a coordinator-validated checkpoint. Only the coordinator may
    /// rebind the image to a newer owner after committing a transfer.
    pub fn install(image: Image<S>, grant: Owner) -> Result<Self, Reject> {
        if image.owner != grant {
            return Err(Reject::Stale);
        }
        Ok(Self {
            image,
            neighbors: BTreeMap::new(),
            active: true,
        })
    }
    pub fn observe(&mut self, grant: Owner, b: Boundary<B>) -> Result<(), Reject> {
        if !self.active || grant != b.owner || grant.group == self.image.owner.group {
            return Err(Reject::Stale);
        }
        if let Some(prev) = self.neighbors.get(&grant.group) {
            if grant.generation < prev.owner.generation
                || (prev.owner.generation == grant.generation
                    && (prev.owner != grant || b.tick <= prev.tick))
            {
                return Err(Reject::Stale);
            }
        } else if self.neighbors.len() >= 64 {
            return Err(Reject::Full);
        }
        self.neighbors.insert(grant.group, b);
        Ok(())
    }
    pub fn forget(&mut self, group: u64) {
        self.neighbors.remove(&group);
    }
    pub fn fence(&mut self) {
        self.active = false;
        self.neighbors.clear();
    }
    pub fn checkpoint(&self) -> Result<&Image<S>, Reject> {
        if !self.active {
            return Err(Reject::Stale);
        }
        Ok(&self.image)
    }
    /// One invocation per due simulation tick. The input slice is consecutive
    /// in coordinator order. The caller bounds and validates command bytes.
    /// A failed callback poisons the mutated state until a clean install.
    pub fn step<C>(
        &mut self,
        grant: Owner,
        tick: u64,
        previous: u64,
        commands: &[C],
        advance: impl FnOnce(&mut S, &[C], &BTreeMap<u64, Boundary<B>>) -> Result<B, Reject>,
    ) -> Result<Boundary<B>, Reject> {
        let img = &mut self.image;
        if !self.active || grant != img.owner {
            return Err(Reject::Stale);
        }
        if img.tick.checked_add(1) != Some(tick) || previous != img.applied {
            return Err(Reject::Behind);
        }
        if commands.len() > 512 {
            return Err(Reject::Full);
        }
        let applied = previous
            .checked_add(commands.len() as u64)
            .ok_or(Reject::Exhausted)?;
        self.active = false;
        let view = advance(&mut img.state, commands, &self.neighbors)?;
        img.tick = tick;
        img.applied = applied;
        self.active = true;
        Ok(Boundary {
            owner: grant,
            tick,
            view,
        })
    }
}

/// Integer conservative overlap. Speed is maximum relative speed in units/s.
pub fn overlap(range: u64, speed: u64, delay_ms: u64) -> Result<u64, Reject> {
    range
        .checked_add(
            speed
                .checked_mul(delay_ms)
                .ok_or(Reject::Exhausted)?
                .div_ceil(1000),
        )
        .ok_or(Reject::Exhausted)
}

/// Trusted arbiter's membership graph. Include prospective contacts, pairs,
/// vehicle occupants and carried objects. Retain edges for a separation grace.
/// Reconcile on contact changes and one-shot separation deadlines only.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Links {
    edges: BTreeMap<(u64, u64), Option<u64>>,
    last: u64,
}
impl Links {
    pub fn update(
        &mut self,
        now: u64,
        actors: &[u64],
        contacts: &[(u64, u64)],
        grace: u64,
    ) -> Result<Vec<Vec<u64>>, Reject> {
        if now < self.last || actors.is_empty() || actors.len() > 4096 || contacts.len() > 16384 {
            return Err(Reject::Invalid);
        }
        let mut graph: BTreeMap<u64, Vec<u64>> = actors.iter().map(|&a| (a, Vec::new())).collect();
        if graph.len() != actors.len() {
            return Err(Reject::Invalid);
        }
        let mut next = BTreeMap::new();
        for &(a, b) in contacts {
            if a == b || !graph.contains_key(&a) || !graph.contains_key(&b) {
                return Err(Reject::Invalid);
            }
            next.insert((a.min(b), a.max(b)), None);
        }
        for (&edge, &deadline) in &self.edges {
            if !graph.contains_key(&edge.0)
                || !graph.contains_key(&edge.1)
                || next.contains_key(&edge)
            {
                continue;
            }
            let until = match deadline {
                Some(d) => d,
                None => now.checked_add(grace).ok_or(Reject::Exhausted)?,
            };
            if until > now {
                next.insert(edge, Some(until));
            }
        }
        if next.len() > 16384 {
            return Err(Reject::Full);
        }
        for &(a, b) in next.keys() {
            graph.get_mut(&a).unwrap().push(b);
            graph.get_mut(&b).unwrap().push(a);
        }
        let mut groups = Vec::new();
        while let Some(&first) = graph.keys().next() {
            let mut stack = vec![first];
            let mut members = Vec::new();
            while let Some(a) = stack.pop() {
                if let Some(edges) = graph.remove(&a) {
                    members.push(a);
                    stack.extend(edges);
                }
            }
            members.sort_unstable();
            groups.push(members);
        }
        self.edges = next;
        self.last = now;
        Ok(groups)
    }
    pub fn deadline(&self) -> Option<u64> {
        self.edges.values().filter_map(|d| *d).min()
    }
}

/// Apply to a staged checkpoint before CAS. A contested object receives a
/// single holder. Rejected transactions leave the staged map unchanged.
pub fn transfer_items(
    holders: &mut BTreeMap<u64, u64>,
    moves: &[(u64, u64, u64)],
) -> Result<(), Reject> {
    if moves.len() > 512 {
        return Err(Reject::Full);
    }
    let mut seen = BTreeSet::new();
    for &(item, from, to) in moves {
        if from == to || !seen.insert(item) || holders.get(&item) != Some(&from) {
            return Err(Reject::Stale);
        }
    }
    for &(item, _, to) in moves {
        holders.insert(item, to);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_ticks_and_read_only_neighbors() {
        let a = Owner {
            group: 1,
            worker: 1,
            generation: 1,
        };
        let b = Owner {
            group: 2,
            worker: 2,
            generation: 1,
        };
        let mut r = Resident::install(
            Image {
                owner: a,
                tick: 0,
                applied: 0,
                state: vec![0u8; 16384],
            },
            a,
        )
        .unwrap();
        r.observe(
            b,
            Boundary {
                owner: b,
                tick: 1,
                view: 1u8,
            },
        )
        .unwrap();
        assert_eq!(
            r.observe(
                b,
                Boundary {
                    owner: b,
                    tick: 1,
                    view: 2
                }
            ),
            Err(Reject::Stale)
        );
        for t in 1..=120 {
            let out = r
                .step(a, t, t - 1, &[1u8], |s, c, n| {
                    s[0] += c[0] + n[&2].view;
                    Ok(s[0])
                })
                .unwrap();
            assert_eq!(out.view, 2 * t as u8);
        }
        assert_eq!(r.checkpoint().unwrap().applied, 120);
        r.fence();
        assert_eq!(r.checkpoint().unwrap_err(), Reject::Stale);
    }
    #[test]
    fn link_then_split_after_grace() {
        assert_eq!(overlap(10, 11, 101), Ok(12));
        let mut l = Links::default();
        let actors = [3, 2, 4, 1];
        let all = vec![vec![1, 2, 3, 4]];
        assert_eq!(
            l.update(1, &actors, &[(1, 2), (2, 3), (3, 4)], 4).unwrap(),
            all
        );
        let separate = &[(2, 1), (3, 4)];
        assert_eq!(l.update(2, &actors, separate, 4).unwrap(), all);
        assert_eq!(l.deadline(), Some(6));
        let mut l: Links = rmp_serde::from_slice(&rmp_serde::to_vec(&l).unwrap()).unwrap();
        assert_eq!(
            l.update(6, &actors, separate, 4).unwrap(),
            vec![vec![1, 2], vec![3, 4]]
        );
    }
    #[test]
    fn two_claims_one_winner() {
        let mut h = BTreeMap::from([(10, 1), (11, 1)]);
        transfer_items(&mut h, &[(10, 1, 2)]).unwrap();
        assert_eq!(
            transfer_items(&mut h, &[(11, 1, 3), (10, 1, 3)]),
            Err(Reject::Stale)
        );
        assert_eq!(h, BTreeMap::from([(10, 2), (11, 1)]));
    }
}
