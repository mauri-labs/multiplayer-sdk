//! Deterministic route selection for an authorized stream.
//! Compare complete end-to-end RTT, then cost. A path change keeps the same
//! writer. Relay-only privacy never falls back to a direct candidate.

use std::collections::BTreeSet;

pub const MAX_ROUTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Empty,
    TooMany,
    DuplicateId,
    UnknownCurrent,
    InvalidRoute,
    InvalidMetric,
    ClockReversed,
    NoPath,
    Privacy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Direct,
    Turn,
    Operator,
    PlayerHop,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Fresh,
    Kept,
    Elective,
    Replaced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hysteresis {
    pub gain_rtt_ms: u32,
    pub cooldown_ms: u64,
}

/// End-to-end path. `rtt_ms` includes both directions, transit and processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub id: u32,
    pub kind: Kind,
    pub rtt_ms: u32,
    pub cost: u32,
    pub hops: u8,
    pub available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub relay_only: bool,
    pub excluded: Vec<u32>,
    pub paths: Vec<Path>,
    pub current: Option<u32>,
    pub now_ms: u64,
    pub last_switch_ms: u64,
    pub hysteresis: Hysteresis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub id: u32,
    pub kind: Kind,
    pub rtt_ms: u32,
    pub cost: u32,
    pub reason: Reason,
}

/// Relay RTT estimate: both legs plus forwarding time. Verify end to end later.
pub fn compose_relay_rtt(leg_a_ms: u32, leg_b_ms: u32, forward_ms: u32) -> Result<u32, Error> {
    leg_a_ms
        .checked_add(leg_b_ms)
        .and_then(|sum| sum.checked_add(forward_ms))
        .ok_or(Error::InvalidMetric)
}

pub fn select(input: &Input) -> Result<Choice, Error> {
    validate(input)?;
    let allowed = allowed_paths(input)?;
    if allowed.is_empty() {
        return if input.relay_only
            && input
                .paths
                .iter()
                .any(|p| p.kind == Kind::Direct && p.available)
        {
            Err(Error::Privacy)
        } else {
            Err(Error::NoPath)
        };
    }
    let best = *allowed.iter().min_by_key(|p| score(p)).unwrap();
    let current = input
        .current
        .and_then(|id| allowed.iter().find(|p| p.id == id).copied());
    match (input.current, current) {
        (None, _) => Ok(choice(best, Reason::Fresh)),
        (Some(_), None) => Ok(choice(best, Reason::Replaced)),
        (Some(id), Some(held)) => {
            if best.id == id {
                return Ok(choice(held, Reason::Kept));
            }
            let gain_ok = best.rtt_ms.saturating_add(input.hysteresis.gain_rtt_ms) <= held.rtt_ms;
            let cooled =
                input.now_ms.saturating_sub(input.last_switch_ms) >= input.hysteresis.cooldown_ms;
            if gain_ok && cooled && score(&best) < score(&held) {
                Ok(choice(best, Reason::Elective))
            } else {
                Ok(choice(held, Reason::Kept))
            }
        }
    }
}

fn choice(path: Path, reason: Reason) -> Choice {
    Choice {
        id: path.id,
        kind: path.kind,
        rtt_ms: path.rtt_ms,
        cost: path.cost,
        reason,
    }
}

fn score(path: &Path) -> (u32, u32, u32) {
    (path.rtt_ms, path.cost, path.id)
}

fn allowed_paths(input: &Input) -> Result<Vec<Path>, Error> {
    let excluded: BTreeSet<u32> = input.excluded.iter().copied().collect();
    let mut allowed = Vec::new();
    for path in &input.paths {
        if !path.available || excluded.contains(&path.id) {
            continue;
        }
        if input.relay_only && matches!(path.kind, Kind::Direct | Kind::PlayerHop) {
            continue;
        }
        allowed.push(*path);
    }
    Ok(allowed)
}

fn validate(input: &Input) -> Result<(), Error> {
    if input.paths.is_empty() {
        return Err(Error::Empty);
    }
    if input.paths.len() > MAX_ROUTES {
        return Err(Error::TooMany);
    }
    if input.now_ms < input.last_switch_ms {
        return Err(Error::ClockReversed);
    }
    let mut ids = BTreeSet::new();
    for path in &input.paths {
        if !ids.insert(path.id) {
            return Err(Error::DuplicateId);
        }
        if path.hops > 1 {
            return Err(Error::InvalidRoute);
        }
        match path.kind {
            Kind::Direct | Kind::Server if path.hops != 0 => return Err(Error::InvalidRoute),
            Kind::Turn | Kind::Operator | Kind::PlayerHop if path.hops != 1 => {
                return Err(Error::InvalidRoute);
            }
            _ => {}
        }
    }
    if let Some(current) = input.current
        && !ids.contains(&current)
    {
        return Err(Error::UnknownCurrent);
    }
    let mut excluded = BTreeSet::new();
    for id in &input.excluded {
        if !excluded.insert(*id) {
            return Err(Error::DuplicateId);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(id: u32, kind: Kind, rtt: u32, cost: u32, hops: u8) -> Path {
        Path {
            id,
            kind,
            rtt_ms: rtt,
            cost,
            hops,
            available: true,
        }
    }

    fn input(paths: Vec<Path>) -> Input {
        Input {
            relay_only: false,
            excluded: Vec::new(),
            paths,
            current: None,
            now_ms: 5_000,
            last_switch_ms: 0,
            hysteresis: Hysteresis {
                gain_rtt_ms: 10,
                cooldown_ms: 1_000,
            },
        }
    }

    #[test]
    fn relay_can_win_or_lose_on_end_to_end_rtt() {
        let win = select(&input(vec![
            path(1, Kind::Direct, 80, 1, 0),
            path(2, Kind::Operator, 50, 4, 1),
        ]))
        .unwrap();
        assert_eq!(win.id, 2);

        let lose = select(&input(vec![
            path(1, Kind::Direct, 40, 1, 0),
            path(2, Kind::Operator, 90, 1, 1),
        ]))
        .unwrap();
        assert_eq!(lose.id, 1);
    }

    #[test]
    fn cost_then_id_break_rtt_ties() {
        let cheaper = select(&input(vec![
            path(1, Kind::Direct, 40, 8, 0),
            path(2, Kind::Turn, 40, 3, 1),
        ]))
        .unwrap();
        assert_eq!(cheaper.id, 2);

        let stable = select(&input(vec![
            path(2, Kind::Turn, 40, 3, 1),
            path(1, Kind::Operator, 40, 3, 1),
        ]))
        .unwrap();
        assert_eq!(stable.id, 1);
    }

    #[test]
    fn hysteresis_keeps_routes_within_the_margin() {
        let mut req = input(vec![
            path(1, Kind::Direct, 50, 1, 0),
            path(2, Kind::Operator, 44, 1, 1),
        ]);
        req.current = Some(1);
        let held = select(&req).unwrap();
        assert_eq!(held.id, 1);
        assert_eq!(held.reason, Reason::Kept);

        req.paths[1].rtt_ms = 35;
        let moved = select(&req).unwrap();
        assert_eq!(moved.id, 2);
        assert_eq!(moved.reason, Reason::Elective);
    }

    #[test]
    fn cooldown_blocks_elective_switch_only() {
        let mut req = input(vec![
            path(1, Kind::Direct, 80, 1, 0),
            path(2, Kind::Operator, 40, 1, 1),
        ]);
        req.current = Some(1);
        req.last_switch_ms = 4_500;
        req.now_ms = 5_000;
        assert_eq!(select(&req).unwrap().id, 1);

        req.paths[0].available = false;
        let replaced = select(&req).unwrap();
        assert_eq!(replaced.id, 2);
        assert_eq!(replaced.reason, Reason::Replaced);
    }

    #[test]
    fn exclusions_remove_paths() {
        let mut req = input(vec![
            path(1, Kind::Direct, 20, 1, 0),
            path(2, Kind::Operator, 40, 1, 1),
        ]);
        req.excluded = vec![1];
        assert_eq!(select(&req).unwrap().id, 2);
    }

    #[test]
    fn privacy_change_replaces_direct_during_cooldown() {
        let mut req = input(vec![
            path(1, Kind::Direct, 20, 1, 0),
            path(2, Kind::Turn, 45, 5, 1),
        ]);
        req.current = Some(1);
        req.last_switch_ms = 4_500;
        req.now_ms = 5_000;
        req.relay_only = true;
        let moved = select(&req).unwrap();
        assert_eq!(moved.id, 2);
        assert_eq!(moved.kind, Kind::Turn);
        assert_eq!(moved.reason, Reason::Replaced);

        req.paths[1].available = false;
        assert_eq!(select(&req), Err(Error::Privacy));
    }

    #[test]
    fn exclusion_or_loss_of_current_replaces_during_cooldown() {
        let mut req = input(vec![
            path(1, Kind::Direct, 25, 1, 0),
            path(2, Kind::Operator, 40, 2, 1),
        ]);
        req.current = Some(1);
        req.last_switch_ms = 4_500;
        req.now_ms = 5_000;
        req.excluded = vec![1];
        let excluded = select(&req).unwrap();
        assert_eq!(excluded.id, 2);
        assert_eq!(excluded.reason, Reason::Replaced);

        req.excluded.clear();
        req.paths[0].available = false;
        let lost = select(&req).unwrap();
        assert_eq!(lost.id, 2);
        assert_eq!(lost.reason, Reason::Replaced);
    }

    #[test]
    fn relay_only_keeps_turn_when_direct_is_faster() {
        let mut req = input(vec![
            path(1, Kind::Direct, 12, 0, 0),
            path(2, Kind::Turn, 38, 4, 1),
        ]);
        req.current = Some(2);
        req.relay_only = true;
        req.last_switch_ms = 0;
        req.now_ms = 5_000;
        let held = select(&req).unwrap();
        assert_eq!(held.id, 2);
        assert_eq!(held.reason, Reason::Kept);
    }

    #[test]
    fn relay_only_never_downgrades_to_direct() {
        let mut req = input(vec![
            path(1, Kind::Direct, 10, 0, 0),
            path(2, Kind::Turn, 40, 5, 1),
        ]);
        req.relay_only = true;
        assert_eq!(select(&req).unwrap().id, 2);

        req.paths[1].available = false;
        assert_eq!(select(&req), Err(Error::Privacy));

        req.paths.push(path(3, Kind::PlayerHop, 12, 0, 1));
        assert_eq!(select(&req), Err(Error::Privacy));

        req.paths.push(path(4, Kind::Server, 30, 2, 0));
        assert_eq!(select(&req).unwrap().id, 4);
    }

    #[test]
    fn order_does_not_change_the_choice() {
        let a = select(&input(vec![
            path(3, Kind::Operator, 55, 2, 1),
            path(1, Kind::Direct, 60, 1, 0),
            path(2, Kind::Turn, 55, 2, 1),
        ]))
        .unwrap();
        let b = select(&input(vec![
            path(2, Kind::Turn, 55, 2, 1),
            path(1, Kind::Direct, 60, 1, 0),
            path(3, Kind::Operator, 55, 2, 1),
        ]))
        .unwrap();
        assert_eq!(a.id, 2);
        assert_eq!(a, b);
    }

    #[test]
    fn compose_relay_rtt_adds_legs_and_forwarding() {
        assert_eq!(compose_relay_rtt(20, 25, 5).unwrap(), 50);
        assert_eq!(compose_relay_rtt(u32::MAX, 1, 0), Err(Error::InvalidMetric));
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(select(&input(Vec::new())), Err(Error::Empty));

        let mut req = input(vec![
            path(1, Kind::Direct, 10, 0, 0),
            path(1, Kind::Turn, 12, 1, 1),
        ]);
        assert_eq!(select(&req), Err(Error::DuplicateId));

        req = input(vec![path(1, Kind::Direct, 10, 0, 1)]);
        assert_eq!(select(&req), Err(Error::InvalidRoute));

        req = input(vec![path(1, Kind::PlayerHop, 10, 0, 2)]);
        assert_eq!(select(&req), Err(Error::InvalidRoute));

        req = input(vec![path(1, Kind::Direct, 10, 0, 0)]);
        req.current = Some(9);
        assert_eq!(select(&req), Err(Error::UnknownCurrent));

        req = input(vec![path(1, Kind::Direct, 10, 0, 0)]);
        req.now_ms = 1;
        req.last_switch_ms = 2;
        assert_eq!(select(&req), Err(Error::ClockReversed));

        req = input(vec![path(1, Kind::Direct, 10, 0, 0)]);
        req.excluded = vec![1, 1];
        assert_eq!(select(&req), Err(Error::DuplicateId));

        req = input(
            (1..=17)
                .map(|id| path(id, Kind::Direct, 10, 0, 0))
                .collect(),
        );
        assert_eq!(select(&req), Err(Error::TooMany));

        req = input(vec![path(1, Kind::Direct, 10, 0, 0)]);
        req.paths[0].available = false;
        assert_eq!(select(&req), Err(Error::NoPath));
    }
}
