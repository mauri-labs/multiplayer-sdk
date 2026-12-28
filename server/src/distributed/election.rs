//! Deterministic player-host election for a trusted coordinator.
//! Opt-in, bounded shortlist, then rank by worst-seat path quality.
//! A peer self-report never grants commit rights. The caller supplies
//! authenticated measurements and applies the decision.

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SEATS: usize = 32;
pub const MAX_SHORTLIST: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    EmptySeats,
    TooManySeats,
    TooManyCandidates,
    DuplicateSeat,
    UnknownSeat,
    DuplicateCandidate,
    DuplicateMeasurement,
    MissingMeasurement,
    IncompletePath,
    DuplicatePath,
    SelfPath,
    InvalidLimit,
    InvalidMetric,
    InvalidCandidate,
    CurrentUnknown,
    ClockReversed,
    NoEligible,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Player,
    Dedicated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Fresh,
    Kept,
    Elective,
    Revoked,
    Fallback,
}

/// Session policy. Player hosting fails closed unless every flag is explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub player_host: bool,
    pub dedicated: bool,
    pub distributable: bool,
    pub hidden: bool,
    pub ranked: bool,
    pub version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_tick_us: u32,
    pub min_battery_pct: u8,
    pub max_thermal: u8,
    pub max_worst_rtt_ms: u32,
    pub max_jitter_ms: u32,
    pub max_loss_permille: u16,
    pub min_uplink_bps_per_peer: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hysteresis {
    pub gain_rtt_ms: u32,
    pub cooldown_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub seat: u32,
    pub opt_in: bool,
    pub foreground: bool,
    pub hardware_ok: bool,
    pub data_ok: bool,
    pub battery_pct: u8,
    pub thermal: u8,
    pub tick_us: u32,
    pub uplink_bps: u64,
    pub version: u32,
    pub failure_domain: u64,
    pub join_seq: u32,
}

/// Path from a candidate to one other seat. Supply every other seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub to: u32,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub loss_permille: u16,
    pub relay_cost: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measurement {
    pub candidate: u32,
    pub paths: Vec<Path>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub policy: Policy,
    pub limits: Limits,
    pub hysteresis: Hysteresis,
    pub seats: Vec<u32>,
    pub candidates: Vec<Candidate>,
    pub measurements: Vec<Measurement>,
    pub current: Option<u32>,
    pub now_ms: u64,
    pub last_elective_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranked {
    pub seat: u32,
    pub worst_rtt_ms: u32,
    pub worst_jitter_ms: u32,
    pub worst_loss_permille: u16,
    pub relay_cost: u32,
    pub failure_domain: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub placement: Placement,
    pub host: Option<u32>,
    pub backup: Option<u32>,
    pub shortlist: Vec<Ranked>,
    pub reason: Reason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    worst_rtt_ms: u32,
    worst_jitter_ms: u32,
    worst_loss_permille: u16,
    relay_cost: u32,
    seat: u32,
}

pub fn elect(input: &Input) -> Result<Decision, Error> {
    let seats = validate(input)?;
    if !player_allowed(input.policy) {
        return fallback(input);
    }
    let ranked = rank_eligible(input, &seats)?;
    if ranked.is_empty() {
        return fallback(input);
    }
    let shortlist: Vec<Ranked> = ranked.iter().copied().take(MAX_SHORTLIST).collect();
    let best = shortlist[0];
    let current = input
        .current
        .filter(|seat| ranked.iter().any(|r| r.seat == *seat));
    let (host, reason) = match (input.current, current) {
        (None, _) => (best.seat, Reason::Fresh),
        (Some(_), None) => (best.seat, Reason::Revoked),
        (Some(cur), Some(_)) => hold_or_move(input, &ranked, cur, best)?,
    };
    let backup = backup_for(&ranked, host);
    Ok(Decision {
        placement: Placement::Player,
        host: Some(host),
        backup,
        shortlist,
        reason,
    })
}

/// First willing eligible seat by join order. Same eligibility as [`elect`].
pub fn elect_first_join(input: &Input) -> Result<Decision, Error> {
    let seats = validate(input)?;
    if !player_allowed(input.policy) {
        return fallback(input);
    }
    let ranked = rank_eligible(input, &seats)?;
    if ranked.is_empty() {
        return fallback(input);
    }
    let allowed: BTreeSet<u32> = ranked.iter().map(|r| r.seat).collect();
    let mut eligible = eligible_candidates(input, &seats)?;
    eligible.retain(|c| allowed.contains(&c.seat));
    eligible.sort_by_key(|c| (c.join_seq, c.seat));
    let host = eligible.first().ok_or(Error::NoEligible)?.seat;
    let shortlist: Vec<Ranked> = ranked.iter().copied().take(MAX_SHORTLIST).collect();
    Ok(Decision {
        placement: Placement::Player,
        host: Some(host),
        backup: backup_for(&ranked, host),
        shortlist,
        reason: Reason::Fresh,
    })
}

pub fn elect_dedicated(input: &Input) -> Result<Decision, Error> {
    validate(input)?;
    if !input.policy.dedicated {
        return Err(Error::NoEligible);
    }
    Ok(Decision {
        placement: Placement::Dedicated,
        host: None,
        backup: None,
        shortlist: Vec::new(),
        reason: Reason::Fallback,
    })
}

fn fallback(input: &Input) -> Result<Decision, Error> {
    if input.policy.dedicated {
        Ok(Decision {
            placement: Placement::Dedicated,
            host: None,
            backup: None,
            shortlist: Vec::new(),
            reason: Reason::Fallback,
        })
    } else {
        Err(Error::NoEligible)
    }
}

fn player_allowed(policy: Policy) -> bool {
    policy.player_host && policy.distributable && !policy.hidden && !policy.ranked
}

fn hold_or_move(
    input: &Input,
    ranked: &[Ranked],
    current: u32,
    best: Ranked,
) -> Result<(u32, Reason), Error> {
    if best.seat == current {
        return Ok((current, Reason::Kept));
    }
    let held = ranked
        .iter()
        .find(|r| r.seat == current)
        .copied()
        .ok_or(Error::CurrentUnknown)?;
    let gain_ok = best
        .worst_rtt_ms
        .saturating_add(input.hysteresis.gain_rtt_ms)
        <= held.worst_rtt_ms;
    let cooled =
        input.now_ms.saturating_sub(input.last_elective_ms) >= input.hysteresis.cooldown_ms;
    if gain_ok && cooled && score(best) < score(held) {
        Ok((best.seat, Reason::Elective))
    } else {
        Ok((current, Reason::Kept))
    }
}

fn backup_for(shortlist: &[Ranked], host: u32) -> Option<u32> {
    let host_domain = shortlist.iter().find(|r| r.seat == host)?.failure_domain;
    shortlist
        .iter()
        .find(|r| r.seat != host && r.failure_domain != host_domain)
        .or_else(|| shortlist.iter().find(|r| r.seat != host))
        .map(|r| r.seat)
}

fn score(ranked: Ranked) -> Score {
    Score {
        worst_rtt_ms: ranked.worst_rtt_ms,
        worst_jitter_ms: ranked.worst_jitter_ms,
        worst_loss_permille: ranked.worst_loss_permille,
        relay_cost: ranked.relay_cost,
        seat: ranked.seat,
    }
}

fn rank_eligible(input: &Input, seats: &BTreeSet<u32>) -> Result<Vec<Ranked>, Error> {
    let metrics = measurement_map(input, seats)?;
    let mut ranked = Vec::new();
    for candidate in eligible_candidates(input, seats)? {
        let Some(paths) = metrics.get(&candidate.seat) else {
            return Err(Error::MissingMeasurement);
        };
        let summary = summarize(paths, seats, candidate.seat)?;
        if summary.worst_rtt_ms > input.limits.max_worst_rtt_ms
            || summary.worst_jitter_ms > input.limits.max_jitter_ms
            || summary.worst_loss_permille > input.limits.max_loss_permille
        {
            continue;
        }
        ranked.push(Ranked {
            seat: candidate.seat,
            worst_rtt_ms: summary.worst_rtt_ms,
            worst_jitter_ms: summary.worst_jitter_ms,
            worst_loss_permille: summary.worst_loss_permille,
            relay_cost: summary.relay_cost,
            failure_domain: candidate.failure_domain,
        });
    }
    ranked.sort_by_key(|r| score(*r));
    Ok(ranked)
}

fn eligible_candidates<'a>(
    input: &'a Input,
    seats: &BTreeSet<u32>,
) -> Result<Vec<&'a Candidate>, Error> {
    let peers = (seats.len().saturating_sub(1)) as u64;
    let need = input
        .limits
        .min_uplink_bps_per_peer
        .checked_mul(peers)
        .ok_or(Error::InvalidLimit)?;
    let mut out = Vec::new();
    for candidate in &input.candidates {
        if !candidate.opt_in {
            continue;
        }
        if !candidate.foreground
            || !candidate.hardware_ok
            || !candidate.data_ok
            || candidate.battery_pct < input.limits.min_battery_pct
            || candidate.thermal > input.limits.max_thermal
            || candidate.tick_us > input.limits.max_tick_us
            || candidate.version != input.policy.version
            || candidate.uplink_bps < need
        {
            continue;
        }
        out.push(candidate);
    }
    Ok(out)
}

struct Summary {
    worst_rtt_ms: u32,
    worst_jitter_ms: u32,
    worst_loss_permille: u16,
    relay_cost: u32,
}

fn summarize(paths: &[Path], seats: &BTreeSet<u32>, candidate: u32) -> Result<Summary, Error> {
    let mut seen = BTreeSet::new();
    let mut worst_rtt_ms = 0;
    let mut worst_jitter_ms = 0;
    let mut worst_loss_permille = 0;
    let mut relay_cost = 0u32;
    for path in paths {
        if path.to == candidate {
            return Err(Error::SelfPath);
        }
        if !seats.contains(&path.to) {
            return Err(Error::UnknownSeat);
        }
        if !seen.insert(path.to) {
            return Err(Error::DuplicatePath);
        }
        if path.loss_permille > 1000 {
            return Err(Error::InvalidMetric);
        }
        worst_rtt_ms = worst_rtt_ms.max(path.rtt_ms);
        worst_jitter_ms = worst_jitter_ms.max(path.jitter_ms);
        worst_loss_permille = worst_loss_permille.max(path.loss_permille);
        relay_cost = relay_cost
            .checked_add(path.relay_cost)
            .ok_or(Error::InvalidMetric)?;
    }
    if seen.len() + 1 != seats.len() || seats.iter().any(|s| *s != candidate && !seen.contains(s)) {
        return Err(Error::IncompletePath);
    }
    Ok(Summary {
        worst_rtt_ms,
        worst_jitter_ms,
        worst_loss_permille,
        relay_cost,
    })
}

fn measurement_map(
    input: &Input,
    seats: &BTreeSet<u32>,
) -> Result<BTreeMap<u32, Vec<Path>>, Error> {
    let mut map = BTreeMap::new();
    for measurement in &input.measurements {
        if !seats.contains(&measurement.candidate) {
            return Err(Error::UnknownSeat);
        }
        if map
            .insert(measurement.candidate, measurement.paths.clone())
            .is_some()
        {
            return Err(Error::DuplicateMeasurement);
        }
        summarize(&measurement.paths, seats, measurement.candidate)?;
    }
    Ok(map)
}

fn validate(input: &Input) -> Result<BTreeSet<u32>, Error> {
    if input.seats.is_empty() {
        return Err(Error::EmptySeats);
    }
    if input.seats.len() > MAX_SEATS {
        return Err(Error::TooManySeats);
    }
    if input.candidates.len() > MAX_SEATS {
        return Err(Error::TooManyCandidates);
    }
    if input.limits.max_tick_us == 0
        || input.limits.min_battery_pct > 100
        || input.limits.max_loss_permille > 1000
        || input.limits.max_worst_rtt_ms == 0
    {
        return Err(Error::InvalidLimit);
    }
    if input.now_ms < input.last_elective_ms {
        return Err(Error::ClockReversed);
    }
    let mut seats = BTreeSet::new();
    for seat in &input.seats {
        if !seats.insert(*seat) {
            return Err(Error::DuplicateSeat);
        }
    }
    if let Some(current) = input.current
        && !seats.contains(&current)
    {
        return Err(Error::CurrentUnknown);
    }
    let mut cand_seats = BTreeSet::new();
    for candidate in &input.candidates {
        if !seats.contains(&candidate.seat) {
            return Err(Error::UnknownSeat);
        }
        if !cand_seats.insert(candidate.seat) {
            return Err(Error::DuplicateCandidate);
        }
        if candidate.battery_pct > 100 {
            return Err(Error::InvalidCandidate);
        }
    }
    let _ = measurement_map(input, &seats)?;
    for candidate in &input.candidates {
        if candidate.opt_in
            && !input
                .measurements
                .iter()
                .any(|m| m.candidate == candidate.seat)
        {
            return Err(Error::MissingMeasurement);
        }
    }
    Ok(seats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            player_host: true,
            dedicated: true,
            distributable: true,
            hidden: false,
            ranked: false,
            version: 1,
        }
    }

    fn limits() -> Limits {
        Limits {
            max_tick_us: 12_000,
            min_battery_pct: 20,
            max_thermal: 2,
            max_worst_rtt_ms: 250,
            max_jitter_ms: 40,
            max_loss_permille: 50,
            min_uplink_bps_per_peer: 256_000,
        }
    }

    fn cand(seat: u32, join_seq: u32, tick_us: u32, uplink: u64, domain: u64) -> Candidate {
        Candidate {
            seat,
            opt_in: true,
            foreground: true,
            hardware_ok: true,
            data_ok: true,
            battery_pct: 80,
            thermal: 1,
            tick_us,
            uplink_bps: uplink,
            version: 1,
            failure_domain: domain,
            join_seq,
        }
    }

    fn path(to: u32, rtt: u32, jitter: u32, loss: u16, cost: u32) -> Path {
        Path {
            to,
            rtt_ms: rtt,
            jitter_ms: jitter,
            loss_permille: loss,
            relay_cost: cost,
        }
    }

    fn measure(candidate: u32, paths: Vec<Path>) -> Measurement {
        Measurement { candidate, paths }
    }

    fn base_input() -> Input {
        // A joins first. B has a slower CPU within budget but better worst RTT.
        // C has insufficient uplink for two peers.
        Input {
            policy: policy(),
            limits: limits(),
            hysteresis: Hysteresis {
                gain_rtt_ms: 10,
                cooldown_ms: 1_000,
            },
            seats: vec![1, 2, 3],
            candidates: vec![
                cand(1, 1, 8_000, 1_000_000, 10),
                cand(2, 2, 11_000, 1_000_000, 20),
                cand(3, 3, 7_000, 100_000, 30),
            ],
            measurements: vec![
                measure(1, vec![path(2, 80, 8, 5, 0), path(3, 90, 9, 5, 0)]),
                measure(2, vec![path(1, 40, 4, 2, 0), path(3, 45, 5, 2, 0)]),
                measure(3, vec![path(1, 30, 3, 1, 0), path(2, 35, 3, 1, 0)]),
            ],
            current: None,
            now_ms: 5_000,
            last_elective_ms: 0,
        }
    }

    #[test]
    fn prefers_better_worst_rtt_over_first_join_and_faster_cpu() {
        let decision = elect(&base_input()).unwrap();
        assert_eq!(decision.placement, Placement::Player);
        assert_eq!(decision.host, Some(2));
        assert_eq!(
            decision
                .shortlist
                .iter()
                .map(|r| r.seat)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );
        assert_eq!(elect_first_join(&base_input()).unwrap().host, Some(1));
    }

    #[test]
    fn rejects_insufficient_uplink_times_peers() {
        let mut input = base_input();
        input.candidates[1].uplink_bps = 100_000;
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(1));
        assert_eq!(decision.shortlist.len(), 1);
    }

    #[test]
    fn tie_breaks_on_jitter_then_loss_then_cost_then_seat() {
        let mut input = base_input();
        input.seats = vec![1, 2];
        input.candidates = vec![
            cand(1, 1, 8_000, 1_000_000, 10),
            cand(2, 2, 8_000, 1_000_000, 20),
        ];
        input.measurements = vec![
            measure(1, vec![path(2, 50, 12, 4, 3)]),
            measure(2, vec![path(1, 50, 6, 9, 9)]),
        ];
        assert_eq!(elect(&input).unwrap().host, Some(2), "steadier device");

        input.measurements = vec![
            measure(1, vec![path(2, 50, 6, 8, 1)]),
            measure(2, vec![path(1, 50, 6, 3, 9)]),
        ];
        assert_eq!(elect(&input).unwrap().host, Some(2));

        input.measurements = vec![
            measure(1, vec![path(2, 50, 6, 3, 4)]),
            measure(2, vec![path(1, 50, 6, 3, 1)]),
        ];
        assert_eq!(elect(&input).unwrap().host, Some(2));

        input.measurements = vec![
            measure(1, vec![path(2, 50, 6, 3, 1)]),
            measure(2, vec![path(1, 50, 6, 3, 1)]),
        ];
        assert_eq!(elect(&input).unwrap().host, Some(1));
    }

    #[test]
    fn ranks_by_worst_seat_rtt_not_mean() {
        let mut input = base_input();
        input.candidates[2].uplink_bps = 1_000_000;
        input.measurements = vec![
            measure(1, vec![path(2, 20, 2, 1, 0), path(3, 180, 8, 4, 0)]),
            measure(2, vec![path(1, 70, 4, 2, 0), path(3, 75, 4, 2, 0)]),
            measure(3, vec![path(1, 90, 6, 3, 0), path(2, 95, 6, 3, 0)]),
        ];
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(2));
        assert_eq!(decision.shortlist[0].worst_rtt_ms, 75);
        assert_eq!(decision.shortlist[1].worst_rtt_ms, 95);
        assert_eq!(decision.shortlist[2].worst_rtt_ms, 180);
    }

    #[test]
    fn three_seat_tie_uses_worst_jitter_then_loss_then_cost() {
        let mut input = base_input();
        input.candidates[2].uplink_bps = 1_000_000;
        input.measurements = vec![
            measure(1, vec![path(2, 60, 4, 2, 0), path(3, 58, 22, 2, 0)]),
            measure(2, vec![path(1, 60, 9, 2, 0), path(3, 55, 9, 2, 0)]),
            measure(3, vec![path(1, 80, 5, 2, 0), path(2, 82, 5, 2, 0)]),
        ];
        let decision = elect(&input).unwrap();
        assert_eq!(
            decision.host,
            Some(2),
            "worst jitter 9 beats 22 at equal worst RTT"
        );
        assert_eq!(
            decision
                .shortlist
                .iter()
                .map(|r| r.seat)
                .collect::<Vec<_>>(),
            vec![2, 1, 3]
        );
    }

    #[test]
    fn ranking_is_independent_of_input_order() {
        let mut input = base_input();
        input.seats.reverse();
        input.candidates.reverse();
        input.measurements.reverse();
        for measurement in &mut input.measurements {
            measurement.paths.reverse();
        }
        assert_eq!(elect(&input).unwrap().host, Some(2));
    }

    #[test]
    fn consent_withdrawal_and_empty_set_use_declared_fallback() {
        let mut input = base_input();
        input.candidates[1].opt_in = false;
        assert_eq!(elect(&input).unwrap().host, Some(1));

        for candidate in &mut input.candidates {
            candidate.opt_in = false;
        }
        let fallback = elect(&input).unwrap();
        assert_eq!(fallback.placement, Placement::Dedicated);
        assert_eq!(fallback.host, None);
        assert_eq!(fallback.reason, Reason::Fallback);

        input.policy.dedicated = false;
        assert_eq!(elect(&input), Err(Error::NoEligible));
    }

    #[test]
    fn hidden_and_ranked_deny_player_hosts() {
        let mut input = base_input();
        input.policy.hidden = true;
        assert_eq!(elect(&input).unwrap().placement, Placement::Dedicated);
        input.policy.hidden = false;
        input.policy.ranked = true;
        assert_eq!(elect(&input).unwrap().placement, Placement::Dedicated);
        input.policy.ranked = false;
        input.policy.distributable = false;
        assert_eq!(elect(&input).unwrap().placement, Placement::Dedicated);
        input.policy.player_host = false;
        input.policy.distributable = true;
        assert_eq!(
            elect_dedicated(&input).unwrap().placement,
            Placement::Dedicated
        );
    }

    #[test]
    fn device_limits_remove_candidates() {
        let mut input = base_input();
        input.candidates[1].foreground = false;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].foreground = true;
        input.candidates[1].battery_pct = 10;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].battery_pct = 80;
        input.candidates[1].thermal = 9;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].thermal = 1;
        input.candidates[1].tick_us = 20_000;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].tick_us = 11_000;
        input.candidates[1].version = 2;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].version = 1;
        input.candidates[1].hardware_ok = false;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.candidates[1].hardware_ok = true;
        input.candidates[1].data_ok = false;
        assert_eq!(elect(&input).unwrap().host, Some(1));
    }

    #[test]
    fn path_limits_remove_candidates() {
        let mut input = base_input();
        input.measurements[1].paths[0].rtt_ms = 400;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.measurements[1].paths[0].rtt_ms = 40;
        input.measurements[1].paths[0].jitter_ms = 80;
        assert_eq!(elect(&input).unwrap().host, Some(1));
        input.measurements[1].paths[0].jitter_ms = 4;
        input.measurements[1].paths[0].loss_permille = 80;
        assert_eq!(elect(&input).unwrap().host, Some(1));
    }

    #[test]
    fn backup_prefers_another_failure_domain() {
        let mut input = base_input();
        input.candidates[0].failure_domain = 7;
        input.candidates[1].failure_domain = 7;
        input.candidates[2].uplink_bps = 1_000_000;
        input.candidates[2].failure_domain = 9;
        input.measurements[2] = measure(3, vec![path(1, 70, 7, 4, 0), path(2, 72, 7, 4, 0)]);
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(2));
        assert_eq!(decision.backup, Some(3));
    }

    #[test]
    fn hysteresis_and_cooldown_hold_elective_moves() {
        let mut input = base_input();
        input.current = Some(1);
        input.last_elective_ms = 4_500;
        input.now_ms = 5_000;
        let held = elect(&input).unwrap();
        assert_eq!(held.host, Some(1));
        assert_eq!(held.reason, Reason::Kept);

        input.now_ms = 6_000;
        input.measurements[0].paths[0].rtt_ms = 48;
        input.measurements[0].paths[1].rtt_ms = 49;
        let still = elect(&input).unwrap();
        assert_eq!(still.host, Some(1), "gain margin");

        input.measurements[0].paths[0].rtt_ms = 80;
        input.measurements[0].paths[1].rtt_ms = 90;
        let moved = elect(&input).unwrap();
        assert_eq!(moved.host, Some(2));
        assert_eq!(moved.reason, Reason::Elective);
    }

    #[test]
    fn revocation_ignores_cooldown() {
        let mut input = base_input();
        input.current = Some(2);
        input.last_elective_ms = 4_900;
        input.now_ms = 5_000;
        input.candidates[1].opt_in = false;
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(1));
        assert_eq!(decision.reason, Reason::Revoked);
    }

    #[test]
    fn host_loss_with_two_remaining_elects_better_worst_seat() {
        let mut input = base_input();
        input.candidates[2].uplink_bps = 1_000_000;
        input.measurements[2] = measure(3, vec![path(1, 70, 7, 4, 0), path(2, 72, 7, 4, 0)]);
        input.current = Some(1);
        input.last_elective_ms = 4_900;
        input.now_ms = 5_000;
        input.candidates[0].foreground = false;
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(2));
        assert_eq!(decision.reason, Reason::Revoked);
        assert_eq!(
            decision
                .shortlist
                .iter()
                .map(|r| r.seat)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[test]
    fn path_limit_revokes_current_during_cooldown() {
        let mut input = base_input();
        input.current = Some(2);
        input.last_elective_ms = 4_900;
        input.now_ms = 5_000;
        input.measurements[1].paths[0].rtt_ms = 400;
        let decision = elect(&input).unwrap();
        assert_eq!(decision.host, Some(1));
        assert_eq!(decision.reason, Reason::Revoked);
    }

    #[test]
    fn privacy_change_falls_back_during_cooldown() {
        let mut input = base_input();
        input.current = Some(2);
        input.last_elective_ms = 4_900;
        input.now_ms = 5_000;
        input.policy.hidden = true;
        let hidden = elect(&input).unwrap();
        assert_eq!(hidden.placement, Placement::Dedicated);
        assert_eq!(hidden.host, None);
        assert_eq!(hidden.reason, Reason::Fallback);

        input.policy.hidden = false;
        input.policy.ranked = true;
        let ranked = elect(&input).unwrap();
        assert_eq!(ranked.placement, Placement::Dedicated);
        assert_eq!(ranked.reason, Reason::Fallback);
    }

    #[test]
    fn cooldown_holds_equal_worst_rtt_even_if_peer_is_steadier() {
        let mut input = base_input();
        input.seats = vec![1, 2];
        input.candidates = vec![
            cand(1, 1, 8_000, 1_000_000, 10),
            cand(2, 2, 8_000, 1_000_000, 20),
        ];
        input.measurements = vec![
            measure(1, vec![path(2, 50, 12, 4, 3)]),
            measure(2, vec![path(1, 50, 6, 4, 3)]),
        ];
        input.current = Some(1);
        input.last_elective_ms = 0;
        input.now_ms = 5_000;
        let held = elect(&input).unwrap();
        assert_eq!(held.host, Some(1));
        assert_eq!(held.reason, Reason::Kept);

        input.current = None;
        assert_eq!(elect(&input).unwrap().host, Some(2));
    }

    #[test]
    fn shortlist_is_bounded() {
        let mut input = base_input();
        input.seats = (1..=10).collect();
        input.candidates = (1..=10)
            .map(|seat| cand(seat, seat, 8_000, 10_000_000, u64::from(seat)))
            .collect();
        input.measurements = (1..=10)
            .map(|seat| {
                let paths = (1..=10)
                    .filter(|other| *other != seat)
                    .map(|other| path(other, 20 + seat, 2, 1, 0))
                    .collect();
                measure(seat, paths)
            })
            .collect();
        let decision = elect(&input).unwrap();
        assert_eq!(decision.shortlist.len(), MAX_SHORTLIST);
        assert_eq!(decision.host, Some(1));
        assert_eq!(decision.shortlist.last().unwrap().seat, 8);
    }

    #[test]
    fn rejects_invalid_inputs() {
        let mut input = base_input();
        input.seats.clear();
        assert_eq!(elect(&input), Err(Error::EmptySeats));

        let mut input = base_input();
        input.seats.push(1);
        assert_eq!(elect(&input), Err(Error::DuplicateSeat));

        let mut input = base_input();
        input.candidates.push(cand(1, 9, 8_000, 1_000_000, 1));
        assert_eq!(elect(&input), Err(Error::DuplicateCandidate));

        let mut input = base_input();
        input.measurements[1].paths.pop();
        assert_eq!(elect(&input), Err(Error::IncompletePath));

        let mut input = base_input();
        input.measurements.pop();
        assert_eq!(elect(&input), Err(Error::MissingMeasurement));

        let mut input = base_input();
        input.current = Some(9);
        assert_eq!(elect(&input), Err(Error::CurrentUnknown));

        let mut input = base_input();
        input.now_ms = 1;
        input.last_elective_ms = 2;
        assert_eq!(elect(&input), Err(Error::ClockReversed));

        let mut input = base_input();
        input.limits.max_tick_us = 0;
        assert_eq!(elect(&input), Err(Error::InvalidLimit));

        let mut input = base_input();
        input.candidates[0].battery_pct = 140;
        assert_eq!(elect(&input), Err(Error::InvalidCandidate));

        let mut input = base_input();
        input.measurements[0].paths[0].loss_permille = 1001;
        assert_eq!(elect(&input), Err(Error::InvalidMetric));

        let mut input = base_input();
        input.seats = (1..=33).collect();
        assert_eq!(elect(&input), Err(Error::TooManySeats));
    }
}
