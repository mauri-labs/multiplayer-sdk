//! One-hop relay for verified-origin common data.
//!
//! Commands, private views, credentials and recovery images stay on trusted
//! paths. Admission checks audience, generation, baseline and freshness. A
//! second hop is rejected. Bytes and rate stay bounded. Revocation, stall and
//! pressure stop or shed forwarding and reset the baseline.

use std::collections::VecDeque;

/// Payload class. Only [`Class::Common`] may enter the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Common,
    Private,
    Command,
    Credential,
    Recovery,
}

/// Host-supplied packet after origin verification. The relay never trusts a
/// peer self-report: `origin_verified` must come from the authenticated path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub origin_verified: bool,
    pub class: Class,
    pub hops: u8,
    pub audience: u64,
    pub audience_revision: u64,
    pub generation: u64,
    pub baseline: u64,
    pub tick: u64,
    pub issued: u64,
    pub expiry: u64,
    pub bytes: u32,
    pub snapshot: bool,
    pub replaceable: bool,
}

/// Explicit audience, generation and resource bounds for one relay grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub audience: u64,
    pub audience_revision: u64,
    pub generation: u64,
    pub max_frame_bytes: u32,
    pub max_queue_bytes: u32,
    pub max_age: u64,
    pub window: u64,
    pub max_per_window: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Unverified,
    Forbidden,
    Hop,
    Audience,
    Generation,
    Baseline,
    Stale,
    Duplicate,
    Freshness,
    Oversize,
    Full,
    Rate,
    Revoked,
    Pressure,
    Invalid,
}

/// One-hop forwarder for a single authorized audience.
#[derive(Clone, Debug)]
pub struct Relay {
    limits: Option<Limits>,
    baseline: Option<u64>,
    last_tick: Option<u64>,
    queue: VecDeque<Packet>,
    queued_bytes: u32,
    window_start: u64,
    window_count: u32,
    revoked: bool,
    stalled: bool,
    pressure: bool,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    pub fn new() -> Self {
        Self {
            limits: None,
            baseline: None,
            last_tick: None,
            queue: VecDeque::new(),
            queued_bytes: 0,
            window_start: 0,
            window_count: 0,
            revoked: true,
            stalled: false,
            pressure: false,
        }
    }

    pub fn baseline(&self) -> Option<u64> {
        self.baseline
    }

    pub fn queued_bytes(&self) -> u32 {
        self.queued_bytes
    }

    pub fn revoked(&self) -> bool {
        self.revoked
    }

    pub fn pressure(&self) -> bool {
        self.pressure
    }

    /// Install an explicit audience grant. Resets baseline and the queue.
    pub fn grant(&mut self, limits: Limits) -> Result<(), Reject> {
        limits_ok(limits)?;
        self.limits = Some(limits);
        self.baseline = None;
        self.last_tick = None;
        self.clear_queue();
        self.revoked = false;
        self.stalled = false;
        Ok(())
    }

    /// Admit verified-origin common data and enqueue one hop.
    pub fn admit(&mut self, mut packet: Packet, now: u64) -> Result<(), Reject> {
        if self.revoked || self.stalled {
            return Err(Reject::Revoked);
        }
        let limits = self.limits.ok_or(Reject::Revoked)?;
        if packet.hops != 0 {
            return Err(Reject::Hop);
        }
        check_packet(&limits, &packet, now)?;
        self.check_order(&packet)?;
        self.check_rate(limits, now)?;

        if self.pressure && packet.replaceable {
            self.shed_replaceable();
        }
        let next_bytes = self
            .queued_bytes
            .checked_add(packet.bytes)
            .ok_or(Reject::Full)?;
        if next_bytes > limits.max_queue_bytes {
            if packet.replaceable {
                self.shed_replaceable();
            }
            let next_bytes = self
                .queued_bytes
                .checked_add(packet.bytes)
                .ok_or(Reject::Full)?;
            if next_bytes > limits.max_queue_bytes {
                return Err(if self.pressure {
                    Reject::Pressure
                } else {
                    Reject::Full
                });
            }
        }
        packet.hops = 1;
        self.queued_bytes = self.queued_bytes.saturating_add(packet.bytes);
        if packet.snapshot {
            self.baseline = Some(packet.tick);
        }
        self.last_tick = Some(packet.tick);
        self.queue.push_back(packet);
        self.window_count = self.window_count.saturating_add(1);
        Ok(())
    }

    /// Destination check for a packet that already traversed one hop.
    pub fn accept(
        limits: &Limits,
        packet: &Packet,
        baseline: Option<u64>,
        now: u64,
    ) -> Result<(), Reject> {
        limits_ok(*limits)?;
        if packet.hops != 1 {
            return Err(Reject::Hop);
        }
        check_packet(limits, packet, now)?;
        match (packet.snapshot, baseline) {
            (true, _) if packet.baseline == packet.tick => Ok(()),
            (false, Some(base)) if packet.baseline == base => Ok(()),
            _ => Err(Reject::Baseline),
        }
    }

    pub fn pop(&mut self, now: u64) -> Option<Packet> {
        let packet = self.queue.pop_front()?;
        if check_packet(self.limits.as_ref()?, &packet, now).is_err() {
            self.stall();
            return None;
        }
        self.queued_bytes = self.queued_bytes.saturating_sub(packet.bytes);
        Some(packet)
    }

    /// Explicit revoke. Stops forwarding and drops the audience baseline.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.stalled = false;
        self.baseline = None;
        self.last_tick = None;
        self.clear_queue();
    }

    /// Stalled relay. Same fail-closed stop as revoke; a new grant is required.
    pub fn stall(&mut self) {
        self.stalled = true;
        self.baseline = None;
        self.last_tick = None;
        self.clear_queue();
    }

    /// Explicit pressure. Replaceable frames may be shed; admission can pause.
    pub fn set_pressure(&mut self, pressure: bool) {
        self.pressure = pressure;
        if pressure {
            self.shed_replaceable();
        }
    }

    fn check_order(&self, packet: &Packet) -> Result<(), Reject> {
        if let Some(last) = self.last_tick {
            if packet.tick < last {
                return Err(Reject::Stale);
            }
            if packet.tick == last {
                return Err(Reject::Duplicate);
            }
        }
        if packet.snapshot {
            if packet.baseline != packet.tick {
                return Err(Reject::Baseline);
            }
            return Ok(());
        }
        match self.baseline {
            Some(base) if packet.baseline == base => Ok(()),
            _ => Err(Reject::Baseline),
        }
    }

    fn check_rate(&mut self, limits: Limits, now: u64) -> Result<(), Reject> {
        if self.window_count == 0 || now >= self.window_start.saturating_add(limits.window) {
            self.window_start = now;
            self.window_count = 0;
        }
        if self.window_count >= limits.max_per_window {
            return Err(Reject::Rate);
        }
        Ok(())
    }

    fn shed_replaceable(&mut self) {
        // Keep any baseline that still has queued dependents. Once a
        // baseline is shed we need a fresh snapshot before another delta.
        let mut referenced = std::collections::BTreeSet::new();
        for p in &self.queue {
            if !p.snapshot && !p.replaceable {
                referenced.insert(p.baseline);
            }
        }
        self.queue.retain(|packet| {
            if packet.replaceable && !(packet.snapshot && referenced.contains(&packet.tick)) {
                if packet.snapshot && self.baseline == Some(packet.tick) {
                    self.baseline = None;
                }
                self.queued_bytes = self.queued_bytes.saturating_sub(packet.bytes);
                false
            } else {
                true
            }
        });
    }

    fn clear_queue(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
    }
}

fn limits_ok(limits: Limits) -> Result<(), Reject> {
    if limits.audience == 0
        || limits.audience_revision == 0
        || limits.generation == 0
        || limits.max_frame_bytes == 0
        || limits.max_queue_bytes == 0
        || limits.max_age == 0
        || limits.window == 0
        || limits.max_per_window == 0
        || limits.max_frame_bytes > limits.max_queue_bytes
    {
        Err(Reject::Invalid)
    } else {
        Ok(())
    }
}

fn check_packet(limits: &Limits, packet: &Packet, now: u64) -> Result<(), Reject> {
    if !packet.origin_verified {
        return Err(Reject::Unverified);
    }
    if packet.class != Class::Common {
        return Err(Reject::Forbidden);
    }
    if packet.hops > 1 {
        return Err(Reject::Hop);
    }
    if packet.audience != limits.audience || packet.audience_revision != limits.audience_revision {
        return Err(Reject::Audience);
    }
    if packet.generation != limits.generation {
        return Err(Reject::Generation);
    }
    if packet.bytes > limits.max_frame_bytes {
        return Err(Reject::Oversize);
    }
    if packet.bytes == 0 || packet.expiry == 0 {
        return Err(Reject::Invalid);
    }
    if packet.issued > now
        || now >= packet.expiry
        || now.saturating_sub(packet.issued) > limits.max_age
    {
        return Err(Reject::Freshness);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            audience: 3,
            audience_revision: 9,
            generation: 4,
            max_frame_bytes: 8,
            max_queue_bytes: 16,
            max_age: 10,
            window: 5,
            max_per_window: 2,
        }
    }

    fn snapshot(tick: u64) -> Packet {
        Packet {
            origin_verified: true,
            class: Class::Common,
            hops: 0,
            audience: 3,
            audience_revision: 9,
            generation: 4,
            baseline: tick,
            tick,
            issued: 20,
            expiry: 40,
            bytes: 8,
            snapshot: true,
            replaceable: true,
        }
    }

    fn delta(tick: u64, baseline: u64) -> Packet {
        Packet {
            snapshot: false,
            replaceable: false,
            baseline,
            tick,
            bytes: 4,
            ..snapshot(tick)
        }
    }

    fn granted() -> Relay {
        let mut relay = Relay::new();
        relay.grant(limits()).unwrap();
        relay
    }

    #[test]
    fn admits_verified_common_data_and_forwards_one_hop() {
        let mut relay = granted();
        relay.admit(snapshot(1), 20).unwrap();
        assert_eq!(relay.baseline(), Some(1));
        let forwarded = relay.pop(21).unwrap();
        assert_eq!(forwarded.hops, 1);
        Relay::accept(&limits(), &forwarded, None, 21).unwrap();
        relay.admit(delta(2, 1), 21).unwrap();
        let forwarded = relay.pop(21).unwrap();
        Relay::accept(&limits(), &forwarded, Some(1), 21).unwrap();
    }

    #[test]
    fn rejects_unverified_private_wrong_audience_generation_and_second_hop() {
        let mut relay = granted();
        let mut packet = snapshot(1);
        packet.origin_verified = false;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Unverified));

        for class in [
            Class::Private,
            Class::Command,
            Class::Credential,
            Class::Recovery,
        ] {
            let mut packet = snapshot(1);
            packet.class = class;
            assert_eq!(relay.admit(packet, 20), Err(Reject::Forbidden));
        }

        let mut packet = snapshot(1);
        packet.audience = 99;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Audience));
        let mut packet = snapshot(1);
        packet.audience_revision = 1;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Audience));
        let mut packet = snapshot(1);
        packet.generation = 3;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Generation));
        let mut packet = snapshot(1);
        packet.hops = 1;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Hop));
        let mut packet = snapshot(1);
        packet.hops = 2;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Hop));
    }

    #[test]
    fn baseline_freshness_duplicate_and_stale_revision() {
        let mut relay = granted();
        assert_eq!(relay.admit(delta(1, 0), 20), Err(Reject::Baseline));
        let mut packet = snapshot(1);
        packet.baseline = 0;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Baseline));
        relay.admit(snapshot(5), 20).unwrap();
        relay.pop(21);
        assert_eq!(relay.admit(delta(6, 4), 21), Err(Reject::Baseline));
        relay.admit(delta(6, 5), 21).unwrap();
        relay.pop(21);
        assert_eq!(relay.admit(delta(6, 5), 21), Err(Reject::Duplicate));
        assert_eq!(relay.admit(delta(5, 5), 21), Err(Reject::Stale));

        let mut packet = snapshot(7);
        packet.issued = 20;
        packet.expiry = 22;
        assert_eq!(relay.admit(packet, 22), Err(Reject::Freshness));
        let mut packet = snapshot(7);
        packet.issued = 1;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Freshness));
    }

    #[test]
    fn bounds_bytes_rate_pressure_revoke_and_stall() {
        let mut relay = granted();
        let mut packet = snapshot(1);
        packet.bytes = 9;
        assert_eq!(relay.admit(packet, 20), Err(Reject::Oversize));

        relay.admit(snapshot(1), 20).unwrap();
        relay.admit(delta(2, 1), 20).unwrap();
        assert_eq!(relay.queued_bytes(), 12);
        assert_eq!(relay.admit(delta(3, 1), 20), Err(Reject::Rate));
        relay.admit(delta(3, 1), 25).unwrap();
        assert_eq!(relay.admit(snapshot(4), 25), Err(Reject::Full));

        relay.set_pressure(true);
        assert!(relay.pressure());
        assert_eq!(relay.queued_bytes(), 16);
        assert_eq!(relay.admit(snapshot(4), 25), Err(Reject::Pressure));
        assert_eq!(relay.pop(25).unwrap().tick, 1);
        assert_eq!(relay.queued_bytes(), 8);
        relay.admit(snapshot(4), 25).unwrap();
        assert_eq!(relay.baseline(), Some(4));

        relay.revoke();
        assert!(relay.revoked());
        assert_eq!(relay.baseline(), None);
        assert_eq!(relay.queued_bytes(), 0);
        assert_eq!(relay.admit(snapshot(5), 26), Err(Reject::Revoked));
        relay.grant(limits()).unwrap();
        relay.admit(snapshot(5), 30).unwrap();
        relay.stall();
        assert_eq!(relay.baseline(), None);
        assert_eq!(relay.admit(delta(6, 5), 26), Err(Reject::Revoked));
    }

    #[test]
    fn queued_expiry_and_shed_baseline_fail_closed() {
        let mut relay = granted();
        relay.admit(snapshot(1), 20).unwrap();
        relay.set_pressure(true);
        assert_eq!(relay.admit(delta(2, 1), 21), Err(Reject::Baseline));
        relay.admit(snapshot(3), 21).unwrap();
        assert!(relay.pop(31).is_none());
        assert_eq!(relay.baseline(), None);
    }

    #[test]
    fn destination_rejects_direct_or_chained_hops_and_wrong_baseline() {
        let packet = Packet {
            hops: 1,
            ..snapshot(1)
        };
        assert_eq!(
            Relay::accept(&limits(), &Packet { hops: 0, ..packet }, None, 20),
            Err(Reject::Hop)
        );
        assert_eq!(
            Relay::accept(&limits(), &Packet { hops: 2, ..packet }, None, 20),
            Err(Reject::Hop)
        );
        let delta = Packet {
            hops: 1,
            ..delta(2, 1)
        };
        assert_eq!(
            Relay::accept(&limits(), &delta, None, 20),
            Err(Reject::Baseline)
        );
        Relay::accept(&limits(), &delta, Some(1), 20).unwrap();
    }
}
