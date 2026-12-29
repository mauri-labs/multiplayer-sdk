//! Pure event-driven match sequencer for 2–8 seat standalone races.
//!
//! Ports the reusable sequencing core of `sdk/browser/peer-room.js`: committed
//! room inputs (`applyInput` / `publish`) and `peerClock`. Callers deliver
//! ready, input, election, and 60 Hz deadlines. There is no transport, socket,
//! WebView, or product physics. Idle sequencers report no tick deadline.
//!
//! Prediction lead is the shared room-policy horizon: latency, jitter, and
//! tick period only. Game state is never an input. After an elected-owner
//! transition, packets from the previous generation fail closed with
//! [`SeqError::InvalidGeneration`].

use crate::room_policy::{
    bounded_prediction_horizon, PolicyError, PredictionHorizon, MAX_FUTURE_TARGET_TICKS,
};
use std::collections::BTreeMap;

/// Minimum seats (`MIN_COUNT` in `peer-room.js`).
pub const MIN_SEATS: u8 = 2;
/// Maximum seats (`MAX_COUNT` in `peer-room.js`).
pub const MAX_SEATS: u8 = 8;
/// Simulation rate.
pub const HZ: u64 = 60;
/// One-second numerator used for exact 60 Hz due times.
pub const NS_PER_SEC: u128 = 1_000_000_000;
/// Match length cap (`MAX_TICK` in `peer-room.js` / `grid.js`).
pub const MAX_TICK: u64 = 108_000;
/// Recent committed axes kept for replay (`history.delete(tick-96)` in `grid.js`).
pub const HISTORY: u64 = 96;
/// Delayed wakes catch up at most this many ticks (`duel-clock.js`).
pub const CATCH_UP: u8 = 4;
/// Peer-room inbound/outbound frame cap (`MAX_IN` / `MAX_OUT`).
pub const MAX_PACKET: usize = 16_384;
/// JavaScript `Number.MAX_SAFE_INTEGER` sequence bound.
pub const MAX_SEQ: u64 = 9_007_199_254_740_991;
/// `peerClock` version cap (`0x7fffffff`).
pub const MAX_VERSION: u32 = 0x7fff_ffff;
/// Controls per seat in the ordered axes vector.
pub const AXES_PER_SEAT: usize = 4;
/// Whole-millisecond 60 Hz period used by the default prediction horizon.
pub const TICK_PERIOD_MS: u32 = (NS_PER_SEC / HZ as u128 / 1_000_000) as u32;

const STEER_MIN: i32 = -1000;
const STEER_MAX: i32 = 1000;
const GAS_MIN: i32 = -1000;
const GAS_MAX: i32 = 1000;
const BRAKE_MAX: u32 = 1000;
const HAND_MAX: u32 = 1000;

/// Sequencer failure. Validators fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqError {
    InvalidCount,
    InvalidSeat,
    InvalidGeneration,
    InvalidSeq,
    InvalidInput,
    InvalidPacket,
    InvalidState,
    InvalidCheckpoint,
    NotReady,
    NotActive,
    Finished,
}

/// One seat's latest controls. Ranges match `validInput` in `grid.js`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Controls {
    pub steer: i32,
    pub gas: i32,
    pub brake: u32,
    pub hand: u32,
}

impl Controls {
    pub const NEUTRAL: Self = Self {
        steer: 0,
        gas: 0,
        brake: 0,
        hand: 0,
    };

    pub fn valid(self) -> bool {
        (STEER_MIN..=STEER_MAX).contains(&self.steer)
            && (GAS_MIN..=GAS_MAX).contains(&self.gas)
            && self.brake <= BRAKE_MAX
            && self.hand <= HAND_MAX
    }

    fn axes(self) -> [i32; 4] {
        [
            self.steer,
            self.gas,
            self.brake as i32,
            self.hand as i32,
        ]
    }

    fn from_axes(axes: &[i32]) -> Option<Self> {
        let c = Self {
            steer: *axes.first()?,
            gas: *axes.get(1)?,
            brake: u32::try_from(*axes.get(2)?).ok()?,
            hand: u32::try_from(*axes.get(3)?).ok()?,
        };
        c.valid().then_some(c)
    }
}

/// Committed input call. `seq` is the per-seat monotonic call sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputCall {
    pub generation: u64,
    pub seat: u8,
    pub seq: u64,
    pub controls: Controls,
}

/// Authoritative ordered axes for one tick (`state.seq == state.tick`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateStep {
    pub generation: u64,
    pub tick: u64,
    pub seq: u64,
    pub axes: Vec<i32>,
}

/// Caller-supplied validated restore point for an elected owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub generation: u64,
    pub owner: u8,
    pub tick: u64,
    pub axes: Vec<i32>,
}

/// `peerClock` step: last accepted version per seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStep {
    pub tick: u64,
    pub versions: Vec<u32>,
}

/// Accept only non-empty frames within the peer-room packet bound.
pub fn validate_packet_len(len: usize) -> Result<(), SeqError> {
    if len == 0 || len > MAX_PACKET {
        Err(SeqError::InvalidPacket)
    } else {
        Ok(())
    }
}

pub fn valid_count(count: u8) -> bool {
    (MIN_SEATS..=MAX_SEATS).contains(&count)
}

pub fn valid_seat(seat: u8, count: u8) -> bool {
    valid_count(count) && seat < count
}

pub fn valid_generation(generation: u64) -> bool {
    generation > 0 && generation <= MAX_SEQ
}

pub fn valid_axes(axes: &[i32], count: u8) -> bool {
    if !valid_count(count) || axes.len() != AXES_PER_SEAT * count as usize {
        return false;
    }
    axes.chunks_exact(AXES_PER_SEAT)
        .all(|chunk| Controls::from_axes(chunk).is_some())
}

pub fn valid_checkpoint(checkpoint: &Checkpoint, count: u8) -> bool {
    valid_generation(checkpoint.generation)
        && valid_seat(checkpoint.owner, count)
        && checkpoint.tick <= MAX_TICK
        && (checkpoint.tick == 0 && checkpoint.axes.is_empty()
            || valid_axes(&checkpoint.axes, count))
}

/// Nominal tick period in whole milliseconds. Zero is never returned.
pub fn default_tick_period_ms() -> u32 {
    if TICK_PERIOD_MS == 0 {
        1
    } else {
        TICK_PERIOD_MS
    }
}

fn horizon_error(err: PolicyError) -> SeqError {
    match err {
        PolicyError::InvalidTickPeriod => SeqError::InvalidInput,
        PolicyError::InvalidGeneration | PolicyError::StaleGeneration => {
            SeqError::InvalidGeneration
        }
        _ => SeqError::InvalidInput,
    }
}

/// Bounded horizon from delay and tick period. No game types.
pub fn prediction_horizon_from_delay(
    latency_ms: u32,
    jitter_ms: u32,
    tick_period_ms: u32,
) -> Result<PredictionHorizon, SeqError> {
    bounded_prediction_horizon(latency_ms, jitter_ms, tick_period_ms).map_err(horizon_error)
}

fn default_horizon() -> PredictionHorizon {
    prediction_horizon_from_delay(0, 0, default_tick_period_ms()).unwrap_or(PredictionHorizon {
        ticks: 1,
        max_future_target: MAX_FUTURE_TARGET_TICKS,
    })
}

fn due_ns(epoch_ns: u128, clock_tick: u64) -> u128 {
    epoch_ns.saturating_add(((clock_tick as u128) + 1).saturating_mul(NS_PER_SEC) / HZ as u128)
}

fn completed_ticks(epoch_ns: u128, now_ns: u128) -> u64 {
    let elapsed = now_ns.saturating_sub(epoch_ns);
    let mut ticks = elapsed.saturating_mul(HZ as u128) / NS_PER_SEC;
    while ticks.saturating_add(1).saturating_mul(NS_PER_SEC) / HZ as u128 <= elapsed {
        ticks += 1;
    }
    while ticks > 0 && ticks.saturating_mul(NS_PER_SEC) / HZ as u128 > elapsed {
        ticks -= 1;
    }
    ticks as u64
}

fn full_mask(count: u8) -> u8 {
    ((1u16 << count) - 1) as u8
}

#[derive(Clone, Debug)]
struct TickClock {
    running: bool,
    epoch_ns: u128,
    clock_tick: u64,
}

impl TickClock {
    fn idle() -> Self {
        Self {
            running: false,
            epoch_ns: 0,
            clock_tick: 0,
        }
    }

    fn start(&mut self, now_ns: u128) {
        if self.running {
            return;
        }
        self.running = true;
        self.epoch_ns = now_ns;
        self.clock_tick = 0;
    }

    fn resume(&mut self, now_ns: u128) {
        self.running = false;
        self.start(now_ns);
    }

    fn stop(&mut self) {
        self.running = false;
    }

    fn next_deadline(&self) -> Option<u128> {
        self.running.then_some(due_ns(self.epoch_ns, self.clock_tick))
    }

    /// Advance due ticks. `step` returns false to stop the clock.
    fn on_deadline(&mut self, now_ns: u128, mut step: impl FnMut() -> bool) -> bool {
        if !self.running {
            return false;
        }
        if now_ns < due_ns(self.epoch_ns, self.clock_tick) {
            return true;
        }
        let mut n = 0u8;
        while self.running && due_ns(self.epoch_ns, self.clock_tick) <= now_ns {
            if n < CATCH_UP {
                n += 1;
                if !step() {
                    self.stop();
                    return false;
                }
                if !self.running {
                    return false;
                }
                self.clock_tick = self.clock_tick.saturating_add(1);
            } else {
                let jumped = completed_ticks(self.epoch_ns, now_ns);
                self.clock_tick = self.clock_tick.saturating_add(1).max(jumped);
                break;
            }
        }
        self.running
    }
}

/// Committed-room input sequencer and authority clock.
#[derive(Clone, Debug)]
pub struct MatchSequencer {
    count: u8,
    generation: u64,
    owner: u8,
    local: u8,
    ready: u8,
    started: bool,
    finished: bool,
    tick: u64,
    held: Vec<i32>,
    seqs: Vec<u64>,
    history: BTreeMap<u64, Vec<i32>>,
    clock: TickClock,
    latency_ms: u32,
    jitter_ms: u32,
    tick_period_ms: u32,
    horizon: PredictionHorizon,
}

impl MatchSequencer {
    /// Create a 2–8 seat sequencer. Seat 0 owns the first generation.
    pub fn new(count: u8, generation: u64) -> Result<Self, SeqError> {
        Self::with_local(count, generation, 0, 0)
    }

    pub fn with_local(
        count: u8,
        generation: u64,
        local: u8,
        owner: u8,
    ) -> Result<Self, SeqError> {
        if !valid_count(count) {
            return Err(SeqError::InvalidCount);
        }
        if !valid_generation(generation) {
            return Err(SeqError::InvalidGeneration);
        }
        if !valid_seat(local, count) || !valid_seat(owner, count) {
            return Err(SeqError::InvalidSeat);
        }
        let n = count as usize;
        Ok(Self {
            count,
            generation,
            owner,
            local,
            ready: 0,
            started: false,
            finished: false,
            tick: 0,
            held: vec![0; AXES_PER_SEAT * n],
            seqs: vec![0; n],
            history: BTreeMap::new(),
            clock: TickClock::idle(),
            latency_ms: 0,
            jitter_ms: 0,
            tick_period_ms: default_tick_period_ms(),
            horizon: default_horizon(),
        })
    }

    pub fn count(&self) -> u8 {
        self.count
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn owner(&self) -> u8 {
        self.owner
    }

    pub fn local(&self) -> u8 {
        self.local
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn started(&self) -> bool {
        self.started
    }

    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn is_owner(&self) -> bool {
        self.local == self.owner
    }

    pub fn axes(&self) -> &[i32] {
        &self.held
    }

    pub fn input_seq(&self, seat: u8) -> Result<u64, SeqError> {
        self.check_seat(seat)?;
        Ok(self.seqs[seat as usize])
    }

    pub fn history(&self, tick: u64) -> Option<&[i32]> {
        self.history.get(&tick).map(Vec::as_slice)
    }

    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    pub fn latency_ms(&self) -> u32 {
        self.latency_ms
    }

    pub fn jitter_ms(&self) -> u32 {
        self.jitter_ms
    }

    pub fn tick_period_ms(&self) -> u32 {
        self.tick_period_ms
    }

    /// Current bounded prediction horizon. Game state is not consulted.
    pub fn prediction_horizon(&self) -> PredictionHorizon {
        self.horizon
    }

    /// Speculative lead tick, capped at the match length.
    pub fn predicted_tick(&self) -> u64 {
        self.tick
            .saturating_add(u64::from(self.horizon.ticks))
            .min(MAX_TICK)
    }

    /// Recompute the horizon from one-way delay, jitter, and tick period.
    pub fn set_prediction_delay(
        &mut self,
        latency_ms: u32,
        jitter_ms: u32,
        tick_period_ms: u32,
    ) -> Result<PredictionHorizon, SeqError> {
        let horizon = prediction_horizon_from_delay(latency_ms, jitter_ms, tick_period_ms)?;
        self.latency_ms = latency_ms;
        self.jitter_ms = jitter_ms;
        self.tick_period_ms = tick_period_ms;
        self.horizon = horizon;
        Ok(horizon)
    }

    /// Fence a generation-stamped target tick against the future-target cap.
    pub fn accept_target_tick(&self, generation: u64, target_tick: u64) -> Result<u64, SeqError> {
        self.check_live()?;
        self.check_generation(generation)?;
        if !self.started {
            return Err(SeqError::NotActive);
        }
        if target_tick == 0 || target_tick > MAX_TICK {
            return Err(SeqError::InvalidState);
        }
        let limit = self
            .tick
            .saturating_add(u64::from(self.horizon.max_future_target));
        if target_tick > limit {
            return Err(SeqError::InvalidState);
        }
        Ok(target_tick)
    }

    /// Next 60 Hz deadline in caller nanoseconds. `None` while idle.
    pub fn next_tick_deadline(&self) -> Option<u128> {
        if self.finished || !self.started || !self.is_owner() {
            return None;
        }
        self.clock.next_deadline()
    }

    fn all_ready(&self) -> bool {
        self.ready == full_mask(self.count)
    }

    fn check_live(&self) -> Result<(), SeqError> {
        if self.finished {
            Err(SeqError::Finished)
        } else {
            Ok(())
        }
    }

    fn check_seat(&self, seat: u8) -> Result<(), SeqError> {
        if valid_seat(seat, self.count) {
            Ok(())
        } else {
            Err(SeqError::InvalidSeat)
        }
    }

    fn check_generation(&self, generation: u64) -> Result<(), SeqError> {
        if generation == self.generation && valid_generation(generation) {
            Ok(())
        } else {
            Err(SeqError::InvalidGeneration)
        }
    }

    fn seat_ready(&self, seat: u8) -> bool {
        self.ready & (1u8 << seat) != 0
    }

    /// Mark a seat ready. The clock stays idle until every seat is ready.
    pub fn ready(&mut self, seat: u8, generation: u64, now_ns: u128) -> Result<(), SeqError> {
        self.check_live()?;
        self.check_seat(seat)?;
        self.check_generation(generation)?;
        self.ready |= 1u8 << seat;
        self.try_start(now_ns);
        Ok(())
    }

    fn try_start(&mut self, now_ns: u128) {
        if self.started || !self.all_ready() || self.finished {
            return;
        }
        self.started = true;
        if self.is_owner() {
            self.clock.start(now_ns);
        }
    }

    /// Retain the latest validated controls for `seat`. Sequence must be next.
    pub fn input(&mut self, call: InputCall) -> Result<(), SeqError> {
        self.check_live()?;
        self.check_generation(call.generation)?;
        self.check_seat(call.seat)?;
        if !self.seat_ready(call.seat) {
            return Err(SeqError::NotReady);
        }
        if call.seq == 0 || call.seq > MAX_SEQ || call.seq != self.seqs[call.seat as usize] + 1 {
            return Err(SeqError::InvalidSeq);
        }
        if !call.controls.valid() {
            return Err(SeqError::InvalidInput);
        }
        self.seqs[call.seat as usize] = call.seq;
        let base = AXES_PER_SEAT * call.seat as usize;
        self.held[base..base + AXES_PER_SEAT].copy_from_slice(&call.controls.axes());
        Ok(())
    }

    /// Apply one committed authority step on a non-owner.
    pub fn accept_state(&mut self, step: &StateStep) -> Result<(), SeqError> {
        self.check_live()?;
        self.check_generation(step.generation)?;
        if !self.started || self.is_owner() {
            return Err(SeqError::NotActive);
        }
        if step.tick != self.tick + 1
            || step.seq != step.tick
            || step.tick > MAX_TICK
            || !valid_axes(&step.axes, self.count)
        {
            return Err(SeqError::InvalidState);
        }
        self.commit_axes(step.tick, step.axes.clone());
        if self.tick >= MAX_TICK {
            self.finish();
        }
        Ok(())
    }

    /// Hand authority to an elected owner using a caller-validated checkpoint.
    pub fn elect(
        &mut self,
        owner: u8,
        generation: u64,
        checkpoint: &Checkpoint,
        now_ns: u128,
    ) -> Result<(), SeqError> {
        self.check_live()?;
        if !valid_seat(owner, self.count) {
            return Err(SeqError::InvalidSeat);
        }
        if !valid_generation(generation) || generation <= self.generation {
            return Err(SeqError::InvalidGeneration);
        }
        if !valid_checkpoint(checkpoint, self.count)
            || checkpoint.generation != generation
            || checkpoint.owner != owner
        {
            return Err(SeqError::InvalidCheckpoint);
        }
        if checkpoint.tick < self.tick {
            return Err(SeqError::InvalidCheckpoint);
        }
        self.clock.stop();
        self.generation = generation;
        self.owner = owner;
        self.tick = checkpoint.tick;
        if checkpoint.tick == 0 {
            self.held.fill(0);
            self.history.clear();
        } else {
            self.held.clone_from(&checkpoint.axes);
            self.history.retain(|tick, _| *tick <= checkpoint.tick);
            self.remember(checkpoint.tick, checkpoint.axes.clone());
        }
        self.seqs.fill(0);
        self.ready = full_mask(self.count);
        self.started = true;
        // Delay estimate stays; speculative writer state is the checkpoint.
        if self.is_owner() && self.tick < MAX_TICK {
            self.clock.resume(now_ns);
        }
        if self.tick >= MAX_TICK {
            self.finish();
        }
        Ok(())
    }

    /// Run every due owner tick for `now_ns`. Guests and idle rooms produce none.
    pub fn on_deadline(&mut self, now_ns: u128) -> Result<Vec<StateStep>, SeqError> {
        self.check_live()?;
        if !self.started || !self.is_owner() {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        let generation = self.generation;
        let count = self.count;
        let mut clock = std::mem::replace(&mut self.clock, TickClock::idle());
        clock.on_deadline(now_ns, || {
            if self.tick >= MAX_TICK {
                self.finish();
                return false;
            }
            self.tick += 1;
            let axes = self.held.clone();
            debug_assert!(valid_axes(&axes, count));
            self.remember(self.tick, axes.clone());
            steps.push(StateStep {
                generation,
                tick: self.tick,
                seq: self.tick,
                axes,
            });
            if self.tick >= MAX_TICK {
                self.finish();
                return false;
            }
            true
        });
        self.clock = clock;
        Ok(steps)
    }

    pub fn stop(&mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        self.finished = true;
        self.clock.stop();
    }

    fn commit_axes(&mut self, tick: u64, axes: Vec<i32>) {
        self.tick = tick;
        self.held.clone_from(&axes);
        self.remember(tick, axes);
    }

    fn remember(&mut self, tick: u64, axes: Vec<i32>) {
        self.history.insert(tick, axes);
        if tick > HISTORY {
            self.history.remove(&(tick - HISTORY));
        }
        while self.history.len() as u64 > HISTORY {
            if let Some((&oldest, _)) = self.history.iter().next() {
                self.history.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

/// Guest clock. Each step selects the last received version for every seat.
#[derive(Clone, Debug)]
pub struct PeerClock {
    count: u8,
    generation: u64,
    versions: Vec<Option<u32>>,
    tick: u64,
    active: bool,
    finished: bool,
    clock: TickClock,
}

impl PeerClock {
    pub fn new(count: u8, generation: u64) -> Result<Self, SeqError> {
        if !valid_count(count) {
            return Err(SeqError::InvalidCount);
        }
        if !valid_generation(generation) {
            return Err(SeqError::InvalidGeneration);
        }
        Ok(Self {
            count,
            generation,
            versions: vec![None; count as usize],
            tick: 0,
            active: false,
            finished: false,
            clock: TickClock::idle(),
        })
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn active(&self) -> bool {
        self.active && !self.finished
    }

    /// Next 60 Hz deadline. `None` until every seat has a version and the clock is running.
    pub fn next_tick_deadline(&self) -> Option<u128> {
        if !self.active() || !self.complete() {
            return None;
        }
        self.clock.next_deadline()
    }

    fn complete(&self) -> bool {
        self.versions.iter().all(Option::is_some)
    }

    /// Take the guest clock at `cursor`. Versions reset; the 60 Hz clock stays idle.
    pub fn lead(&mut self, cursor: u64, generation: u64) -> Result<(), SeqError> {
        if self.finished {
            return Err(SeqError::Finished);
        }
        if generation != self.generation || !valid_generation(generation) {
            return Err(SeqError::InvalidGeneration);
        }
        if cursor > MAX_TICK {
            return Err(SeqError::InvalidState);
        }
        self.clock.stop();
        self.versions.fill(None);
        self.tick = cursor;
        self.active = true;
        Ok(())
    }

    /// Record a seat version. The clock starts only after the complete frontier.
    pub fn controls(
        &mut self,
        seat: u8,
        version: u32,
        generation: u64,
        now_ns: u128,
    ) -> Result<(), SeqError> {
        if self.finished {
            return Err(SeqError::Finished);
        }
        if !self.active {
            return Err(SeqError::NotActive);
        }
        if generation != self.generation {
            return Err(SeqError::InvalidGeneration);
        }
        if !valid_seat(seat, self.count) {
            return Err(SeqError::InvalidSeat);
        }
        if version > MAX_VERSION {
            return Err(SeqError::InvalidSeq);
        }
        let slot = &mut self.versions[seat as usize];
        if let Some(prev) = *slot {
            if version != prev.saturating_add(1) {
                return Err(SeqError::InvalidSeq);
            }
        }
        *slot = Some(version);
        if self.complete() && !self.clock.running {
            self.clock.start(now_ns);
        }
        Ok(())
    }

    pub fn on_deadline(&mut self, now_ns: u128) -> Result<Vec<PeerStep>, SeqError> {
        if self.finished {
            return Err(SeqError::Finished);
        }
        if !self.active || !self.complete() {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        let mut clock = std::mem::replace(&mut self.clock, TickClock::idle());
        clock.on_deadline(now_ns, || {
            if self.tick >= MAX_TICK {
                self.stop();
                return false;
            }
            self.tick += 1;
            let versions = self.versions.iter().map(|v| v.unwrap_or(0)).collect();
            steps.push(PeerStep {
                tick: self.tick,
                versions,
            });
            if self.tick >= MAX_TICK {
                self.stop();
                return false;
            }
            self.active
        });
        self.clock = clock;
        Ok(steps)
    }

    /// Adopt a newer generation after an elected-owner transition.
    pub fn elect(&mut self, generation: u64, cursor: u64) -> Result<(), SeqError> {
        if self.finished {
            return Err(SeqError::Finished);
        }
        if !valid_generation(generation) || generation <= self.generation {
            return Err(SeqError::InvalidGeneration);
        }
        self.generation = generation;
        self.lead(cursor, generation)
    }

    pub fn stop(&mut self) {
        self.active = false;
        self.finished = true;
        self.clock.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GO: Controls = Controls {
        steer: 10,
        gas: 20,
        brake: 0,
        hand: 0,
    };

    fn ready_all(seq: &mut MatchSequencer, now: u128) {
        let g = seq.generation();
        for seat in 0..seq.count() {
            seq.ready(seat, g, now).unwrap();
        }
    }

    fn input(seq: &mut MatchSequencer, seat: u8, n: u64, controls: Controls) {
        seq.input(InputCall {
            generation: seq.generation(),
            seat,
            seq: n,
            controls,
        })
        .unwrap();
    }

    fn at_tick(n: u64) -> u128 {
        (n as u128).saturating_mul(NS_PER_SEC) / HZ as u128
    }

    #[test]
    fn rejects_invalid_construction() {
        assert_eq!(MatchSequencer::new(1, 1).unwrap_err(), SeqError::InvalidCount);
        assert_eq!(MatchSequencer::new(9, 1).unwrap_err(), SeqError::InvalidCount);
        assert_eq!(
            MatchSequencer::new(2, 0).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(PeerClock::new(1, 1).unwrap_err(), SeqError::InvalidCount);
    }

    #[test]
    fn idle_until_every_seat_is_ready() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        assert_eq!(seq.next_tick_deadline(), None);
        seq.ready(0, 1, 0).unwrap();
        seq.input(InputCall {
            generation: 1,
            seat: 0,
            seq: 1,
            controls: GO,
        })
        .unwrap();
        assert!(!seq.started());
        assert_eq!(seq.next_tick_deadline(), None);
        assert!(seq.on_deadline(at_tick(3)).unwrap().is_empty());
        seq.ready(1, 1, 0).unwrap();
        assert!(seq.started());
        assert_eq!(seq.next_tick_deadline(), Some(at_tick(1)));
        let steps = seq.on_deadline(at_tick(1)).unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tick, 1);
        assert_eq!(steps[0].seq, 1);
        assert_eq!(&steps[0].axes[..4], &[10, 20, 0, 0]);
    }

    #[test]
    fn sequential_latest_controls_and_packet_bounds() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        ready_all(&mut seq, 0);
        input(&mut seq, 0, 1, GO);
        input(
            &mut seq,
            1,
            1,
            Controls {
                steer: -1000,
                gas: 1000,
                brake: 1000,
                hand: 640,
            },
        );
        let first = seq.on_deadline(at_tick(1)).unwrap();
        assert_eq!(
            first[0].axes,
            vec![10, 20, 0, 0, -1000, 1000, 1000, 640]
        );
        assert_eq!(
            seq.input(InputCall {
                generation: 1,
                seat: 0,
                seq: 2,
                controls: Controls {
                    steer: 1001,
                    gas: 0,
                    brake: 0,
                    hand: 0,
                },
            })
            .unwrap_err(),
            SeqError::InvalidInput
        );
        assert_eq!(seq.input_seq(0).unwrap(), 1);
        assert_eq!(
            seq.input(InputCall {
                generation: 1,
                seat: 0,
                seq: 3,
                controls: Controls::NEUTRAL,
            })
            .unwrap_err(),
            SeqError::InvalidSeq
        );
        input(&mut seq, 0, 2, Controls::NEUTRAL);
        let second = seq.on_deadline(at_tick(2)).unwrap();
        assert_eq!(&second[0].axes[..4], &[0, 0, 0, 0]);
        assert_eq!(validate_packet_len(0).unwrap_err(), SeqError::InvalidPacket);
        assert_eq!(
            validate_packet_len(MAX_PACKET + 1).unwrap_err(),
            SeqError::InvalidPacket
        );
        validate_packet_len(MAX_PACKET).unwrap();
    }

    #[test]
    fn eight_seats_keep_ordered_axes() {
        let mut seq = MatchSequencer::new(8, 1).unwrap();
        ready_all(&mut seq, 0);
        input(
            &mut seq,
            7,
            1,
            Controls {
                steer: -5,
                gas: 6,
                brake: 7,
                hand: 8,
            },
        );
        let steps = seq.on_deadline(at_tick(1)).unwrap();
        assert_eq!(steps[0].axes.len(), 32);
        assert_eq!(&steps[0].axes[28..], &[-5, 6, 7, 8]);
    }

    #[test]
    fn same_events_yield_same_axes() {
        let drive = |now_extra: u128| {
            let mut seq = MatchSequencer::new(2, 1).unwrap();
            ready_all(&mut seq, 0);
            input(&mut seq, 0, 1, GO);
            input(&mut seq, 1, 1, Controls::NEUTRAL);
            seq.on_deadline(at_tick(1) + now_extra).unwrap()
        };
        assert_eq!(drive(0), drive(0));
        let a = drive(0);
        let b = drive(0);
        assert_eq!(a[0].axes, b[0].axes);
    }

    #[test]
    fn generation_and_seat_are_fenced() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        assert_eq!(seq.ready(2, 1, 0).unwrap_err(), SeqError::InvalidSeat);
        assert_eq!(seq.ready(0, 2, 0).unwrap_err(), SeqError::InvalidGeneration);
        ready_all(&mut seq, 0);
        assert_eq!(
            seq.input(InputCall {
                generation: 9,
                seat: 0,
                seq: 1,
                controls: GO,
            })
            .unwrap_err(),
            SeqError::InvalidGeneration
        );
    }

    #[test]
    fn history_is_bounded() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        ready_all(&mut seq, 0);
        for n in 1..=100 {
            seq.on_deadline(at_tick(n)).unwrap();
        }
        assert!(seq.history_len() <= HISTORY as usize);
        assert!(seq.history(1).is_none());
        assert!(seq.history(100).is_some());
        assert_eq!(seq.tick(), 100);
    }

    #[test]
    fn catch_up_caps_at_four_and_idle_has_no_deadline() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        assert_eq!(seq.next_tick_deadline(), None);
        ready_all(&mut seq, 0);
        let steps = seq.on_deadline(at_tick(10)).unwrap();
        assert_eq!(steps.len(), CATCH_UP as usize);
        assert_eq!(seq.tick(), 4);
        assert!(seq.next_tick_deadline().unwrap() > at_tick(10));
        seq.stop();
        assert_eq!(seq.next_tick_deadline(), None);
    }

    #[test]
    fn elected_owner_resumes_from_checkpoint() {
        let mut host = MatchSequencer::with_local(2, 1, 0, 0).unwrap();
        ready_all(&mut host, 0);
        input(&mut host, 0, 1, GO);
        host.on_deadline(at_tick(1)).unwrap();
        let checkpoint = Checkpoint {
            generation: 2,
            owner: 1,
            tick: host.tick(),
            axes: host.axes().to_vec(),
        };
        assert!(valid_checkpoint(&checkpoint, 2));
        host.elect(1, 2, &checkpoint, at_tick(1)).unwrap();
        assert_eq!(host.generation(), 2);
        assert_eq!(host.owner(), 1);
        assert!(!host.is_owner());
        assert_eq!(host.next_tick_deadline(), None);
        assert_eq!(host.input_seq(0).unwrap(), 0);
        assert_eq!(
            host.input(InputCall {
                generation: 1,
                seat: 0,
                seq: 1,
                controls: GO,
            })
            .unwrap_err(),
            SeqError::InvalidGeneration
        );

        let mut guest = MatchSequencer::with_local(2, 1, 1, 0).unwrap();
        ready_all(&mut guest, 0);
        guest
            .accept_state(&StateStep {
                generation: 1,
                tick: 1,
                seq: 1,
                axes: checkpoint.axes.clone(),
            })
            .unwrap();
        guest.elect(1, 2, &checkpoint, at_tick(1)).unwrap();
        assert!(guest.is_owner());
        assert_eq!(guest.tick(), 1);
        assert_eq!(guest.axes(), checkpoint.axes.as_slice());
        input(&mut guest, 1, 1, GO);
        let steps = guest.on_deadline(at_tick(2)).unwrap();
        assert_eq!(steps[0].generation, 2);
        assert_eq!(steps[0].tick, 2);
        assert_eq!(&steps[0].axes[4..], &[10, 20, 0, 0]);
    }

    #[test]
    fn guest_state_must_be_monotonic_and_valid() {
        let mut guest = MatchSequencer::with_local(2, 1, 1, 0).unwrap();
        ready_all(&mut guest, 0);
        assert_eq!(guest.next_tick_deadline(), None);
        let bad = StateStep {
            generation: 1,
            tick: 2,
            seq: 2,
            axes: vec![0; 8],
        };
        assert_eq!(guest.accept_state(&bad).unwrap_err(), SeqError::InvalidState);
        let ok = StateStep {
            generation: 1,
            tick: 1,
            seq: 1,
            axes: vec![0; 8],
        };
        guest.accept_state(&ok).unwrap();
        assert_eq!(guest.tick(), 1);
        assert_eq!(
            guest.accept_state(&ok).unwrap_err(),
            SeqError::InvalidState
        );
    }

    #[test]
    fn peer_clock_waits_for_complete_frontier() {
        let mut clock = PeerClock::new(2, 1).unwrap();
        clock.lead(4, 1).unwrap();
        clock.controls(1, 0, 1, 0).unwrap();
        assert_eq!(clock.next_tick_deadline(), None);
        assert!(clock.on_deadline(NS_PER_SEC).unwrap().is_empty());
        clock.controls(0, 4, 1, 0).unwrap();
        assert_eq!(
            clock.controls(0, 7, 1, 0).unwrap_err(),
            SeqError::InvalidSeq
        );
        assert_eq!(clock.next_tick_deadline(), Some(at_tick(1)));
        let steps = clock.on_deadline(at_tick(1) + 2_000_000).unwrap();
        assert_eq!(steps[0].tick, 5);
        assert_eq!(steps[0].versions, vec![4, 0]);
        clock.stop();
        assert_eq!(clock.next_tick_deadline(), None);
        assert!(clock.on_deadline(NS_PER_SEC).is_err());
    }

    #[test]
    fn peer_clock_rejects_bad_seat_generation_and_elects() {
        let mut clock = PeerClock::new(3, 1).unwrap();
        clock.lead(0, 1).unwrap();
        assert_eq!(
            clock.controls(3, 0, 1, 0).unwrap_err(),
            SeqError::InvalidSeat
        );
        assert_eq!(
            clock.controls(0, 0, 2, 0).unwrap_err(),
            SeqError::InvalidGeneration
        );
        clock.elect(2, 9).unwrap();
        assert_eq!(clock.generation(), 2);
        assert_eq!(clock.tick(), 9);
        assert_eq!(clock.next_tick_deadline(), None);
        assert_eq!(
            clock.controls(0, 1, 1, 0).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(clock.lead(9, 1).unwrap_err(), SeqError::InvalidGeneration);
    }

    #[test]
    fn horizon_uses_latency_jitter_and_tick_period_only() {
        let mut seq = MatchSequencer::new(2, 1).unwrap();
        assert_eq!(seq.tick_period_ms(), default_tick_period_ms());
        assert_eq!(seq.prediction_horizon().ticks, 1);
        assert_eq!(
            seq.prediction_horizon().max_future_target,
            MAX_FUTURE_TARGET_TICKS
        );
        let idle = prediction_horizon_from_delay(0, 0, 16).unwrap();
        assert_eq!(idle.ticks, 1);
        let mid = seq.set_prediction_delay(50, 10, 16).unwrap();
        assert_eq!(mid.ticks, 4);
        assert_eq!(seq.prediction_horizon(), mid);
        assert_eq!(seq.latency_ms(), 50);
        assert_eq!(seq.jitter_ms(), 10);
        let capped = seq.set_prediction_delay(1_000, 1_000, 16).unwrap();
        assert_eq!(capped.ticks, 16);
        assert_eq!(
            seq.set_prediction_delay(10, 0, 0).unwrap_err(),
            SeqError::InvalidInput
        );
        assert_eq!(seq.prediction_horizon().ticks, 16);
        assert_eq!(
            prediction_horizon_from_delay(10, 0, 0).unwrap_err(),
            SeqError::InvalidInput
        );
    }

    #[test]
    fn two_seat_owner_migration_fences_old_generation_packets() {
        let mut host = MatchSequencer::with_local(2, 1, 0, 0).unwrap();
        let mut guest = MatchSequencer::with_local(2, 1, 1, 0).unwrap();
        ready_all(&mut host, 0);
        ready_all(&mut guest, 0);
        host.set_prediction_delay(50, 10, 16).unwrap();
        guest.set_prediction_delay(50, 10, 16).unwrap();
        input(&mut host, 0, 1, GO);
        input(
            &mut host,
            1,
            1,
            Controls {
                steer: -4,
                gas: 8,
                brake: 0,
                hand: 0,
            },
        );
        input(&mut guest, 0, 1, GO);
        input(
            &mut guest,
            1,
            1,
            Controls {
                steer: -4,
                gas: 8,
                brake: 0,
                hand: 0,
            },
        );
        let first = host.on_deadline(at_tick(1)).unwrap();
        assert_eq!(first.len(), 1);
        guest.accept_state(&first[0]).unwrap();
        let second = host.on_deadline(at_tick(2)).unwrap();
        guest.accept_state(&second[0]).unwrap();
        assert_eq!(host.tick(), 2);
        assert_eq!(guest.tick(), 2);
        assert_eq!(host.predicted_tick(), 6);
        assert_eq!(host.accept_target_tick(1, 26).unwrap(), 26);
        assert_eq!(
            host.accept_target_tick(1, 27).unwrap_err(),
            SeqError::InvalidState
        );

        let checkpoint = Checkpoint {
            generation: 2,
            owner: 1,
            tick: host.tick(),
            axes: host.axes().to_vec(),
        };
        assert!(valid_checkpoint(&checkpoint, 2));
        host.elect(1, 2, &checkpoint, at_tick(2)).unwrap();
        guest.elect(1, 2, &checkpoint, at_tick(2)).unwrap();

        assert_eq!(host.generation(), 2);
        assert_eq!(guest.generation(), 2);
        assert_eq!(host.owner(), 1);
        assert_eq!(guest.owner(), 1);
        assert!(!host.is_owner());
        assert!(guest.is_owner());
        assert_eq!(host.next_tick_deadline(), None);
        assert!(guest.next_tick_deadline().is_some());
        assert_eq!(host.tick(), 2);
        assert_eq!(guest.tick(), 2);
        assert_eq!(host.axes(), checkpoint.axes.as_slice());
        assert_eq!(guest.axes(), checkpoint.axes.as_slice());
        assert_eq!(host.input_seq(0).unwrap(), 0);
        assert_eq!(guest.input_seq(1).unwrap(), 0);
        assert_eq!(host.prediction_horizon().ticks, 4);
        assert_eq!(guest.prediction_horizon().ticks, 4);

        assert_eq!(
            host.ready(0, 1, at_tick(2)).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            guest.ready(1, 1, at_tick(2)).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            host.input(InputCall {
                generation: 1,
                seat: 0,
                seq: 1,
                controls: GO,
            })
            .unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            guest.input(InputCall {
                generation: 1,
                seat: 1,
                seq: 1,
                controls: GO,
            })
            .unwrap_err(),
            SeqError::InvalidGeneration
        );
        let stale = StateStep {
            generation: 1,
            tick: 3,
            seq: 3,
            axes: checkpoint.axes.clone(),
        };
        assert_eq!(
            host.accept_state(&stale).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            guest.accept_state(&stale).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            host.accept_target_tick(1, 3).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(
            guest.accept_target_tick(1, 3).unwrap_err(),
            SeqError::InvalidGeneration
        );
        assert_eq!(host.accept_target_tick(2, 6).unwrap(), 6);

        input(&mut guest, 1, 1, GO);
        input(&mut host, 1, 1, GO);
        let migrated = guest.on_deadline(at_tick(3)).unwrap();
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].generation, 2);
        assert_eq!(migrated[0].tick, 3);
        assert_eq!(&migrated[0].axes[4..], &[10, 20, 0, 0]);
        host.accept_state(&migrated[0]).unwrap();
        assert_eq!(host.tick(), 3);
        assert_eq!(guest.tick(), 3);
        assert!(guest.on_deadline(at_tick(3)).unwrap().is_empty());
        assert!(host.on_deadline(at_tick(4)).unwrap().is_empty());
    }
}
