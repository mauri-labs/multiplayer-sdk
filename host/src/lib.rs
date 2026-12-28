//! Platform-independent match host for [`dg_match_sdk::Game`] rules.
//!
//! This crate has no Tokio runtime, sockets, filesystem, threads or OS clock.
//! The embedding service supplies time, admission and persistence. The host
//! never polls: callers invoke [`Host::step`] on input, a known deadline or a
//! simulation tick they already scheduled.
//!
//! # Construction
//!
//! [`Host::<G>::new`](Host::new) reads `players` from `config` as an integer in
//! `1..=32` and calls `G::start(config)`. `tick_hz` is `0` for turn-based play
//! or `1..=240` for a fixed simulation rate. Construction does **not** inject
//! presence, timer or input events. Seats start unprocessed (`cursor == 0`).
//! The immutable `config.release` value (or JSON `null` when absent) is the
//! release binding stored in every checkpoint.
//!
//! # Commands
//!
//! [`Host::input`] accepts reliable per-seat commands. Sequence numbers start
//! at 1. The next accepted sequence must equal `accepted + 1`. A sequence at
//! or below the last accepted value is [`HostError::Duplicate`]. A skip is
//! [`HostError::Gap`]. At most [`MAX_PENDING_PER_SEAT`] unprocessed inputs may
//! wait on one seat. Each payload must encode to at most [`MAX_PAYLOAD_BYTES`].
//! [`Host::presence`] and [`Host::leave`] queue lifecycle events; they are
//! never synthesized on start.
//!
//! Accepted inputs do not advance [`Host::cursor`]. The cursor is the last
//! sequence consumed by a successful [`Host::step`] (`processedAck`).
//!
//! # Step
//!
//! [`Host::step`] takes a caller monotonic clock in microseconds. Time must
//! not move backwards. Real-time matches (`tick_hz > 0`) set the time origin
//! on the first step, then run every tick whose integral schedule
//! `tick * 1_000_000 / tick_hz` has elapsed, up to [`MAX_TICKS_PER_STEP`].
//! Each tick uses
//! `dt_us = t * 1_000_000 / hz - (t - 1) * 1_000_000 / hz` and simulation
//! `now_ms = (t * 1_000_000 / hz) / 1000`. Turn-based matches (`tick_hz == 0`)
//! advance at most once per step, with `dt_us = 0` and `now_ms = now_us / 1000`,
//! and only when a command is pending or a stored deadline is due.
//!
//! Pending commands drain in acceptance order. A due deadline injects
//! `{"type":"timer"}` before those commands. Input events are
//! `{"type":"input","seat","seq","payload"}`. Presence and leave use
//! `{"type":"presence","seat","online"}` and `{"type":"leave","seat"}`.
//! A nonterminal `{"$arena":{...}}` result updates the one-shot deadline and
//! checkpoint flag and is not an outcome. Any other `Some` value finishes the
//! match. After a successful advance the host projects every seat.
//!
//! # Recovery
//!
//! [`Host::save`] writes a JSON checkpoint of host state plus `G::save`,
//! including pending commands, accepted and processed cursors, clock origin,
//! last `now_us`, tick, deadline, schedule, release binding and finished
//! outcome. [`Host::restore`] builds a **new** instance and rejects corrupt,
//! truncated, oversized or wrong-release copies, including pending sequences
//! that do not match accepted and processed cursors, excess lifecycle events,
//! invalid clocks, overflow, oversized payloads and a release that disagrees
//! with `config`. A poisoned host cannot save, step, accept input or be
//! repaired in place. Drop it and restore from the last good checkpoint.
//!
//! Poison occurs when rules `advance`, `view` or checkpoint decode fail after
//! construction, or when a step cannot finish. Construction failure returns
//! an error and yields no host.

use std::collections::VecDeque;

use dg_match_sdk::Game;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Maximum seats accepted from `config.players`.
pub const MAX_PLAYERS: u32 = 32;
/// Maximum `tick_hz` accepted by [`Host::new`].
pub const MAX_TICK_HZ: u32 = 240;
/// Unprocessed reliable inputs allowed on one seat.
pub const MAX_PENDING_PER_SEAT: usize = 32;
/// Maximum JSON encoding size of one input payload.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Catch-up bound for one real-time [`Host::step`].
pub const MAX_TICKS_PER_STEP: u32 = 240;
/// Maximum checkpoint size accepted by [`Host::restore`].
pub const MAX_CHECKPOINT_BYTES: usize = 1024 * 1024;
/// Maximum pending presence or leave events accepted by [`Host::restore`].
pub const MAX_PENDING_LIFECYCLE: usize = 256;
/// Checkpoint schema version written by [`Host::save`].
pub const CHECKPOINT_VERSION: u32 = 1;

/// Host failure. Rules errors keep the game message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    InvalidConfig(&'static str),
    InvalidSeat,
    InvalidSequence,
    Duplicate { seat: u32, seq: u64 },
    Gap { seat: u32, expected: u64 },
    Full { seat: u32 },
    PayloadTooLarge,
    ClockReversed,
    Finished,
    Poisoned,
    ReleaseMismatch,
    InvalidCheckpoint(&'static str),
    Game(String),
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            Self::InvalidSeat => write!(f, "invalid seat"),
            Self::InvalidSequence => write!(f, "invalid sequence"),
            Self::Duplicate { seat, seq } => write!(f, "duplicate input seat {seat} seq {seq}"),
            Self::Gap { seat, expected } => {
                write!(f, "sequence gap seat {seat} expected {expected}")
            }
            Self::Full { seat } => write!(f, "input window full seat {seat}"),
            Self::PayloadTooLarge => write!(f, "payload exceeds budget"),
            Self::ClockReversed => write!(f, "clock moved backwards"),
            Self::Finished => write!(f, "match finished"),
            Self::Poisoned => write!(f, "host poisoned"),
            Self::ReleaseMismatch => write!(f, "release binding mismatch"),
            Self::InvalidCheckpoint(msg) => write!(f, "invalid checkpoint: {msg}"),
            Self::Game(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for HostError {}

/// Result of one [`Host::step`].
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    /// Simulation tick after this call. Starts at 0.
    pub tick: u64,
    /// Match time passed to the last rules advance, or the idle clock.
    pub now_ms: u64,
    /// Fixed step used by the last advance. Zero when idle or turn-based.
    pub dt_us: u32,
    /// Per-seat projections after this call, index = seat. Empty when a
    /// turn-based step is idle and rules are not invoked.
    pub views: Vec<Value>,
    /// Terminal rules result, if the match finished on this call.
    pub outcome: Option<Value>,
    /// Processed sequence per seat after this call.
    pub cursors: Vec<u64>,
    /// One-shot deadline from the latest `$arena.wakeAtMs`, if any.
    pub deadline_ms: Option<u64>,
    /// True when at least one rules advance ran.
    pub advanced: bool,
    /// True when rules requested a recovery image on this call.
    pub checkpoint: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingCommand {
    kind: PendingKind,
    seat: u32,
    seq: u64,
    payload: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum PendingKind {
    Input,
    Presence { online: bool },
    Leave,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Schedule {
    #[serde(default)]
    checkpoint: bool,
    realtime: bool,
    wake_at_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Checkpoint {
    version: u32,
    release: Value,
    config: Value,
    tick_hz: u32,
    players: u32,
    tick: u64,
    origin_us: Option<u64>,
    clock_us: Option<u64>,
    accepted: Vec<u64>,
    processed: Vec<u64>,
    pending: Vec<PendingCommand>,
    deadline_ms: Option<u64>,
    realtime: bool,
    finished: bool,
    outcome: Option<Value>,
    game: Vec<u8>,
}

/// Single-writer host around one `G: Game` instance.
pub struct Host<G: Game> {
    game: G,
    config: Value,
    release: Value,
    tick_hz: u32,
    players: u32,
    tick: u64,
    origin_us: Option<u64>,
    clock_us: Option<u64>,
    accepted: Vec<u64>,
    processed: Vec<u64>,
    pending: VecDeque<PendingCommand>,
    pending_inputs: Vec<usize>,
    deadline_ms: Option<u64>,
    realtime: bool,
    finished: bool,
    outcome: Option<Value>,
    poisoned: bool,
}

impl<G: Game> Host<G> {
    /// Start rules from `config`. `players` comes from config. No presence is
    /// queued. `tick_hz == 0` selects turn-based steps.
    pub fn new(config: Value, tick_hz: u32) -> Result<Self, HostError> {
        if tick_hz > MAX_TICK_HZ {
            return Err(HostError::InvalidConfig("tick_hz"));
        }
        let players = players_from_config(&config)?;
        let release = config.get("release").cloned().unwrap_or(Value::Null);
        let game = G::start(config.clone()).map_err(HostError::Game)?;
        Ok(Self {
            game,
            config,
            release,
            tick_hz,
            players,
            tick: 0,
            origin_us: None,
            clock_us: None,
            accepted: vec![0; players as usize],
            processed: vec![0; players as usize],
            pending: VecDeque::new(),
            pending_inputs: vec![0; players as usize],
            deadline_ms: None,
            realtime: tick_hz > 0,
            finished: false,
            outcome: None,
            poisoned: false,
        })
    }

    /// Restore a checkpoint into a new host. `release` must equal the saved
    /// binding. A live or poisoned instance is not reused.
    pub fn restore(checkpoint: &[u8], release: &Value) -> Result<Self, HostError> {
        if checkpoint.len() > MAX_CHECKPOINT_BYTES {
            return Err(HostError::InvalidCheckpoint("oversized"));
        }
        let saved: Checkpoint = serde_json::from_slice(checkpoint)
            .map_err(|_| HostError::InvalidCheckpoint("undecodable"))?;
        if saved.version != CHECKPOINT_VERSION {
            return Err(HostError::InvalidCheckpoint("version"));
        }
        if &saved.release != release {
            return Err(HostError::ReleaseMismatch);
        }
        if saved.tick_hz > MAX_TICK_HZ {
            return Err(HostError::InvalidCheckpoint("tick_hz"));
        }
        let players = players_from_config(&saved.config)?;
        if players != saved.players
            || saved.accepted.len() != players as usize
            || saved.processed.len() != players as usize
        {
            return Err(HostError::InvalidCheckpoint("seats"));
        }
        let config_release = saved.config.get("release").cloned().unwrap_or(Value::Null);
        if config_release != saved.release {
            return Err(HostError::InvalidCheckpoint("release"));
        }
        let pending_inputs = validate_restore(&saved, players)?;
        let game = G::restore(&saved.game).map_err(HostError::Game)?;
        Ok(Self {
            game,
            config: saved.config,
            release: saved.release,
            tick_hz: saved.tick_hz,
            players,
            tick: saved.tick,
            origin_us: saved.origin_us,
            clock_us: saved.clock_us,
            accepted: saved.accepted,
            processed: saved.processed,
            pending: saved.pending.into(),
            pending_inputs,
            deadline_ms: saved.deadline_ms,
            realtime: saved.realtime,
            finished: saved.finished,
            outcome: saved.outcome,
            poisoned: false,
        })
    }

    pub fn players(&self) -> u32 {
        self.players
    }

    pub fn tick_hz(&self) -> u32 {
        self.tick_hz
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn release(&self) -> &Value {
        &self.release
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.deadline_ms
    }

    pub fn clock_us(&self) -> Option<u64> {
        self.clock_us
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn outcome(&self) -> Option<&Value> {
        self.outcome.as_ref()
    }

    /// Last processed sequence for `seat` (`processedAck`). Zero before any
    /// successful step consumes that seat's input.
    pub fn cursor(&self, seat: u32) -> Result<u64, HostError> {
        self.live()?;
        self.seat_index(seat)?;
        Ok(self.processed[seat as usize])
    }

    /// Last accepted sequence for `seat`, including still-pending commands.
    pub fn accepted(&self, seat: u32) -> Result<u64, HostError> {
        self.live()?;
        self.seat_index(seat)?;
        Ok(self.accepted[seat as usize])
    }

    /// Current projection for `seat`. Does not advance the match.
    pub fn view(&self, seat: u32) -> Result<Value, HostError> {
        self.live()?;
        self.seat_index(seat)?;
        self.game.view(seat).map_err(HostError::Game)
    }

    /// Queue a reliable input. Does not run rules or change [`Self::cursor`].
    pub fn input(&mut self, seat: u32, seq: u64, payload: Value) -> Result<(), HostError> {
        self.ready_for_command()?;
        let index = self.seat_index(seat)?;
        if seq == 0 {
            return Err(HostError::InvalidSequence);
        }
        let accepted = self.accepted[index];
        if seq <= accepted {
            return Err(HostError::Duplicate { seat, seq });
        }
        if seq != accepted + 1 {
            return Err(HostError::Gap {
                seat,
                expected: accepted + 1,
            });
        }
        if self.pending_inputs[index] >= MAX_PENDING_PER_SEAT {
            return Err(HostError::Full { seat });
        }
        let encoded = serde_json::to_vec(&payload).map_err(|_| HostError::PayloadTooLarge)?;
        if encoded.len() > MAX_PAYLOAD_BYTES {
            return Err(HostError::PayloadTooLarge);
        }
        self.accepted[index] = seq;
        self.pending_inputs[index] += 1;
        self.pending.push_back(PendingCommand {
            kind: PendingKind::Input,
            seat,
            seq,
            payload,
        });
        Ok(())
    }

    /// Queue an explicit presence change. Never called from [`Self::new`].
    pub fn presence(&mut self, seat: u32, online: bool) -> Result<(), HostError> {
        self.ready_for_command()?;
        self.seat_index(seat)?;
        self.pending.push_back(PendingCommand {
            kind: PendingKind::Presence { online },
            seat,
            seq: 0,
            payload: Value::Null,
        });
        Ok(())
    }

    /// Queue an explicit leave. Never called from [`Self::new`].
    pub fn leave(&mut self, seat: u32) -> Result<(), HostError> {
        self.ready_for_command()?;
        self.seat_index(seat)?;
        self.pending.push_back(PendingCommand {
            kind: PendingKind::Leave,
            seat,
            seq: 0,
            payload: Value::Null,
        });
        Ok(())
    }

    /// Advance due work at `now_us`. See crate docs for tick, drain and idle
    /// rules. Idle turn-based calls with no pending command and no due
    /// deadline do not invoke rules.
    pub fn step(&mut self, now_us: u64) -> Result<Step, HostError> {
        self.live()?;
        if let Some(clock) = self.clock_us {
            if now_us < clock {
                return Err(HostError::ClockReversed);
            }
        }
        if self.origin_us.is_none() {
            self.origin_us = Some(now_us);
        }
        self.clock_us = Some(now_us);

        if self.finished {
            return self.snapshot_step(false, 0, self.idle_now_ms(now_us), false, None);
        }

        let mut advanced = false;
        let mut last_dt = 0;
        let mut last_now_ms = self.idle_now_ms(now_us);
        let mut checkpoint = false;
        let mut outcome = None;

        if self.tick_hz == 0 {
            let now_ms = now_us / 1000;
            if self.turn_ready(now_ms) {
                let step = self.advance_once(now_ms, 0)?;
                advanced = true;
                last_dt = 0;
                last_now_ms = now_ms;
                checkpoint = step.0;
                outcome = step.1;
                self.tick = self.tick.saturating_add(1);
            } else {
                return Ok(Step {
                    tick: self.tick,
                    now_ms,
                    dt_us: 0,
                    views: Vec::new(),
                    outcome: None,
                    cursors: self.processed.clone(),
                    deadline_ms: self.deadline_ms,
                    advanced: false,
                    checkpoint: false,
                });
            }
        } else {
            let origin = self.origin_us.expect("origin set");
            let elapsed = now_us.saturating_sub(origin);
            let mut ran = 0;
            while ran < MAX_TICKS_PER_STEP {
                let next = self.tick.saturating_add(1);
                if elapsed < tick_time_us(next, self.tick_hz) {
                    break;
                }
                let dt = tick_dt_us(next, self.tick_hz);
                let now_ms = tick_time_us(next, self.tick_hz) / 1000;
                let step = self.advance_once(now_ms, dt)?;
                self.tick = next;
                advanced = true;
                last_dt = dt;
                last_now_ms = now_ms;
                checkpoint |= step.0;
                ran += 1;
                if let Some(result) = step.1 {
                    outcome = Some(result);
                    break;
                }
            }
        }

        self.snapshot_step(advanced, last_dt, last_now_ms, checkpoint, outcome)
    }

    /// Serialize host and rules state. Fails when poisoned or when rules
    /// recovery is disabled.
    pub fn save(&self) -> Result<Vec<u8>, HostError> {
        self.live()?;
        let game = self.game.save().map_err(HostError::Game)?;
        let saved = Checkpoint {
            version: CHECKPOINT_VERSION,
            release: self.release.clone(),
            config: self.config.clone(),
            tick_hz: self.tick_hz,
            players: self.players,
            tick: self.tick,
            origin_us: self.origin_us,
            clock_us: self.clock_us,
            accepted: self.accepted.clone(),
            processed: self.processed.clone(),
            pending: self.pending.iter().cloned().collect(),
            deadline_ms: self.deadline_ms,
            realtime: self.realtime,
            finished: self.finished,
            outcome: self.outcome.clone(),
            game,
        };
        let bytes = serde_json::to_vec(&saved)
            .map_err(|_| HostError::Game("cannot encode checkpoint".into()))?;
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(HostError::InvalidCheckpoint("oversized"));
        }
        Ok(bytes)
    }

    fn live(&self) -> Result<(), HostError> {
        if self.poisoned {
            Err(HostError::Poisoned)
        } else {
            Ok(())
        }
    }

    fn ready_for_command(&self) -> Result<(), HostError> {
        self.live()?;
        if self.finished {
            Err(HostError::Finished)
        } else {
            Ok(())
        }
    }

    fn seat_index(&self, seat: u32) -> Result<usize, HostError> {
        if seat < self.players {
            Ok(seat as usize)
        } else {
            Err(HostError::InvalidSeat)
        }
    }

    fn idle_now_ms(&self, now_us: u64) -> u64 {
        if self.tick_hz == 0 {
            now_us / 1000
        } else {
            tick_time_us(self.tick, self.tick_hz) / 1000
        }
    }

    fn turn_ready(&self, now_ms: u64) -> bool {
        !self.pending.is_empty() || self.deadline_due(now_ms)
    }

    fn deadline_due(&self, now_ms: u64) -> bool {
        self.deadline_ms.is_some_and(|at| now_ms >= at)
    }

    fn poison(&mut self) {
        self.poisoned = true;
    }

    fn advance_once(
        &mut self,
        now_ms: u64,
        dt_us: u32,
    ) -> Result<(bool, Option<Value>), HostError> {
        let events = self.drain_events(now_ms);
        let output = match self.game.advance(now_ms, dt_us, &events) {
            Ok(output) => output,
            Err(msg) => {
                self.poison();
                return Err(HostError::Game(msg));
            }
        };
        match output {
            Some(mut value) if value.get("$arena").is_some() => {
                let arena = value["$arena"].take();
                let schedule: Schedule = match serde_json::from_value(arena) {
                    Ok(schedule) => schedule,
                    Err(_) => {
                        self.poison();
                        return Err(HostError::Game("invalid schedule".into()));
                    }
                };
                self.realtime = schedule.realtime;
                self.deadline_ms = schedule.wake_at_ms;
                Ok((schedule.checkpoint, None))
            }
            Some(value) => {
                self.finished = true;
                self.outcome = Some(value.clone());
                self.deadline_ms = None;
                self.pending.clear();
                self.pending_inputs.fill(0);
                Ok((false, Some(value)))
            }
            None => Ok((false, None)),
        }
    }

    fn drain_events(&mut self, now_ms: u64) -> Vec<Value> {
        let mut events = Vec::new();
        if self.deadline_due(now_ms) {
            events.push(json!({"type": "timer"}));
            self.deadline_ms = None;
        }
        while let Some(command) = self.pending.pop_front() {
            match command.kind {
                PendingKind::Input => {
                    self.processed[command.seat as usize] = command.seq;
                    self.pending_inputs[command.seat as usize] =
                        self.pending_inputs[command.seat as usize].saturating_sub(1);
                    events.push(json!({
                        "type": "input",
                        "seat": command.seat,
                        "seq": command.seq,
                        "payload": command.payload,
                    }));
                }
                PendingKind::Presence { online } => {
                    events.push(json!({
                        "type": "presence",
                        "seat": command.seat,
                        "online": online,
                    }));
                }
                PendingKind::Leave => {
                    events.push(json!({
                        "type": "leave",
                        "seat": command.seat,
                    }));
                }
            }
        }
        events
    }

    fn snapshot_step(
        &mut self,
        advanced: bool,
        dt_us: u32,
        now_ms: u64,
        checkpoint: bool,
        outcome: Option<Value>,
    ) -> Result<Step, HostError> {
        let mut views = Vec::with_capacity(self.players as usize);
        for seat in 0..self.players {
            match self.game.view(seat) {
                Ok(view) => views.push(view),
                Err(msg) => {
                    self.poison();
                    return Err(HostError::Game(msg));
                }
            }
        }
        Ok(Step {
            tick: self.tick,
            now_ms,
            dt_us,
            views,
            outcome,
            cursors: self.processed.clone(),
            deadline_ms: self.deadline_ms,
            advanced,
            checkpoint,
        })
    }
}

fn validate_restore(saved: &Checkpoint, players: u32) -> Result<Vec<usize>, HostError> {
    match (saved.origin_us, saved.clock_us) {
        (None, None) => {
            if saved.tick != 0 {
                return Err(HostError::InvalidCheckpoint("clock"));
            }
        }
        (Some(origin), Some(clock)) => {
            if clock < origin {
                return Err(HostError::InvalidCheckpoint("clock"));
            }
            if saved.tick_hz > 0 {
                let span = saved
                    .tick
                    .checked_mul(1_000_000)
                    .ok_or(HostError::InvalidCheckpoint("overflow"))?;
                let due = origin
                    .checked_add(span / u64::from(saved.tick_hz))
                    .ok_or(HostError::InvalidCheckpoint("overflow"))?;
                if saved.tick > 0 && clock < due {
                    return Err(HostError::InvalidCheckpoint("clock"));
                }
            }
        }
        _ => return Err(HostError::InvalidCheckpoint("clock")),
    }

    let mut pending_inputs = vec![0usize; players as usize];
    let mut next_seq = saved.processed.clone();
    let mut lifecycle = 0usize;
    for command in &saved.pending {
        if command.seat >= players {
            return Err(HostError::InvalidCheckpoint("pending seat"));
        }
        let seat = command.seat as usize;
        match command.kind {
            PendingKind::Input => {
                if command.seq == 0 {
                    return Err(HostError::InvalidCheckpoint("pending seq"));
                }
                let expected = next_seq[seat]
                    .checked_add(1)
                    .ok_or(HostError::InvalidCheckpoint("overflow"))?;
                if command.seq != expected || command.seq > saved.accepted[seat] {
                    return Err(HostError::InvalidCheckpoint("pending seq"));
                }
                let encoded = serde_json::to_vec(&command.payload)
                    .map_err(|_| HostError::InvalidCheckpoint("payload"))?;
                if encoded.len() > MAX_PAYLOAD_BYTES {
                    return Err(HostError::InvalidCheckpoint("payload"));
                }
                next_seq[seat] = command.seq;
                pending_inputs[seat] = pending_inputs[seat]
                    .checked_add(1)
                    .ok_or(HostError::InvalidCheckpoint("overflow"))?;
                if pending_inputs[seat] > MAX_PENDING_PER_SEAT {
                    return Err(HostError::InvalidCheckpoint("pending bound"));
                }
            }
            PendingKind::Presence { .. } | PendingKind::Leave => {
                if command.seq != 0 || !command.payload.is_null() {
                    return Err(HostError::InvalidCheckpoint("pending seq"));
                }
                lifecycle = lifecycle
                    .checked_add(1)
                    .ok_or(HostError::InvalidCheckpoint("overflow"))?;
                if lifecycle > MAX_PENDING_LIFECYCLE {
                    return Err(HostError::InvalidCheckpoint("lifecycle bound"));
                }
            }
        }
    }
    for seat in 0..players as usize {
        if saved.processed[seat] > saved.accepted[seat] {
            return Err(HostError::InvalidCheckpoint("cursor"));
        }
        if saved.accepted[seat] == u64::MAX {
            return Err(HostError::InvalidCheckpoint("overflow"));
        }
        let pending = saved.accepted[seat]
            .checked_sub(saved.processed[seat])
            .ok_or(HostError::InvalidCheckpoint("overflow"))?;
        if pending != pending_inputs[seat] as u64 || next_seq[seat] != saved.accepted[seat] {
            return Err(HostError::InvalidCheckpoint("pending seq"));
        }
    }
    Ok(pending_inputs)
}

fn players_from_config(config: &Value) -> Result<u32, HostError> {
    let players = config
        .get("players")
        .and_then(Value::as_u64)
        .ok_or(HostError::InvalidConfig("players"))?;
    if players == 0 || players > u64::from(MAX_PLAYERS) {
        return Err(HostError::InvalidConfig("players"));
    }
    Ok(players as u32)
}

fn tick_time_us(tick: u64, hz: u32) -> u64 {
    tick.saturating_mul(1_000_000) / u64::from(hz)
}

fn tick_dt_us(tick: u64, hz: u32) -> u32 {
    (tick_time_us(tick, hz) - tick_time_us(tick - 1, hz)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct Record {
        players: u32,
        events: Vec<Value>,
        dts: Vec<u32>,
        nows: Vec<u64>,
        online: Vec<bool>,
        finish_on: Option<String>,
        fail_advance: bool,
        fail_view: bool,
        deadline_ms: Option<u64>,
    }

    impl Game for Record {
        fn start(config: Value) -> Result<Self, String> {
            let players = config["players"].as_u64().ok_or("players")? as u32;
            Ok(Self {
                players,
                events: Vec::new(),
                dts: Vec::new(),
                nows: Vec::new(),
                online: vec![false; players as usize],
                finish_on: config
                    .get("finishOn")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                fail_advance: config["failAdvance"] == true,
                fail_view: config["failView"] == true,
                deadline_ms: config.get("deadlineMs").and_then(Value::as_u64),
            })
        }

        fn advance(
            &mut self,
            now_ms: u64,
            dt_us: u32,
            events: &[Value],
        ) -> Result<Option<Value>, String> {
            if self.fail_advance {
                return Err("advance failed".into());
            }
            self.dts.push(dt_us);
            self.nows.push(now_ms);
            for event in events {
                self.events.push(event.clone());
                if event["type"] == "presence" {
                    if let Some(seat) = event["seat"].as_u64() {
                        if let Some(slot) = self.online.get_mut(seat as usize) {
                            *slot = event["online"] == true;
                        }
                    }
                }
                if event["type"] == "timer" {
                    self.deadline_ms = None;
                }
                if self.finish_on.as_deref() == event["type"].as_str() {
                    return Ok(Some(json!({"ended": event["type"]})));
                }
            }
            if let Some(deadline) = self.deadline_ms {
                return Ok(Some(
                    json!({"$arena":{"realtime": dt_us > 0, "wakeAtMs": deadline, "checkpoint": true}}),
                ));
            }
            Ok(None)
        }

        fn view(&self, seat: u32) -> Result<Value, String> {
            if self.fail_view {
                return Err("view failed".into());
            }
            if seat >= self.players {
                return Err("seat".into());
            }
            Ok(json!({
                "seat": seat,
                "events": self.events,
                "dts": self.dts,
                "nows": self.nows,
                "online": self.online[seat as usize],
            }))
        }

        fn save(&self) -> Result<Vec<u8>, String> {
            serde_json::to_vec(self).map_err(|e| e.to_string())
        }

        fn restore(data: &[u8]) -> Result<Self, String> {
            serde_json::from_slice(data).map_err(|e| e.to_string())
        }
    }

    fn config() -> Value {
        json!({"players": 2, "release": "rel-1", "seed": 7})
    }

    #[test]
    fn new_reads_players_and_skips_presence() {
        let host = Host::<Record>::new(config(), 0).unwrap();
        assert_eq!(host.players(), 2);
        assert_eq!(host.tick(), 0);
        assert_eq!(host.cursor(0).unwrap(), 0);
        assert_eq!(host.release(), &json!("rel-1"));
        let view = host.view(0).unwrap();
        assert_eq!(view["events"], json!([]));
        assert_eq!(view["online"], json!(false));
        assert!(Host::<Record>::new(json!({"players": 0}), 0).is_err());
        assert!(Host::<Record>::new(config(), 241).is_err());
    }

    #[test]
    fn input_validates_duplicate_gap_and_bound() {
        let mut host = Host::<Record>::new(config(), 0).unwrap();
        host.input(0, 1, json!({"a": 1})).unwrap();
        assert_eq!(
            host.input(0, 1, json!({"a": 1})).unwrap_err(),
            HostError::Duplicate { seat: 0, seq: 1 }
        );
        assert_eq!(
            host.input(0, 3, json!({})).unwrap_err(),
            HostError::Gap {
                seat: 0,
                expected: 2
            }
        );
        assert_eq!(host.cursor(0).unwrap(), 0);
        host.input(0, 2, json!({"a": 2})).unwrap();
        assert_eq!(host.accepted(0).unwrap(), 2);
        assert!(matches!(
            host.input(2, 1, json!({})),
            Err(HostError::InvalidSeat)
        ));
        for seq in 3..=MAX_PENDING_PER_SEAT as u64 {
            host.input(0, seq, json!(seq)).unwrap();
        }
        assert_eq!(
            host.input(0, MAX_PENDING_PER_SEAT as u64 + 1, json!(0))
                .unwrap_err(),
            HostError::Full { seat: 0 }
        );
        let huge = json!("x".repeat(MAX_PAYLOAD_BYTES));
        let mut other = Host::<Record>::new(config(), 0).unwrap();
        assert_eq!(
            other.input(1, 1, huge).unwrap_err(),
            HostError::PayloadTooLarge
        );
    }

    #[test]
    fn turn_based_drains_in_order_with_zero_dt() {
        let mut host = Host::<Record>::new(config(), 0).unwrap();
        host.presence(1, true).unwrap();
        host.input(1, 1, json!("b")).unwrap();
        host.input(0, 1, json!("a")).unwrap();
        let idle = host.step(5_000).unwrap();
        assert!(idle.advanced);
        assert_eq!(idle.dt_us, 0);
        assert_eq!(idle.tick, 1);
        assert_eq!(idle.now_ms, 5);
        assert_eq!(idle.cursors, vec![1, 1]);
        assert_eq!(
            idle.views[0]["events"],
            json!([
                {"type":"presence","seat":1,"online":true},
                {"type":"input","seat":1,"seq":1,"payload":"b"},
                {"type":"input","seat":0,"seq":1,"payload":"a"}
            ])
        );
        let again = host.step(6_000).unwrap();
        assert!(!again.advanced);
        assert_eq!(again.tick, 1);
        assert!(again.views.is_empty());
        assert!(!again.checkpoint);
        assert_eq!(again.outcome, None);
    }

    #[test]
    fn realtime_uses_integral_dt_and_holds_input_until_tick() {
        let mut host = Host::<Record>::new(config(), 60).unwrap();
        host.input(0, 1, json!("go")).unwrap();
        let before = host.step(0).unwrap();
        assert!(!before.advanced);
        assert_eq!(before.tick, 0);
        assert_eq!(host.cursor(0).unwrap(), 0);
        let first = host.step(16_666).unwrap();
        assert!(first.advanced);
        assert_eq!(first.tick, 1);
        assert_eq!(first.dt_us, 16_666);
        assert_eq!(first.now_ms, 16);
        assert_eq!(first.cursors[0], 1);
        let second = host.step(33_333).unwrap();
        assert_eq!(second.tick, 2);
        assert_eq!(second.dt_us, 16_667);
        assert_eq!(second.views[0]["dts"], json!([16_666, 16_667]));
    }

    #[test]
    fn deadline_is_one_shot_and_turn_based_idle_waits() {
        let mut cfg = config();
        cfg["deadlineMs"] = json!(10);
        let mut host = Host::<Record>::new(cfg, 0).unwrap();
        let armed = host.step(1_000).unwrap();
        assert!(!armed.advanced);
        host.presence(0, true).unwrap();
        let scheduled = host.step(2_000).unwrap();
        assert_eq!(scheduled.deadline_ms, Some(10));
        assert!(scheduled.checkpoint);
        let fired = host.step(10_000).unwrap();
        assert!(fired.advanced);
        assert_eq!(
            fired.views[0]["events"].as_array().unwrap().last().unwrap()["type"],
            "timer"
        );
        let idle = host.step(11_000).unwrap();
        assert!(!idle.advanced);
    }

    #[test]
    fn save_restore_keeps_pending_clock_release_and_deadline() {
        let mut cfg = config();
        cfg["deadlineMs"] = json!(50);
        let mut host = Host::<Record>::new(cfg, 0).unwrap();
        host.presence(0, true).unwrap();
        host.step(1_000).unwrap();
        host.input(0, 1, json!("hold")).unwrap();
        host.input(1, 1, json!("wait")).unwrap();
        let saved_clock = host.clock_us();
        let bytes = host.save().unwrap();
        assert_eq!(
            Host::<Record>::restore(&bytes, &json!("other"))
                .err()
                .expect("release mismatch"),
            HostError::ReleaseMismatch
        );
        assert!(Host::<Record>::restore(&bytes[..bytes.len() / 2], &json!("rel-1")).is_err());
        let mut restored = Host::<Record>::restore(&bytes, &json!("rel-1")).unwrap();
        assert_eq!(restored.clock_us(), saved_clock);
        assert_eq!(restored.deadline_ms(), Some(50));
        assert_eq!(restored.accepted(0).unwrap(), 1);
        assert_eq!(restored.cursor(0).unwrap(), 0);
        assert_eq!(restored.step(500).unwrap_err(), HostError::ClockReversed);
        let stepped = restored.step(2_000).unwrap();
        assert_eq!(stepped.cursors, vec![1, 1]);
        assert_eq!(
            stepped.views[1]["events"],
            json!([
                {"type":"presence","seat":0,"online":true},
                {"type":"input","seat":0,"seq":1,"payload":"hold"},
                {"type":"input","seat":1,"seq":1,"payload":"wait"}
            ])
        );
    }

    #[test]
    fn poison_blocks_reuse_and_in_place_recovery() {
        let mut host = Host::<Record>::new(config(), 0).unwrap();
        host.input(0, 1, json!("ok")).unwrap();
        let good = host.save().unwrap();
        let mut boom_cfg = config();
        boom_cfg["failAdvance"] = json!(true);
        let mut boom = Host::<Record>::new(boom_cfg, 0).unwrap();
        boom.input(0, 1, json!("x")).unwrap();
        assert!(matches!(boom.step(0), Err(HostError::Game(_))));
        assert!(boom.poisoned());
        assert_eq!(
            boom.input(0, 2, json!("y")).unwrap_err(),
            HostError::Poisoned
        );
        assert_eq!(boom.step(1).unwrap_err(), HostError::Poisoned);
        assert_eq!(boom.save().unwrap_err(), HostError::Poisoned);
        assert_eq!(boom.view(0).unwrap_err(), HostError::Poisoned);
        let recovered = Host::<Record>::restore(&good, &json!("rel-1")).unwrap();
        assert!(!recovered.poisoned());
        assert_eq!(recovered.accepted(0).unwrap(), 1);
    }

    #[test]
    fn outcome_finishes_and_projects_every_seat() {
        let mut cfg = config();
        cfg["finishOn"] = json!("leave");
        let mut host = Host::<Record>::new(cfg, 0).unwrap();
        host.leave(1).unwrap();
        let step = host.step(0).unwrap();
        assert_eq!(step.outcome, Some(json!({"ended":"leave"})));
        assert_eq!(step.views.len(), 2);
        assert!(host.finished());
        assert_eq!(
            host.input(0, 1, json!({})).unwrap_err(),
            HostError::Finished
        );
        let later = host.step(1_000).unwrap();
        assert!(!later.advanced);
        assert_eq!(later.outcome, None);
    }

    fn tamper(bytes: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut value: Value = serde_json::from_slice(bytes).unwrap();
        edit(&mut value);
        serde_json::to_vec(&value).unwrap()
    }

    fn restore_err(bytes: &[u8], release: &Value) -> HostError {
        Host::<Record>::restore(bytes, release)
            .err()
            .expect("restore rejected")
    }

    #[test]
    fn idle_turn_returns_no_changes_and_skips_rules() {
        let mut cfg = config();
        cfg["failView"] = json!(true);
        let mut host = Host::<Record>::new(cfg, 0).unwrap();
        let idle = host.step(4_000).unwrap();
        assert!(!idle.advanced);
        assert_eq!(idle.tick, 0);
        assert_eq!(idle.now_ms, 4);
        assert_eq!(idle.dt_us, 0);
        assert!(idle.views.is_empty());
        assert!(!idle.checkpoint);
        assert_eq!(idle.outcome, None);
        assert_eq!(idle.cursors, vec![0, 0]);
        assert_eq!(host.clock_us(), Some(4_000));
        assert!(!host.poisoned());
    }

    #[test]
    fn restore_rejects_pending_seq_lifecycle_clock_overflow_payload_and_release() {
        let mut host = Host::<Record>::new(config(), 60).unwrap();
        host.step(0).unwrap();
        host.input(0, 1, json!("hold")).unwrap();
        host.presence(1, true).unwrap();
        let bytes = host.save().unwrap();
        Host::<Record>::restore(&bytes, &json!("rel-1")).unwrap();

        let bad_seq = tamper(&bytes, |value| {
            value["pending"][0]["seq"] = json!(9);
        });
        assert_eq!(
            restore_err(&bad_seq, &json!("rel-1")),
            HostError::InvalidCheckpoint("pending seq")
        );

        let missing_pending = tamper(&bytes, |value| {
            value["pending"] = json!([]);
        });
        assert_eq!(
            restore_err(&missing_pending, &json!("rel-1")),
            HostError::InvalidCheckpoint("pending seq")
        );

        let lifecycle = tamper(&bytes, |value| {
            let events: Vec<Value> = (0..=MAX_PENDING_LIFECYCLE)
                .map(|_| json!({"kind":"leave","seat":0,"seq":0,"payload":null}))
                .collect();
            value["pending"] = json!(events);
            value["accepted"] = json!([0, 0]);
            value["processed"] = json!([0, 0]);
        });
        assert_eq!(
            restore_err(&lifecycle, &json!("rel-1")),
            HostError::InvalidCheckpoint("lifecycle bound")
        );

        let clock_pair = tamper(&bytes, |value| {
            value["clockUs"] = Value::Null;
        });
        assert_eq!(
            restore_err(&clock_pair, &json!("rel-1")),
            HostError::InvalidCheckpoint("clock")
        );

        let clock_back = tamper(&bytes, |value| {
            value["clockUs"] = json!(0);
            value["originUs"] = json!(1);
        });
        assert_eq!(
            restore_err(&clock_back, &json!("rel-1")),
            HostError::InvalidCheckpoint("clock")
        );

        let overflow = tamper(&bytes, |value| {
            value["accepted"][0] = json!(u64::MAX);
        });
        assert_eq!(
            restore_err(&overflow, &json!("rel-1")),
            HostError::InvalidCheckpoint("overflow")
        );

        let payload = tamper(&bytes, |value| {
            value["pending"][0]["payload"] = json!("x".repeat(MAX_PAYLOAD_BYTES));
        });
        assert_eq!(
            restore_err(&payload, &json!("rel-1")),
            HostError::InvalidCheckpoint("payload")
        );

        let release = tamper(&bytes, |value| {
            value["config"]["release"] = json!("rel-2");
        });
        assert_eq!(
            restore_err(&release, &json!("rel-1")),
            HostError::InvalidCheckpoint("release")
        );
        assert_eq!(
            restore_err(&bytes, &json!("other")),
            HostError::ReleaseMismatch
        );
    }
}
