//! Event-driven room play for the SDK's ordered Protobuf input profile.
//!
//! Consumers supply addresses, admission credentials and LAN identity. Use
//! [`channel`] to deliver local commands, then run the driver on a worker
//! thread. Events contain room state, ordered input, and speculative driving
//! hints, so the same driver can serve a headless simulation or a native game.
mod arena;
mod cascade;
mod lan;
mod peer;
mod quality;

pub use arena::{parse_arena_admission, ArenaRoom};
pub use cascade::{CascadeRoom, CascadeWan};
pub use lan::LanRoom;
pub use peer::{PeerPath, PeerRoom};

use crate::{
    room_policy::PredictionHorizon,
    room_sequencer::{Controls, InputCall, MatchSequencer, StateStep},
    rooms::{RoomError, RoomEvent, RoomSession},
};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
        Arc,
    },
    time::Instant,
};

/// Local room command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Loaded,
    Input([i32; 4]),
    Played(u64),
}

/// Ordered room output. Apply frames to the simulation on its own thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Admitted {
        seat: u8,
        count: u8,
        horizon: PredictionHorizon,
    },
    Route {
        direct: bool,
    },
    Frame {
        step: StateStep,
        horizon: PredictionHorizon,
    },
    Departed {
        seat: u8,
        tick: u64,
    },
    /// Speculative driving hint for the next authority tick. Never applied as
    /// a reliable command and never carries a hand action.
    Preview {
        seat: u8,
        tick: u64,
        seq: u64,
        axes: [i32; 4],
    },
}

enum Message {
    Local(Action),
    Network { event: RoomEvent, received: Instant },
    MeshWake,
    Stop,
}

impl Message {
    fn network(event: RoomEvent) -> Self {
        Self::Network {
            event,
            received: Instant::now(),
        }
    }
}

/// Sending endpoint for local actions. Stop also wakes an idle driver.
#[derive(Clone)]
pub struct Control {
    tx: SyncSender<Message>,
    stopped: Arc<AtomicBool>,
}

impl Control {
    pub fn send(&self, action: Action) -> Result<(), RoomError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(RoomError::Closed);
        }
        self.tx
            .try_send(Message::Local(action))
            .map_err(|error| match error {
                TrySendError::Full(_) => RoomError::QueueFull,
                TrySendError::Disconnected(_) => RoomError::Closed,
            })
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let _ = self.tx.try_send(Message::Stop);
    }
}

/// Receives room actions and transport events in a single blocking wait.
pub struct Driver {
    tx: SyncSender<Message>,
    rx: Receiver<Message>,
    stopped: Arc<AtomicBool>,
}

/// A bounded room command queue. Stop the control before dropping an active driver.
pub fn channel() -> (Control, Driver) {
    let (tx, rx) = mpsc::sync_channel(256);
    let stopped = Arc::new(AtomicBool::new(false));
    let control = Control {
        tx: tx.clone(),
        stopped: stopped.clone(),
    };
    (control, Driver { tx, rx, stopped })
}

impl Driver {
    fn wait(&self, at: Option<Instant>) -> Result<Message, RecvTimeoutError> {
        if self.stopped.load(Ordering::Acquire) {
            return Ok(Message::Stop);
        }
        let next = match at {
            Some(at) if at <= Instant::now() => Err(RecvTimeoutError::Timeout),
            Some(at) => self
                .rx
                .recv_timeout(at.saturating_duration_since(Instant::now())),
            None => self.rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        if self.stopped.load(Ordering::Acquire) {
            return Ok(Message::Stop);
        }
        next
    }

    fn forward(&self, session: &RoomSession) -> Result<(), RoomError> {
        let events = session.subscribe();
        let tx = self.tx.clone();
        std::thread::Builder::new()
            .name("room-play-events".into())
            .spawn(move || {
                while let Some(event) = events.wait() {
                    if tx.send(Message::network(event)).is_err() {
                        return;
                    }
                }
                let _ = tx.send(Message::network(RoomEvent::Closed));
            })
            .map_err(|error| RoomError::Transport(error.to_string()))?;
        Ok(())
    }
}

fn controls(axes: &[i32]) -> Value {
    json!({"steer":axes[0],"gas":axes[1],"brake":axes[2],"hand":axes[3]})
}

/// JavaScript `Number.MAX_SAFE_INTEGER`, matching preview `seq` on the wire.
const MAX_PREVIEW_SEQ: u64 = 9_007_199_254_740_991;
const PREVIEW_SEATS: usize = 8;

fn canonical_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || (text.len() > 1 && text.as_bytes()[0] == b'0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn canonical_i32(text: &str) -> Option<i32> {
    if text == "0" {
        return Some(0);
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || digits.as_bytes()[0] == b'0'
        || text.starts_with('+')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn driving_axes(steer: i32, gas: i32, brake: i32) -> Option<[i32; 4]> {
    if !(-1000..=1000).contains(&steer) || !(-1000..=1000).contains(&gas) || !(0..=1000).contains(&brake)
    {
        return None;
    }
    Some([steer, gas, brake, 0])
}

fn same_driving(prev: [i32; 4], next: [i32; 4]) -> bool {
    prev[0] == next[0] && prev[1] == next[1] && prev[2] == next[2]
}

/// Encode `preview:<seq>:<steer>:<gas>:<brake>` with canonical decimals.
pub(super) fn preview_signal(seq: u64, axes: [i32; 4]) -> Option<String> {
    if seq == 0 || seq > MAX_PREVIEW_SEQ {
        return None;
    }
    let axes = driving_axes(axes[0], axes[1], axes[2])?;
    Some(format!(
        "preview:{seq}:{}:{}:{}",
        axes[0], axes[1], axes[2]
    ))
}

/// Parse a canonical preview signal. Hand is always reported as 0.
pub(super) fn parse_preview(signal: &str) -> Option<(u64, [i32; 4])> {
    let mut parts = signal.split(':');
    if parts.next() != Some("preview") {
        return None;
    }
    let seq = canonical_u64(parts.next()?)?;
    let steer = canonical_i32(parts.next()?)?;
    let gas = canonical_i32(parts.next()?)?;
    let brake = canonical_i32(parts.next()?)?;
    if parts.next().is_some() || seq == 0 || seq > MAX_PREVIEW_SEQ {
        return None;
    }
    Some((seq, driving_axes(steer, gas, brake)?))
}

pub(super) fn preview_axes_from_payload(payload: &Value) -> Option<[i32; 4]> {
    let steer = i32::try_from(payload.get("steer")?.as_i64()?).ok()?;
    let gas = i32::try_from(payload.get("gas")?.as_i64()?).ok()?;
    let brake = i32::try_from(payload.get("brake")?.as_i64()?).ok()?;
    driving_axes(steer, gas, brake)
}

/// Per-seat speculative hint window. Bounded to eight seats.
#[derive(Clone, Debug)]
pub(super) struct PreviewBook {
    count: u8,
    generation: u64,
    seq: [u64; PREVIEW_SEATS],
    drive: [[i32; 4]; PREVIEW_SEATS],
    seen: [bool; PREVIEW_SEATS],
}

impl Default for PreviewBook {
    fn default() -> Self {
        Self {
            count: 0,
            generation: 1,
            seq: [0; PREVIEW_SEATS],
            drive: [[0; 4]; PREVIEW_SEATS],
            seen: [false; PREVIEW_SEATS],
        }
    }
}

impl PreviewBook {
    pub(super) fn reset(&mut self, count: u8, generation: u64) {
        *self = Self {
            count,
            generation,
            ..Self::default()
        };
        self.generation = generation;
        self.count = count;
    }

    fn slot(count: u8, seat: u8) -> Option<usize> {
        (seat < count && usize::from(seat) < PREVIEW_SEATS).then_some(usize::from(seat))
    }

    /// Accept a hint for `seat` at authority `now_tick`. Drops own, stale,
    /// duplicate, unchanged, out-of-range, and old-generation samples.
    pub(super) fn accept(
        &mut self,
        local: u8,
        seat: u8,
        tick: u64,
        seq: u64,
        axes: [i32; 4],
        now_tick: u64,
        generation: u64,
    ) -> Option<Event> {
        if generation != self.generation || seat == local {
            return None;
        }
        let index = Self::slot(self.count, seat)?;
        if seq == 0 || seq > MAX_PREVIEW_SEQ || seq <= self.seq[index] {
            return None;
        }
        if tick != now_tick.saturating_add(1) {
            return None;
        }
        let axes = driving_axes(axes[0], axes[1], axes[2])?;
        let previous = if self.seen[index] {
            self.drive[index]
        } else {
            [0, 0, 0, 0]
        };
        self.seq[index] = seq;
        self.seen[index] = true;
        self.drive[index] = axes;
        if same_driving(previous, axes) {
            return None;
        }
        Some(Event::Preview {
            seat,
            tick,
            seq,
            axes,
        })
    }
}

/// Last driving axes already hinted for each seat. Bounded to eight seats.
/// Forwards at most one changed sample per source per authority tick.
#[derive(Clone, Debug)]
pub(super) struct PreviewOut {
    generation: u64,
    drive: [Option<[i32; 4]>; PREVIEW_SEATS],
    forwarded: [Option<u64>; PREVIEW_SEATS],
}

impl Default for PreviewOut {
    fn default() -> Self {
        Self {
            generation: 1,
            drive: [None; PREVIEW_SEATS],
            forwarded: [None; PREVIEW_SEATS],
        }
    }
}

impl PreviewOut {
    pub(super) fn reset(&mut self, generation: u64) {
        *self = Self {
            generation,
            ..Self::default()
        };
        self.generation = generation;
    }

    /// Forward the first changed driving sample for `seat` on this authority
    /// tick. Unchanged axes and later same-tick changes are dropped so hint
    /// traffic cannot crowd reliable commands. Dropped samples do not update
    /// the last forwarded axes, so a later tick can still publish the newest.
    pub(super) fn take_changed(
        &mut self,
        seat: u8,
        axes: [i32; 4],
        now_tick: u64,
        generation: u64,
    ) -> Option<[i32; 4]> {
        if generation != self.generation {
            return None;
        }
        let index = usize::from(seat);
        if index >= PREVIEW_SEATS {
            return None;
        }
        let axes = driving_axes(axes[0], axes[1], axes[2])?;
        if self.forwarded[index] == Some(now_tick) {
            return None;
        }
        if self.drive[index].is_some_and(|prev| same_driving(prev, axes)) {
            return None;
        }
        self.drive[index] = Some(axes);
        self.forwarded[index] = Some(now_tick);
        Some(axes)
    }
}

pub(super) fn preview_packet(match_id: &str, seat: u8, tick: u64, seq: u64, axes: [i32; 4]) -> Option<Value> {
    Some(json!({
        "type": "signal",
        "matchId": match_id,
        "seat": seat,
        "tick": tick,
        "signal": preview_signal(seq, axes)?,
    }))
}

fn input(seq: &mut MatchSequencer, seat: u8, n: u64, payload: &Value) -> Result<(), RoomError> {
    let controls = Controls {
        steer: serde_json::from_value(payload["steer"].clone()).map_err(|_| RoomError::Protocol)?,
        gas: serde_json::from_value(payload["gas"].clone()).map_err(|_| RoomError::Protocol)?,
        brake: serde_json::from_value(payload["brake"].clone()).map_err(|_| RoomError::Protocol)?,
        hand: serde_json::from_value(payload["hand"].clone()).map_err(|_| RoomError::Protocol)?,
    };
    seq.input(InputCall {
        generation: seq.generation(),
        seat,
        seq: n,
        controls,
    })
    .map_err(|_| RoomError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn preview_signal_round_trips_canonical_decimals() {
        let axes = [-1000, 1000, 5, 640];
        let signal = preview_signal(2, axes).unwrap();
        assert_eq!(signal, "preview:2:-1000:1000:5");
        assert_eq!(parse_preview(&signal), Some((2, [-1000, 1000, 5, 0])));
        assert_eq!(
            preview_packet("room", 1, 4, 2, axes).unwrap()["signal"],
            "preview:2:-1000:1000:5"
        );
    }

    #[test]
    fn preview_parser_drops_malformed_and_out_of_range_signals() {
        for signal in [
            "preview:01:10:20:0",
            "preview:2:+10:20:0",
            "preview:2:10:20:00",
            "preview:2:1001:0:0",
            "preview:2:0:0:1001",
            "preview:0:0:0:0",
            "preview:2:0:0:0:0",
            "preview:2:-0:0:0",
            "preview:2:10:20",
            "preview:nope",
        ] {
            assert_eq!(parse_preview(signal), None, "{signal}");
        }
        assert!(preview_signal(0, [0, 0, 0, 0]).is_none());
        assert!(preview_axes_from_payload(&json!({"steer":10,"gas":20,"brake":0,"hand":640}))
            .is_some_and(|axes| axes == [10, 20, 0, 0]));
    }

    #[test]
    fn preview_book_drops_own_stale_duplicate_and_old_generation() {
        let mut book = PreviewBook::default();
        book.reset(3, 1);
        assert_eq!(
            book.accept(0, 1, 1, 1, [10, 20, 0, 9], 0, 1),
            Some(Event::Preview {
                seat: 1,
                tick: 1,
                seq: 1,
                axes: [10, 20, 0, 0],
            })
        );
        assert_eq!(book.accept(0, 1, 1, 1, [11, 20, 0, 0], 0, 1), None);
        assert_eq!(book.accept(0, 1, 2, 2, [11, 20, 0, 0], 0, 1), None);
        assert_eq!(book.accept(0, 0, 1, 2, [11, 20, 0, 0], 0, 1), None);
        assert_eq!(book.accept(0, 1, 1, 2, [10, 20, 0, 0], 0, 1), None);
        assert_eq!(
            book.accept(0, 1, 1, 3, [12, 20, 0, 0], 0, 1),
            Some(Event::Preview {
                seat: 1,
                tick: 1,
                seq: 3,
                axes: [12, 20, 0, 0],
            })
        );
        book.reset(3, 2);
        assert_eq!(book.accept(0, 1, 1, 4, [13, 20, 0, 0], 0, 1), None);
        assert!(book.accept(0, 1, 1, 1, [13, 20, 0, 0], 0, 2).is_some());
    }

    #[test]
    fn preview_out_coalesces_unchanged_driving_axes() {
        let mut out = PreviewOut::default();
        assert_eq!(
            out.take_changed(2, [10, 20, 0, 7], 0, 1),
            Some([10, 20, 0, 0])
        );
        assert_eq!(out.take_changed(2, [10, 20, 0, 8], 1, 1), None);
        assert_eq!(out.take_changed(2, [0, 0, 0, 0], 1, 1), Some([0, 0, 0, 0]));
        out.reset(1);
        assert_eq!(out.take_changed(2, [0, 0, 0, 0], 1, 1), Some([0, 0, 0, 0]));
    }

    #[test]
    fn preview_out_forwards_at_most_one_sample_per_source_per_tick() {
        let mut out = PreviewOut::default();
        assert_eq!(out.take_changed(1, [10, 0, 0, 0], 4, 1), Some([10, 0, 0, 0]));
        assert_eq!(out.take_changed(1, [20, 0, 0, 0], 4, 1), None);
        assert_eq!(out.take_changed(1, [30, 0, 0, 0], 4, 1), None);
        assert_eq!(out.take_changed(2, [5, 0, 0, 0], 4, 1), Some([5, 0, 0, 0]));
        assert_eq!(out.take_changed(1, [30, 0, 0, 0], 5, 1), Some([30, 0, 0, 0]));
        assert_eq!(out.take_changed(1, [40, 0, 0, 0], 5, 2), None);
        out.reset(2);
        assert_eq!(out.take_changed(1, [40, 0, 0, 0], 5, 2), Some([40, 0, 0, 0]));
        assert_eq!(out.take_changed(1, [50, 0, 0, 0], 5, 1), None);
    }

    #[test]
    fn stop_wakes_idle_driver() {
        let (control, driver) = channel();
        let (done, waited) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            done.send(matches!(driver.wait(None), Ok(Message::Stop)))
                .unwrap();
        });
        assert!(waited.try_recv().is_err());
        control.stop();
        assert_eq!(waited.recv_timeout(Duration::from_secs(1)), Ok(true));
        worker.join().unwrap();
    }
}
