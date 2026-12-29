//! Event-driven room play for the SDK's ordered Protobuf input profile.
//!
//! Consumers supply addresses, admission credentials and LAN identity. Use
//! [`channel`] to deliver local commands, then run the driver on a worker
//! thread. Events contain only room state and ordered input, so the same
//! driver can serve a headless simulation or a native game.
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
