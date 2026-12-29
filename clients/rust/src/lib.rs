//! Arena protocol 1 for native and Web transports. One session belongs to one seat.
//! Immutable modern sequenced input and nested state. The host owns the socket,
//! ticket renewal and reconnect policy.
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Offer these WebSocket subprotocols in preference order (`auto`).
/// Always negotiate an explicit Arena subprotocol; never open an unnegotiated socket.
#[cfg(feature = "arena-protobuf")]
pub const PROTOCOLS: &[&str] = &[arena_wire::PROTOBUF, arena_wire::JSON];
#[cfg(not(feature = "arena-protobuf"))]
pub const PROTOCOLS: &[&str] = &["arena.json.v1"];

/// First-party strict Protobuf: offer only `arena.protobuf.v1` with no JSON downgrade.
#[cfg(feature = "arena-protobuf")]
pub const PROTOBUF_PROTOCOLS: &[&str] = &[arena_wire::PROTOBUF];

/// Encode outgoing session values and decode incoming binary frames only
/// when the socket selected PROTOBUF. Keep one fresh Codec per connection.
#[cfg(feature = "arena-protobuf")]
pub use arena_wire as wire;

#[cfg(all(test, feature = "arena-protobuf"))]
#[test]
fn arena_binary_auth_and_state() {
    let mut seat = Session::new("table");
    let auth = seat.open("example").unwrap();
    assert_eq!(PROTOCOLS[0], wire::PROTOBUF);
    assert_eq!(PROTOBUF_PROTOCOLS, &[wire::PROTOBUF]);
    assert_eq!(auth["protocol"], 1);
    let mut client = wire::Codec::default();
    let mut server = wire::Codec::default();
    assert_eq!(server.decode(&client.encode(&auth).unwrap()).unwrap(), auth);
    let schema = json!({"type":"schema","matchId":"table","wireSchema":{
        "Input":{"choice":[1,"uint32"]},
        "View":{"x":[1,"sint32"]},
        "Round":{"phase":[1,"string"]},
        "Result":{"winner":[1,"uint32"]}
    }});
    let hello = client.decode(&server.encode(&schema).unwrap()).unwrap();
    assert_eq!(hello["type"], "schema");
    assert!(client.ready());
    for tick in 1..=2 {
        let frame = json!({"type":"state","matchId":"table","tick":tick,"ack":0,
                           "view":{"x":-tick,"phase":"live"}});
        let bytes = server.encode(&frame).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"table"));
        let decoded = client.decode(&bytes).unwrap();
        assert_eq!(seat.receive(&decoded).unwrap().view.unwrap(), frame["view"]);
    }
    let command = seat.input(json!({"choice":4})).unwrap();
    assert_eq!(
        server.decode(&client.encode(&command).unwrap()).unwrap(),
        command
    );
    assert!(!wire::Codec::default().ready());
}

const MAX_SEQ: u64 = 9_007_199_254_740_991;

#[derive(Default, Debug, PartialEq)]
pub struct Update {
    /// Seat-specific projection. Apply it in HostedScene::step_fixed.
    pub view: Option<Value>,
    pub result: Option<Value>,
    /// Send in order before accepting new local input.
    pub resend: Vec<Value>,
}
pub struct Session {
    id: String,
    next: u64,
    pending: BTreeMap<u64, Value>,
    ready: bool,
    finished: bool,
    tick: Option<u64>,
}
impl Session {
    pub fn new(match_id: impl Into<String>) -> Self {
        Self {
            id: match_id.into(),
            next: 1,
            pending: BTreeMap::new(),
            ready: false,
            finished: false,
            tick: None,
        }
    }
    /// Start each new connection after detaching the old socket callbacks.
    pub fn open(&mut self, ticket: &str) -> Result<Value, &'static str> {
        if self.finished || ticket.is_empty() {
            return Err("inactive seat");
        }
        self.ready = false;
        Ok(json!({"type":"auth","ticket":ticket,"protocol":1}))
    }
    pub fn input(&mut self, payload: Value) -> Result<Value, &'static str> {
        if !self.ready || self.finished {
            return Err("wait for synchronization");
        }
        if self.pending.len() >= 32 || self.next > MAX_SEQ {
            return Err("input window full");
        }
        let seq = self.next;
        self.next += 1;
        let frame = json!({"type":"input","seq":seq,"payload":payload});
        self.pending.insert(seq, frame.clone());
        Ok(frame)
    }
    pub fn receive(&mut self, frame: &Value) -> Result<Update, &'static str> {
        let mut update = Update::default();
        if frame["type"] == "error" {
            return Err("Arena rejected frame");
        }
        if frame["matchId"] != self.id {
            return Err("wrong match");
        }
        if self.finished {
            return Ok(update);
        }
        match frame["type"].as_str() {
            Some("finished") => {
                self.finished = true;
                self.pending.clear();
                update.result = Some(
                    frame
                        .get("result")
                        .filter(|x| !x.is_null())
                        .unwrap_or(frame)
                        .clone(),
                );
                return Ok(update);
            }
            Some("state") | Some("ack") => {}
            _ => return Err("unknown frame"),
        }
        let applied = frame
            .get("processedAck")
            .and_then(Value::as_u64)
            .or_else(|| frame.get("ack").and_then(Value::as_u64))
            .filter(|n| *n <= MAX_SEQ)
            .ok_or("invalid ack")?;
        let saved = match frame.get("ack") {
            None | Some(Value::Null) => applied,
            Some(v) => {
                let n = v.as_u64().filter(|n| *n <= MAX_SEQ).ok_or("invalid ack")?;
                if n > applied {
                    return Err("invalid ack");
                }
                n
            }
        };
        if frame["type"] == "state" {
            let tick = frame["tick"].as_u64().ok_or("invalid tick")?;
            if self.tick.is_none_or(|previous| tick >= previous) {
                update.view = Some(frame.get("view").ok_or("missing view")?.clone());
                self.tick = Some(tick);
            }
        }
        self.next = self.next.max(applied + 1);
        self.pending.retain(|seq, _| *seq > saved);
        if !self.ready {
            self.ready = true;
            update
                .resend
                .extend(self.pending.range(applied + 1..).map(|(_, v)| v.clone()));
        }
        Ok(update)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconnect_replays_only_uncommitted_commands() {
        let mut s = Session::new("a");
        assert!(s.input(json!(0)).is_err());
        assert_eq!(s.open("first").unwrap()["protocol"], 1);
        let mut state = json!({"type":"state","matchId":"a","tick":4,"ack":7,"view":{"x":2}});
        assert_eq!(s.receive(&state).unwrap().view.unwrap()["x"], 2);
        assert_eq!(s.input(json!(1)).unwrap()["seq"], 8);
        let second = s.input(json!(2)).unwrap();
        s.open("renewed").unwrap();
        state["ack"] = json!(8);
        assert_eq!(s.receive(&state).unwrap().resend, vec![second]);
        state["tick"] = json!(2);
        assert_eq!(s.receive(&state).unwrap(), Update::default());
        assert!(s
            .receive(&json!({"type":"finished","matchId":"b"}))
            .is_err());
        let end = json!({"type":"finished","matchId":"a","result":{"winner":1}});
        assert_eq!(s.receive(&end).unwrap().result.unwrap()["winner"], 1);
        assert_eq!(s.receive(&end).unwrap(), Update::default());
        assert!(s.input(json!(0)).is_err());
    }

    #[test]
    fn processed_ack_drives_flow_control_while_ack_retains_durable() {
        let mut s = Session::new("a");
        s.open("t").unwrap();
        let state = json!({
            "type":"state","matchId":"a","tick":1,
            "processedAck":7,"ack":5,"view":{"x":1}
        });
        assert!(s.receive(&state).unwrap().resend.is_empty());
        assert_eq!(s.input(json!(1)).unwrap()["seq"], 8);
        let retained = s.input(json!(2)).unwrap();
        s.open("renew").unwrap();
        let again = json!({
            "type":"state","matchId":"a","tick":2,
            "processedAck":8,"ack":5,"view":{"x":2}
        });
        assert_eq!(s.receive(&again).unwrap().resend, vec![retained]);
    }
}

/// Pure 2–8 seat match sequencer. Native and wasm; no transport feature.
pub mod room_sequencer;

/// Feature-independent room routing policy. Native and web; no transport feature.
pub mod room_policy;
/// Core policy, negotiation, route/owner/trust, and prediction-horizon types.
pub use room_policy::{
    bounded_prediction_horizon, CandidateKind, OwnerState, PolicyDecision, PolicyError,
    PolicyEvent, PredictionHorizon, RoomPolicy, RoomPolicyEngine, RouteCandidate, RouteState,
    SignalingPermission, TrustState, WaitReason, MAX_FUTURE_TARGET_TICKS, MAX_HORIZON_TICKS,
    MIN_HORIZON_TICKS,
};

/// Feature-independent neutral invitation fields. Native and web; no transport feature.
pub mod room_invitation;
/// Validated invitation payload and fail-closed invitation errors.
pub use room_invitation::{InvitationError, RoomInvitation};

#[cfg(feature = "native-rooms")]
mod room_clock;
#[cfg(feature = "native-rooms")]
mod room_transport;
#[cfg(feature = "native-rooms")]
mod room_lan;
#[cfg(feature = "native-rooms")]
mod room_lan_host;
#[cfg(feature = "native-rooms")]
mod room_mesh;
#[cfg(feature = "native-rooms")]
mod room_signal;
#[cfg(feature = "arena-protobuf")]
mod room_arena;

/// Event-driven native room runtime. One session API for Internet, LAN, mesh, and Arena.
#[cfg(any(feature = "native-rooms", feature = "arena-protobuf"))]
pub mod rooms;
#[cfg(any(feature = "native-rooms", feature = "arena-protobuf"))]
pub use rooms::{RoomCommand, RoomError, RoomEvent, RoomKind, RoomPhase, RoomSession};

#[cfg(all(feature = "native-rooms", feature = "arena-protobuf"))]
pub mod room_play;
