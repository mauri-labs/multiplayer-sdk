//! Arena protocol 2 for native and Web transports. One session belongs to one seat.
//! The host owns the socket, ticket renewal and reconnect policy.
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Offer these WebSocket subprotocols in preference order. A legacy socket
/// with no negotiated subprotocol uses JSON text.
#[cfg(feature = "arena-protobuf")]
pub const PROTOCOLS: &[&str] = &[arena_wire::PROTOBUF, arena_wire::JSON];
#[cfg(not(feature = "arena-protobuf"))]
pub const PROTOCOLS: &[&str] = &["arena.json.v1"];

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
        Ok(json!({"type":"auth","ticket":ticket,"protocol":2}))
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
        let ack = frame["ack"]
            .as_u64()
            .filter(|n| *n <= MAX_SEQ)
            .ok_or("invalid ack")?;
        if frame["type"] == "state" {
            let tick = frame["tick"].as_u64().ok_or("invalid tick")?;
            if self.tick.is_none_or(|previous| tick >= previous) {
                update.view = Some(frame.get("view").ok_or("missing view")?.clone());
                self.tick = Some(tick);
            }
        }
        self.next = self.next.max(ack + 1);
        self.pending.retain(|seq, _| *seq > ack);
        if !self.ready {
            self.ready = true;
            update.resend.extend(self.pending.values().cloned());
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
        assert_eq!(s.open("first").unwrap()["protocol"], 2);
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
}
