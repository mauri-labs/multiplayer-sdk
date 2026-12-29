use super::*;
use crate::{
    room_invitation::{validate_room_id, validate_seat_count, validate_ticket_id, RoomInvitation},
    room_play::quality::ConfirmationQuality,
    room_sequencer::{valid_axes, Checkpoint},
    rooms::{grid_schema, RoomPhase},
    wire::Codec,
};
use std::{collections::HashSet, time::Duration};

/// Maximum accepted Arena admission response size, in bytes.
const MAX_BODY: usize = 4096;

/// Arena room seat issued by the admission service. The caller owns the
/// admission request and delivery of opaque invitation tickets.
pub struct ArenaRoom {
    pub url: String,
    pub origin: String,
    pub invitation: RoomInvitation,
    pub creator: bool,
}

fn send(codec: &mut Codec, session: &RoomSession, value: Value) -> Result<(), RoomError> {
    session.send_reliable(codec.encode(&value).map_err(|_| RoomError::Protocol)?)
}

impl Driver {
    /// Run the Arena route for the ordered Protobuf input profile.
    /// Publish only state that has been confirmed by the Arena server.
    pub fn run_arena(
        self,
        room: ArenaRoom,
        mut emit: impl FnMut(Event) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let admission = room.invitation;
        admission.validate().map_err(|_| RoomError::InvalidConfig)?;
        let session = RoomSession::connect_relay(room.url, room.origin)?;
        self.forward(&session)?;
        let mut codec = Codec::default();
        let count = admission.count;
        let pair = count == 2;
        let mut schema = grid_schema();
        if pair {
            schema["View"] = json!({"a":[1,"Input"],"b":[2,"Input"]});
        }
        let start = Instant::now();
        let mut deadline = Some(start + Duration::from_secs(14));
        let mut local = None;
        let mut checked = false;
        let mut clock: Option<MatchSequencer> = None;
        let mut latest = None;
        let mut ack = 0u64;
        let mut sent = 0u64;
        let mut tick = 0u64;
        let mut generation = 1;
        let mut quality = ConfirmationQuality::default();
        let mut axes = vec![0; 4 * count as usize];
        loop {
            let wake = clock
                .as_ref()
                .and_then(|c| c.next_tick_deadline())
                .map(|n| start + Duration::from_nanos(n as u64))
                .or(deadline);
            let next = self.wait(wake);
            let now = start.elapsed().as_nanos();
            match next {
                Err(RecvTimeoutError::Timeout) => {
                    for step in clock
                        .as_mut()
                        .ok_or(RoomError::Protocol)?
                        .on_deadline(now)
                        .map_err(|_| RoomError::Protocol)?
                    {
                        send(
                            &mut codec,
                            &session,
                            json!({"type":"state","seq":generation,"tick":step.tick,"view":{"a":controls(&step.axes),"b":controls(&step.axes[4..])}}),
                        )?;
                    }
                }
                Err(_) | Ok(Message::Stop) => return Ok(()),
                Ok(Message::MeshWake) => {}
                Ok(Message::Local(Action::Loaded)) => send(
                    &mut codec,
                    &session,
                    json!({"type":"signal","signal":"ready"}),
                )?,
                Ok(Message::Local(Action::Input(a))) => latest = Some(a),
                Ok(Message::Local(Action::Played(t))) => {
                    if !pair && t / 30 > ack / 30 {
                        ack = t / 30 * 30;
                        send(
                            &mut codec,
                            &session,
                            json!({"type":"signal","signal":"ack","tick":ack}),
                        )?
                    }
                }
                Ok(Message::Network { event, received }) => match event {
                    RoomEvent::Phase(RoomPhase::Admitted) => send(
                        &mut codec,
                        &session,
                        json!({"type":"auth","protocol":1,"ticket":admission.ticket}),
                    )?,
                    RoomEvent::Closed => return Err(RoomError::Closed),
                    RoomEvent::Failed(error) => return Err(error),
                    RoomEvent::Frame { bytes, .. } => {
                        let f = codec.decode(&bytes).map_err(|_| RoomError::Protocol)?;
                        let seat = || {
                            f["seat"]
                                .as_u64()
                                .filter(|n| *n < count as u64)
                                .map(|n| n as u8)
                                .ok_or(RoomError::Protocol)
                        };
                        let signal = f["signal"].as_str().unwrap_or("");
                        match f["type"].as_str().ok_or(RoomError::Protocol)? {
                            "schema"
                                if !checked
                                    && f["matchId"] == admission.room
                                    && f["release"] == admission.content_release
                                    && f["wireSchema"] == schema =>
                            {
                                checked = true
                            }
                            "signal"
                                if checked
                                    && local.is_none()
                                    && (if pair {
                                        signal == "seat"
                                    } else {
                                        signal.starts_with("seat:")
                                            && f["tick"] == count
                                            && f["seq"] == 0
                                    }) =>
                            {
                                let me = seat()?;
                                if (me == 0) != room.creator {
                                    return Err(RoomError::Protocol);
                                }
                                local = Some(me);
                                deadline = None;
                                emit(Event::Admitted {
                                    seat: me,
                                    count,
                                    horizon: quality.horizon(),
                                })?;
                            }
                            _ if local.is_none() => return Err(RoomError::Protocol),
                            "signal" if pair && signal == "host" && f["tick"] == tick => {
                                let next_generation =
                                    f["seq"].as_u64().ok_or(RoomError::Protocol)?;
                                if next_generation != generation {
                                    quality = ConfirmationQuality::default();
                                }
                                generation = next_generation;
                                let owner = seat()?;
                                if let Some(c) = clock.as_mut() {
                                    c.elect(
                                        owner,
                                        generation,
                                        &Checkpoint {
                                            owner,
                                            generation,
                                            tick,
                                            axes: axes.clone(),
                                        },
                                        now,
                                    )
                                    .map_err(|_| RoomError::Protocol)?;
                                } else {
                                    let mut c = MatchSequencer::with_local(
                                        2,
                                        generation,
                                        local.ok_or(RoomError::Protocol)?,
                                        owner,
                                    )
                                    .map_err(|_| RoomError::Protocol)?;
                                    for i in 0..2 {
                                        c.ready(i, generation, now)
                                            .map_err(|_| RoomError::Protocol)?;
                                    }
                                    clock = Some(c);
                                }
                            }
                            "input" if pair => {
                                let c = clock.as_mut().ok_or(RoomError::Protocol)?;
                                if c.is_owner() {
                                    let s = seat()?;
                                    input(
                                        c,
                                        s,
                                        c.input_seq(s).map_err(|_| RoomError::Protocol)? + 1,
                                        &f["payload"],
                                    )?;
                                }
                            }
                            "signal" if pair && signal == "departed" && f["tick"] == tick => {
                                emit(Event::Departed {
                                    seat: seat()?,
                                    tick,
                                })?;
                            }
                            "signal" if signal == "relay" => {}
                            kind if kind == "state"
                                || (pair && kind == "signal" && signal == "same" && tick > 0) =>
                            {
                                tick += 1;
                                if f["tick"] != tick
                                    || f["seq"] != if pair { generation } else { tick }
                                {
                                    return Err(RoomError::Protocol);
                                }
                                if !pair {
                                    axes = serde_json::from_value(f["view"]["axes"].clone())
                                        .map_err(|_| RoomError::Protocol)?;
                                } else if kind == "state" {
                                    axes.clear();
                                    for key in ["a", "b"] {
                                        for k in ["steer", "gas", "brake", "hand"] {
                                            axes.push(
                                                serde_json::from_value(f["view"][key][k].clone())
                                                    .map_err(|_| RoomError::Protocol)?,
                                            );
                                        }
                                    }
                                }
                                if !valid_axes(&axes, count) {
                                    return Err(RoomError::Protocol);
                                }
                                emit(Event::Frame {
                                    step: StateStep {
                                        tick,
                                        seq: tick,
                                        generation,
                                        axes: axes.clone(),
                                    },
                                    horizon: quality.arrived(received),
                                })?;
                            }
                            _ => return Err(RoomError::Protocol),
                        }
                    }
                    _ => {}
                },
            }
            if clock.is_some() || tick > 0 {
                if let Some(a) = latest.take() {
                    sent += 1;
                    send(
                        &mut codec,
                        &session,
                        json!({"type":"input","seq":sent,"payload":controls(&a)}),
                    )?;
                }
            }
        }
    }
}

/// Parse an Arena admission body into a room id and tickets, creator first.
pub fn parse_arena_admission(data: &[u8], count: u8) -> Result<(String, Vec<String>), RoomError> {
    if data.len() > MAX_BODY || validate_seat_count(count).is_err() {
        return Err(RoomError::Protocol);
    }
    let value: Value = serde_json::from_slice(data).map_err(|_| RoomError::Protocol)?;
    let object = value.as_object().ok_or(RoomError::Protocol)?;
    let room = object
        .get("room")
        .and_then(Value::as_str)
        .ok_or(RoomError::Protocol)?;
    validate_room_id(room).map_err(|_| RoomError::Protocol)?;
    let ticket = |value: Option<&Value>| -> Result<String, RoomError> {
        let value = value.and_then(Value::as_str).ok_or(RoomError::Protocol)?;
        validate_ticket_id(value).map_err(|_| RoomError::Protocol)?;
        Ok(value.to_owned())
    };
    let tickets = if count == 2 {
        vec![ticket(object.get("ticket"))?, ticket(object.get("invite"))?]
    } else {
        let items = object
            .get("tickets")
            .and_then(Value::as_array)
            .ok_or(RoomError::Protocol)?;
        if items.len() != usize::from(count) {
            return Err(RoomError::Protocol);
        }
        items
            .iter()
            .map(|item| ticket(Some(item)))
            .collect::<Result<Vec<_>, _>>()?
    };
    if tickets.iter().collect::<HashSet<_>>().len() != tickets.len() {
        return Err(RoomError::Protocol);
    }
    Ok((room.to_owned(), tickets))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: &str = "abcdef01-1111-4111-8111-111111111111";
    const T0: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const T1: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const NIL: &str = "00000000-0000-0000-0000-000000000000";

    fn pair_body() -> Vec<u8> {
        format!(r#"{{"room":"{ROOM}","ticket":"{T0}","invite":"{T1}","extra":true}}"#).into_bytes()
    }

    fn ticket(n: u8) -> String {
        format!("{n:08x}-dddd-4ddd-8ddd-{n:012x}")
    }

    fn group_body(count: u8) -> Vec<u8> {
        let list = (0..count)
            .map(|n| format!("\"{}\"", ticket(n)))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"room":"{ROOM}","tickets":[{list}],"note":"ok"}}"#).into_bytes()
    }

    #[test]
    fn accepts_pair_and_group_bodies_with_extra_fields() {
        let (room, tickets) = parse_arena_admission(&pair_body(), 2).unwrap();
        assert_eq!(room, ROOM);
        assert_eq!(tickets, vec![T0.to_string(), T1.to_string()]);

        let (room, tickets) = parse_arena_admission(&group_body(3), 3).unwrap();
        assert_eq!(room, ROOM);
        assert_eq!(tickets, vec![ticket(0), ticket(1), ticket(2)]);

        let (_, tickets) = parse_arena_admission(&group_body(8), 8).unwrap();
        assert_eq!(tickets.len(), 8);
        assert_eq!(tickets[0], ticket(0));
        assert_eq!(tickets[7], ticket(7));
    }

    #[test]
    fn rejects_bad_count_shape_and_size() {
        assert!(parse_arena_admission(&pair_body(), 1).is_err());
        assert!(parse_arena_admission(&pair_body(), 3).is_err());
        assert!(parse_arena_admission(&group_body(3), 2).is_err());
        assert!(parse_arena_admission(&group_body(3), 4).is_err());
        assert!(
            parse_arena_admission(br#"{"room":"abcdef01-1111-4111-8111-111111111111"}"#, 2)
                .is_err()
        );
        assert!(parse_arena_admission(b"not-json", 2).is_err());
        assert!(parse_arena_admission(&[b'{'; 4097], 2).is_err());
        let mut padded = pair_body();
        padded.resize(4096, b' ');
        assert!(parse_arena_admission(&padded, 2).is_ok());
    }

    #[test]
    fn rejects_noncanonical_nil_and_duplicate_uuids() {
        let upper = format!(
            r#"{{"room":"{}","ticket":"{T0}","invite":"{T1}"}}"#,
            ROOM.to_uppercase()
        );
        assert!(parse_arena_admission(upper.as_bytes(), 2).is_err());
        let compact = format!(
            r#"{{"room":"{}","ticket":"{T0}","invite":"{T1}"}}"#,
            ROOM.replace('-', "")
        );
        assert!(parse_arena_admission(compact.as_bytes(), 2).is_err());
        let nil_room = format!(r#"{{"room":"{NIL}","ticket":"{T0}","invite":"{T1}"}}"#);
        assert!(parse_arena_admission(nil_room.as_bytes(), 2).is_err());
        let duplicate = format!(r#"{{"room":"{ROOM}","ticket":"{T0}","invite":"{T0}"}}"#);
        assert!(parse_arena_admission(duplicate.as_bytes(), 2).is_err());
        let dup_group = format!(r#"{{"room":"{ROOM}","tickets":["{T0}","{T1}","{T0}"]}}"#);
        assert!(parse_arena_admission(dup_group.as_bytes(), 3).is_err());
    }
}
