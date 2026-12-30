use super::*;
use crate::{
    room_play::{
        cascade::{PlayMesh, MESH_PREFIX},
        quality::ConfirmationQuality,
    },
    room_sequencer::{valid_count, Checkpoint},
    room_signal::{decode_arena_signal, encode_arena_signal},
    rooms::{grid_schema, make_report, LanConfig, RoomCommand, RoomConfig},
    wire::Codec,
};
use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

const ELECTION_TIMEOUT: Duration = Duration::from_secs(3);
/// Hold ICE/ready that races mesh start. Sized for a full 7×7 bootstrap burst.
const MESH_PENDING_CAP: usize =
    crate::room_transport::SIGNAL_QUEUE * crate::room_transport::MAX_SEATS as usize;

fn queue_overflow(error: &RoomError) -> bool {
    matches!(error, RoomError::QueueFull)
        || matches!(error, RoomError::Transport(reason) if reason == "queue full")
}

/// Transport used to bootstrap a peer room.
pub enum PeerPath {
    Cascade(CascadeRoom),
    Internet,
    Listen(LanRoom),
    Connect(LanConfig),
}

/// Standalone Protobuf room configuration. Admission identity and release
/// come from the caller; this config is consumed by the room driver.
pub struct PeerRoom {
    pub config: RoomConfig,
    pub creator: bool,
    pub path: PeerPath,
}

impl Driver {
    /// Run a standalone peer room through admission, ready, routing and owner
    /// changes. The supplied callback applies notifications in order.
    pub fn run_peer(
        self,
        room: PeerRoom,
        emit: impl FnMut(Event) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let PeerRoom {
            config: cfg,
            creator,
            path,
        } = room;
        if let PeerPath::Cascade(room) = path {
            if !room.matches(&cfg, creator) {
                return Err(RoomError::InvalidConfig);
            }
            return self.run_cascade(room, emit);
        }
        let count = cfg.count;
        if !valid_count(count)
            || matches!(&path, PeerPath::Listen(_)) && !creator
            || matches!(&path, PeerPath::Connect(_)) && creator
        {
            return Err(RoomError::InvalidConfig);
        }
        let identity = PlayIdentity {
            count,
            id: cfg.room.clone(),
            ticket: cfg.ticket.clone(),
            release: cfg.release.clone(),
            creator,
        };
        let lan = !matches!(path, PeerPath::Internet);
        let transport = match path {
            PeerPath::Listen(listener) => {
                let tx = self.tx.clone();
                listener.start(count, identity.ticket.clone(), move |event| {
                    tx.send(Message::network(event)).is_ok()
                })?;
                PlayTransport::Listener(listener)
            }
            path => {
                let session = match path {
                    PeerPath::Connect(config) => RoomSession::connect_lan(config),
                    _ if creator => RoomSession::create_internet(cfg),
                    _ => RoomSession::join_internet(cfg),
                }?;
                self.forward(&session)?;
                PlayTransport::Session(session)
            }
        };
        self.play_peer(identity, transport, lan, emit)
    }

    /// Run a native room with one roster and LAN-first connection attempts.
    pub fn run_cascade(
        self,
        room: CascadeRoom,
        emit: impl FnMut(Event) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let identity = PlayIdentity {
            count: room.invitation.count,
            id: room.invitation.room.clone(),
            ticket: room.invitation.ticket.clone(),
            release: room.invitation.content_release.clone(),
            creator: room.creator(),
        };
        let link = room.launch(self.tx.clone())?;
        self.play_peer(identity, PlayTransport::Cascade(link), true, emit)
    }

    fn play_peer(
        self,
        identity: PlayIdentity,
        transport: PlayTransport,
        lan: bool,
        mut emit: impl FnMut(Event) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let PlayIdentity {
            count,
            id,
            ticket,
            release,
            creator,
        } = identity;
        let full = u8::MAX >> (8 - count);
        let cascade_link = match &transport {
            PlayTransport::Cascade(link) => Some(link),
            _ => None,
        };
        let cascade = cascade_link.is_some();
        let client = || match &transport {
            PlayTransport::Session(session) => Ok(session),
            _ => Err(RoomError::NotReady),
        };
        let send_owner = |bytes| match &transport {
            PlayTransport::Cascade(link) => link.send(0, bytes),
            _ => client()?.send_reliable(bytes),
        };
        let send_bootstrap = |dest, text: String| {
            let link = cascade_link.ok_or(RoomError::NotReady)?;
            if !link.admission_open() {
                return Ok(());
            }
            link.send(
                dest,
                encode_arena_signal(&text).map_err(|_| RoomError::Protocol)?,
            )
        };
        let start = Instant::now();
        let mut codec = Codec::default();
        let schema =
            json!({"type":"schema","matchId":id,"wireSchema":grid_schema(),"release":release});
        let schema_bytes = codec.encode(&schema).map_err(|_| RoomError::Protocol)?;
        let mut local = 0;
        let mut owner = 0;
        let mut roster = full;
        let mut ready = 0u8;
        let mut authenticated = 1u8;
        let mut loaded = false;
        let mut admitted = false;
        let mut sent_ready = false;
        let mut route = false;
        let mut direct = false;
        let mut started = false;
        let mut handshake = false;
        // Seat.seq and peer.tick advertise the SDK mesh revision. The browser's
        // star protocol uses different signalling. Mixed rooms share the ordered
        // Protobuf channel until every peer supports the same mesh.
        let mut mesh_mask = 1u8;
        let mut mesh_host = false;
        let mut negotiating = false;
        let mut overlay = None::<PlayMesh>;
        let mut overlay_attempted = false;
        let mut overlay_events = VecDeque::new();
        // ICE/ready can race the start signal on a loaded star. Hold those
        // bootstrap lines until this seat has a mesh to apply them.
        let mut mesh_pending = VecDeque::<(u8, String)>::new();
        let mut fallback = false;
        let mut last = None;
        let mut last_sent = None;
        let mut election = None;
        let mut input_seq = 0;
        let mut quality = ConfirmationQuality::default();
        let mut hints = PreviewBook::default();
        let mut hinted = PreviewOut::default();
        hints.reset(count, 1);
        hinted.reset(1);
        let mut seq = MatchSequencer::new(count, 1).map_err(|_| RoomError::Protocol)?;
        let mut deadline = Some(
            start
                + if cascade {
                    super::cascade::ADMISSION_TIMEOUT
                } else {
                    Duration::from_secs(18)
                },
        );
        loop {
            if let Some(mesh) = overlay.as_mut() {
                match mesh.pump(send_bootstrap, &mut overlay_events) {
                    Ok(true) => cascade_link.ok_or(RoomError::Protocol)?.close_admission(),
                    Ok(false) => {}
                    Err(error) if mesh.active() || queue_overflow(&error) => return Err(error),
                    Err(_) => {
                        if creator {
                            for seat in 1..count {
                                send_bootstrap(seat, format!("{MESH_PREFIX}abort"))?;
                            }
                        } else {
                            send_bootstrap(0, format!("{MESH_PREFIX}abort"))?;
                        }
                        overlay = None;
                    }
                }
            }
            let simulation_wake = election.or_else(|| {
                seq.next_tick_deadline()
                    .map(|ns| start + Duration::from_nanos(ns as u64))
                    .or(deadline)
            });
            let mesh_wake = overlay.as_ref().and_then(PlayMesh::deadline);
            let wake = simulation_wake.into_iter().chain(mesh_wake).min();
            let hold_cascade = cascade
                && count > 2
                && !creator
                && mesh_host
                && seq.tick() == 0
                && !fallback
                && !overlay.as_ref().is_some_and(PlayMesh::active)
                && !(overlay_attempted && overlay.is_none());
            let flush_input = last.is_some()
                && started
                && election.is_none()
                && (count == 2 || direct || fallback || seq.tick() > 0)
                && !hold_cascade;
            let next = match overlay_events.pop_front() {
                Some(event) => Ok(Message::network(event)),
                None if flush_input => Ok(Message::MeshWake),
                None => self.wait(wake),
            };
            if matches!(next, Err(RecvTimeoutError::Timeout))
                && mesh_wake.is_some_and(|at| Some(at) == wake && Some(at) != simulation_wake)
            {
                continue;
            }
            let now = start.elapsed().as_nanos();
            let via_relay = creator && count > 2 && !direct;
            let send =
                |dest: u8, bytes: Vec<u8>, mesh: Option<&mut PlayMesh>| -> Result<(), RoomError> {
                    if let Some(mesh) = mesh.filter(|mesh| mesh.active()) {
                        return mesh.send(dest, &bytes);
                    }
                    match &transport {
                        PlayTransport::Listener(listener) => return listener.send(dest, bytes),
                        PlayTransport::Cascade(link) if link.admission_open() => {
                            return link.send(dest, bytes)
                        }
                        PlayTransport::Cascade(_) => return Err(RoomError::Closed),
                        _ => {}
                    }
                    if via_relay {
                        client()?.command(RoomCommand::Relay {
                            seat: dest,
                            payload: bytes,
                        })
                    } else {
                        client()?.send_reliable(bytes)
                    }
                };
            match next {
                Err(RecvTimeoutError::Timeout) => {
                    if !started || election.is_some() {
                        return Err(RoomError::NotReady);
                    }
                    for step in seq.on_deadline(now).map_err(|_| RoomError::Protocol)? {
                        let bytes=codec.encode(&json!({"type":"state","seq":step.tick,"tick":step.tick,"view":{"axes":step.axes}})).map_err(|_|RoomError::Protocol)?;
                        if overlay.as_ref().is_some_and(PlayMesh::active) {
                            for seat in 0..count {
                                if seat != local && roster & (1 << seat) != 0 {
                                    send(seat, bytes.clone(), overlay.as_mut())?;
                                }
                            }
                        } else if lan || (count > 2 && !direct) {
                            for seat in 1..count {
                                send(seat, bytes.clone(), None)?;
                            }
                        } else {
                            send(0, bytes, None)?;
                        }
                        emit(Event::Frame {
                            step,
                            horizon: quality.horizon(),
                        })?;
                    }
                }
                Err(_) | Ok(Message::Stop) => return Ok(()),
                Ok(Message::Local(Action::Played(_)) | Message::MeshWake) => {}
                Ok(Message::Local(Action::Loaded)) => loaded = true,
                Ok(Message::Local(Action::Input(axes))) => last = Some(axes),
                Ok(Message::Network { event, received }) => match event {
                    RoomEvent::Admitted { seat } => {
                        if lan && !creator {
                            // LAN admission authenticates the socket. The host assigns
                            // a player seat only after the invitation is verified.
                            send_owner(
                                codec
                                    .encode(&json!({"type":"auth","protocol":1,"ticket":ticket}))
                                    .map_err(|_| RoomError::Protocol)?,
                            )?;
                            handshake = true;
                            direct = true;
                            route = true;
                            continue;
                        }
                        local = seat;
                        if creator != (seat == 0) || seat >= count {
                            return Err(RoomError::Protocol);
                        }
                        seq = MatchSequencer::with_local(count, 1, seat, 0)
                            .map_err(|_| RoomError::Protocol)?;
                        hints.reset(count, 1);
                        hinted.reset(1);
                        if creator {
                            deadline = None;
                        }
                        emit(Event::Admitted {
                            seat,
                            count,
                            horizon: quality.horizon(),
                        })?;
                    }
                    RoomEvent::Route { direct: d } => {
                        emit(Event::Route { direct: d })?;
                        if d != direct {
                            quality = ConfirmationQuality::default();
                        }
                        direct = d;
                        route = true;
                        if !creator && !handshake {
                            let bytes = codec
                                .encode(&json!({"type":"auth","protocol":1,"ticket":ticket}))
                                .map_err(|_| RoomError::Protocol)?;
                            send_owner(bytes)?;
                            handshake = true;
                        }
                        if negotiating && !d {
                            fallback = true;
                        }
                    }
                    RoomEvent::Frame {
                        seat,
                        bytes,
                        latest,
                        ..
                    } => {
                        if seat >= count {
                            return Err(RoomError::Protocol);
                        }
                        if election.is_some() || roster & (1 << seat) == 0 {
                            continue;
                        }
                        if latest {
                            if started && local != owner {
                                receive_owner_preview(
                                    &mut codec,
                                    &bytes,
                                    &id,
                                    count,
                                    local,
                                    owner,
                                    seat,
                                    direct,
                                    lan,
                                    seq.tick(),
                                    seq.generation(),
                                    &mut hints,
                                    &mut emit,
                                )?;
                            }
                            continue;
                        }
                        if let Some(link) = cascade_link {
                            if let Some(text) = decode_arena_signal(&bytes)
                                .ok()
                                .and_then(|text| text.strip_prefix(MESH_PREFIX).map(str::to_owned))
                            {
                                if !creator
                                    && sent_ready
                                    && local != owner
                                    && seat == owner
                                    && !overlay_attempted
                                    && matches!(text.as_str(), "start:lan" | "start:wan")
                                {
                                    overlay_attempted = true;
                                    match PlayMesh::start(
                                        count,
                                        local,
                                        link.mesh_ice(text == "start:wan"),
                                        self.tx.clone(),
                                    ) {
                                        Ok(mesh) => {
                                            overlay = Some(mesh);
                                            while let Some((from, pending)) =
                                                mesh_pending.pop_front()
                                            {
                                                overlay
                                                    .as_mut()
                                                    .ok_or(RoomError::Protocol)?
                                                    .bootstrap(from, &pending, send_bootstrap)?;
                                            }
                                        }
                                        Err(_) => {
                                            mesh_pending.clear();
                                            send_bootstrap(0, format!("{MESH_PREFIX}abort"))?;
                                        }
                                    }
                                } else if let Some(mesh) = overlay.as_mut() {
                                    if text == "abort" && !mesh.active() {
                                        if creator {
                                            for seat in 1..count {
                                                send_bootstrap(
                                                    seat,
                                                    format!("{MESH_PREFIX}abort"),
                                                )?;
                                            }
                                        }
                                        overlay = None;
                                    } else {
                                        mesh.bootstrap(seat, &text, send_bootstrap)?;
                                    }
                                } else if !creator && sent_ready && !overlay_attempted {
                                    if mesh_pending.len() >= MESH_PENDING_CAP {
                                        return Err(RoomError::QueueFull);
                                    }
                                    mesh_pending.push_back((seat, text));
                                }
                                continue;
                            }
                        }
                        let msg = codec.decode(&bytes).map_err(|_| RoomError::Protocol)?;
                        if preview_signal_frame(&msg) {
                            if started && local != owner {
                                accept_owner_preview(
                                    &msg,
                                    &id,
                                    count,
                                    local,
                                    owner,
                                    seat,
                                    direct,
                                    lan,
                                    seq.tick(),
                                    seq.generation(),
                                    &mut hints,
                                    &mut emit,
                                )?;
                            }
                            continue;
                        }
                        if msg.get("matchId").is_some_and(|v| v != &id) {
                            return Err(RoomError::Protocol);
                        }
                        let kind = msg["type"].as_str().ok_or(RoomError::Protocol)?;
                        if creator && !started && kind == "auth" {
                            if seat == 0
                                || seat >= count
                                || msg["ticket"] != ticket
                                || msg["protocol"] != 1
                            {
                                return Err(RoomError::Protocol);
                            }
                            authenticated |= 1 << seat;
                            send(seat, schema_bytes.clone(), None)?;
                            send(seat,codec.encode(&json!({"type":"signal","signal":"seat","seat":seat,"tick":count,"seq":1})).map_err(|_|RoomError::Protocol)?, None)?;
                        } else if !creator && kind == "schema" && !admitted {
                            if msg["release"] != release
                                || msg["matchId"] != id
                                || msg["wireSchema"] != grid_schema()
                            {
                                return Err(RoomError::Protocol);
                            }
                            admitted = true;
                        } else if kind == "signal" {
                            match msg["signal"].as_str() {
                                Some("sample") if creator => send(
                                    seat,
                                    codec
                                        .encode(&json!({"type":"signal","signal":"sample"}))
                                        .map_err(|_| RoomError::Protocol)?,
                                    overlay.as_mut(),
                                )?,
                                Some("seat")
                                    if !creator
                                        && admitted
                                        && (lan || msg["seat"] == local)
                                        && msg["tick"] == count =>
                                {
                                    if lan && ready == 0 {
                                        let seat: u8 = serde_json::from_value(msg["seat"].clone())
                                            .map_err(|_| RoomError::Protocol)?;
                                        if seat == 0 || seat >= count {
                                            return Err(RoomError::Protocol);
                                        }
                                        local = seat;
                                        seq = MatchSequencer::with_local(count, 1, local, 0)
                                            .map_err(|_| RoomError::Protocol)?;
                                        hints.reset(count, 1);
                                        hinted.reset(1);
                                        emit(Event::Admitted {
                                            seat: local,
                                            count,
                                            horizon: quality.horizon(),
                                        })?;
                                    }
                                    mesh_host = msg["seq"] == 1;
                                    ready |= 1 << local
                                }
                                Some("ready" | "peer")
                                    if creator && authenticated & (1 << seat) != 0 =>
                                {
                                    if msg["signal"] == "peer"
                                        && msg["tick"] == if cascade { 2 } else { 1 }
                                    {
                                        mesh_mask |= 1 << seat;
                                    }
                                    // Accept controls from a ready guest while the owner
                                    // is still loading. Seat zero starts the clock last.
                                    if !started {
                                        seq.ready(seat, 1, now).map_err(|_| RoomError::Protocol)?;
                                    }
                                    ready |= 1 << seat
                                }
                                _ => {}
                            }
                        } else if kind == "input"
                            && local == owner
                            && seat != local
                            && ready & (1 << seat) != 0
                        {
                            let n = msg["seq"].as_u64().ok_or(RoomError::Protocol)?;
                            // Admission-star controls can arrive after the same
                            // or a newer sequence already landed on the mesh.
                            if cascade
                                && seq.generation() == 1
                                && n <= seq.input_seq(seat).map_err(|_| RoomError::Protocol)?
                            {
                                continue;
                            }
                            let previous = seat_driving(seq.axes(), seat);
                            input(&mut seq, seat, n, &msg["payload"])?;
                            if started {
                                publish_accepted_preview(
                                    &mut codec,
                                    &id,
                                    count,
                                    local,
                                    seat,
                                    n,
                                    seq.tick(),
                                    seq.generation(),
                                    previous,
                                    &msg["payload"],
                                    roster,
                                    &mut hints,
                                    &mut hinted,
                                    overlay.as_mut(),
                                    &send,
                                    &mut emit,
                                )?;
                            }
                        } else if kind == "state" && local != owner && sent_ready {
                            if direct && count > 2 && seat != owner {
                                // Packets already queued on a superseded authority edge
                                // cannot advance the current owner stream.
                                continue;
                            }
                            let step = StateStep {
                                generation: seq.generation(),
                                tick: msg["tick"].as_u64().ok_or(RoomError::Protocol)?,
                                seq: msg["seq"].as_u64().ok_or(RoomError::Protocol)?,
                                axes: serde_json::from_value(msg["view"]["axes"].clone())
                                    .map_err(|_| RoomError::Protocol)?,
                            };
                            seq.accept_state(&step).map_err(|_| RoomError::Protocol)?;
                            emit(Event::Frame {
                                step,
                                horizon: quality.arrived(received),
                            })?;
                        }
                    }
                    RoomEvent::Dropped { seat } if started && count > 2 && direct => {
                        if seat >= count || seat == local {
                            return Err(RoomError::Protocol);
                        }
                        roster &= !(1 << seat);
                        if roster.count_ones() < 2 {
                            return Err(RoomError::NotReady);
                        }
                        election.get_or_insert_with(|| Instant::now() + ELECTION_TIMEOUT);
                        let history = (seq.tick().saturating_sub(95).max(1)..=seq.tick())
                            .filter_map(|n| seq.history(n).map(|a| (n, a.to_vec())))
                            .collect();
                        let report = make_report(seq.tick(), &history, &BTreeMap::new(), count)
                            .map_err(|_| RoomError::Protocol)?;
                        let result = if let Some(mesh) = overlay.as_mut() {
                            mesh.vote(roster.into(), &report, &mut overlay_events)
                        } else {
                            client()?.command(RoomCommand::Vote {
                                members: roster.into(),
                                report,
                            })
                        };
                        match result {
                            // Another loss can update the transport's mask before its next
                            // ordered Dropped event reaches this driver.
                            Ok(()) | Err(RoomError::InvalidCommand) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    RoomEvent::Host {
                        seat,
                        generation,
                        tick,
                        replay,
                    } if generation > seq.generation() => {
                        if seat >= count || roster & (1 << seat) == 0 || election.is_none() {
                            return Err(RoomError::Protocol);
                        }
                        reconcile(&mut seq, tick, replay, quality.horizon(), &mut emit)?;
                        let checkpoint = Checkpoint {
                            owner: seat,
                            generation,
                            tick,
                            axes: seq.axes().to_vec(),
                        };
                        seq.elect(seat, generation, &checkpoint, now)
                            .map_err(|_| RoomError::Protocol)?;
                        owner = seat;
                        quality = ConfirmationQuality::default();
                        election = None;
                        input_seq = 0;
                        last = last.or(last_sent);
                        hints.reset(count, generation);
                        hinted.reset(generation);
                    }
                    RoomEvent::Failed(_) | RoomEvent::Closed | RoomEvent::PeerClosed { .. }
                        if overlay.as_ref().is_some_and(PlayMesh::active) =>
                    {
                        // Admission close after commit is expected. Keep mesh frames.
                    }
                    RoomEvent::Failed(error) => return Err(error),
                    RoomEvent::Closed | RoomEvent::PeerClosed { .. } => {
                        return Err(RoomError::Closed)
                    }
                    _ => {}
                },
            }
            if creator && loaded {
                ready |= 1;
            }
            if !creator && loaded && !sent_ready && ready != 0 {
                send_owner(codec
                    .encode(&json!({"type":"signal","signal":if count>2 && mesh_host && (!lan || cascade) {"peer"} else {"ready"},"tick":if cascade {2} else {1}}))
                    .map_err(|_| RoomError::Protocol)?)?;
                sent_ready = true;
                for seat in 0..count {
                    seq.ready(seat, 1, now).map_err(|_| RoomError::Protocol)?;
                }
                deadline = None;
                started = true;
            }
            if creator && !started && ready == full && route {
                if let Some(link) = cascade_link {
                    if direct && count > 2 && mesh_mask == full && !overlay_attempted {
                        overlay_attempted = true;
                        let wan = link.mesh_uses_wan();
                        if let Ok(mesh) =
                            PlayMesh::start(count, local, link.mesh_ice(wan), self.tx.clone())
                        {
                            let mode = if wan { "wan" } else { "lan" };
                            for seat in 1..count {
                                send_bootstrap(seat, format!("{MESH_PREFIX}start:{mode}"))?;
                            }
                            overlay = Some(mesh);
                            continue;
                        }
                    }
                    if overlay.as_ref().is_some_and(|mesh| !mesh.active()) {
                        continue;
                    }
                }
                if cascade || count > 2 && mesh_mask != full {
                    fallback = true;
                }
                if count > 2 && !direct && !negotiating && !fallback {
                    client()?
                        .command(RoomCommand::BeginMesh {
                            owner: 0,
                            mask: full,
                        })
                        .map_err(|_| RoomError::Protocol)?;
                    negotiating = true;
                } else if count == 2 || direct || fallback {
                    if !cascade && (lan || fallback) && count > 2 {
                        let relay = codec
                            .encode(&json!({"type":"signal","matchId":id,"signal":"relay"}))
                            .map_err(|_| RoomError::Protocol)?;
                        for seat in 1..count {
                            send(seat, relay.clone(), None)?;
                        }
                    }
                    for seat in 0..count {
                        seq.ready(seat, 1, now).map_err(|_| RoomError::Protocol)?;
                    }
                    started = true;
                    deadline = None;
                }
            }
            if started && election.is_none() && (count == 2 || direct || fallback || seq.tick() > 0)
            {
                // A cascade can cut over to the mesh before tick one. Keep guest
                // controls local until that commit, an abort back to the star,
                // or the first authority frame.
                let hold_cascade = cascade
                    && count > 2
                    && !creator
                    && mesh_host
                    && seq.tick() == 0
                    && !fallback
                    && !overlay.as_ref().is_some_and(PlayMesh::active)
                    && !(overlay_attempted && overlay.is_none());
                if !hold_cascade {
                    if let Some(axes) = last.take() {
                        last_sent = Some(axes);
                        input_seq += 1;
                        let payload = controls(&axes);
                        if local == owner {
                            let previous = seat_driving(seq.axes(), local);
                            input(&mut seq, local, input_seq, &payload)?;
                            publish_accepted_preview(
                                &mut codec,
                                &id,
                                count,
                                local,
                                local,
                                input_seq,
                                seq.tick(),
                                seq.generation(),
                                previous,
                                &payload,
                                roster,
                                &mut hints,
                                &mut hinted,
                                overlay.as_mut(),
                                &send,
                                &mut emit,
                            )?;
                        } else {
                            send(
                                owner,
                                codec
                                    .encode(
                                        &json!({"type":"input","seq":input_seq,"payload":payload}),
                                    )
                                    .map_err(|_| RoomError::Protocol)?,
                                overlay.as_mut(),
                            )?;
                        }
                    }
                }
            }
        }
    }
}

struct PlayIdentity {
    count: u8,
    id: String,
    ticket: String,
    release: String,
    creator: bool,
}

enum PlayTransport {
    Listener(LanRoom),
    Session(RoomSession),
    Cascade(super::cascade::CascadeLink),
}

fn preview_signal_frame(msg: &Value) -> bool {
    msg["type"] == "signal"
        && msg["signal"]
            .as_str()
            .is_some_and(|signal| signal.starts_with("preview:"))
}

fn seat_driving(axes: &[i32], seat: u8) -> [i32; 4] {
    let base = 4 * usize::from(seat);
    [
        axes.get(base).copied().unwrap_or(0),
        axes.get(base + 1).copied().unwrap_or(0),
        axes.get(base + 2).copied().unwrap_or(0),
        0,
    ]
}

fn guest_trusts_preview(from: u8, owner: u8, local: u8, direct: bool, count: u8, lan: bool) -> bool {
    if local == owner {
        return false;
    }
    if direct && count > 2 && !lan {
        return from == owner;
    }
    from == owner || from == 0
}

fn receive_owner_preview(
    codec: &mut Codec,
    bytes: &[u8],
    id: &str,
    count: u8,
    local: u8,
    owner: u8,
    from: u8,
    direct: bool,
    lan: bool,
    now_tick: u64,
    generation: u64,
    hints: &mut PreviewBook,
    emit: &mut impl FnMut(Event) -> Result<(), RoomError>,
) -> Result<(), RoomError> {
    let Ok(msg) = codec.decode(bytes) else {
        return Ok(());
    };
    accept_owner_preview(
        &msg, id, count, local, owner, from, direct, lan, now_tick, generation, hints, emit,
    )
}

fn accept_owner_preview(
    msg: &Value,
    id: &str,
    count: u8,
    local: u8,
    owner: u8,
    from: u8,
    direct: bool,
    lan: bool,
    now_tick: u64,
    generation: u64,
    hints: &mut PreviewBook,
    emit: &mut impl FnMut(Event) -> Result<(), RoomError>,
) -> Result<(), RoomError> {
    if !preview_signal_frame(msg)
        || msg.get("matchId") != Some(&json!(id))
        || !guest_trusts_preview(from, owner, local, direct, count, lan)
    {
        return Ok(());
    }
    let Some(seat) = msg["seat"].as_u64().filter(|n| *n < u64::from(count)) else {
        return Ok(());
    };
    let Some(tick) = msg["tick"].as_u64() else {
        return Ok(());
    };
    let Some(signal) = msg["signal"].as_str() else {
        return Ok(());
    };
    let Some((seq, axes)) = parse_preview(signal) else {
        return Ok(());
    };
    if let Some(event) = hints.accept(
        local,
        seat as u8,
        tick,
        seq,
        axes,
        now_tick,
        generation,
    ) {
        emit(event)?;
    }
    Ok(())
}

fn publish_accepted_preview(
    codec: &mut Codec,
    id: &str,
    count: u8,
    local: u8,
    seat: u8,
    seq_n: u64,
    now_tick: u64,
    generation: u64,
    previous: [i32; 4],
    payload: &Value,
    roster: u8,
    hints: &mut PreviewBook,
    hinted: &mut PreviewOut,
    mut overlay: Option<&mut PlayMesh>,
    send: &impl Fn(u8, Vec<u8>, Option<&mut PlayMesh>) -> Result<(), RoomError>,
    emit: &mut impl FnMut(Event) -> Result<(), RoomError>,
) -> Result<(), RoomError> {
    let Some(axes) = preview_axes_from_payload(payload) else {
        return Ok(());
    };
    if previous[0] == axes[0] && previous[1] == axes[1] && previous[2] == axes[2] {
        return Ok(());
    }
    let Some(axes) = hinted.take_changed(seat, axes, now_tick, generation) else {
        return Ok(());
    };
    let tick = now_tick.saturating_add(1);
    if seat != local {
        if let Some(event) = hints.accept(local, seat, tick, seq_n, axes, now_tick, generation) {
            emit(event)?;
        }
    }
    let Some(packet) = preview_packet(id, seat, tick, seq_n, axes) else {
        return Ok(());
    };
    let Ok(bytes) = codec.encode(&packet) else {
        return Ok(());
    };
    for dest in 0..count {
        if dest == local || dest == seat || roster & (1 << dest) == 0 {
            continue;
        }
        let _ = send(dest, bytes.clone(), overlay.as_deref_mut());
    }
    Ok(())
}

fn reconcile(
    seq: &mut MatchSequencer,
    tick: u64,
    mut replay: BTreeMap<u64, Vec<i32>>,
    horizon: PredictionHorizon,
    emit: &mut impl FnMut(Event) -> Result<(), RoomError>,
) -> Result<(), RoomError> {
    if tick < seq.tick() {
        return Err(RoomError::Protocol);
    }
    for recovered in seq.tick() + 1..=tick {
        let step = StateStep {
            generation: seq.generation(),
            tick: recovered,
            seq: recovered,
            axes: replay.remove(&recovered).ok_or(RoomError::Protocol)?,
        };
        seq.accept_state(&step).map_err(|_| RoomError::Protocol)?;
        emit(Event::Frame { step, horizon })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_lagging_survivor_before_the_new_owner_advances() {
        let mut guest = MatchSequencer::with_local(3, 1, 2, 0).unwrap();
        for seat in 0..3 {
            guest.ready(seat, 1, 0).unwrap();
        }
        let rows = BTreeMap::from([(1, vec![0; 12]), (2, vec![0; 12])]);
        let mut ticks = Vec::new();
        let horizon = ConfirmationQuality::default().horizon();
        reconcile(&mut guest, 2, rows, horizon, &mut |event| {
            let Event::Frame { step, .. } = event else {
                panic!("expected an ordered frame")
            };
            ticks.push(step.tick);
            Ok(())
        })
        .unwrap();
        assert_eq!(ticks, [1, 2]);
        let checkpoint = Checkpoint {
            owner: 1,
            generation: 2,
            tick: 2,
            axes: vec![0; 12],
        };
        guest.elect(1, 2, &checkpoint, 0).unwrap();
        let mut step = StateStep {
            generation: 1,
            tick: 3,
            seq: 3,
            axes: vec![0; 12],
        };
        assert!(guest.accept_state(&step).is_err());
        step.generation = 2;
        guest.accept_state(&step).unwrap();
    }

    #[test]
    fn guests_trust_owner_or_admission_host_preview_sources() {
        assert!(guest_trusts_preview(0, 0, 1, true, 2, false));
        assert!(!guest_trusts_preview(1, 0, 1, true, 2, false));
        assert!(!guest_trusts_preview(0, 0, 0, true, 2, false));
        assert!(guest_trusts_preview(0, 0, 2, false, 3, false));
        assert!(!guest_trusts_preview(1, 0, 2, true, 3, false));
        assert!(guest_trusts_preview(1, 1, 2, true, 3, false));
        assert!(guest_trusts_preview(0, 1, 2, true, 3, true));
        assert!(!guest_trusts_preview(2, 1, 2, true, 3, true));
    }
}
