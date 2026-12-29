use super::*;
use crate::{
    room_clock::{SystemClock, KEEPALIVE_INTERVAL, MESH_TIMEOUT},
    room_mesh::{
        encode_vote, parse_vote, tally_votes, GridMesh, GridPhase, MeshCommand, SurvivalVote,
    },
};
use std::collections::VecDeque;

const MAX_CUTOVER_FRAMES: usize = 64;
pub(in crate::room_play) const MESH_PREFIX: &str = "cascade:mesh:";

/// A survivable direct group uses the same SDK GridMesh election as legacy WAN
/// rooms. Its already-admitted direct star carries only the formation signals.
/// The owner starts the simulation once the mesh commits or formation fails.
pub(in crate::room_play) struct PlayMesh {
    mesh: GridMesh<SystemClock>,
    count: u8,
    seat: u8,
    ready: u8,
    acknowledged: u8,
    committed: u8,
    formation_deadline: Option<Instant>,
    heartbeat: Option<Instant>,
    votes: BTreeMap<u8, SurvivalVote>,
    cutover: Vec<(u16, RoomEvent)>,
}

impl PlayMesh {
    pub(in crate::room_play) fn start(
        count: u8,
        seat: u8,
        ice: IceConfig,
        output: SyncSender<Message>,
    ) -> Result<Self, RoomError> {
        let mut mesh = GridMesh::new(count, seat, ice, SystemClock::new(), LinkDriver::Native)
            .map_err(transport_error)?;
        mesh.set_policy(RoomPolicy::DirectOnly);
        mesh.begin_mesh(0, u8::MAX >> (8 - count))
            .map_err(transport_error)?;
        let waiter = mesh.event_wait();
        std::thread::Builder::new()
            .name("room-play-cascade-mesh".into())
            .spawn(move || {
                let mut seen = waiter.generation();
                while !waiter.closed() {
                    if output.send(Message::MeshWake).is_err() {
                        return;
                    }
                    waiter.wait_after(seen, None);
                    seen = waiter.generation();
                }
            })
            .map_err(transport_error)?;
        Ok(Self {
            mesh,
            count,
            seat,
            ready: 0,
            acknowledged: 0,
            committed: 0,
            formation_deadline: Some(Instant::now() + MESH_TIMEOUT),
            heartbeat: None,
            votes: BTreeMap::new(),
            cutover: Vec::new(),
        })
    }

    fn full(&self) -> u8 {
        u8::MAX >> (8 - self.count)
    }

    pub(in crate::room_play) fn active(&self) -> bool {
        self.committed != 0
    }

    pub(in crate::room_play) fn deadline(&self) -> Option<Instant> {
        self.formation_deadline
            .into_iter()
            .chain(self.heartbeat)
            .chain(self.mesh.wait_duration().map(|wait| Instant::now() + wait))
            .min()
    }

    pub(in crate::room_play) fn send(&mut self, seat: u8, bytes: &[u8]) -> Result<(), RoomError> {
        if self.mesh.send(seat, bytes, false) {
            Ok(())
        } else {
            Err(RoomError::NotReady)
        }
    }

    pub(in crate::room_play) fn bootstrap(
        &mut self,
        source: u8,
        message: &str,
        relay: impl Fn(u8, String) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        if self.active() {
            return Ok(());
        }
        if self.seat == 0 && message == "ready" {
            self.ready |= 1 << source;
        } else if let Some(edge) = message.strip_prefix("edge:") {
            let (seat, text) = edge.split_once(':').ok_or(RoomError::Protocol)?;
            let seat: u8 = seat.parse().map_err(|_| RoomError::Protocol)?;
            if seat >= self.count {
                return Err(RoomError::Protocol);
            }
            match (self.seat, seat) {
                (0, 0) if source != 0 => self
                    .mesh
                    .receive_edge_signal(source, text)
                    .map_err(transport_error)?,
                (0, target) if source != target => {
                    relay(target, format!("{MESH_PREFIX}edge:{source}:{text}"))?
                }
                (_, source_seat) if source == 0 && source_seat != self.seat => {
                    self.mesh
                        .receive_edge_signal(source_seat, text)
                        .map_err(transport_error)?;
                }
                _ => return Err(RoomError::Protocol),
            }
        }
        Ok(())
    }

    pub(in crate::room_play) fn pump(
        &mut self,
        relay: impl Fn(u8, String) -> Result<(), RoomError>,
        output: &mut VecDeque<RoomEvent>,
    ) -> Result<bool, RoomError> {
        self.mesh.on_wakeup().map_err(transport_error)?;
        if self
            .formation_deadline
            .is_some_and(|due| due <= Instant::now())
        {
            return Err(RoomError::NotReady);
        }
        self.relay_commands(relay)?;
        if self.seat == 0
            && !self.active()
            && self.ready == self.full()
            && self.mesh.phase() == GridPhase::Direct
            && self.mesh.mask() == self.full()
        {
            let commit =
                encode_arena_signal(&format!("{MESH_PREFIX}commit")).map_err(transport_error)?;
            for seat in 1..self.count {
                self.send(seat, &commit)?;
            }
            self.activate();
            self.acknowledged = 1;
        }
        if self.heartbeat.is_some_and(|due| due <= Instant::now()) {
            let bytes = encode_arena_signal("keepalive").map_err(transport_error)?;
            for seat in 0..self.count {
                if seat != self.seat && self.mesh.mask() & (1 << seat) != 0 {
                    let _ = self.mesh.send(seat, &bytes, true);
                }
            }
            self.heartbeat = Some(Instant::now() + KEEPALIVE_INTERVAL);
        }
        for event in self.mesh.drain_events() {
            match event {
                MeshEvent::EdgeFrame {
                    seat,
                    bytes,
                    latest,
                } => {
                    if latest {
                        continue;
                    }
                    if let Ok(text) = decode_arena_signal(&bytes) {
                        match text.strip_prefix(MESH_PREFIX) {
                            Some("commit") if seat == 0 && self.seat != 0 && !self.active() => {
                                if self.mesh.mask() != self.full() {
                                    return Err(RoomError::NotReady);
                                }
                                self.activate();
                                let ack = encode_arena_signal(&format!("{MESH_PREFIX}ack"))
                                    .map_err(transport_error)?;
                                self.send(0, &ack)?;
                                continue;
                            }
                            Some("ack") if self.seat == 0 && self.active() => {
                                self.acknowledged |= 1 << seat;
                                continue;
                            }
                            Some(_) => continue,
                            None => {}
                        }
                        if let Ok(vote) = parse_vote(&text) {
                            if self.active()
                                && vote.members & (1 << seat) != 0
                                && vote.members & (1 << self.seat) != 0
                                && vote.members & !u16::from(self.committed) == 0
                            {
                                self.votes.insert(seat, vote);
                                self.elect(output)?;
                            }
                            continue;
                        }
                    }
                    if !self.active() {
                        continue;
                    }
                    let event = frame(seat, bytes);
                    if let Some(vote) = self.votes.get(&seat) {
                        // The reliable edge orders the vote after the old
                        // authority frames and before the new generation.
                        if self.cutover.len() == MAX_CUTOVER_FRAMES {
                            return Err(RoomError::QueueFull);
                        }
                        self.cutover.push((vote.members, event));
                    } else {
                        output.push_back(event);
                    }
                }
                MeshEvent::Dropped { seat } if self.active() => {
                    output.push_back(RoomEvent::Dropped { seat })
                }
                MeshEvent::Dropped { .. } | MeshEvent::Closed => return Err(RoomError::Closed),
                MeshEvent::Failed(error) => return Err(transport_error(error)),
                MeshEvent::AdmissionDropped
                | MeshEvent::Linked { .. }
                | MeshEvent::Route(_)
                | MeshEvent::Signal(_)
                | MeshEvent::Open
                | MeshEvent::Host { .. }
                    if self.active() => {}
                _ => {}
            }
        }
        Ok(self.seat == 0 && self.acknowledged == self.full())
    }

    fn relay_commands(
        &mut self,
        relay: impl Fn(u8, String) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let commands = self.mesh.drain_commands();
        let seat = self.seat;
        handle_relay_commands(
            self.active(),
            &commands,
            |batch| Self::relay_signals_fair(seat, batch, &relay),
            || {
                if self.seat == 0 {
                    self.ready |= 1;
                } else {
                    relay(0, format!("{MESH_PREFIX}ready"))?;
                }
                self.heartbeat = Some(Instant::now() + KEEPALIVE_INTERVAL);
                Ok(())
            },
        )
    }

    fn relay_signals_fair(
        local_seat: u8,
        commands: &[MeshCommand],
        relay: &impl Fn(u8, String) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        for (seat, text) in fair_signal_refs(commands) {
            let (target, numbered) = if local_seat == 0 { (seat, 0) } else { (0, seat) };
            relay(target, format!("{MESH_PREFIX}edge:{numbered}:{text}"))?;
        }
        Ok(())
    }

    fn activate(&mut self) {
        self.committed = self.full();
        self.formation_deadline = None;
    }

    pub(in crate::room_play) fn vote(
        &mut self,
        members: u16,
        report: &str,
        output: &mut VecDeque<RoomEvent>,
    ) -> Result<(), RoomError> {
        if !self.active()
            || members != u16::from(self.mesh.mask())
            || self.mesh.mask() == self.committed
        {
            return Err(RoomError::InvalidCommand);
        }
        let text = encode_vote(members, report).map_err(transport_error)?;
        let vote = parse_vote(&text).map_err(transport_error)?;
        let encoded = encode_arena_signal(&text).map_err(transport_error)?;
        for seat in 0..self.count {
            if members & (1 << seat) != 0 && seat != self.seat {
                self.send(seat, &encoded)?;
            }
        }
        self.votes.insert(self.seat, vote);
        self.elect(output)
    }

    fn elect(&mut self, output: &mut VecDeque<RoomEvent>) -> Result<(), RoomError> {
        let mask = self.mesh.mask();
        if mask == self.committed || !self.votes.contains_key(&self.seat) {
            return Ok(());
        }
        self.votes
            .retain(|seat, vote| mask & (1 << seat) != 0 && vote.members == u16::from(mask));
        let Ok(result) = tally_votes(
            self.count,
            self.committed,
            self.mesh.owner(),
            self.seat,
            &self.votes,
            false,
        ) else {
            return Ok(());
        };
        self.mesh.apply_election(&result).map_err(transport_error)?;
        self.committed = mask;
        self.votes.clear();
        output.push_back(RoomEvent::Host {
            seat: result.owner,
            generation: self.mesh.generation(),
            tick: result.tick,
            replay: result.rows,
        });
        for (members, frame) in std::mem::take(&mut self.cutover) {
            if members == u16::from(mask) {
                output.push_back(frame);
            }
        }
        Ok(())
    }
}

impl Drop for PlayMesh {
    fn drop(&mut self) {
        let _ = self.mesh.close();
    }
}

/// Apply drained mesh commands. After commit, late ICE is discarded without
/// consulting the admission relay. CloseLink still fails the mesh.
fn handle_relay_commands(
    active: bool,
    commands: &[MeshCommand],
    mut on_signals: impl FnMut(&[MeshCommand]) -> Result<(), RoomError>,
    mut on_close_admission: impl FnMut() -> Result<(), RoomError>,
) -> Result<(), RoomError> {
    let mut index = 0;
    while index < commands.len() {
        if matches!(commands[index], MeshCommand::SendSignal { .. }) {
            let start = index;
            index += 1;
            while index < commands.len() && matches!(commands[index], MeshCommand::SendSignal { .. })
            {
                index += 1;
            }
            if !active {
                on_signals(&commands[start..index])?;
            }
            continue;
        }
        match &commands[index] {
            MeshCommand::SendSignal { .. } => unreachable!(),
            MeshCommand::CloseAdmission if active => {}
            MeshCommand::CloseAdmission => on_close_admission()?,
            MeshCommand::CloseLink => return Err(RoomError::Closed),
            _ => {}
        }
        index += 1;
    }
    Ok(())
}

/// Round-robin ICE/bootstrap signals by mesh seat. Every drained signal is kept.
fn fair_signal_refs(commands: &[MeshCommand]) -> Vec<(u8, &str)> {
    let mut by_seat: BTreeMap<u8, VecDeque<&str>> = BTreeMap::new();
    for command in commands {
        let MeshCommand::SendSignal { seat, text } = command else {
            continue;
        };
        by_seat.entry(*seat).or_default().push_back(text);
    }
    let mut ordered = Vec::new();
    loop {
        let mut progressed = false;
        for (seat, pending) in &mut by_seat {
            let Some(text) = pending.pop_front() else {
                continue;
            };
            progressed = true;
            ordered.push((*seat, text));
        }
        if !progressed {
            return ordered;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room_transport::MAX_SEATS;

    #[test]
    fn fair_signal_fanout_round_robins_seven_by_seven_without_dropping() {
        let guests = MAX_SEATS - 1;
        let mut commands = Vec::new();
        for seat in 1..=guests {
            for signal in 0..guests {
                commands.push(MeshCommand::SendSignal {
                    seat,
                    text: format!("{seat}:{signal}"),
                });
            }
        }
        let ordered = fair_signal_refs(&commands);
        assert_eq!(ordered.len(), usize::from(guests) * usize::from(guests));
        for (index, (seat, text)) in ordered.iter().enumerate() {
            let wave = index / usize::from(guests);
            let slot = index % usize::from(guests);
            assert_eq!(*seat, slot as u8 + 1);
            assert_eq!(*text, format!("{}:{wave}", slot as u8 + 1));
        }
    }

    fn failed_relay(_: &[MeshCommand]) -> Result<(), RoomError> {
        Err(RoomError::Closed)
    }

    fn failed_admission() -> Result<(), RoomError> {
        Err(RoomError::Closed)
    }

    #[test]
    fn active_mesh_discards_late_ice_without_consulting_failed_relay() {
        let commands = vec![
            MeshCommand::SendSignal {
                seat: 1,
                text: "r".repeat(178),
            },
            MeshCommand::CloseAdmission,
        ];
        let consulted = std::cell::Cell::new(false);
        let result = handle_relay_commands(
            true,
            &commands,
            |batch| {
                consulted.set(true);
                failed_relay(batch)
            },
            || {
                consulted.set(true);
                failed_admission()
            },
        );
        assert_eq!(result, Ok(()));
        assert!(!consulted.get());
    }

    #[test]
    fn active_mesh_still_fails_on_close_link_after_late_ice() {
        let commands = vec![
            MeshCommand::SendSignal {
                seat: 1,
                text: "r".repeat(178),
            },
            MeshCommand::CloseLink,
        ];
        assert_eq!(
            handle_relay_commands(true, &commands, failed_relay, failed_admission),
            Err(RoomError::Closed)
        );
    }

    #[test]
    fn precommit_send_signal_still_consults_failed_relay() {
        let commands = vec![MeshCommand::SendSignal {
            seat: 1,
            text: "r".repeat(178),
        }];
        assert_eq!(
            handle_relay_commands(false, &commands, failed_relay, failed_admission),
            Err(RoomError::Closed)
        );
    }
}
