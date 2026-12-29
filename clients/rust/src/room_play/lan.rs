use crate::{
    rooms::{LanHost, LanHostEvent, LanHostPeerId, RoomError, RoomEvent},
    wire::Codec,
};
use std::sync::{Arc, Mutex};

pub struct LanRoom {
    socket: Arc<LanHost>,
    peers: Arc<Mutex<Vec<LanHostPeerId>>>,
}
impl LanRoom {
    /// Wrap a bound LAN listener. Seats are allocated after the shared
    /// invitation is authenticated on the pinned socket.
    pub fn new(socket: LanHost) -> Self {
        Self {
            socket: Arc::new(socket),
            peers: Default::default(),
        }
    }

    pub(super) fn socket(&self) -> Arc<LanHost> {
        self.socket.clone()
    }

    pub(super) fn send(&self, seat: u8, bytes: Vec<u8>) -> Result<(), RoomError> {
        let peer = *self
            .peers
            .lock()
            .unwrap()
            .get(usize::from(
                seat.checked_sub(1).ok_or(RoomError::InvalidCommand)?,
            ))
            .ok_or(RoomError::InvalidCommand)?;
        self.socket
            .send(peer, bytes)
            .map_err(|error| RoomError::Transport(error.to_string()))
    }
    pub(super) fn start(
        &self,
        count: u8,
        ticket: String,
        emit: impl Fn(RoomEvent) -> bool + Send + 'static,
    ) -> Result<(), RoomError> {
        let socket = self.socket.clone();
        let peers = self.peers.clone();
        std::thread::Builder::new()
            .name("room-play-lan".into())
            .spawn(move || {
                let mut codec = Codec::default();
                if !emit(RoomEvent::Admitted { seat: 0 })
                    || !emit(RoomEvent::Route { direct: true })
                {
                    return;
                }
                while let Some(event) = socket.wait_event() {
                    match event {
                        LanHostEvent::Connected { .. } => continue,
                        LanHostEvent::Binary { peer, bytes } => {
                            let mut seats = peers.lock().unwrap();
                            let seat = if let Some(index) = seats.iter().position(|p| *p == peer) {
                                index + 1
                            } else {
                                let valid = seats.len() < usize::from(count) - 1
                                    && codec.decode(&bytes).is_ok_and(|m| {
                                        m["type"] == "auth"
                                            && m["protocol"] == 1
                                            && m["ticket"] == ticket
                                    });
                                if !valid {
                                    drop(seats);
                                    let _ = socket.close_peer(peer);
                                    continue;
                                }
                                seats.push(peer);
                                seats.len()
                            };
                            drop(seats);
                            if !emit(RoomEvent::Frame {
                                seat: seat as u8,
                                bytes,
                                latest: false,
                                seq: None,
                            }) {
                                return;
                            }
                        }
                        LanHostEvent::PeerClosed { peer }
                            if !peers.lock().unwrap().contains(&peer) =>
                        {
                            continue
                        }
                        _ => break,
                    }
                }
                emit(RoomEvent::Closed);
            })
            .map_err(|error| RoomError::Transport(error.to_string()))?;
        Ok(())
    }
}
impl Drop for LanRoom {
    fn drop(&mut self) {
        self.socket.request_stop();
    }
}
