//! Event-driven native room runtime for a UI-owned session.
//!
//! [`RoomSession`] owns sockets, WebRTC, deadlines, and reconnects. A native
//! UI subscribes through [`RoomEvents`] and issues [`RoomCommand`]s. Deploy
//! URLs, tickets, ICE, and TLS material stay caller-supplied. There is no
//! browser, WebView, or JS runtime.
//!
//! Lifecycle:
//! - 2-player Internet: WSS rendezvous, direct reliable/latest DataChannels,
//!   automatic WSS relay fallback, opaque JS-compatible match frames with
//!   Arena/peer-room packet sequencing
//! - LAN: pinned `wss://` with invite SHA-256 leaf DER
//! - 3–8 seats: relay, then standalone grid mesh, transfer, and election
//! - Arena Protobuf v1 behind `arena-protobuf`

use std::fmt;
use std::sync::mpsc::{self, Receiver, SyncSender};

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Session failure. Validators fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomError {
    InvalidConfig,
    InvalidCommand,
    NotReady,
    QueueFull,
    Closed,
    Protocol,
    Transport(String),
}

impl fmt::Display for RoomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid room config"),
            Self::InvalidCommand => f.write_str("invalid room command"),
            Self::NotReady => f.write_str("room not ready"),
            Self::QueueFull => f.write_str("room queue full"),
            Self::Closed => f.write_str("room closed"),
            Self::Protocol => f.write_str("room protocol error"),
            Self::Transport(err) => f.write_str(err),
        }
    }
}

impl std::error::Error for RoomError {}

/// Which transport family a session is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomKind {
    Internet,
    Lan,
    Arena,
}

/// Coarse lifecycle phase published to the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomPhase {
    Idle,
    Connecting,
    Admitted,
    Negotiating,
    Relay,
    Direct,
    Mesh,
    Closed,
}

/// UI command. Match payloads stay opaque so existing JS wire frames pass through.
#[derive(Clone, Debug, PartialEq)]
pub enum RoomCommand {
    /// Opaque peer-room / Arena match bytes.
    SendMatch(Vec<u8>),
    /// Reliable DataChannel or sequenced match frame.
    SendReliable(Vec<u8>),
    /// Latest-value DataChannel frame.
    SendLatest(Vec<u8>),
    /// Creator relay of a match frame to one guest seat.
    Relay {
        seat: u8,
        payload: Vec<u8>,
    },
    /// Mesh or control signal.
    Signal {
        seat: u8,
        text: String,
    },
    /// Start 3–8 seat mesh formation.
    BeginMesh {
        owner: u8,
        mask: u8,
    },
    /// Survival vote for host transfer.
    Vote {
        members: u16,
        report: String,
    },
    /// Creator seal of the introduction socket.
    Seal,
    /// Creator leave of one guest seat.
    Leave {
        seat: u8,
    },
    /// Arena sequenced input. Encoding requires `arena-protobuf`.
    Input(serde_json::Value),
    Reconnect,
    Close,
}

/// UI event. Payloads remain JS-interoperable bytes.
#[derive(Clone, Debug, PartialEq)]
pub enum RoomEvent {
    Phase(RoomPhase),
    Admitted {
        seat: u8,
    },
    PeerReady {
        seat: u8,
    },
    PeerClosed {
        seat: u8,
    },
    Route {
        direct: bool,
    },
    Frame {
        seat: u8,
        bytes: Vec<u8>,
        latest: bool,
        seq: Option<u64>,
    },
    Signal {
        seat: u8,
        text: String,
    },
    Host {
        seat: u8,
        generation: u64,
        tick: u64,
    },
    Linked {
        seat: u8,
    },
    Dropped {
        seat: u8,
    },
    DiscoveryAvailable,
    DiscoveryMessage(String),
    #[cfg(feature = "arena-protobuf")]
    Authority {
        kind: ArenaAuthorityKind,
        frame: serde_json::Value,
        view: Option<serde_json::Value>,
        result: Option<serde_json::Value>,
        tick: Option<u64>,
        processed_ack: Option<u64>,
        ack: Option<u64>,
        resend: Vec<Vec<u8>>,
    },
    Failed(RoomError),
    Closed,
}

/// Arena authority kind re-exported for UI switches.
#[cfg(feature = "arena-protobuf")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArenaAuthorityKind {
    Schema,
    State,
    Ack,
    Finished,
    Signal,
    Reaction,
}

#[cfg(feature = "arena-protobuf")]
pub use crate::room_arena::{
    ArenaAdapter, ArenaError, AuthorityFrame, AuthorityKind, ARENA_JSON as ARENA_JSON_ADAPTER,
    ARENA_PROTOBUF as ARENA_PROTOBUF_ADAPTER,
};
/// Shared native-room types. One definition each; modules are not re-declared.
#[cfg(feature = "native-rooms")]
pub use crate::room_clock::{
    Clock, ManualClock, MonoInstant, RoomClock, SystemClock, AUTH_TIMEOUT, DRAIN_TIMEOUT,
    GRID_CONNECT_TIMEOUT, KEEPALIVE_INTERVAL, LEASE_TIMEOUT, LIVENESS_TIMEOUT, MESH_TIMEOUT,
    OWNER_LIVENESS, RECONNECT_INITIAL, RECONNECT_MAX, START_TIMEOUT,
};
#[cfg(feature = "native-rooms")]
pub use crate::room_lan::{lan_leaf_pin, FrameCap, LanConfig, LanCore, LanServerIdentity};
#[cfg(feature = "native-rooms")]
pub use crate::room_lan::{LanLoopback, LanTransport, PlainLoopback};
#[cfg(feature = "native-rooms")]
pub use crate::room_lan_host::{
    LanHost, LanHostConfig, LanHostEvent, LanHostPeerId, LanInviteEndpoint,
};
#[cfg(feature = "native-rooms")]
pub use crate::room_mesh::{
    decode_grid_rtc, decode_rendezvous_rtc, elect_grid, encode_grid_rtc, encode_rendezvous_rtc,
    encode_vote, make_report, parse_vote, tally_votes, ChannelReliability, ElectionResult,
    GridMesh, GridPhase, LinkDriver, MeshError, PacketSeq, PeerLink, Role, SurvivalVote,
    TwoSeatLink, CHANNEL_LATEST, CHANNEL_RELIABLE,
};
#[cfg(feature = "native-rooms")]
pub use crate::room_signal::{
    decode_arena_signal, decode_frame, encode_arena_signal, encode_frame, rendezvous_config,
    RoomSignal, SignalError, SignalEvent, SignalPhase, SignalSession, TlsAttachment,
};
#[cfg(feature = "native-rooms")]
pub use crate::room_transport::{
    grid_schema, Encoding, IceConfig, IceServer, RoomConfig, RoomMode, RouteKind, TransportError,
    TransportEvent, ARENA_JSON, ARENA_PROTOBUF, MAX_SEATS, MIN_SEATS, PEER_LINK_MAX_FRAME,
    PEER_ROOM_MAX_PAYLOAD,
};

/// Blocking event receiver a native UI can wait on. Idle sessions never poll.
#[derive(Clone)]
pub struct RoomEvents {
    inner: Arc<EventHub>,
}

struct EventHub {
    queue: Mutex<std::collections::VecDeque<RoomEvent>>,
    ready: Condvar,
    closed: std::sync::atomic::AtomicBool,
    #[cfg(feature = "native-rooms")]
    command_ready: tokio::sync::Notify,
    #[cfg(feature = "native-rooms")]
    lan_wake: Mutex<Option<crate::room_lan::LanWake>>,
}

impl EventHub {
    fn new() -> Self {
        Self {
            queue: Mutex::new(std::collections::VecDeque::new()),
            ready: Condvar::new(),
            closed: false.into(),
            #[cfg(feature = "native-rooms")]
            command_ready: tokio::sync::Notify::new(),
            #[cfg(feature = "native-rooms")]
            lan_wake: Mutex::new(None),
        }
    }

    fn command_arrived(&self) {
        #[cfg(feature = "native-rooms")]
        {
            self.command_ready.notify_one();
            if let Some(wake) = self.lan_wake.lock().unwrap().as_ref() {
                wake.notify();
            }
        }
    }

    fn push(&self, event: RoomEvent) {
        let mut queue = self.queue.lock().unwrap();
        if self.is_closed() {
            return;
        }
        if queue.len() >= 256 {
            // A gap invalidates ordered frames. Preserve queued events and fail closed.
            queue.push_back(RoomEvent::Failed(RoomError::QueueFull));
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
        } else {
            queue.push_back(event);
        }
        self.ready.notify_all();
    }

    fn close(&self) {
        let _guard = self.queue.lock().unwrap();
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.ready.notify_all();
    }

    fn pop(&self) -> Option<RoomEvent> {
        self.queue.lock().ok()?.pop_front()
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl RoomEvents {
    pub fn try_recv(&self) -> Option<RoomEvent> {
        self.inner.pop()
    }

    pub fn wait(&self) -> Option<RoomEvent> {
        let queue = self.inner.queue.lock().ok()?;
        self.inner
            .ready
            .wait_while(queue, |q| q.is_empty() && !self.inner.is_closed())
            .ok()?
            .pop_front()
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<RoomEvent> {
        let queue = self.inner.queue.lock().ok()?;
        self.inner
            .ready
            .wait_timeout_while(queue, timeout, |q| q.is_empty() && !self.inner.is_closed())
            .ok()?
            .0
            .pop_front()
    }
}

/// One runtime session. Commands are queued; events are published to subscribers.
pub struct RoomSession {
    kind: RoomKind,
    commands: Option<SyncSender<CommandEnvelope>>,
    events: RoomEvents,
    worker: Option<std::thread::JoinHandle<()>>,
}

struct CommandEnvelope {
    command: RoomCommand,
    reply: SyncSender<Result<(), RoomError>>,
}

impl RoomSession {
    /// Subscribe to the session event stream. Handles are cloneable.
    pub fn subscribe(&self) -> RoomEvents {
        self.events.clone()
    }

    pub fn kind(&self) -> RoomKind {
        self.kind
    }

    /// Queue one command and wait until the worker accepts or rejects it.
    pub fn command(&self, command: RoomCommand) -> Result<(), RoomError> {
        let tx = self.commands.as_ref().ok_or(RoomError::Closed)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(CommandEnvelope {
            command,
            reply: reply_tx,
        })
        .map_err(|_| RoomError::Closed)?;
        self.events.inner.command_arrived();
        reply_rx
            .recv_timeout(Duration::from_secs(8))
            .map_err(|_| RoomError::Closed)?
    }

    pub fn send_match(&self, bytes: Vec<u8>) -> Result<(), RoomError> {
        self.command(RoomCommand::SendMatch(bytes))
    }

    pub fn send_reliable(&self, bytes: Vec<u8>) -> Result<(), RoomError> {
        self.command(RoomCommand::SendReliable(bytes))
    }

    pub fn send_latest(&self, bytes: Vec<u8>) -> Result<(), RoomError> {
        self.command(RoomCommand::SendLatest(bytes))
    }

    pub fn close(&mut self) {
        let _ = self.command(RoomCommand::Close);
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.commands.take();
        self.events.inner.command_arrived();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.events.inner.close();
    }
}

impl Drop for RoomSession {
    fn drop(&mut self) {
        let _ = self.commands.as_ref().map(|tx| {
            let (reply_tx, _) = mpsc::sync_channel(1);
            tx.send(CommandEnvelope {
                command: RoomCommand::Close,
                reply: reply_tx,
            })
        });
        self.shutdown();
    }
}

fn spawn_session(
    kind: RoomKind,
    worker: impl FnOnce(Receiver<CommandEnvelope>, Arc<EventHub>) + Send + 'static,
) -> Result<RoomSession, RoomError> {
    let hub = Arc::new(EventHub::new());
    let events = RoomEvents {
        inner: Arc::clone(&hub),
    };
    let (tx, rx) = mpsc::sync_channel(32);
    let join = std::thread::Builder::new()
        .name("native-room".into())
        .spawn(move || worker(rx, hub))
        .map_err(|_| RoomError::Transport("room worker failed".into()))?;
    Ok(RoomSession {
        kind,
        commands: Some(tx),
        events,
        worker: Some(join),
    })
}

fn reply(envelope: CommandEnvelope, result: Result<(), RoomError>) {
    let _ = envelope.reply.send(result);
}

/// Packet window matching Arena/peer-room `seq` (starts at 1, MAX_SAFE_INTEGER).
#[derive(Clone, Debug)]
pub struct PacketWindow {
    next_out: u64,
    next_in: u64,
}

impl PacketWindow {
    pub const MAX_SEQ: u64 = 9_007_199_254_740_991;

    pub fn new() -> Self {
        Self {
            next_out: 1,
            next_in: 1,
        }
    }

    pub fn next_out(&self) -> u64 {
        self.next_out
    }

    pub fn stamp_out(&mut self) -> Result<u64, RoomError> {
        if self.next_out == 0 || self.next_out > Self::MAX_SEQ {
            return Err(RoomError::Protocol);
        }
        let seq = self.next_out;
        self.next_out = self.next_out.saturating_add(1);
        Ok(seq)
    }

    pub fn accept_in(&mut self, seq: u64) -> Result<(), RoomError> {
        if seq == 0 || seq > Self::MAX_SEQ || seq != self.next_in {
            return Err(RoomError::Protocol);
        }
        self.next_in = self.next_in.saturating_add(1);
        Ok(())
    }

    pub fn observe_remote(&mut self, seq: u64) -> Result<(), RoomError> {
        if seq == 0 || seq > Self::MAX_SEQ {
            return Err(RoomError::Protocol);
        }
        if seq < self.next_in {
            return Ok(());
        }
        if seq != self.next_in {
            return Err(RoomError::Protocol);
        }
        self.next_in = self.next_in.saturating_add(1);
        Ok(())
    }
}

impl Default for PacketWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a JS-compatible packet sequence from a decoded Arena/peer-room frame.
pub fn frame_seq(frame: &serde_json::Value) -> Option<u64> {
    frame.get("seq").and_then(serde_json::Value::as_u64)
}

#[cfg(feature = "native-rooms")]
fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(feature = "native-rooms")]
impl RoomSession {
    /// Create a 2–8 seat Internet room. The caller supplies the rendezvous URL.
    pub fn create_internet(config: RoomConfig) -> Result<Self, RoomError> {
        Self::open_internet(config, true)
    }

    /// Join a 2–8 seat Internet room.
    pub fn join_internet(config: RoomConfig) -> Result<Self, RoomError> {
        Self::open_internet(config, false)
    }

    fn open_internet(config: RoomConfig, creator: bool) -> Result<Self, RoomError> {
        if config.mode != RoomMode::Rendezvous {
            return Err(RoomError::InvalidConfig);
        }
        config
            .validate(unix_now_ms())
            .map_err(|err| RoomError::Transport(err.to_string()))?;
        spawn_session(RoomKind::Internet, move |rx, hub| {
            native::run_internet(config, creator, rx, hub);
        })
    }

    /// Connect a LAN `wss://` room pinned to the invite SHA-256 leaf DER.
    pub fn connect_lan(config: LanConfig) -> Result<Self, RoomError> {
        config
            .admit()
            .map_err(|err| RoomError::Transport(err.to_string()))?;
        spawn_session(RoomKind::Lan, move |rx, hub| {
            native::run_lan(config, rx, hub);
        })
    }
}

#[cfg(all(feature = "native-rooms", feature = "arena-protobuf"))]
impl RoomSession {
    /// Ordered Protobuf v1 transport for Arena protocols that expose their own
    /// seat/clock signals. The caller owns admission and the match codec.
    pub fn connect_relay(url: String, origin: String) -> Result<Self, RoomError> {
        let parsed =
            crate::room_signal::validate_signal_url(&url).map_err(|_| RoomError::InvalidConfig)?;
        let tls =
            crate::room_signal::tls_attachment(&url, None).map_err(|_| RoomError::InvalidConfig)?;
        spawn_session(RoomKind::Arena, move |rx, hub| {
            let run = || -> Result<(), RoomError> {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| RoomError::InvalidConfig)?
                    .block_on(async {
                        let (mut socket, _) = crate::room_signal::connect_socket(
                            &url,
                            Some(&origin),
                            Encoding::StrictProtobuf,
                            &parsed,
                            &tls,
                        )
                        .await
                        .map_err(|e| RoomError::Transport(e.to_string()))?;
                        hub.push(RoomEvent::Phase(RoomPhase::Admitted));
                        native::relay(&mut socket, &rx, &hub).await
                    })
            };
            if let Err(e) = run() {
                hub.push(RoomEvent::Failed(e))
            }
            hub.push(RoomEvent::Closed);
            hub.close();
        })
    }

    /// Dial an Arena Protobuf v1 match. Internet WSS uses Mozilla WebPKI unless roots are pinned.
    pub fn connect_arena(
        url: impl Into<String>,
        match_id: impl Into<String>,
        ticket: impl Into<String>,
        tls_roots: Option<Vec<u8>>,
    ) -> Result<Self, RoomError> {
        let url = url.into();
        let match_id = match_id.into();
        let ticket = ticket.into();
        if ticket.is_empty() {
            return Err(RoomError::InvalidConfig);
        }
        spawn_session(RoomKind::Arena, move |rx, hub| {
            native::run_arena(url, match_id, ticket, tls_roots, rx, hub);
        })
    }
}

#[cfg(all(feature = "arena-protobuf", not(feature = "native-rooms")))]
impl RoomSession {
    /// Sans-I/O Arena adapter session used when native sockets are not compiled.
    pub fn arena_adapter(match_id: impl Into<String>) -> Result<Self, RoomError> {
        let match_id = match_id.into();
        spawn_session(RoomKind::Arena, move |rx, hub| {
            run_arena_adapter(match_id, rx, hub);
        })
    }
}

#[cfg(all(feature = "arena-protobuf", not(feature = "native-rooms")))]
fn run_arena_adapter(match_id: String, rx: Receiver<CommandEnvelope>, hub: Arc<EventHub>) {
    let mut adapter = ArenaAdapter::with_options(
        match_id,
        None,
        None,
        crate::room_arena::Encoding::StrictProtobuf,
    );
    hub.push(RoomEvent::Phase(RoomPhase::Idle));
    while let Ok(envelope) = rx.recv() {
        match envelope.command.clone() {
            RoomCommand::Close => {
                adapter.close();
                hub.push(RoomEvent::Closed);
                reply(envelope, Ok(()));
                break;
            }
            RoomCommand::Input(payload) => {
                let result = adapter
                    .input(payload)
                    .map(|_| ())
                    .map_err(|err| RoomError::Transport(err.to_string()));
                reply(envelope, result);
            }
            RoomCommand::SendMatch(_) | RoomCommand::SendReliable(_) => {
                reply(envelope, Err(RoomError::NotReady));
            }
            _ => reply(envelope, Err(RoomError::InvalidCommand)),
        }
    }
    hub.close();
}

#[cfg(feature = "native-rooms")]
mod native {
    use super::*;
    use crate::room_clock::SystemClock;
    use crate::room_lan::{LanConfig, LanTransport};
    use crate::room_mesh::{
        encode_vote, parse_vote, tally_votes, GridMesh, GridPhase, LinkDriver, MeshEvent, PeerLink,
        SurvivalVote,
    };
    use crate::room_signal::{
        decode_arena_signal, encode_arena_signal, SignalEvent, SignalPhase, SignalSession,
    };
    use crate::room_transport::{RouteKind, TransportEvent, MAX_SEATS};
    use std::collections::BTreeMap;
    use std::sync::mpsc::TryRecvError;

    pub fn run_internet(
        config: RoomConfig,
        creator: bool,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
    ) {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                hub.close();
                return;
            }
        };
        runtime.block_on(internet_loop(config, creator, rx, hub));
    }

    async fn internet_loop(
        config: RoomConfig,
        creator: bool,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
    ) {
        hub.push(RoomEvent::Phase(RoomPhase::Connecting));
        let mut session = match SignalSession::connect(config.clone(), creator).await {
            Ok(session) => session,
            Err(err) => {
                hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                hub.push(RoomEvent::Closed);
                hub.close();
                return;
            }
        };
        let mut state = InternetState::new(config, creator);
        loop {
            state.pump_rtc(&mut session, &hub).await;
            if state.closed {
                break;
            }
            let heartbeat = state.heartbeat;
            let link = state.link.as_ref().map(PeerLink::event_wait);
            let mesh = state.mesh.as_ref().map(GridMesh::event_wait);
            let deadline = state.mesh.as_ref().and_then(GridMesh::wait_duration);
            tokio::select! {
                biased;
                envelope = recv_async(&rx, &hub) => {
                    let Some(envelope) = envelope else { break; };
                    let close = matches!(envelope.command, RoomCommand::Close);
                    let result = state.handle_command(&mut session, envelope.command.clone(), &hub).await;
                    reply(envelope, result);
                    if close {
                        state.closed = true;
                        break;
                    }
                }
                event = session.next_event() => {
                    match event {
                        Ok(event) => state.handle_signal(event, &mut session, &hub).await,
                        Err(err) => {
                            hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                            state.closed = true;
                            break;
                        }
                    }
                }
                _ = async { if let Some(at) = heartbeat { tokio::time::sleep_until(at).await } }, if heartbeat.is_some() => {
                    // A one-way transport keepalive. No request for state or response.
                    state.keepalive();
                }
                _ = rtc_ready(link) => {}
                _ = rtc_ready(mesh) => {}
                _ = async { if let Some(wait) = deadline { tokio::time::sleep(wait).await } }, if deadline.is_some() => {}
            }
        }
        let _ = session.close().await;
        hub.push(RoomEvent::Closed);
        hub.close();
    }

    async fn rtc_ready(wait: Option<crate::room_mesh::EventWait>) {
        match wait {
            Some(wait) => wait.notified().await,
            None => std::future::pending().await,
        }
    }

    #[cfg(feature = "arena-protobuf")]
    pub(super) async fn relay(
        socket: &mut crate::room_signal::SignalSocket,
        rx: &Receiver<CommandEnvelope>,
        hub: &EventHub,
    ) -> Result<(), RoomError> {
        use crate::room_signal::SocketWait;
        while !hub.is_closed() {
            tokio::select! {
                envelope=recv_async(rx,hub)=>{
                    let Some(envelope)=envelope else{break};
                    let result=match &envelope.command{
                        RoomCommand::SendReliable(bytes)|RoomCommand::SendMatch(bytes) if (1..=16384).contains(&bytes.len())=>{
                            socket.send_binary(bytes.clone()).await.map_err(|e|RoomError::Transport(e.to_string()))
                        }
                        RoomCommand::Close=>{reply(envelope,Ok(()));break}
                        _=>Err(RoomError::InvalidCommand)
                    };
                    let failed=result.is_err();
                    reply(envelope,result);
                    if failed {break}
                }
                message=socket.next_message(None)=>match message{
                    SocketWait::Binary(bytes) if (1..=16384).contains(&bytes.len())=>hub.push(RoomEvent::Frame{seat:0,bytes,latest:false,seq:None}),
                    SocketWait::Ignore=>{},
                    SocketWait::Closed=>break,
                    _=>return Err(RoomError::Transport("invalid relay frame".into()))
                }
            }
        }
        Ok(())
    }

    async fn recv_async(rx: &Receiver<CommandEnvelope>, hub: &EventHub) -> Option<CommandEnvelope> {
        loop {
            match rx.try_recv() {
                Ok(envelope) => return Some(envelope),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => {
                    hub.command_ready.notified().await;
                }
            }
        }
    }

    struct InternetState {
        config: RoomConfig,
        creator: bool,
        seat: u8,
        phase: RoomPhase,
        route_direct: bool,
        link: Option<PeerLink>,
        mesh: Option<GridMesh<SystemClock>>,
        packets: PacketWindow,
        votes: BTreeMap<u8, SurvivalVote>,
        linked: u8,
        committed: u8,
        heartbeat: Option<tokio::time::Instant>,
        closed: bool,
        #[cfg(feature = "arena-protobuf")]
        codec: Option<arena_wire::Codec>,
    }

    impl InternetState {
        fn new(config: RoomConfig, creator: bool) -> Self {
            Self {
                seat: if creator { 0 } else { 0 },
                config,
                creator,
                phase: RoomPhase::Connecting,
                route_direct: false,
                link: None,
                mesh: None,
                packets: PacketWindow::new(),
                votes: BTreeMap::new(),
                linked: 0,
                committed: 0,
                heartbeat: None,
                closed: false,
                #[cfg(feature = "arena-protobuf")]
                codec: None,
            }
        }

        fn keepalive(&mut self) {
            if !self.route_direct {
                self.heartbeat = None;
                return;
            }
            let payload = encode_arena_signal("keepalive").expect("fixed signal");
            if let Some(mesh) = self.mesh.as_mut() {
                for seat in 0..self.config.count {
                    if seat != self.seat && mesh.mask() & (1 << seat) != 0 {
                        mesh.send(seat, &payload, true);
                    }
                }
            } else if let Some(link) = self.link.as_mut() {
                link.send(&payload, true);
            }
            self.heartbeat = Some(tokio::time::Instant::now() + KEEPALIVE_INTERVAL);
        }

        async fn pump_rtc(&mut self, session: &mut SignalSession, hub: &EventHub) {
            if let Some(link) = self.link.as_mut() {
                let _ = link.pump();
                let signals = link.drain_signals();
                let events = link.drain_events();

                for text in signals {
                    if let Err(err) = send_rtc_signal(session, &text).await {
                        hub.push(RoomEvent::Failed(err));
                    }
                }
                for event in events {
                    self.on_link_event(event, session, hub).await;
                }
            }
            if self.mesh.is_some() {
                let (signals, events, phase) = {
                    let mesh = self.mesh.as_mut().unwrap();
                    let _ = mesh.on_wakeup();
                    (mesh.drain_commands(), mesh.drain_events(), mesh.phase())
                };
                for command in signals {
                    match command {
                        crate::room_mesh::MeshCommand::SendSignal { seat, text } => {
                            let source = if self.creator { 0 } else { seat };
                            let payload = format!("edge:1:{source}:{text}");
                            let _ = self.send_mesh_text(session, seat, &payload).await;
                        }
                        crate::room_mesh::MeshCommand::CloseAdmission => {
                            self.linked |= 1 << self.seat;
                            if self.creator {
                                self.commit_mesh_if_ready(session).await;
                            } else {
                                let _ = session.send_mesh_signal(0, "linked:1").await;
                            }
                        }
                        _ => {}
                    }
                }
                for event in events {
                    if !matches!(event, MeshEvent::Route(RouteKind::Direct)) {
                        self.on_mesh_event(event, hub);
                    }
                }
                if phase == GridPhase::Relay && self.phase == RoomPhase::Mesh {
                    self.phase = RoomPhase::Relay;
                    let _ = self.broadcast_signal(session, "relay").await;
                }
            }
        }

        async fn commit_mesh_if_ready(&mut self, session: &mut SignalSession) {
            let Some(mesh) = self.mesh.as_ref() else {
                return;
            };
            if mesh.phase() != GridPhase::Direct || self.linked != mesh.mask() || self.route_direct
            {
                return;
            }
            if self.broadcast_signal(session, "direct").await.is_ok() {
                let _ = session.detach_mesh().await;
            }
        }

        async fn handle_signal(
            &mut self,
            event: SignalEvent,
            session: &mut SignalSession,
            hub: &EventHub,
        ) {
            match event {
                SignalEvent::Admitted { slot } => {
                    self.seat = slot;
                    self.phase = RoomPhase::Admitted;
                    hub.push(RoomEvent::Admitted { seat: slot });
                    hub.push(RoomEvent::Phase(self.phase));
                    if self.config.count >= 3 {
                        self.start_mesh_relay(hub);
                    }
                }
                SignalEvent::PeerReady { slot } => {
                    hub.push(RoomEvent::PeerReady { seat: slot });
                    if self.creator && self.config.count >= 3 {
                        self.start_mesh_relay(hub);
                        if let Some(mesh) = self.mesh.as_mut() {
                            let _ = mesh.admit(slot);
                        }
                    }
                }
                SignalEvent::PeerClosed { slot } => {
                    hub.push(RoomEvent::PeerClosed { seat: slot });
                    if let Some(mesh) = self.mesh.as_mut() {
                        let _ = mesh.drop_peer(slot);
                    }
                }
                SignalEvent::StartRtc { initiator } => {
                    self.phase = RoomPhase::Negotiating;
                    hub.push(RoomEvent::Phase(self.phase));
                    let mut link = PeerLink::new(
                        initiator,
                        self.config.ice.clone(),
                        false,
                        LinkDriver::Native,
                    );
                    match link.start(false) {
                        Ok(()) => {
                            for text in link.drain_signals() {
                                let _ = send_rtc_signal(session, &text).await;
                            }
                            self.link = Some(link);
                        }
                        Err(_) => {
                            let _ = session.on_rtc_closed().await;
                        }
                    }
                }
                SignalEvent::Signal { slot, text } => {
                    hub.push(RoomEvent::Signal {
                        seat: slot,
                        text: text.clone(),
                    });
                    if text.starts_with("rtc:") {
                        if let Some(link) = self.link.as_mut() {
                            let _ = link.receive_text(&text, false);
                        }
                    }
                }
                SignalEvent::MeshSignal { slot, text } => {
                    self.handle_mesh_text(slot, &text, session, hub).await;
                }
                SignalEvent::Match { slot, payload } => {
                    self.handle_match(slot, payload, session, hub).await;
                }
                SignalEvent::Route(kind) => {
                    self.route_direct = kind == RouteKind::Direct;
                    // Only full meshes have silent non-owner edges. On a
                    // two-seat channel the browser expects game frames only.
                    self.heartbeat = (self.route_direct && self.mesh.is_some())
                        .then(|| tokio::time::Instant::now() + KEEPALIVE_INTERVAL);
                    if self.route_direct {
                        if let Some(mesh) = &self.mesh {
                            self.committed = mesh.mask();
                        }
                    }
                    self.phase = if self.route_direct {
                        RoomPhase::Direct
                    } else {
                        RoomPhase::Relay
                    };
                    hub.push(RoomEvent::Route {
                        direct: self.route_direct,
                    });
                    hub.push(RoomEvent::Phase(self.phase));
                    if !self.route_direct {
                        self.link = None;
                    }
                }
                SignalEvent::Closed => {
                    self.closed = true;
                }
                SignalEvent::Failed(err) => {
                    hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                    self.closed = true;
                }
            }
        }

        async fn handle_command(
            &mut self,
            session: &mut SignalSession,
            command: RoomCommand,
            hub: &EventHub,
        ) -> Result<(), RoomError> {
            match command {
                RoomCommand::SendMatch(bytes) | RoomCommand::SendReliable(bytes) => {
                    self.send_bytes(session, bytes, false).await
                }
                RoomCommand::SendLatest(bytes) => self.send_bytes(session, bytes, true).await,
                RoomCommand::Relay { seat, payload } => session
                    .relay_match(seat, &payload)
                    .await
                    .map_err(|err| RoomError::Transport(err.to_string())),
                RoomCommand::Signal { seat, text } => {
                    self.send_mesh_text(session, seat, &text).await
                }
                RoomCommand::BeginMesh { owner, mask } => {
                    if !self.creator || owner != 0 || mask != (u8::MAX >> (8 - self.config.count)) {
                        return Err(RoomError::InvalidCommand);
                    }
                    let mesh = self.mesh.as_mut().ok_or(RoomError::NotReady)?;
                    mesh.begin_mesh(owner, mask)
                        .map_err(|err| RoomError::Transport(err.to_string()))?;
                    self.linked = 0;
                    self.phase = RoomPhase::Mesh;
                    hub.push(RoomEvent::Phase(self.phase));
                    self.broadcast_signal(session, &format!("star:{mask}"))
                        .await
                }
                RoomCommand::Vote { members, report } => {
                    let text = encode_vote(members, &report)
                        .map_err(|err| RoomError::Transport(err.to_string()))?;
                    let vote = parse_vote(&text).map_err(|_| RoomError::InvalidCommand)?;
                    let mesh = self.mesh.as_mut().ok_or(RoomError::NotReady)?;
                    if !self.route_direct
                        || members != u16::from(mesh.mask())
                        || mesh.mask() == self.committed
                    {
                        return Err(RoomError::InvalidCommand);
                    }
                    let payload =
                        encode_arena_signal(&text).map_err(|_| RoomError::InvalidCommand)?;
                    for target in 0..self.config.count {
                        if target != self.seat
                            && members & (1 << target) != 0
                            && !mesh.send(target, &payload, false)
                        {
                            return Err(RoomError::NotReady);
                        }
                    }
                    self.votes.insert(self.seat, vote);
                    self.try_elect(hub);
                    Ok(())
                }
                RoomCommand::Seal => session
                    .seal()
                    .await
                    .map_err(|err| RoomError::Transport(err.to_string())),
                RoomCommand::Leave { seat } => session
                    .leave(seat)
                    .await
                    .map_err(|err| RoomError::Transport(err.to_string())),
                RoomCommand::Input(payload) => self.send_input(session, payload).await,
                RoomCommand::Reconnect => Err(RoomError::InvalidCommand),
                RoomCommand::Close => {
                    self.closed = true;
                    Ok(())
                }
            }
        }

        async fn send_bytes(
            &mut self,
            session: &mut SignalSession,
            bytes: Vec<u8>,
            latest: bool,
        ) -> Result<(), RoomError> {
            if bytes.is_empty() {
                return Err(RoomError::InvalidCommand);
            }
            if self.route_direct {
                if let Some(mesh) = self.mesh.as_mut() {
                    let owner = mesh.owner();
                    let dest = if self.seat == owner {
                        return Self::broadcast_direct(
                            self.config.count,
                            self.seat,
                            mesh,
                            &bytes,
                            latest,
                        );
                    } else {
                        owner
                    };
                    if mesh.send(dest, &bytes, latest) {
                        return Ok(());
                    }
                    return Err(RoomError::NotReady);
                }
                if let Some(link) = self.link.as_mut() {
                    if link.send(&bytes, latest) {
                        return Ok(());
                    }
                    return Err(RoomError::NotReady);
                }
            }
            if latest {
                return Err(RoomError::InvalidCommand);
            }
            if self.creator && self.config.count > 2 {
                return Err(RoomError::InvalidCommand);
            }
            session
                .send_match(&bytes)
                .await
                .map_err(|err| RoomError::Transport(err.to_string()))
        }

        fn broadcast_direct(
            count: u8,
            local_seat: u8,
            mesh: &mut GridMesh<SystemClock>,
            bytes: &[u8],
            latest: bool,
        ) -> Result<(), RoomError> {
            let mut sent = false;
            for seat in 0..count {
                if seat == local_seat {
                    continue;
                }
                if mesh.send(seat, bytes, latest) {
                    sent = true;
                }
            }
            if sent {
                Ok(())
            } else {
                Err(RoomError::NotReady)
            }
        }

        async fn send_input(
            &mut self,
            session: &mut SignalSession,
            payload: serde_json::Value,
        ) -> Result<(), RoomError> {
            #[cfg(feature = "arena-protobuf")]
            {
                let seq = self.packets.stamp_out()?;
                let frame = serde_json::json!({
                    "type": "input",
                    "seq": seq,
                    "payload": payload
                });
                let codec = self.codec.get_or_insert_with(arena_wire::Codec::default);
                let bytes = codec.encode(&frame).map_err(|_| RoomError::Protocol)?;
                return self.send_bytes(session, bytes, false).await;
            }
            #[cfg(not(feature = "arena-protobuf"))]
            {
                let _ = (session, payload);
                Err(RoomError::InvalidCommand)
            }
        }

        async fn handle_match(
            &mut self,
            slot: u8,
            payload: Vec<u8>,
            session: &mut SignalSession,
            hub: &EventHub,
        ) {
            if let Ok(text) = decode_arena_signal(&payload) {
                if text == "keepalive" {
                    return;
                }
                if self.config.count > 2
                    && (text.starts_with("star:")
                        || text.starts_with("edge:")
                        || text == "linked:1"
                        || text == "direct"
                        || text == "relay")
                {
                    self.handle_mesh_text(slot, &text, session, hub).await;
                    return;
                }
            }
            let seq = self.decode_seq(&payload);
            if let Some(seq) = seq {
                let _ = self.packets.observe_remote(seq);
            }
            hub.push(RoomEvent::Frame {
                seat: slot,
                bytes: payload,
                latest: false,
                seq,
            });
        }

        fn decode_seq(&mut self, payload: &[u8]) -> Option<u64> {
            #[cfg(feature = "arena-protobuf")]
            {
                let codec = self.codec.get_or_insert_with(arena_wire::Codec::default);
                if let Ok(frame) = codec.decode(payload) {
                    if frame["type"] == "schema" {
                        return None;
                    }
                    return frame_seq(&frame);
                }
            }
            let _ = payload;
            None
        }

        async fn handle_mesh_text(
            &mut self,
            slot: u8,
            text: &str,
            session: &mut SignalSession,
            hub: &EventHub,
        ) {
            hub.push(RoomEvent::Signal {
                seat: slot,
                text: text.to_string(),
            });
            if let Some(mask) = text.strip_prefix("star:") {
                if self.creator {
                    return;
                }
                if let Ok(mask) = mask.parse::<u8>() {
                    self.start_mesh_relay(hub);
                    if let Some(mesh) = self.mesh.as_mut() {
                        let owner = 0;
                        let _ = mesh.begin_mesh(owner, mask);
                        self.phase = RoomPhase::Mesh;
                        hub.push(RoomEvent::Phase(self.phase));
                    }
                }
                return;
            }
            if let Some(rest) = text.strip_prefix("edge:") {
                if let Some((from, rtc)) = parse_edge(rest) {
                    if from >= self.config.count {
                        return;
                    }
                    if self.creator && from != 0 {
                        if from != slot {
                            let _ = session
                                .send_mesh_signal(from, &format!("edge:1:{slot}:{rtc}"))
                                .await;
                        }
                    } else if let Some(mesh) = self.mesh.as_mut() {
                        let source = if self.creator { slot } else { from };
                        let _ = mesh.receive_edge_signal(source, rtc);
                    }
                }
                return;
            }
            if text == "linked:1" && self.creator && slot < self.config.count {
                self.linked |= 1 << slot;
                self.commit_mesh_if_ready(session).await;
                hub.push(RoomEvent::Linked { seat: slot });
                return;
            }
            if text == "direct" {
                return;
            }
            if text == "relay" {
                self.route_direct = false;
                self.phase = RoomPhase::Relay;
                hub.push(RoomEvent::Route { direct: false });
                return;
            }
            // Election votes are accepted only on authenticated peer edges.
            let _ = session;
        }

        fn try_elect(&mut self, hub: &EventHub) {
            let events = {
                let Some(mesh) = self.mesh.as_mut() else {
                    return;
                };
                let mask = self.committed;
                if mask == 0 || mask == mesh.mask() || !self.votes.contains_key(&self.seat) {
                    return;
                }
                self.votes.retain(|seat, vote| {
                    mesh.mask() & (1 << seat) != 0 && vote.members == u16::from(mesh.mask())
                });
                match tally_votes(
                    self.config.count,
                    mask,
                    mesh.owner(),
                    self.seat,
                    &self.votes,
                    false,
                ) {
                    Ok(result) => {
                        self.committed = mesh.mask();
                        let _ = mesh.apply_election(&result);
                        mesh.drain_events()
                    }
                    Err(_) => return,
                }
            };
            for event in events {
                self.on_mesh_event(event, hub);
            }
            self.votes.clear();
        }

        fn start_mesh_relay(&mut self, hub: &EventHub) {
            if self.mesh.is_some() || self.config.count < 3 {
                return;
            }
            match GridMesh::new(
                self.config.count,
                self.seat,
                self.config.ice.clone(),
                SystemClock::new(),
                LinkDriver::Native,
            ) {
                Ok(mut mesh) => {
                    let _ = mesh.admit(self.seat);
                    if mesh.start_relay().is_ok() {
                        self.mesh = Some(mesh);
                        self.phase = RoomPhase::Relay;
                        hub.push(RoomEvent::Phase(self.phase));
                    }
                }
                Err(_) => {}
            }
        }

        async fn send_mesh_text(
            &mut self,
            session: &mut SignalSession,
            seat: u8,
            text: &str,
        ) -> Result<(), RoomError> {
            if self.config.count == 2 {
                return session
                    .on_rtc_signal(text.strip_prefix("rtc:").unwrap_or(text))
                    .await
                    .map_err(|err| RoomError::Transport(err.to_string()));
            }
            if session.phase() == SignalPhase::Relay || session.phase() == SignalPhase::Waiting {
                return session
                    .send_mesh_signal(seat, text)
                    .await
                    .map_err(|err| RoomError::Transport(err.to_string()));
            }
            let payload =
                encode_arena_signal(text).map_err(|err| RoomError::Transport(err.to_string()))?;
            self.send_bytes(session, payload, false).await
        }

        async fn broadcast_signal(
            &mut self,
            session: &mut SignalSession,
            text: &str,
        ) -> Result<(), RoomError> {
            if self.creator {
                for seat in 1..self.config.count.min(MAX_SEATS) {
                    self.send_mesh_text(session, seat, text).await?;
                }
                Ok(())
            } else {
                self.send_mesh_text(session, 0, text).await
            }
        }

        async fn on_link_event(
            &mut self,
            event: MeshEvent,
            session: &mut SignalSession,
            hub: &EventHub,
        ) {
            match event {
                // drain_signals owns transmission. The mirrored event is informational.
                MeshEvent::Signal(_) => {}
                MeshEvent::Open => {
                    let _ = session.on_rtc_open().await;
                }
                MeshEvent::Frame { bytes, latest } => {
                    if latest {
                        if let Ok(seat) = session.note_direct_activity() {
                            if decode_arena_signal(&bytes).as_deref() != Ok("keepalive") {
                                hub.push(RoomEvent::Frame {
                                    seat,
                                    bytes,
                                    latest,
                                    seq: None,
                                });
                            }
                        }
                    } else if self.route_direct || session.phase() == SignalPhase::Direct {
                        let _ = session.on_rtc_frame(&bytes).await;
                    }
                }
                MeshEvent::Closed => {
                    let _ = session.on_rtc_closed().await;
                }
                MeshEvent::Failed(err) => {
                    hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                }
                _ => {}
            }
        }

        fn on_mesh_event(&mut self, event: MeshEvent, hub: &EventHub) {
            match event {
                MeshEvent::EdgeFrame {
                    seat,
                    bytes,
                    latest,
                } => {
                    if latest && decode_arena_signal(&bytes).as_deref() == Ok("keepalive") {
                        return;
                    }
                    if !latest {
                        if let Ok(text) = decode_arena_signal(&bytes) {
                            if let Ok(vote) = parse_vote(&text) {
                                if vote.members & (1 << seat) != 0
                                    && vote.members & (1 << self.seat) != 0
                                    && vote.members & !u16::from(self.committed) == 0
                                {
                                    self.votes.insert(seat, vote);
                                    self.try_elect(hub);
                                }
                                return;
                            }
                        }
                    }
                    let seq = self.decode_seq(&bytes);
                    hub.push(RoomEvent::Frame {
                        seat,
                        bytes,
                        latest,
                        seq,
                    });
                }
                MeshEvent::Linked { seat } => hub.push(RoomEvent::Linked { seat }),
                MeshEvent::Dropped { seat } => hub.push(RoomEvent::Dropped { seat }),
                MeshEvent::Host {
                    seat,
                    generation,
                    tick,
                } => hub.push(RoomEvent::Host {
                    seat,
                    generation,
                    tick,
                }),
                MeshEvent::Route(kind) => hub.push(RoomEvent::Route {
                    direct: kind == RouteKind::Direct,
                }),
                MeshEvent::Failed(err) => {
                    hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())))
                }
                _ => {}
            }
        }
    }

    async fn send_rtc_signal(session: &mut SignalSession, text: &str) -> Result<(), RoomError> {
        if session.phase() != SignalPhase::Negotiating {
            return Ok(());
        }
        let body = text.strip_prefix("rtc:").unwrap_or(text);
        session
            .on_rtc_signal(body)
            .await
            .map_err(|err| RoomError::Transport(err.to_string()))
    }

    fn parse_edge(rest: &str) -> Option<(u8, &str)> {
        let mut parts = rest.splitn(3, ':');
        if parts.next()? != "1" {
            return None;
        }
        let seat: u8 = parts.next()?.parse().ok()?;
        let rtc = parts.next()?;
        if rtc.starts_with("rtc:") {
            Some((seat, rtc))
        } else {
            None
        }
    }

    pub fn run_lan(config: LanConfig, rx: Receiver<CommandEnvelope>, hub: Arc<EventHub>) {
        hub.push(RoomEvent::Phase(RoomPhase::Connecting));
        let mut lan = match LanTransport::connect(config) {
            Ok(lan) => lan,
            Err(err) => {
                hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                hub.push(RoomEvent::Closed);
                hub.close();
                return;
            }
        };
        *hub.lan_wake.lock().unwrap() = Some(lan.wake_handle());
        loop {
            if let Ok(envelope) = rx.try_recv() {
                let close = matches!(envelope.command, RoomCommand::Close);
                let result = match envelope.command {
                    RoomCommand::SendMatch(bytes)
                    | RoomCommand::SendReliable(bytes)
                    | RoomCommand::SendLatest(bytes) => lan
                        .send(bytes)
                        .map_err(|err| RoomError::Transport(err.to_string())),
                    RoomCommand::Input(_) => Err(RoomError::InvalidCommand),
                    RoomCommand::Reconnect => lan
                        .reconnect()
                        .map_err(|err| RoomError::Transport(err.to_string())),
                    RoomCommand::Close => {
                        lan.close();
                        Ok(())
                    }
                    _ => Err(RoomError::InvalidCommand),
                };
                let _ = envelope.reply.send(result);
                if close {
                    break;
                }
                continue;
            }
            match lan.wait_event() {
                Some(TransportEvent::Open { .. }) => {
                    hub.push(RoomEvent::Phase(RoomPhase::Admitted));
                    hub.push(RoomEvent::Admitted { seat: 0 });
                }
                Some(TransportEvent::Binary(bytes)) => {
                    hub.push(RoomEvent::Frame {
                        seat: 0,
                        bytes,
                        latest: false,
                        seq: None,
                    });
                }
                Some(TransportEvent::PeerReady { seat }) => {
                    hub.push(RoomEvent::PeerReady { seat });
                }
                Some(TransportEvent::PeerClosed { seat }) => {
                    hub.push(RoomEvent::PeerClosed { seat });
                }
                Some(TransportEvent::DiscoveryAvailable) => {
                    hub.push(RoomEvent::DiscoveryAvailable);
                }
                Some(TransportEvent::DiscoveryMessage(text)) => {
                    hub.push(RoomEvent::DiscoveryMessage(text));
                }
                Some(TransportEvent::Closed) => break,
                Some(TransportEvent::Failed(err)) => {
                    hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                    break;
                }
                Some(_) => {}
                None => {}
            }
        }
        hub.push(RoomEvent::Closed);
        hub.close();
    }

    #[cfg(feature = "arena-protobuf")]
    pub fn run_arena(
        url: String,
        match_id: String,
        ticket: String,
        tls_roots: Option<Vec<u8>>,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
    ) {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                hub.close();
                return;
            }
        };
        runtime.block_on(arena_loop(url, match_id, ticket, tls_roots, rx, hub));
    }

    #[cfg(feature = "arena-protobuf")]
    async fn arena_loop(
        url: String,
        match_id: String,
        ticket: String,
        tls_roots: Option<Vec<u8>>,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
    ) {
        hub.push(RoomEvent::Phase(RoomPhase::Connecting));
        let mut session = match crate::room_arena::io::ArenaSession::with_options(
            url,
            match_id,
            None,
            None,
            crate::room_arena::Encoding::StrictProtobuf,
            tls_roots,
        ) {
            Ok(session) => session,
            Err(err) => {
                hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                hub.push(RoomEvent::Closed);
                hub.close();
                return;
            }
        };
        if let Err(err) = session.connect(&ticket).await {
            hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
            hub.push(RoomEvent::Closed);
            hub.close();
            return;
        }
        hub.push(RoomEvent::Phase(RoomPhase::Admitted));
        loop {
            tokio::select! {
                biased;
                envelope = recv_async(&rx, &hub) => {
                    let Some(envelope) = envelope else { break; };
                    let close = matches!(envelope.command, RoomCommand::Close);
                    let result = match envelope.command.clone() {
                        RoomCommand::Input(payload) => session
                            .send_input(payload)
                            .await
                            .map(|_| ())
                            .map_err(|err| RoomError::Transport(err.to_string())),
                        RoomCommand::SendMatch(_) => Err(RoomError::InvalidCommand),
                        RoomCommand::Reconnect => session
                            .reconnect(&ticket)
                            .await
                            .map_err(|err| RoomError::Transport(err.to_string())),
                        RoomCommand::Close => {
                            session.close().await;
                            Ok(())
                        }
                        _ => Err(RoomError::InvalidCommand),
                    };
                    reply(envelope, result);
                    if close {
                        break;
                    }
                }
                frame = session.next() => {
                    match frame {
                        Ok(frame) => {
                            hub.push(RoomEvent::Authority {
                                kind: map_authority(frame.kind),
                                frame: frame.frame,
                                view: frame.view,
                                result: frame.result,
                                tick: frame.tick,
                                processed_ack: frame.processed_ack,
                                ack: frame.ack,
                                resend: frame.resend,
                            });
                        }
                        Err(err) => {
                            hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                            break;
                        }
                    }
                }
            }
        }
        hub.push(RoomEvent::Closed);
        hub.close();
    }

    #[cfg(feature = "arena-protobuf")]
    fn map_authority(kind: crate::room_arena::AuthorityKind) -> ArenaAuthorityKind {
        match kind {
            crate::room_arena::AuthorityKind::Schema => ArenaAuthorityKind::Schema,
            crate::room_arena::AuthorityKind::State => ArenaAuthorityKind::State,
            crate::room_arena::AuthorityKind::Ack => ArenaAuthorityKind::Ack,
            crate::room_arena::AuthorityKind::Finished => ArenaAuthorityKind::Finished,
            crate::room_arena::AuthorityKind::Signal => ArenaAuthorityKind::Signal,
            crate::room_arena::AuthorityKind::Reaction => ArenaAuthorityKind::Reaction,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_stream_returns_queued_events_then_ends_without_waiting() {
        let events = RoomEvents {
            inner: Arc::new(EventHub::new()),
        };
        events.inner.push(RoomEvent::Closed);
        events.inner.close();
        assert!(matches!(
            events.recv_timeout(Duration::ZERO),
            Some(RoomEvent::Closed)
        ));
        assert!(events.wait().is_none());
        assert!(events.recv_timeout(Duration::from_secs(30)).is_none());
    }

    #[test]
    fn overflow_preserves_order_and_reports_a_terminal_gap() {
        let events = RoomEvents {
            inner: Arc::new(EventHub::new()),
        };
        for seat in 0..=255 {
            events.inner.push(RoomEvent::PeerReady { seat });
        }
        events.inner.push(RoomEvent::Closed);
        for expected in 0..=255 {
            assert!(matches!(events.wait(), Some(RoomEvent::PeerReady {seat}) if seat == expected));
        }
        assert!(matches!(
            events.wait(),
            Some(RoomEvent::Failed(RoomError::QueueFull))
        ));
        assert!(events.wait().is_none());
    }

    #[test]
    fn packet_window_matches_js_safe_integer_sequence() {
        let mut window = PacketWindow::new();
        assert_eq!(window.stamp_out().unwrap(), 1);
        assert_eq!(window.stamp_out().unwrap(), 2);
        window.accept_in(1).unwrap();
        assert!(window.accept_in(3).is_err());
        window.observe_remote(2).unwrap();
        assert!(window.observe_remote(0).is_err());
        assert_eq!(
            frame_seq(&serde_json::json!({"type":"input","seq":4})),
            Some(4)
        );
    }

    #[test]
    fn room_error_display_is_stable() {
        assert_eq!(RoomError::Closed.to_string(), "room closed");
        assert_eq!(RoomPhase::Direct, RoomPhase::Direct);
        assert_eq!(RoomKind::Internet, RoomKind::Internet);
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn internet_and_lan_configs_fail_closed() {
        let bad = RoomConfig {
            origin: None,
            mode: RoomMode::Rendezvous,
            url: "ws://example.invalid/room".into(),
            release: "grid-release".into(),
            room: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            ticket: "123e4567-e89b-42d3-a456-426614174000".into(),
            count: 2,
            ice: IceConfig::lan(),
            tls_roots: None,
            encoding: Encoding::StrictProtobuf,
        };
        assert!(bad.validate(0).is_err());
        assert!(RoomSession::create_internet(bad).is_err());

        let lan = LanConfig::peer_room("wss://10.0.0.8:4433/room", Vec::new());
        assert!(lan.admit().is_err());
        assert!(RoomSession::connect_lan(lan).is_err());
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn shared_mesh_and_signal_codecs_round_trip() {
        let signal = crate::room_mesh::LinkSignal::Candidate(None);
        let encoded = encode_rendezvous_rtc(&signal).unwrap();
        assert_eq!(decode_rendezvous_rtc(&encoded).unwrap(), signal);
        let vote = encode_vote(3, "1").unwrap();
        assert_eq!(parse_vote(&vote).unwrap().members, 3);
        let frame = encode_frame(4, 1, b"hi").unwrap();
        assert_eq!(decode_frame(&frame).unwrap().payload, b"hi");
        let _ = grid_schema();
        let _ = PacketSeq::new();
        let _ = RoomClock::<SystemClock>::system();
    }

    #[cfg(feature = "arena-protobuf")]
    #[test]
    fn arena_adapter_stays_strict_protobuf() {
        let adapter = ArenaAdapter::new("table");
        assert_eq!(adapter.offer_protocols(), &[ARENA_PROTOBUF_ADAPTER]);
        assert_eq!(AuthorityKind::State, AuthorityKind::State);
    }
    #[cfg(all(feature = "native-rooms", feature = "arena-protobuf"))]
    #[test]
    fn relay_rejects_cleartext_remote_and_non_websocket_urls() {
        for url in [
            "ws://192.168.1.2/room",
            "https://example.org/room",
            "ws://example.org/room",
        ] {
            assert!(RoomSession::connect_relay(url.into(), "https://game.example".into()).is_err());
        }
    }
}
