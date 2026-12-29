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
//!
//! Existing [`RoomSession::create_internet`], [`RoomSession::join_internet`],
//! and [`RoomSession::connect_lan`] stay Auto-compatible and open immediately.
//! Policy- and invitation-aware constructors gate [`crate::room_signal::SignalSession`]
//! until event-driven LAN, then WAN, then relay/Arena evaluation permits a
//! route. Route, owner, and trust events stay separate.

use std::fmt;
use std::sync::mpsc::{self, Receiver, SyncSender};

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[cfg(feature = "native-rooms")]
use crate::room_invitation::RoomInvitation;
use crate::room_policy::{
    OwnerState, PolicyEvent, RoomPolicy, RouteState, SignalingPermission, TrustState,
};
#[cfg(feature = "native-rooms")]
use crate::room_policy::{
    CandidateKind, PolicyDecision, PolicyError, RoomPolicyEngine, RouteCandidate,
};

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
    /// Event-driven policy input. Generation 0 means the current generation.
    Policy(PolicyEvent),
    /// Grant WAN signaling permission for one seat.
    GrantSignaling {
        seat: u8,
    },
    /// Explicit ranked trust grant. Route changes never set this.
    SetRanked(bool),
    /// Explicit reward grant. Requires ranked trust.
    SetRewards(bool),
    /// Owner migration. Older generations fail closed.
    MigrateOwner {
        seat: u8,
        generation: u64,
        tick: u64,
    },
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
        /// Agreed history tail needed by a survivor behind the elected cursor.
        replay: std::collections::BTreeMap<u64, Vec<i32>>,
    },
    /// Simulation owner. Independent of route and trust.
    Owner {
        seat: u8,
        generation: u64,
    },
    /// Authority trust. Independent of the delivery route.
    Trust {
        ranked: bool,
        rewards: bool,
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

/// Caller-visible policy snapshot. Route, owner, and trust stay separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomPolicySnapshot {
    pub policy: RoomPolicy,
    pub effective: RoomPolicy,
    pub route: RouteState,
    pub owner: OwnerState,
    pub trust: TrustState,
    pub generation: u64,
    pub signaling: SignalingPermission,
}

impl RoomPolicySnapshot {
    fn legacy_auto() -> Self {
        Self {
            policy: RoomPolicy::Auto,
            effective: RoomPolicy::Auto,
            route: RouteState::idle(),
            owner: OwnerState::idle(),
            trust: TrustState::unranked(),
            generation: 1,
            signaling: SignalingPermission::Granted,
        }
    }

    fn fail_closed() -> Self {
        Self {
            policy: RoomPolicy::DirectOnly,
            effective: RoomPolicy::DirectOnly,
            route: RouteState::idle(),
            owner: OwnerState::idle(),
            trust: TrustState::unranked(),
            generation: 1,
            signaling: SignalingPermission::Denied,
        }
    }

    #[cfg(feature = "native-rooms")]
    fn from_engine(engine: &RoomPolicyEngine, gated: bool) -> Self {
        match engine.effective_policy() {
            Ok(effective) => Self {
                policy: engine.local_policy(),
                effective,
                route: engine.route().clone(),
                owner: engine.owner(),
                trust: engine.trust(),
                generation: engine.generation(),
                signaling: if gated {
                    engine.signaling_permission()
                } else {
                    SignalingPermission::Granted
                },
            },
            Err(_) => Self {
                policy: engine.local_policy(),
                effective: RoomPolicy::DirectOnly,
                route: RouteState::idle(),
                owner: engine.owner(),
                trust: engine.trust(),
                generation: engine.generation(),
                signaling: SignalingPermission::Denied,
            },
        }
    }
}

/// One runtime session. Commands are queued; events are published to subscribers.
pub struct RoomSession {
    kind: RoomKind,
    commands: Option<SyncSender<CommandEnvelope>>,
    events: RoomEvents,
    worker: Option<std::thread::JoinHandle<()>>,
    policy: Arc<Mutex<RoomPolicySnapshot>>,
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

    /// Latest route/owner/trust snapshot. Idle readers never poll the worker.
    pub fn policy_snapshot(&self) -> RoomPolicySnapshot {
        self.policy
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| RoomPolicySnapshot::fail_closed())
    }

    pub fn apply_policy_event(&self, event: PolicyEvent) -> Result<(), RoomError> {
        self.command(RoomCommand::Policy(event))
    }

    pub fn grant_signaling(&self, seat: u8) -> Result<(), RoomError> {
        self.command(RoomCommand::GrantSignaling { seat })
    }

    pub fn set_ranked(&self, ranked: bool) -> Result<(), RoomError> {
        self.command(RoomCommand::SetRanked(ranked))
    }

    pub fn set_rewards(&self, rewards: bool) -> Result<(), RoomError> {
        self.command(RoomCommand::SetRewards(rewards))
    }

    pub fn migrate_owner(&self, seat: u8, generation: u64, tick: u64) -> Result<(), RoomError> {
        self.command(RoomCommand::MigrateOwner {
            seat,
            generation,
            tick,
        })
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

#[cfg_attr(not(feature = "arena-protobuf"), allow(dead_code))]
fn spawn_session(
    kind: RoomKind,
    worker: impl FnOnce(Receiver<CommandEnvelope>, Arc<EventHub>, Arc<Mutex<RoomPolicySnapshot>>)
        + Send
        + 'static,
) -> Result<RoomSession, RoomError> {
    spawn_session_with_policy(kind, RoomPolicySnapshot::legacy_auto(), worker)
}

fn spawn_session_with_policy(
    kind: RoomKind,
    snapshot: RoomPolicySnapshot,
    worker: impl FnOnce(Receiver<CommandEnvelope>, Arc<EventHub>, Arc<Mutex<RoomPolicySnapshot>>)
        + Send
        + 'static,
) -> Result<RoomSession, RoomError> {
    let hub = Arc::new(EventHub::new());
    let events = RoomEvents {
        inner: Arc::clone(&hub),
    };
    let policy = Arc::new(Mutex::new(snapshot));
    let worker_policy = Arc::clone(&policy);
    let (tx, rx) = mpsc::sync_channel(32);
    let join = std::thread::Builder::new()
        .name("native-room".into())
        .spawn(move || worker(rx, hub, worker_policy))
        .map_err(|_| RoomError::Transport("room worker failed".into()))?;
    Ok(RoomSession {
        kind,
        commands: Some(tx),
        events,
        worker: Some(join),
        policy,
    })
}

#[cfg(feature = "native-rooms")]
fn policy_error(err: PolicyError) -> RoomError {
    RoomError::Transport(err.to_string())
}

#[cfg(feature = "native-rooms")]
fn invitation_error(err: crate::room_invitation::InvitationError) -> RoomError {
    RoomError::Transport(err.to_string())
}

#[cfg(feature = "native-rooms")]
fn decode_hex32(value: &str) -> Result<Vec<u8>, RoomError> {
    if value.len() != 64 || !value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RoomError::InvalidConfig);
    }
    let mut out = Vec::with_capacity(32);
    let bytes = value.as_bytes();
    for index in 0..32 {
        let hi = hex_nibble(bytes[index * 2])?;
        let lo = hex_nibble(bytes[index * 2 + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(feature = "native-rooms")]
fn hex_nibble(byte: u8) -> Result<u8, RoomError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(RoomError::InvalidConfig),
    }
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
        Self::open_internet_with_policy(config, creator, RoomPolicy::Auto, false, false, None)
    }

    /// Create a room that enforces `policy` and gates signaling until permitted.
    pub fn create_internet_with_policy(
        config: RoomConfig,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        Self::open_internet_with_policy(config, true, policy, false, true, None)
    }

    /// Join a room that enforces `policy` and gates signaling until permitted.
    pub fn join_internet_with_policy(
        config: RoomConfig,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        Self::open_internet_with_policy(config, false, policy, false, true, None)
    }

    /// Create from a validated invitation. Application URL adapters stay outside.
    pub fn create_internet_from_invitation(
        invitation: RoomInvitation,
        config: RoomConfig,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        Self::open_invitation_internet(invitation, config, true, policy)
    }

    /// Join from a validated invitation.
    pub fn join_internet_from_invitation(
        invitation: RoomInvitation,
        config: RoomConfig,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        Self::open_invitation_internet(invitation, config, false, policy)
    }

    fn open_invitation_internet(
        invitation: RoomInvitation,
        mut config: RoomConfig,
        creator: bool,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        invitation.validate().map_err(invitation_error)?;
        if config.room != invitation.room
            || config.ticket != invitation.ticket
            || config.count != invitation.count
            || config.release != invitation.content_release
        {
            return Err(RoomError::InvalidConfig);
        }
        config.release = invitation.content_release.clone();
        let lan = invitation_lan(&invitation)?;
        Self::open_internet_with_policy(config, creator, policy, false, true, lan)
    }

    fn open_internet_with_policy(
        config: RoomConfig,
        creator: bool,
        policy: RoomPolicy,
        ranked: bool,
        gate: bool,
        lan: Option<InvitationLan>,
    ) -> Result<Self, RoomError> {
        if config.mode != RoomMode::Rendezvous {
            return Err(RoomError::InvalidConfig);
        }
        crate::room_policy::validate_policy_for_trust(policy, ranked).map_err(policy_error)?;
        config
            .validate(unix_now_ms())
            .map_err(|err| RoomError::Transport(err.to_string()))?;
        let engine = RoomPolicyEngine::new(config.count, policy, ranked).map_err(policy_error)?;
        let snapshot = RoomPolicySnapshot::from_engine(&engine, gate);
        let view_engine = engine.clone();
        spawn_session_with_policy(RoomKind::Internet, snapshot, move |rx, hub, view| {
            native::run_internet(
                config,
                creator,
                rx,
                hub,
                view,
                SessionLaunch {
                    engine: view_engine,
                    gate,
                    lan,
                },
            );
        })
    }

    /// Connect a LAN `wss://` room pinned to the invite SHA-256 leaf DER.
    pub fn connect_lan(config: LanConfig) -> Result<Self, RoomError> {
        Self::connect_lan_with_policy(config, RoomPolicy::Auto, false)
    }

    /// Connect LAN under an explicit policy. `ServerOnly` fails closed.
    pub fn connect_lan_with_policy(
        config: LanConfig,
        policy: RoomPolicy,
        gate: bool,
    ) -> Result<Self, RoomError> {
        if policy == RoomPolicy::ServerOnly {
            return Err(RoomError::InvalidConfig);
        }
        config
            .admit()
            .map_err(|err| RoomError::Transport(err.to_string()))?;
        let engine = RoomPolicyEngine::new(2, policy, false).map_err(policy_error)?;
        let snapshot = RoomPolicySnapshot::from_engine(&engine, gate);
        spawn_session_with_policy(RoomKind::Lan, snapshot, move |rx, hub, view| {
            native::run_lan(config, rx, hub, view, engine, gate);
        })
    }

    /// Connect the first invitation LAN endpoint with the invitation fingerprint.
    pub fn connect_lan_from_invitation(
        invitation: RoomInvitation,
        policy: RoomPolicy,
    ) -> Result<Self, RoomError> {
        invitation.validate().map_err(invitation_error)?;
        let endpoint = invitation
            .lan_endpoints
            .first()
            .cloned()
            .ok_or(RoomError::InvalidConfig)?;
        let fingerprint = invitation
            .tls_fingerprint
            .as_deref()
            .ok_or(RoomError::InvalidConfig)?;
        let pin = decode_hex32(fingerprint)?;
        let mut config = LanConfig::peer_room(endpoint, pin);
        config.encoding = crate::room_transport::Encoding::StrictProtobuf;
        Self::connect_lan_with_policy(config, policy, true)
    }
}

/// Optional LAN material carried from a validated invitation.
#[cfg(feature = "native-rooms")]
#[derive(Clone)]
struct InvitationLan {
    endpoints: Vec<String>,
    pin: Vec<u8>,
}

#[cfg(feature = "native-rooms")]
fn invitation_lan(invitation: &RoomInvitation) -> Result<Option<InvitationLan>, RoomError> {
    if invitation.lan_endpoints.is_empty() {
        return Ok(None);
    }
    let fingerprint = invitation
        .tls_fingerprint
        .as_deref()
        .ok_or(RoomError::InvalidConfig)?;
    Ok(Some(InvitationLan {
        endpoints: invitation.lan_endpoints.clone(),
        pin: decode_hex32(fingerprint)?,
    }))
}

#[cfg(feature = "native-rooms")]
struct SessionLaunch {
    engine: RoomPolicyEngine,
    gate: bool,
    lan: Option<InvitationLan>,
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
        spawn_session(RoomKind::Arena, move |rx, hub, _view| {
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
        spawn_session(RoomKind::Arena, move |rx, hub, _view| {
            native::run_arena(url, match_id, ticket, tls_roots, rx, hub);
        })
    }
}

#[cfg(all(feature = "arena-protobuf", not(feature = "native-rooms")))]
impl RoomSession {
    /// Sans-I/O Arena adapter session used when native sockets are not compiled.
    pub fn arena_adapter(match_id: impl Into<String>) -> Result<Self, RoomError> {
        let match_id = match_id.into();
        spawn_session(RoomKind::Arena, move |rx, hub, _view| {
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
            RoomCommand::Policy(_)
            | RoomCommand::GrantSignaling { .. }
            | RoomCommand::SetRanked(_)
            | RoomCommand::SetRewards(_)
            | RoomCommand::MigrateOwner { .. } => {
                reply(envelope, Err(RoomError::InvalidCommand));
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
        view: Arc<Mutex<RoomPolicySnapshot>>,
        launch: SessionLaunch,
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
        let gated = launch.gate;
        let encoding = config.encoding;
        let lan_material = launch.lan.clone();
        let mut policy = PolicyCore::new(launch.engine, view, launch.gate);
        if gated {
            seed_policy_candidates(&mut policy, &config, lan_material.as_ref());
            match runtime.block_on(wait_for_route(
                &mut policy,
                &rx,
                &hub,
                lan_material.is_some(),
            )) {
                GateOutcome::Closed => {
                    hub.push(RoomEvent::Closed);
                    hub.close();
                    return;
                }
                GateOutcome::Failed(err) => {
                    hub.push(RoomEvent::Failed(err));
                    hub.push(RoomEvent::Closed);
                    hub.close();
                    return;
                }
                GateOutcome::Lan { endpoint } => {
                    let Some(lan) = lan_material else {
                        hub.push(RoomEvent::Failed(RoomError::InvalidConfig));
                        hub.push(RoomEvent::Closed);
                        hub.close();
                        return;
                    };
                    let mut lan_config = LanConfig::peer_room(endpoint, lan.pin);
                    lan_config.encoding = encoding;
                    run_lan(
                        lan_config,
                        rx,
                        hub,
                        policy.view.clone(),
                        policy.engine,
                        false,
                    );
                    return;
                }
                GateOutcome::Signal => {}
            }
        }
        runtime.block_on(internet_loop(config, creator, rx, hub, policy));
    }

    fn seed_policy_candidates(
        policy: &mut PolicyCore,
        _config: &RoomConfig,
        lan: Option<&InvitationLan>,
    ) {
        let generation = policy.engine.generation();
        if let Some(lan) = lan {
            for (index, endpoint) in lan.endpoints.iter().enumerate() {
                let last = policy.engine.apply(PolicyEvent::CandidateAvailable {
                    candidate: RouteCandidate::lan(endpoint.clone(), format!("lan{index}"), false),
                    generation,
                });
                policy.note(last);
            }
        }
        let mut last = match policy.engine.effective_policy() {
            Ok(RoomPolicy::ServerOnly) if policy.engine.trust().ranked => {
                policy.engine.apply(PolicyEvent::CandidatesSettled { generation })
            }
            Ok(RoomPolicy::ServerOnly) => policy.engine.apply(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::relay("relay"),
                generation,
            }),
            Ok(_) => policy.engine.apply(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::wan("wan", true),
                generation,
            }),
            Err(err) => PolicyDecision::Failed(err),
        };
        if lan.is_none() {
            last = policy
                .engine
                .apply(PolicyEvent::CandidatesSettled { generation });
        }
        policy.note(last);
    }

    enum GateOutcome {
        Signal,
        Lan { endpoint: String },
        Failed(RoomError),
        Closed,
    }

    async fn wait_for_route(
        policy: &mut PolicyCore,
        rx: &Receiver<CommandEnvelope>,
        hub: &Arc<EventHub>,
        can_lan: bool,
    ) -> GateOutcome {
        hub.push(RoomEvent::Phase(RoomPhase::Connecting));
        loop {
            match rx.try_recv() {
                Ok(envelope) => {
                    let close = matches!(envelope.command, RoomCommand::Close);
                    let result = policy.handle_preconnect(envelope.command.clone(), hub);
                    reply(envelope, result);
                    if close {
                        return GateOutcome::Closed;
                    }
                    continue;
                }
                Err(TryRecvError::Disconnected) => return GateOutcome::Closed,
                Err(TryRecvError::Empty) => {}
            }
            match policy.decide() {
                PolicyDecision::Selected { candidate, .. } => match candidate.kind {
                    CandidateKind::Lan if can_lan => {
                        return GateOutcome::Lan {
                            endpoint: candidate.id,
                        };
                    }
                    CandidateKind::Lan => {
                        let _ = policy.apply(
                            PolicyEvent::RouteFailed {
                                id: candidate.id,
                                generation: policy.engine.generation(),
                            },
                            hub,
                        );
                    }
                    CandidateKind::WanWebRtc => {
                        if policy.engine.signaling_allowed().is_ok() {
                            return GateOutcome::Signal;
                        }
                    }
                    CandidateKind::Relay | CandidateKind::Arena => {
                        if policy.engine.trust().ranked
                            && candidate.kind != CandidateKind::Arena
                        {
                            let _ = policy.apply(
                                PolicyEvent::RouteFailed {
                                    id: candidate.id,
                                    generation: policy.engine.generation(),
                                },
                                hub,
                            );
                            continue;
                        }
                        if policy.may_send_server() {
                            return GateOutcome::Signal;
                        }
                        return GateOutcome::Failed(policy_error(
                            PolicyError::DirectOnlyNoServerSend,
                        ));
                    }
                },
                PolicyDecision::Waiting {
                    reason: crate::room_policy::WaitReason::NoServerPathYet,
                    ..
                } if policy.may_send_server() && !policy.engine.trust().ranked => {
                    let generation = policy.engine.generation();
                    let _ = policy.apply(
                        PolicyEvent::CandidateAvailable {
                            candidate: RouteCandidate::relay("relay"),
                            generation,
                        },
                        hub,
                    );
                    continue;
                }
                PolicyDecision::Waiting { .. } | PolicyDecision::IgnoredStale => {}
                PolicyDecision::Failed(err) => return GateOutcome::Failed(policy_error(err)),
            }
            let Some(envelope) = recv_async(rx, hub).await else {
                return GateOutcome::Closed;
            };
            let close = matches!(envelope.command, RoomCommand::Close);
            let result = policy.handle_preconnect(envelope.command.clone(), hub);
            reply(envelope, result);
            if close {
                return GateOutcome::Closed;
            }
        }
    }

    async fn internet_loop(
        config: RoomConfig,
        creator: bool,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
        policy: PolicyCore,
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
        let mut state = InternetState::new(config, creator, policy);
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

    struct PolicyCore {
        engine: RoomPolicyEngine,
        view: Arc<Mutex<RoomPolicySnapshot>>,
        gate: bool,
        last: PolicyDecision,
    }

    impl PolicyCore {
        fn new(
            engine: RoomPolicyEngine,
            view: Arc<Mutex<RoomPolicySnapshot>>,
            gate: bool,
        ) -> Self {
            let mut core = Self {
                engine,
                view,
                gate,
                last: PolicyDecision::Waiting {
                    effective: RoomPolicy::Auto,
                    reason: crate::room_policy::WaitReason::CandidatesOpen,
                },
            };
            core.sync();
            core
        }

        fn sync(&mut self) {
            if let Ok(mut slot) = self.view.lock() {
                *slot = RoomPolicySnapshot::from_engine(&self.engine, self.gate);
            }
        }

        fn effective(&self) -> RoomPolicy {
            self.engine
                .effective_policy()
                .unwrap_or(RoomPolicy::DirectOnly)
        }

        fn may_send_server(&self) -> bool {
            self.engine.may_send_relay_or_server().unwrap_or(false)
        }

        fn signaling_permitted(&self) -> bool {
            !self.gate || self.engine.signaling_allowed().is_ok()
        }

        fn decide(&self) -> PolicyDecision {
            self.last.clone()
        }

        fn note(&mut self, decision: PolicyDecision) -> PolicyDecision {
            self.last = decision.clone();
            self.sync();
            decision
        }

        fn apply(&mut self, event: PolicyEvent, hub: &EventHub) -> Result<(), RoomError> {
            let before_owner = self.engine.owner();
            let before_trust = self.engine.trust();
            let decision = self.engine.apply(event);
            match self.note(decision) {
                PolicyDecision::Failed(err) => Err(policy_error(err)),
                PolicyDecision::IgnoredStale => Err(policy_error(PolicyError::StaleGeneration)),
                _ => {
                    let owner = self.engine.owner();
                    if owner != before_owner {
                        if let Some(seat) = owner.seat {
                            hub.push(RoomEvent::Owner {
                                seat,
                                generation: owner.generation,
                            });
                        }
                    }
                    if self.engine.trust() != before_trust {
                        let trust = self.engine.trust();
                        hub.push(RoomEvent::Trust {
                            ranked: trust.ranked,
                            rewards: trust.rewards,
                        });
                    }
                    Ok(())
                }
            }
        }

        fn handle_preconnect(
            &mut self,
            command: RoomCommand,
            hub: &EventHub,
        ) -> Result<(), RoomError> {
            match command {
                RoomCommand::Close => Ok(()),
                RoomCommand::Policy(event) => self.apply(event, hub),
                RoomCommand::GrantSignaling { seat } => self.apply(
                    PolicyEvent::SignalingGrant {
                        seat,
                        generation: self.engine.generation(),
                    },
                    hub,
                ),
                RoomCommand::SetRanked(ranked) => {
                    self.engine
                        .set_ranked(ranked, self.engine.generation())
                        .map_err(policy_error)?;
                    let generation = self.engine.generation();
                    let decision = self.engine.apply(PolicyEvent::CandidatesSettled { generation });
                    let _ = self.note(decision);
                    let trust = self.engine.trust();
                    hub.push(RoomEvent::Trust {
                        ranked: trust.ranked,
                        rewards: trust.rewards,
                    });
                    Ok(())
                }
                RoomCommand::SetRewards(rewards) => {
                    self.engine
                        .set_rewards(rewards, self.engine.generation())
                        .map_err(policy_error)?;
                    self.sync();
                    let trust = self.engine.trust();
                    hub.push(RoomEvent::Trust {
                        ranked: trust.ranked,
                        rewards: trust.rewards,
                    });
                    Ok(())
                }
                RoomCommand::MigrateOwner {
                    seat,
                    generation,
                    tick: _,
                } => {
                    self.engine
                        .migrate_owner(seat, generation)
                        .map_err(policy_error)?;
                    self.sync();
                    hub.push(RoomEvent::Owner { seat, generation });
                    Ok(())
                }
                _ => Err(RoomError::NotReady),
            }
        }
    }

    const MAX_CUTOVER_FRAMES: usize = 64;

    struct CutoverFrame {
        members: u16,
        seat: u8,
        bytes: Vec<u8>,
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
        cutover_frames: Vec<CutoverFrame>,
        linked: u8,
        committed: u8,
        heartbeat: Option<tokio::time::Instant>,
        closed: bool,
        policy: PolicyCore,
        #[cfg(feature = "arena-protobuf")]
        codec: Option<arena_wire::Codec>,
    }

    impl InternetState {
        fn new(config: RoomConfig, creator: bool, policy: PolicyCore) -> Self {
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
                cutover_frames: Vec::new(),
                linked: 0,
                committed: 0,
                heartbeat: None,
                closed: false,
                policy,
                #[cfg(feature = "arena-protobuf")]
                codec: None,
            }
        }

        fn fail_direct_only(&mut self, hub: &EventHub) {
            hub.push(RoomEvent::Failed(policy_error(PolicyError::NoDirectRoute)));
            self.closed = true;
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
                    if !self.policy.may_send_server() {
                        self.fail_direct_only(hub);
                    } else {
                        self.phase = RoomPhase::Relay;
                        let _ = self.broadcast_signal(session, "relay").await;
                    }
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
                    let effective = self.policy.effective();
                    if effective == RoomPolicy::ServerOnly {
                        let _ = session.on_rtc_closed().await;
                        return;
                    }
                    if self.policy.gate && !self.policy.signaling_permitted() {
                        hub.push(RoomEvent::Failed(policy_error(
                            PolicyError::SignalingBeforePermission,
                        )));
                        self.closed = true;
                        return;
                    }
                    let mut ice = self.config.ice.clone();
                    let relay_only = if effective == RoomPolicy::DirectOnly {
                        ice.relay_only = false;
                        false
                    } else {
                        ice.relay_only || effective == RoomPolicy::ServerOnly
                    };
                    let mut link = PeerLink::new(
                        initiator,
                        ice,
                        relay_only,
                        LinkDriver::Native,
                    );
                    link.set_policy(effective);
                    link.set_signaling_allowed(self.policy.signaling_permitted());
                    match link.start(false) {
                        Ok(()) => {
                            for text in link.drain_signals() {
                                let _ = send_rtc_signal(session, &text).await;
                            }
                            self.link = Some(link);
                        }
                        Err(_) => {
                            if effective == RoomPolicy::DirectOnly {
                                self.fail_direct_only(hub);
                            } else {
                                let _ = session.on_rtc_closed().await;
                            }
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
                    if kind == RouteKind::Relay && !self.policy.may_send_server() {
                        self.fail_direct_only(hub);
                        return;
                    }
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
                RoomCommand::Relay { seat, payload } => {
                    if !self.policy.may_send_server() {
                        return Err(policy_error(PolicyError::DirectOnlyNoServerSend));
                    }
                    session
                        .relay_match(seat, &payload)
                        .await
                        .map_err(|err| RoomError::Transport(err.to_string()))
                }
                RoomCommand::Signal { seat, text } => {
                    self.send_mesh_text(session, seat, &text).await
                }
                RoomCommand::BeginMesh { owner, mask } => {
                    if !self.creator || owner != 0 || mask != (u8::MAX >> (8 - self.config.count)) {
                        return Err(RoomError::InvalidCommand);
                    }
                    if !self.policy.effective().allows_direct() {
                        return Err(policy_error(PolicyError::NoPermittedRoute));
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
                RoomCommand::Policy(event) => {
                    if let PolicyEvent::MemberPolicy { seat, policy, .. } = event {
                        if let Some(mesh) = self.mesh.as_mut() {
                            mesh.set_member_policy(seat, policy)
                                .map_err(|err| RoomError::Transport(err.to_string()))?;
                        }
                    }
                    self.policy.apply(event, hub)
                }
                RoomCommand::GrantSignaling { seat } => {
                    self.policy.handle_preconnect(RoomCommand::GrantSignaling { seat }, hub)?;
                    if let Some(link) = self.link.as_mut() {
                        link.set_signaling_allowed(self.policy.signaling_permitted());
                    }
                    Ok(())
                }
                RoomCommand::SetRanked(ranked) => {
                    self.policy
                        .handle_preconnect(RoomCommand::SetRanked(ranked), hub)
                }
                RoomCommand::SetRewards(rewards) => {
                    self.policy
                        .handle_preconnect(RoomCommand::SetRewards(rewards), hub)
                }
                RoomCommand::MigrateOwner {
                    seat,
                    generation,
                    tick,
                } => {
                    if let Some(mesh) = self.mesh.as_mut() {
                        mesh.migrate_owner(seat, generation, tick)
                            .map_err(|err| RoomError::Transport(err.to_string()))?;
                    }
                    self.policy.handle_preconnect(
                        RoomCommand::MigrateOwner {
                            seat,
                            generation,
                            tick,
                        },
                        hub,
                    )?;
                    hub.push(RoomEvent::Host {
                        seat,
                        generation,
                        tick,
                        replay: Default::default(),
                    });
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
            if !self.policy.may_send_server() {
                return Err(policy_error(PolicyError::DirectOnlyNoServerSend));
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
                if !self.policy.may_send_server() {
                    self.fail_direct_only(hub);
                    return;
                }
                self.route_direct = false;
                self.phase = RoomPhase::Relay;
                hub.push(RoomEvent::Route { direct: false });
                return;
            }
            // Election votes are accepted only on authenticated peer edges.
            let _ = session;
        }

        fn try_elect(&mut self, hub: &EventHub) {
            let (events, mut replay) = {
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
                        if let Err(error) = mesh.apply_election(&result) {
                            hub.push(RoomEvent::Failed(RoomError::Transport(error.to_string())));
                            return;
                        }
                        self.committed = mesh.mask();
                        (mesh.drain_events(), result.rows)
                    }
                    Err(_) => return,
                }
            };
            for event in events {
                if matches!(&event, MeshEvent::Host { .. }) {
                    self.on_mesh_event_with_replay(event, hub, std::mem::take(&mut replay));
                } else {
                    self.on_mesh_event(event, hub);
                }
            }
            self.votes.clear();
            for frame in std::mem::take(&mut self.cutover_frames) {
                if frame.members == u16::from(self.committed) {
                    self.publish_mesh_frame(frame.seat, frame.bytes, false, hub);
                }
            }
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
                    let effective = self.policy.effective();
                    mesh.set_policy(effective);
                    let _ = mesh.admit(self.seat);
                    let started = if effective == RoomPolicy::DirectOnly {
                        mesh.start_direct()
                    } else {
                        mesh.start_relay()
                    };
                    if started.is_ok() {
                        self.mesh = Some(mesh);
                        self.phase = if effective == RoomPolicy::DirectOnly {
                            RoomPhase::Mesh
                        } else {
                            RoomPhase::Relay
                        };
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
                    if self.policy.effective() == RoomPolicy::DirectOnly {
                        self.fail_direct_only(hub);
                    } else {
                        let _ = session.on_rtc_closed().await;
                    }
                }
                MeshEvent::Failed(err) => {
                    hub.push(RoomEvent::Failed(RoomError::Transport(err.to_string())));
                }
                _ => {}
            }
        }

        fn publish_mesh_frame(&mut self, seat: u8, bytes: Vec<u8>, latest: bool, hub: &EventHub) {
            let seq = self.decode_seq(&bytes);
            hub.push(RoomEvent::Frame {
                seat,
                bytes,
                latest,
                seq,
            });
        }

        fn on_mesh_event(&mut self, event: MeshEvent, hub: &EventHub) {
            self.on_mesh_event_with_replay(event, hub, Default::default());
        }

        fn on_mesh_event_with_replay(
            &mut self,
            event: MeshEvent,
            hub: &EventHub,
            replay: std::collections::BTreeMap<u64, Vec<i32>>,
        ) {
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
                    if !latest {
                        if let Some(vote) = self.votes.get(&seat) {
                            // The vote follows the sender's last old-authority frame
                            // on this reliable edge. A faster survivor may already send
                            // new frames while local quorum is still being assembled.
                            if self.cutover_frames.len() >= MAX_CUTOVER_FRAMES {
                                hub.push(RoomEvent::Failed(RoomError::QueueFull));
                                self.closed = true;
                            } else {
                                self.cutover_frames.push(CutoverFrame {
                                    members: vote.members,
                                    seat,
                                    bytes,
                                });
                            }
                            return;
                        }
                    }
                    self.publish_mesh_frame(seat, bytes, latest, hub);
                }
                MeshEvent::Linked { seat } => hub.push(RoomEvent::Linked { seat }),
                MeshEvent::Dropped { seat } => hub.push(RoomEvent::Dropped { seat }),
                MeshEvent::Host {
                    seat,
                    generation,
                    tick,
                } => {
                    hub.push(RoomEvent::Host {
                        seat,
                        generation,
                        tick,
                        replay,
                    });
                    if self
                        .policy
                        .engine
                        .migrate_owner(seat, generation)
                        .is_ok()
                    {
                        self.policy.sync();
                        hub.push(RoomEvent::Owner { seat, generation });
                    }
                }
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

    pub fn run_lan(
        config: LanConfig,
        rx: Receiver<CommandEnvelope>,
        hub: Arc<EventHub>,
        view: Arc<Mutex<RoomPolicySnapshot>>,
        engine: RoomPolicyEngine,
        gate: bool,
    ) {
        let mut policy = PolicyCore::new(engine, view, gate);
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
                    other => policy.handle_preconnect(other, &hub),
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

    #[cfg(feature = "native-rooms")]
    fn policy_config() -> RoomConfig {
        RoomConfig {
            origin: None,
            mode: RoomMode::Rendezvous,
            url: "ws://127.0.0.1:9/room".into(),
            release: "grid-release".into(),
            room: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            ticket: "123e4567-e89b-42d3-a456-426614174000".into(),
            count: 2,
            ice: IceConfig::lan(),
            tls_roots: None,
            encoding: Encoding::StrictProtobuf,
        }
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn legacy_constructors_still_validate_without_policy_args() {
        assert!(RoomSession::create_internet(policy_config()).is_ok());
        let mut session = RoomSession::create_internet(policy_config()).unwrap();
        session.close();
        assert!(RoomSession::connect_lan_with_policy(
            LanConfig::peer_room("wss://10.0.0.8:4433/room", Vec::new()),
            RoomPolicy::ServerOnly,
            false,
        )
        .is_err());
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn gated_policy_session_does_not_signal_before_permission() {
        let mut session =
            RoomSession::create_internet_with_policy(policy_config(), RoomPolicy::Auto).unwrap();
        let events = session.subscribe();
        let first = events
            .recv_timeout(Duration::from_millis(400))
            .expect("connecting phase");
        assert!(matches!(first, RoomEvent::Phase(RoomPhase::Connecting)));
        if let Some(event) = events.recv_timeout(Duration::from_millis(250)) {
            panic!("signaling opened before permission: {event:?}");
        }
        assert_eq!(
            session.policy_snapshot().signaling,
            SignalingPermission::Unknown
        );
        session.close();
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn invitation_constructors_fail_closed_and_keep_trust_separate() {
        let invitation = RoomInvitation::new(
            2,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "00000000-0000-0000-0000-000000000000",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        assert!(invitation.is_err());

        let invitation = RoomInvitation::new(
            2,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "123e4567-e89b-42d3-a456-426614174000",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let mut config = policy_config();
        config.release = invitation.content_release.clone();
        assert!(RoomSession::create_internet_from_invitation(
            invitation.clone(),
            config.clone(),
            RoomPolicy::DirectOnly,
        )
        .is_ok());
        let mut session = RoomSession::create_internet_from_invitation(
            invitation,
            config,
            RoomPolicy::Auto,
        )
        .unwrap();
        session.migrate_owner(1, 2, 7).unwrap();
        let snap = session.policy_snapshot();
        assert_eq!(snap.owner.seat, Some(1));
        assert_eq!(snap.owner.generation, 2);
        assert!(!snap.trust.ranked);
        assert!(session.migrate_owner(0, 1, 8).is_err());
        session.set_ranked(true).unwrap();
        assert!(session.policy_snapshot().trust.ranked);
        assert_eq!(session.policy_snapshot().route.kind, None);
        session.close();
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn lan_candidate_beats_wan_before_signaling_opens() {
        let invitation = RoomInvitation::new(
            2,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "123e4567-e89b-42d3-a456-426614174000",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap()
        .with_lan(
            vec!["wss://10.0.0.8:4433/room".into()],
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
        )
        .unwrap();
        let mut config = policy_config();
        config.release = invitation.content_release.clone();
        let mut session =
            RoomSession::create_internet_from_invitation(invitation, config, RoomPolicy::Auto)
                .unwrap();
        session
            .apply_policy_event(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::lan("wss://10.0.0.8:4433/room", "en0", true),
                generation: 1,
            })
            .unwrap();
        let snap = session.policy_snapshot();
        assert_eq!(snap.route.kind, Some(CandidateKind::Lan));
        assert!(!snap.trust.ranked);
        session.close();
    }

    #[cfg(feature = "native-rooms")]
    fn invitation_session(policy: RoomPolicy) -> RoomSession {
        let invitation = RoomInvitation::new(
            2,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "123e4567-e89b-42d3-a456-426614174000",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let mut config = policy_config();
        config.release = invitation.content_release.clone();
        RoomSession::create_internet_from_invitation(invitation, config, policy).unwrap()
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn ranked_routing_fails_closed_without_anonymous_relay() {
        let mut session = invitation_session(RoomPolicy::Auto);
        session.set_ranked(true).unwrap();
        let snap = session.policy_snapshot();
        assert!(snap.trust.ranked);
        assert_eq!(snap.route.kind, None);
        assert_ne!(snap.route.kind, Some(CandidateKind::Relay));
        assert_ne!(snap.route.kind, Some(CandidateKind::Lan));
        assert_ne!(snap.route.kind, Some(CandidateKind::WanWebRtc));
        let _ = session.apply_policy_event(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-b"),
            generation: 1,
        });
        assert_ne!(
            session.policy_snapshot().route.kind,
            Some(CandidateKind::Relay)
        );
        let _ = session.apply_policy_event(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        });
        let snap = session.policy_snapshot();
        assert_ne!(snap.route.kind, Some(CandidateKind::Relay));
        if snap.route.kind.is_some() {
            assert_eq!(snap.route.kind, Some(CandidateKind::Arena));
        }
        assert!(snap.trust.ranked);
        assert!(!snap.trust.rewards);
        session.close();
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn incompatible_policy_and_errors_fail_closed() {
        let mut session = invitation_session(RoomPolicy::Auto);
        session
            .apply_policy_event(PolicyEvent::MemberPolicy {
                seat: 1,
                policy: RoomPolicy::DirectOnly,
                generation: 1,
            })
            .unwrap();
        assert_eq!(
            session.policy_snapshot().effective,
            RoomPolicy::DirectOnly
        );
        assert!(session
            .apply_policy_event(PolicyEvent::MemberPolicy {
                seat: 0,
                policy: RoomPolicy::ServerOnly,
                generation: 1,
            })
            .is_err());
        let snap = session.policy_snapshot();
        assert_eq!(snap.route.kind, None);
        assert_ne!(snap.effective, RoomPolicy::Auto);
        assert_eq!(snap.signaling, SignalingPermission::Denied);
        assert!(session.grant_signaling(0).is_err());
        session.close();
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn trust_and_authority_stay_separate_from_route_hints() {
        let mut routed = invitation_session(RoomPolicy::Auto);
        routed
            .apply_policy_event(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::arena("arena-a"),
                generation: 1,
            })
            .unwrap();
        let snap = routed.policy_snapshot();
        assert_eq!(snap.route.kind, Some(CandidateKind::Arena));
        assert!(!snap.trust.ranked);
        assert!(!snap.trust.rewards);
        routed.close();

        let mut trusted = invitation_session(RoomPolicy::Auto);
        trusted.set_ranked(true).unwrap();
        let snap = trusted.policy_snapshot();
        assert!(snap.trust.ranked);
        assert!(!snap.trust.rewards);
        assert_eq!(snap.route.kind, None);
        trusted.close();
    }
}
