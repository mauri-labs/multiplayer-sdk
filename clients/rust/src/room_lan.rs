//! Standalone LAN pinned TLS 1.3 WebSocket transport.
//!
//! LAN rooms speak `wss://` only. Clients pin the invite SHA-256 of the
//! leaf certificate DER through
//! [`room_transport::tls::lan_leaf_pin_tls13_client_config`]. rustls still
//! verifies handshake signatures with the leaf public key. There is no
//! public-CA fallback, no verification bypass, and no unencrypted `ws://`
//! downgrade. The unencrypted native loopback channel is not reused here.
//!
//! Send, receive, close, and reconnect are event-driven. Callers wait on
//! [`LanTransport::wait_event`] for a network event, an external command or
//! session-shutdown wake, or the nearest known deadline, and never idle-poll.
//! Frame caps are 16 KiB (peer-room) or 64 KiB (peer-link). Pending queues
//! hold at most 32 frames. Dead peers and reconnect deadlines use
//! [`room_clock::RoomClock`]. Platform DNS-SD hooks implement
//! [`room_transport::LanDiscoveryHook`] and carry no game logic.

use crate::room_clock::{
    Clock, Deadline, MonoInstant, RoomClock, SystemClock, TimerId, TimerKind, GRID_CONNECT_TIMEOUT,
};
use crate::room_transport::{
    accept_protocol, decode_sha256_der_pin, encode_sha256_der_pin, offer_protocols,
    validate_discovery_envelope, validate_lan_tls_material, validate_lan_url,
    validate_peer_link_frame, validate_peer_room_frame, BoundedQueue, DiscoveryAdvertisement,
    Encoding, LanDiscoveryHook, ParsedRoomUrl, TransportError, TransportEvent, PEER_LINK_MAX_FRAME,
    PEER_ROOM_MAX_PAYLOAD,
};
use std::time::Duration;

/// LAN pending queue depth, matching [`room_transport::PENDING_QUEUE`].
pub const LAN_PENDING_QUEUE: usize = crate::room_transport::PENDING_QUEUE;

/// Connect one-shot identity inside [`RoomClock`].
const CONNECT_TIMER: u32 = 1;
/// Write stall identity inside [`RoomClock`].
const WRITE_TIMER: u32 = 2;

/// Payload cap for a LAN WebSocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameCap {
    /// Peer-room / Arena admission frames (`16 KiB`).
    PeerRoom,
    /// Peer-link reliable frames (`64 KiB`).
    PeerLink,
}

impl FrameCap {
    pub fn max_bytes(self) -> usize {
        match self {
            Self::PeerRoom => PEER_ROOM_MAX_PAYLOAD,
            Self::PeerLink => PEER_LINK_MAX_FRAME,
        }
    }

    pub fn validate(self, bytes: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::PeerRoom => validate_peer_room_frame(bytes),
            Self::PeerLink => validate_peer_link_frame(bytes),
        }
    }
}

/// Caller-supplied LAN socket configuration. The invite SHA-256 leaf DER pin is mandatory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanConfig {
    pub url: String,
    /// Invite/JS base64 SHA-256 of leaf DER, or the raw 32-byte digest.
    pub tls_roots: Vec<u8>,
    pub encoding: Encoding,
    pub frame_cap: FrameCap,
    pub auto_reconnect: bool,
    /// Optional origin port for interoperating with the game's loopback UI.
    /// Does not change the peer URL, TLS pin or Protobuf negotiation.
    pub loopback_origin_port: Option<std::num::NonZeroU16>,
}

impl LanConfig {
    pub fn peer_room(url: impl Into<String>, tls_roots: Vec<u8>) -> Self {
        Self {
            url: url.into(),
            tls_roots,
            encoding: Encoding::StrictProtobuf,
            frame_cap: FrameCap::PeerRoom,
            auto_reconnect: true,
            loopback_origin_port: None,
        }
    }

    pub fn peer_link(url: impl Into<String>, tls_roots: Vec<u8>) -> Self {
        Self {
            url: url.into(),
            tls_roots,
            encoding: Encoding::StrictProtobuf,
            frame_cap: FrameCap::PeerLink,
            auto_reconnect: true,
            loopback_origin_port: None,
        }
    }

    /// Admit a pinned LAN URL and leaf pin. Unencrypted URLs fail closed.
    pub fn admit(&self) -> Result<ParsedRoomUrl, TransportError> {
        let parsed = validate_lan_url(&self.url)?;
        let _ = lan_leaf_pin(&self.tls_roots)?;
        Ok(parsed)
    }

    /// Invite-compatible base64 SHA-256 leaf DER pin used for TLS.
    pub fn leaf_pin(&self) -> Result<String, TransportError> {
        lan_leaf_pin(&self.tls_roots)
    }
}

/// Decode invite/raw SHA-256 leaf DER pin material. Dedicated CA roots are not a LAN pin.
pub fn lan_leaf_pin(material: &[u8]) -> Result<String, TransportError> {
    if material.is_empty() {
        return Err(TransportError::MissingTlsRoots);
    }
    validate_lan_tls_material(material)?;
    if material.len() == 32 {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(material);
        return Ok(encode_sha256_der_pin(&digest));
    }
    let text = std::str::from_utf8(material).map_err(|_| TransportError::InvalidTlsRoots)?;
    decode_sha256_der_pin(text.trim())?;
    Ok(text.trim().to_string())
}

/// Dedicated server identity for the loopback helper. Not a public CA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanServerIdentity {
    pub cert_chain: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// Action produced by the sans-I/O LAN session after a wakeup or command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LanAction {
    Connect,
    Send(Vec<u8>),
    SendKeepalive,
    Close,
    Reconnect,
}

/// Sans-I/O LAN session: queues, peer watch, reconnect, and wakeup readiness.
#[derive(Debug)]
pub struct LanCore<C: Clock> {
    config: LanConfig,
    clock: RoomClock<C>,
    outbound: BoundedQueue<Vec<u8>>,
    inbound: BoundedQueue<TransportEvent>,
    open: bool,
    closed: bool,
    connecting: bool,
    connect_timer: Option<TimerId>,
    protocol: Option<String>,
    discovery: Option<DiscoveryAdvertisement>,
}

impl LanCore<SystemClock> {
    pub fn system(config: LanConfig) -> Result<Self, TransportError> {
        Self::new(config, SystemClock::new())
    }
}

impl<C: Clock> LanCore<C> {
    pub fn new(config: LanConfig, clock: C) -> Result<Self, TransportError> {
        config.admit()?;
        Ok(Self {
            config,
            clock: RoomClock::new(clock),
            outbound: BoundedQueue::pending(),
            inbound: BoundedQueue::pending(),
            open: false,
            closed: false,
            connecting: false,
            connect_timer: None,
            protocol: None,
            discovery: None,
        })
    }

    pub fn config(&self) -> &LanConfig {
        &self.config
    }

    pub fn clock(&self) -> &RoomClock<C> {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut RoomClock<C> {
        &mut self.clock
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn is_connecting(&self) -> bool {
        self.connecting
    }

    /// True only while a reconnect deadline is armed. Backoff stays `active`
    /// after the timer fires, so callers must not treat that flag as "wait".
    pub fn waiting_for_reconnect(&self) -> bool {
        self.clock.reconnect().timer().is_some()
    }

    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    pub fn pending_outbound(&self) -> usize {
        self.outbound.len()
    }

    pub fn pending_inbound(&self) -> usize {
        self.inbound.len()
    }

    /// Next deadline the caller must wake for. `None` is idle: wait only for I/O.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.closed && !self.clock.reconnect().is_active() {
            return None;
        }
        self.clock.next_wakeup()
    }

    pub fn wait_duration(&self) -> Option<Duration> {
        let due = self.next_wakeup()?;
        let now = self.clock.now();
        Some(if due <= now {
            Duration::ZERO
        } else {
            now.duration_until(due)
        })
    }

    pub fn start_connect(&mut self) -> Result<LanAction, TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        self.connecting = true;
        self.open = false;
        self.arm_connect()?;
        Ok(LanAction::Connect)
    }

    pub fn send(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        self.config.frame_cap.validate(&bytes)?;
        self.outbound.try_push(bytes)
    }

    pub fn pop_outbound(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop()
    }

    pub fn pop_event(&mut self) -> Option<TransportEvent> {
        self.inbound.pop()
    }

    pub fn on_open(&mut self, selected: Option<&str>) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        let protocol = accept_protocol(self.config.encoding, selected)?.to_string();
        self.cancel_connect();
        self.connecting = false;
        self.open = true;
        self.protocol = Some(protocol.clone());
        self.clock.reconnect_succeeded();
        self.clock
            .attach_peer()
            .map_err(|_| TransportError::QueueFull)?;
        self.push_event(TransportEvent::Open { protocol })?;
        self.push_event(TransportEvent::PeerReady { seat: 0 })?;
        Ok(())
    }

    pub fn on_binary(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        if self.closed || !self.open {
            return Err(TransportError::Closed);
        }
        self.config.frame_cap.validate(&bytes)?;
        self.clock
            .note_peer_activity()
            .map_err(|_| TransportError::QueueFull)?;
        self.push_event(TransportEvent::Binary(bytes))
    }

    pub fn on_peer_activity(&mut self) -> Result<(), TransportError> {
        if !self.open {
            return Ok(());
        }
        self.clock
            .note_peer_activity()
            .map_err(|_| TransportError::QueueFull)
    }

    pub fn on_socket_closed(&mut self) -> Result<(), TransportError> {
        if self.closed {
            return Ok(());
        }
        self.drop_socket();
        let queued = self.push_event(TransportEvent::PeerClosed { seat: 0 });
        if self.config.auto_reconnect {
            self.clock
                .arm_reconnect()
                .map_err(|_| TransportError::QueueFull)?;
            queued
        } else {
            self.finish_closed()?;
            queued
        }
    }

    pub fn request_reconnect(&mut self) -> Result<LanAction, TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        self.drop_socket();
        self.clock.stop_reconnect();
        self.start_connect()
    }

    pub fn close(&mut self) -> Result<LanAction, TransportError> {
        self.clock.stop_reconnect();
        self.drop_socket();
        self.closed = true;
        self.outbound.clear();
        let _ = self.push_event(TransportEvent::Closed);
        Ok(LanAction::Close)
    }

    /// Fire due timers. Returns I/O actions; never invents a poll wakeup.
    pub fn drain_due(&mut self) -> Vec<LanAction> {
        let fired = self.clock.drain_due();
        let mut actions = Vec::new();
        for deadline in fired {
            if let Some(action) = self.on_deadline(deadline) {
                actions.push(action);
            }
        }
        actions
    }

    pub fn attach_discovery(
        &mut self,
        topic: &str,
    ) -> Result<DiscoveryAdvertisement, TransportError> {
        let advertisement = DiscoveryAdvertisement::from_topic(topic)?;
        self.discovery = Some(advertisement.clone());
        Ok(advertisement)
    }

    pub fn on_discovery_available(&mut self) -> Result<(), TransportError> {
        if self.discovery.is_none() {
            return Err(TransportError::InvalidDiscovery);
        }
        self.push_event(TransportEvent::DiscoveryAvailable)
    }

    pub fn on_discovery_message(&mut self, ascii_envelope: &str) -> Result<(), TransportError> {
        if self.discovery.is_none() {
            return Err(TransportError::InvalidDiscovery);
        }
        validate_discovery_envelope(ascii_envelope)?;
        self.push_event(TransportEvent::DiscoveryMessage(ascii_envelope.to_string()))
    }

    pub fn start_discovery<H: LanDiscoveryHook>(
        &mut self,
        hook: &mut H,
        topic: &str,
    ) -> Result<(), TransportError> {
        let advertisement = self.attach_discovery(topic)?;
        hook.start(&advertisement, Box::new(|| {}), Box::new(|_| {}))
    }

    fn on_deadline(&mut self, deadline: Deadline) -> Option<LanAction> {
        match deadline.kind {
            TimerKind::Keepalive if self.open => {
                let _ = self.clock.rearm_keepalive();
                Some(LanAction::SendKeepalive)
            }
            TimerKind::Liveness => {
                self.drop_socket();
                let _ = self.push_event(TransportEvent::PeerClosed { seat: 0 });
                if self.config.auto_reconnect && !self.closed {
                    let _ = self.clock.arm_reconnect();
                    Some(LanAction::Close)
                } else {
                    let _ = self.finish_closed();
                    Some(LanAction::Close)
                }
            }
            TimerKind::Reconnect => self.start_connect().ok(),
            TimerKind::Custom(CONNECT_TIMER) if self.connecting => {
                self.connect_timer = None;
                self.connecting = false;
                let _ = self.push_event(TransportEvent::Failed(TransportError::Closed));
                if self.config.auto_reconnect && !self.closed {
                    let _ = self.clock.arm_reconnect();
                } else {
                    let _ = self.finish_closed();
                }
                Some(LanAction::Close)
            }
            TimerKind::Custom(WRITE_TIMER) => Some(LanAction::Close),
            _ => {
                let _ = deadline;
                None
            }
        }
    }

    fn arm_connect(&mut self) -> Result<(), TransportError> {
        self.cancel_connect();
        let id = self
            .clock
            .arm(TimerKind::Custom(CONNECT_TIMER), GRID_CONNECT_TIMEOUT)
            .map_err(|_| TransportError::QueueFull)?;
        self.connect_timer = Some(id);
        Ok(())
    }

    fn cancel_connect(&mut self) {
        if let Some(id) = self.connect_timer.take() {
            self.clock.cancel(id);
        }
    }

    fn drop_socket(&mut self) {
        self.open = false;
        self.connecting = false;
        self.protocol = None;
        self.cancel_connect();
        self.clock.detach_peer();
    }

    fn finish_closed(&mut self) -> Result<(), TransportError> {
        self.closed = true;
        self.clock.stop_reconnect();
        self.push_event(TransportEvent::Closed)
    }

    fn push_event(&mut self, event: TransportEvent) -> Result<(), TransportError> {
        self.inbound.try_push(event)
    }
}

/// Start a platform DNS-SD hook. Discovery never carries grants or game logic.
pub fn start_lan_discovery<H: LanDiscoveryHook>(
    hook: &mut H,
    topic: &str,
    on_available: Box<dyn FnMut() + Send>,
    on_message: Box<dyn FnMut(&str) + Send>,
) -> Result<DiscoveryAdvertisement, TransportError> {
    let advertisement = DiscoveryAdvertisement::from_topic(topic)?;
    hook.start(&advertisement, on_available, on_message)?;
    Ok(advertisement)
}

pub fn send_lan_discovery<H: LanDiscoveryHook>(
    hook: &mut H,
    ascii_envelope: &str,
) -> Result<(), TransportError> {
    validate_discovery_envelope(ascii_envelope)?;
    hook.send(ascii_envelope)
}

#[cfg(feature = "native-rooms")]
mod io {
    use super::{
        lan_leaf_pin, FrameCap, LanAction, LanConfig, LanCore, LanServerIdentity, LAN_PENDING_QUEUE,
    };
    use crate::room_clock::{MonoInstant, SystemClock, GRID_CONNECT_TIMEOUT};
    use crate::room_transport::tls::lan_leaf_pin_tls13_client_config;
    use crate::room_transport::{
        accept_protocol, offer_protocols, validate_pinned_roots, Encoding, ParsedRoomUrl,
        TransportError, TransportEvent,
    };
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, ServerName,
    };
    use rustls::ServerConfig;
    use std::collections::VecDeque;
    use std::net::{SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{mpsc as std_mpsc, Arc, Condvar, Mutex, MutexGuard};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::runtime::Builder;
    use tokio::sync::{mpsc, watch};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Error as WsError, Message};
    use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};

    const WRITE: Duration = Duration::from_secs(2);
    const CONNECT_WAIT: Duration = Duration::from_secs(10);

    enum Cmd {
        Send(Vec<u8>),
        Reconnect,
        Close,
    }

    /// Why a LAN waiter was released. Idle transports report no deadline.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum LanReady {
        /// A queued transport event is available or was returned with the wake.
        Event(TransportEvent),
        /// [`LanWake::notify`] ran after the sampled generation (command arrival).
        External,
        /// The nearest known one-shot deadline is due.
        Deadline,
        /// Transport or session shutdown released the waiter.
        Shutdown,
    }

    /// Cloneable wake handle. Command threads and session shutdown notify the
    /// same Condvar the transport uses for network events and deadlines.
    #[derive(Clone)]
    pub struct LanWake {
        shared: Arc<Shared>,
    }

    impl LanWake {
        /// Unblock [`LanTransport::wait_event`] / [`LanTransport::wait_ready`].
        pub fn notify(&self) {
            self.shared.notify_external();
        }

        /// Sticky session shutdown. Later waits return [`LanReady::Shutdown`].
        pub fn shutdown(&self) {
            self.shared.mark_session_down();
        }

        pub fn generation(&self) -> u64 {
            self.shared.wake_gen.load(Ordering::SeqCst)
        }
    }

    struct WaitState {
        events: VecDeque<TransportEvent>,
        wakeup: Option<MonoInstant>,
        deadline_at: Option<Instant>,
    }

    struct Shared {
        wait: Mutex<WaitState>,
        ready: Condvar,
        closed: AtomicBool,
        session_down: AtomicBool,
        wake_gen: AtomicU64,
        consumed_gen: AtomicU64,
        pending_sends: AtomicUsize,
    }

    fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    impl Shared {
        fn new() -> Self {
            Self {
                wait: Mutex::new(WaitState {
                    events: VecDeque::new(),
                    wakeup: None,
                    deadline_at: None,
                }),
                ready: Condvar::new(),
                closed: AtomicBool::new(false),
                session_down: AtomicBool::new(false),
                wake_gen: AtomicU64::new(0),
                consumed_gen: AtomicU64::new(0),
                pending_sends: AtomicUsize::new(0),
            }
        }

        fn lock_wait(&self) -> MutexGuard<'_, WaitState> {
            lock_mutex(&self.wait)
        }

        fn wait_on<'a>(&'a self, guard: MutexGuard<'a, WaitState>) -> MutexGuard<'a, WaitState> {
            self.ready
                .wait(guard)
                .unwrap_or_else(|poison| poison.into_inner())
        }

        fn wait_on_timeout<'a>(
            &'a self,
            guard: MutexGuard<'a, WaitState>,
            left: Duration,
        ) -> MutexGuard<'a, WaitState> {
            let (next, _) = self
                .ready
                .wait_timeout(guard, left)
                .unwrap_or_else(|poison| poison.into_inner());
            next
        }

        fn remaining_from(deadline_at: Option<Instant>) -> Option<Duration> {
            let at = deadline_at?;
            Some(at.saturating_duration_since(Instant::now()))
        }

        fn notify_external(&self) {
            {
                let _state = self.lock_wait();
                self.wake_gen.fetch_add(1, Ordering::SeqCst);
            }
            self.ready.notify_all();
        }

        fn mark_session_down(&self) {
            {
                let _state = self.lock_wait();
                self.session_down.store(true, Ordering::SeqCst);
                self.wake_gen.fetch_add(1, Ordering::SeqCst);
            }
            self.ready.notify_all();
        }

        fn mark_closed(&self) {
            {
                let _state = self.lock_wait();
                self.closed.store(true, Ordering::SeqCst);
                self.session_down.store(true, Ordering::SeqCst);
            }
            self.ready.notify_all();
        }

        fn push_event(&self, event: TransportEvent) -> Result<(), TransportError> {
            {
                let mut state = self.lock_wait();
                if state.events.len() >= LAN_PENDING_QUEUE {
                    return Err(TransportError::QueueFull);
                }
                state.events.push_back(event);
            }
            self.ready.notify_all();
            Ok(())
        }

        fn set_wakeup(&self, wakeup: Option<MonoInstant>, wait: Option<Duration>) {
            let deadline_at = wait.map(|left| {
                Instant::now()
                    .checked_add(left)
                    .unwrap_or_else(Instant::now)
            });
            {
                let mut state = self.lock_wait();
                state.wakeup = wakeup;
                state.deadline_at = deadline_at;
            }
            self.ready.notify_all();
        }

        fn remaining_wait(&self) -> Option<Duration> {
            Self::remaining_from(self.lock_wait().deadline_at)
        }

        fn wakeup(&self) -> Option<MonoInstant> {
            self.lock_wait().wakeup
        }

        fn consume_up_to(&self, observed: u64) {
            let mut current = self.consumed_gen.load(Ordering::SeqCst);
            while current < observed {
                match self.consumed_gen.compare_exchange_weak(
                    current,
                    observed,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return,
                    Err(next) => current = next,
                }
            }
        }

        fn pop_event(&self) -> Option<TransportEvent> {
            let mut state = self.lock_wait();
            state.events.pop_front()
        }
    }

    /// Event-driven pinned LAN client. The worker waits on I/O or a one-shot deadline.
    pub struct LanTransport {
        tx: Option<mpsc::Sender<Cmd>>,
        stop: Option<watch::Sender<bool>>,
        join: Option<JoinHandle<()>>,
        shared: Arc<Shared>,
        frame_cap: FrameCap,
        config: LanConfig,
    }

    impl LanTransport {
        pub fn connect(config: LanConfig) -> Result<Self, TransportError> {
            config.admit()?;
            let _ = lan_leaf_pin_client_config(&config)?;
            let (tx, rx) = mpsc::channel(LAN_PENDING_QUEUE);
            let (stop, stop_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
            let shared = Arc::new(Shared::new());
            let worker_shared = Arc::clone(&shared);
            let worker_config = config.clone();
            let join = thread::Builder::new()
                .spawn(move || {
                    let Ok(rt) = Builder::new_current_thread()
                        .enable_io()
                        .enable_time()
                        .build()
                    else {
                        let _ = ready_tx.send(Err(TransportError::Closed));
                        return;
                    };
                    rt.block_on(run_client(
                        worker_config,
                        rx,
                        stop_rx,
                        ready_tx,
                        worker_shared,
                    ));
                })
                .map_err(|_| TransportError::Closed)?;
            match ready_rx.recv_timeout(CONNECT_WAIT + Duration::from_millis(250)) {
                Ok(Ok(())) => Ok(Self {
                    tx: Some(tx),
                    stop: Some(stop),
                    join: Some(join),
                    shared,
                    frame_cap: config.frame_cap,
                    config,
                }),
                Ok(Err(err)) => {
                    let _ = join.join();
                    Err(err)
                }
                Err(_) => {
                    let _ = stop.send(true);
                    drop(stop);
                    drop(tx);
                    let _ = join.join();
                    Err(TransportError::Closed)
                }
            }
        }

        pub fn config(&self) -> &LanConfig {
            &self.config
        }

        pub fn send(&self, bytes: Vec<u8>) -> Result<(), TransportError> {
            self.frame_cap.validate(&bytes)?;
            let tx = self.tx.as_ref().ok_or(TransportError::Closed)?;
            loop {
                let current = self.shared.pending_sends.load(Ordering::SeqCst);
                if current >= LAN_PENDING_QUEUE {
                    return Err(TransportError::QueueFull);
                }
                if self
                    .shared
                    .pending_sends
                    .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break;
                }
            }
            match tx.try_send(Cmd::Send(bytes)) {
                Ok(()) => Ok(()),
                Err(err) => {
                    self.shared.pending_sends.fetch_sub(1, Ordering::SeqCst);
                    Err(match err {
                        mpsc::error::TrySendError::Full(_) => TransportError::QueueFull,
                        mpsc::error::TrySendError::Closed(_) => TransportError::Closed,
                    })
                }
            }
        }

        pub fn reconnect(&self) -> Result<(), TransportError> {
            self.tx
                .as_ref()
                .ok_or(TransportError::Closed)?
                .try_send(Cmd::Reconnect)
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => TransportError::QueueFull,
                    mpsc::error::TrySendError::Closed(_) => TransportError::Closed,
                })
        }

        pub fn close(&mut self) {
            if let Some(tx) = self.tx.as_ref() {
                let _ = tx.try_send(Cmd::Close);
            }
            self.shutdown();
        }

        pub fn try_recv(&self) -> Option<TransportEvent> {
            self.shared.pop_event()
        }

        /// Cloneable handle used to wake waiters from a command thread or
        /// session shutdown without polling.
        pub fn wake_handle(&self) -> LanWake {
            LanWake {
                shared: Arc::clone(&self.shared),
            }
        }

        pub fn wake_generation(&self) -> u64 {
            self.shared.wake_gen.load(Ordering::SeqCst)
        }

        /// Wake waiters immediately. RoomCommand arrival uses this path.
        pub fn notify(&self) {
            self.shared.notify_external();
        }

        /// Sticky session-shutdown wake. Waiters return without a poll timer.
        pub fn interrupt(&self) {
            self.wake_handle().shutdown();
        }

        /// Block until a transport event. External command/shutdown wakes
        /// release this waiter immediately (`None` if no event is queued). The
        /// nearest known deadline only bounds the Condvar wait; the worker
        /// republishes the next one-shot. Callers never sleep-poll.
        pub fn wait_event(&self) -> Option<TransportEvent> {
            loop {
                match self.wait_ready() {
                    LanReady::Event(event) => return Some(event),
                    LanReady::Shutdown => return self.shared.pop_event(),
                    LanReady::External => return self.shared.pop_event(),
                    LanReady::Deadline => self.park_due_deadline(),
                }
            }
        }

        /// Wait for a network event, an unconsumed external wake, shutdown, or
        /// the nearest known one-shot deadline. A notify that arrived before
        /// this call is not lost.
        pub fn wait_ready(&self) -> LanReady {
            let seen = self.shared.consumed_gen.load(Ordering::SeqCst);
            let (ready, observed) = self.wait_ready_observed(seen);
            if matches!(ready, LanReady::External | LanReady::Shutdown) {
                self.shared.consume_up_to(observed);
            }
            ready
        }

        pub fn wait_ready_after(&self, seen: u64) -> LanReady {
            self.wait_ready_observed(seen).0
        }

        fn wait_ready_observed(&self, seen: u64) -> (LanReady, u64) {
            loop {
                let mut state = self.shared.lock_wait();
                if let Some(event) = state.events.pop_front() {
                    return (
                        LanReady::Event(event),
                        self.shared.wake_gen.load(Ordering::SeqCst),
                    );
                }
                let observed = self.shared.wake_gen.load(Ordering::SeqCst);
                if self.shared.closed.load(Ordering::SeqCst)
                    || self.shared.session_down.load(Ordering::SeqCst)
                {
                    return (LanReady::Shutdown, observed);
                }
                if observed != seen {
                    return (LanReady::External, observed);
                }
                match Shared::remaining_from(state.deadline_at) {
                    Some(Duration::ZERO) => return (LanReady::Deadline, observed),
                    None => {
                        drop(self.shared.wait_on(state));
                    }
                    Some(left) => {
                        drop(self.shared.wait_on_timeout(state, left));
                    }
                }
            }
        }

        fn park_due_deadline(&self) {
            let seen = self.shared.consumed_gen.load(Ordering::SeqCst);
            let state = self.shared.lock_wait();
            if !state.events.is_empty()
                || self.shared.closed.load(Ordering::SeqCst)
                || self.shared.session_down.load(Ordering::SeqCst)
                || self.shared.wake_gen.load(Ordering::SeqCst) != seen
                || Shared::remaining_from(state.deadline_at) != Some(Duration::ZERO)
            {
                return;
            }
            drop(self.shared.wait_on(state));
        }

        pub fn recv_timeout(&self, timeout: Duration) -> Option<TransportEvent> {
            let deadline = Instant::now() + timeout;
            loop {
                let mut state = self.shared.lock_wait();
                if let Some(event) = state.events.pop_front() {
                    return Some(event);
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return None;
                }
                drop(self.shared.wait_on_timeout(state, left));
            }
        }

        /// Next clock deadline. `None` means wait only for socket events.
        pub fn next_wakeup(&self) -> Option<MonoInstant> {
            self.shared.wakeup()
        }

        pub fn wait_duration(&self) -> Option<Duration> {
            self.shared.remaining_wait()
        }

        fn shutdown(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(true);
            }
            self.tx.take();
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
            self.shared.mark_closed();
        }
    }

    impl Drop for LanTransport {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    /// Loopback helper: TLS 1.3 WebSocket on `127.0.0.1` with a dedicated identity.
    pub struct LanLoopback {
        addr: SocketAddr,
        stop: watch::Sender<bool>,
        join: Option<JoinHandle<()>>,
        inbox: std_mpsc::Receiver<Vec<u8>>,
        outbox: mpsc::UnboundedSender<Vec<u8>>,
        roots: Vec<u8>,
        frame_cap: FrameCap,
    }

    impl LanLoopback {
        pub fn bind(
            identity: LanServerIdentity,
            roots: Vec<u8>,
            frame_cap: FrameCap,
            encoding: Encoding,
        ) -> Result<Self, TransportError> {
            Self::bind_with_read(identity, roots, frame_cap, encoding, true)
        }

        /// Handshake, then hold the socket without reading so the client queue can fill.
        pub fn bind_stalled(
            identity: LanServerIdentity,
            roots: Vec<u8>,
            frame_cap: FrameCap,
            encoding: Encoding,
        ) -> Result<Self, TransportError> {
            Self::bind_with_read(identity, roots, frame_cap, encoding, false)
        }

        fn bind_with_read(
            identity: LanServerIdentity,
            roots: Vec<u8>,
            frame_cap: FrameCap,
            encoding: Encoding,
            auto_read: bool,
        ) -> Result<Self, TransportError> {
            let _ = lan_leaf_pin(&roots)?;
            let server = pinned_tls13_server_config(&identity)?;
            let listener = StdListener::bind("127.0.0.1:0").map_err(|_| TransportError::Closed)?;
            listener
                .set_nonblocking(true)
                .map_err(|_| TransportError::Closed)?;
            let addr = listener.local_addr().map_err(|_| TransportError::Closed)?;
            if addr.ip() != std::net::Ipv4Addr::LOCALHOST {
                return Err(TransportError::InvalidUrl);
            }
            let (stop, stop_rx) = watch::channel(false);
            let (in_tx, in_rx) = std_mpsc::channel();
            let (out_tx, out_rx) = mpsc::unbounded_channel();
            let join = thread::Builder::new()
                .spawn(move || {
                    let Ok(rt) = Builder::new_current_thread()
                        .enable_io()
                        .enable_time()
                        .build()
                    else {
                        return;
                    };
                    rt.block_on(run_loopback(
                        listener, server, frame_cap, encoding, stop_rx, in_tx, out_rx, auto_read,
                    ));
                })
                .map_err(|_| TransportError::Closed)?;
            Ok(Self {
                addr,
                stop,
                join: Some(join),
                inbox: in_rx,
                outbox: out_tx,
                roots,
                frame_cap,
            })
        }

        pub fn local_addr(&self) -> SocketAddr {
            self.addr
        }

        pub fn url(&self, path: &str) -> String {
            let path = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            };
            format!("wss://127.0.0.1:{}{path}", self.addr.port())
        }

        pub fn roots(&self) -> &[u8] {
            &self.roots
        }

        pub fn send(&self, bytes: Vec<u8>) -> Result<(), TransportError> {
            self.frame_cap.validate(&bytes)?;
            self.outbox.send(bytes).map_err(|_| TransportError::Closed)
        }

        pub fn recv_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
            self.inbox.recv_timeout(timeout).ok()
        }
    }

    impl Drop for LanLoopback {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            let _ = StdStream::connect_timeout(&self.addr, Duration::from_millis(50));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    /// Unencrypted loopback peer used only to prove LAN clients refuse `ws://`.
    pub struct PlainLoopback {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl PlainLoopback {
        pub fn bind() -> Result<Self, TransportError> {
            let listener = StdListener::bind("127.0.0.1:0").map_err(|_| TransportError::Closed)?;
            let addr = listener.local_addr().map_err(|_| TransportError::Closed)?;
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop);
            let join = thread::Builder::new()
                .spawn(move || {
                    while !worker_stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                if worker_stop.load(Ordering::SeqCst) {
                                    break;
                                }
                                if let Ok(mut ws) = tokio_tungstenite::tungstenite::accept(stream) {
                                    let _ = ws.close(None);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                })
                .map_err(|_| TransportError::Closed)?;
            Ok(Self {
                addr,
                stop,
                join: Some(join),
            })
        }

        pub fn ws_url(&self) -> String {
            format!("ws://127.0.0.1:{}/lan", self.addr.port())
        }

        pub fn wss_url(&self) -> String {
            format!("wss://127.0.0.1:{}/lan", self.addr.port())
        }
    }

    impl Drop for PlainLoopback {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = StdStream::connect_timeout(&self.addr, Duration::from_millis(50));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    pub fn pinned_tls13_server_config(
        identity: &LanServerIdentity,
    ) -> Result<Arc<ServerConfig>, TransportError> {
        let chain = parse_cert_chain(&identity.cert_chain)?;
        let key = parse_private_key(&identity.private_key)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::InvalidTlsRoots)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_| TransportError::InvalidTlsRoots)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    async fn run_client(
        config: LanConfig,
        mut rx: mpsc::Receiver<Cmd>,
        mut stop: watch::Receiver<bool>,
        ready: std_mpsc::SyncSender<Result<(), TransportError>>,
        shared: Arc<Shared>,
    ) {
        let mut core = match LanCore::system(config.clone()) {
            Ok(core) => core,
            Err(err) => {
                let _ = ready.send(Err(err));
                return;
            }
        };
        let mut notified_ready = false;
        let mut socket = None;
        if core.start_connect().is_err() {
            let _ = ready.send(Err(TransportError::Closed));
            return;
        }
        loop {
            publish_wakeup(&core, &shared);
            if *stop.borrow() {
                break;
            }
            if socket.is_none() && core.waiting_for_reconnect() && !core.is_closed() {
                // Wait for the reconnect deadline instead of dialing immediately.
            } else if socket.is_none() && !core.is_closed() {
                match connect_pinned(&config).await {
                    Ok((mut ws, protocol)) => match core.on_open(Some(protocol.as_str())) {
                        Ok(()) => {
                            if flush_outbound(&mut ws, &mut core).await.is_err() {
                                let _ = core.on_socket_closed();
                                flush_core_events(&mut core, &shared);
                                continue;
                            }
                            socket = Some(ws);
                            flush_core_events(&mut core, &shared);
                            if !notified_ready {
                                let _ = ready.send(Ok(()));
                                notified_ready = true;
                            }
                        }
                        Err(err) => {
                            if !notified_ready {
                                let _ = ready.send(Err(err));
                                return;
                            }
                            let _ = core.on_socket_closed();
                            flush_core_events(&mut core, &shared);
                        }
                    },
                    Err(err) => {
                        if !notified_ready {
                            let _ = ready.send(Err(err));
                            return;
                        }
                        let _ = core.on_socket_closed();
                        flush_core_events(&mut core, &shared);
                    }
                }
                continue;
            }

            if core.is_closed() && socket.is_none() {
                break;
            }

            let wait = core.wait_duration();
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() { break; }
                }
                cmd = rx.recv() => {
                    match cmd {
                        Some(Cmd::Send(bytes)) => {
                            if let Err(err) = core.send(bytes) {
                                let _ = shared.push_event(TransportEvent::Failed(err));
                            } else if let Some(ws) = socket.as_mut() {
                                if flush_outbound(ws, &mut core).await.is_err() {
                                    socket = None;
                                    let _ = core.on_socket_closed();
                                    flush_core_events(&mut core, &shared);
                                }
                            }
                            shared.pending_sends.fetch_sub(1, Ordering::SeqCst);
                        }
                        Some(Cmd::Reconnect) => {
                            socket = None;
                            let _ = core.request_reconnect();
                        }
                        Some(Cmd::Close) | None => {
                            let _ = core.close();
                            if let Some(mut ws) = socket.take() {
                                let _ = tokio::time::timeout(WRITE, ws.close(None)).await;
                            }
                            flush_core_events(&mut core, &shared);
                            break;
                        }
                    }
                }
                incoming = recv_ws(&mut socket) => {
                    match incoming {
                        WsIncoming::Binary(bytes) => {
                            if core.on_binary(bytes).is_err() {
                                socket = None;
                                let _ = core.close();
                                flush_core_events(&mut core, &shared);
                                break;
                            }
                            flush_core_events(&mut core, &shared);
                        }
                        WsIncoming::Activity => {
                            let _ = core.on_peer_activity();
                        }
                        WsIncoming::Closed => {
                            socket = None;
                            let _ = core.on_socket_closed();
                            flush_core_events(&mut core, &shared);
                        }
                        WsIncoming::Idle => {}
                    }
                }
                _ = sleep_deadline(wait) => {
                    for action in core.drain_due() {
                        match action {
                            LanAction::SendKeepalive => {
                                if let Some(ws) = socket.as_mut() {
                                    if send_ping(ws).await.is_err() {
                                        socket = None;
                                        let _ = core.on_socket_closed();
                                    }
                                }
                            }
                            LanAction::Close => {
                                if let Some(mut ws) = socket.take() {
                                    let _ = tokio::time::timeout(WRITE, ws.close(None)).await;
                                }
                            }
                            LanAction::Connect | LanAction::Reconnect => {
                                socket = None;
                            }
                            LanAction::Send(_) => {}
                        }
                    }
                    flush_core_events(&mut core, &shared);
                    if core.is_closed() {
                        break;
                    }
                }
            }
        }
        while let Ok(cmd) = rx.try_recv() {
            if matches!(cmd, Cmd::Send(_)) {
                shared.pending_sends.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if !notified_ready {
            let _ = ready.send(Err(TransportError::Closed));
        }
        shared.set_wakeup(None, None);
        shared.mark_closed();
    }

    enum WsIncoming {
        Binary(Vec<u8>),
        Activity,
        Closed,
        Idle,
    }

    async fn recv_ws(
        socket: &mut Option<WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>>,
    ) -> WsIncoming {
        let Some(ws) = socket.as_mut() else {
            std::future::pending::<()>().await;
            unreachable!()
        };
        match ws.next().await {
            Some(Ok(Message::Binary(data))) => WsIncoming::Binary(data.to_vec()),
            Some(Ok(Message::Text(text))) => WsIncoming::Binary(text.as_bytes().to_vec()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => WsIncoming::Activity,
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => WsIncoming::Closed,
            Some(Ok(_)) => WsIncoming::Activity,
        }
    }

    async fn sleep_deadline(wait: Option<Duration>) {
        match wait {
            None => std::future::pending::<()>().await,
            Some(Duration::ZERO) => {}
            Some(wait) => tokio::time::sleep(wait).await,
        }
    }

    async fn flush_outbound(
        ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
        core: &mut LanCore<SystemClock>,
    ) -> Result<(), TransportError> {
        while let Some(bytes) = core.pop_outbound() {
            tokio::time::timeout(WRITE, ws.send(Message::Binary(bytes.into())))
                .await
                .map_err(|_| TransportError::Closed)?
                .map_err(|_| TransportError::Closed)?;
        }
        Ok(())
    }

    async fn send_ping(
        ws: &mut WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
    ) -> Result<(), TransportError> {
        tokio::time::timeout(WRITE, ws.send(Message::Ping(Vec::new().into())))
            .await
            .map_err(|_| TransportError::Closed)?
            .map_err(|_| TransportError::Closed)
    }

    async fn connect_pinned(
        config: &LanConfig,
    ) -> Result<
        (
            WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
            String,
        ),
        TransportError,
    > {
        let parsed = config.admit()?;
        let tls = lan_leaf_pin_client_config(config)?;
        let port = parsed.port.unwrap_or(443);
        let target = socket_target(&parsed, port);
        let tcp = tokio::time::timeout(GRID_CONNECT_TIMEOUT, TcpStream::connect(&target))
            .await
            .map_err(|_| TransportError::Closed)?
            .map_err(|_| TransportError::Closed)?;
        let _ = tcp.set_nodelay(true);
        let name =
            ServerName::try_from(parsed.host.clone()).map_err(|_| TransportError::InvalidUrl)?;
        let connector = TlsConnector::from(tls);
        let stream = tokio::time::timeout(GRID_CONNECT_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| TransportError::Closed)?
            .map_err(|_| TransportError::InvalidTlsRoots)?;
        let mut request = config
            .url
            .as_str()
            .into_client_request()
            .map_err(|_| TransportError::InvalidUrl)?;
        if let Some(port) = config.loopback_origin_port {
            request.headers_mut().insert(
                "Origin",
                HeaderValue::from_str(&format!("http://127.0.0.1:{port}"))
                    .map_err(|_| TransportError::InvalidUrl)?,
            );
        }
        let offered = offer_protocols(config.encoding).join(", ");
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(&offered).map_err(|_| TransportError::ProtocolMismatch)?,
        );
        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(config.frame_cap.max_bytes());
        ws_config.max_frame_size = Some(config.frame_cap.max_bytes());
        let (ws, response) = tokio::time::timeout(
            GRID_CONNECT_TIMEOUT,
            tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config)),
        )
        .await
        .map_err(|_| TransportError::Closed)?
        .map_err(map_ws_error)?;
        let selected = response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok());
        let protocol = accept_protocol(config.encoding, selected)?.to_string();
        Ok((ws, protocol))
    }

    fn lan_leaf_pin_client_config(
        config: &LanConfig,
    ) -> Result<Arc<rustls::ClientConfig>, TransportError> {
        let pin = config.leaf_pin()?;
        let mut tls = (*lan_leaf_pin_tls13_client_config(&pin)?).clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(tls))
    }

    fn map_ws_error(err: WsError) -> TransportError {
        match err {
            WsError::Http(_) | WsError::Protocol(_) | WsError::Url(_) => TransportError::InvalidUrl,
            _ => TransportError::Closed,
        }
    }

    fn socket_target(parsed: &ParsedRoomUrl, port: u16) -> String {
        if parsed.host.contains(':') {
            format!("[{}]:{port}", parsed.host)
        } else {
            format!("{}:{port}", parsed.host)
        }
    }

    fn flush_core_events(core: &mut LanCore<SystemClock>, shared: &Shared) {
        while let Some(event) = core.pop_event() {
            if shared.push_event(event).is_err() {
                let _ = shared.push_event(TransportEvent::Failed(TransportError::QueueFull));
                break;
            }
        }
        publish_wakeup(core, shared);
    }

    fn publish_wakeup(core: &LanCore<SystemClock>, shared: &Shared) {
        shared.set_wakeup(core.next_wakeup(), core.wait_duration());
    }

    async fn run_loopback(
        std_listener: StdListener,
        server: Arc<ServerConfig>,
        frame_cap: FrameCap,
        encoding: Encoding,
        mut stop: watch::Receiver<bool>,
        inbox: std_mpsc::Sender<Vec<u8>>,
        mut outbox: mpsc::UnboundedReceiver<Vec<u8>>,
        auto_read: bool,
    ) {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(listener) => listener,
            Err(_) => return,
        };
        let acceptor = TlsAcceptor::from(server);
        loop {
            if *stop.borrow() {
                break;
            }
            let accepted = tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() { break; }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            let Ok((tcp, peer)) = accepted else {
                continue;
            };
            if peer.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
                continue;
            }
            let tls = match acceptor.accept(tcp).await {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let mut ws = match websocket_accept(tls, frame_cap, encoding).await {
                Ok(ws) => ws,
                Err(_) => continue,
            };
            if !auto_read {
                let _ = stop.changed().await;
                let _ = ws.close(None).await;
                return;
            }
            loop {
                tokio::select! {
                    _ = stop.changed() => {
                        if *stop.borrow() {
                            let _ = ws.close(None).await;
                            return;
                        }
                    }
                    incoming = ws.next() => {
                        match incoming {
                            Some(Ok(Message::Binary(data))) => {
                                if frame_cap.validate(data.as_ref()).is_err() {
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                let _ = inbox.send(data.to_vec());
                            }
                            Some(Ok(Message::Ping(payload))) => {
                                let _ = ws.send(Message::Pong(payload)).await;
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            Some(Ok(_)) => {}
                        }
                    }
                    outbound = outbox.recv() => {
                        match outbound {
                            Some(bytes) if frame_cap.validate(&bytes).is_ok() => {
                                if ws.send(Message::Binary(bytes.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(_) => {}
                            None => {
                                let _ = ws.close(None).await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn websocket_accept<S>(
        stream: S,
        frame_cap: FrameCap,
        encoding: Encoding,
    ) -> Result<WebSocketStream<S>, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(frame_cap.max_bytes());
        config.max_frame_size = Some(frame_cap.max_bytes());
        accept_hdr_async_with_config(
            stream,
            move |request: &Request, mut response: Response| {
                let offered = request
                    .headers()
                    .get("Sec-WebSocket-Protocol")
                    .and_then(|value| value.to_str().ok());
                match select_server_protocol(encoding, offered) {
                    Ok(protocol) => {
                        response
                            .headers_mut()
                            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(protocol));
                        Ok(response)
                    }
                    Err(_) => Err(ErrorResponse::new(Some("protocol mismatch".into()))),
                }
            },
            Some(config),
        )
        .await
        .map_err(|_| TransportError::ProtocolMismatch)
    }

    fn select_server_protocol(
        encoding: Encoding,
        offered: Option<&str>,
    ) -> Result<&'static str, TransportError> {
        let offered = offered.ok_or(TransportError::ProtocolMismatch)?;
        for candidate in offered.split(',') {
            let candidate = candidate.trim();
            if accept_protocol(encoding, Some(candidate)).is_ok() {
                return accept_protocol(encoding, Some(candidate));
            }
        }
        Err(TransportError::ProtocolMismatch)
    }

    fn parse_cert_chain(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TransportError> {
        Ok(validate_pinned_roots(bytes)?
            .into_iter()
            .map(CertificateDer::from)
            .collect())
    }

    fn parse_private_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, TransportError> {
        if looks_like_pem(bytes) {
            let (label, der) = decode_pem_block(bytes)?;
            return private_key_from_label(&label, der);
        }
        if bytes.first() == Some(&0x30) {
            return Ok(PrivatePkcs8KeyDer::from(bytes.to_vec()).into());
        }
        Err(TransportError::InvalidTlsRoots)
    }

    fn private_key_from_label(
        label: &str,
        der: Vec<u8>,
    ) -> Result<PrivateKeyDer<'static>, TransportError> {
        match label {
            "PRIVATE KEY" => Ok(PrivatePkcs8KeyDer::from(der).into()),
            "RSA PRIVATE KEY" => Ok(PrivatePkcs1KeyDer::from(der).into()),
            _ => Err(TransportError::InvalidTlsRoots),
        }
    }

    fn looks_like_pem(bytes: &[u8]) -> bool {
        bytes.windows(11).any(|window| window == b"-----BEGIN ")
    }

    fn decode_pem_block(bytes: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
        let text = std::str::from_utf8(bytes).map_err(|_| TransportError::InvalidTlsRoots)?;
        let start = text
            .find("-----BEGIN ")
            .ok_or(TransportError::InvalidTlsRoots)?;
        let after = &text[start + "-----BEGIN ".len()..];
        let label_end = after.find("-----").ok_or(TransportError::InvalidTlsRoots)?;
        let label = after[..label_end].to_string();
        let body_start = label_end + 5;
        let end_marker = format!("-----END {label}-----");
        let body_end = after[body_start..]
            .find(&end_marker)
            .ok_or(TransportError::InvalidTlsRoots)?;
        let der = decode_base64(&after[body_start..body_start + body_end])?;
        Ok((label, der))
    }

    fn decode_base64(input: &str) -> Result<Vec<u8>, TransportError> {
        let mut cleaned = Vec::new();
        for b in input.bytes() {
            if b.is_ascii_whitespace() {
                continue;
            }
            cleaned.push(b);
        }
        if cleaned.is_empty() || cleaned.len() % 4 != 0 {
            return Err(TransportError::InvalidTlsRoots);
        }
        let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
        for chunk in cleaned.chunks_exact(4) {
            let (a, pad_a) = b64_val(chunk[0])?;
            let (b, pad_b) = b64_val(chunk[1])?;
            let (c, pad_c) = b64_val(chunk[2])?;
            let (d, pad_d) = b64_val(chunk[3])?;
            if pad_a || pad_b || (pad_c && !pad_d) {
                return Err(TransportError::InvalidTlsRoots);
            }
            let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
            out.push((n >> 16) as u8);
            if !pad_c {
                out.push((n >> 8) as u8);
            }
            if !pad_d {
                out.push(n as u8);
            }
        }
        if out.is_empty() {
            return Err(TransportError::InvalidTlsRoots);
        }
        Ok(out)
    }

    fn b64_val(b: u8) -> Result<(u8, bool), TransportError> {
        Ok(match b {
            b'A'..=b'Z' => (b - b'A', false),
            b'a'..=b'z' => (b - b'a' + 26, false),
            b'0'..=b'9' => (b - b'0' + 52, false),
            b'+' => (62, false),
            b'/' => (63, false),
            b'=' => (0, true),
            _ => return Err(TransportError::InvalidTlsRoots),
        })
    }
}

#[cfg(feature = "native-rooms")]
pub use io::{
    pinned_tls13_server_config, LanLoopback, LanReady, LanTransport, LanWake, PlainLoopback,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room_clock::{ManualClock, KEEPALIVE_MS, LIVENESS_MS, RECONNECT_INITIAL_MS};
    use crate::room_transport::{
        discovery_topic_prefix, encode_sha256_der_pin, DiscoveryAdvertisement, Encoding,
        LanDiscoveryHook, TransportError, TransportEvent, ARENA_PROTOBUF, PEER_LINK_MAX_FRAME,
        PEER_ROOM_MAX_PAYLOAD, PENDING_QUEUE,
    };
    use std::sync::{Arc, Mutex};

    fn pin() -> Vec<u8> {
        encode_sha256_der_pin(&[1u8; 32]).into_bytes()
    }

    fn lan_config() -> LanConfig {
        LanConfig::peer_room("wss://10.0.0.8:4433/room", pin())
    }

    #[test]
    fn lan_admits_pinned_wss_only() {
        assert!(lan_config().admit().is_ok());
        let mut cfg = lan_config();
        cfg.url = "ws://10.0.0.8:4433/room".into();
        assert_eq!(cfg.admit(), Err(TransportError::UnencryptedLan));
        cfg.url = "ws://127.0.0.1:4433/room".into();
        assert_eq!(cfg.admit(), Err(TransportError::UnencryptedLan));
        cfg.url = "wss://10.0.0.8:4433/room".into();
        cfg.tls_roots.clear();
        assert_eq!(cfg.admit(), Err(TransportError::MissingTlsRoots));
        cfg.tls_roots = b"not-a-certificate".to_vec();
        assert_eq!(cfg.admit(), Err(TransportError::InvalidTlsRoots));
        cfg.tls_roots = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        assert_eq!(cfg.admit(), Err(TransportError::InvalidTlsRoots));
    }

    #[test]
    fn frame_and_queue_limits_are_enforced() {
        let clock = ManualClock::new();
        let mut core = LanCore::new(lan_config(), clock).unwrap();
        assert_eq!(core.send(Vec::new()), Err(TransportError::EmptyFrame));
        assert_eq!(
            core.send(vec![1; PEER_ROOM_MAX_PAYLOAD + 1]),
            Err(TransportError::OversizedFrame)
        );
        core.send(vec![1; PEER_ROOM_MAX_PAYLOAD]).unwrap();
        let mut link = LanCore::new(
            LanConfig::peer_link("wss://10.0.0.8:4433/room", pin()),
            ManualClock::new(),
        )
        .unwrap();
        assert!(link.send(vec![2; PEER_LINK_MAX_FRAME]).is_ok());
        assert_eq!(
            link.send(vec![2; PEER_LINK_MAX_FRAME + 1]),
            Err(TransportError::OversizedFrame)
        );
        let clock = ManualClock::new();
        let mut core = LanCore::new(lan_config(), clock).unwrap();
        for i in 0..PENDING_QUEUE {
            core.send(vec![i as u8 + 1]).unwrap();
        }
        assert_eq!(core.send(vec![9]), Err(TransportError::QueueFull));
        assert_eq!(core.pending_outbound(), PENDING_QUEUE);
    }

    #[test]
    fn idle_core_has_no_wakeup_until_connect() {
        let clock = ManualClock::new();
        let core = LanCore::new(lan_config(), clock).unwrap();
        assert_eq!(core.next_wakeup(), None);
        assert_eq!(core.wait_duration(), None);
    }

    #[test]
    fn dead_peer_and_reconnect_use_room_clock() {
        let clock = ManualClock::new();
        let mut core = LanCore::new(lan_config(), &clock).unwrap();
        core.start_connect().unwrap();
        assert!(core.next_wakeup().is_some());
        core.on_open(Some(ARENA_PROTOBUF)).unwrap();
        assert!(core.clock().peer().is_alive());
        assert!(core.next_wakeup().is_some());

        clock.advance_ms(KEEPALIVE_MS);
        let actions = core.drain_due();
        assert!(actions.contains(&LanAction::SendKeepalive));
        assert!(core.clock().peer().is_alive());

        clock.advance_ms(LIVENESS_MS);
        let actions = core.drain_due();
        assert!(actions.contains(&LanAction::Close));
        assert!(!core.clock().peer().is_alive());
        assert!(core.clock().reconnect().is_active());
        assert!(core.waiting_for_reconnect());
        assert!(core.next_wakeup().is_some());

        clock.advance_ms(RECONNECT_INITIAL_MS);
        let actions = core.drain_due();
        assert!(actions.contains(&LanAction::Connect));
        assert!(core.clock().reconnect().is_active());
        assert!(!core.waiting_for_reconnect());
        assert!(core.is_connecting());
        core.close().unwrap();
        assert_eq!(core.next_wakeup(), None);
        clock.advance_ms(60_000);
        assert!(core.drain_due().is_empty());
        assert_eq!(core.next_wakeup(), None);
    }

    #[test]
    fn activity_resets_dead_peer_deadline() {
        let clock = ManualClock::new();
        let mut core = LanCore::new(lan_config(), &clock).unwrap();
        core.start_connect().unwrap();
        core.on_open(Some(ARENA_PROTOBUF)).unwrap();
        clock.advance_ms(LIVENESS_MS - 1);
        core.on_binary(vec![1, 2, 3]).unwrap();
        clock.advance_ms(LIVENESS_MS - 1);
        let actions = core.drain_due();
        assert!(!actions.contains(&LanAction::Close) || core.clock().peer().is_alive());
        assert!(core.clock().peer().is_alive());
    }

    struct RecordingHook {
        started: Arc<Mutex<Option<String>>>,
        sent: Arc<Mutex<Vec<String>>>,
    }

    impl LanDiscoveryHook for RecordingHook {
        fn start(
            &mut self,
            advertisement: &DiscoveryAdvertisement,
            mut on_available: Box<dyn FnMut() + Send>,
            mut on_message: Box<dyn FnMut(&str) + Send>,
        ) -> Result<(), TransportError> {
            *self.started.lock().unwrap() = Some(advertisement.prefix.clone());
            on_available();
            on_message("peer-up");
            Ok(())
        }

        fn send(&mut self, ascii_envelope: &str) -> Result<(), TransportError> {
            self.sent.lock().unwrap().push(ascii_envelope.to_string());
            Ok(())
        }

        fn stop(&mut self) {}
    }

    #[test]
    fn discovery_hooks_are_dns_sd_compatible() {
        let started = Arc::new(Mutex::new(None));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut hook = RecordingHook {
            started: Arc::clone(&started),
            sent: Arc::clone(&sent),
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let available = Arc::new(Mutex::new(false));
        let seen_msg = Arc::clone(&seen);
        let available_flag = Arc::clone(&available);
        start_lan_discovery(
            &mut hook,
            "grid-a",
            Box::new(move || {
                *available_flag.lock().unwrap() = true;
            }),
            Box::new(move |message| {
                seen_msg.lock().unwrap().push(message.to_string());
            }),
        )
        .unwrap();
        assert_eq!(
            started.lock().unwrap().as_deref(),
            Some(discovery_topic_prefix("grid-a").unwrap().as_str())
        );
        assert!(*available.lock().unwrap());
        assert_eq!(seen.lock().unwrap().as_slice(), ["peer-up"]);
        send_lan_discovery(&mut hook, "hello").unwrap();
        assert_eq!(sent.lock().unwrap().as_slice(), ["hello"]);
        assert_eq!(
            send_lan_discovery(&mut hook, "nope-\u{00e9}"),
            Err(TransportError::InvalidDiscovery)
        );

        let clock = ManualClock::new();
        let mut core = LanCore::new(lan_config(), clock).unwrap();
        core.attach_discovery("grid-a").unwrap();
        core.on_discovery_available().unwrap();
        core.on_discovery_message("lan-peer").unwrap();
        assert_eq!(core.pop_event(), Some(TransportEvent::DiscoveryAvailable));
        assert_eq!(
            core.pop_event(),
            Some(TransportEvent::DiscoveryMessage("lan-peer".into()))
        );
    }

    #[cfg(feature = "native-rooms")]
    mod native {
        use super::super::{
            lan_leaf_pin, FrameCap, LanConfig, LanLoopback, LanReady, LanServerIdentity,
            LanTransport, PlainLoopback,
        };
        use super::*;
        use crate::room_transport::tls::lan_leaf_pin_tls13_client_config;
        use crate::room_transport::{
            encode_sha256_der_pin, sha256_digest, validate_pinned_roots, Encoding, TransportError,
            TransportEvent, ARENA_PROTOBUF, PEER_ROOM_MAX_PAYLOAD,
        };
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        struct TempPki {
            dir: PathBuf,
            leaf_pin: Vec<u8>,
            identity: LanServerIdentity,
            other_pin: Vec<u8>,
            mismatch: LanServerIdentity,
            mismatch_pin: Vec<u8>,
        }

        impl Drop for TempPki {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.dir);
            }
        }

        fn openssl() -> Command {
            if PathBuf::from("/usr/bin/openssl").exists() {
                Command::new("/usr/bin/openssl")
            } else {
                Command::new("openssl")
            }
        }

        fn mint_pki() -> TempPki {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("lan-pki-{}-{nanos}-{serial}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            mint_ca(&dir, "ca", "lan-root");
            mint_ca(&dir, "other", "other-root");
            mint_leaf(&dir, "ca", "server", "IP:127.0.0.1");
            mint_leaf(&dir, "ca", "mismatch", "DNS:other.test");
            mint_leaf(&dir, "other", "other-leaf", "IP:127.0.0.1");
            let identity = LanServerIdentity {
                cert_chain: fs::read(dir.join("server.crt")).unwrap(),
                private_key: fs::read(dir.join("server.key")).unwrap(),
            };
            let mismatch = LanServerIdentity {
                cert_chain: fs::read(dir.join("mismatch.crt")).unwrap(),
                private_key: fs::read(dir.join("mismatch.key")).unwrap(),
            };
            TempPki {
                leaf_pin: leaf_pin_bytes(&identity.cert_chain),
                identity,
                other_pin: leaf_pin_bytes(&fs::read(dir.join("other-leaf.crt")).unwrap()),
                mismatch_pin: leaf_pin_bytes(&mismatch.cert_chain),
                mismatch,
                dir,
            }
        }

        fn leaf_pin_bytes(pem: &[u8]) -> Vec<u8> {
            let der = validate_pinned_roots(pem).unwrap().remove(0);
            encode_sha256_der_pin(&sha256_digest(&der)).into_bytes()
        }

        fn mint_ca(dir: &PathBuf, name: &str, cn: &str) {
            let ext = dir.join(format!("{name}.ext"));
            fs::write(
                &ext,
                "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
            )
            .unwrap();
            let status = openssl()
                .args([
                    "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "2", "-nodes",
                    "-keyout",
                ])
                .arg(dir.join(format!("{name}.key")))
                .arg("-out")
                .arg(dir.join(format!("{name}.crt")))
                .arg("-subj")
                .arg(format!("/CN={cn}"))
                .arg("-extensions")
                .arg("v3_ca")
                .arg("-config")
                .arg(write_ca_config(dir, name))
                .status()
                .expect("openssl");
            assert!(status.success(), "openssl ca {name}");
        }

        fn write_ca_config(dir: &PathBuf, name: &str) -> PathBuf {
            let path = dir.join(format!("{name}.cnf"));
            fs::write(
                &path,
                format!(
                    "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN={name}\n[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
                ),
            )
            .unwrap();
            path
        }

        fn mint_leaf(dir: &PathBuf, ca: &str, name: &str, san: &str) {
            let status = openssl()
                .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout"])
                .arg(dir.join(format!("{name}.key")))
                .arg("-out")
                .arg(dir.join(format!("{name}.csr")))
                .arg("-subj")
                .arg("/CN=lan-peer")
                .status()
                .expect("openssl");
            assert!(status.success(), "openssl csr {name}");
            let ext = dir.join(format!("{name}.ext"));
            fs::write(
                &ext,
                format!(
                    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
                ),
            )
            .unwrap();
            let status = openssl()
                .args(["x509", "-req", "-in"])
                .arg(dir.join(format!("{name}.csr")))
                .arg("-CA")
                .arg(dir.join(format!("{ca}.crt")))
                .arg("-CAkey")
                .arg(dir.join(format!("{ca}.key")))
                .arg("-CAcreateserial")
                .arg("-out")
                .arg(dir.join(format!("{name}.crt")))
                .args(["-days", "2", "-sha256", "-extfile"])
                .arg(&ext)
                .status()
                .expect("openssl");
            assert!(status.success(), "openssl sign {name}");
        }

        #[test]
        fn lan_leaf_pin_config_rejects_missing_pin() {
            assert!(matches!(
                lan_leaf_pin_tls13_client_config(""),
                Err(TransportError::InvalidTlsRoots)
            ));
            assert_eq!(lan_leaf_pin(&[]), Err(TransportError::MissingTlsRoots));
        }

        #[test]
        fn room_session_lan_commands_and_shutdown_wake_idle_transport() {
            use crate::rooms::{RoomEvent, RoomSession};
            let pki = mint_pki();
            let helper = LanLoopback::bind(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let mut session = RoomSession::connect_lan(LanConfig::peer_room(
                helper.url("/lan"),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            let events = session.subscribe();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match events
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                {
                    Some(RoomEvent::Admitted { .. }) => break,
                    Some(RoomEvent::Phase(_)) => (),
                    other => panic!("unexpected LAN event {other:?}"),
                }
            }
            session.send_reliable(vec![8, 1]).unwrap();
            assert_eq!(
                helper.recv_timeout(Duration::from_secs(2)),
                Some(vec![8, 1])
            );
            helper.send(vec![8, 2]).unwrap();
            loop {
                match events
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                {
                    Some(RoomEvent::PeerReady { .. }) => (),
                    Some(RoomEvent::Frame { bytes, .. }) => {
                        assert_eq!(bytes, [8, 2]);
                        break;
                    }
                    other => panic!("expected LAN frame, got {other:?}"),
                }
            }
            session.close();
            assert!(matches!(events.wait(), Some(RoomEvent::Closed)));
            assert!(events.wait().is_none());
        }

        #[test]
        fn loopback_helper_exchanges_frames_with_matching_leaf_pin() {
            let pki = mint_pki();
            let helper = LanLoopback::bind(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let mut client = LanTransport::connect(LanConfig::peer_room(
                helper.url("/lan"),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            match client.recv_timeout(Duration::from_secs(2)) {
                Some(TransportEvent::Open { protocol }) => {
                    assert_eq!(protocol, ARENA_PROTOBUF);
                }
                other => panic!("expected open, got {other:?}"),
            }
            client.send(vec![1, 2, 3]).unwrap();
            assert_eq!(
                helper.recv_timeout(Duration::from_secs(2)).as_deref(),
                Some([1, 2, 3].as_slice())
            );
            helper.send(vec![9, 8]).unwrap();
            loop {
                match client.recv_timeout(Duration::from_secs(2)) {
                    Some(TransportEvent::Binary(bytes)) => {
                        assert_eq!(bytes, vec![9, 8]);
                        break;
                    }
                    Some(TransportEvent::PeerReady { .. } | TransportEvent::Open { .. }) => {}
                    other => panic!("expected binary, got {other:?}"),
                }
            }
            assert_eq!(
                client.send(vec![0; PEER_ROOM_MAX_PAYLOAD + 1]),
                Err(TransportError::OversizedFrame)
            );
            client.close();
        }

        #[test]
        fn untrusted_mismatched_and_unencrypted_endpoints_fail_closed() {
            let pki = mint_pki();
            let helper = LanLoopback::bind(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let untrusted = LanTransport::connect(LanConfig::peer_room(
                helper.url("/lan"),
                pki.other_pin.clone(),
            ));
            assert!(untrusted.is_err());

            let mismatch = LanLoopback::bind(
                pki.mismatch.clone(),
                pki.mismatch_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let mismatched = LanTransport::connect(LanConfig::peer_room(
                mismatch.url("/lan"),
                pki.mismatch_pin.clone(),
            ));
            assert!(mismatched.is_err());

            let plain = PlainLoopback::bind().unwrap();
            let mut cfg = LanConfig::peer_room(plain.ws_url(), pki.leaf_pin.clone());
            assert_eq!(cfg.admit(), Err(TransportError::UnencryptedLan));
            cfg.url = plain.wss_url();
            let unencrypted = LanTransport::connect(cfg);
            assert!(unencrypted.is_err());
        }

        #[test]
        fn transport_queue_full_is_bounded() {
            let pki = mint_pki();
            let helper = LanLoopback::bind_stalled(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerLink,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let client = LanTransport::connect(LanConfig::peer_link(
                helper.url("/lan"),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            let payload = vec![7u8; 1024];
            let mut filled = false;
            for _ in 0..4096 {
                match client.send(payload.clone()) {
                    Ok(()) => {}
                    Err(TransportError::QueueFull) => {
                        filled = true;
                        break;
                    }
                    Err(err) => panic!("{err}"),
                }
            }
            assert!(filled, "send queue stayed below capacity");
        }

        #[test]
        fn transport_publishes_wakeup_without_idle_poll() {
            let pki = mint_pki();
            let helper = LanLoopback::bind(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let mut client = LanTransport::connect(LanConfig::peer_room(
                helper.url("/lan"),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            let _ = client.recv_timeout(Duration::from_secs(2));
            assert!(
                client.next_wakeup().is_some(),
                "live peer watch publishes a deadline"
            );
            client.close();
            assert_eq!(client.next_wakeup(), None);
        }

        #[test]
        fn external_wake_unblocks_wait_event_without_polling() {
            let pki = mint_pki();
            let helper = LanLoopback::bind(
                pki.identity.clone(),
                pki.leaf_pin.clone(),
                FrameCap::PeerRoom,
                Encoding::StrictProtobuf,
            )
            .unwrap();
            let client = LanTransport::connect(LanConfig::peer_room(
                helper.url("/lan"),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            match client.recv_timeout(Duration::from_secs(2)) {
                Some(TransportEvent::Open { .. }) => {}
                other => panic!("expected open, got {other:?}"),
            }
            while let Some(event) = client.try_recv() {
                match event {
                    TransportEvent::Open { .. } | TransportEvent::PeerReady { .. } => {}
                    other => panic!("expected peer ready, got {other:?}"),
                }
            }
            let seen = client.wake_generation();
            let wake = client.wake_handle();
            let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
            let waiter = std::thread::spawn(move || {
                let ready = client.wait_ready_after(seen);
                let _ = done_tx.send(ready);
                client
            });
            wake.notify();
            match done_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(LanReady::External) | Ok(LanReady::Event(_)) => {}
                other => panic!("external wake did not release wait_event, got {other:?}"),
            }
            let client = waiter.join().unwrap();
            match client.wait_ready() {
                LanReady::External | LanReady::Event(_) => {}
                other => panic!("expected leftover command wake, got {other:?}"),
            }
            let wake = client.wake_handle();
            let (event_tx, event_rx) = std::sync::mpsc::sync_channel(1);
            let waiter = std::thread::spawn(move || {
                let event = client.wait_event();
                let _ = event_tx.send(event);
                client
            });
            wake.notify();
            match event_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(None) | Ok(Some(_)) => {}
                other => panic!("external wake did not release wait_event, got {other:?}"),
            }
            let client = waiter.join().unwrap();
            client.notify();
            let (late_tx, late_rx) = std::sync::mpsc::sync_channel(1);
            let waiter = std::thread::spawn(move || {
                let ready = client.wait_ready();
                let _ = late_tx.send(ready);
                client
            });
            match late_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(LanReady::External) | Ok(LanReady::Event(_)) => {}
                other => panic!("notify before wait_ready was lost, got {other:?}"),
            }
            let mut client = waiter.join().unwrap();
            client.interrupt();
            assert_eq!(client.wait_ready(), LanReady::Shutdown);
            client.close();
        }
    }
}
