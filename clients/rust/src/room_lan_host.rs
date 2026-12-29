//! Standalone LAN host listener for pinned TLS 1.3 WebSocket rooms.
//!
//! This module is the missing native listen half of [`crate::room_lan`].
//! Callers supply an already-built [`rustls::ServerConfig`] identity, a
//! typed invite path and allowed origin, and a trusted LAN bind address.
//! The host binds a Tokio TCP listener on that interface, admits TLS
//! WebSocket peers that negotiate `arena.protobuf.v1`, and publishes
//! connect / binary / close events. Frames follow the peer-room 16 KiB
//! cap (or the peer-link 64 KiB cap) and per-peer send queues hold at
//! most [`crate::room_transport::PENDING_QUEUE`] frames. The shared host
//! command queue holds [`LAN_HOST_CMD_QUEUE`] slots so every admitted peer
//! can occupy its per-peer allowance without exhausting the aggregate.
//!
//! rustls performs TLS. tokio-tungstenite performs the WebSocket
//! handshake and framing. There is no custom cryptography, no
//! certificate parser in this module, no unencrypted `ws://` downgrade,
//! no localhost-only bridge, and no WebView. Game seat IDs, tickets,
//! asset bytes, and the racing clock stay with the caller.
//!
//! Accept is event-driven. Each accepted socket has one handshake
//! deadline ([`crate::room_clock::GRID_CONNECT_TIMEOUT`]). Callers wait
//! on [`LanHost::wait_event`] or [`LanHost::next_wakeup`]; an idle host
//! reports no wakeup and never polls.
//!
//! The public listener API is exposed through `crate::rooms`.
//!
//! Tests: `cargo test --manifest-path clients/rust/Cargo.toml --features native-rooms room_lan_host`.

use crate::room_clock::GRID_CONNECT_TIMEOUT;
use crate::room_lan::FrameCap;
use crate::room_transport::{
    accept_protocol, validate_peer_link_frame, validate_peer_room_frame, Encoding, TransportError,
    ARENA_PROTOBUF, MAX_SEATS, PENDING_QUEUE,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Bounded pending host events across all admitted peers.
pub const LAN_HOST_EVENT_QUEUE: usize = PENDING_QUEUE * MAX_SEATS as usize;
/// Shared host command queue. Sized for every seat's per-peer send allowance.
pub const LAN_HOST_CMD_QUEUE: usize = PENDING_QUEUE * MAX_SEATS as usize;

/// One-shot TLS/WebSocket handshake deadline. Not a racing tick.
pub const LAN_HOST_HANDSHAKE_TIMEOUT: Duration = GRID_CONNECT_TIMEOUT;
/// Per-peer write stall.
pub const LAN_HOST_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Opaque connection identity assigned by the host. Not a game seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LanHostPeerId(u64);

impl LanHostPeerId {
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// Invite-bound WebSocket target. Path and origin stay immutable for the bind lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanInviteEndpoint {
    /// Absolute invite path, for example `/room`.
    pub path: String,
    /// Exact HTTPS or explicit IPv4 loopback UI origin browsers must present. Native pinned clients may omit `Origin`.
    pub allowed_origin: String,
}

impl LanInviteEndpoint {
    pub fn new(path: impl Into<String>, allowed_origin: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            allowed_origin: allowed_origin.into(),
        }
    }

    pub fn admit(&self) -> Result<(), TransportError> {
        admit_invite_endpoint(self)
    }
}

/// Host events. Payloads stay opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LanHostEvent {
    Connected {
        peer: LanHostPeerId,
        protocol: String,
        remote: SocketAddr,
    },
    Binary {
        peer: LanHostPeerId,
        bytes: Vec<u8>,
    },
    PeerClosed {
        peer: LanHostPeerId,
    },
    Failed(TransportError),
    Closed,
}

/// Admit a caller-specified bind address. Unspecified, multicast, and public
/// addresses fail closed. Loopback is a trusted local interface for tests
/// and same-device guests; the listener is not a localhost-only bridge.
pub fn admit_trusted_lan_interface(addr: SocketAddr) -> Result<SocketAddr, TransportError> {
    if !trusted_lan_ip(addr.ip()) {
        return Err(TransportError::InvalidUrl);
    }
    Ok(addr)
}

/// Admit the invite path and allowed origin.
pub fn admit_invite_endpoint(invite: &LanInviteEndpoint) -> Result<(), TransportError> {
    admit_invite_path(&invite.path)?;
    admit_allowed_origin(&invite.allowed_origin)
}

pub fn admit_invite_path(path: &str) -> Result<(), TransportError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains('?')
        || path.contains('#')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidUrl);
    }
    Ok(())
}

pub fn admit_allowed_origin(origin: &str) -> Result<(), TransportError> {
    if let Some(port) = origin.strip_prefix("http://127.0.0.1:") {
        return parse_origin_port(port).map(|_| ());
    }
    parse_https_origin(origin).map(|_| ())
}

fn trusted_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => trusted_lan_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return trusted_lan_ipv4(v4);
            }
            trusted_lan_ipv6(v6)
        }
    }
}

fn trusted_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn trusted_lan_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
}

fn parse_https_origin(origin: &str) -> Result<(String, Option<u16>), TransportError> {
    if origin.is_empty() || origin.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl);
    }
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("HTTPS://"))
        .ok_or(TransportError::InvalidUrl)?;
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
    {
        return Err(TransportError::InvalidUrl);
    }
    parse_origin_authority(rest)
}

fn parse_origin_authority(authority: &str) -> Result<(String, Option<u16>), TransportError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(TransportError::InvalidUrl)?;
        let host = &authority[1..end];
        if host.is_empty() || host.parse::<Ipv6Addr>().is_err() {
            return Err(TransportError::InvalidUrl);
        }
        let after = &authority[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(text) = after.strip_prefix(':') {
            Some(parse_origin_port(text)?)
        } else {
            return Err(TransportError::InvalidUrl);
        };
        return Ok((host.to_ascii_lowercase(), port));
    }
    if authority.contains(']') || authority.matches(':').count() > 1 {
        return Err(TransportError::InvalidUrl);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, text)) => (host, Some(parse_origin_port(text)?)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err(TransportError::InvalidUrl);
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_origin_port(text: &str) -> Result<u16, TransportError> {
    if text.is_empty() || text.as_bytes()[0] == b'0' || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::InvalidUrl);
    }
    let port: u16 = text.parse().map_err(|_| TransportError::InvalidUrl)?;
    if port == 0 {
        return Err(TransportError::InvalidUrl);
    }
    Ok(port)
}

fn origin_header_matches(allowed: &str, presented: &str) -> bool {
    if allowed.starts_with("http://127.0.0.1:") {
        return allowed == presented && admit_allowed_origin(allowed).is_ok();
    }
    match (parse_https_origin(allowed), parse_https_origin(presented)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn request_path(uri: &str) -> &str {
    if let Some(path) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    {
        if let Some(idx) = path.find('/') {
            return path[idx..].split('?').next().unwrap_or("/");
        }
        return "/";
    }
    uri.split('?').next().unwrap_or(uri)
}

fn select_strict_protocol(offered: Option<&str>) -> Result<&'static str, TransportError> {
    let offered = offered.ok_or(TransportError::ProtocolMismatch)?;
    for candidate in offered.split(',') {
        if accept_protocol(Encoding::StrictProtobuf, Some(candidate.trim())).is_ok() {
            return Ok(ARENA_PROTOBUF);
        }
    }
    Err(TransportError::ProtocolMismatch)
}

fn validate_host_frame(cap: FrameCap, bytes: &[u8]) -> Result<(), TransportError> {
    match cap {
        FrameCap::PeerRoom => validate_peer_room_frame(bytes),
        FrameCap::PeerLink => validate_peer_link_frame(bytes),
    }
}

#[cfg(feature = "native-rooms")]
mod io {
    use super::{
        admit_invite_endpoint, admit_trusted_lan_interface, origin_header_matches, request_path,
        select_strict_protocol, validate_host_frame, LanHostEvent, LanHostPeerId,
        LanInviteEndpoint, LAN_HOST_CMD_QUEUE, LAN_HOST_EVENT_QUEUE,
        LAN_HOST_HANDSHAKE_TIMEOUT, LAN_HOST_WRITE_TIMEOUT,
    };
    use crate::room_clock::MonoInstant;
    use crate::room_lan::FrameCap;
    use crate::room_transport::{TransportError, ARENA_PROTOBUF, MAX_SEATS, PENDING_QUEUE};
    use futures_util::{SinkExt, StreamExt};
    use rustls::ServerConfig;
    use std::collections::{HashMap, VecDeque};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{mpsc as std_mpsc, Arc, Condvar, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::runtime::Builder;
    use tokio::sync::{mpsc, watch, Notify};
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    /// Caller-supplied LAN host bind. Identity is an existing rustls server config.
    #[derive(Clone)]
    pub struct LanHostConfig {
        pub bind: SocketAddr,
        pub identity: Arc<ServerConfig>,
        pub invite: LanInviteEndpoint,
        pub frame_cap: FrameCap,
    }

    impl LanHostConfig {
        pub fn peer_room(
            bind: SocketAddr,
            identity: Arc<ServerConfig>,
            invite: LanInviteEndpoint,
        ) -> Self {
            Self {
                bind,
                identity,
                invite,
                frame_cap: FrameCap::PeerRoom,
            }
        }

        pub fn peer_link(
            bind: SocketAddr,
            identity: Arc<ServerConfig>,
            invite: LanInviteEndpoint,
        ) -> Self {
            Self {
                bind,
                identity,
                invite,
                frame_cap: FrameCap::PeerLink,
            }
        }

        pub fn admit(&self) -> Result<SocketAddr, TransportError> {
            admit_invite_endpoint(&self.invite)?;
            admit_trusted_lan_interface(self.bind)
        }
    }

    enum HostCmd {
        Send { peer: LanHostPeerId, bytes: Vec<u8> },
        ClosePeer(LanHostPeerId),
        Close,
    }

    enum PeerCmd {
        Send(Vec<u8>),
        Close,
    }

    enum WorkerNote {
        Connected {
            peer: LanHostPeerId,
            protocol: String,
            remote: SocketAddr,
            tx: mpsc::Sender<PeerCmd>,
        },
        Binary {
            peer: LanHostPeerId,
            bytes: Vec<u8>,
        },
        PeerClosed {
            peer: LanHostPeerId,
        },
        HandshakeDropped,
    }

    struct Shared {
        events: Mutex<VecDeque<LanHostEvent>>,
        ready: Condvar,
        closed: AtomicBool,
        pending_sends: Mutex<HashMap<LanHostPeerId, usize>>,
        send_ready: Notify,
        #[cfg(test)]
        wait_entered: Mutex<Option<std_mpsc::Sender<()>>>,
        #[cfg(test)]
        cmd_hold: watch::Sender<bool>,
        #[cfg(test)]
        cmd_held: Mutex<Option<std_mpsc::Sender<()>>>,
    }

    impl Shared {
        fn new() -> Self {
            #[cfg(test)]
            let (cmd_hold, _) = watch::channel(false);
            Self {
                events: Mutex::new(VecDeque::new()),
                ready: Condvar::new(),
                closed: AtomicBool::new(false),
                pending_sends: Mutex::new(HashMap::new()),
                send_ready: Notify::new(),
                #[cfg(test)]
                wait_entered: Mutex::new(None),
                #[cfg(test)]
                cmd_hold,
                #[cfg(test)]
                cmd_held: Mutex::new(None),
            }
        }

        #[cfg(test)]
        fn note_wait_event_entered(&self) {
            if let Some(tx) = self.wait_entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }

        fn push_event(&self, event: LanHostEvent) -> Result<(), TransportError> {
            let mut events = self.events.lock().unwrap();
            if events.len() >= LAN_HOST_EVENT_QUEUE {
                return Err(TransportError::QueueFull);
            }
            events.push_back(event);
            drop(events);
            self.ready.notify_all();
            Ok(())
        }

        fn pop_event(&self) -> Option<LanHostEvent> {
            self.events.lock().unwrap().pop_front()
        }

        fn mark_closed(&self) {
            let events = self.events.lock().unwrap();
            self.closed.store(true, Ordering::SeqCst);
            drop(events);
            self.ready.notify_all();
            self.send_ready.notify_waiters();
        }
    }

    enum QueueSend {
        PeerFull(Vec<u8>),
        CmdFull(Vec<u8>),
        Failed(TransportError),
    }

    /// Event-driven LAN host. The worker waits on accept, peer I/O, or a command.
    pub struct LanHost {
        tx: Option<mpsc::Sender<HostCmd>>,
        stop: Option<watch::Sender<bool>>,
        join: Option<JoinHandle<()>>,
        shared: Arc<Shared>,
        addr: SocketAddr,
        frame_cap: FrameCap,
        invite: LanInviteEndpoint,
    }

    impl LanHost {
        pub fn bind(config: LanHostConfig) -> Result<Self, TransportError> {
            let bind = config.admit()?;
            let listener = std::net::TcpListener::bind(bind).map_err(|_| TransportError::Closed)?;
            listener
                .set_nonblocking(true)
                .map_err(|_| TransportError::Closed)?;
            let addr = listener.local_addr().map_err(|_| TransportError::Closed)?;
            admit_trusted_lan_interface(addr)?;
            if addr.ip() != bind.ip() {
                return Err(TransportError::InvalidUrl);
            }
            let (tx, rx) = mpsc::channel(LAN_HOST_CMD_QUEUE);
            let (stop, stop_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
            let shared = Arc::new(Shared::new());
            let worker_shared = Arc::clone(&shared);
            #[cfg(test)]
            let cmd_hold_rx = shared.cmd_hold.subscribe();
            let identity = Arc::clone(&config.identity);
            let invite = config.invite.clone();
            let frame_cap = config.frame_cap;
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
                    rt.block_on(run_host(
                        listener,
                        identity,
                        invite,
                        frame_cap,
                        rx,
                        stop_rx,
                        #[cfg(test)]
                        cmd_hold_rx,
                        ready_tx,
                        worker_shared,
                    ));
                })
                .map_err(|_| TransportError::Closed)?;
            match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Ok(())) => Ok(Self {
                    tx: Some(tx),
                    stop: Some(stop),
                    join: Some(join),
                    shared,
                    addr,
                    frame_cap,
                    invite: config.invite,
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

        pub fn local_addr(&self) -> SocketAddr {
            self.addr
        }

        pub fn invite(&self) -> &LanInviteEndpoint {
            &self.invite
        }

        pub fn frame_cap(&self) -> FrameCap {
            self.frame_cap
        }

        /// `wss://` URL a pinned LAN client can dial for this bind and invite path.
        pub fn invite_url(&self) -> String {
            let host = match self.addr {
                SocketAddr::V4(v4) => v4.ip().to_string(),
                SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
            };
            format!("wss://{host}:{}{}", self.addr.port(), self.invite.path)
        }

        pub fn send(&self, peer: LanHostPeerId, bytes: Vec<u8>) -> Result<(), TransportError> {
            validate_host_frame(self.frame_cap, &bytes)?;
            self.try_queue_send(peer, bytes).map_err(|fail| match fail {
                QueueSend::PeerFull(_) | QueueSend::CmdFull(_) => TransportError::QueueFull,
                QueueSend::Failed(err) => err,
            })
        }

        /// Queue a frame, waiting for a free per-peer slot. Registers before the
        /// slot check so a write decrement cannot lose the wakeup. Waits only
        /// after [`TransportError::QueueFull`].
        pub async fn send_when_ready(
            &self,
            peer: LanHostPeerId,
            bytes: Vec<u8>,
        ) -> Result<(), TransportError> {
            validate_host_frame(self.frame_cap, &bytes)?;
            let deadline = tokio::time::Instant::now() + LAN_HOST_WRITE_TIMEOUT;
            let mut bytes = bytes;
            loop {
                let notified = self.shared.send_ready.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match self.try_queue_send(peer, bytes) {
                    Ok(()) => return Ok(()),
                    Err(QueueSend::PeerFull(pending) | QueueSend::CmdFull(pending)) => {
                        bytes = pending;
                        match tokio::time::timeout_at(deadline, notified).await {
                            Ok(()) => {}
                            Err(_) => return Err(TransportError::QueueFull),
                        }
                    }
                    Err(QueueSend::Failed(err)) => return Err(err),
                }
            }
        }

        fn try_queue_send(
            &self,
            peer: LanHostPeerId,
            bytes: Vec<u8>,
        ) -> Result<(), QueueSend> {
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(QueueSend::Failed(TransportError::Closed));
            }
            {
                let mut pending = self.shared.pending_sends.lock().unwrap();
                let slot = pending
                    .get_mut(&peer)
                    .ok_or(QueueSend::Failed(TransportError::Closed))?;
                if *slot >= PENDING_QUEUE {
                    return Err(QueueSend::PeerFull(bytes));
                }
                *slot += 1;
            }
            let Some(tx) = self.tx.as_ref() else {
                release_pending_slot(&self.shared, peer);
                return Err(QueueSend::Failed(TransportError::Closed));
            };
            match tx.try_send(HostCmd::Send { peer, bytes }) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(HostCmd::Send { bytes, .. })) => {
                    release_pending_slot(&self.shared, peer);
                    Err(QueueSend::CmdFull(bytes))
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    release_pending_slot(&self.shared, peer);
                    Err(QueueSend::Failed(TransportError::QueueFull))
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    release_pending_slot(&self.shared, peer);
                    Err(QueueSend::Failed(TransportError::Closed))
                }
            }
        }

        pub fn close_peer(&self, peer: LanHostPeerId) -> Result<(), TransportError> {
            self.tx
                .as_ref()
                .ok_or(TransportError::Closed)?
                .try_send(HostCmd::ClosePeer(peer))
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => TransportError::QueueFull,
                    mpsc::error::TrySendError::Closed(_) => TransportError::Closed,
                })
        }

        pub fn close(&mut self) {
            if let Some(tx) = self.tx.as_ref() {
                let _ = tx.try_send(HostCmd::Close);
            }
            self.shutdown();
        }

        /// Signal the worker to stop. Usable while the host is held behind [`Arc`].
        pub fn request_stop(&self) {
            if let Some(stop) = self.stop.as_ref() {
                let _ = stop.send(true);
            }
        }

        pub fn try_recv(&self) -> Option<LanHostEvent> {
            self.shared.pop_event()
        }

        /// Block until a host event. The worker wakes this waiter; callers never sleep-poll.
        pub fn wait_event(&self) -> Option<LanHostEvent> {
            let mut events = self.shared.events.lock().unwrap();
            loop {
                if let Some(event) = events.pop_front() {
                    return Some(event);
                }
                if self.shared.closed.load(Ordering::SeqCst) {
                    return None;
                }
                #[cfg(test)]
                self.shared.note_wait_event_entered();
                events = self.shared.ready.wait(events).unwrap();
            }
        }

        pub fn recv_timeout(&self, timeout: Duration) -> Option<LanHostEvent> {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                if let Some(event) = self.shared.pop_event() {
                    return Some(event);
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return None;
                }
                let guard = self.shared.events.lock().unwrap();
                if !guard.is_empty() {
                    drop(guard);
                    continue;
                }
                let _ = self.shared.ready.wait_timeout(guard, left).unwrap();
            }
        }

        /// Idle host has no deadline. Handshake timers stay inside the worker.
        pub fn next_wakeup(&self) -> Option<MonoInstant> {
            None
        }

        pub fn wait_duration(&self) -> Option<Duration> {
            None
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

        #[cfg(test)]
        pub(crate) fn arm_wait_event_entered(&self, tx: std_mpsc::Sender<()>) {
            *self.shared.wait_entered.lock().unwrap() = Some(tx);
        }

        #[cfg(test)]
        pub(crate) fn observe_wait_event_blocked(&self) {
            drop(self.shared.events.lock().unwrap());
        }

        #[cfg(test)]
        pub(crate) fn hold_commands(&self, hold: bool, held: Option<std_mpsc::Sender<()>>) {
            *self.shared.cmd_held.lock().unwrap() = held;
            let _ = self.shared.cmd_hold.send(hold);
        }
    }

    impl Drop for LanHost {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    async fn run_host(
        std_listener: std::net::TcpListener,
        identity: Arc<ServerConfig>,
        invite: LanInviteEndpoint,
        frame_cap: FrameCap,
        mut rx: mpsc::Receiver<HostCmd>,
        mut stop: watch::Receiver<bool>,
        #[cfg(test)] mut cmd_hold: watch::Receiver<bool>,
        ready: std_mpsc::SyncSender<Result<(), TransportError>>,
        shared: Arc<Shared>,
    ) {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(listener) => listener,
            Err(_) => {
                let _ = ready.send(Err(TransportError::Closed));
                return;
            }
        };
        let _ = ready.send(Ok(()));
        let acceptor = TlsAcceptor::from(identity);
        let (note_tx, mut note_rx) = mpsc::channel::<WorkerNote>(LAN_HOST_EVENT_QUEUE);
        let next_peer = AtomicU64::new(1);
        let live = AtomicUsize::new(0);
        let pending_handshakes = AtomicUsize::new(0);
        let mut peers: HashMap<LanHostPeerId, mpsc::Sender<PeerCmd>> = HashMap::new();

        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() {
                        break;
                    }
                }
                #[cfg(test)]
                changed = cmd_hold.changed() => {
                    let _ = changed;
                    if *cmd_hold.borrow() {
                        if let Some(tx) = shared.cmd_held.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                }
                cmd = rx.recv(), if command_recv_enabled(&shared) => {
                    match cmd {
                        Some(HostCmd::Send { peer, bytes }) => {
                            if let Some(tx) = peers.get(&peer) {
                                if tx.try_send(PeerCmd::Send(bytes)).is_err() {
                                    decrement_pending(&shared, peer);
                                    let _ = shared.push_event(LanHostEvent::Failed(TransportError::QueueFull));
                                }
                            } else {
                                decrement_pending(&shared, peer);
                                let _ = shared.push_event(LanHostEvent::Failed(TransportError::Closed));
                            }
                        }
                        Some(HostCmd::ClosePeer(peer)) => {
                            if let Some(tx) = peers.get(&peer) {
                                let _ = tx.try_send(PeerCmd::Close);
                            }
                        }
                        Some(HostCmd::Close) | None => break,
                    }
                    shared.send_ready.notify_waiters();
                }
                note = note_rx.recv() => {
                    match note {
                        Some(WorkerNote::Connected { peer, protocol, remote, tx }) => {
                            live.fetch_add(1, Ordering::SeqCst);
                            pending_handshakes.fetch_sub(1, Ordering::SeqCst);
                            peers.insert(peer, tx);
                            shared.pending_sends.lock().unwrap().insert(peer, 0);
                            push_or_fail(&shared, LanHostEvent::Connected { peer, protocol, remote });
                        }
                        Some(WorkerNote::Binary { peer, bytes }) => {
                            push_or_fail(&shared, LanHostEvent::Binary { peer, bytes });
                        }
                        Some(WorkerNote::PeerClosed { peer }) => {
                            if peers.remove(&peer).is_some() {
                                live.fetch_sub(1, Ordering::SeqCst);
                                shared.pending_sends.lock().unwrap().remove(&peer);
                                shared.send_ready.notify_waiters();
                                push_or_fail(&shared, LanHostEvent::PeerClosed { peer });
                            }
                        }
                        Some(WorkerNote::HandshakeDropped) => {
                            pending_handshakes.fetch_sub(1, Ordering::SeqCst);
                        }
                        None => break,
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, remote)) = accepted else {
                        continue;
                    };
                    if !super::trusted_lan_ip(remote.ip()) {
                        continue;
                    }
                    if live.load(Ordering::SeqCst) + pending_handshakes.load(Ordering::SeqCst)
                        >= MAX_SEATS as usize
                    {
                        continue;
                    }
                    pending_handshakes.fetch_add(1, Ordering::SeqCst);
                    let peer = LanHostPeerId(next_peer.fetch_add(1, Ordering::SeqCst));
                    let acceptor = acceptor.clone();
                    let invite = invite.clone();
                    let notes = note_tx.clone();
                    let peer_shared = Arc::clone(&shared);
                    tokio::spawn(async move {
                        handshake_and_serve(
                            peer,
                            tcp,
                            remote,
                            acceptor,
                            invite,
                            frame_cap,
                            notes,
                            peer_shared,
                        )
                        .await;
                    });
                }
            }
        }

        for (_, tx) in peers.drain() {
            let _ = tx.try_send(PeerCmd::Close);
        }
        let _ = shared.push_event(LanHostEvent::Closed);
        shared.mark_closed();
    }

    fn command_recv_enabled(shared: &Shared) -> bool {
        #[cfg(test)]
        {
            !*shared.cmd_hold.borrow()
        }
        #[cfg(not(test))]
        {
            let _ = shared;
            true
        }
    }

    fn release_pending_slot(shared: &Shared, peer: LanHostPeerId) {
        let mut pending = shared.pending_sends.lock().unwrap();
        if let Some(slot) = pending.get_mut(&peer) {
            *slot = slot.saturating_sub(1);
        }
    }

    fn decrement_pending(shared: &Shared, peer: LanHostPeerId) {
        release_pending_slot(shared, peer);
        shared.send_ready.notify_waiters();
    }

    fn push_or_fail(shared: &Shared, event: LanHostEvent) {
        if shared.push_event(event).is_err() {
            let _ = shared.push_event(LanHostEvent::Failed(TransportError::QueueFull));
        }
    }

    async fn handshake_and_serve(
        peer: LanHostPeerId,
        tcp: TcpStream,
        remote: SocketAddr,
        acceptor: TlsAcceptor,
        invite: LanInviteEndpoint,
        frame_cap: FrameCap,
        notes: mpsc::Sender<WorkerNote>,
        shared: Arc<Shared>,
    ) {
        let _ = tcp.set_nodelay(true);
        let admitted = tokio::time::timeout(
            LAN_HOST_HANDSHAKE_TIMEOUT,
            admit_tls_websocket(tcp, &acceptor, &invite, frame_cap),
        )
        .await;
        let Ok(Ok((ws, protocol))) = admitted else {
            let _ = notes.send(WorkerNote::HandshakeDropped).await;
            return;
        };
        // Extra slot admits Close while the per-peer send cap is full.
        let (cmd_tx, cmd_rx) = mpsc::channel(PENDING_QUEUE + 1);
        if notes
            .send(WorkerNote::Connected {
                peer,
                protocol,
                remote,
                tx: cmd_tx,
            })
            .await
            .is_err()
        {
            return;
        }
        serve_peer(peer, ws, frame_cap, cmd_rx, notes, shared).await;
    }

    async fn admit_tls_websocket(
        tcp: TcpStream,
        acceptor: &TlsAcceptor,
        invite: &LanInviteEndpoint,
        frame_cap: FrameCap,
    ) -> Result<
        (
            WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
            String,
        ),
        TransportError,
    > {
        let tls = acceptor
            .accept(tcp)
            .await
            .map_err(|_| TransportError::InvalidTlsRoots)?;
        websocket_accept(tls, invite, frame_cap).await
    }

    async fn websocket_accept<S>(
        stream: S,
        invite: &LanInviteEndpoint,
        frame_cap: FrameCap,
    ) -> Result<(WebSocketStream<S>, String), TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(frame_cap.max_bytes());
        config.max_frame_size = Some(frame_cap.max_bytes());
        let path = invite.path.clone();
        let allowed_origin = invite.allowed_origin.clone();
        let ws = tokio_tungstenite::accept_hdr_async_with_config(
            stream,
            move |request: &Request, mut response: Response| {
                let target = request_path(request.uri().path());
                if target != path {
                    return Err(ErrorResponse::new(Some("invite path mismatch".into())));
                }
                if request.uri().query().is_some() {
                    return Err(ErrorResponse::new(Some("invite path mismatch".into())));
                }
                if let Some(origin) = request
                    .headers()
                    .get("Origin")
                    .and_then(|v| v.to_str().ok())
                {
                    if !origin_header_matches(&allowed_origin, origin) {
                        return Err(ErrorResponse::new(Some("origin rejected".into())));
                    }
                }
                let offered = request
                    .headers()
                    .get("Sec-WebSocket-Protocol")
                    .and_then(|value| value.to_str().ok());
                match select_strict_protocol(offered) {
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
        .map_err(|_| TransportError::ProtocolMismatch)?;
        Ok((ws, ARENA_PROTOBUF.to_string()))
    }

    async fn serve_peer(
        peer: LanHostPeerId,
        mut ws: WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
        frame_cap: FrameCap,
        mut cmds: mpsc::Receiver<PeerCmd>,
        notes: mpsc::Sender<WorkerNote>,
        shared: Arc<Shared>,
    ) {
        loop {
            tokio::select! {
                cmd = cmds.recv() => {
                    match cmd {
                        Some(PeerCmd::Send(bytes)) => {
                            let wrote = validate_host_frame(frame_cap, &bytes).is_ok()
                                && tokio::time::timeout(LAN_HOST_WRITE_TIMEOUT, ws.send(Message::Binary(bytes.into())))
                                    .await
                                    .ok()
                                    .and_then(Result::ok)
                                    .is_some();
                            decrement_pending(&shared, peer);
                            if !wrote {
                                break;
                            }
                        }
                        Some(PeerCmd::Close) | None => {
                            let _ = tokio::time::timeout(LAN_HOST_WRITE_TIMEOUT, ws.close(None)).await;
                            break;
                        }
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Binary(data))) => {
                            let bytes = data.to_vec();
                            if validate_host_frame(frame_cap, &bytes).is_err() {
                                break;
                            }
                            if notes.send(WorkerNote::Binary { peer, bytes }).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = tokio::time::timeout(LAN_HOST_WRITE_TIMEOUT, ws.send(Message::Pong(payload))).await;
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        Some(Ok(_)) => break,
                    }
                }
            }
        }
        while let Ok(cmd) = cmds.try_recv() {
            if matches!(cmd, PeerCmd::Send(_)) {
                decrement_pending(&shared, peer);
            }
        }
        let _ = notes.send(WorkerNote::PeerClosed { peer }).await;
    }
}

#[cfg(feature = "native-rooms")]
pub use io::{LanHost, LanHostConfig};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn trusted_lan_interfaces_admit_private_loopback_and_link_local() {
        assert!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 8), 4433)))
                .is_ok()
        );
        assert!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::new(192, 168, 1, 4), 0)))
                .is_ok()
        );
        assert!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::new(172, 16, 0, 2), 9)))
                .is_ok()
        );
        assert!(admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).is_ok());
        assert!(admit_trusted_lan_interface(SocketAddr::from((
            Ipv4Addr::new(169, 254, 1, 1),
            4433
        )))
        .is_ok());
        assert!(admit_trusted_lan_interface(SocketAddr::from((Ipv6Addr::LOCALHOST, 4433))).is_ok());
        assert!(admit_trusted_lan_interface("[fd00::8]:4433".parse().unwrap()).is_ok());
        assert!(admit_trusted_lan_interface("[fe80::1]:4433".parse().unwrap()).is_ok());
    }

    #[test]
    fn unspecified_public_and_multicast_binds_fail_closed() {
        assert_eq!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4433))),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 4433))),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_trusted_lan_interface(SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 4433))),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_trusted_lan_interface("[::]:4433".parse().unwrap()),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_trusted_lan_interface("[2001:db8::1]:4433".parse().unwrap()),
            Err(TransportError::InvalidUrl)
        );
    }

    #[test]
    fn invite_path_and_origin_are_typed() {
        let invite = LanInviteEndpoint::new("/room", "https://10.0.0.8:4433");
        assert!(invite.admit().is_ok());
        assert_eq!(admit_invite_path("room"), Err(TransportError::InvalidUrl));
        assert_eq!(
            admit_invite_path("/room?x=1"),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_invite_path("/room name"),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_allowed_origin("http://10.0.0.8:4433"),
            Err(TransportError::InvalidUrl)
        );
        assert_eq!(
            admit_allowed_origin("https://10.0.0.8:4433/room"),
            Err(TransportError::InvalidUrl)
        );
        assert!(admit_allowed_origin("http://127.0.0.1:4288").is_ok());
        assert!(admit_allowed_origin("http://127.0.0.1:4288/path").is_err());
        assert!(!origin_header_matches(
            "http://127.0.0.1:4288",
            "http://127.0.0.1:4292"
        ));
        assert!(!origin_header_matches(
            "https://127.0.0.1:4288",
            "http://127.0.0.1:4288"
        ));
        assert!(admit_allowed_origin("https://[fd00::8]:4433").is_ok());
        assert!(origin_header_matches(
            "https://10.0.0.8:4433",
            "https://10.0.0.8:4433"
        ));
        assert!(!origin_header_matches(
            "https://10.0.0.8:4433",
            "https://evil.example:4433"
        ));
        assert_eq!(request_path("/room"), "/room");
        assert_eq!(
            select_strict_protocol(Some("arena.protobuf.v1")),
            Ok(ARENA_PROTOBUF)
        );
        assert_eq!(
            select_strict_protocol(Some("arena.json.v1")),
            Err(TransportError::ProtocolMismatch)
        );
        assert_eq!(
            select_strict_protocol(None),
            Err(TransportError::ProtocolMismatch)
        );
        assert_eq!(
            validate_host_frame(FrameCap::PeerRoom, &[]),
            Err(TransportError::EmptyFrame)
        );
        assert!(validate_host_frame(FrameCap::PeerRoom, &[1; 16 * 1024]).is_ok());
        assert_eq!(
            validate_host_frame(FrameCap::PeerRoom, &[1; 16 * 1024 + 1]),
            Err(TransportError::OversizedFrame)
        );
    }

    #[cfg(feature = "native-rooms")]
    mod native {
        use super::*;
        use crate::room_lan::{
            pinned_tls13_server_config, FrameCap, LanConfig, LanServerIdentity, LanTransport,
        };
        use crate::room_transport::tls::lan_leaf_pin_tls13_client_config;
        use crate::room_transport::{
            encode_sha256_der_pin, sha256_digest, validate_pinned_roots, TransportError,
            TransportEvent, ARENA_PROTOBUF, MAX_SEATS, PENDING_QUEUE,
        };
        use futures_util::SinkExt;
        use rustls::pki_types::ServerName;
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use tokio::net::TcpStream;
        use tokio_rustls::TlsConnector;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        struct TempPki {
            dir: PathBuf,
            identity: LanServerIdentity,
            leaf_pin: Vec<u8>,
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
            let dir = std::env::temp_dir().join(format!(
                "lan-host-pki-{}-{nanos}-{serial}",
                std::process::id()
            ));
            fs::create_dir(&dir).unwrap();
            mint_ca(&dir);
            mint_leaf(&dir);
            let identity = LanServerIdentity {
                cert_chain: fs::read(dir.join("server.crt")).unwrap(),
                private_key: fs::read(dir.join("server.key")).unwrap(),
            };
            let der = validate_pinned_roots(&identity.cert_chain)
                .unwrap()
                .remove(0);
            TempPki {
                leaf_pin: encode_sha256_der_pin(&sha256_digest(&der)).into_bytes(),
                identity,
                dir,
            }
        }

        fn mint_ca(dir: &PathBuf) {
            let cfg = dir.join("ca.cnf");
            fs::write(
                &cfg,
                "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=lan-host-root\n[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
            )
            .unwrap();
            let status = openssl()
                .args([
                    "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "2", "-nodes",
                    "-keyout",
                ])
                .arg(dir.join("ca.key"))
                .arg("-out")
                .arg(dir.join("ca.crt"))
                .arg("-subj")
                .arg("/CN=lan-host-root")
                .arg("-extensions")
                .arg("v3_ca")
                .arg("-config")
                .arg(&cfg)
                .status()
                .expect("openssl");
            assert!(status.success());
        }

        fn mint_leaf(dir: &PathBuf) {
            let status = openssl()
                .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout"])
                .arg(dir.join("server.key"))
                .arg("-out")
                .arg(dir.join("server.csr"))
                .arg("-subj")
                .arg("/CN=lan-host")
                .status()
                .expect("openssl");
            assert!(status.success());
            let ext = dir.join("server.ext");
            fs::write(
                &ext,
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
            )
            .unwrap();
            let status = openssl()
                .args(["x509", "-req", "-in"])
                .arg(dir.join("server.csr"))
                .arg("-CA")
                .arg(dir.join("ca.crt"))
                .arg("-CAkey")
                .arg(dir.join("ca.key"))
                .arg("-CAcreateserial")
                .arg("-out")
                .arg(dir.join("server.crt"))
                .args(["-days", "2", "-sha256", "-extfile"])
                .arg(&ext)
                .status()
                .expect("openssl");
            assert!(status.success());
        }

        fn bind_host(pki: &TempPki) -> LanHost {
            let identity = pinned_tls13_server_config(&pki.identity).unwrap();
            LanHost::bind(LanHostConfig::peer_room(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                identity,
                LanInviteEndpoint::new("/lan", "https://127.0.0.1"),
            ))
            .unwrap()
        }

        fn wait_connected(host: &LanHost) -> LanHostPeerId {
            loop {
                match host.recv_timeout(Duration::from_secs(2)) {
                    Some(LanHostEvent::Connected { peer, protocol, .. }) => {
                        assert_eq!(protocol, ARENA_PROTOBUF);
                        return peer;
                    }
                    Some(LanHostEvent::Failed(err)) => panic!("{err}"),
                    Some(_) => {}
                    None => panic!("host did not admit a peer"),
                }
            }
        }

        #[test]
        fn host_exchanges_frames_with_pinned_lan_client() {
            let pki = mint_pki();
            let mut host = bind_host(&pki);
            assert_eq!(host.next_wakeup(), None);
            let mut client = LanTransport::connect(LanConfig::peer_room(
                host.invite_url(),
                pki.leaf_pin.clone(),
            ))
            .unwrap();
            match client.recv_timeout(Duration::from_secs(2)) {
                Some(TransportEvent::Open { protocol }) => assert_eq!(protocol, ARENA_PROTOBUF),
                other => panic!("expected open, got {other:?}"),
            }
            let peer = wait_connected(&host);
            client.send(vec![1, 2, 3]).unwrap();
            loop {
                match host.recv_timeout(Duration::from_secs(2)) {
                    Some(LanHostEvent::Binary { peer: got, bytes }) => {
                        assert_eq!(got, peer);
                        assert_eq!(bytes, vec![1, 2, 3]);
                        break;
                    }
                    Some(_) => {}
                    None => panic!("missing binary event"),
                }
            }
            host.send(peer, vec![9, 8]).unwrap();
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
                host.send(peer, vec![0; FrameCap::PeerRoom.max_bytes() + 1]),
                Err(TransportError::OversizedFrame)
            );
            host.close_peer(peer).unwrap();
            loop {
                match host.recv_timeout(Duration::from_secs(2)) {
                    Some(LanHostEvent::PeerClosed { peer: got }) => {
                        assert_eq!(got, peer);
                        break;
                    }
                    Some(_) => {}
                    None => panic!("missing close event"),
                }
            }
            client.close();
            host.close();
        }

        #[test]
        fn wrong_path_origin_and_json_protocol_fail_closed() {
            let pki = mint_pki();
            let host = bind_host(&pki);
            let url = host.invite_url();
            let wrong_path = LanTransport::connect(LanConfig::peer_room(
                url.replace("/lan", "/other"),
                pki.leaf_pin.clone(),
            ));
            assert!(wrong_path.is_err());
            assert!(host.try_recv().is_none());

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                assert!(raw_handshake(
                    &host,
                    &pki,
                    "/lan",
                    Some("https://evil.example"),
                    "arena.protobuf.v1"
                )
                .await
                .is_err());
                assert!(raw_handshake(&host, &pki, "/lan", None, "arena.json.v1")
                    .await
                    .is_err());
                let mut ws = raw_handshake(
                    &host,
                    &pki,
                    "/lan",
                    Some("https://127.0.0.1"),
                    "arena.protobuf.v1",
                )
                .await
                .unwrap();
                ws.send(Message::Binary(vec![4, 5].into())).await.unwrap();
            });
            let peer = wait_connected(&host);
            loop {
                match host.recv_timeout(Duration::from_secs(2)) {
                    Some(LanHostEvent::Binary { bytes, .. }) => {
                        assert_eq!(bytes, vec![4, 5]);
                        break;
                    }
                    Some(LanHostEvent::Connected { .. }) => {}
                    other => panic!("expected admitted origin frame, got {other:?}"),
                }
            }
            host.close_peer(peer).ok();
        }

        #[test]
        fn arc_request_stop_wakes_blocked_wait_event() {
            let pki = mint_pki();
            let host = Arc::new(bind_host(&pki));
            while let Some(event) = host.try_recv() {
                assert_ne!(
                    event,
                    LanHostEvent::Closed,
                    "bind_host produced Closed before request_stop"
                );
            }

            let (entered_tx, entered_rx) = mpsc::channel();
            host.arm_wait_event_entered(entered_tx);

            let waiter_host = Arc::clone(&host);
            let (done_tx, done_rx) = mpsc::sync_channel(1);
            let waiter = thread::spawn(move || {
                let first = waiter_host.wait_event();
                let second = waiter_host.wait_event();
                let _ = done_tx.send((first, second));
            });
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("waiter did not enter wait_event");
            host.observe_wait_event_blocked();
            host.request_stop();
            let (first, second) = done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("request_stop did not wake blocked wait_event");
            waiter.join().unwrap();
            assert_eq!(first, Some(LanHostEvent::Closed));
            assert_eq!(second, None);
            assert_eq!(host.wait_event(), None);
        }

        fn wait_connected_n(host: &LanHost, count: usize) -> Vec<LanHostPeerId> {
            let mut peers = Vec::with_capacity(count);
            while peers.len() < count {
                match host.recv_timeout(Duration::from_secs(2)) {
                    Some(LanHostEvent::Connected { peer, protocol, .. }) => {
                        assert_eq!(protocol, ARENA_PROTOBUF);
                        peers.push(peer);
                    }
                    Some(LanHostEvent::Failed(err)) => panic!("{err}"),
                    Some(_) => {}
                    None => panic!("host did not admit {count} peers"),
                }
            }
            peers
        }

        #[test]
        fn host_send_burst_holds_per_peer_allowance_across_all_seats() {
            assert_eq!(LAN_HOST_CMD_QUEUE, PENDING_QUEUE * MAX_SEATS as usize);
            let pki = mint_pki();
            let host = bind_host(&pki);
            let guests = usize::from(MAX_SEATS) - 1;
            let mut clients = Vec::with_capacity(guests);
            for _ in 0..guests {
                let mut client = LanTransport::connect(LanConfig::peer_room(
                    host.invite_url(),
                    pki.leaf_pin.clone(),
                ))
                .unwrap();
                match client.recv_timeout(Duration::from_secs(2)) {
                    Some(TransportEvent::Open { protocol }) => {
                        assert_eq!(protocol, ARENA_PROTOBUF)
                    }
                    other => panic!("expected open, got {other:?}"),
                }
                clients.push(client);
            }
            let peers = wait_connected_n(&host, guests);
            let (held_tx, held_rx) = mpsc::channel();
            host.hold_commands(true, Some(held_tx));
            held_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("host worker did not hold commands");
            for (index, peer) in peers.iter().copied().enumerate() {
                for frame in 0..PENDING_QUEUE {
                    host.send(peer, vec![index as u8, frame as u8, 7])
                        .unwrap_or_else(|err| {
                            panic!("aggregate burst failed for peer {index} frame {frame}: {err}")
                        });
                }
                assert_eq!(
                    host.send(peer, vec![index as u8, 0xff, 7]),
                    Err(TransportError::QueueFull)
                );
            }
            let readers = clients
                .into_iter()
                .enumerate()
                .map(|(index, mut client)| {
                    thread::spawn(move || {
                        let mut seen = 0usize;
                        while seen < PENDING_QUEUE {
                            match client.recv_timeout(Duration::from_secs(2)) {
                                Some(TransportEvent::Binary(bytes)) => {
                                    assert_eq!(bytes, vec![index as u8, seen as u8, 7]);
                                    seen += 1;
                                }
                                Some(
                                    TransportEvent::Open { .. }
                                    | TransportEvent::PeerReady { .. },
                                ) => {}
                                other => panic!(
                                    "peer {index} missing burst frame {seen}: {other:?}"
                                ),
                            }
                        }
                        client.close();
                    })
                })
                .collect::<Vec<_>>();
            host.hold_commands(false, None);
            for reader in readers {
                reader.join().expect("burst reader");
            }
        }

        #[test]
        fn public_bind_is_rejected_before_listen() {
            let pki = mint_pki();
            let identity = pinned_tls13_server_config(&pki.identity).unwrap();
            let err = LanHost::bind(LanHostConfig::peer_room(
                SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 4433)),
                identity,
                LanInviteEndpoint::new("/lan", "https://8.8.8.8:4433"),
            ));
            assert!(matches!(err, Err(TransportError::InvalidUrl)));
        }

        async fn raw_handshake(
            host: &LanHost,
            pki: &TempPki,
            path: &str,
            origin: Option<&str>,
            protocol: &str,
        ) -> Result<
            tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
            (),
        > {
            let addr = host.local_addr();
            let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
            let pin = std::str::from_utf8(&pki.leaf_pin).map_err(|_| ())?;
            let mut tls = (*lan_leaf_pin_tls13_client_config(pin).map_err(|_| ())?).clone();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = TlsConnector::from(Arc::new(tls));
            let name = ServerName::try_from("127.0.0.1").map_err(|_| ())?;
            let stream = connector.connect(name, tcp).await.map_err(|_| ())?;
            let url = format!("wss://127.0.0.1:{}{path}", addr.port());
            let mut request = url.as_str().into_client_request().map_err(|_| ())?;
            request.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_str(protocol).map_err(|_| ())?,
            );
            if let Some(origin) = origin {
                request
                    .headers_mut()
                    .insert("Origin", HeaderValue::from_str(origin).map_err(|_| ())?);
            }
            let (ws, _) = tokio_tungstenite::client_async(request, stream)
                .await
                .map_err(|_| ())?;
            Ok(ws)
        }
    }
}
