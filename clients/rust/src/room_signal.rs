//! Internet WSS rendezvous signaling codec, event-driven client, and socket driver.
//!
//! Byte contract matches `sdk/browser/rendezvous.js` and
//! `sdk/browser/rendezvous-broker.js` (SDK 8fe84ef): a 2-byte header
//! `[kind, slot]` plus an optional payload, kinds 1–7. Two-seat rooms try a
//! direct DataChannel, then fall back to WSS relay. Three-to-eight-seat rooms
//! stay on relay, then carry mesh signals as opaque relayed frames. The SDK
//! owns the WebSocket through [`SignalSession`]. Deadlines come from
//! [`crate::room_clock::RoomClock`]; idle sessions report no wakeup.

use crate::room_clock::{
    Clock, Deadline, MonoInstant, RoomClock, SystemClock, TimerKind, GRID_CONNECT_TIMEOUT,
    LIVENESS_TIMEOUT,
};
use crate::room_transport::{
    accept_protocol, offer_protocols, validate_pinned_roots, validate_release,
    validate_rendezvous_frame, validate_rendezvous_url, validate_seat_count, validate_uuid_v4,
    BoundedQueue, Encoding, IceConfig, ParsedRoomUrl, RoomConfig, RoomMode, RouteKind,
    TransportCommand, TransportError, UrlScheme, ARENA_PROTOBUF, MAX_SEATS, PEER_ROOM_MAX_PAYLOAD,
    RENDEZVOUS_MAX_FRAME,
};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

/// Broker / client create envelope.
pub const KIND_CREATE: u8 = 1;
/// Broker / client join envelope.
pub const KIND_JOIN: u8 = 2;
/// Broker accept envelope.
pub const KIND_ACCEPT: u8 = 3;
/// Opaque match-frame envelope (WSS relay pass-through).
pub const KIND_MATCH: u8 = 4;
/// Signaling envelope. Two-seat WebRTC control uses this kind.
pub const KIND_SIGNAL: u8 = 5;
/// Leave / dead-peer envelope.
pub const KIND_LEAVE: u8 = 6;
/// Host seal envelope.
pub const KIND_SEAL: u8 = 7;

/// Client introduction deadline (`registration` in `rendezvous.js`).
pub const REGISTRATION_MS: u64 = 12_000;
/// Creator direct-attempt fallback (`negotiate` timer in `rendezvous.js`).
pub const DIRECT_FALLBACK_MS: u64 = 6_500;
/// Outbound WSS buffer cap (`channel.bufferedAmount>512*1024`).
pub const BUFFERED_CAP: usize = 512 * 1024;
/// Auth payload is `count.ticket` (38 ASCII bytes).
pub const AUTH_PAYLOAD_LEN: usize = 38;
/// Auth frame is the 2-byte header plus the auth payload.
pub const AUTH_FRAME_LEN: usize = 2 + AUTH_PAYLOAD_LEN;
/// Arena protobuf kind for `signal` frames.
pub const ARENA_SIGNAL_KIND: u8 = 8;
/// Maximum UTF-8 signaling string that still fits a 16 KiB payload.
pub const MAX_SIGNAL_CHARS: usize = PEER_ROOM_MAX_PAYLOAD;

const TIMER_REGISTRATION: u32 = 1;
const TIMER_FALLBACK: u32 = 2;
const TIMER_SEAT_LIVE: u32 = 16;

/// Signaling failure. Validators fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalError {
    Transport(TransportError),
    InvalidKind,
    InvalidSlot,
    InvalidAuth,
    MalformedFrame,
    MalformedSignal,
    ProtocolMismatch,
    TlsDowngrade,
    UnexpectedFrame,
    NotReady,
    Closed,
    Clock,
}

impl fmt::Display for SignalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "{err}"),
            Self::InvalidKind => f.write_str("invalid rendezvous kind"),
            Self::InvalidSlot => f.write_str("invalid rendezvous slot"),
            Self::InvalidAuth => f.write_str("invalid rendezvous auth"),
            Self::MalformedFrame => f.write_str("malformed rendezvous frame"),
            Self::MalformedSignal => f.write_str("malformed rendezvous signal"),
            Self::ProtocolMismatch => f.write_str("protocol mismatch"),
            Self::TlsDowngrade => f.write_str("tls downgrade rejected"),
            Self::UnexpectedFrame => f.write_str("unexpected rendezvous frame"),
            Self::NotReady => f.write_str("signaling not ready"),
            Self::Closed => f.write_str("signaling closed"),
            Self::Clock => f.write_str("clock error"),
        }
    }
}

impl std::error::Error for SignalError {}

impl From<TransportError> for SignalError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

/// Decoded rendezvous envelope. Payloads are owned copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendezvousMessage {
    pub kind: u8,
    pub slot: u8,
    pub payload: Vec<u8>,
}

impl RendezvousMessage {
    pub fn create(count: u8, ticket: &str) -> Result<Self, SignalError> {
        Ok(Self {
            kind: KIND_CREATE,
            slot: 0,
            payload: encode_auth_payload(count, ticket)?,
        })
    }

    pub fn join(count: u8, ticket: &str) -> Result<Self, SignalError> {
        Ok(Self {
            kind: KIND_JOIN,
            slot: 0,
            payload: encode_auth_payload(count, ticket)?,
        })
    }

    pub fn accept(slot: u8) -> Self {
        Self {
            kind: KIND_ACCEPT,
            slot,
            payload: Vec::new(),
        }
    }

    pub fn match_frame(slot: u8, payload: Vec<u8>) -> Self {
        Self {
            kind: KIND_MATCH,
            slot,
            payload,
        }
    }

    pub fn signal_frame(slot: u8, payload: Vec<u8>) -> Self {
        Self {
            kind: KIND_SIGNAL,
            slot,
            payload,
        }
    }

    pub fn leave(slot: u8) -> Self {
        Self {
            kind: KIND_LEAVE,
            slot,
            payload: Vec::new(),
        }
    }

    pub fn seal() -> Self {
        Self {
            kind: KIND_SEAL,
            slot: 0,
            payload: Vec::new(),
        }
    }
}

/// Parsed create/join payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthPayload {
    pub count: u8,
    pub ticket: String,
}

/// TLS attachment for rendezvous sockets. Internet `wss://` uses Mozilla
/// WebPKI unless the caller pins dedicated roots for a custom or local
/// broker. Verification never drops to plaintext after a `wss://` URL was
/// accepted, and a later `ws://` reconnect is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsAttachment {
    /// `ws://127.0.0.1` only.
    LoopbackPlain,
    /// Ordinary Internet `wss://` with Mozilla WebPKI roots.
    WebPki,
    /// `wss://` with caller-supplied dedicated roots.
    Pinned { roots: Vec<u8> },
}

/// Application-facing signaling event. Transport commands are drained separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalEvent {
    Admitted { slot: u8 },
    Match { slot: u8, payload: Vec<u8> },
    Signal { slot: u8, text: String },
    MeshSignal { slot: u8, text: String },
    Route(RouteKind),
    PeerReady { slot: u8 },
    PeerClosed { slot: u8 },
    StartRtc { initiator: bool },
    Closed,
    Failed(SignalError),
}

/// Session phase for the introduction client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalPhase {
    Idle,
    Connecting,
    Registering,
    Waiting,
    Negotiating,
    Relay,
    Direct,
    Reconnecting,
    Closed,
}

/// Encode kinds 1–7. Auth, leave, accept, and seal payloads are checked.
pub fn encode_message(message: &RendezvousMessage) -> Result<Vec<u8>, SignalError> {
    encode_frame(message.kind, message.slot, &message.payload)
}

/// Encode a rendezvous frame. Rejects unknown kinds and oversized payloads.
pub fn encode_frame(kind: u8, slot: u8, payload: &[u8]) -> Result<Vec<u8>, SignalError> {
    validate_outbound(kind, slot, payload)?;
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(kind);
    out.push(slot);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a rendezvous frame. Length must be 2..=16386.
pub fn decode_frame(bytes: &[u8]) -> Result<RendezvousMessage, SignalError> {
    validate_rendezvous_frame(bytes)?;
    let kind = bytes[0];
    let slot = bytes[1];
    if !(KIND_CREATE..=KIND_SEAL).contains(&kind) {
        return Err(SignalError::InvalidKind);
    }
    let payload = bytes[2..].to_vec();
    validate_inbound_shape(kind, slot, &payload)?;
    Ok(RendezvousMessage {
        kind,
        slot,
        payload,
    })
}

/// `count.ticket` with a single digit seat count and a lowercase UUID v4 ticket.
pub fn encode_auth_payload(count: u8, ticket: &str) -> Result<Vec<u8>, SignalError> {
    validate_seat_count(count)?;
    validate_uuid_v4(ticket).map_err(|_| TransportError::InvalidTicket)?;
    let mut out = Vec::with_capacity(AUTH_PAYLOAD_LEN);
    out.push(b'0' + count);
    out.push(b'.');
    out.extend_from_slice(ticket.as_bytes());
    if out.len() != AUTH_PAYLOAD_LEN {
        return Err(SignalError::InvalidAuth);
    }
    Ok(out)
}

/// Parse a create/join payload. Extra bytes, uppercase UUID, and counts outside
/// 2–8 are rejected.
pub fn decode_auth_payload(payload: &[u8]) -> Result<AuthPayload, SignalError> {
    if payload.len() != AUTH_PAYLOAD_LEN {
        return Err(SignalError::InvalidAuth);
    }
    if payload.iter().any(|b| *b < 0x20 || *b > 0x7e) {
        return Err(SignalError::InvalidAuth);
    }
    if payload[1] != b'.' {
        return Err(SignalError::InvalidAuth);
    }
    let count = payload[0].wrapping_sub(b'0');
    validate_seat_count(count).map_err(|_| SignalError::InvalidAuth)?;
    let ticket = std::str::from_utf8(&payload[2..]).map_err(|_| SignalError::InvalidAuth)?;
    validate_uuid_v4(ticket).map_err(|_| TransportError::InvalidTicket)?;
    Ok(AuthPayload {
        count,
        ticket: ticket.to_string(),
    })
}

/// UUID v4 room id required by `rendezvous.js`.
pub fn validate_room_id(room: &str) -> Result<(), SignalError> {
    validate_uuid_v4(room).map_err(|_| TransportError::InvalidRoom.into())
}

/// UUID v4 ticket required by `rendezvous.js`.
pub fn validate_ticket(ticket: &str) -> Result<(), SignalError> {
    validate_uuid_v4(ticket).map_err(|_| TransportError::InvalidTicket.into())
}

/// Rendezvous URL: `wss://` or `ws://127.0.0.1` only.
pub fn validate_signal_url(url: &str) -> Result<ParsedRoomUrl, SignalError> {
    Ok(validate_rendezvous_url(url)?)
}

/// Internet TLS plan. `wss://` trusts Mozilla WebPKI when `roots` is absent
/// and pins dedicated roots when they are supplied. Loopback `ws://` stays
/// unencrypted. Invalid roots and later scheme downgrade fail closed.
pub fn tls_attachment(url: &str, roots: Option<&[u8]>) -> Result<TlsAttachment, SignalError> {
    let parsed = validate_rendezvous_url(url)?;
    match parsed.scheme {
        UrlScheme::Wss => match roots {
            Some(roots) => {
                validate_pinned_roots(roots)?;
                Ok(TlsAttachment::Pinned {
                    roots: roots.to_vec(),
                })
            }
            None => Ok(TlsAttachment::WebPki),
        },
        UrlScheme::Ws => {
            if let Some(roots) = roots {
                validate_pinned_roots(roots)?;
            }
            Ok(TlsAttachment::LoopbackPlain)
        }
    }
}

/// Compatibility alias for [`tls_attachment`].
pub fn dedicated_tls_attachment(
    url: &str,
    roots: Option<&[u8]>,
) -> Result<TlsAttachment, SignalError> {
    tls_attachment(url, roots)
}

/// Build the TLS 1.3 client config for a rendezvous attachment. Loopback
/// plaintext returns `None`. Internet WSS uses [`crate::room_transport::tls`].
pub fn tls13_client_config(
    attachment: &TlsAttachment,
) -> Result<Option<std::sync::Arc<rustls::ClientConfig>>, SignalError> {
    match attachment {
        TlsAttachment::LoopbackPlain => Ok(None),
        TlsAttachment::WebPki => Ok(Some(
            crate::room_transport::tls::internet_tls13_client_config(None)?,
        )),
        TlsAttachment::Pinned { roots } => Ok(Some(
            crate::room_transport::tls::internet_tls13_client_config(Some(roots))?,
        )),
    }
}

/// Reconnect must keep the original TLS posture. A `wss://` introduction never
/// reconnects as `ws://`.
pub fn validate_reconnect_url(original: &str, candidate: &str) -> Result<(), SignalError> {
    let from = validate_rendezvous_url(original)?;
    let to = validate_rendezvous_url(candidate)?;
    if from.scheme == UrlScheme::Wss && to.scheme != UrlScheme::Wss {
        return Err(SignalError::TlsDowngrade);
    }
    Ok(())
}

/// Encode an Arena protobuf `signal` frame after schema bind (kind 8, field 20).
/// Matches `WireCodec.encode({type:'signal',signal})` in `rendezvous.js`.
pub fn encode_arena_signal(text: &str) -> Result<Vec<u8>, SignalError> {
    if text.is_empty() || text.len() > MAX_SIGNAL_CHARS {
        return Err(SignalError::MalformedSignal);
    }
    let mut out = Vec::with_capacity(4 + text.len());
    out.push(0x08);
    out.push(ARENA_SIGNAL_KIND);
    write_len_field(&mut out, 20, text.as_bytes());
    if out.len() > PEER_ROOM_MAX_PAYLOAD {
        return Err(TransportError::OversizedFrame.into());
    }
    Ok(out)
}

/// Decode an Arena protobuf `signal` frame. Extra fields are skipped.
pub fn decode_arena_signal(bytes: &[u8]) -> Result<String, SignalError> {
    if bytes.is_empty() || bytes.len() > PEER_ROOM_MAX_PAYLOAD {
        return Err(if bytes.is_empty() {
            TransportError::EmptyFrame.into()
        } else {
            TransportError::OversizedFrame.into()
        });
    }
    let mut i = 0;
    let mut kind = None;
    let mut signal = None;
    while i < bytes.len() {
        let tag = read_varint(bytes, &mut i).ok_or(SignalError::MalformedSignal)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 0) => {
                kind = Some(read_varint(bytes, &mut i).ok_or(SignalError::MalformedSignal)?);
            }
            (20, 2) => {
                let raw = read_len_bytes(bytes, &mut i).ok_or(SignalError::MalformedSignal)?;
                let text = std::str::from_utf8(raw).map_err(|_| SignalError::MalformedSignal)?;
                signal = Some(text.to_string());
            }
            _ => skip_field(bytes, &mut i, wire).ok_or(SignalError::MalformedSignal)?,
        }
    }
    if kind != Some(u64::from(ARENA_SIGNAL_KIND)) {
        return Err(SignalError::MalformedSignal);
    }
    let text = signal.ok_or(SignalError::MalformedSignal)?;
    if text.is_empty() {
        return Err(SignalError::MalformedSignal);
    }
    Ok(text)
}

fn validate_outbound(kind: u8, slot: u8, payload: &[u8]) -> Result<(), SignalError> {
    if !(KIND_CREATE..=KIND_SEAL).contains(&kind) {
        return Err(SignalError::InvalidKind);
    }
    if payload.len() > PEER_ROOM_MAX_PAYLOAD {
        return Err(TransportError::OversizedFrame.into());
    }
    match kind {
        KIND_CREATE | KIND_JOIN => {
            if slot != 0 {
                return Err(SignalError::InvalidSlot);
            }
            decode_auth_payload(payload)?;
        }
        KIND_ACCEPT => {
            if !payload.is_empty() || slot > MAX_SEATS {
                return Err(SignalError::MalformedFrame);
            }
        }
        KIND_MATCH | KIND_SIGNAL => {
            if slot > MAX_SEATS {
                return Err(SignalError::InvalidSlot);
            }
        }
        KIND_LEAVE => {
            if !payload.is_empty() || slot == 0 || slot > MAX_SEATS {
                return Err(SignalError::MalformedFrame);
            }
        }
        KIND_SEAL => {
            if slot != 0 || !payload.is_empty() {
                return Err(SignalError::MalformedFrame);
            }
        }
        _ => return Err(SignalError::InvalidKind),
    }
    if 2 + payload.len() > RENDEZVOUS_MAX_FRAME {
        return Err(TransportError::OversizedFrame.into());
    }
    Ok(())
}

fn validate_inbound_shape(kind: u8, slot: u8, payload: &[u8]) -> Result<(), SignalError> {
    match kind {
        KIND_CREATE | KIND_JOIN => {
            if slot != 0 {
                return Err(SignalError::InvalidSlot);
            }
            decode_auth_payload(payload)?;
        }
        KIND_ACCEPT => {
            if !payload.is_empty() {
                return Err(SignalError::MalformedFrame);
            }
        }
        KIND_LEAVE => {
            if !payload.is_empty() {
                return Err(SignalError::MalformedFrame);
            }
        }
        KIND_SEAL => {
            if slot != 0 || !payload.is_empty() {
                return Err(SignalError::MalformedFrame);
            }
        }
        KIND_MATCH | KIND_SIGNAL => {}
        _ => return Err(SignalError::InvalidKind),
    }
    let _ = slot;
    Ok(())
}

fn write_len_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    write_varint(out, u64::from((field << 3) | 2));
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(bytes: &[u8], i: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    for _ in 0..10 {
        let b = *bytes.get(*i)?;
        *i += 1;
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
    None
}

fn read_len_bytes<'a>(bytes: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(bytes, i)? as usize;
    let end = i.checked_add(len)?;
    let slice = bytes.get(*i..end)?;
    *i = end;
    Some(slice)
}

fn skip_field(bytes: &[u8], i: &mut usize, wire: u8) -> Option<()> {
    match wire {
        0 => {
            read_varint(bytes, i)?;
            Some(())
        }
        1 => {
            *i = i.checked_add(8)?;
            (*i <= bytes.len()).then_some(())
        }
        2 => {
            read_len_bytes(bytes, i)?;
            Some(())
        }
        5 => {
            *i = i.checked_add(4)?;
            (*i <= bytes.len()).then_some(())
        }
        _ => None,
    }
}

/// Event-driven rendezvous client. [`SignalSession`] owns the socket and
/// feeds this state machine. Direct callers may still inject RTC events,
/// drain commands, then sleep until [`Self::next_wakeup`] or the next I/O
/// event. Idle sessions never poll.
#[derive(Debug)]
pub struct RoomSignal<C: Clock> {
    config: RoomConfig,
    creator: bool,
    clock: RoomClock<C>,
    phase: SignalPhase,
    slot: Option<u8>,
    tls: TlsAttachment,
    signals: BoundedQueue<Vec<u8>>,
    commands: Vec<TransportCommand>,
    events: Vec<SignalEvent>,
    outbound: Vec<Vec<u8>>,
    buffered: usize,
    local_ready: bool,
    remote_ready: bool,
    detached: bool,
    sealed: bool,
    live_seats: HashMap<u8, ()>,
    multiplexed: bool,
    registration: Option<crate::room_clock::TimerId>,
    fallback: Option<crate::room_clock::TimerId>,
}

impl RoomSignal<SystemClock> {
    pub fn system(config: RoomConfig, creator: bool, now_ms: i64) -> Result<Self, SignalError> {
        Self::new(config, creator, SystemClock::new(), now_ms)
    }
}

impl<C: Clock> RoomSignal<C> {
    pub fn new(
        config: RoomConfig,
        creator: bool,
        clock: C,
        now_ms: i64,
    ) -> Result<Self, SignalError> {
        if config.mode != RoomMode::Rendezvous {
            return Err(TransportError::InvalidUrl.into());
        }
        validate_release(&config.release)?;
        validate_room_id(&config.room)?;
        validate_ticket(&config.ticket)?;
        validate_seat_count(config.count)?;
        config.validate(now_ms)?;
        let tls = tls_attachment(&config.url, config.tls_roots.as_deref())?;
        Ok(Self {
            config,
            creator,
            clock: RoomClock::new(clock),
            phase: SignalPhase::Idle,
            slot: None,
            tls,
            signals: BoundedQueue::signals(),
            commands: Vec::new(),
            events: Vec::new(),
            outbound: Vec::new(),
            buffered: 0,
            local_ready: false,
            remote_ready: false,
            detached: false,
            sealed: false,
            live_seats: HashMap::new(),
            multiplexed: false,
            registration: None,
            fallback: None,
        })
    }

    pub fn phase(&self) -> SignalPhase {
        self.phase
    }

    pub fn slot(&self) -> Option<u8> {
        self.slot
    }

    pub fn creator(&self) -> bool {
        self.creator
    }

    fn legacy_pair(&self) -> bool {
        self.config.count == 2 && !self.multiplexed
    }

    pub fn count(&self) -> u8 {
        self.config.count
    }

    pub fn tls(&self) -> &TlsAttachment {
        &self.tls
    }

    pub fn route(&self) -> Option<RouteKind> {
        match self.phase {
            SignalPhase::Direct => Some(RouteKind::Direct),
            SignalPhase::Relay => Some(RouteKind::Relay),
            _ => None,
        }
    }

    pub fn signal_queue_len(&self) -> usize {
        self.signals.len()
    }

    pub fn signal_queue_cap(&self) -> usize {
        self.signals.cap()
    }

    pub fn peer_alive(&self) -> bool {
        self.clock.peer().is_alive()
    }

    /// Next deadline. `None` means wait only for I/O — never poll.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.phase == SignalPhase::Closed {
            None
        } else {
            self.clock.next_wakeup()
        }
    }

    pub fn wait_duration(&self) -> Option<Duration> {
        if self.phase == SignalPhase::Closed {
            None
        } else {
            self.clock.wait_duration()
        }
    }

    pub fn drain_commands(&mut self) -> Vec<TransportCommand> {
        std::mem::take(&mut self.commands)
    }

    pub fn drain_events(&mut self) -> Vec<SignalEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn drain_outbound(&mut self) -> Vec<Vec<u8>> {
        let frames = std::mem::take(&mut self.outbound);
        self.buffered = 0;
        frames
    }

    /// Open the introduction socket. Arms the 12 s registration deadline.
    pub fn start(&mut self) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Idle && self.phase != SignalPhase::Reconnecting {
            return Err(SignalError::NotReady);
        }
        self.phase = SignalPhase::Connecting;
        self.commands.push(TransportCommand::Connect);
        self.arm_registration()?;
        Ok(())
    }

    pub fn on_open(&mut self, protocol: Option<&str>) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Connecting && self.phase != SignalPhase::Reconnecting {
            return self.fail(SignalError::UnexpectedFrame);
        }
        if accept_protocol(Encoding::StrictProtobuf, protocol).is_err() {
            return self.fail(SignalError::ProtocolMismatch);
        }
        let _ = ARENA_PROTOBUF;
        self.clock.reconnect_succeeded();
        self.phase = SignalPhase::Registering;
        let payload = encode_auth_payload(self.config.count, &self.config.ticket)?;
        let kind = if self.creator { KIND_CREATE } else { KIND_JOIN };
        self.send_frame(kind, 0, &payload)?;
        Ok(())
    }

    pub fn on_binary(&mut self, bytes: &[u8]) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.detached || self.phase == SignalPhase::Closed {
            return Ok(());
        }
        let message = match decode_frame(bytes) {
            Ok(message) => message,
            Err(err) => return self.fail(err),
        };
        self.note_activity(message.slot)?;
        match message.kind {
            KIND_ACCEPT => self.on_accept(message.slot),
            KIND_LEAVE => self.on_leave(message.slot),
            KIND_SIGNAL => self.on_signal_frame(message.slot, message.payload),
            KIND_MATCH => self.on_match_frame(message.slot, message.payload),
            _ => self.fail(SignalError::UnexpectedFrame),
        }
    }

    pub fn on_socket_closed(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Closed {
            return Ok(());
        }
        if self.detached || self.phase == SignalPhase::Direct {
            return Ok(());
        }
        self.begin_reconnect()
    }

    pub fn on_socket_failed(&mut self) -> Result<(), SignalError> {
        self.on_socket_closed()
    }

    /// Drain due deadlines. Call only when [`Self::next_wakeup`] is due.
    pub fn on_wakeup(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Closed {
            return Ok(());
        }
        let fired = self.clock.drain_due();
        for deadline in fired {
            self.on_deadline(deadline)?;
            if self.phase == SignalPhase::Closed {
                break;
            }
        }
        Ok(())
    }

    pub fn on_rtc_open(&mut self) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Negotiating {
            return Ok(());
        }
        self.local_ready = true;
        if !self.creator {
            self.send_control("ready")?;
        } else if self.remote_ready {
            self.commit(RouteKind::Direct)?;
        }
        Ok(())
    }

    pub fn on_rtc_signal(&mut self, body: &str) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Negotiating {
            return Ok(());
        }
        let mut text = String::from("rtc:");
        text.push_str(body);
        self.send_control(&text)
    }

    pub fn on_rtc_frame(&mut self, bytes: &[u8]) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Direct {
            return self.fail(SignalError::UnexpectedFrame);
        }
        let slot = self.note_direct_activity()?;
        self.events.push(SignalEvent::Match {
            slot,
            payload: bytes.to_vec(),
        });
        Ok(())
    }

    fn note_direct_activity(&mut self) -> Result<u8, SignalError> {
        self.ensure_open()?;
        if self.phase != SignalPhase::Direct {
            return Err(SignalError::NotReady);
        }
        let seat = if self.creator {
            self.slot.unwrap_or(1)
        } else {
            0
        };
        self.note_activity(seat)?;
        Ok(seat)
    }

    pub fn on_rtc_closed(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Direct {
            return self.finish();
        }
        if self.phase == SignalPhase::Negotiating {
            return self.fallback();
        }
        Ok(())
    }

    /// Queue an inbound WebRTC/control signal. Overflow at 64 fails closed.
    pub fn push_signal(&mut self, payload: Vec<u8>) -> Result<(), SignalError> {
        self.ensure_open()?;
        if payload.len() > PEER_ROOM_MAX_PAYLOAD {
            return Err(TransportError::OversizedFrame.into());
        }
        self.signals.try_push(payload).map_err(SignalError::from)
    }

    pub fn pop_signal(&mut self) -> Option<Vec<u8>> {
        self.signals.pop()
    }

    /// Send an opaque match frame. Relay wraps kind 4; direct emits the bytes
    /// for the DataChannel adapter through [`SignalEvent::Match`].
    pub fn send_match(&mut self, payload: &[u8]) -> Result<(), SignalError> {
        self.ensure_open()?;
        if payload.is_empty() {
            return Err(TransportError::EmptyFrame.into());
        }
        if payload.len() > PEER_ROOM_MAX_PAYLOAD {
            return Err(TransportError::OversizedFrame.into());
        }
        match self.phase {
            SignalPhase::Relay | SignalPhase::Waiting => {
                let slot = self.slot.filter(|seat| *seat > 0 || !self.creator);
                let slot = slot.ok_or(SignalError::NotReady)?;
                if self.creator && slot == 0 {
                    return Err(SignalError::NotReady);
                }
                self.send_frame(KIND_MATCH, slot, payload)
            }
            SignalPhase::Direct => {
                self.events.push(SignalEvent::Match {
                    slot: self.slot.unwrap_or(0),
                    payload: payload.to_vec(),
                });
                Ok(())
            }
            _ => Err(SignalError::NotReady),
        }
    }

    /// Creator relay of a match frame to one guest seat.
    pub fn relay_match(&mut self, slot: u8, payload: &[u8]) -> Result<(), SignalError> {
        self.ensure_open()?;
        if !self.creator || self.phase != SignalPhase::Relay {
            return Err(SignalError::NotReady);
        }
        if slot == 0 || slot >= self.config.count {
            return Err(SignalError::InvalidSlot);
        }
        self.send_frame(KIND_MATCH, slot, payload)
    }

    /// Creator 3–8 mesh signal, carried as kind 5 while the broker still
    /// multiplexes, or as a relayed protobuf frame after admission.
    pub fn send_mesh_signal(&mut self, slot: u8, text: &str) -> Result<(), SignalError> {
        self.ensure_open()?;
        if self.legacy_pair() {
            return Err(SignalError::NotReady);
        }
        let payload = encode_arena_signal(text)?;
        if self.phase == SignalPhase::Relay || self.phase == SignalPhase::Waiting {
            let dest = if self.creator {
                slot
            } else {
                self.slot.ok_or(SignalError::NotReady)?
            };
            if self.creator && (slot == 0 || slot >= self.config.count) {
                return Err(SignalError::InvalidSlot);
            }
            return self.send_frame(KIND_SIGNAL, dest, &payload);
        }
        Err(SignalError::NotReady)
    }

    pub fn seal(&mut self) -> Result<(), SignalError> {
        self.ensure_open()?;
        if !self.creator {
            return Err(SignalError::NotReady);
        }
        self.sealed = true;
        self.send_frame(KIND_SEAL, 0, &[])?;
        if !self.legacy_pair() {
            self.clock.arm_mesh().map_err(|_| SignalError::Clock)?;
        }
        Ok(())
    }

    pub fn leave(&mut self, slot: u8) -> Result<(), SignalError> {
        self.ensure_open()?;
        if !self.creator || slot == 0 || slot >= self.config.count {
            return Err(SignalError::InvalidSlot);
        }
        self.send_frame(KIND_LEAVE, slot, &[])?;
        self.drop_seat(slot);
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), SignalError> {
        self.finish()
    }

    fn on_accept(&mut self, slot: u8) -> Result<(), SignalError> {
        if self.creator && slot == 0 && self.phase == SignalPhase::Registering {
            self.cancel_registration();
            self.phase = SignalPhase::Waiting;
            self.slot = Some(0);
            self.events.push(SignalEvent::Admitted { slot: 0 });
            return Ok(());
        }
        if slot == 0 || slot >= self.config.count {
            return self.fail(SignalError::InvalidSlot);
        }
        if self.creator {
            if self.phase != SignalPhase::Waiting && self.phase != SignalPhase::Relay {
                return self.fail(SignalError::UnexpectedFrame);
            }
            if self.live_seats.contains_key(&slot) {
                return self.fail(SignalError::UnexpectedFrame);
            }
            // Only the committed route carries gameplay heartbeats. The
            // negotiation deadline owns a two-seat attempt until then.
            if !self.legacy_pair() {
                self.attach_seat(slot)?;
                self.events.push(SignalEvent::PeerReady { slot });
            }
            self.slot = Some(slot);
            if self.legacy_pair() {
                return self.begin_direct_attempt();
            }
            self.phase = SignalPhase::Relay;
            self.events.push(SignalEvent::Route(RouteKind::Relay));
            return Ok(());
        }
        if self.slot.is_some() && self.slot != Some(slot) {
            return self.fail(SignalError::InvalidSlot);
        }
        if self.phase != SignalPhase::Registering {
            return self.fail(SignalError::UnexpectedFrame);
        }
        self.cancel_registration();
        self.slot = Some(slot);
        self.events.push(SignalEvent::Admitted { slot });
        if self.legacy_pair() {
            return self.begin_direct_attempt();
        }
        self.phase = SignalPhase::Relay;
        self.attach_seat(0)?;
        self.events.push(SignalEvent::Route(RouteKind::Relay));
        Ok(())
    }

    fn on_leave(&mut self, slot: u8) -> Result<(), SignalError> {
        if !self.creator || self.legacy_pair() {
            return self.finish();
        }
        if slot == 0 || slot >= self.config.count {
            return self.fail(SignalError::InvalidSlot);
        }
        self.drop_seat(slot);
        self.events.push(SignalEvent::PeerClosed { slot });
        Ok(())
    }

    fn on_signal_frame(&mut self, slot: u8, payload: Vec<u8>) -> Result<(), SignalError> {
        if self.legacy_pair() {
            // Late ICE candidates can cross the relay commit.
            if self.phase == SignalPhase::Relay && self.slot == Some(slot) {
                return Ok(());
            }
            if self.phase != SignalPhase::Negotiating {
                return self.fail(SignalError::UnexpectedFrame);
            }
            if self.slot != Some(slot) && !(self.creator && self.slot == Some(slot)) {
                if self.creator && slot == 0 {
                    return self.fail(SignalError::InvalidSlot);
                }
                if !self.creator && self.slot != Some(slot) {
                    return self.fail(SignalError::InvalidSlot);
                }
            }
            if self.creator && self.slot != Some(slot) {
                return self.fail(SignalError::InvalidSlot);
            }
            self.push_signal(payload.clone())?;
            let result = self.handle_control(&payload);
            let _ = self.signals.pop();
            return result;
        }
        if self.phase != SignalPhase::Relay && self.phase != SignalPhase::Waiting {
            return self.fail(SignalError::UnexpectedFrame);
        }
        if !self.creator && self.slot != Some(slot) && slot != 0 {
            return self.fail(SignalError::InvalidSlot);
        }
        self.push_signal(payload.clone())?;
        let _ = self.signals.pop();
        if let Ok(text) = decode_arena_signal(&payload) {
            if !self.creator {
                self.note_mesh_signal(&text)?;
            }
            self.events.push(SignalEvent::MeshSignal { slot, text });
        } else {
            self.events.push(SignalEvent::Signal {
                slot,
                text: String::new(),
            });
        }
        Ok(())
    }

    fn on_match_frame(&mut self, slot: u8, payload: Vec<u8>) -> Result<(), SignalError> {
        if self.phase != SignalPhase::Relay {
            return self.fail(SignalError::UnexpectedFrame);
        }
        if self.creator {
            if slot == 0 || slot >= self.config.count || !self.live_seats.contains_key(&slot) {
                return self.fail(SignalError::InvalidSlot);
            }
        } else if self.slot != Some(slot) {
            return self.fail(SignalError::InvalidSlot);
        }
        if !self.legacy_pair() {
            if let Ok(text) = decode_arena_signal(&payload) {
                if !self.creator {
                    self.note_mesh_signal(&text)?;
                }
            }
        }
        self.events.push(SignalEvent::Match { slot, payload });
        Ok(())
    }

    fn handle_control(&mut self, payload: &[u8]) -> Result<(), SignalError> {
        let text = decode_arena_signal(payload)?;
        if let Some(body) = text.strip_prefix("rtc:") {
            self.events.push(SignalEvent::Signal {
                slot: self.slot.unwrap_or(0),
                text: format!("rtc:{body}"),
            });
            return Ok(());
        }
        if self.creator && text == "ready" {
            self.remote_ready = true;
            if self.local_ready {
                self.commit(RouteKind::Direct)?;
            }
            return Ok(());
        }
        if self.creator && text == "fallback" {
            return self.fallback();
        }
        if !self.creator && (text == "relay" || (text == "direct" && self.local_ready)) {
            let mode = if text == "direct" {
                RouteKind::Direct
            } else {
                RouteKind::Relay
            };
            return self.commit(mode);
        }
        self.fail(SignalError::MalformedSignal)
    }

    fn begin_direct_attempt(&mut self) -> Result<(), SignalError> {
        self.phase = SignalPhase::Negotiating;
        self.local_ready = false;
        self.remote_ready = false;
        self.events.push(SignalEvent::StartRtc {
            initiator: self.creator,
        });
        if self.creator {
            let id = self
                .clock
                .arm(
                    TimerKind::Custom(TIMER_FALLBACK),
                    Duration::from_millis(DIRECT_FALLBACK_MS),
                )
                .map_err(|_| SignalError::Clock)?;
            self.fallback = Some(id);
        }
        Ok(())
    }

    fn fallback(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Direct {
            return self.finish();
        }
        if self.phase != SignalPhase::Negotiating {
            return Ok(());
        }
        if self.creator {
            self.commit(RouteKind::Relay)
        } else {
            self.send_control("fallback")
        }
    }

    fn commit(&mut self, mode: RouteKind) -> Result<(), SignalError> {
        if self.phase != SignalPhase::Negotiating && self.phase != SignalPhase::Relay {
            return Ok(());
        }
        self.cancel_fallback();
        self.phase = match mode {
            RouteKind::Direct => SignalPhase::Direct,
            RouteKind::Relay => SignalPhase::Relay,
        };
        if self.creator {
            let slot = self.slot.unwrap_or(1);
            self.events.push(SignalEvent::PeerReady { slot });
            if self.legacy_pair() {
                let text = match mode {
                    RouteKind::Direct => "direct",
                    RouteKind::Relay => "relay",
                };
                self.send_control(text)?;
            }
        }
        self.events.push(SignalEvent::Route(mode));
        self.attach_seat(if self.creator {
            self.slot.unwrap_or(1)
        } else {
            0
        })?;
        if mode == RouteKind::Direct {
            self.detached = true;
            if !self.creator {
                self.commands.push(TransportCommand::Close);
            }
        }
        Ok(())
    }

    fn note_mesh_signal(&mut self, text: &str) -> Result<(), SignalError> {
        if self.legacy_pair() {
            return Ok(());
        }
        if text == "relay" {
            let _ = self.clock.cancel_kind(TimerKind::Mesh);
            if self.phase != SignalPhase::Relay {
                self.phase = SignalPhase::Relay;
                self.events.push(SignalEvent::Route(RouteKind::Relay));
            }
        } else if text == "direct" || text.starts_with("star:") {
            if text == "direct" {
                let _ = self.clock.cancel_kind(TimerKind::Mesh);
                for seat in 0..self.config.count {
                    self.clock
                        .cancel_kind(TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(seat)));
                }
                self.phase = SignalPhase::Direct;
                self.detached = true;
                self.events.push(SignalEvent::Route(RouteKind::Direct));
                self.commands.push(TransportCommand::Close);
            }
        }
        Ok(())
    }

    fn send_control(&mut self, text: &str) -> Result<(), SignalError> {
        let slot = self.slot.ok_or(SignalError::NotReady)?;
        let payload = encode_arena_signal(text)?;
        self.send_frame(KIND_SIGNAL, slot, &payload)
    }

    fn send_frame(&mut self, kind: u8, slot: u8, payload: &[u8]) -> Result<(), SignalError> {
        let frame = encode_frame(kind, slot, payload)?;
        if frame.len() > RENDEZVOUS_MAX_FRAME || self.buffered > BUFFERED_CAP {
            return self.fail(TransportError::QueueFull.into());
        }
        self.buffered = self.buffered.saturating_add(frame.len());
        self.outbound.push(frame.clone());
        self.commands.push(TransportCommand::Send(frame));
        Ok(())
    }

    fn attach_seat(&mut self, slot: u8) -> Result<(), SignalError> {
        self.live_seats.insert(slot, ());
        if self.legacy_pair() {
            self.clock.attach_peer().map_err(|_| SignalError::Clock)?;
        } else if !self.multiplexed {
            self.clock
                .arm(
                    TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(slot)),
                    LIVENESS_TIMEOUT,
                )
                .map_err(|_| SignalError::Clock)?;
        }
        Ok(())
    }

    fn drop_seat(&mut self, slot: u8) {
        self.live_seats.remove(&slot);
        if self.legacy_pair() {
            self.clock.detach_peer();
        } else {
            self.clock
                .cancel_kind(TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(slot)));
        }
    }

    fn note_activity(&mut self, source: u8) -> Result<(), SignalError> {
        if self.legacy_pair() && self.clock.peer().is_alive() {
            self.clock
                .note_peer_activity()
                .map_err(|_| SignalError::Clock)?;
        } else if !self.multiplexed {
            let slot = if self.creator { source } else { 0 };
            if self.live_seats.contains_key(&slot) {
                let kind = TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(slot));
                let _ = self.clock.cancel_kind(kind);
                self.clock
                    .arm(kind, LIVENESS_TIMEOUT)
                    .map_err(|_| SignalError::Clock)?;
            }
        }
        Ok(())
    }

    fn arm_registration(&mut self) -> Result<(), SignalError> {
        self.cancel_registration();
        let id = self
            .clock
            .arm(
                TimerKind::Custom(TIMER_REGISTRATION),
                Duration::from_millis(REGISTRATION_MS),
            )
            .map_err(|_| SignalError::Clock)?;
        self.registration = Some(id);
        Ok(())
    }

    fn cancel_registration(&mut self) {
        if let Some(id) = self.registration.take() {
            self.clock.cancel(id);
        }
    }

    fn cancel_fallback(&mut self) {
        if let Some(id) = self.fallback.take() {
            self.clock.cancel(id);
        }
        self.clock.cancel_kind(TimerKind::Custom(TIMER_FALLBACK));
    }

    fn on_deadline(&mut self, deadline: Deadline) -> Result<(), SignalError> {
        match deadline.kind {
            TimerKind::Custom(TIMER_REGISTRATION) => {
                self.registration = None;
                if matches!(
                    self.phase,
                    SignalPhase::Connecting | SignalPhase::Registering | SignalPhase::Reconnecting
                ) {
                    return self.finish();
                }
            }
            TimerKind::Custom(TIMER_FALLBACK) => {
                self.fallback = None;
                if self.phase == SignalPhase::Negotiating && self.creator {
                    return self.fallback();
                }
            }
            TimerKind::Reconnect => {
                if self.phase == SignalPhase::Reconnecting {
                    self.phase = SignalPhase::Connecting;
                    self.commands.push(TransportCommand::Reconnect);
                    self.commands.push(TransportCommand::Connect);
                    self.arm_registration()?;
                }
            }
            TimerKind::Liveness => {
                if self.legacy_pair() {
                    self.events.push(SignalEvent::PeerClosed {
                        slot: self.slot.unwrap_or(1),
                    });
                    return self.finish();
                }
            }
            TimerKind::Keepalive => {
                if self.clock.peer().is_alive() {
                    let _ = self.clock.rearm_keepalive();
                }
            }
            TimerKind::Mesh => {
                if !self.legacy_pair() && self.phase == SignalPhase::Relay {
                    self.events.push(SignalEvent::Route(RouteKind::Relay));
                }
            }
            TimerKind::Custom(id) if id >= TIMER_SEAT_LIVE && id < TIMER_SEAT_LIVE + 8 => {
                let slot = (id - TIMER_SEAT_LIVE) as u8;
                if self.live_seats.contains_key(&slot) {
                    self.drop_seat(slot);
                    self.events.push(SignalEvent::PeerClosed { slot });
                    if self.creator && !self.legacy_pair() && slot > 0 {
                        let _ = self.send_frame(KIND_LEAVE, slot, &[]);
                    } else if !self.creator {
                        return self.finish();
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn begin_reconnect(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Closed {
            return Ok(());
        }
        self.cancel_registration();
        self.cancel_fallback();
        self.phase = SignalPhase::Reconnecting;
        self.clock.arm_reconnect().map_err(|_| SignalError::Clock)?;
        Ok(())
    }

    fn fail(&mut self, err: SignalError) -> Result<(), SignalError> {
        self.events.push(SignalEvent::Failed(err.clone()));
        let _ = self.finish();
        Err(err)
    }

    fn finish(&mut self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Closed {
            return Ok(());
        }
        self.phase = SignalPhase::Closed;
        self.cancel_registration();
        self.cancel_fallback();
        self.clock.stop_reconnect();
        self.clock.detach_peer();
        self.clock.cancel_kind(TimerKind::Mesh);
        self.signals.clear();
        self.live_seats.clear();
        self.commands.push(TransportCommand::Close);
        self.events.push(SignalEvent::Closed);
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), SignalError> {
        if self.phase == SignalPhase::Closed {
            Err(SignalError::Closed)
        } else {
            Ok(())
        }
    }
}

/// Async rendezvous session that owns a real WebSocket. Internet `wss://`
/// dials with tokio-tungstenite after a tokio-rustls TLS 1.3 handshake.
/// Events are delivered from socket reads and deadline wakeups; idle
/// sessions wait rather than poll.
pub struct SignalSession {
    config: RoomConfig,
    signal: RoomSignal<SystemClock>,
    socket: Option<SignalSocket>,
    events: BoundedQueue<SignalEvent>,
}

pub(crate) enum SignalSocket {
    Plain(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>),
    Tls(tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl SignalSession {
    /// Dial the rendezvous URL, negotiate `arena.protobuf.v1`, and send the
    /// create or join introduction. The 12 s registration deadline is armed.
    pub async fn connect(config: RoomConfig, creator: bool) -> Result<Self, SignalError> {
        Self::connect_with_mode(config, creator, false).await
    }

    /// Multiplexed signaling for a two- to eight-seat transport cascade. Admission socket close/leave
    /// events own the broker slots until ICE commits. A gameplay inactivity
    /// timer would expire while the rest of the room is still choosing a route.
    #[cfg(feature = "arena-protobuf")]
    pub(crate) async fn connect_cascade(
        config: RoomConfig,
        creator: bool,
    ) -> Result<Self, SignalError> {
        Self::connect_with_mode(config, creator, true).await
    }

    async fn connect_with_mode(
        config: RoomConfig,
        creator: bool,
        multiplexed: bool,
    ) -> Result<Self, SignalError> {
        let now_ms = unix_now_ms();
        let mut signal = RoomSignal::system(config.clone(), creator, now_ms)?;
        signal.multiplexed = multiplexed;
        signal.start()?;
        let mut session = Self {
            config,
            signal,
            socket: None,
            events: BoundedQueue::admission(),
        };
        session.collect_events()?;
        session.drive_commands().await?;
        session.flush_outbound().await?;
        Ok(session)
    }

    pub fn phase(&self) -> SignalPhase {
        self.signal.phase()
    }

    pub fn slot(&self) -> Option<u8> {
        self.signal.slot()
    }

    pub fn creator(&self) -> bool {
        self.signal.creator()
    }

    pub fn route(&self) -> Option<RouteKind> {
        self.signal.route()
    }

    pub fn tls(&self) -> &TlsAttachment {
        self.signal.tls()
    }

    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        self.signal.next_wakeup()
    }

    pub fn wait_duration(&self) -> Option<Duration> {
        self.signal.wait_duration()
    }

    /// Wait for the next application event. Socket I/O and one-shot
    /// deadlines run until an event is produced or the session closes.
    pub async fn next_event(&mut self) -> Result<SignalEvent, SignalError> {
        loop {
            if let Some(event) = self.events.pop() {
                return Ok(event);
            }
            if self.signal.phase() == SignalPhase::Closed && self.socket.is_none() {
                return Ok(SignalEvent::Closed);
            }
            self.pump().await?;
        }
    }

    pub async fn send_match(&mut self, payload: &[u8]) -> Result<(), SignalError> {
        self.signal.send_match(payload)?;
        self.after_local().await
    }

    pub async fn relay_match(&mut self, slot: u8, payload: &[u8]) -> Result<(), SignalError> {
        self.signal.relay_match(slot, payload)?;
        self.after_local().await
    }

    pub async fn send_mesh_signal(&mut self, slot: u8, text: &str) -> Result<(), SignalError> {
        self.signal.send_mesh_signal(slot, text)?;
        self.after_local().await
    }

    pub(crate) async fn detach_mesh(&mut self) -> Result<(), SignalError> {
        self.signal.note_mesh_signal("direct")?;
        self.after_local().await
    }

    pub async fn seal(&mut self) -> Result<(), SignalError> {
        self.signal.seal()?;
        self.after_local().await
    }

    pub async fn leave(&mut self, slot: u8) -> Result<(), SignalError> {
        self.signal.leave(slot)?;
        self.after_local().await
    }

    pub async fn close(&mut self) -> Result<(), SignalError> {
        self.signal.close()?;
        self.after_local().await
    }

    pub async fn on_rtc_open(&mut self) -> Result<(), SignalError> {
        self.signal.on_rtc_open()?;
        self.after_local().await
    }

    pub async fn on_rtc_signal(&mut self, body: &str) -> Result<(), SignalError> {
        self.signal.on_rtc_signal(body)?;
        self.after_local().await
    }

    pub(crate) fn note_direct_activity(&mut self) -> Result<u8, SignalError> {
        self.signal.note_direct_activity()
    }

    pub async fn on_rtc_frame(&mut self, bytes: &[u8]) -> Result<(), SignalError> {
        self.signal.on_rtc_frame(bytes)?;
        self.after_local().await
    }

    pub async fn on_rtc_closed(&mut self) -> Result<(), SignalError> {
        self.signal.on_rtc_closed()?;
        self.after_local().await
    }

    async fn after_local(&mut self) -> Result<(), SignalError> {
        self.collect_events()?;
        self.drive_commands().await?;
        self.flush_outbound().await?;
        if self.signal.phase() == SignalPhase::Direct && self.socket.is_some() {
            self.close_socket().await;
        }
        Ok(())
    }

    async fn pump(&mut self) -> Result<(), SignalError> {
        if self.signal.wait_duration() == Some(Duration::ZERO) {
            self.signal.on_wakeup()?;
            return self.after_local().await;
        }
        self.drive_commands().await?;
        self.flush_outbound().await?;
        if self.socket.is_none() {
            if matches!(
                self.signal.phase(),
                SignalPhase::Connecting | SignalPhase::Reconnecting
            ) {
                self.wait_or_sleep().await?;
                return Ok(());
            }
            if self.signal.phase() == SignalPhase::Closed {
                return Ok(());
            }
            self.wait_or_sleep().await?;
            return Ok(());
        }
        self.read_or_wakeup().await
    }

    async fn wait_or_sleep(&mut self) -> Result<(), SignalError> {
        match self.signal.wait_duration() {
            Some(Duration::ZERO) => {
                self.signal.on_wakeup()?;
                self.after_local().await
            }
            Some(wait) => {
                tokio::time::sleep(wait).await;
                self.signal.on_wakeup()?;
                self.after_local().await
            }
            None => {
                if self.signal.phase() == SignalPhase::Closed {
                    Ok(())
                } else {
                    std::future::pending::<()>().await;
                    Ok(())
                }
            }
        }
    }

    async fn read_or_wakeup(&mut self) -> Result<(), SignalError> {
        let wait = self.signal.wait_duration();
        let incoming = {
            let socket = self.socket.as_mut().ok_or(SignalError::Closed)?;
            socket.next_message(wait).await
        };
        match incoming {
            SocketWait::Timeout => {
                self.signal.on_wakeup()?;
                self.after_local().await
            }
            SocketWait::Closed => {
                self.socket = None;
                self.signal.on_socket_closed()?;
                self.after_local().await
            }
            SocketWait::Failed => {
                self.socket = None;
                self.signal.on_socket_failed()?;
                self.after_local().await
            }
            SocketWait::Binary(bytes) => {
                self.signal.on_binary(&bytes)?;
                self.after_local().await
            }
            SocketWait::Ignore => Ok(()),
        }
    }

    fn collect_events(&mut self) -> Result<(), SignalError> {
        let drained = self.signal.drain_events();
        if self.events.len().saturating_add(drained.len()) > self.events.cap() {
            return Err(TransportError::QueueFull.into());
        }
        for event in drained {
            // Browser guests send controls on change only. A constant input
            // is not evidence of disconnection. Live sockets and ICE deliver
            // explicit close/failure events, including transport timeouts.
            if matches!(event, SignalEvent::Route(_)) && self.signal.legacy_pair() {
                self.signal.clock.detach_peer();
            }
            self.events.try_push(event).map_err(SignalError::from)?;
        }
        Ok(())
    }

    async fn drive_commands(&mut self) -> Result<(), SignalError> {
        let commands = self.signal.drain_commands();
        for command in commands {
            match command {
                TransportCommand::Connect | TransportCommand::Reconnect => {
                    if self.socket.is_none() && self.signal.phase() != SignalPhase::Closed {
                        self.dial().await?;
                    }
                }
                TransportCommand::Close => {
                    self.close_socket().await;
                }
                TransportCommand::Send(_) | TransportCommand::Signal { .. } => {}
            }
        }
        self.collect_events()
    }

    async fn dial(&mut self) -> Result<(), SignalError> {
        validate_reconnect_url(&self.config.url, &self.config.url)?;
        let parsed = validate_signal_url(&self.config.url)?;
        let (socket, protocol) = connect_socket(
            &self.config.url,
            self.config.origin.as_deref(),
            self.config.encoding,
            &parsed,
            self.signal.tls(),
        )
        .await?;
        self.socket = Some(socket);
        if let Err(err) = self.signal.on_open(Some(protocol.as_str())) {
            self.close_socket().await;
            return Err(err);
        }
        self.collect_events()?;
        self.flush_outbound().await
    }

    async fn flush_outbound(&mut self) -> Result<(), SignalError> {
        let frames = self.signal.drain_outbound();
        if frames.is_empty() {
            return Ok(());
        }
        let Some(socket) = self.socket.as_mut() else {
            if self.signal.phase() == SignalPhase::Closed {
                return Ok(());
            }
            return Err(SignalError::NotReady);
        };
        for frame in frames {
            if frame.len() > RENDEZVOUS_MAX_FRAME {
                return Err(TransportError::OversizedFrame.into());
            }
            socket.send_binary(frame).await?;
        }
        Ok(())
    }

    async fn close_socket(&mut self) {
        if let Some(mut socket) = self.socket.take() {
            let _ = socket.close().await;
        }
    }
}

pub(crate) enum SocketWait {
    Binary(Vec<u8>),
    Timeout,
    Closed,
    Failed,
    Ignore,
}

impl SignalSocket {
    pub(crate) async fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), SignalError> {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let send = async {
            match self {
                Self::Plain(ws) => ws.send(Message::Binary(bytes.into())).await,
                Self::Tls(ws) => ws.send(Message::Binary(bytes.into())).await,
            }
        };
        tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .map_err(|_| SignalError::from(TransportError::Closed))?
            .map_err(|_| SignalError::from(TransportError::Closed))
    }

    async fn close(&mut self) -> Result<(), SignalError> {
        use futures_util::SinkExt;
        let close = async {
            match self {
                Self::Plain(ws) => ws.close(None).await,
                Self::Tls(ws) => ws.close(None).await,
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), close).await;
        Ok(())
    }

    pub(crate) async fn next_message(&mut self, wait: Option<Duration>) -> SocketWait {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        let next = async {
            match self {
                Self::Plain(ws) => ws.next().await,
                Self::Tls(ws) => ws.next().await,
            }
        };
        let incoming = match wait {
            Some(duration) => match tokio::time::timeout(duration, next).await {
                Ok(value) => value,
                Err(_) => return SocketWait::Timeout,
            },
            None => next.await,
        };
        match incoming {
            Some(Ok(Message::Binary(data))) => {
                if data.len() > RENDEZVOUS_MAX_FRAME {
                    SocketWait::Failed
                } else {
                    SocketWait::Binary(data.to_vec())
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                let _ = self.send_pong(payload.to_vec()).await;
                SocketWait::Ignore
            }
            Some(Ok(Message::Pong(_))) => SocketWait::Ignore,
            Some(Ok(Message::Close(_))) | None => SocketWait::Closed,
            Some(Ok(_)) => SocketWait::Failed,
            Some(Err(_)) => SocketWait::Failed,
        }
    }

    async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), SignalError> {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        match self {
            Self::Plain(ws) => ws
                .send(Message::Pong(payload.into()))
                .await
                .map_err(|_| TransportError::Closed.into()),
            Self::Tls(ws) => ws
                .send(Message::Pong(payload.into()))
                .await
                .map_err(|_| TransportError::Closed.into()),
        }
    }
}

pub(crate) async fn connect_socket(
    url: &str,
    origin: Option<&str>,
    encoding: Encoding,
    parsed: &ParsedRoomUrl,
    tls: &TlsAttachment,
) -> Result<(SignalSocket, String), SignalError> {
    use rustls::pki_types::ServerName;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let port = parsed.port.unwrap_or(match parsed.scheme {
        UrlScheme::Wss => 443,
        UrlScheme::Ws => 80,
    });
    let target = socket_target(parsed, port);
    let tcp = tokio::time::timeout(GRID_CONNECT_TIMEOUT, TcpStream::connect(&target))
        .await
        .map_err(|_| SignalError::from(TransportError::Closed))?
        .map_err(|_| SignalError::from(TransportError::Closed))?;
    let _ = tcp.set_nodelay(true);

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(RENDEZVOUS_MAX_FRAME);
    ws_config.max_frame_size = Some(RENDEZVOUS_MAX_FRAME);

    let mut request = url
        .into_client_request()
        .map_err(|_| SignalError::from(TransportError::InvalidUrl))?;
    if let Some(origin) = origin {
        let uri = origin
            .parse::<tokio_tungstenite::tungstenite::http::Uri>()
            .map_err(|_| TransportError::InvalidUrl)?;
        if uri.scheme_str() != Some("https")
            || uri.host().is_none()
            || uri.query().is_some()
            || uri.path() != "/"
            || origin.contains('@')
            || origin.contains('#')
        {
            return Err(TransportError::InvalidUrl.into());
        }
        request.headers_mut().insert(
            "Origin",
            HeaderValue::from_str(origin).map_err(|_| TransportError::InvalidUrl)?,
        );
    }
    let offered = offer_protocols(encoding).join(", ");
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_str(&offered)
            .map_err(|_| SignalError::from(TransportError::ProtocolMismatch))?,
    );

    match tls {
        TlsAttachment::LoopbackPlain => {
            let (ws, response) = tokio::time::timeout(
                GRID_CONNECT_TIMEOUT,
                tokio_tungstenite::client_async_with_config(request, tcp, Some(ws_config)),
            )
            .await
            .map_err(|_| SignalError::from(TransportError::Closed))?
            .map_err(|_| SignalError::from(TransportError::Closed))?;
            let selected = response
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok());
            let protocol = accept_protocol(encoding, selected)?.to_string();
            Ok((SignalSocket::Plain(ws), protocol))
        }
        TlsAttachment::WebPki | TlsAttachment::Pinned { .. } => {
            let mut client =
                (*tls13_client_config(tls)?.ok_or(TransportError::MissingTlsRoots)?).clone();
            client.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = TlsConnector::from(std::sync::Arc::new(client));
            let name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| SignalError::from(TransportError::InvalidUrl))?;
            let stream = tokio::time::timeout(GRID_CONNECT_TIMEOUT, connector.connect(name, tcp))
                .await
                .map_err(|_| SignalError::from(TransportError::Closed))?
                .map_err(|_| SignalError::from(TransportError::InvalidTlsRoots))?;
            let (ws, response) = tokio::time::timeout(
                GRID_CONNECT_TIMEOUT,
                tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config)),
            )
            .await
            .map_err(|_| SignalError::from(TransportError::Closed))?
            .map_err(|_| SignalError::from(TransportError::Closed))?;
            let selected = response
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok());
            let protocol = accept_protocol(encoding, selected)?.to_string();
            Ok((SignalSocket::Tls(ws), protocol))
        }
    }
}

fn socket_target(parsed: &ParsedRoomUrl, port: u16) -> String {
    if parsed.host.contains(':') {
        format!("[{}]:{port}", parsed.host)
    } else {
        format!("{}:{port}", parsed.host)
    }
}

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// Test helper: a pinned DER-looking root blob accepted by the transport parser.
pub fn test_tls_roots() -> Vec<u8> {
    vec![0x30, 0x03, 0x02, 0x01, 0x00]
}

/// Build a rendezvous [`RoomConfig`] for tests and callers.
pub fn rendezvous_config(
    url: &str,
    room: &str,
    ticket: &str,
    count: u8,
    tls_roots: Option<Vec<u8>>,
) -> RoomConfig {
    RoomConfig {
        origin: None,
        mode: RoomMode::Rendezvous,
        url: url.into(),
        release: "grid-release".into(),
        room: room.into(),
        ticket: ticket.into(),
        count,
        ice: IceConfig::lan(),
        tls_roots,
        encoding: Encoding::StrictProtobuf,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::room_clock::{Clock, ManualClock, TimerKind, LIVENESS_MS, RECONNECT_INITIAL_MS};
    use crate::room_transport::{ADMISSION_QUEUE, ARENA_JSON, PENDING_QUEUE, SIGNAL_QUEUE};

    const ROOM: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const TICKET: &str = "123e4567-e89b-42d3-a456-426614174000";

    fn wss_config(count: u8) -> RoomConfig {
        rendezvous_config(
            "wss://rooms.example.test/grid",
            ROOM,
            TICKET,
            count,
            Some(test_tls_roots()),
        )
    }

    fn loopback_config(count: u8) -> RoomConfig {
        rendezvous_config("ws://127.0.0.1:9000/grid", ROOM, TICKET, count, None)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn binary_kinds_1_to_7_are_byte_exact() {
        let auth = encode_auth_payload(2, TICKET).unwrap();
        assert_eq!(auth.len(), AUTH_PAYLOAD_LEN);
        assert_eq!(&auth, format!("2.{TICKET}").as_bytes());

        let create = encode_message(&RendezvousMessage::create(2, TICKET).unwrap()).unwrap();
        let mut expect = vec![1, 0];
        expect.extend_from_slice(&auth);
        assert_eq!(create, expect);
        assert_eq!(create.len(), AUTH_FRAME_LEN);
        assert_eq!(decode_frame(&create).unwrap().kind, KIND_CREATE);

        let join = encode_message(&RendezvousMessage::join(8, TICKET).unwrap()).unwrap();
        let mut expect_join = vec![2, 0];
        expect_join.extend_from_slice(b"8.");
        expect_join.extend_from_slice(TICKET.as_bytes());
        assert_eq!(join, expect_join);

        assert_eq!(
            encode_message(&RendezvousMessage::accept(0)).unwrap(),
            vec![3, 0]
        );
        assert_eq!(
            encode_message(&RendezvousMessage::accept(7)).unwrap(),
            vec![3, 7]
        );

        let payload = vec![9, 8, 7, 6];
        assert_eq!(
            encode_message(&RendezvousMessage::match_frame(1, payload.clone())).unwrap(),
            vec![4, 1, 9, 8, 7, 6]
        );
        assert_eq!(
            encode_message(&RendezvousMessage::signal_frame(2, payload.clone())).unwrap(),
            vec![5, 2, 9, 8, 7, 6]
        );
        assert_eq!(
            encode_message(&RendezvousMessage::leave(3)).unwrap(),
            vec![6, 3]
        );
        assert_eq!(
            encode_message(&RendezvousMessage::seal()).unwrap(),
            vec![7, 0]
        );

        let ready = encode_arena_signal("ready").unwrap();
        assert_eq!(
            hex(&ready),
            "0808a201057265616479",
            "protobuf signal envelope must stay byte-exact"
        );
        assert_eq!(decode_arena_signal(&ready).unwrap(), "ready");
        let framed = encode_frame(KIND_SIGNAL, 1, &ready).unwrap();
        assert_eq!(&framed[..2], &[5, 1]);
        assert_eq!(&framed[2..], ready.as_slice());
    }

    #[test]
    fn rejects_malformed_and_oversized_frames() {
        assert_eq!(decode_frame(&[]), Err(TransportError::EmptyFrame.into()));
        assert_eq!(decode_frame(&[1]), Err(TransportError::EmptyFrame.into()));
        assert_eq!(decode_frame(&[0, 0]), Err(SignalError::InvalidKind));
        assert_eq!(decode_frame(&[8, 0]), Err(SignalError::InvalidKind));
        assert_eq!(
            decode_frame(&[1, 1, b'2', b'.']),
            Err(SignalError::InvalidSlot)
        );
        let mut huge = vec![4, 1];
        huge.extend(vec![0; PEER_ROOM_MAX_PAYLOAD + 1]);
        assert_eq!(
            decode_frame(&huge),
            Err(TransportError::OversizedFrame.into())
        );
        assert_eq!(
            encode_frame(KIND_MATCH, 1, &vec![1; PEER_ROOM_MAX_PAYLOAD + 1]),
            Err(TransportError::OversizedFrame.into())
        );
        assert!(encode_frame(KIND_MATCH, 1, &vec![1; PEER_ROOM_MAX_PAYLOAD]).is_ok());
        assert_eq!(
            decode_auth_payload(b"2.zzzzzzzz-zzzz-4zzz-8zzz-zzzzzzzzzzzz"),
            Err(TransportError::InvalidTicket.into())
        );
        assert_eq!(
            encode_auth_payload(2, &TICKET.to_uppercase()),
            Err(TransportError::InvalidTicket.into())
        );
        assert_eq!(
            decode_frame(&{
                let mut bad = vec![1, 0];
                bad.extend_from_slice(format!("2.{TICKET}x").as_bytes());
                bad
            }),
            Err(SignalError::InvalidAuth)
        );
        assert_eq!(
            encode_frame(KIND_LEAVE, 1, &[1]),
            Err(SignalError::MalformedFrame)
        );
        assert_eq!(
            encode_frame(KIND_SEAL, 1, &[]),
            Err(SignalError::MalformedFrame)
        );
        assert_eq!(
            decode_arena_signal(&[0x08, 0x01]),
            Err(SignalError::MalformedSignal)
        );
    }

    #[test]
    fn uuid_and_url_validation_fail_closed() {
        assert!(validate_room_id(ROOM).is_ok());
        assert!(validate_ticket(TICKET).is_ok());
        assert_eq!(
            validate_room_id("table"),
            Err(TransportError::InvalidRoom.into())
        );
        assert_eq!(
            validate_ticket("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"),
            Err(TransportError::InvalidTicket.into())
        );
        assert!(validate_signal_url("wss://rooms.example.test/grid").is_ok());
        assert!(validate_signal_url("ws://127.0.0.1:9000/grid").is_ok());
        assert_eq!(
            validate_signal_url("ws://localhost:9000/grid"),
            Err(TransportError::UnencryptedLan.into())
        );
        assert_eq!(
            validate_signal_url("ws://10.0.0.8:9000/grid"),
            Err(TransportError::UnencryptedLan.into())
        );
        assert!(validate_signal_url("wss://user:pass@rooms.example.test/grid").is_err());
        assert!(validate_signal_url("wss://rooms.example.test/grid?ticket=1").is_err());

        assert_eq!(
            tls_attachment("wss://rooms.example.test/grid", None).unwrap(),
            TlsAttachment::WebPki
        );
        assert_eq!(
            tls_attachment("wss://rooms.example.test/grid", Some(b"nope")),
            Err(TransportError::InvalidTlsRoots.into())
        );
        assert!(matches!(
            tls_attachment("wss://rooms.example.test/grid", Some(&test_tls_roots())).unwrap(),
            TlsAttachment::Pinned { .. }
        ));
        assert!(tls13_client_config(&TlsAttachment::WebPki)
            .unwrap()
            .is_some());
        assert_eq!(
            tls_attachment("ws://127.0.0.1:9000/grid", None).unwrap(),
            TlsAttachment::LoopbackPlain
        );
        assert!(tls13_client_config(&TlsAttachment::LoopbackPlain)
            .unwrap()
            .is_none());
        assert_eq!(
            validate_reconnect_url("wss://rooms.example.test/grid", "ws://127.0.0.1:9000/grid"),
            Err(SignalError::TlsDowngrade)
        );
        assert!(validate_reconnect_url(
            "wss://rooms.example.test/grid",
            "wss://rooms.example.test/other"
        )
        .is_ok());

        let mut cfg = wss_config(2);
        cfg.tls_roots = None;
        let webpki = RoomSignal::new(cfg, true, ManualClock::new(), 0).unwrap();
        assert_eq!(webpki.tls(), &TlsAttachment::WebPki);
        let mut bad_room = wss_config(2);
        bad_room.room = "nope".into();
        assert!(RoomSignal::new(bad_room, true, ManualClock::new(), 0).is_err());
        assert!(RoomSignal::new(loopback_config(2), false, ManualClock::new(), 0).is_ok());
    }

    #[test]
    fn signal_queue_caps_at_64() {
        let clock = ManualClock::new();
        let mut client = RoomSignal::new(loopback_config(2), true, &clock, 0).unwrap();
        assert_eq!(client.signal_queue_cap(), SIGNAL_QUEUE);
        assert_eq!(SIGNAL_QUEUE, 64);
        for i in 0..SIGNAL_QUEUE {
            client.push_signal(vec![i as u8]).unwrap();
        }
        assert_eq!(client.signal_queue_len(), 64);
        assert_eq!(
            client.push_signal(vec![99]),
            Err(TransportError::QueueFull.into())
        );
        assert_eq!(client.pop_signal(), Some(vec![0]));
        client.push_signal(vec![99]).unwrap();
        assert_eq!(client.signal_queue_len(), 64);
    }

    fn cascade_signal_session(count: u8, creator: bool) -> SignalSession {
        let config = loopback_config(count);
        let mut signal = RoomSignal::system(config.clone(), creator, 0).unwrap();
        signal.multiplexed = true;
        signal.start().unwrap();
        let _ = signal.drain_commands();
        let _ = signal.drain_outbound();
        SignalSession {
            config,
            signal,
            socket: None,
            events: BoundedQueue::admission(),
        }
    }

    fn take_session_events(session: &mut SignalSession) -> Vec<SignalEvent> {
        let mut events = Vec::new();
        while let Some(event) = session.events.pop() {
            events.push(event);
        }
        events
    }

    fn signal_frame(slot: u8, text: &str) -> Vec<u8> {
        let mut frame = vec![KIND_SIGNAL, slot];
        frame.extend_from_slice(&encode_arena_signal(text).unwrap());
        frame
    }

    #[test]
    fn eight_seat_burst_signaling_is_delivered_without_queue_full() {
        let mut session = cascade_signal_session(MAX_SEATS, true);
        assert_eq!(session.events.cap(), ADMISSION_QUEUE);
        assert!(ADMISSION_QUEUE > PENDING_QUEUE);
        assert_eq!(ADMISSION_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);

        session.signal.on_open(Some(ARENA_PROTOBUF)).unwrap();
        session.signal.on_binary(&[KIND_ACCEPT, 0]).unwrap();

        let guests = usize::from(MAX_SEATS - 1);
        let signals_per_guest = 8usize;
        for slot in 1..MAX_SEATS {
            session.signal.on_binary(&[KIND_ACCEPT, slot]).unwrap();
            session
                .signal
                .on_binary(&signal_frame(slot, &format!("cascade:hello:auto-{slot}")))
                .unwrap();
            for index in 0..signals_per_guest {
                session
                    .signal
                    .on_binary(&signal_frame(
                        slot,
                        &format!("rtc:candidate:{slot}:{index}"),
                    ))
                    .unwrap();
            }
        }

        session
            .collect_events()
            .expect("8-seat burst must fit the admission queue");

        let delivered = take_session_events(&mut session);
        assert!(
            delivered.len() > PENDING_QUEUE,
            "8-seat registration burst must exceed the legacy pending cap"
        );
        assert!(delivered.len() <= ADMISSION_QUEUE);
        assert!(delivered
            .iter()
            .any(|event| matches!(event, SignalEvent::Admitted { slot: 0 })));
        for slot in 1..MAX_SEATS {
            assert!(
                delivered
                    .iter()
                    .any(|event| matches!(event, SignalEvent::PeerReady { slot: ready } if *ready == slot)),
                "missing PeerReady for seat {slot}"
            );
            assert!(
                delivered.iter().any(|event| matches!(
                    event,
                    SignalEvent::MeshSignal { slot: from, text }
                        if *from == slot && text == &format!("cascade:hello:auto-{slot}")
                )),
                "missing hello for seat {slot}"
            );
            let ice = delivered
                .iter()
                .filter(|event| {
                    matches!(
                        event,
                        SignalEvent::MeshSignal { slot: from, text }
                            if *from == slot && text.starts_with("rtc:candidate:")
                    )
                })
                .count();
            assert_eq!(ice, signals_per_guest);
        }
        assert_eq!(
            delivered
                .iter()
                .filter(|event| matches!(event, SignalEvent::MeshSignal { text, .. } if text.starts_with("cascade:hello:")))
                .count(),
            guests
        );
        assert!(session.events.is_empty());
        assert_ne!(session.phase(), SignalPhase::Closed);
    }

    #[test]
    fn session_event_queue_rejects_overflow_at_admission_cap() {
        let mut session = cascade_signal_session(MAX_SEATS, true);
        session.signal.on_open(Some(ARENA_PROTOBUF)).unwrap();
        session.signal.on_binary(&[KIND_ACCEPT, 0]).unwrap();
        session.collect_events().unwrap();
        let _ = take_session_events(&mut session);

        for _ in 0..ADMISSION_QUEUE {
            session
                .events
                .try_push(SignalEvent::PeerReady { slot: 1 })
                .unwrap();
        }
        assert_eq!(session.events.len(), ADMISSION_QUEUE);
        assert_eq!(
            session.events.try_push(SignalEvent::Closed),
            Err(TransportError::QueueFull)
        );

        session.signal.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        assert_eq!(
            session.collect_events(),
            Err(TransportError::QueueFull.into())
        );
        assert_eq!(session.events.len(), ADMISSION_QUEUE);
        assert_eq!(session.events.cap(), ADMISSION_QUEUE);
    }

    #[test]
    fn two_seat_direct_attempt_and_relay_fallback() {
        let clock = ManualClock::new();
        let mut creator = RoomSignal::new(loopback_config(2), true, &clock, 0).unwrap();
        creator.start().unwrap();
        assert_eq!(creator.phase(), SignalPhase::Connecting);
        assert!(creator.next_wakeup().is_some());
        creator.on_open(Some(ARENA_PROTOBUF)).unwrap();
        let sent = creator.drain_outbound();
        assert_eq!(sent[0][0], KIND_CREATE);
        creator.on_binary(&[KIND_ACCEPT, 0]).unwrap();
        assert_eq!(creator.phase(), SignalPhase::Waiting);
        creator.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        assert_eq!(creator.phase(), SignalPhase::Negotiating);
        assert!(creator
            .drain_events()
            .iter()
            .any(|e| matches!(e, SignalEvent::StartRtc { initiator: true })));

        clock.advance_ms(DIRECT_FALLBACK_MS - 1);
        creator.on_wakeup().unwrap();
        assert_eq!(creator.phase(), SignalPhase::Negotiating);
        clock.advance_ms(1);
        creator.on_wakeup().unwrap();
        assert_eq!(creator.phase(), SignalPhase::Relay);
        assert_eq!(creator.route(), Some(RouteKind::Relay));
        let frames = creator.drain_outbound();
        let last = frames.last().unwrap();
        assert_eq!(last[0], KIND_SIGNAL);
        assert_eq!(decode_arena_signal(&last[2..]).unwrap(), "relay");
    }

    #[test]
    fn traffic_from_one_seat_does_not_keep_a_missing_peer_alive() {
        let clock = ManualClock::new();
        let mut room = RoomSignal::new(loopback_config(3), true, &clock, 0).unwrap();
        room.start().unwrap();
        room.on_open(Some(ARENA_PROTOBUF)).unwrap();
        for slot in 0..3 {
            room.on_binary(&[KIND_ACCEPT, slot]).unwrap();
        }
        clock.advance_ms(LIVENESS_MS - 1);
        room.on_binary(&[KIND_MATCH, 1, 8, 1]).unwrap();
        clock.advance_ms(1);
        room.on_wakeup().unwrap();
        assert!(room.live_seats.contains_key(&1));
        assert!(!room.live_seats.contains_key(&2));
    }

    #[test]
    fn three_seat_admits_to_relay_and_passes_match_frames() {
        let clock = ManualClock::new();
        let mut guest = RoomSignal::new(loopback_config(3), false, &clock, 0).unwrap();
        guest.start().unwrap();
        guest.on_open(Some(ARENA_PROTOBUF)).unwrap();
        let sent = guest.drain_outbound();
        assert_eq!(sent[0][0], KIND_JOIN);
        guest.on_binary(&[KIND_ACCEPT, 2]).unwrap();
        assert_eq!(guest.phase(), SignalPhase::Relay);
        assert_eq!(guest.slot(), Some(2));
        assert_eq!(guest.route(), Some(RouteKind::Relay));

        let payload = encode_arena_signal("star:7").unwrap();
        let mut frame = vec![KIND_MATCH, 2];
        frame.extend_from_slice(&payload);
        guest.on_binary(&frame).unwrap();
        let events = guest.drain_events();
        assert!(events.iter().any(|e| matches!(
            e,
            SignalEvent::Match { slot: 2, payload: p } if p == &payload
        )));

        guest.send_match(&[1, 2, 3]).unwrap();
        let outbound = guest.drain_outbound();
        assert_eq!(outbound[0], vec![KIND_MATCH, 2, 1, 2, 3]);

        guest.seal().ok();
        let mut creator = RoomSignal::new(loopback_config(3), true, &clock, 0).unwrap();
        creator.start().unwrap();
        creator.on_open(Some(ARENA_PROTOBUF)).unwrap();
        creator.on_binary(&[KIND_ACCEPT, 0]).unwrap();
        creator.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        assert_eq!(creator.phase(), SignalPhase::Relay);
        creator.seal().unwrap();
        assert!(creator.next_wakeup().is_some());
        creator.relay_match(1, &[7, 7]).unwrap();
        assert_eq!(creator.drain_outbound().last().unwrap(), &vec![4, 1, 7, 7]);
    }

    #[test]
    fn wakeup_reconnect_and_dead_peer_are_event_driven() {
        let clock = ManualClock::new();
        let mut client = RoomSignal::new(loopback_config(2), false, &clock, 0).unwrap();
        assert_eq!(client.next_wakeup(), None);
        assert_eq!(client.wait_duration(), None);

        client.start().unwrap();
        let first = client.next_wakeup().expect("registration deadline");
        assert_eq!(
            client.wait_duration(),
            Some(Duration::from_millis(REGISTRATION_MS))
        );
        clock.advance_ms(100);
        client.on_wakeup().unwrap();
        assert_eq!(client.phase(), SignalPhase::Connecting);
        assert_eq!(
            client.wait_duration(),
            Some(Duration::from_millis(REGISTRATION_MS - 100))
        );

        client.on_open(Some(ARENA_PROTOBUF)).unwrap();
        client.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        assert_eq!(client.phase(), SignalPhase::Negotiating);
        let _ = first;

        client.on_socket_closed().unwrap();
        assert_eq!(client.phase(), SignalPhase::Reconnecting);
        assert_eq!(
            client.wait_duration(),
            Some(Duration::from_millis(RECONNECT_INITIAL_MS))
        );
        clock.advance_ms(RECONNECT_INITIAL_MS);
        client.on_wakeup().unwrap();
        assert_eq!(client.phase(), SignalPhase::Connecting);
        assert!(client
            .drain_commands()
            .iter()
            .any(|c| matches!(c, TransportCommand::Reconnect | TransportCommand::Connect)));

        client.on_open(Some(ARENA_PROTOBUF)).unwrap();
        client.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        client.on_rtc_open().unwrap();
        let ready = encode_arena_signal("direct").unwrap();
        let mut frame = vec![KIND_SIGNAL, 1];
        frame.extend_from_slice(&ready);
        client.on_binary(&frame).unwrap();
        assert_eq!(client.phase(), SignalPhase::Direct);

        let mut live = RoomSignal::new(loopback_config(2), true, &clock, 0).unwrap();
        live.start().unwrap();
        live.on_open(Some(ARENA_PROTOBUF)).unwrap();
        live.on_binary(&[KIND_ACCEPT, 0]).unwrap();
        live.on_binary(&[KIND_ACCEPT, 1]).unwrap();
        live.on_rtc_open().unwrap();
        let ready = encode_arena_signal("ready").unwrap();
        let mut ready_frame = vec![KIND_SIGNAL, 1];
        ready_frame.extend_from_slice(&ready);
        live.on_binary(&ready_frame).unwrap();
        assert_eq!(live.phase(), SignalPhase::Direct);
        assert!(live.peer_alive());
        clock.advance_ms(LIVENESS_MS);
        live.on_wakeup().unwrap();
        assert_eq!(live.phase(), SignalPhase::Closed);
        assert_eq!(live.next_wakeup(), None);

        clock.advance_ms(60_000);
        assert_eq!(live.next_wakeup(), None);
        live.on_wakeup().unwrap();
        let _ = TimerKind::Reconnect;
        let _ = Clock::now(&clock);
    }

    #[test]
    fn json_or_missing_protocol_is_rejected_without_downgrade() {
        let clock = ManualClock::new();
        let mut client = RoomSignal::new(loopback_config(2), true, &clock, 0).unwrap();
        client.start().unwrap();
        assert_eq!(
            client.on_open(Some(ARENA_JSON)),
            Err(SignalError::ProtocolMismatch)
        );
        assert_eq!(client.phase(), SignalPhase::Closed);
    }

    #[tokio::test]
    async fn loopback_wss_create_join_accept_signal_match_leave_seal() {
        let pki = mint_pki();
        let broker = TestBroker::bind_wss(&pki).await;
        let url = broker.url();
        let creator_cfg = rendezvous_config(&url, ROOM, TICKET, 3, Some(pki.roots.clone()));
        let guest_cfg = creator_cfg.clone();

        let mut creator = SignalSession::connect(creator_cfg, true)
            .await
            .expect("creator wss connect");
        assert_eq!(
            creator.tls(),
            &TlsAttachment::Pinned {
                roots: pki.roots.clone()
            }
        );
        wait_event(&mut creator, |event| {
            matches!(event, SignalEvent::Admitted { slot: 0 })
        })
        .await;

        let mut guest = SignalSession::connect(guest_cfg, false)
            .await
            .expect("guest wss connect");
        wait_pair(
            &mut creator,
            &mut guest,
            |event| matches!(event, SignalEvent::PeerReady { slot: 1 }),
            |event| matches!(event, SignalEvent::Admitted { slot: 1 }),
        )
        .await;
        assert_eq!(creator.route(), Some(RouteKind::Relay));
        assert_eq!(guest.route(), Some(RouteKind::Relay));
        assert_eq!(guest.slot(), Some(1));

        guest.send_match(&[9, 8, 7]).await.unwrap();
        let matched = wait_event(&mut creator, |event| {
            matches!(event, SignalEvent::Match { slot: 1, payload } if payload == &[9, 8, 7])
        })
        .await;
        assert!(matches!(matched, SignalEvent::Match { .. }));

        creator.relay_match(1, &[1, 2, 3]).await.unwrap();
        wait_event(&mut guest, |event| {
            matches!(event, SignalEvent::Match { slot: 1, payload } if payload == &[1, 2, 3])
        })
        .await;

        guest.send_mesh_signal(0, "star:1").await.unwrap();
        wait_event(
            &mut creator,
            |event| matches!(event, SignalEvent::MeshSignal { slot: 1, text } if text == "star:1"),
        )
        .await;
        creator.send_mesh_signal(1, "star:2").await.unwrap();
        wait_event(
            &mut guest,
            |event| matches!(event, SignalEvent::MeshSignal { slot: 1, text } if text == "star:2"),
        )
        .await;

        creator.seal().await.unwrap();
        creator.leave(1).await.unwrap();
        wait_event(&mut guest, |event| {
            matches!(event, SignalEvent::Closed | SignalEvent::PeerClosed { .. })
        })
        .await;
    }

    #[tokio::test]
    async fn loopback_wss_rejects_unpinned_self_signed_broker() {
        let pki = mint_pki();
        let broker = TestBroker::bind_wss(&pki).await;
        let url = broker.url();
        let cfg = rendezvous_config(&url, ROOM, TICKET, 2, None);
        let err = SignalSession::connect(cfg, true).await;
        assert!(
            matches!(
                err,
                Err(SignalError::Transport(TransportError::InvalidTlsRoots))
                    | Err(SignalError::Transport(TransportError::Closed))
            ),
            "Internet WebPKI must reject a custom loopback broker without pinned roots"
        );
    }

    #[tokio::test]
    async fn room_session_direct_roundtrip_and_shutdown() {
        use crate::rooms::{RoomEvent, RoomEvents, RoomSession};
        let broker = TestBroker::bind_plain().await;
        let config = rendezvous_config(&broker.url(), ROOM, TICKET, 2, None);
        tokio::task::spawn_blocking(move || {
            fn until(events: &RoomEvents, accept: impl Fn(&RoomEvent) -> bool) {
                let end = std::time::Instant::now() + Duration::from_secs(9);
                loop {
                    let event = events
                        .recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
                        .expect("session deadline");
                    if accept(&event) {
                        return;
                    }
                    assert!(
                        !matches!(
                            event,
                            RoomEvent::Closed
                                | RoomEvent::Failed(_)
                                | RoomEvent::Route { direct: false }
                        ),
                        "unexpected event {event:?}"
                    );
                }
            }
            let mut host = RoomSession::create_internet(config.clone()).unwrap();
            let h = host.subscribe();
            until(&h, |e| matches!(e, RoomEvent::Admitted { seat: 0 }));
            let mut guest = RoomSession::join_internet(config).unwrap();
            let g = guest.subscribe();
            for events in [&h, &g] {
                until(events, |e| matches!(e, RoomEvent::Route { direct: true }));
            }
            guest.send_reliable(vec![8, 1]).unwrap();
            until(
                &h,
                |e| matches!(e, RoomEvent::Frame {bytes, seat: 1, ..} if bytes == &[8,1]),
            );
            host.send_reliable(vec![8, 2]).unwrap();
            until(
                &g,
                |e| matches!(e, RoomEvent::Frame {bytes, ..} if bytes == &[8,2]),
            );
            host.send_latest(vec![8, 3]).unwrap();
            until(
                &g,
                |e| matches!(e, RoomEvent::Frame {bytes,seat:0,latest:true,..} if bytes == &[8,3]),
            );
            guest.close();
            host.close();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn room_session_three_way_mesh() {
        session_mesh(3).await;
    }

    #[tokio::test]
    async fn room_session_eight_way_mesh() {
        session_mesh(8).await;
    }

    async fn session_mesh(count: u8) {
        use crate::rooms::{RoomCommand, RoomEvent, RoomEvents, RoomSession};
        let broker = TestBroker::bind_plain().await;
        let config = rendezvous_config(&broker.url(), ROOM, TICKET, count, None);
        tokio::task::spawn_blocking(move || {
            fn until(events: &RoomEvents, accept: impl Fn(&RoomEvent) -> bool) {
                let end = std::time::Instant::now() + Duration::from_secs(11);
                loop {
                    let event = events
                        .recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
                        .expect("group session deadline");
                    if accept(&event) {
                        return;
                    }
                    assert!(
                        !matches!(
                            event,
                            RoomEvent::Closed | RoomEvent::Failed(_) | RoomEvent::PeerClosed { .. }
                        ),
                        "unexpected event {event:?}"
                    );
                }
            }
            let mut host = RoomSession::create_internet(config.clone()).unwrap();
            let h = host.subscribe();
            until(&h, |e| matches!(e, RoomEvent::Admitted { seat: 0 }));
            let guests: Vec<_> = (1..count)
                .map(|index| {
                    let guest = RoomSession::join_internet(config.clone()).unwrap();
                    until(
                        &h,
                        |e| matches!(e, RoomEvent::PeerReady {seat} if *seat == index),
                    );
                    guest
                })
                .collect();
            let receivers: Vec<_> = guests.iter().map(RoomSession::subscribe).collect();
            let (a, b) = (&guests[0], &guests[1]);
            let (first, second) = (&receivers[0], &receivers[1]);
            let full = u8::MAX >> (8 - count);
            a.send_reliable(vec![8, 1]).unwrap();
            until(&h, |e| matches!(e, RoomEvent::Frame { seat: 1, .. }));
            host.command(RoomCommand::BeginMesh {
                owner: 0,
                mask: full,
            })
            .unwrap();
            for events in std::iter::once(&h).chain(&receivers) {
                until(events, |e| matches!(e, RoomEvent::Route { direct: true }));
            }
            // Stay silent past the owner and peer deadlines. A broken
            // heartbeat must surface as Dropped, never as an input frame.
            if count == 3 {
                let end = std::time::Instant::now() + Duration::from_millis(LIVENESS_MS + 300);
                while let Some(event) =
                    h.recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
                {
                    assert!(
                        !matches!(
                            event,
                            RoomEvent::Frame { .. }
                                | RoomEvent::Dropped { .. }
                                | RoomEvent::Closed
                                | RoomEvent::Failed(_)
                        ),
                        "idle mesh {event:?}"
                    );
                }
            }
            b.send_reliable(vec![8, 2]).unwrap();
            until(
                &h,
                |e| matches!(e, RoomEvent::Frame {seat:2,bytes,..} if bytes == &[8,2]),
            );
            host.send_reliable(vec![8, 3]).unwrap();
            for events in &receivers {
                until(
                    events,
                    |e| matches!(e, RoomEvent::Frame {seat:0,bytes,..} if bytes == &[8,3]),
                );
            }
            host.close();
            for events in &receivers {
                until(events, |e| matches!(e, RoomEvent::Dropped { seat: 0 }));
            }
            for (index, survivor) in guests.iter().enumerate() {
                let tick = if index == 0 { 11 } else { 12 };
                let history = (1..=tick)
                    .map(|tick| (tick, vec![0; count as usize * 4]))
                    .collect();
                let report =
                    crate::room_mesh::make_report(tick, &history, &Default::default(), count)
                        .unwrap();
                survivor
                    .command(RoomCommand::Vote {
                        members: u16::from(full & !1),
                        report,
                    })
                    .unwrap();
            }
            for events in &receivers {
                until(events, |e| {
                    matches!(
                        e,
                        RoomEvent::Host { seat: 1, generation: 2, tick: 12, replay }
                            if replay.get(&12) == Some(&vec![0; count as usize * 4])
                    )
                });
            }
            b.send_reliable(vec![8, 4]).unwrap();
            until(
                first,
                |e| matches!(e, RoomEvent::Frame {seat:2,bytes,..} if bytes == &[8,4]),
            );
            a.send_reliable(vec![8, 5]).unwrap();
            until(
                second,
                |e| matches!(e, RoomEvent::Frame {seat:1,bytes,..} if bytes == &[8,5]),
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn loopback_plain_ws_still_frames_create_join_and_match() {
        let broker = TestBroker::bind_plain().await;
        let url = broker.url();
        let creator_cfg = rendezvous_config(&url, ROOM, TICKET, 3, None);
        let guest_cfg = creator_cfg.clone();
        let mut creator = SignalSession::connect(creator_cfg, true).await.unwrap();
        wait_event(&mut creator, |event| {
            matches!(event, SignalEvent::Admitted { slot: 0 })
        })
        .await;
        let mut guest = SignalSession::connect(guest_cfg, false).await.unwrap();
        wait_pair(
            &mut creator,
            &mut guest,
            |event| matches!(event, SignalEvent::PeerReady { slot: 1 }),
            |event| matches!(event, SignalEvent::Route(RouteKind::Relay)),
        )
        .await;
        guest.send_match(&[4, 4]).await.unwrap();
        wait_event(
            &mut creator,
            |event| matches!(event, SignalEvent::Match { payload, .. } if payload == &[4, 4]),
        )
        .await;
        creator.close().await.unwrap();
        guest.close().await.unwrap();
    }

    async fn wait_event<F>(session: &mut SignalSession, mut pred: F) -> SignalEvent
    where
        F: FnMut(&SignalEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let event = tokio::time::timeout_at(deadline, session.next_event())
                .await
                .expect("event timeout")
                .expect("session event");
            if pred(&event) {
                return event;
            }
            if matches!(event, SignalEvent::Failed(_) | SignalEvent::Closed) {
                panic!("unexpected terminal event {event:?}");
            }
        }
    }

    async fn wait_pair<C, G>(
        creator: &mut SignalSession,
        guest: &mut SignalSession,
        mut creator_pred: C,
        mut guest_pred: G,
    ) where
        C: FnMut(&SignalEvent) -> bool,
        G: FnMut(&SignalEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let mut creator_ok = false;
        let mut guest_ok = false;
        while !(creator_ok && guest_ok) {
            tokio::select! {
                event = creator.next_event(), if !creator_ok => {
                    let event = event.expect("creator event");
                    if creator_pred(&event) {
                        creator_ok = true;
                    } else if matches!(event, SignalEvent::Failed(_) | SignalEvent::Closed) {
                        panic!("creator terminal {event:?}");
                    }
                }
                event = guest.next_event(), if !guest_ok => {
                    let event = event.expect("guest event");
                    if guest_pred(&event) {
                        guest_ok = true;
                    } else if matches!(event, SignalEvent::Failed(_) | SignalEvent::Closed) {
                        panic!("guest terminal {event:?}");
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("pair wait timeout creator_ok={creator_ok} guest_ok={guest_ok}");
                }
            }
        }
    }

    struct TestPki {
        dir: std::path::PathBuf,
        roots: Vec<u8>,
        cert_chain: Vec<u8>,
        private_key: Vec<u8>,
    }

    impl Drop for TestPki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn openssl() -> std::process::Command {
        let system = std::path::PathBuf::from("/usr/bin/openssl");
        if system.exists() {
            std::process::Command::new(system)
        } else {
            std::process::Command::new("openssl")
        }
    }

    fn mint_pki() -> TestPki {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "signal-pki-{}-{nanos}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let ca_cnf = dir.join("ca.cnf");
        std::fs::write(
            &ca_cnf,
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=signal-root\n[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        let status = openssl()
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "2", "-nodes", "-keyout",
            ])
            .arg(dir.join("ca.key"))
            .arg("-out")
            .arg(dir.join("ca.crt"))
            .arg("-subj")
            .arg("/CN=signal-root")
            .arg("-extensions")
            .arg("v3_ca")
            .arg("-config")
            .arg(&ca_cnf)
            .status()
            .expect("openssl ca");
        assert!(status.success(), "openssl ca");
        let status = openssl()
            .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(dir.join("server.key"))
            .arg("-out")
            .arg(dir.join("server.csr"))
            .arg("-subj")
            .arg("/CN=signal-loopback")
            .status()
            .expect("openssl csr");
        assert!(status.success(), "openssl csr");
        let ext = dir.join("server.ext");
        std::fs::write(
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
            .expect("openssl sign");
        assert!(status.success(), "openssl sign");
        TestPki {
            roots: std::fs::read(dir.join("ca.crt")).unwrap(),
            cert_chain: std::fs::read(dir.join("server.crt")).unwrap(),
            private_key: std::fs::read(dir.join("server.key")).unwrap(),
            dir,
        }
    }

    #[derive(Default)]
    pub(crate) struct BrokerProbe {
        pub block_ice: bool,
        pub connects: std::sync::atomic::AtomicUsize,
        pub configured_seats: std::sync::atomic::AtomicUsize,
        pub hello: tokio::sync::Notify,
        pub matches: std::sync::atomic::AtomicUsize,
        pub registered: tokio::sync::Notify,
        pub signals: std::sync::atomic::AtomicUsize,
    }

    #[cfg(feature = "arena-protobuf")]
    pub(crate) fn cascade_lan_host() -> (crate::rooms::LanHost, String) {
        use crate::rooms::{LanHost, LanHostConfig, LanInviteEndpoint};
        use sha2::{Digest, Sha256};
        let pki = mint_pki();
        let leaf = &validate_pinned_roots(&pki.cert_chain).unwrap()[0];
        let pin = format!("{:x}", Sha256::digest(leaf));
        let host = LanHost::bind(LanHostConfig::peer_room(
            "127.0.0.1:0".parse().unwrap(),
            loopback_server_config(&pki.cert_chain, &pki.private_key),
            LanInviteEndpoint::new("/lan", "https://127.0.0.1"),
        )).unwrap();
        (host, pin)
    }

    pub(crate) struct TestBroker {
        url: String,
        stop: tokio::sync::watch::Sender<bool>,
        join: Option<tokio::task::JoinHandle<()>>,
    }

    impl TestBroker {
        async fn bind_wss(pki: &TestPki) -> Self {
            let server = loopback_server_config(&pki.cert_chain, &pki.private_key);
            Self::bind(Some(server)).await
        }

        async fn bind_plain() -> Self {
            Self::bind(None).await
        }

        async fn bind(server: Option<std::sync::Arc<rustls::ServerConfig>>) -> Self {
            Self::with_probe(server, std::sync::Arc::new(BrokerProbe::default())).await
        }

        pub(crate) async fn with_probe(
            server: Option<std::sync::Arc<rustls::ServerConfig>>,
            probe: std::sync::Arc<BrokerProbe>,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stop_rx) = tokio::sync::watch::channel(false);
            let scheme = if server.is_some() { "wss" } else { "ws" };
            let url = format!("{scheme}://127.0.0.1:{}/grid", addr.port());
            let join = tokio::spawn(run_test_broker(listener, server, stop_rx, probe));
            Self {
                url,
                stop,
                join: Some(join),
            }
        }

        pub(crate) fn url(&self) -> String {
            self.url.clone()
        }
    }

    impl Drop for TestBroker {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            if let Some(join) = self.join.take() {
                join.abort();
            }
        }
    }

    fn loopback_server_config(
        cert_chain: &[u8],
        private_key: &[u8],
    ) -> std::sync::Arc<rustls::ServerConfig> {
        use rustls::pki_types::CertificateDer;
        let chain = validate_pinned_roots(cert_chain)
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        let key = parse_private_key(private_key);
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        std::sync::Arc::new(config)
    }

    fn parse_private_key(bytes: &[u8]) -> rustls::pki_types::PrivateKeyDer<'static> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains("BEGIN PRIVATE KEY") {
                let der = decode_pem_block(text, "PRIVATE KEY");
                return PrivatePkcs8KeyDer::from(der).into();
            }
            if text.contains("BEGIN RSA PRIVATE KEY") {
                let der = decode_pem_block(text, "RSA PRIVATE KEY");
                return PrivatePkcs1KeyDer::from(der).into();
            }
        }
        if bytes.first() == Some(&0x30) {
            return PrivatePkcs8KeyDer::from(bytes.to_vec()).into();
        }
        panic!("unsupported test private key");
    }

    fn decode_pem_block(text: &str, label: &str) -> Vec<u8> {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let start = text.find(&begin).unwrap() + begin.len();
        let stop = text[start..].find(&end).unwrap();
        decode_base64(&text[start..start + stop])
    }

    fn decode_base64(input: &str) -> Vec<u8> {
        let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let mut out = Vec::new();
        for chunk in cleaned.chunks_exact(4) {
            let vals = [
                b64_val(chunk[0]),
                b64_val(chunk[1]),
                b64_val(chunk[2]),
                b64_val(chunk[3]),
            ];
            let n = ((vals[0] as u32) << 18)
                | ((vals[1] as u32) << 12)
                | ((vals[2] as u32) << 6)
                | (vals[3] as u32);
            out.push((n >> 16) as u8);
            if chunk[2] != b'=' {
                out.push((n >> 8) as u8);
            }
            if chunk[3] != b'=' {
                out.push(n as u8);
            }
        }
        out
    }

    fn b64_val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 0,
            _ => panic!("invalid base64"),
        }
    }

    async fn run_test_broker(
        listener: tokio::net::TcpListener,
        server: Option<std::sync::Arc<rustls::ServerConfig>>,
        mut stop: tokio::sync::watch::Receiver<bool>,
        probe: std::sync::Arc<BrokerProbe>,
    ) {
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(BrokerState {
            probe,
            ..BrokerState::default()
        }));
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, peer)) = accepted else { continue; };
                    if peer.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
                        continue;
                    }
                    let state = std::sync::Arc::clone(&state);
                    let server = server.clone();
                    tokio::spawn(async move {
                        if let Some(server) = server {
                            let acceptor = tokio_rustls::TlsAcceptor::from(server);
                            let Ok(tls) = acceptor.accept(tcp).await else { return; };
                            handle_broker_socket(tls, state).await;
                        } else {
                            handle_broker_socket(tcp, state).await;
                        }
                    });
                }
            }
        }
    }

    #[derive(Default)]
    struct BrokerState {
        rooms: std::collections::HashMap<String, BrokerRoom>,
        next_id: u64,
        conns: std::collections::HashMap<u64, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
        probe: std::sync::Arc<BrokerProbe>,
    }

    struct BrokerRoom {
        count: u8,
        host: u64,
        seats: Vec<Option<u64>>,
        sealed: bool,
    }

    async fn handle_broker_socket<S>(
        stream: S,
        state: std::sync::Arc<tokio::sync::Mutex<BrokerState>>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
        use tokio_tungstenite::tungstenite::Message;

        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(RENDEZVOUS_MAX_FRAME);
        config.max_frame_size = Some(RENDEZVOUS_MAX_FRAME);
        let ws = tokio_tungstenite::accept_hdr_async_with_config(
            stream,
            |request: &Request, mut response: Response| {
                let offered = request
                    .headers()
                    .get("Sec-WebSocket-Protocol")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("");
                if offered.split(',').any(|item| item.trim() == ARENA_PROTOBUF) {
                    response.headers_mut().insert(
                        "Sec-WebSocket-Protocol",
                        HeaderValue::from_static(ARENA_PROTOBUF),
                    );
                    Ok(response)
                } else {
                    Err(ErrorResponse::new(Some("protocol mismatch".into())))
                }
            },
            Some(config),
        )
        .await;
        let Ok(ws) = ws else {
            return;
        };
        let (mut write, mut read) = ws.split();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let id = {
            let mut guard = state.lock().await;
            guard.next_id += 1;
            guard.probe.connects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let id = guard.next_id;
            guard.conns.insert(id, tx);
            id
        };
        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write.send(Message::Binary(frame.into())).await.is_err() {
                    break;
                }
            }
            let _ = write.close().await;
        });
        let mut authed = false;
        while let Some(message) = read.next().await {
            let Ok(message) = message else {
                break;
            };
            let data = match message {
                Message::Binary(data) => data,
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => break,
                _ => break,
            };
            if data.len() < 2 || data.len() > RENDEZVOUS_MAX_FRAME {
                break;
            }
            if !authed {
                if broker_auth(&state, id, &data).await.is_err() {
                    break;
                }
                authed = true;
                continue;
            }
            if broker_live(&state, id, &data).await.is_err() {
                break;
            }
        }
        broker_drop(&state, id).await;
        writer.abort();
        let _ = state.lock().await.conns.remove(&id);
    }

    async fn broker_send(
        state: &std::sync::Arc<tokio::sync::Mutex<BrokerState>>,
        id: u64,
        frame: Vec<u8>,
    ) {
        if let Some(tx) = state.lock().await.conns.get(&id) {
            let _ = tx.send(frame);
        }
    }

    async fn broker_auth(
        state: &std::sync::Arc<tokio::sync::Mutex<BrokerState>>,
        id: u64,
        frame: &[u8],
    ) -> Result<(), ()> {
        let message = decode_frame(frame).map_err(|_| ())?;
        let auth = decode_auth_payload(&message.payload).map_err(|_| ())?;
        if message.slot != 0 {
            return Err(());
        }
        let mut guard = state.lock().await;
        match message.kind {
            KIND_CREATE => {
                if guard.rooms.contains_key(&auth.ticket) {
                    return Err(());
                }
                let mut seats = vec![None; auth.count as usize];
                seats[0] = Some(id);
                guard.rooms.insert(
                    auth.ticket.clone(),
                    BrokerRoom {
                        count: auth.count,
                        host: id,
                        seats,
                        sealed: false,
                    },
                );
                guard.probe.configured_seats.store(usize::from(auth.count), std::sync::atomic::Ordering::Relaxed);
                guard.probe.registered.notify_one();
                drop(guard);
                broker_send(state, id, encode_frame(KIND_ACCEPT, 0, &[]).unwrap()).await;
                Ok(())
            }
            KIND_JOIN => {
                let room = guard.rooms.get_mut(&auth.ticket).ok_or(())?;
                if room.sealed || room.count != auth.count {
                    return Err(());
                }
                let slot = (1..room.count)
                    .find(|slot| room.seats[*slot as usize].is_none())
                    .ok_or(())?;
                room.seats[slot as usize] = Some(id);
                let host = room.host;
                drop(guard);
                let accept = encode_frame(KIND_ACCEPT, slot, &[]).unwrap();
                broker_send(state, host, accept.clone()).await;
                broker_send(state, id, accept).await;
                Ok(())
            }
            _ => Err(()),
        }
    }

    async fn broker_live(
        state: &std::sync::Arc<tokio::sync::Mutex<BrokerState>>,
        id: u64,
        frame: &[u8],
    ) -> Result<(), ()> {
        let kind = frame[0];
        let slot = frame[1];
        let payload = &frame[2..];
        let guard = state.lock().await;
        let ticket = guard
            .rooms
            .iter()
            .find(|(_, room)| room.host == id || room.seats.iter().any(|seat| *seat == Some(id)))
            .map(|(ticket, _)| ticket.clone())
            .ok_or(())?;
        let room = guard.rooms.get(&ticket).ok_or(())?;
        let is_host = room.host == id;
        let guest_slot = room
            .seats
            .iter()
            .position(|seat| *seat == Some(id))
            .map(|index| index as u8)
            .unwrap_or(0);
        match kind {
            KIND_MATCH | KIND_SIGNAL => {
                if kind == KIND_MATCH {
                    guard.probe.matches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else if let Ok(text) = decode_arena_signal(payload) {
                    if text.starts_with("cascade:hello:") {
                        guard.probe.hello.notify_one();
                    } else if text.starts_with("rtc:") {
                        guard.probe.signals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if guard.probe.block_ice {
                            return Ok(());
                        }
                    }
                }
                if payload.len() > PEER_ROOM_MAX_PAYLOAD {
                    return Err(());
                }
                if is_host {
                    if slot < 1 || slot >= room.count {
                        return Err(());
                    }
                    if let Some(dest) = room.seats[slot as usize] {
                        let out = encode_frame(kind, slot, payload).unwrap();
                        drop(guard);
                        broker_send(state, dest, out).await;
                    }
                    Ok(())
                } else {
                    if slot != 0 && slot != guest_slot {
                        return Err(());
                    }
                    let host = room.host;
                    let out = encode_frame(kind, guest_slot, payload).unwrap();
                    drop(guard);
                    broker_send(state, host, out).await;
                    Ok(())
                }
            }
            KIND_LEAVE => {
                if !payload.is_empty() {
                    return Err(());
                }
                if is_host {
                    if slot < 1 || slot >= room.count {
                        return Err(());
                    }
                    let dest = room.seats[slot as usize];
                    drop(guard);
                    if let Some(dest) = dest {
                        broker_send(state, dest, encode_frame(KIND_LEAVE, slot, &[]).unwrap())
                            .await;
                        state.lock().await.conns.remove(&dest);
                    }
                    let mut guard = state.lock().await;
                    if let Some(room) = guard.rooms.get_mut(&ticket) {
                        room.seats[slot as usize] = None;
                    }
                    Ok(())
                } else {
                    let host = room.host;
                    drop(guard);
                    broker_send(
                        state,
                        host,
                        encode_frame(KIND_LEAVE, guest_slot, &[]).unwrap(),
                    )
                    .await;
                    Ok(())
                }
            }
            KIND_SEAL => {
                if !is_host || slot != 0 || !payload.is_empty() {
                    return Err(());
                }
                drop(guard);
                if let Some(room) = state.lock().await.rooms.get_mut(&ticket) {
                    room.sealed = true;
                }
                Ok(())
            }
            _ => Err(()),
        }
    }

    async fn broker_drop(state: &std::sync::Arc<tokio::sync::Mutex<BrokerState>>, id: u64) {
        let mut guard = state.lock().await;
        let ticket = guard
            .rooms
            .iter()
            .find(|(_, room)| room.host == id || room.seats.iter().any(|seat| *seat == Some(id)))
            .map(|(ticket, _)| ticket.clone());
        let Some(ticket) = ticket else {
            return;
        };
        let room = guard.rooms.get(&ticket).unwrap();
        if room.host == id {
            let members: Vec<u64> = room.seats.iter().flatten().copied().collect();
            guard.rooms.remove(&ticket);
            drop(guard);
            for member in members {
                if member != id {
                    broker_send(state, member, encode_frame(KIND_LEAVE, 0, &[]).unwrap()).await;
                }
            }
            return;
        }
        if let Some(slot) = room
            .seats
            .iter()
            .position(|seat| *seat == Some(id))
            .map(|index| index as u8)
        {
            let host = room.host;
            if let Some(room) = guard.rooms.get_mut(&ticket) {
                room.seats[slot as usize] = None;
            }
            drop(guard);
            broker_send(state, host, encode_frame(KIND_LEAVE, slot, &[]).unwrap()).await;
        }
    }
}
