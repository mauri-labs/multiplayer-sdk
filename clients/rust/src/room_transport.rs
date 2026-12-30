//! Shared public-crate transport contracts for native multiplayer rooms.
//!
//! Generic room configuration, URL/UUID/ICE validators, bounded queues,
//! Arena subprotocol helpers, LAN discovery metadata, Internet WebPKI TLS,
//! dedicated pinned roots, and LAN leaf-certificate SHA-256 DER pins.
//! No proprietary endpoints, game physics, or product bindings. Callers
//! own sockets and platform discovery.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

/// Arena Protobuf v1 WebSocket subprotocol.
pub const ARENA_PROTOBUF: &str = "arena.protobuf.v1";
/// Arena JSON v1 WebSocket subprotocol.
pub const ARENA_JSON: &str = "arena.json.v1";

/// Peer-room / Arena client payload (`MAX_IN` / `MAX_OUT` in `peer-room.js`).
pub const PEER_ROOM_MAX_PAYLOAD: usize = 16 * 1024;
/// Peer-link reliable frame and native channel outbound cap.
pub const PEER_LINK_MAX_FRAME: usize = 64 * 1024;
/// Native loopback channel outbound cap (`native/src/channel.rs` `MAX_OUT`).
pub const NATIVE_CHANNEL_MAX_OUT: usize = 64 * 1024;
/// Native loopback channel inbound cap (`native/src/channel.rs` `MAX_IN`).
pub const NATIVE_CHANNEL_MAX_IN: usize = 1024 * 1024;
/// Native channel send queue (`native/src/channel.rs` `QUEUE`).
pub const PENDING_QUEUE: usize = 32;
/// Peer-link pending signal queue (`MAX_PENDING_SIGNALS` in `peer-link.js`).
pub const SIGNAL_QUEUE: usize = 64;
/// Rendezvous envelope is a 2-byte header plus a peer-room payload.
pub const RENDEZVOUS_MAX_FRAME: usize = 2 + PEER_ROOM_MAX_PAYLOAD;
/// Minimum approved race seats.
pub const MIN_SEATS: u8 = 2;
/// Maximum approved race seats.
pub const MAX_SEATS: u8 = 8;
/// Multiplexed rendezvous admission/signal event queue. Every [`MAX_SEATS`]
/// seat may occupy its [`SIGNAL_QUEUE`] allowance during a concurrent WAN
/// registration burst; overflow still fails closed.
pub const ADMISSION_QUEUE: usize = SIGNAL_QUEUE * MAX_SEATS as usize;
/// Peer-room / rendezvous release and similar identifiers.
pub const MAX_RELEASE_CHARS: usize = 128;
/// ICE servers per configuration (`ice-config.js`).
pub const ICE_MAX_SERVERS: usize = 4;
/// ICE URLs per server (`ice-config.js`).
pub const ICE_MAX_URLS: usize = 4;
/// ICE URL character bound (`ice-config.js`).
pub const ICE_MAX_URL_CHARS: usize = 256;
/// ICE TURN credential TTL cap (`ice-config.js`).
pub const ICE_MAX_TTL_MS: i64 = 60 * 60 * 1000;

/// DNS-SD service type advertised by `GridDiscovery.swift`.
pub const DISCOVERY_SERVICE_TYPE: &str = "_mauri-grid._tcp";
/// DNS-SD domain advertised by `GridDiscovery.swift`.
pub const DISCOVERY_DOMAIN: &str = "local.";
/// Compatible DNS-SD peer cap.
pub const DISCOVERY_MAX_PEERS: usize = 10;
/// Compatible DNS-SD ASCII envelope cap.
pub const DISCOVERY_MAX_PACKET: usize = 24_576;
/// Compatible DNS-SD length prefix.
pub const DISCOVERY_HEADER_BYTES: usize = 4;
/// Compatible DNS-SD queued-byte cap.
pub const DISCOVERY_MAX_QUEUED_BYTES: usize = (DISCOVERY_MAX_PACKET + DISCOVERY_HEADER_BYTES) * 4;
/// Bonjour identity suffix length.
pub const DISCOVERY_ID_LENGTH: usize = 12;
/// SHA-256 topic prefix length in lowercase hex digits.
pub const DISCOVERY_PREFIX_LENGTH: usize = 24;

/// Grid wire schema shared with `sdk/browser/grid.js`.
pub fn grid_schema() -> Value {
    json!({
        "Input": {
            "steer": [1, "sint32"],
            "gas": [2, "sint32"],
            "brake": [3, "uint32"],
            "hand": [4, "uint32"]
        },
        "View": { "axes": [1, "sint32[]"] },
        "Result": {}
    })
}

/// Shared transport failure. Validators fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    InvalidUrl,
    UnencryptedLan,
    InvalidRoom,
    InvalidTicket,
    InvalidRelease,
    InvalidSeatCount,
    InvalidIce,
    MissingTlsRoots,
    InvalidTlsRoots,
    EmptyFrame,
    OversizedFrame,
    QueueFull,
    ProtocolMismatch,
    InvalidDiscovery,
    Closed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid room url",
            Self::UnencryptedLan => "unencrypted lan transport rejected",
            Self::InvalidRoom => "invalid room id",
            Self::InvalidTicket => "invalid ticket",
            Self::InvalidRelease => "invalid release",
            Self::InvalidSeatCount => "invalid seat count",
            Self::InvalidIce => "invalid ice config",
            Self::MissingTlsRoots => "missing pinned tls roots",
            Self::InvalidTlsRoots => "invalid pinned tls roots",
            Self::EmptyFrame => "empty frame",
            Self::OversizedFrame => "oversized frame",
            Self::QueueFull => "queue full",
            Self::ProtocolMismatch => "protocol mismatch",
            Self::InvalidDiscovery => "invalid discovery metadata",
            Self::Closed => "transport closed",
        })
    }
}

impl std::error::Error for TransportError {}

/// How a room URL is admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomMode {
    /// Internet rendezvous: `wss://`, or `ws://127.0.0.1` only.
    Rendezvous,
    /// Standalone LAN: pinned `wss://` only.
    LanPinned,
}

/// Arena WebSocket encoding offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Offer only `arena.protobuf.v1`.
    StrictProtobuf,
    /// Offer Protobuf then JSON, matching browser `encoding: "auto"`.
    Auto,
}

/// Route after rendezvous admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Direct,
    Relay,
}

/// Caller-supplied ICE server. Empty ICE is LAN-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

/// Caller-supplied ICE/STUN configuration. This crate never inserts a default endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceConfig {
    pub ice_servers: Vec<IceServer>,
    pub relay_only: bool,
    pub expires_at: Option<i64>,
}

impl IceConfig {
    pub fn lan() -> Self {
        Self {
            ice_servers: Vec::new(),
            relay_only: false,
            expires_at: None,
        }
    }
}

impl Default for IceConfig {
    fn default() -> Self {
        Self::lan()
    }
}

/// Generic native room configuration. No product endpoints or physics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomConfig {
    /// Trusted application origin, configured by the host, never parsed from invitations.
    pub origin: Option<String>,
    pub mode: RoomMode,
    pub url: String,
    pub release: String,
    pub room: String,
    pub ticket: String,
    pub count: u8,
    pub ice: IceConfig,
    /// Optional dedicated PEM or DER roots. Internet `wss://` uses Mozilla
    /// WebPKI when this is absent. Custom/test brokers may still pin roots.
    /// LAN `wss://` requires dedicated roots or a SHA-256 leaf DER pin.
    pub tls_roots: Option<Vec<u8>>,
    pub encoding: Encoding,
}

impl RoomConfig {
    pub fn validate(&self, now_ms: i64) -> Result<(), TransportError> {
        validate_release(&self.release)?;
        validate_uuid_v4(&self.room).map_err(|_| TransportError::InvalidRoom)?;
        validate_uuid_v4(&self.ticket).map_err(|_| TransportError::InvalidTicket)?;
        validate_seat_count(self.count)?;
        validate_ice_config(&self.ice, now_ms)?;
        match self.mode {
            RoomMode::Rendezvous => {
                validate_rendezvous_url(&self.url)?;
            }
            RoomMode::LanPinned => {
                validate_lan_url(&self.url)?;
            }
        }
        if url_requires_tls(&self.url)? {
            match self.mode {
                RoomMode::Rendezvous => {
                    if let Some(roots) = self.tls_roots.as_deref() {
                        validate_pinned_roots(roots)?;
                    }
                }
                RoomMode::LanPinned => {
                    let roots = self
                        .tls_roots
                        .as_deref()
                        .ok_or(TransportError::MissingTlsRoots)?;
                    validate_lan_tls_material(roots)?;
                }
            }
        } else if let Some(roots) = self.tls_roots.as_deref() {
            validate_pinned_roots(roots)?;
        }
        Ok(())
    }
}

/// Inbound transport event. Payloads stay opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportEvent {
    Open { protocol: String },
    Binary(Vec<u8>),
    Signal { seat: u8, payload: Vec<u8> },
    PeerReady { seat: u8 },
    PeerClosed { seat: u8 },
    Route(RouteKind),
    DiscoveryAvailable,
    DiscoveryMessage(String),
    Closed,
    Failed(TransportError),
}

/// Outbound transport command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportCommand {
    Connect,
    Send(Vec<u8>),
    Signal { seat: u8, payload: Vec<u8> },
    Reconnect,
    Close,
}

/// Count-bounded FIFO. Overflow is rejected; nothing is dropped silently.
#[derive(Clone, Debug)]
pub struct BoundedQueue<T> {
    cap: usize,
    items: VecDeque<T>,
}

impl<T> BoundedQueue<T> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            items: VecDeque::new(),
        }
    }

    pub fn pending() -> Self {
        Self::new(PENDING_QUEUE)
    }

    pub fn signals() -> Self {
        Self::new(SIGNAL_QUEUE)
    }

    pub fn admission() -> Self {
        Self::new(ADMISSION_QUEUE)
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn try_push(&mut self, item: T) -> Result<(), TransportError> {
        if self.items.len() >= self.cap {
            return Err(TransportError::QueueFull);
        }
        self.items.push_back(item);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Platform LAN discovery advertisement. Discovery never carries grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryAdvertisement {
    pub topic: String,
    pub prefix: String,
    pub service_type: &'static str,
    pub domain: &'static str,
}

impl DiscoveryAdvertisement {
    pub fn from_topic(topic: &str) -> Result<Self, TransportError> {
        let prefix = discovery_topic_prefix(topic)?;
        Ok(Self {
            topic: topic.trim().to_string(),
            prefix,
            service_type: DISCOVERY_SERVICE_TYPE,
            domain: DISCOVERY_DOMAIN,
        })
    }
}

/// Platform-agnostic LAN discovery hook compatible with `GridDiscovery.swift`.
pub trait LanDiscoveryHook {
    fn start(
        &mut self,
        advertisement: &DiscoveryAdvertisement,
        on_available: Box<dyn FnMut() + Send>,
        on_message: Box<dyn FnMut(&str) + Send>,
    ) -> Result<(), TransportError>;
    fn send(&mut self, ascii_envelope: &str) -> Result<(), TransportError>;
    fn stop(&mut self);
}

/// UUID v4 used by the rendezvous room/ticket contract.
pub fn validate_uuid_v4(value: &str) -> Result<(), TransportError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(TransportError::InvalidRoom);
    }
    for (i, b) in bytes.iter().copied().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return Err(TransportError::InvalidRoom);
                }
            }
            14 => {
                if b != b'4' {
                    return Err(TransportError::InvalidRoom);
                }
            }
            19 => {
                if !matches!(b, b'8' | b'9' | b'a' | b'b') {
                    return Err(TransportError::InvalidRoom);
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() || b.is_ascii_uppercase() {
                    return Err(TransportError::InvalidRoom);
                }
            }
        }
    }
    Ok(())
}

pub fn validate_release(value: &str) -> Result<(), TransportError> {
    if value.is_empty()
        || value.len() > MAX_RELEASE_CHARS
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidRelease);
    }
    Ok(())
}

pub fn validate_seat_count(count: u8) -> Result<(), TransportError> {
    if (MIN_SEATS..=MAX_SEATS).contains(&count) {
        Ok(())
    } else {
        Err(TransportError::InvalidSeatCount)
    }
}

/// Rendezvous URL: `wss://` anywhere, or unencrypted `ws://127.0.0.1` only.
pub fn validate_rendezvous_url(url: &str) -> Result<ParsedRoomUrl, TransportError> {
    let parsed = parse_room_url(url)?;
    match parsed.scheme {
        UrlScheme::Wss => Ok(parsed),
        UrlScheme::Ws if parsed.host == "127.0.0.1" => Ok(parsed),
        UrlScheme::Ws => Err(TransportError::UnencryptedLan),
    }
}

/// LAN URL: pinned `wss://` only. Loopback `ws://` is not a LAN room URL.
pub fn validate_lan_url(url: &str) -> Result<ParsedRoomUrl, TransportError> {
    let parsed = parse_room_url(url)?;
    if parsed.scheme != UrlScheme::Wss {
        return Err(TransportError::UnencryptedLan);
    }
    Ok(parsed)
}

/// Existing native loopback channel stays `ws://127.0.0.1` with IPv4 localhost.
pub fn validate_loopback_channel_url(url: &str) -> Result<ParsedRoomUrl, TransportError> {
    let parsed = parse_room_url(url)?;
    if parsed.scheme != UrlScheme::Ws || parsed.host != "127.0.0.1" {
        return Err(TransportError::InvalidUrl);
    }
    Ok(parsed)
}

pub fn validate_loopback_channel_addr(addr: SocketAddr) -> Result<(), TransportError> {
    match addr {
        SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST => Ok(()),
        _ => Err(TransportError::InvalidUrl),
    }
}

pub fn validate_loopback_channel_path(path: &str) -> Result<(), TransportError> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlScheme {
    Ws,
    Wss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRoomUrl {
    pub scheme: UrlScheme,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

fn url_requires_tls(url: &str) -> Result<bool, TransportError> {
    Ok(parse_room_url(url)?.scheme == UrlScheme::Wss)
}

fn parse_room_url(url: &str) -> Result<ParsedRoomUrl, TransportError> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl);
    }
    let (scheme, rest) = if let Some(rest) = strip_scheme(url, "wss://") {
        (UrlScheme::Wss, rest)
    } else if let Some(rest) = strip_scheme(url, "ws://") {
        (UrlScheme::Ws, rest)
    } else {
        return Err(TransportError::InvalidUrl);
    };
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(TransportError::InvalidUrl);
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl);
    }
    let (host, port) = parse_authority(authority)?;
    if host.is_empty() {
        return Err(TransportError::InvalidUrl);
    }
    Ok(ParsedRoomUrl {
        scheme,
        host,
        port,
        path,
    })
}

fn strip_scheme<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    if url.len() >= scheme.len() && url[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&url[scheme.len()..])
    } else {
        None
    }
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), TransportError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(TransportError::InvalidUrl)?;
        let host = &authority[1..end];
        if !is_ipv6(host) {
            return Err(TransportError::InvalidUrl);
        }
        let after = &authority[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(text) = after.strip_prefix(':') {
            Some(parse_port(text)?)
        } else {
            return Err(TransportError::InvalidUrl);
        };
        return Ok((host.to_ascii_lowercase(), port));
    }
    if authority.contains(']') || authority.matches(':').count() > 1 {
        return Err(TransportError::InvalidUrl);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, text)) => (host, Some(parse_port(text)?)),
        None => (authority, None),
    };
    if host.is_empty() || !(is_ipv4(host) || is_hostname(host)) {
        return Err(TransportError::InvalidUrl);
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_port(text: &str) -> Result<u16, TransportError> {
    if text.is_empty() || text.as_bytes()[0] == b'0' || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::InvalidUrl);
    }
    let port: u16 = text.parse().map_err(|_| TransportError::InvalidUrl)?;
    if port == 0 {
        return Err(TransportError::InvalidUrl);
    }
    Ok(port)
}

/// Peer-room / rendezvous payload: 1..=16 KiB.
pub fn validate_peer_room_frame(bytes: &[u8]) -> Result<(), TransportError> {
    validate_frame(bytes, PEER_ROOM_MAX_PAYLOAD)
}

/// Peer-link or native channel outbound frame: 1..=64 KiB.
pub fn validate_peer_link_frame(bytes: &[u8]) -> Result<(), TransportError> {
    validate_frame(bytes, PEER_LINK_MAX_FRAME)
}

pub fn validate_native_channel_out(bytes: &[u8]) -> Result<(), TransportError> {
    validate_frame(bytes, NATIVE_CHANNEL_MAX_OUT)
}

pub fn validate_native_channel_in(bytes: &[u8]) -> Result<(), TransportError> {
    validate_frame(bytes, NATIVE_CHANNEL_MAX_IN)
}

pub fn validate_rendezvous_frame(bytes: &[u8]) -> Result<(), TransportError> {
    if bytes.len() < 2 {
        return Err(TransportError::EmptyFrame);
    }
    if bytes.len() > RENDEZVOUS_MAX_FRAME {
        return Err(TransportError::OversizedFrame);
    }
    if bytes.len() > 2 {
        validate_peer_room_frame(&bytes[2..])?;
    }
    Ok(())
}

fn validate_frame(bytes: &[u8], max: usize) -> Result<(), TransportError> {
    if bytes.is_empty() {
        return Err(TransportError::EmptyFrame);
    }
    if bytes.len() > max {
        return Err(TransportError::OversizedFrame);
    }
    Ok(())
}

/// Offered WebSocket subprotocols. Unnegotiated sockets are rejected later.
pub fn offer_protocols(encoding: Encoding) -> &'static [&'static str] {
    match encoding {
        Encoding::StrictProtobuf => &[ARENA_PROTOBUF],
        Encoding::Auto => &[ARENA_PROTOBUF, ARENA_JSON],
    }
}

/// Accept a selected subprotocol. Missing or unexpected values fail closed.
pub fn accept_protocol(
    encoding: Encoding,
    selected: Option<&str>,
) -> Result<&'static str, TransportError> {
    let selected = selected
        .filter(|value| !value.is_empty())
        .ok_or(TransportError::ProtocolMismatch)?;
    match encoding {
        Encoding::StrictProtobuf if selected == ARENA_PROTOBUF => Ok(ARENA_PROTOBUF),
        Encoding::Auto if selected == ARENA_PROTOBUF => Ok(ARENA_PROTOBUF),
        Encoding::Auto if selected == ARENA_JSON => Ok(ARENA_JSON),
        _ => Err(TransportError::ProtocolMismatch),
    }
}

pub fn validate_ice_config(config: &IceConfig, now_ms: i64) -> Result<(), TransportError> {
    if config.ice_servers.is_empty() {
        if config.relay_only || config.expires_at.is_some() {
            return Err(TransportError::InvalidIce);
        }
        return Ok(());
    }
    if config.ice_servers.len() > ICE_MAX_SERVERS {
        return Err(TransportError::InvalidIce);
    }
    let mut turn = false;
    let mut url_count = 0usize;
    for server in &config.ice_servers {
        if server.urls.is_empty() || server.urls.len() > ICE_MAX_URLS {
            return Err(TransportError::InvalidIce);
        }
        let mut server_turn = false;
        for url in &server.urls {
            if parse_ice_url(url)? {
                server_turn = true;
            }
            url_count += 1;
        }
        if url_count > ICE_MAX_URLS * ICE_MAX_SERVERS {
            return Err(TransportError::InvalidIce);
        }
        let has_user = server.username.is_some();
        let has_cred = server.credential.is_some();
        if has_user != has_cred {
            return Err(TransportError::InvalidIce);
        }
        if let Some(user) = server.username.as_deref() {
            bounded_ice_string(user, 256)?;
        }
        if let Some(cred) = server.credential.as_deref() {
            bounded_ice_string(cred, 256)?;
        }
        if server_turn && (!has_user || !has_cred) {
            return Err(TransportError::InvalidIce);
        }
        turn |= server_turn;
    }
    match config.expires_at {
        None if turn => return Err(TransportError::InvalidIce),
        None => {}
        Some(expires_at) => {
            let ttl = expires_at.saturating_sub(now_ms);
            if ttl <= 0 || ttl > ICE_MAX_TTL_MS {
                return Err(TransportError::InvalidIce);
            }
        }
    }
    if config.relay_only && !turn {
        return Err(TransportError::InvalidIce);
    }
    Ok(())
}

fn bounded_ice_string(value: &str, max: usize) -> Result<(), TransportError> {
    if value.is_empty() || value.len() > max || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidIce);
    }
    Ok(())
}

fn parse_ice_url(url: &str) -> Result<bool, TransportError> {
    if url.is_empty()
        || url.len() > ICE_MAX_URL_CHARS
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidIce);
    }
    let colon = url.find(':').ok_or(TransportError::InvalidIce)?;
    if colon == 0 {
        return Err(TransportError::InvalidIce);
    }
    let scheme = url[..colon].to_ascii_lowercase();
    let turn = match scheme.as_str() {
        "stun" | "stuns" => false,
        "turn" | "turns" => true,
        _ => return Err(TransportError::InvalidIce),
    };
    let mut rest = &url[colon + 1..];
    if rest.is_empty()
        || rest.starts_with("//")
        || rest.contains('@')
        || rest.contains('#')
        || rest.contains('/')
        || rest.contains('\\')
    {
        return Err(TransportError::InvalidIce);
    }
    let mut query = "";
    if let Some(q) = rest.find('?') {
        query = &rest[q + 1..];
        rest = &rest[..q];
        if query.is_empty() || rest.contains('?') {
            return Err(TransportError::InvalidIce);
        }
    }
    let (host, port_text) = if let Some(inner) = rest.strip_prefix('[') {
        let end = inner.find(']').ok_or(TransportError::InvalidIce)?;
        let host = &inner[..end];
        if !is_ipv6(host) {
            return Err(TransportError::InvalidIce);
        }
        let after = &inner[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(text) = after.strip_prefix(':') {
            if text.is_empty() {
                return Err(TransportError::InvalidIce);
            }
            Some(text)
        } else {
            return Err(TransportError::InvalidIce);
        };
        (host, port)
    } else {
        if rest.matches(':').count() > 1 {
            return Err(TransportError::InvalidIce);
        }
        match rest.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !port.is_empty() => (host, Some(port)),
            Some(_) => return Err(TransportError::InvalidIce),
            None => (rest, None),
        }
    };
    if !rest.starts_with('[') && !is_ipv4(host) && !is_hostname(host) {
        return Err(TransportError::InvalidIce);
    }
    if let Some(text) = port_text {
        parse_ice_port(text)?;
    }
    if !query.is_empty() {
        if !turn || (query != "transport=udp" && query != "transport=tcp") {
            return Err(TransportError::InvalidIce);
        }
    }
    Ok(turn)
}

fn parse_ice_port(text: &str) -> Result<u16, TransportError> {
    parse_port(text).map_err(|_| TransportError::InvalidIce)
}

/// LAN TLS identity: dedicated PEM/DER roots, a raw 32-byte SHA-256 leaf DER
/// pin, or the invite/JS base64 SHA-256 DER pin.
pub fn validate_lan_tls_material(bytes: &[u8]) -> Result<(), TransportError> {
    if bytes.is_empty() {
        return Err(TransportError::MissingTlsRoots);
    }
    if decode_sha256_der_pin_bytes(bytes).is_ok() {
        return Ok(());
    }
    validate_pinned_roots(bytes).map(|_| ())
}

/// Decode a standard base64 SHA-256 of leaf certificate DER, matching
/// `wtPin` in `docs/wire.md` and `sdk/browser/match-v1.js`.
pub fn decode_sha256_der_pin(pin: &str) -> Result<[u8; 32], TransportError> {
    decode_sha256_der_pin_bytes(pin.as_bytes())
}

/// Encode a SHA-256 leaf DER digest as standard base64, matching JS `wtPin`.
pub fn encode_sha256_der_pin(digest: &[u8; 32]) -> String {
    encode_base64(digest)
}

/// SHA-256 of certificate DER bytes.
pub fn sha256_digest(message: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(message);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Accept a presented LAN leaf when its SHA-256 DER digest matches `pin`.
pub fn verify_lan_leaf_der_pin(leaf_der: &[u8], pin: &str) -> Result<(), TransportError> {
    if leaf_der.is_empty() {
        return Err(TransportError::InvalidTlsRoots);
    }
    let expected = decode_sha256_der_pin(pin)?;
    if pins_equal(&sha256_digest(leaf_der), &expected) {
        Ok(())
    } else {
        Err(TransportError::InvalidTlsRoots)
    }
}

fn decode_sha256_der_pin_bytes(bytes: &[u8]) -> Result<[u8; 32], TransportError> {
    if bytes.len() == 32 {
        let mut pin = [0u8; 32];
        pin.copy_from_slice(bytes);
        return Ok(pin);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| TransportError::InvalidTlsRoots)?;
    let decoded = decode_base64(text.trim())?;
    if decoded.len() != 32 {
        return Err(TransportError::InvalidTlsRoots);
    }
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&decoded);
    Ok(pin)
}

fn pins_equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

/// Dedicated roots only. Empty input is a missing store, never a public CA fallback.
pub fn validate_pinned_roots(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    if bytes.is_empty() {
        return Err(TransportError::MissingTlsRoots);
    }
    let certs = if looks_like_pem(bytes) {
        decode_pem_certificates(bytes)?
    } else if bytes.first() == Some(&0x30) {
        vec![bytes.to_vec()]
    } else {
        return Err(TransportError::InvalidTlsRoots);
    };
    if certs.is_empty() || certs.iter().any(|cert| cert.is_empty() || cert[0] != 0x30) {
        return Err(TransportError::InvalidTlsRoots);
    }
    Ok(certs)
}

fn looks_like_pem(bytes: &[u8]) -> bool {
    bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|window| window == b"-----BEGIN CERTIFICATE-----")
}

fn decode_pem_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let text = std::str::from_utf8(bytes).map_err(|_| TransportError::InvalidTlsRoots)?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after_begin = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = after_begin
            .find("-----END CERTIFICATE-----")
            .ok_or(TransportError::InvalidTlsRoots)?;
        let body = &after_begin[..end];
        certs.push(decode_base64(body)?);
        rest = &after_begin[end + "-----END CERTIFICATE-----".len()..];
    }
    if certs.is_empty() {
        return Err(TransportError::InvalidTlsRoots);
    }
    Ok(certs)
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

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 63) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// First 24 lowercase hex digits of SHA-256 over the trimmed UTF-8 topic.
pub fn discovery_topic_prefix(topic: &str) -> Result<String, TransportError> {
    let trimmed = topic.trim();
    if trimmed.is_empty() {
        return Err(TransportError::InvalidDiscovery);
    }
    let digest = sha256_digest(trimmed.as_bytes());
    let mut prefix = String::with_capacity(DISCOVERY_PREFIX_LENGTH);
    for byte in digest.iter().take(12) {
        prefix.push(hex_digit(byte >> 4));
        prefix.push(hex_digit(byte & 0x0f));
    }
    if prefix.len() != DISCOVERY_PREFIX_LENGTH {
        return Err(TransportError::InvalidDiscovery);
    }
    Ok(prefix)
}

pub fn discovery_same_service_type(service_type: &str) -> bool {
    let trimmed = service_type.strip_suffix('.').unwrap_or(service_type);
    trimmed == DISCOVERY_SERVICE_TYPE
}

pub fn discovery_identity(name: &str, prefix: &str) -> Option<String> {
    if prefix.len() != DISCOVERY_PREFIX_LENGTH || !prefix.bytes().all(is_lower_hex) {
        return None;
    }
    let head = format!("{prefix}-");
    let rest = name.strip_prefix(&head)?;
    if rest.len() < DISCOVERY_ID_LENGTH {
        return None;
    }
    let (id, suffix) = rest.split_at(DISCOVERY_ID_LENGTH);
    if !id.bytes().all(is_lower_hex) {
        return None;
    }
    if !suffix.is_empty() {
        let first = suffix.as_bytes()[0];
        if first != b' ' && first != b'(' {
            return None;
        }
    }
    Some(format!("{prefix}-{id}"))
}

pub fn discovery_should_dial(local: &str, remote: &str) -> bool {
    local < remote
}

pub fn validate_discovery_envelope(text: &str) -> Result<(), TransportError> {
    if text.is_empty() || text.len() > DISCOVERY_MAX_PACKET || !text.bytes().all(|b| b < 0x80) {
        return Err(TransportError::InvalidDiscovery);
    }
    Ok(())
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'a' + (n - 10)) as char,
    }
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return false;
        }
        part.parse::<u8>().is_ok() && part.bytes().all(|b| b.is_ascii_digit())
    })
}

fn is_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

fn is_ipv6(host: &str) -> bool {
    if host.len() < 2 || host.len() > 45 {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        || host.contains(":::")
    {
        return false;
    }
    let mut core = host;
    let mut extra = 0usize;
    if host.contains('.') {
        let Some(idx) = host.rfind(':') else {
            return false;
        };
        if !is_ipv4(&host[idx + 1..]) {
            return false;
        }
        core = if idx > 0 && host.as_bytes()[idx - 1] == b':' {
            &host[..=idx]
        } else {
            &host[..idx]
        };
        extra = 2;
    }
    let compress = core.contains("::");
    if core.matches("::").count() > 1 {
        return false;
    }
    if core.starts_with(':') && !core.starts_with("::") {
        return false;
    }
    if core.ends_with(':') && !core.ends_with("::") {
        return false;
    }
    let sides: Vec<&str> = if compress {
        core.split("::").collect()
    } else {
        vec![core]
    };
    let mut groups = Vec::new();
    for side in sides {
        if side.is_empty() {
            continue;
        }
        for group in side.split(':') {
            groups.push(group);
        }
    }
    if !compress && groups.len() + extra != 8 {
        return false;
    }
    if compress && groups.len() + extra >= 8 {
        return false;
    }
    groups.iter().all(|group| {
        !group.is_empty() && group.len() <= 4 && group.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// TLS 1.3 rustls helpers. Internet WSS uses Mozilla WebPKI by default.
/// Custom/test brokers may pin dedicated roots. LAN may pin a leaf
/// certificate SHA-256 DER digest. Handshake signatures always use the
/// rustls/webpki verifier. There is no certificate or signature bypass.
#[cfg(feature = "native-rooms")]
pub mod tls {
    use super::{
        decode_sha256_der_pin, pins_equal, sha256_digest, validate_pinned_roots, TransportError,
    };
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::ParsedCertificate;
    use rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore,
        SignatureScheme,
    };
    use std::sync::Arc;

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn tls13_builder(
    ) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, TransportError> {
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::InvalidTlsRoots)
    }

    /// Mozilla WebPKI trust anchors used for ordinary Internet WSS.
    pub fn webpki_root_store() -> RootCertStore {
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    }

    /// TLS 1.3 client config that trusts the compiled Mozilla WebPKI roots.
    pub fn webpki_tls13_client_config() -> Result<Arc<ClientConfig>, TransportError> {
        let store = webpki_root_store();
        if store.is_empty() {
            return Err(TransportError::MissingTlsRoots);
        }
        let config = tls13_builder()?
            .with_root_certificates(store)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// Internet WSS: dedicated roots when supplied, otherwise Mozilla WebPKI.
    pub fn internet_tls13_client_config(
        roots: Option<&[u8]>,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        match roots {
            Some(roots) => pinned_tls13_client_config(roots),
            None => webpki_tls13_client_config(),
        }
    }

    /// Load a dedicated root store from PEM or DER. An empty store is rejected.
    pub fn pinned_root_store(roots: &[u8]) -> Result<RootCertStore, TransportError> {
        let certs = validate_pinned_roots(roots)?;
        let mut store = RootCertStore::empty();
        for cert in certs {
            store
                .add(CertificateDer::from(cert))
                .map_err(|_| TransportError::InvalidTlsRoots)?;
        }
        if store.len() == 0 {
            return Err(TransportError::MissingTlsRoots);
        }
        Ok(store)
    }

    /// TLS 1.3 client config that trusts only the supplied dedicated roots.
    pub fn pinned_tls13_client_config(roots: &[u8]) -> Result<Arc<ClientConfig>, TransportError> {
        let store = pinned_root_store(roots)?;
        let config = tls13_builder()?
            .with_root_certificates(store)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// TLS 1.3 client config that pins a LAN leaf certificate by SHA-256 DER.
    /// The pin is the invite/JS base64 digest. rustls still verifies the
    /// handshake signature with the leaf public key.
    pub fn lan_leaf_pin_tls13_client_config(
        pin: &str,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        let digest = decode_sha256_der_pin(pin)?;
        let crypto = provider();
        let verifier = Arc::new(LanLeafPinVerifier {
            pin: digest,
            supported: crypto.signature_verification_algorithms,
        });
        let config = tls13_builder()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// Verify a presented leaf certificate against a LAN SHA-256 DER pin.
    pub fn verify_lan_leaf_certificate(
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
        pin: &str,
    ) -> Result<(), TransportError> {
        let digest = decode_sha256_der_pin(pin)?;
        let verifier = LanLeafPinVerifier {
            pin: digest,
            supported: provider().signature_verification_algorithms,
        };
        verifier
            .verify_server_cert(end_entity, intermediates, server_name, &[], now)
            .map(|_| ())
            .map_err(|_| TransportError::InvalidTlsRoots)
    }

    #[derive(Debug)]
    struct LanLeafPinVerifier {
        pin: [u8; 32],
        supported: rustls::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for LanLeafPinVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let parsed = ParsedCertificate::try_from(end_entity)?;
            verify_certificate_validity(end_entity.as_ref(), now)?;
            if !pins_equal(&sha256_digest(end_entity.as_ref()), &self.pin) {
                return Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
            rustls::client::verify_server_name(&parsed, server_name)?;
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.supported.supported_schemes()
        }
    }

    fn bad_certificate() -> Error {
        Error::InvalidCertificate(CertificateError::BadEncoding)
    }

    fn der_read_len(bytes: &[u8], idx: &mut usize) -> Result<usize, Error> {
        let first = *bytes.get(*idx).ok_or_else(bad_certificate)?;
        *idx += 1;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || bytes.len() < idx.saturating_add(count) {
            return Err(bad_certificate());
        }
        if bytes[*idx] == 0 {
            return Err(bad_certificate());
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | bytes[*idx] as usize;
            *idx += 1;
        }
        if len < 0x80 {
            return Err(bad_certificate());
        }
        Ok(len)
    }

    fn der_read_tlv<'a>(bytes: &'a [u8], idx: &mut usize) -> Result<(u8, &'a [u8]), Error> {
        let tag = *bytes.get(*idx).ok_or_else(bad_certificate)?;
        *idx += 1;
        let len = der_read_len(bytes, idx)?;
        let start = *idx;
        let end = start.checked_add(len).ok_or_else(bad_certificate)?;
        let body = bytes.get(start..end).ok_or_else(bad_certificate)?;
        *idx = end;
        Ok((tag, body))
    }

    fn parse_x509_time(tag: u8, value: &[u8]) -> Result<u64, Error> {
        let digits = match tag {
            0x17 if value.len() == 13 && value[12] == b'Z' => value,
            0x18 if value.len() == 15 && value[14] == b'Z' => value,
            _ => return Err(bad_certificate()),
        };
        if !digits[..digits.len() - 1].iter().all(u8::is_ascii_digit) {
            return Err(bad_certificate());
        }
        let (year, rest) = if tag == 0x17 {
            let yy = (digits[0] - b'0') as i32 * 10 + (digits[1] - b'0') as i32;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &digits[2..12])
        } else {
            let year = (digits[0] - b'0') as i32 * 1000
                + (digits[1] - b'0') as i32 * 100
                + (digits[2] - b'0') as i32 * 10
                + (digits[3] - b'0') as i32;
            (year, &digits[4..14])
        };
        let month = (rest[0] - b'0') as u32 * 10 + (rest[1] - b'0') as u32;
        let day = (rest[2] - b'0') as u32 * 10 + (rest[3] - b'0') as u32;
        let hour = (rest[4] - b'0') as u32 * 10 + (rest[5] - b'0') as u32;
        let minute = (rest[6] - b'0') as u32 * 10 + (rest[7] - b'0') as u32;
        let second = (rest[8] - b'0') as u32 * 10 + (rest[9] - b'0') as u32;
        unix_seconds(year, month, day, hour, minute, second).ok_or_else(bad_certificate)
    }

    fn unix_seconds(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> Option<u64> {
        if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let mdays = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        if day == 0 || day > mdays[(month - 1) as usize] {
            return None;
        }
        let mut days = 0i64;
        if year >= 1970 {
            for y in 1970..year {
                days += if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                    366
                } else {
                    365
                };
            }
        } else {
            for y in year..1970 {
                days -= if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                    366
                } else {
                    365
                };
            }
        }
        for m in 1..month {
            days += mdays[(m - 1) as usize] as i64;
        }
        days += (day - 1) as i64;
        let secs = days
            .checked_mul(86_400)?
            .checked_add((hour * 3600 + minute * 60 + second) as i64)?;
        u64::try_from(secs).ok()
    }

    /// Reject certificates outside notBefore/notAfter. Pin checks never skip this.
    fn verify_certificate_validity(der: &[u8], now: UnixTime) -> Result<(), Error> {
        let mut idx = 0;
        let (tag, cert) = der_read_tlv(der, &mut idx)?;
        if tag != 0x30 || idx != der.len() {
            return Err(bad_certificate());
        }
        let mut tbs_idx = 0;
        let (tbs_tag, tbs) = der_read_tlv(cert, &mut tbs_idx)?;
        if tbs_tag != 0x30 {
            return Err(bad_certificate());
        }
        let mut field = 0;
        if tbs.first() == Some(&0xa0) {
            der_read_tlv(tbs, &mut field)?;
        }
        for expected in [0x02, 0x30, 0x30] {
            let (tag, _) = der_read_tlv(tbs, &mut field)?;
            if tag != expected {
                return Err(bad_certificate());
            }
        }
        let (validity_tag, validity) = der_read_tlv(tbs, &mut field)?;
        if validity_tag != 0x30 {
            return Err(bad_certificate());
        }
        let mut times = 0;
        let (not_before_tag, not_before) = der_read_tlv(validity, &mut times)?;
        let (not_after_tag, not_after) = der_read_tlv(validity, &mut times)?;
        if times != validity.len() {
            return Err(bad_certificate());
        }
        let start = parse_x509_time(not_before_tag, not_before)?;
        let end = parse_x509_time(not_after_tag, not_after)?;
        let now_secs = now.as_secs();
        if now_secs < start {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_secs > end {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    const ROOM: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const TICKET: &str = "11111111-2222-4333-8444-555555555555";

    fn lan_config() -> RoomConfig {
        RoomConfig {
            origin: None,
            mode: RoomMode::LanPinned,
            url: "wss://10.0.0.8:4433/room".into(),
            release: "grid-release".into(),
            room: ROOM.into(),
            ticket: TICKET.into(),
            count: 4,
            ice: IceConfig::lan(),
            tls_roots: Some(vec![0x30, 0x03, 0x02, 0x01, 0x00]),
            encoding: Encoding::StrictProtobuf,
        }
    }

    fn rendezvous_wss_config() -> RoomConfig {
        RoomConfig {
            origin: None,
            mode: RoomMode::Rendezvous,
            url: "wss://rooms.example.test/grid".into(),
            release: "grid-release".into(),
            room: ROOM.into(),
            ticket: TICKET.into(),
            count: 2,
            ice: IceConfig::lan(),
            tls_roots: None,
            encoding: Encoding::StrictProtobuf,
        }
    }

    fn hex_digest(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(hex_digit(byte >> 4));
            out.push(hex_digit(byte & 0x0f));
        }
        out
    }

    #[test]
    fn contract_limits_match_browser_and_native() {
        assert_eq!(PEER_ROOM_MAX_PAYLOAD, 16_384);
        assert_eq!(PEER_LINK_MAX_FRAME, 65_536);
        assert_eq!(NATIVE_CHANNEL_MAX_OUT, 65_536);
        assert_eq!(PENDING_QUEUE, 32);
        assert_eq!(SIGNAL_QUEUE, 64);
        assert_eq!(ADMISSION_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);
        assert_eq!(MIN_SEATS, 2);
        assert_eq!(MAX_SEATS, 8);
        assert_eq!(grid_schema()["Input"]["steer"][1], "sint32");
        assert_eq!(DISCOVERY_SERVICE_TYPE, "_mauri-grid._tcp");
        assert_eq!(DISCOVERY_MAX_PACKET, 24_576);
        assert_eq!(DISCOVERY_MAX_PEERS, 10);
    }

    #[test]
    fn rejects_non_uuid_rooms_and_tickets() {
        assert!(validate_uuid_v4(ROOM).is_ok());
        assert!(validate_uuid_v4("not-a-uuid").is_err());
        assert!(validate_uuid_v4("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE").is_err());
        assert!(validate_uuid_v4("aaaaaaaa-bbbb-1ccc-8ddd-eeeeeeeeeeee").is_err());
        let mut cfg = lan_config();
        cfg.room = "table".into();
        assert_eq!(cfg.validate(0), Err(TransportError::InvalidRoom));
        cfg.room = ROOM.into();
        cfg.ticket = "seat-grant".into();
        assert_eq!(cfg.validate(0), Err(TransportError::InvalidTicket));
    }

    #[test]
    fn rendezvous_allows_wss_or_loopback_ws_only() {
        assert!(validate_rendezvous_url("wss://rooms.example.test/grid").is_ok());
        assert!(validate_rendezvous_url("ws://127.0.0.1:9000/grid").is_ok());
        assert_eq!(
            validate_rendezvous_url("ws://localhost:9000/grid"),
            Err(TransportError::UnencryptedLan)
        );
        assert_eq!(
            validate_rendezvous_url("ws://10.0.0.8:9000/grid"),
            Err(TransportError::UnencryptedLan)
        );
        assert_eq!(
            validate_rendezvous_url("ws://192.168.1.20/grid"),
            Err(TransportError::UnencryptedLan)
        );
        assert!(validate_rendezvous_url("wss://user:pass@rooms.example.test/grid").is_err());
        assert!(validate_rendezvous_url("wss://rooms.example.test/grid?ticket=1").is_err());
    }

    #[test]
    fn lan_requires_pinned_wss_and_loopback_channel_stays_local() {
        assert!(validate_lan_url("wss://10.0.0.8:4433/room").is_ok());
        assert_eq!(
            validate_lan_url("ws://10.0.0.8:4433/room"),
            Err(TransportError::UnencryptedLan)
        );
        assert_eq!(
            validate_lan_url("ws://127.0.0.1:4433/room"),
            Err(TransportError::UnencryptedLan)
        );
        assert!(validate_loopback_channel_url("ws://127.0.0.1/arena").is_ok());
        assert!(
            validate_loopback_channel_addr(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                9
            )))
            .is_ok()
        );
        assert!(
            validate_loopback_channel_addr(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                9,
                0,
                0
            )))
            .is_err()
        );
        assert!(validate_loopback_channel_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
            9
        ))
        .is_err());
        let mut cfg = lan_config();
        cfg.url = "ws://10.0.0.8:4433/room".into();
        assert_eq!(cfg.validate(0), Err(TransportError::UnencryptedLan));
    }

    #[test]
    fn rejects_oversized_frames() {
        assert!(validate_peer_room_frame(&vec![1; PEER_ROOM_MAX_PAYLOAD]).is_ok());
        assert_eq!(
            validate_peer_room_frame(&vec![1; PEER_ROOM_MAX_PAYLOAD + 1]),
            Err(TransportError::OversizedFrame)
        );
        assert_eq!(
            validate_peer_room_frame(&[]),
            Err(TransportError::EmptyFrame)
        );
        assert!(validate_peer_link_frame(&vec![1; PEER_LINK_MAX_FRAME]).is_ok());
        assert_eq!(
            validate_native_channel_out(&vec![1; NATIVE_CHANNEL_MAX_OUT + 1]),
            Err(TransportError::OversizedFrame)
        );
        assert!(validate_rendezvous_frame(&{
            let mut frame = vec![4, 1];
            frame.extend(vec![7; PEER_ROOM_MAX_PAYLOAD]);
            frame
        })
        .is_ok());
        assert_eq!(
            validate_rendezvous_frame(&vec![0; RENDEZVOUS_MAX_FRAME + 1]),
            Err(TransportError::OversizedFrame)
        );
    }

    #[test]
    fn bounded_queues_reject_overflow() {
        let mut pending = BoundedQueue::pending();
        for i in 0..PENDING_QUEUE {
            pending.try_push(i).unwrap();
        }
        assert_eq!(pending.try_push(99), Err(TransportError::QueueFull));
        assert_eq!(pending.len(), PENDING_QUEUE);
        assert_eq!(pending.pop(), Some(0));
        pending.try_push(99).unwrap();

        let mut signals = BoundedQueue::<u8>::signals();
        for i in 0..SIGNAL_QUEUE {
            signals.try_push(i as u8).unwrap();
        }
        assert_eq!(signals.try_push(1), Err(TransportError::QueueFull));

        let mut admission = BoundedQueue::<u8>::admission();
        for i in 0..ADMISSION_QUEUE {
            admission.try_push((i % 251) as u8).unwrap();
        }
        assert_eq!(admission.try_push(1), Err(TransportError::QueueFull));
        assert_eq!(admission.cap(), ADMISSION_QUEUE);
    }

    #[test]
    fn rejects_missing_or_invalid_pinned_tls_roots() {
        assert_eq!(
            validate_pinned_roots(&[]),
            Err(TransportError::MissingTlsRoots)
        );
        assert_eq!(
            validate_pinned_roots(b"not-a-certificate"),
            Err(TransportError::InvalidTlsRoots)
        );
        assert_eq!(
            validate_pinned_roots(
                b"-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n"
            ),
            Err(TransportError::InvalidTlsRoots)
        );
        assert_eq!(
            validate_pinned_roots(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"),
            Err(TransportError::InvalidTlsRoots)
        );
        let mut cfg = lan_config();
        cfg.tls_roots = None;
        assert_eq!(cfg.validate(0), Err(TransportError::MissingTlsRoots));
        cfg.tls_roots = Some(b"nope".to_vec());
        assert_eq!(cfg.validate(0), Err(TransportError::InvalidTlsRoots));
        assert!(rendezvous_wss_config().validate(0).is_ok());
        let mut pinned_broker = rendezvous_wss_config();
        pinned_broker.tls_roots = Some(b"nope".to_vec());
        assert_eq!(
            pinned_broker.validate(0),
            Err(TransportError::InvalidTlsRoots)
        );
    }

    #[test]
    fn strict_and_auto_subprotocol_negotiation() {
        assert_eq!(offer_protocols(Encoding::StrictProtobuf), &[ARENA_PROTOBUF]);
        assert_eq!(
            offer_protocols(Encoding::Auto),
            &[ARENA_PROTOBUF, ARENA_JSON]
        );
        assert_eq!(
            accept_protocol(Encoding::StrictProtobuf, Some(ARENA_PROTOBUF)).unwrap(),
            ARENA_PROTOBUF
        );
        assert_eq!(
            accept_protocol(Encoding::StrictProtobuf, Some(ARENA_JSON)),
            Err(TransportError::ProtocolMismatch)
        );
        assert_eq!(
            accept_protocol(Encoding::Auto, None),
            Err(TransportError::ProtocolMismatch)
        );
        assert_eq!(
            accept_protocol(Encoding::Auto, Some(ARENA_JSON)).unwrap(),
            ARENA_JSON
        );
    }

    #[test]
    fn ice_defaults_to_lan_and_rejects_bad_stun() {
        assert!(validate_ice_config(&IceConfig::lan(), 0).is_ok());
        let stun = IceConfig {
            ice_servers: vec![IceServer {
                urls: vec!["stun:stun.example.invalid".into()],
                username: None,
                credential: None,
            }],
            relay_only: false,
            expires_at: None,
        };
        assert!(validate_ice_config(&stun, 0).is_ok());
        let bad = IceConfig {
            ice_servers: vec![IceServer {
                urls: vec!["http:stun.example.invalid".into()],
                username: None,
                credential: None,
            }],
            relay_only: false,
            expires_at: None,
        };
        assert_eq!(
            validate_ice_config(&bad, 0),
            Err(TransportError::InvalidIce)
        );
    }

    #[test]
    fn discovery_prefix_matches_swift_sha256_contract() {
        assert_eq!(
            hex_digest(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_digest(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            discovery_topic_prefix("abc").unwrap(),
            "ba7816bf8f01cfea414140de"
        );
        assert!(discovery_topic_prefix("   ").is_err());
        let ad = DiscoveryAdvertisement::from_topic("grid-a").unwrap();
        assert_eq!(ad.prefix.len(), 24);
        assert!(discovery_same_service_type("_mauri-grid._tcp."));
        let name = format!("{}-abcdef012345", ad.prefix);
        assert_eq!(
            discovery_identity(&(name.clone() + " (2)"), &ad.prefix).as_deref(),
            Some(name.as_str())
        );
        assert!(discovery_should_dial("aaa", "bbb"));
        assert!(validate_discovery_envelope("ok").is_ok());
        assert!(validate_discovery_envelope("nope-\u{00e9}").is_err());
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn tls_helpers_reject_missing_and_invalid_roots() {
        assert_eq!(
            tls::pinned_root_store(&[]).unwrap_err(),
            TransportError::MissingTlsRoots
        );
        assert_eq!(
            tls::pinned_tls13_client_config(
                b"-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n"
            )
            .unwrap_err(),
            TransportError::InvalidTlsRoots
        );
        assert_eq!(
            tls::pinned_root_store(&[0x30, 0x00]).unwrap_err(),
            TransportError::InvalidTlsRoots
        );
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn webpki_tls13_client_config_loads_mozilla_roots() {
        let store = tls::webpki_root_store();
        assert!(!store.is_empty());
        assert!(store.len() > 0);
        tls::webpki_tls13_client_config().expect("webpki tls config");
        tls::internet_tls13_client_config(None).expect("internet webpki default");
        assert_eq!(
            tls::internet_tls13_client_config(Some(b"nope")).unwrap_err(),
            TransportError::InvalidTlsRoots
        );
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn lan_leaf_der_pins_accept_match_and_reject_mismatch() {
        let leaf = b"lan-leaf-der-fixture";
        let digest = sha256_digest(leaf);
        let pin = encode_sha256_der_pin(&digest);
        assert_eq!(decode_sha256_der_pin(&pin).unwrap(), digest);
        assert_eq!(verify_lan_leaf_der_pin(leaf, &pin), Ok(()));
        assert_eq!(validate_lan_tls_material(pin.as_bytes()), Ok(()));
        let mut lan = lan_config();
        lan.tls_roots = Some(pin.as_bytes().to_vec());
        assert!(lan.validate(0).is_ok());

        let mismatched = encode_sha256_der_pin(&[0u8; 32]);
        assert_eq!(
            verify_lan_leaf_der_pin(leaf, &mismatched),
            Err(TransportError::InvalidTlsRoots)
        );
        assert_eq!(
            decode_sha256_der_pin("not-a-pin").unwrap_err(),
            TransportError::InvalidTlsRoots
        );
        tls::lan_leaf_pin_tls13_client_config(&pin).expect("lan leaf pin tls config");
        assert_eq!(
            tls::lan_leaf_pin_tls13_client_config("@@@@").unwrap_err(),
            TransportError::InvalidTlsRoots
        );

        let garbage = rustls::pki_types::CertificateDer::from(leaf.to_vec());
        let localhost = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        assert_eq!(
            tls::verify_lan_leaf_certificate(&garbage, &[], &localhost, now, &pin),
            Err(TransportError::InvalidTlsRoots)
        );

        let pem = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "MIIBRzCB7qADAgECAhR8bLVVPDFWMFDzOMsjRwUhRHGSODAKBggqhkjOPQQDAjAU\n",
            "MRIwEAYDVQQDDAlQZWJibGUgQ0EwIBcNNzUwMTAxMDAwMDAwWhgPNDA5NjAxMDEw\n",
            "MDAwMDBaMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARkB2UCtO4lxEHwXI8Z\n",
            "S0gfun2Cjn1qg0a/bcRHixQg7hjOERiSOb44LeP7TH/WzPerqJVcyhyvbumDCXta\n",
            "tlbkozAwLjAsBgNVHREEJTAjgglsb2NhbGhvc3SHBH8AAAGHEAAAAAAAAAAAAAAA\n",
            "AAAAAAEwCgYIKoZIzj0EAwIDSAAwRQIhANJS0E6Zw13VCiY/84JD+QFeHC/HAOOg\n",
            "oZP6tzWTTvu0AiBvSrI6sFzA49mUTviy6+j4L8y/IfxIhGgAHSS8wTCEXw==\n",
            "-----END CERTIFICATE-----\n"
        );
        let der = validate_pinned_roots(pem.as_bytes()).unwrap().remove(0);
        let leaf_pin = encode_sha256_der_pin(&sha256_digest(&der));
        let cert = rustls::pki_types::CertificateDer::from(der);
        tls::verify_lan_leaf_certificate(&cert, &[], &localhost, now, &leaf_pin)
            .expect("matching LAN leaf pin");
        let loopback = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        tls::verify_lan_leaf_certificate(&cert, &[], &loopback, now, &leaf_pin)
            .expect("matching LAN leaf pin for IP SAN");
        assert_eq!(
            tls::verify_lan_leaf_certificate(&cert, &[], &localhost, now, &mismatched),
            Err(TransportError::InvalidTlsRoots)
        );
        let other_host = rustls::pki_types::ServerName::try_from("other.test").unwrap();
        assert_eq!(
            tls::verify_lan_leaf_certificate(&cert, &[], &other_host, now, &leaf_pin),
            Err(TransportError::InvalidTlsRoots)
        );
        let before =
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(0));
        assert_eq!(
            tls::verify_lan_leaf_certificate(&cert, &[], &localhost, before, &leaf_pin),
            Err(TransportError::InvalidTlsRoots)
        );
        let after = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            80_000_000_000,
        ));
        assert_eq!(
            tls::verify_lan_leaf_certificate(&cert, &[], &localhost, after, &leaf_pin),
            Err(TransportError::InvalidTlsRoots)
        );
    }
}
