//! Native WebRTC DataChannel peer-link, WSS relay fallback, standalone grid
//! mesh, and host migration.
//!
//! Wire contracts match SDK 8fe84ef:
//! - [`sdk/browser/peer-link.js`] reliable + latest channels, 64 KiB frames,
//!   64 pending signals
//! - [`sdk/browser/rendezvous.js`] two-seat direct attempt, then WSS relay
//! - [`sdk/browser/grid.js`] standalone 3–8 seat mesh: direct + STUN-only,
//!   drop admission after formation
//! - [`sdk/browser/grid-survival.js`] `vote:<mask>:<report>`
//! - [`sdk/browser/grid-election.js`] deterministic [`elect_grid`]
//!
//! [`RoomPolicy`] gates every route transition. [`RoomPolicy::DirectOnly`]
//! never falls back to a WSS relay and fails closed. [`RoomPolicy::ServerOnly`]
//! stays on the relay or server path. [`RoomPolicy::Auto`] allows
//! direct-then-relay unless a member overrides the room. Two-seat owner
//! migration advances generation and rejects stale events and failed routes.
//!
//! Callers own sockets. Deadlines come from [`room_clock::RoomClock`]; idle
//! sessions report no wakeup. Native links use the proven `webrtc` crate —
//! never a browser process, WebView, or JS runtime. Native WebRTC events
//! notify [`EventWait`]; callers wait on that handle or the nearest known
//! deadline and never poll `pump` / `take_events` on an interval.

use crate::room_clock;
use crate::room_clock::{
    Clock, Deadline, MonoInstant, RoomClock, SystemClock, TimerKind, LIVENESS_TIMEOUT,
    MESH_TIMEOUT, OWNER_LIVENESS,
};
use crate::room_policy::{negotiate_member_policies, PolicyError, RoomPolicy};
use crate::room_transport;
use crate::room_transport::{
    validate_ice_config, validate_seat_count, BoundedQueue, IceConfig, RouteKind, TransportError,
    MAX_SEATS, MIN_SEATS, PEER_LINK_MAX_FRAME, SIGNAL_QUEUE,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// Reliable DataChannel label (`peer-link.js`).
pub const CHANNEL_RELIABLE: &str = "reliable";
/// Latest-value DataChannel label (`peer-link.js`).
pub const CHANNEL_LATEST: &str = "latest";
/// Maximum DataChannel message (`MAX_FRAME_BYTES` in `peer-link.js`).
pub const MAX_FRAME_BYTES: usize = PEER_LINK_MAX_FRAME;
/// Pending ICE candidates (`MAX_PENDING_CANDIDATES`).
pub const MAX_PENDING_CANDIDATES: usize = 64;
/// Pending inbound/outbound signals (`MAX_PENDING_SIGNALS`).
pub const MAX_PENDING_SIGNALS: usize = SIGNAL_QUEUE;
/// SDP character bound (`MAX_SDP_CHARS`).
pub const MAX_SDP_CHARS: usize = 65_536;
/// ICE candidate character bound (`MAX_CANDIDATE_CHARS`).
pub const MAX_CANDIDATE_CHARS: usize = 2048;
/// `sdpMid` character bound.
pub const MAX_SDP_MID_CHARS: usize = 256;
/// ICE ufrag character bound.
pub const MAX_UFRAG_CHARS: usize = 256;
/// Default send buffer (`DEFAULT_BUFFERED_BYTES`).
pub const DEFAULT_BUFFERED_BYTES: usize = 262_144;
/// Two-seat creator fallback (`negotiate` timer in `rendezvous.js`).
pub const DIRECT_FALLBACK_MS: u64 = 6_500;
/// Mesh formation deadline (`MESH_MS` in `peer-room.js`).
pub const MESH_MS: u64 = 9_000;
/// Grid tail / report row cap.
pub const MAX_REPORT_ROWS: usize = 90;
/// Election report character cap (`MAX_REPORT`).
pub const MAX_REPORT_CHARS: usize = 8200;
/// Digest interval in ticks.
pub const DIGEST_INTERVAL: u64 = 30;
/// Maximum simulation tick.
pub const MAX_TICK: u64 = 108_000;
/// JavaScript `Number.MAX_SAFE_INTEGER`.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// Grid-star / duel-peer signal cap.
pub const MAX_GRID_SIGNAL_BYTES: usize = 12_000;

const TIMER_DIRECT_FALLBACK: u32 = 1;
const TIMER_MESH: u32 = 2;
const TIMER_SEAT_LIVE: u32 = 16;
const _: Duration = OWNER_LIVENESS;
const _: u8 = MIN_SEATS;
const _: u8 = MAX_SEATS;

/// Cloneable waiter notified when native WebRTC events are queued, a command
/// completes, or the session shuts down. Idle callers block here or on the
/// nearest known deadline.
#[derive(Clone)]
pub struct EventWait {
    inner: Arc<EventWaitInner>,
}

struct EventWaitInner {
    state: Mutex<EventWaitState>,
    ready: Condvar,
    asynchronous: tokio::sync::Notify,
    parents: Mutex<Vec<Weak<EventWaitInner>>>,
}

struct EventWaitState {
    generation: u64,
    closed: bool,
}

impl Default for EventWait {
    fn default() -> Self {
        Self::new()
    }
}

impl EventWait {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(EventWaitInner {
                state: Mutex::new(EventWaitState {
                    generation: 0,
                    closed: false,
                }),
                ready: Condvar::new(),
                asynchronous: tokio::sync::Notify::new(),
                parents: Mutex::new(Vec::new()),
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, EventWaitState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn lock_parents(&self) -> std::sync::MutexGuard<'_, Vec<Weak<EventWaitInner>>> {
        self.inner
            .parents
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    pub(crate) async fn notified(&self) {
        self.inner.asynchronous.notified().await;
    }

    pub fn generation(&self) -> u64 {
        self.lock_state().generation
    }

    pub fn closed(&self) -> bool {
        self.lock_state().closed
    }

    /// Forward later notifications to `parent` as well as local waiters.
    pub fn attach_parent(&self, parent: &EventWait) {
        if Arc::ptr_eq(&self.inner, &parent.inner) {
            return;
        }
        let mut parents = self.lock_parents();
        if parents.iter().any(|weak| {
            weak.upgrade()
                .is_some_and(|inner| Arc::ptr_eq(&inner, &parent.inner))
        }) {
            return;
        }
        parents.push(Arc::downgrade(&parent.inner));
    }

    pub fn notify(&self) {
        {
            let mut state = self.lock_state();
            state.generation = state.generation.saturating_add(1);
        }
        self.inner.ready.notify_all();
        self.inner.asynchronous.notify_one();
        let parents: Vec<Arc<EventWaitInner>> = self
            .lock_parents()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for parent in parents {
            EventWait { inner: parent }.notify();
        }
    }

    pub fn close(&self) {
        {
            let mut state = self.lock_state();
            state.closed = true;
            state.generation = state.generation.saturating_add(1);
        }
        self.inner.ready.notify_all();
        self.inner.asynchronous.notify_one();
        let parents: Vec<Arc<EventWaitInner>> = self
            .lock_parents()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for parent in parents {
            EventWait { inner: parent }.notify();
        }
    }

    /// Block until generation differs from `seen`, the handle closes, or
    /// `deadline`. `None` waits only for a notification.
    pub fn wait_after(&self, seen: u64, deadline: Option<Instant>) {
        let mut state = self.lock_state();
        while state.generation == seen && !state.closed {
            match deadline {
                None => {
                    state = self
                        .inner
                        .ready
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                Some(at) => {
                    let now = Instant::now();
                    if now >= at {
                        break;
                    }
                    let (next, _) = self
                        .inner
                        .ready
                        .wait_timeout(state, at.saturating_duration_since(now))
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                }
            }
        }
    }

    /// Sample generation, then wait if no notification arrived in between.
    pub fn wait(&self, deadline: Option<Instant>) {
        let seen = self.generation();
        self.wait_after(seen, deadline);
    }
}

/// Mesh / peer-link failure. Validators fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshError {
    Transport(TransportError),
    Closed,
    NotStarted,
    AlreadyStarted,
    Unauthorized,
    WebrtcUnavailable,
    RelayRequired,
    InvalidRelayPolicy,
    InvalidSignal,
    InvalidDescription,
    InvalidCandidate,
    UnexpectedOffer,
    UnexpectedAnswer,
    SignalOverflow,
    CandidateOverflow,
    InvalidChannel,
    OversizedFrame,
    InvalidSeatCount,
    InvalidSeat,
    InvalidIce,
    StandaloneRequired,
    AdmissionClosed,
    InvalidVote,
    InvalidReport,
    InvalidRoster,
    MissingQuorum,
    MissingCoverage,
    NoOverlap,
    DivergentHistory,
    DivergentDigest,
    Clock,
    Policy(PolicyError),
    StaleGeneration,
    StaleRoute,
    SignalingBeforePermission,
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transport(err) => return write!(f, "{err}"),
            Self::Closed => "closed",
            Self::NotStarted => "not started",
            Self::AlreadyStarted => "started",
            Self::Unauthorized => "unauthorized",
            Self::WebrtcUnavailable => "webrtc unavailable",
            Self::RelayRequired => "relay required",
            Self::InvalidRelayPolicy => "invalid relay policy",
            Self::InvalidSignal => "invalid signal",
            Self::InvalidDescription => "invalid description",
            Self::InvalidCandidate => "invalid candidate",
            Self::UnexpectedOffer => "unexpected offer",
            Self::UnexpectedAnswer => "unexpected answer",
            Self::SignalOverflow => "signal overflow",
            Self::CandidateOverflow => "candidate overflow",
            Self::InvalidChannel => "invalid data channel",
            Self::OversizedFrame => "oversized frame",
            Self::InvalidSeatCount => "invalid seat count",
            Self::InvalidSeat => "invalid seat",
            Self::InvalidIce => "invalid ice config",
            Self::StandaloneRequired => "standalone links require a fresh, direct grid",
            Self::AdmissionClosed => "admission closed",
            Self::InvalidVote => "invalid vote",
            Self::InvalidReport => "invalid report",
            Self::InvalidRoster => "invalid roster",
            Self::MissingQuorum => "missing quorum or report coverage",
            Self::MissingCoverage => "missing quorum or report coverage",
            Self::NoOverlap => "no overlapping history",
            Self::DivergentHistory => "divergent history",
            Self::DivergentDigest => "divergent digest",
            Self::Clock => "clock error",
            Self::Policy(err) => return write!(f, "{err}"),
            Self::StaleGeneration => "stale generation",
            Self::StaleRoute => "stale route",
            Self::SignalingBeforePermission => "signaling before permission",
        })
    }
}

impl From<PolicyError> for MeshError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

fn effective_mesh_policy(members: &[RoomPolicy]) -> Result<RoomPolicy, MeshError> {
    negotiate_member_policies(members).map_err(MeshError::from)
}

impl std::error::Error for MeshError {}

impl From<TransportError> for MeshError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

/// DataChannel reliability as observed on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelReliability {
    pub ordered: bool,
    pub max_retransmits: Option<u16>,
    pub max_packet_lifetime: Option<u16>,
}

impl ChannelReliability {
    pub fn reliable() -> Self {
        Self {
            ordered: true,
            max_retransmits: None,
            max_packet_lifetime: None,
        }
    }

    pub fn latest() -> Self {
        Self {
            ordered: false,
            max_retransmits: Some(0),
            max_packet_lifetime: None,
        }
    }

    pub fn latest_lifetime() -> Self {
        Self {
            ordered: false,
            max_retransmits: None,
            max_packet_lifetime: Some(0),
        }
    }
}

fn unset_reliability(value: Option<u16>) -> bool {
    value.is_none()
}

/// `reliableChannel` from `peer-link.js`.
pub fn reliable_channel(channel: ChannelReliability) -> bool {
    channel.ordered
        && unset_reliability(channel.max_retransmits)
        && unset_reliability(channel.max_packet_lifetime)
}

/// `latestChannel` from `peer-link.js`.
pub fn latest_channel(channel: ChannelReliability) -> bool {
    if channel.ordered {
        return false;
    }
    let no_retransmits =
        channel.max_retransmits == Some(0) && unset_reliability(channel.max_packet_lifetime);
    let no_lifetime =
        channel.max_packet_lifetime == Some(0) && unset_reliability(channel.max_retransmits);
    no_retransmits || no_lifetime
}

/// Accept a remote channel only when its reliability matches the label.
pub fn acceptable_channel(channel: ChannelReliability, is_latest: bool) -> bool {
    if is_latest {
        latest_channel(channel)
    } else {
        reliable_channel(channel)
    }
}

/// Accept a payload only when it fits the 64 KiB peer-link cap.
pub fn validate_link_frame(bytes: &[u8]) -> Result<(), MeshError> {
    if bytes.len() > MAX_FRAME_BYTES {
        Err(MeshError::OversizedFrame)
    } else {
        Ok(())
    }
}

fn turn_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("turn:") || lower.starts_with("turns:")
}

fn stun_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    (lower.starts_with("stun:") || lower.starts_with("stuns:")) && value.len() > 5
}

/// Caller ICE contains at least one TURN URL (`hasTurn` in `peer-link.js`).
pub fn has_turn(ice: &IceConfig) -> bool {
    ice.ice_servers
        .iter()
        .any(|server| server.urls.iter().any(|url| turn_url(url)))
}

/// Standalone grid ICE: empty (LAN) or STUN-only, no credentials (`grid.js`).
pub fn stun_only_servers(ice: &IceConfig) -> bool {
    if ice.relay_only {
        return false;
    }
    for server in &ice.ice_servers {
        if server.username.is_some() || server.credential.is_some() {
            return false;
        }
        if server.urls.is_empty() {
            return false;
        }
        if server.urls.iter().any(|url| !stun_url(url)) {
            return false;
        }
    }
    true
}

/// Standalone admission: 3–8 seats, direct, STUN-only, no cursor/recovery.
pub fn validate_standalone_grid(
    count: u8,
    direct: bool,
    ice: &IceConfig,
    cursor: u64,
    recovery: bool,
) -> Result<(), MeshError> {
    if !(3..=8).contains(&count) || !direct || cursor != 0 || recovery || !stun_only_servers(ice) {
        return Err(MeshError::StandaloneRequired);
    }
    Ok(())
}

fn candidate_type(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find(" typ ")?;
    let rest = &line[idx + 5..];
    let end = rest
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// ICE candidate type `relay`.
pub fn is_relay_candidate(line: &str) -> bool {
    candidate_type(line)
        .map(|kind| kind.eq_ignore_ascii_case("relay"))
        .unwrap_or(false)
}

/// Direct mesh candidates: host or server-reflexive. Relay candidates fail.
pub fn is_direct_stun_candidate(line: &str) -> bool {
    match candidate_type(line) {
        Some(kind) if kind.eq_ignore_ascii_case("host") => true,
        Some(kind) if kind.eq_ignore_ascii_case("srflx") => true,
        Some(kind) if kind.eq_ignore_ascii_case("prflx") => true,
        _ => false,
    }
}

/// SDP description exchanged on the signaling path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionDesc {
    pub kind: String,
    pub sdp: String,
}

/// ICE candidate exchanged on the signaling path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceCandidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_m_line_index: Option<u16>,
    pub username_fragment: Option<String>,
}

/// Peer-link signaling payload (`peer-link.js` / rendezvous JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkSignal {
    Description(SessionDesc),
    Candidate(Option<IceCandidate>),
}

fn within_len(value: Option<&str>, max: usize) -> bool {
    value.map(|text| text.len() <= max).unwrap_or(true)
}

/// Candidate length / index bounds from `peer-link.js`.
pub fn candidate_fits(candidate: &IceCandidate) -> bool {
    if candidate.candidate.len() > MAX_CANDIDATE_CHARS {
        return false;
    }
    if !within_len(candidate.sdp_mid.as_deref(), MAX_SDP_MID_CHARS) {
        return false;
    }
    if !within_len(candidate.username_fragment.as_deref(), MAX_UFRAG_CHARS) {
        return false;
    }
    true
}

fn sdp_fits(sdp: &str) -> bool {
    sdp.len() <= MAX_SDP_CHARS
}

/// Encode a rendezvous `rtc:` + JSON signal (`rendezvous.js`).
pub fn encode_rendezvous_rtc(signal: &LinkSignal) -> Result<String, MeshError> {
    let value = match signal {
        LinkSignal::Description(desc) => {
            if (desc.kind != "offer" && desc.kind != "answer") || !sdp_fits(&desc.sdp) {
                return Err(MeshError::InvalidDescription);
            }
            json!({ "description": { "type": desc.kind, "sdp": desc.sdp } })
        }
        LinkSignal::Candidate(None) => json!({ "candidate": Value::Null }),
        LinkSignal::Candidate(Some(candidate)) => {
            if !candidate_fits(candidate) {
                return Err(MeshError::InvalidCandidate);
            }
            json!({
                "candidate": {
                    "candidate": candidate.candidate,
                    "sdpMid": candidate.sdp_mid,
                    "sdpMLineIndex": candidate.sdp_m_line_index,
                    "usernameFragment": candidate.username_fragment,
                }
            })
        }
    };
    Ok(format!("rtc:{value}"))
}

/// Decode a rendezvous `rtc:` + JSON signal.
pub fn decode_rendezvous_rtc(text: &str) -> Result<LinkSignal, MeshError> {
    let body = text.strip_prefix("rtc:").ok_or(MeshError::InvalidSignal)?;
    let value: Value = serde_json::from_str(body).map_err(|_| MeshError::InvalidSignal)?;
    if let Some(desc) = value.get("description") {
        let kind = desc
            .get("type")
            .and_then(Value::as_str)
            .ok_or(MeshError::InvalidDescription)?;
        let sdp = desc
            .get("sdp")
            .and_then(Value::as_str)
            .ok_or(MeshError::InvalidDescription)?;
        if (kind != "offer" && kind != "answer") || !sdp_fits(sdp) {
            return Err(MeshError::InvalidDescription);
        }
        return Ok(LinkSignal::Description(SessionDesc {
            kind: kind.to_string(),
            sdp: sdp.to_string(),
        }));
    }
    if value.get("candidate").is_some() {
        if value["candidate"].is_null() {
            return Ok(LinkSignal::Candidate(None));
        }
        let obj = value["candidate"]
            .as_object()
            .ok_or(MeshError::InvalidCandidate)?;
        let line = obj
            .get("candidate")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let candidate = IceCandidate {
            candidate: line,
            sdp_mid: obj
                .get("sdpMid")
                .and_then(Value::as_str)
                .map(str::to_string),
            sdp_m_line_index: obj
                .get("sdpMLineIndex")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok()),
            username_fragment: obj
                .get("usernameFragment")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        if !candidate.candidate.is_empty() && !candidate_fits(&candidate) {
            return Err(MeshError::InvalidCandidate);
        }
        return Ok(LinkSignal::Candidate(Some(candidate)));
    }
    Err(MeshError::InvalidSignal)
}

fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn decode_uri_component(value: &str) -> Result<String, MeshError> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MeshError::InvalidSignal);
            }
            let hex =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| MeshError::InvalidSignal)?;
            let n = u8::from_str_radix(hex, 16).map_err(|_| MeshError::InvalidSignal)?;
            out.push(n);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MeshError::InvalidSignal)
}

/// Encode a grid/duel `rtc:offer|answer|ice:` signal (`duel-peer.js`).
pub fn encode_grid_rtc(signal: &LinkSignal) -> Result<String, MeshError> {
    let text = match signal {
        LinkSignal::Description(desc) => {
            if desc.kind != "offer" && desc.kind != "answer" {
                return Err(MeshError::InvalidDescription);
            }
            if desc.sdp.is_empty() || !sdp_fits(&desc.sdp) {
                return Err(MeshError::InvalidDescription);
            }
            format!("rtc:{}:{}", desc.kind, desc.sdp)
        }
        LinkSignal::Candidate(None) => "rtc:ice:".to_string(),
        LinkSignal::Candidate(Some(candidate)) => {
            if candidate.candidate.is_empty() || !candidate_fits(candidate) {
                return Err(MeshError::InvalidCandidate);
            }
            let mut parts = vec![format!(
                "candidate={}",
                encode_uri_component(&candidate.candidate)
            )];
            if let Some(mid) = &candidate.sdp_mid {
                parts.push(format!("sdpMid={}", encode_uri_component(mid)));
            }
            if let Some(index) = candidate.sdp_m_line_index {
                parts.push(format!("sdpMLineIndex={index}"));
            }
            if let Some(ufrag) = &candidate.username_fragment {
                parts.push(format!("usernameFragment={}", encode_uri_component(ufrag)));
            }
            format!("rtc:ice:{}", parts.join("&"))
        }
    };
    if text.len() > MAX_GRID_SIGNAL_BYTES {
        return Err(MeshError::InvalidSignal);
    }
    Ok(text)
}

/// Decode a grid/duel RTC signal.
pub fn decode_grid_rtc(text: &str) -> Result<LinkSignal, MeshError> {
    if text.is_empty() || text.len() > MAX_GRID_SIGNAL_BYTES {
        return Err(MeshError::InvalidSignal);
    }
    let trimmed = text.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Err(MeshError::InvalidSignal);
    }
    if let Some(sdp) = text.strip_prefix("rtc:offer:") {
        if sdp.is_empty() || !sdp_fits(sdp) {
            return Err(MeshError::InvalidDescription);
        }
        return Ok(LinkSignal::Description(SessionDesc {
            kind: "offer".into(),
            sdp: sdp.to_string(),
        }));
    }
    if let Some(sdp) = text.strip_prefix("rtc:answer:") {
        if sdp.is_empty() || !sdp_fits(sdp) {
            return Err(MeshError::InvalidDescription);
        }
        return Ok(LinkSignal::Description(SessionDesc {
            kind: "answer".into(),
            sdp: sdp.to_string(),
        }));
    }
    if let Some(body) = text.strip_prefix("rtc:ice:") {
        if body.is_empty() {
            return Ok(LinkSignal::Candidate(None));
        }
        let mut candidate = IceCandidate {
            candidate: String::new(),
            sdp_mid: None,
            sdp_m_line_index: None,
            username_fragment: None,
        };
        let mut seen_candidate = false;
        for part in body.split('&') {
            let eq = part.find('=').ok_or(MeshError::InvalidSignal)?;
            if eq == 0 {
                return Err(MeshError::InvalidSignal);
            }
            let key = &part[..eq];
            let value = decode_uri_component(&part[eq + 1..])?;
            match key {
                "candidate" if !seen_candidate => {
                    candidate.candidate = value;
                    seen_candidate = true;
                }
                "sdpMid" if candidate.sdp_mid.is_none() => candidate.sdp_mid = Some(value),
                "sdpMLineIndex" if candidate.sdp_m_line_index.is_none() => {
                    if !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(MeshError::InvalidSignal);
                    }
                    let index: u16 = value.parse().map_err(|_| MeshError::InvalidSignal)?;
                    candidate.sdp_m_line_index = Some(index);
                }
                "usernameFragment" if candidate.username_fragment.is_none() => {
                    candidate.username_fragment = Some(value);
                }
                _ => return Err(MeshError::InvalidSignal),
            }
        }
        if !seen_candidate || candidate.candidate.is_empty() || !candidate_fits(&candidate) {
            return Err(MeshError::InvalidCandidate);
        }
        return Ok(LinkSignal::Candidate(Some(candidate)));
    }
    Err(MeshError::InvalidSignal)
}

/// Application event from a peer-link or mesh session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshEvent {
    Signal(String),
    Open,
    Frame {
        bytes: Vec<u8>,
        latest: bool,
    },
    EdgeFrame {
        seat: u8,
        bytes: Vec<u8>,
        latest: bool,
    },
    Drain {
        latest: bool,
    },
    Route(RouteKind),
    Linked {
        seat: u8,
    },
    Dropped {
        seat: u8,
    },
    Host {
        seat: u8,
        generation: u64,
        tick: u64,
    },
    AdmissionDropped,
    Closed,
    Failed(MeshError),
}

/// Outbound command for a caller-owned WSS relay or DataChannel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshCommand {
    SendRelay(Vec<u8>),
    SendSignal { seat: u8, text: String },
    CloseAdmission,
    CloseLink,
}

/// How a peer-link obtains its RTC stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkDriver {
    /// Proven native `webrtc` crate. Fails closed when the feature is off.
    Native,
    /// In-process driver for deterministic tests. Never opens a browser.
    Scripted { succeed: bool },
}

/// Local WebRTC role. The lower seat index offers on each mesh edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

impl Role {
    pub fn initiator(self) -> bool {
        matches!(self, Self::Initiator)
    }
}

/// Reliable-channel sequence stamp for native reassembly checks.
/// Peer-link DataChannel payloads stay opaque on the wire for JS interoperability.
#[derive(Clone, Debug)]
pub struct PacketSeq {
    next_out: u64,
    next_in: u64,
}

impl PacketSeq {
    pub fn new() -> Self {
        Self {
            next_out: 1,
            next_in: 1,
        }
    }

    pub fn next_out(&self) -> u64 {
        self.next_out
    }

    pub fn next_in(&self) -> u64 {
        self.next_in
    }

    pub fn stamp(&mut self, payload: &[u8]) -> Result<Vec<u8>, MeshError> {
        if payload.len() + 8 > MAX_FRAME_BYTES {
            return Err(MeshError::OversizedFrame);
        }
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&self.next_out.to_be_bytes());
        out.extend_from_slice(payload);
        self.next_out = self.next_out.saturating_add(1);
        Ok(out)
    }

    pub fn accept<'a>(&mut self, frame: &'a [u8]) -> Result<&'a [u8], MeshError> {
        if frame.len() < 8 {
            return Err(MeshError::InvalidSignal);
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame[..8]);
        let seq = u64::from_be_bytes(seq_bytes);
        if seq != self.next_in {
            return Err(MeshError::InvalidSignal);
        }
        self.next_in = self.next_in.saturating_add(1);
        Ok(&frame[8..])
    }
}

impl Default for PacketSeq {
    fn default() -> Self {
        Self::new()
    }
}

/// Event-driven DataChannel peer-link matching `createPeerLink`.
pub struct PeerLink {
    initiator: bool,
    ice: IceConfig,
    relay_only: bool,
    policy: RoomPolicy,
    generation: u64,
    signaling_allowed: bool,
    driver: LinkDriver,
    started: bool,
    closed: bool,
    opened: bool,
    authorized: bool,
    remote_ready: bool,
    pending_signals: usize,
    pending_emits: usize,
    reliable: Option<ChannelReliability>,
    latest: Option<ChannelReliability>,
    reliable_open: bool,
    latest_open: bool,
    reliable_buffered: usize,
    latest_buffered: usize,
    buffer_limit: usize,
    pending_candidates: Vec<Option<IceCandidate>>,
    inbound: BoundedQueue<LinkSignal>,
    outbound_signals: VecDeque<String>,
    events: Vec<MeshEvent>,
    local_sdp: Option<SessionDesc>,
    grid_codec: bool,
    reliable_seq: PacketSeq,
    event_wait: EventWait,
    #[cfg(feature = "native-rooms")]
    native: Option<native_webrtc::NativeSession>,
}

impl PeerLink {
    pub fn new(initiator: bool, ice: IceConfig, relay_only: bool, driver: LinkDriver) -> Self {
        Self {
            initiator,
            ice,
            relay_only,
            policy: RoomPolicy::Auto,
            generation: 1,
            signaling_allowed: true,
            driver,
            started: false,
            closed: false,
            opened: false,
            authorized: true,
            remote_ready: false,
            pending_signals: 0,
            pending_emits: 0,
            reliable: None,
            latest: None,
            reliable_open: false,
            latest_open: false,
            reliable_buffered: 0,
            latest_buffered: 0,
            buffer_limit: DEFAULT_BUFFERED_BYTES,
            pending_candidates: Vec::new(),
            inbound: BoundedQueue::signals(),
            outbound_signals: VecDeque::new(),
            events: Vec::new(),
            local_sdp: None,
            grid_codec: false,
            reliable_seq: PacketSeq::new(),
            event_wait: EventWait::new(),
            #[cfg(feature = "native-rooms")]
            native: None,
        }
    }

    pub fn policy(&self) -> RoomPolicy {
        self.policy
    }

    /// Apply a validated room policy. Existing constructors stay Auto-compatible.
    pub fn set_policy(&mut self, policy: RoomPolicy) {
        self.policy = policy;
        if policy == RoomPolicy::ServerOnly {
            self.relay_only = true;
        }
        if policy == RoomPolicy::DirectOnly {
            self.relay_only = false;
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Advance or reject a host-generation stamp. Older stamps fail closed.
    pub fn set_generation(&mut self, generation: u64) -> Result<(), MeshError> {
        if generation == 0 {
            return Err(MeshError::StaleGeneration);
        }
        if generation < self.generation {
            return Err(MeshError::StaleGeneration);
        }
        self.generation = generation;
        Ok(())
    }

    /// Gate SDP/ICE until the caller grants signaling permission.
    pub fn set_signaling_allowed(&mut self, allowed: bool) {
        self.signaling_allowed = allowed;
    }

    pub fn signaling_allowed(&self) -> bool {
        self.signaling_allowed
    }

    fn ice_relay_only(&self) -> bool {
        self.relay_only || self.policy == RoomPolicy::ServerOnly
    }

    fn reject_direct_ice(&self) -> bool {
        self.ice_relay_only()
    }

    fn reject_relay_ice(&self) -> bool {
        self.policy == RoomPolicy::DirectOnly
    }

    pub fn role(&self) -> Role {
        if self.initiator {
            Role::Initiator
        } else {
            Role::Responder
        }
    }

    pub fn set_authorized(&mut self, authorized: bool) {
        self.authorized = authorized;
        if !authorized && self.started {
            self.finish();
        }
    }

    pub fn set_buffer_limit(&mut self, limit: usize) {
        if limit > 0 {
            self.buffer_limit = limit;
        }
    }

    pub fn opened(&self) -> bool {
        self.opened
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    pub fn reliable_spec(&self) -> Option<ChannelReliability> {
        self.reliable
    }

    pub fn latest_spec(&self) -> Option<ChannelReliability> {
        self.latest
    }

    pub fn signal_queue_len(&self) -> usize {
        self.inbound.len()
    }

    pub fn drain_signals(&mut self) -> Vec<String> {
        let _ = self.pump();
        self.outbound_signals.drain(..).collect()
    }

    pub fn drain_events(&mut self) -> Vec<MeshEvent> {
        let _ = self.pump();
        std::mem::take(&mut self.events)
    }

    /// Wait handle notified when native ICE, channel, or frame events queue.
    pub fn event_wait(&self) -> EventWait {
        self.event_wait.clone()
    }

    /// Forward this link's native notifications to `parent`.
    pub fn attach_wait(&self, parent: &EventWait) {
        self.event_wait.attach_parent(parent);
    }

    /// True when a drain/`pump` would observe queued work.
    pub fn events_pending(&self) -> bool {
        if !self.events.is_empty() || !self.outbound_signals.is_empty() {
            return true;
        }
        #[cfg(feature = "native-rooms")]
        {
            if self
                .native
                .as_ref()
                .is_some_and(|native| native.has_events())
            {
                return true;
            }
        }
        false
    }

    /// Native ICE gathering is event-driven; idle links report no deadline.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        None
    }

    /// Remaining wait until the next deadline. `None` is idle: wait only for
    /// native or local link events.
    pub fn wait_duration(&self) -> Option<Duration> {
        None
    }

    /// Block until native or local events queue, the link closes, or `deadline`.
    pub fn wait_for_events(&self, deadline: Option<Instant>) {
        let seen = self.event_wait.generation();
        if self.events_pending() || self.closed || self.event_wait.closed() {
            return;
        }
        self.event_wait.wait_after(seen, deadline);
    }

    fn note_work(&self) {
        if !self.closed {
            self.event_wait.notify();
        }
    }

    /// Drain native ICE, channel, and frame events into this link. Call after
    /// [`Self::wait_for_events`] or a parent wakeup — never on a poll interval.
    pub fn pump(&mut self) -> Result<(), MeshError> {
        #[cfg(feature = "native-rooms")]
        {
            let events = match self.native.as_ref() {
                Some(native) => native.take_events(),
                None => Vec::new(),
            };
            for event in events {
                self.apply_native(event)?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "native-rooms")]
    fn apply_native(&mut self, event: native_webrtc::NativeEvent) -> Result<(), MeshError> {
        match event {
            native_webrtc::NativeEvent::Signal(signal) => {
                if self.closed {
                    return Ok(());
                }
                if let LinkSignal::Candidate(Some(candidate)) = &signal {
                    if self.reject_direct_ice() && !is_relay_candidate(&candidate.candidate) {
                        return Ok(());
                    }
                    if self.reject_relay_ice() && is_relay_candidate(&candidate.candidate) {
                        return Ok(());
                    }
                }
                self.emit(signal, self.grid_codec)
            }
            native_webrtc::NativeEvent::ChannelOpen { label, spec } => {
                self.on_channel_open(&label, spec)
            }
            native_webrtc::NativeEvent::Frame { bytes, latest } => self.on_frame(&bytes, latest),
            native_webrtc::NativeEvent::Failed | native_webrtc::NativeEvent::Closed => {
                if !self.closed {
                    self.finish();
                }
                Ok(())
            }
        }
    }

    fn allowed(&self) -> bool {
        self.authorized && !self.closed
    }

    fn guard(&mut self) -> bool {
        if self.closed {
            return false;
        }
        if !self.allowed() {
            self.finish();
            return false;
        }
        true
    }

    fn finish(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.opened = false;
        self.pending_candidates.clear();
        self.inbound.clear();
        self.reliable = None;
        self.latest = None;
        #[cfg(feature = "native-rooms")]
        {
            if let Some(native) = self.native.take() {
                native.close();
            }
        }
        self.events.push(MeshEvent::Closed);
        self.event_wait.close();
    }

    fn maybe_open(&mut self) {
        if self.closed || self.opened {
            return;
        }
        if !self.guard() {
            return;
        }
        if self.reliable_open && self.latest_open {
            self.opened = true;
            self.events.push(MeshEvent::Open);
            self.note_work();
        }
    }

    fn emit(&mut self, signal: LinkSignal, grid_codec: bool) -> Result<(), MeshError> {
        if self.pending_emits >= MAX_PENDING_SIGNALS {
            self.finish();
            return Err(MeshError::SignalOverflow);
        }
        self.pending_emits += 1;
        let result = (|| {
            if self.closed {
                return Ok(());
            }
            if !self.allowed() {
                self.finish();
                return Err(MeshError::Unauthorized);
            }
            let text = if grid_codec {
                encode_grid_rtc(&signal)?
            } else {
                encode_rendezvous_rtc(&signal)?
            };
            self.outbound_signals.push_back(text.clone());
            self.events.push(MeshEvent::Signal(text));
            self.note_work();
            Ok(())
        })();
        self.pending_emits = self.pending_emits.saturating_sub(1);
        result
    }

    fn bind_channel(&mut self, label: &str, spec: ChannelReliability) -> Result<(), MeshError> {
        if !self.guard() {
            return Err(MeshError::Unauthorized);
        }
        let is_latest = label == CHANNEL_LATEST;
        if label != CHANNEL_RELIABLE && label != CHANNEL_LATEST {
            return Ok(());
        }
        if !acceptable_channel(spec, is_latest) {
            self.finish();
            return Err(MeshError::InvalidChannel);
        }
        if is_latest {
            if self.latest.is_some() {
                return Ok(());
            }
            self.latest = Some(spec);
        } else if self.reliable.is_some() {
            return Ok(());
        } else {
            self.reliable = Some(spec);
        }
        Ok(())
    }

    fn accept_candidate(&self, candidate: &Option<IceCandidate>) -> bool {
        let Some(candidate) = candidate else {
            return true;
        };
        if !candidate_fits(candidate) {
            return false;
        }
        if candidate.candidate.is_empty() {
            return true;
        }
        if self.reject_relay_ice() && is_relay_candidate(&candidate.candidate) {
            return false;
        }
        if !self.reject_direct_ice() {
            return true;
        }
        is_relay_candidate(&candidate.candidate)
    }

    fn add_candidate(&mut self, candidate: Option<IceCandidate>) -> Result<(), MeshError> {
        if self.closed {
            return Ok(());
        }
        if !self.guard() {
            return Err(MeshError::Unauthorized);
        }
        if let Some(item) = &candidate {
            if !candidate_fits(item) {
                return Err(MeshError::InvalidCandidate);
            }
        }
        if !self.accept_candidate(&candidate) {
            return Ok(());
        }
        if !self.remote_ready {
            if self.pending_candidates.len() >= MAX_PENDING_CANDIDATES {
                self.finish();
                return Err(MeshError::CandidateOverflow);
            }
            self.pending_candidates.push(candidate);
            return Ok(());
        }
        #[cfg(feature = "native-rooms")]
        if let Some(native) = self.native.as_ref() {
            native.add_candidate(candidate.as_ref())?;
        }
        Ok(())
    }

    fn apply_remote(&mut self, desc: SessionDesc) -> Result<(), MeshError> {
        if (desc.kind != "offer" && desc.kind != "answer") || !sdp_fits(&desc.sdp) {
            return Err(MeshError::InvalidDescription);
        }
        #[cfg(feature = "native-rooms")]
        if let Some(native) = self.native.as_ref() {
            native.set_remote(&desc)?;
        }
        self.remote_ready = true;
        let queued = std::mem::take(&mut self.pending_candidates);
        for candidate in queued {
            self.add_candidate(candidate)?;
        }
        Ok(())
    }

    /// Start the link. Initiator creates reliable + latest channels and an offer.
    pub fn start(&mut self, grid_codec: bool) -> Result<(), MeshError> {
        if self.closed {
            return Err(MeshError::Closed);
        }
        if self.started {
            return Err(MeshError::AlreadyStarted);
        }
        if !self.allowed() {
            return Err(MeshError::Unauthorized);
        }
        if !self.signaling_allowed {
            return Err(MeshError::SignalingBeforePermission);
        }
        if self.policy == RoomPolicy::DirectOnly && self.relay_only {
            return Err(MeshError::InvalidRelayPolicy);
        }
        if !self.policy.allows_direct() && !self.ice_relay_only() {
            return Err(MeshError::InvalidRelayPolicy);
        }
        if self.ice_relay_only() && !has_turn(&self.ice) {
            return Err(MeshError::RelayRequired);
        }
        match self.driver {
            LinkDriver::Native => {
                native_webrtc_available()?;
            }
            LinkDriver::Scripted { succeed } => {
                if !succeed {
                    self.started = true;
                    self.finish();
                    return Err(MeshError::WebrtcUnavailable);
                }
            }
        }
        self.started = true;
        self.grid_codec = grid_codec;
        let mut offer_sdp = local_sdp("offer", self.ice_relay_only());
        if let LinkDriver::Native = self.driver {
            offer_sdp = native_start_link(self, grid_codec)?;
        }
        if self.initiator {
            self.bind_channel(CHANNEL_RELIABLE, ChannelReliability::reliable())?;
            self.bind_channel(CHANNEL_LATEST, ChannelReliability::latest())?;
            let offer = SessionDesc {
                kind: "offer".into(),
                sdp: if offer_sdp.is_empty() {
                    local_sdp("offer", self.ice_relay_only())
                } else {
                    offer_sdp
                },
            };
            self.local_sdp = Some(offer.clone());
            self.emit(LinkSignal::Description(offer), grid_codec)?;
        }
        Ok(())
    }

    /// Queue an inbound signal for `generation`. Stale generations fail closed.
    pub fn receive_text_at(
        &mut self,
        text: &str,
        grid_codec: bool,
        generation: u64,
    ) -> Result<(), MeshError> {
        if generation != 0 && generation != self.generation {
            return Err(MeshError::StaleGeneration);
        }
        self.receive_text(text, grid_codec)
    }

    /// Queue an inbound signal. Overflow at 64 fails closed.
    pub fn receive_text(&mut self, text: &str, grid_codec: bool) -> Result<(), MeshError> {
        if self.closed {
            return Err(MeshError::Closed);
        }
        if !self.started {
            return Err(MeshError::NotStarted);
        }
        if !self.signaling_allowed {
            return Err(MeshError::SignalingBeforePermission);
        }
        if self.pending_signals >= MAX_PENDING_SIGNALS {
            self.finish();
            return Err(MeshError::SignalOverflow);
        }
        self.pending_signals += 1;
        let parsed = if grid_codec {
            decode_grid_rtc(text)
        } else {
            decode_rendezvous_rtc(text)
        };
        let result = parsed.and_then(|signal| self.handle_signal(signal, grid_codec));
        self.pending_signals = self.pending_signals.saturating_sub(1);
        let _ = self.pump();
        result
    }

    fn handle_signal(&mut self, signal: LinkSignal, grid_codec: bool) -> Result<(), MeshError> {
        if !self.allowed() {
            self.finish();
            return Err(MeshError::Unauthorized);
        }
        match signal {
            LinkSignal::Description(desc) => {
                if desc.kind == "offer" {
                    if self.initiator || self.remote_ready {
                        return Err(MeshError::UnexpectedOffer);
                    }
                    self.apply_remote(desc)?;
                    if !self.guard() {
                        return Err(MeshError::Unauthorized);
                    }
                    let mut answer = SessionDesc {
                        kind: "answer".into(),
                        sdp: local_sdp("answer", self.ice_relay_only()),
                    };
                    self.bind_channel(CHANNEL_RELIABLE, ChannelReliability::reliable())?;
                    self.bind_channel(CHANNEL_LATEST, ChannelReliability::latest())?;
                    #[cfg(feature = "native-rooms")]
                    if let Some(native) = self.native.as_ref() {
                        answer.sdp = native.answer()?;
                    }
                    self.local_sdp = Some(answer.clone());
                    self.emit(LinkSignal::Description(answer), grid_codec)?;
                    Ok(())
                } else {
                    if !self.initiator || self.remote_ready {
                        return Err(MeshError::UnexpectedAnswer);
                    }
                    self.apply_remote(desc)
                }
            }
            LinkSignal::Candidate(candidate) => self.add_candidate(candidate),
        }
    }

    /// Mark a local or remote channel open after reliability checks.
    pub fn on_channel_open(
        &mut self,
        label: &str,
        spec: ChannelReliability,
    ) -> Result<(), MeshError> {
        self.bind_channel(label, spec)?;
        if label == CHANNEL_RELIABLE {
            self.reliable_open = true;
        } else if label == CHANNEL_LATEST {
            self.latest_open = true;
        }
        self.maybe_open();
        Ok(())
    }

    /// Deliver an inbound DataChannel frame. Oversized frames close the link.
    pub fn on_frame(&mut self, bytes: &[u8], latest: bool) -> Result<(), MeshError> {
        if self.closed {
            return Ok(());
        }
        if !self.allowed() {
            self.finish();
            return Err(MeshError::Unauthorized);
        }
        if bytes.len() > MAX_FRAME_BYTES {
            self.finish();
            return Err(MeshError::OversizedFrame);
        }
        self.events.push(MeshEvent::Frame {
            bytes: bytes.to_vec(),
            latest,
        });
        self.note_work();
        Ok(())
    }

    /// Send a frame only when `generation` matches this link.
    pub fn send_at(&mut self, bytes: &[u8], latest: bool, generation: u64) -> bool {
        if generation != 0 && generation != self.generation {
            return false;
        }
        self.send(bytes, latest)
    }

    /// Send a frame on reliable (`latest=false`) or latest (`latest=true`).
    pub fn send(&mut self, bytes: &[u8], latest: bool) -> bool {
        let _ = self.pump();
        if self.closed || !self.opened {
            return false;
        }
        if !self.allowed() {
            self.finish();
            return false;
        }
        if bytes.len() > MAX_FRAME_BYTES {
            return false;
        }
        #[cfg(feature = "native-rooms")]
        if let Some(native) = &self.native {
            return match native.send(bytes, latest, self.buffer_limit) {
                Ok(()) => {
                    if !latest {
                        self.reliable_seq.next_out = self.reliable_seq.next_out.saturating_add(1);
                    }
                    true
                }
                Err(MeshError::Transport(TransportError::QueueFull)) => false,
                Err(_) => {
                    self.finish();
                    false
                }
            };
        }
        let buffered = if latest {
            self.latest_buffered
        } else {
            self.reliable_buffered
        };
        if buffered + bytes.len() > self.buffer_limit {
            return false;
        }
        if latest {
            self.latest_buffered += bytes.len();
        } else {
            self.reliable_buffered += bytes.len();
            self.reliable_seq.next_out = self.reliable_seq.next_out.saturating_add(1);
        }
        true
    }

    pub fn reliable_seq(&self) -> u64 {
        self.reliable_seq.next_out()
    }

    pub fn drain_buffer(&mut self, latest: bool) {
        if latest {
            self.latest_buffered = 0;
        } else {
            self.reliable_buffered = 0;
        }
        if self.opened {
            self.events.push(MeshEvent::Drain { latest });
            self.note_work();
        }
    }

    pub fn close(&mut self) {
        self.finish();
    }

    pub fn fail(&mut self) {
        self.finish();
    }
}

fn local_sdp(kind: &str, relay_only: bool) -> String {
    if relay_only {
        format!(
            "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nc=IN IP4 0.0.0.0\r\na=candidate:3 1 UDP 1 198.51.100.9 9 typ relay raddr 0.0.0.0 rport 0\r\na={kind}"
        )
    } else {
        format!("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na={kind}")
    }
}

fn native_webrtc_available() -> Result<(), MeshError> {
    #[cfg(feature = "native-rooms")]
    {
        Ok(())
    }
    #[cfg(not(feature = "native-rooms"))]
    {
        Err(MeshError::WebrtcUnavailable)
    }
}

fn native_start_link(link: &mut PeerLink, _grid_codec: bool) -> Result<String, MeshError> {
    #[cfg(feature = "native-rooms")]
    {
        let session = native_webrtc::NativeSession::start(
            link.initiator,
            &link.ice,
            link.ice_relay_only(),
            Some(&link.event_wait),
        )?;
        session.attach_wait(&link.event_wait);
        let sdp = session.local_sdp();
        link.native = Some(session);
        Ok(sdp)
    }
    #[cfg(not(feature = "native-rooms"))]
    {
        let _ = link;
        Err(MeshError::WebrtcUnavailable)
    }
}

/// Two-seat session: policy-gated direct attempt, optional WSS relay, owner migration.
pub struct TwoSeatLink<C: Clock> {
    creator: bool,
    clock: RoomClock<C>,
    link: PeerLink,
    event_wait: EventWait,
    phase: TwoSeatPhase,
    fallback: Option<room_clock::TimerId>,
    local_ready: bool,
    remote_ready: bool,
    admission_open: bool,
    events: Vec<MeshEvent>,
    commands: Vec<MeshCommand>,
    policy: RoomPolicy,
    members: [RoomPolicy; 2],
    owner: u8,
    generation: u64,
    tick: u64,
    route_generation: u64,
    failed_routes: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoSeatPhase {
    Idle,
    Negotiating,
    Direct,
    Relay,
    Closed,
}

impl TwoSeatLink<SystemClock> {
    pub fn system(creator: bool, ice: IceConfig, driver: LinkDriver) -> Self {
        Self::new(creator, ice, driver, SystemClock::new())
    }
}

impl<C: Clock> TwoSeatLink<C> {
    pub fn new(creator: bool, ice: IceConfig, driver: LinkDriver, clock: C) -> Self {
        let link = PeerLink::new(creator, ice, false, driver);
        let event_wait = EventWait::new();
        link.attach_wait(&event_wait);
        Self {
            creator,
            clock: RoomClock::new(clock),
            link,
            event_wait,
            phase: TwoSeatPhase::Idle,
            fallback: None,
            local_ready: false,
            remote_ready: false,
            admission_open: true,
            events: Vec::new(),
            commands: Vec::new(),
            policy: RoomPolicy::Auto,
            members: [RoomPolicy::Auto, RoomPolicy::Auto],
            owner: 0,
            generation: 0,
            tick: 0,
            route_generation: 0,
            failed_routes: 0,
        }
    }

    pub fn policy(&self) -> RoomPolicy {
        self.effective_policy().unwrap_or(self.policy)
    }

    pub fn set_policy(&mut self, policy: RoomPolicy) {
        self.policy = policy;
        let seat = if self.creator { 0 } else { 1 };
        self.members[seat as usize] = policy;
        self.link.set_policy(self.effective_policy().unwrap_or(policy));
    }

    pub fn set_member_policy(&mut self, seat: u8, policy: RoomPolicy) -> Result<(), MeshError> {
        if seat > 1 {
            return Err(MeshError::InvalidSeat);
        }
        self.members[seat as usize] = policy;
        let effective = self.effective_policy()?;
        self.link.set_policy(effective);
        Ok(())
    }

    fn effective_policy(&self) -> Result<RoomPolicy, MeshError> {
        effective_mesh_policy(&self.members)
    }

    pub fn owner(&self) -> u8 {
        self.owner
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn route_generation(&self) -> u64 {
        self.route_generation
    }

    pub fn phase(&self) -> TwoSeatPhase {
        self.phase
    }

    pub fn route(&self) -> Option<RouteKind> {
        match self.phase {
            TwoSeatPhase::Direct => Some(RouteKind::Direct),
            TwoSeatPhase::Relay => Some(RouteKind::Relay),
            _ => None,
        }
    }

    pub fn admission_open(&self) -> bool {
        self.admission_open
    }

    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.phase == TwoSeatPhase::Closed {
            None
        } else {
            self.clock.next_wakeup()
        }
    }

    /// Remaining wait until the next deadline. `None` is idle: wait only for
    /// native or signaling events.
    pub fn wait_duration(&self) -> Option<Duration> {
        let due = self.next_wakeup()?;
        let now = self.clock.now();
        Some(if due <= now {
            Duration::ZERO
        } else {
            now.duration_until(due)
        })
    }

    pub fn event_wait(&self) -> EventWait {
        self.event_wait.clone()
    }

    fn note_work(&self) {
        if self.phase != TwoSeatPhase::Closed {
            self.event_wait.notify();
        }
    }

    pub fn events_pending(&self) -> bool {
        !self.events.is_empty() || !self.commands.is_empty() || self.link.events_pending()
    }

    /// Block until a native event, local queue work, close, or nearest deadline.
    pub fn wait_for_events(&self) {
        if self.events_pending() || self.phase == TwoSeatPhase::Closed {
            return;
        }
        if matches!(self.wait_duration(), Some(Duration::ZERO)) {
            return;
        }
        let seen = self.event_wait.generation();
        if self.events_pending() {
            return;
        }
        let deadline = self.wait_duration().map(|wait| Instant::now() + wait);
        self.event_wait.wait_after(seen, deadline);
    }

    pub fn drain_events(&mut self) -> Vec<MeshEvent> {
        let _ = self.pump();
        let mut out = std::mem::take(&mut self.events);
        out.extend(self.link.drain_events());
        out
    }

    pub fn drain_commands(&mut self) -> Vec<MeshCommand> {
        let _ = self.pump();
        std::mem::take(&mut self.commands)
    }

    fn pump(&mut self) -> Result<(), MeshError> {
        self.link.pump()?;
        for text in self.link.drain_signals() {
            self.commands
                .push(MeshCommand::SendSignal { seat: 1, text });
        }
        if self.phase == TwoSeatPhase::Negotiating && self.link.opened() && !self.local_ready {
            self.on_channels_open()?;
        }
        if self.phase == TwoSeatPhase::Negotiating && self.link.closed() {
            self.on_rtc_failed()?;
        }
        self.note_work();
        Ok(())
    }

    /// Send a direct DataChannel frame after the two-seat route commits.
    pub fn send(&mut self, bytes: &[u8], latest: bool) -> bool {
        self.send_at(bytes, latest, self.generation)
    }

    pub fn send_at(&mut self, bytes: &[u8], latest: bool, generation: u64) -> bool {
        let _ = self.pump();
        if generation != 0 && generation != self.generation {
            return false;
        }
        if self.failed_routes & 1 != 0 {
            return false;
        }
        self.phase == TwoSeatPhase::Direct && self.link.send(bytes, latest)
    }

    /// Begin the policy-selected route. Creator arms the 6.5 s deadline on Auto.
    pub fn start(&mut self) -> Result<(), MeshError> {
        if self.phase != TwoSeatPhase::Idle {
            return Err(MeshError::AlreadyStarted);
        }
        let effective = self.effective_policy()?;
        self.generation = 1;
        self.route_generation = 1;
        self.owner = 0;
        self.link.set_policy(effective);
        self.link.set_generation(self.generation)?;
        if effective == RoomPolicy::ServerOnly {
            return self.commit_server_path();
        }
        self.phase = TwoSeatPhase::Negotiating;
        match self.link.start(false) {
            Ok(()) => {
                for text in self.link.drain_signals() {
                    self.commands
                        .push(MeshCommand::SendSignal { seat: 1, text });
                }
                if self.creator {
                    let id = self
                        .clock
                        .arm(
                            TimerKind::Custom(TIMER_DIRECT_FALLBACK),
                            Duration::from_millis(DIRECT_FALLBACK_MS),
                        )
                        .map_err(|_| MeshError::Clock)?;
                    self.fallback = Some(id);
                }
                self.note_work();
                Ok(())
            }
            Err(_) => self.fallback_relay(),
        }
    }

    pub fn receive_signal(&mut self, text: &str) -> Result<(), MeshError> {
        self.receive_signal_at(text, self.generation)
    }

    pub fn receive_signal_at(&mut self, text: &str, generation: u64) -> Result<(), MeshError> {
        if self.phase == TwoSeatPhase::Closed {
            return Err(MeshError::Closed);
        }
        if generation != 0 && self.generation != 0 && generation != self.generation {
            return Err(MeshError::StaleGeneration);
        }
        if let Some((seat, host_generation, tick)) = parse_host_signal(text) {
            return self.accept_host_event(seat, host_generation, tick);
        }
        if self.phase != TwoSeatPhase::Negotiating {
            return Ok(());
        }
        if text == "ready" {
            if self.creator {
                self.remote_ready = true;
                if self.local_ready {
                    self.commit_direct()?;
                }
            }
            return Ok(());
        }
        if self.creator && text == "fallback" {
            return self.fallback_relay();
        }
        if !self.creator && (text == "relay" || (text == "direct" && self.local_ready)) {
            if text == "direct" {
                return self.commit_direct();
            }
            return self.fallback_relay();
        }
        if let Err(err) = self.link.receive_text(text, false) {
            let _ = err;
            return self.on_rtc_failed();
        }
        for outbound in self.link.drain_signals() {
            self.commands.push(MeshCommand::SendSignal {
                seat: 1,
                text: outbound,
            });
        }
        self.note_work();
        Ok(())
    }

    pub fn on_channels_open(&mut self) -> Result<(), MeshError> {
        self.link
            .on_channel_open(CHANNEL_RELIABLE, ChannelReliability::reliable())?;
        self.link
            .on_channel_open(CHANNEL_LATEST, ChannelReliability::latest())?;
        if self.link.opened() {
            self.local_ready = true;
            if !self.creator {
                self.commands.push(MeshCommand::SendSignal {
                    seat: 0,
                    text: "ready".into(),
                });
            } else if self.remote_ready {
                self.commit_direct()?;
            }
        }
        self.note_work();
        Ok(())
    }

    pub fn on_rtc_failed(&mut self) -> Result<(), MeshError> {
        self.note_route_failed(self.route_generation)
    }

    /// Reject a failed route. DirectOnly fails closed; Auto may fall back.
    pub fn note_route_failed(&mut self, route_generation: u64) -> Result<(), MeshError> {
        if route_generation != 0 && route_generation != self.route_generation {
            return Err(MeshError::StaleRoute);
        }
        self.failed_routes |= 1;
        if self.phase == TwoSeatPhase::Direct {
            return self.finish();
        }
        if self.phase == TwoSeatPhase::Negotiating {
            let effective = self.effective_policy()?;
            if !effective.may_send_relay_or_server() {
                return self.fail_closed_direct();
            }
            if self.creator {
                return self.fallback_relay();
            }
            self.commands.push(MeshCommand::SendSignal {
                seat: 0,
                text: "fallback".into(),
            });
            return self.fallback_relay();
        }
        Ok(())
    }

    pub fn on_wakeup(&mut self) -> Result<(), MeshError> {
        if self.phase == TwoSeatPhase::Closed {
            return Ok(());
        }
        self.pump()?;
        let fired = self.clock.drain_due();
        for deadline in fired {
            self.on_deadline(deadline)?;
        }
        Ok(())
    }

    fn on_deadline(&mut self, deadline: Deadline) -> Result<(), MeshError> {
        if deadline.kind == TimerKind::Custom(TIMER_DIRECT_FALLBACK) {
            self.fallback = None;
            if self.phase == TwoSeatPhase::Negotiating && self.creator {
                return self.note_route_failed(self.route_generation);
            }
        }
        if deadline.kind == TimerKind::Liveness && self.phase == TwoSeatPhase::Direct {
            self.events.push(MeshEvent::Dropped { seat: 1 });
            return self.finish();
        }
        if deadline.kind == TimerKind::OwnerLiveness
            && self.phase == TwoSeatPhase::Direct
            && self.local_seat() != self.owner
        {
            let lost = self.owner;
            self.events.push(MeshEvent::Dropped { seat: lost });
            let next = self.generation.saturating_add(1);
            return self.migrate_owner(self.local_seat(), next, self.tick);
        }
        Ok(())
    }

    fn commit_direct(&mut self) -> Result<(), MeshError> {
        if self.phase != TwoSeatPhase::Negotiating {
            return Ok(());
        }
        self.cancel_fallback();
        self.phase = TwoSeatPhase::Direct;
        if self.creator {
            self.commands.push(MeshCommand::SendSignal {
                seat: 1,
                text: "direct".into(),
            });
        }
        self.admission_open = false;
        self.commands.push(MeshCommand::CloseAdmission);
        self.failed_routes = 0;
        self.events.push(MeshEvent::Route(RouteKind::Direct));
        self.events.push(MeshEvent::AdmissionDropped);
        self.events.push(MeshEvent::Host {
            seat: self.owner,
            generation: self.generation,
            tick: self.tick,
        });
        self.clock.attach_peer().map_err(|_| MeshError::Clock)?;
        if self.local_seat() != self.owner {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        self.note_work();
        Ok(())
    }

    fn local_seat(&self) -> u8 {
        if self.creator {
            0
        } else {
            1
        }
    }

    fn commit_server_path(&mut self) -> Result<(), MeshError> {
        self.cancel_fallback();
        self.link.close();
        self.phase = TwoSeatPhase::Relay;
        self.admission_open = true;
        self.failed_routes = 0;
        if self.creator {
            self.commands.push(MeshCommand::SendSignal {
                seat: 1,
                text: "relay".into(),
            });
        }
        self.events.push(MeshEvent::Route(RouteKind::Relay));
        self.events.push(MeshEvent::Host {
            seat: self.owner,
            generation: self.generation,
            tick: self.tick,
        });
        self.note_work();
        Ok(())
    }

    fn fallback_relay(&mut self) -> Result<(), MeshError> {
        if self.phase == TwoSeatPhase::Direct {
            return self.finish();
        }
        if self.phase != TwoSeatPhase::Negotiating && self.phase != TwoSeatPhase::Idle {
            if self.phase == TwoSeatPhase::Relay {
                return Ok(());
            }
        }
        let effective = self.effective_policy()?;
        if !effective.may_send_relay_or_server() {
            return self.fail_closed_direct();
        }
        self.cancel_fallback();
        self.link.close();
        self.phase = TwoSeatPhase::Relay;
        self.admission_open = true;
        self.route_generation = self.route_generation.saturating_add(1);
        self.failed_routes = 0;
        if self.creator {
            self.commands.push(MeshCommand::SendSignal {
                seat: 1,
                text: "relay".into(),
            });
        }
        self.events.push(MeshEvent::Route(RouteKind::Relay));
        self.note_work();
        Ok(())
    }

    fn fail_closed_direct(&mut self) -> Result<(), MeshError> {
        self.cancel_fallback();
        self.events
            .push(MeshEvent::Failed(MeshError::InvalidRelayPolicy));
        let _ = self.finish();
        Err(MeshError::InvalidRelayPolicy)
    }

    /// Two-seat owner migration. Older generations fail closed.
    pub fn migrate_owner(&mut self, seat: u8, generation: u64, tick: u64) -> Result<(), MeshError> {
        if seat > 1 {
            return Err(MeshError::InvalidSeat);
        }
        if generation == 0 {
            return Err(MeshError::StaleGeneration);
        }
        if self.generation != 0 && generation <= self.generation {
            return Err(MeshError::StaleGeneration);
        }
        if self.phase != TwoSeatPhase::Direct && self.phase != TwoSeatPhase::Relay {
            return Err(MeshError::NotStarted);
        }
        self.clock.cancel_kind(TimerKind::OwnerLiveness);
        self.owner = seat;
        self.generation = generation;
        self.tick = tick;
        self.link.set_generation(generation)?;
        if self.local_seat() != self.owner {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        self.events.push(MeshEvent::Host {
            seat: self.owner,
            generation: self.generation,
            tick: self.tick,
        });
        self.note_work();
        Ok(())
    }

    pub fn accept_host_event(
        &mut self,
        seat: u8,
        generation: u64,
        tick: u64,
    ) -> Result<(), MeshError> {
        if generation < self.generation {
            return Err(MeshError::StaleGeneration);
        }
        if generation == self.generation {
            if seat != self.owner {
                return Err(MeshError::StaleGeneration);
            }
            self.tick = tick;
            return Ok(());
        }
        self.migrate_owner(seat, generation, tick)
    }

    pub fn apply_election(&mut self, result: &ElectionResult) -> Result<(), MeshError> {
        let next = self.generation.saturating_add(1).max(1);
        self.migrate_owner(result.owner, next, result.tick)
    }

    fn cancel_fallback(&mut self) {
        if let Some(id) = self.fallback.take() {
            self.clock.cancel(id);
        }
        self.clock
            .cancel_kind(TimerKind::Custom(TIMER_DIRECT_FALLBACK));
    }

    fn finish(&mut self) -> Result<(), MeshError> {
        if self.phase == TwoSeatPhase::Closed {
            return Ok(());
        }
        self.phase = TwoSeatPhase::Closed;
        self.cancel_fallback();
        self.clock.cancel_kind(TimerKind::OwnerLiveness);
        self.clock.detach_peer();
        self.link.close();
        self.commands.push(MeshCommand::CloseLink);
        self.events.push(MeshEvent::Closed);
        self.event_wait.close();
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), MeshError> {
        self.finish()
    }

    pub fn note_peer_activity(&mut self) -> Result<(), MeshError> {
        if self.phase == TwoSeatPhase::Direct && self.local_seat() != self.owner {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        self.clock
            .note_peer_activity()
            .map_err(|_| MeshError::Clock)
    }
}

fn parse_host_signal(text: &str) -> Option<(u8, u64, u64)> {
    let rest = text.strip_prefix("host:")?;
    let mut parts = rest.split(':');
    let seat = parts.next()?.parse().ok()?;
    let generation = parts.next()?.parse().ok()?;
    let tick = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((seat, generation, tick))
}

/// 3–8 seat relay-then-standalone-grid mesh.
pub struct GridMesh<C: Clock> {
    count: u8,
    seat: u8,
    owner: u8,
    ice: IceConfig,
    clock: RoomClock<C>,
    phase: GridPhase,
    mask: u8,
    linked: u8,
    edges: HashMap<u8, PeerLink>,
    event_wait: EventWait,
    driver: LinkDriver,
    admission_open: bool,
    mesh_timer: Option<room_clock::TimerId>,
    live: u8,
    events: Vec<MeshEvent>,
    commands: Vec<MeshCommand>,
    generation: u64,
    tick: u64,
    policy: RoomPolicy,
    members: Vec<RoomPolicy>,
    route_generation: u64,
    failed_route: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GridPhase {
    Idle,
    Relay,
    Meshing,
    Direct,
    Closed,
}

impl<C: Clock> GridMesh<C> {
    pub fn new(
        count: u8,
        seat: u8,
        ice: IceConfig,
        clock: C,
        driver: LinkDriver,
    ) -> Result<Self, MeshError> {
        validate_standalone_grid(count, true, &ice, 0, false)?;
        validate_seat_count(count)?;
        if seat >= count {
            return Err(MeshError::InvalidSeat);
        }
        validate_ice_config(&ice, 0).map_err(|_| MeshError::InvalidIce)?;
        let mut edges = HashMap::new();
        for other in 0..count {
            if other == seat {
                continue;
            }
            let initiator = seat < other;
            edges.insert(other, PeerLink::new(initiator, ice.clone(), false, driver));
        }
        let event_wait = EventWait::new();
        for link in edges.values() {
            link.attach_wait(&event_wait);
        }
        Ok(Self {
            count,
            seat,
            owner: 0,
            ice,
            clock: RoomClock::new(clock),
            phase: GridPhase::Idle,
            mask: 0,
            linked: 0,
            edges,
            event_wait,
            driver,
            admission_open: true,
            mesh_timer: None,
            live: 0,
            events: Vec::new(),
            commands: Vec::new(),
            generation: 0,
            tick: 0,
            policy: RoomPolicy::Auto,
            members: vec![RoomPolicy::Auto; count as usize],
            route_generation: 0,
            failed_route: false,
        })
    }

    pub fn policy(&self) -> RoomPolicy {
        self.effective_policy().unwrap_or(self.policy)
    }

    pub fn set_policy(&mut self, policy: RoomPolicy) {
        self.policy = policy;
        if let Some(slot) = self.members.get_mut(self.seat as usize) {
            *slot = policy;
        }
        let effective = self.effective_policy().unwrap_or(policy);
        for link in self.edges.values_mut() {
            link.set_policy(effective);
        }
    }

    pub fn set_member_policy(&mut self, seat: u8, policy: RoomPolicy) -> Result<(), MeshError> {
        if seat >= self.count {
            return Err(MeshError::InvalidSeat);
        }
        self.members[seat as usize] = policy;
        let effective = self.effective_policy()?;
        for link in self.edges.values_mut() {
            link.set_policy(effective);
        }
        Ok(())
    }

    fn effective_policy(&self) -> Result<RoomPolicy, MeshError> {
        effective_mesh_policy(&self.members)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn route_generation(&self) -> u64 {
        self.route_generation
    }

    pub fn phase(&self) -> GridPhase {
        self.phase
    }

    pub fn admission_open(&self) -> bool {
        self.admission_open
    }

    pub fn mask(&self) -> u8 {
        self.mask
    }

    pub fn owner(&self) -> u8 {
        self.owner
    }

    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.phase == GridPhase::Closed {
            None
        } else {
            self.clock.next_wakeup()
        }
    }

    /// Remaining wait until the next deadline. `None` is idle: wait only for
    /// native mesh events.
    pub fn wait_duration(&self) -> Option<Duration> {
        let due = self.next_wakeup()?;
        let now = self.clock.now();
        Some(if due <= now {
            Duration::ZERO
        } else {
            now.duration_until(due)
        })
    }

    pub fn event_wait(&self) -> EventWait {
        self.event_wait.clone()
    }

    fn note_work(&self) {
        if self.phase != GridPhase::Closed {
            self.event_wait.notify();
        }
    }

    pub fn events_pending(&self) -> bool {
        if !self.events.is_empty() || !self.commands.is_empty() {
            return true;
        }
        self.edges.values().any(PeerLink::events_pending)
    }

    /// Block until any edge notifies, local queue work, close, or nearest deadline.
    pub fn wait_for_events(&self) {
        if self.events_pending() || self.phase == GridPhase::Closed {
            return;
        }
        if matches!(self.wait_duration(), Some(Duration::ZERO)) {
            return;
        }
        let seen = self.event_wait.generation();
        if self.events_pending() {
            return;
        }
        let deadline = self.wait_duration().map(|wait| Instant::now() + wait);
        self.event_wait.wait_after(seen, deadline);
    }

    pub fn drain_events(&mut self) -> Vec<MeshEvent> {
        let _ = self.pump();
        std::mem::take(&mut self.events)
    }

    pub fn drain_commands(&mut self) -> Vec<MeshCommand> {
        let _ = self.pump();
        std::mem::take(&mut self.commands)
    }

    fn pump(&mut self) -> Result<(), MeshError> {
        if self.phase != GridPhase::Meshing && self.phase != GridPhase::Direct {
            return Ok(());
        }
        let seats: Vec<u8> = self.edges.keys().copied().collect();
        for other in seats {
            let (signals, events, opened) = {
                let Some(link) = self.edges.get_mut(&other) else {
                    continue;
                };
                link.pump()?;
                (link.drain_signals(), link.drain_events(), link.opened())
            };
            for text in signals {
                self.commands
                    .push(MeshCommand::SendSignal { seat: other, text });
            }
            if opened
                && matches!(self.driver, LinkDriver::Native)
                && (self.linked & (1 << other)) == 0
            {
                self.on_edge_open(other)?;
            }
            for event in events {
                match event {
                    MeshEvent::Frame { bytes, latest } => {
                        self.note_peer_activity(other)?;
                        self.events.push(MeshEvent::EdgeFrame {
                            seat: other,
                            bytes,
                            latest,
                        });
                    }
                    MeshEvent::Closed | MeshEvent::Failed(_) => {
                        self.on_edge_failed(other)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Send a mesh-edge frame. Reliable frames stay within the 12 KiB grid cap
    /// used by `grid-star.js` when the standalone mesh is live.
    pub fn send(&mut self, seat: u8, bytes: &[u8], latest: bool) -> bool {
        self.send_at(seat, bytes, latest, self.generation)
    }

    pub fn send_at(&mut self, seat: u8, bytes: &[u8], latest: bool, generation: u64) -> bool {
        let _ = self.pump();
        if generation != 0 && generation != self.generation {
            return false;
        }
        if self.failed_route || self.phase != GridPhase::Direct {
            return false;
        }
        let Some(link) = self.edges.get_mut(&seat) else {
            return false;
        };
        link.send(bytes, latest)
    }

    /// Admit a seat while the admission socket is still open.
    pub fn admit(&mut self, seat: u8) -> Result<(), MeshError> {
        if !self.admission_open {
            return Err(MeshError::AdmissionClosed);
        }
        if seat >= self.count {
            return Err(MeshError::InvalidSeat);
        }
        self.live |= 1 << seat;
        Ok(())
    }

    /// Stay on the existing WSS relay until every seat consents to direct.
    pub fn start_relay(&mut self) -> Result<(), MeshError> {
        if self.phase != GridPhase::Idle {
            return Err(MeshError::AlreadyStarted);
        }
        let effective = self.effective_policy()?;
        if !effective.may_send_relay_or_server() {
            return Err(MeshError::InvalidRelayPolicy);
        }
        if !stun_only_servers(&self.ice) {
            return Err(MeshError::StandaloneRequired);
        }
        self.phase = GridPhase::Relay;
        self.admission_open = true;
        self.live |= 1 << self.seat;
        self.route_generation = self.route_generation.saturating_add(1).max(1);
        self.failed_route = false;
        self.events.push(MeshEvent::Route(RouteKind::Relay));
        self.note_work();
        Ok(())
    }

    /// Begin a DirectOnly mesh without announcing a WSS relay route.
    pub fn start_direct(&mut self) -> Result<(), MeshError> {
        if self.phase != GridPhase::Idle {
            return Err(MeshError::AlreadyStarted);
        }
        let effective = self.effective_policy()?;
        if !effective.allows_direct() {
            return Err(MeshError::InvalidRelayPolicy);
        }
        if !stun_only_servers(&self.ice) {
            return Err(MeshError::StandaloneRequired);
        }
        self.phase = GridPhase::Relay;
        self.admission_open = true;
        self.live |= 1 << self.seat;
        self.route_generation = self.route_generation.saturating_add(1).max(1);
        self.failed_route = false;
        self.note_work();
        Ok(())
    }

    /// Begin the standalone mesh. Arms the 9 s formation deadline.
    pub fn begin_mesh(&mut self, owner: u8, mask: u8) -> Result<(), MeshError> {
        let effective = self.effective_policy()?;
        if !effective.allows_direct() {
            return Err(MeshError::InvalidRelayPolicy);
        }
        let ready = self.phase == GridPhase::Relay
            || (self.phase == GridPhase::Idle && !effective.may_send_relay_or_server());
        if !ready {
            return Err(MeshError::NotStarted);
        }
        if self.phase == GridPhase::Idle {
            self.start_direct()?;
        }
        if owner >= self.count || (mask & (1 << self.seat)) == 0 || (mask & (1 << owner)) == 0 {
            return Err(MeshError::InvalidSeat);
        }
        if !stun_only_servers(&self.ice) {
            return self.fallback_relay();
        }
        self.owner = owner;
        self.mask = mask;
        self.phase = GridPhase::Meshing;
        self.generation = 1;
        for link in self.edges.values_mut() {
            let _ = link.set_generation(1);
            link.set_policy(effective);
        }
        let seats: Vec<u8> = self.edges.keys().copied().collect();
        for other in seats {
            if (mask & (1 << other)) == 0 {
                continue;
            }
            if let Some(link) = self.edges.get_mut(&other) {
                if let Err(_) = link.start(true) {
                    return self.fallback_relay();
                }
                link.attach_wait(&self.event_wait);
                for text in link.drain_signals() {
                    self.commands
                        .push(MeshCommand::SendSignal { seat: other, text });
                }
            }
        }
        let id = self
            .clock
            .arm(TimerKind::Mesh, MESH_TIMEOUT)
            .map_err(|_| MeshError::Clock)?;
        self.mesh_timer = Some(id);
        let _ = TIMER_MESH;
        self.note_work();
        Ok(())
    }

    pub fn receive_edge_signal(&mut self, from: u8, text: &str) -> Result<(), MeshError> {
        self.receive_edge_signal_at(from, text, self.generation)
    }

    pub fn receive_edge_signal_at(
        &mut self,
        from: u8,
        text: &str,
        generation: u64,
    ) -> Result<(), MeshError> {
        if generation != 0 && self.generation != 0 && generation != self.generation {
            return Err(MeshError::StaleGeneration);
        }
        if self.failed_route {
            return Err(MeshError::StaleRoute);
        }
        if self.phase != GridPhase::Meshing && self.phase != GridPhase::Direct {
            return Ok(());
        }
        if let Ok(LinkSignal::Candidate(Some(candidate))) = decode_grid_rtc(text) {
            if !candidate.candidate.is_empty() && !is_direct_stun_candidate(&candidate.candidate) {
                return Ok(());
            }
        }
        let Some(link) = self.edges.get_mut(&from) else {
            return Err(MeshError::InvalidSeat);
        };
        if let Err(_) = link.receive_text(text, true) {
            return self.on_edge_failed(from);
        }
        for outbound in link.drain_signals() {
            self.commands.push(MeshCommand::SendSignal {
                seat: from,
                text: outbound,
            });
        }
        self.note_work();
        Ok(())
    }

    pub fn on_edge_open(&mut self, from: u8) -> Result<(), MeshError> {
        let Some(link) = self.edges.get_mut(&from) else {
            return Err(MeshError::InvalidSeat);
        };
        link.on_channel_open(CHANNEL_RELIABLE, ChannelReliability::reliable())?;
        link.on_channel_open(CHANNEL_LATEST, ChannelReliability::latest())?;
        if link.opened() {
            self.linked |= 1 << from;
            self.events.push(MeshEvent::Linked { seat: from });
            self.clock
                .arm(
                    TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(from)),
                    LIVENESS_TIMEOUT,
                )
                .map_err(|_| MeshError::Clock)?;
        }
        self.maybe_commit()?;
        self.note_work();
        Ok(())
    }

    fn maybe_commit(&mut self) -> Result<(), MeshError> {
        if self.phase != GridPhase::Meshing {
            return Ok(());
        }
        for seat in 0..self.count {
            if seat == self.seat {
                continue;
            }
            if (self.mask & (1 << seat)) != 0 && (self.linked & (1 << seat)) == 0 {
                return Ok(());
            }
        }
        self.commit_direct()
    }

    fn commit_direct(&mut self) -> Result<(), MeshError> {
        self.cancel_mesh();
        self.phase = GridPhase::Direct;
        self.admission_open = false;
        self.commands.push(MeshCommand::CloseAdmission);
        self.route_generation = self.route_generation.saturating_add(1).max(1);
        self.failed_route = false;
        self.events.push(MeshEvent::Route(RouteKind::Direct));
        self.events.push(MeshEvent::AdmissionDropped);
        self.events.push(MeshEvent::Host {
            seat: self.owner,
            generation: self.generation,
            tick: self.tick,
        });
        if self.seat != self.owner {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        self.note_work();
        Ok(())
    }

    fn fallback_relay(&mut self) -> Result<(), MeshError> {
        let effective = self.effective_policy()?;
        if !effective.may_send_relay_or_server() {
            return self.fail_closed_direct();
        }
        self.cancel_mesh();
        for link in self.edges.values_mut() {
            link.close();
        }
        self.linked = 0;
        self.phase = GridPhase::Relay;
        self.admission_open = true;
        self.route_generation = self.route_generation.saturating_add(1).max(1);
        self.failed_route = false;
        self.events.push(MeshEvent::Route(RouteKind::Relay));
        self.note_work();
        Ok(())
    }

    fn fail_closed_direct(&mut self) -> Result<(), MeshError> {
        self.failed_route = true;
        self.events
            .push(MeshEvent::Failed(MeshError::InvalidRelayPolicy));
        let _ = self.finish();
        Err(MeshError::InvalidRelayPolicy)
    }

    /// Reject a failed mesh route. DirectOnly fails closed.
    pub fn note_route_failed(&mut self, route_generation: u64) -> Result<(), MeshError> {
        if route_generation != 0 && route_generation != self.route_generation {
            return Err(MeshError::StaleRoute);
        }
        self.failed_route = true;
        if self.phase == GridPhase::Meshing {
            return self.fallback_relay();
        }
        if self.phase == GridPhase::Direct {
            return self.finish();
        }
        Ok(())
    }

    fn on_edge_failed(&mut self, from: u8) -> Result<(), MeshError> {
        if self.phase == GridPhase::Meshing {
            return self.note_route_failed(self.route_generation);
        }
        if self.phase == GridPhase::Direct {
            return self.drop_peer(from);
        }
        Ok(())
    }

    /// Evict a dead peer and keep the remaining mesh.
    pub fn drop_peer(&mut self, seat: u8) -> Result<(), MeshError> {
        if seat >= self.count || seat == self.seat {
            return Err(MeshError::InvalidSeat);
        }
        if (self.mask & (1 << seat)) == 0 {
            return Ok(());
        }
        self.mask &= !(1 << seat);
        self.linked &= !(1 << seat);
        if let Some(link) = self.edges.get_mut(&seat) {
            link.close();
        }
        self.clock
            .cancel_kind(TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(seat)));
        self.events.push(MeshEvent::Dropped { seat });
        if self.mask.count_ones() < 1 {
            return self.finish();
        }
        self.note_work();
        Ok(())
    }

    pub fn note_peer_activity(&mut self, seat: u8) -> Result<(), MeshError> {
        if seat >= self.count {
            return Err(MeshError::InvalidSeat);
        }
        if (self.mask & (1 << seat)) == 0 {
            return Ok(());
        }
        if seat == self.owner && self.seat != self.owner && self.phase == GridPhase::Direct {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        let kind = TimerKind::Custom(TIMER_SEAT_LIVE + u32::from(seat));
        self.clock.cancel_kind(kind);
        self.clock
            .arm(kind, LIVENESS_TIMEOUT)
            .map_err(|_| MeshError::Clock)?;
        Ok(())
    }

    pub fn on_wakeup(&mut self) -> Result<(), MeshError> {
        if self.phase == GridPhase::Closed {
            return Ok(());
        }
        self.pump()?;
        let fired = self.clock.drain_due();
        for deadline in fired {
            match deadline.kind {
                TimerKind::Mesh => {
                    self.mesh_timer = None;
                    if self.phase == GridPhase::Meshing {
                        self.fallback_relay()?;
                    }
                }
                TimerKind::OwnerLiveness => {
                    if self.phase == GridPhase::Direct && self.seat != self.owner {
                        self.drop_peer(self.owner)?;
                    }
                }
                TimerKind::Custom(id) if id >= TIMER_SEAT_LIVE && id < TIMER_SEAT_LIVE + 8 => {
                    let seat = (id - TIMER_SEAT_LIVE) as u8;
                    if self.phase == GridPhase::Direct {
                        self.drop_peer(seat)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn cancel_mesh(&mut self) {
        if let Some(id) = self.mesh_timer.take() {
            self.clock.cancel(id);
        }
        self.clock.cancel_kind(TimerKind::Mesh);
    }

    fn finish(&mut self) -> Result<(), MeshError> {
        if self.phase == GridPhase::Closed {
            return Ok(());
        }
        self.phase = GridPhase::Closed;
        self.cancel_mesh();
        for link in self.edges.values_mut() {
            link.close();
        }
        self.event_wait.close();
        self.commands.push(MeshCommand::CloseLink);
        self.events.push(MeshEvent::Closed);
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), MeshError> {
        self.finish()
    }

    pub fn apply_election(&mut self, result: &ElectionResult) -> Result<(), MeshError> {
        let next = self.generation.saturating_add(1).max(1);
        self.migrate_owner(result.owner, next, result.tick)
    }

    /// Owner migration. Older generations fail closed.
    pub fn migrate_owner(&mut self, seat: u8, generation: u64, tick: u64) -> Result<(), MeshError> {
        if seat >= self.count {
            return Err(MeshError::InvalidSeat);
        }
        if generation == 0 || (self.generation != 0 && generation <= self.generation) {
            return Err(MeshError::StaleGeneration);
        }
        self.clock.cancel_kind(TimerKind::OwnerLiveness);
        self.owner = seat;
        if self.owner != self.seat {
            self.clock
                .arm_owner_liveness()
                .map_err(|_| MeshError::Clock)?;
        }
        self.tick = tick;
        self.generation = generation;
        self.failed_route = false;
        for link in self.edges.values_mut() {
            let _ = link.set_generation(generation);
        }
        self.events.push(MeshEvent::Host {
            seat: self.owner,
            generation: self.generation,
            tick: self.tick,
        });
        self.note_work();
        Ok(())
    }

    pub fn accept_host_event(
        &mut self,
        seat: u8,
        generation: u64,
        tick: u64,
    ) -> Result<(), MeshError> {
        if generation < self.generation {
            return Err(MeshError::StaleGeneration);
        }
        if generation == self.generation {
            if seat != self.owner {
                return Err(MeshError::StaleGeneration);
            }
            self.tick = tick;
            return Ok(());
        }
        self.migrate_owner(seat, generation, tick)
    }
}

/// Survival vote: `vote:<mask>:<report>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurvivalVote {
    pub members: u16,
    pub report: String,
}

/// Encode `vote:<mask>:<report>` exactly as `grid-survival.js`.
pub fn encode_vote(members: u16, report: &str) -> Result<String, MeshError> {
    if members == 0 || members > 255 || report.len() > MAX_REPORT_CHARS {
        return Err(MeshError::InvalidVote);
    }
    Ok(format!("vote:{members}:{report}"))
}

/// Parse `vote:<mask>:<report>`. Rejects leading zeros and oversized reports.
pub fn parse_vote(signal: &str) -> Result<SurvivalVote, MeshError> {
    let rest = signal.strip_prefix("vote:").ok_or(MeshError::InvalidVote)?;
    let colon = rest.find(':').ok_or(MeshError::InvalidVote)?;
    let mask_text = &rest[..colon];
    let report = &rest[colon + 1..];
    if mask_text.is_empty()
        || mask_text.len() > 3
        || mask_text.as_bytes()[0] == b'0'
        || !mask_text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(MeshError::InvalidVote);
    }
    if report.is_empty() || report.len() > MAX_REPORT_CHARS {
        return Err(MeshError::InvalidVote);
    }
    let members: u16 = mask_text.parse().map_err(|_| MeshError::InvalidVote)?;
    if members == 0 {
        return Err(MeshError::InvalidVote);
    }
    Ok(SurvivalVote {
        members,
        report: report.to_string(),
    })
}

fn valid_axes(axes: &[i32], count: u8) -> bool {
    if axes.len() != 4 * count as usize {
        return false;
    }
    axes.iter().enumerate().all(|(i, v)| {
        if i % 4 < 2 {
            (-1000..=1000).contains(v)
        } else {
            (0..=1000).contains(v)
        }
    })
}

fn valid_grid_count(count: u8) -> bool {
    (3..=8).contains(&count)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(B64[(b0 >> 2) as usize] as char);
        out.push(B64[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(B64[(((b1 & 15) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(B64[(b2 & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_decode(text: &str) -> Result<Vec<u8>, MeshError> {
    if text.len() % 4 != 0 {
        return Err(MeshError::InvalidReport);
    }
    fn val(b: u8) -> Result<u8, MeshError> {
        Ok(match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 0,
            _ => return Err(MeshError::InvalidReport),
        })
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for chunk in bytes.chunks_exact(4) {
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if pad_c && !pad_d {
            return Err(MeshError::InvalidReport);
        }
        let n = ((val(chunk[0])? as u32) << 18)
            | ((val(chunk[1])? as u32) << 12)
            | ((val(chunk[2])? as u32) << 6)
            | (val(chunk[3])? as u32);
        out.push((n >> 16) as u8);
        if !pad_c {
            out.push((n >> 8) as u8);
        }
        if !pad_d {
            out.push(n as u8);
        }
    }
    if b64_encode(&out) != text {
        return Err(MeshError::InvalidReport);
    }
    Ok(out)
}

fn row_bytes(count: u8) -> usize {
    4 * count as usize * 2
}

fn max_tail_bytes(count: u8) -> usize {
    MAX_REPORT_ROWS * row_bytes(count)
}

fn max_tail_text(count: u8) -> usize {
    ((max_tail_bytes(count) + 2) / 3) * 4
}

/// Encode packed grid rows (`encodeGridTail`).
pub fn encode_grid_tail(rows: &[Vec<i32>], count: u8) -> Result<String, MeshError> {
    if !valid_grid_count(count) || rows.len() > MAX_REPORT_ROWS {
        return Err(MeshError::InvalidReport);
    }
    if rows.is_empty() {
        return Ok(String::new());
    }
    let width = 4 * count as usize;
    let mut bytes = vec![0u8; rows.len() * width * 2];
    let mut offset = 0;
    for row in rows {
        if !valid_axes(row, count) {
            return Err(MeshError::InvalidReport);
        }
        for value in row {
            let u = if *value < 0 {
                (*value + 65536) as u16
            } else {
                *value as u16
            };
            bytes[offset] = (u & 0xff) as u8;
            bytes[offset + 1] = (u >> 8) as u8;
            offset += 2;
        }
    }
    Ok(b64_encode(&bytes))
}

/// Decode packed grid rows (`decodeGridTail`).
pub fn decode_grid_tail(text: &str, count: u8) -> Result<Vec<Vec<i32>>, MeshError> {
    if !valid_grid_count(count) {
        return Err(MeshError::InvalidReport);
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.len() > max_tail_text(count) || text.len() % 4 != 0 {
        return Err(MeshError::InvalidReport);
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(MeshError::InvalidReport);
    }
    let bytes = b64_decode(text)?;
    let stride = row_bytes(count);
    if bytes.is_empty() || bytes.len() % stride != 0 || bytes.len() > max_tail_bytes(count) {
        return Err(MeshError::InvalidReport);
    }
    let width = 4 * count as usize;
    let mut rows = Vec::new();
    for chunk in bytes.chunks_exact(stride) {
        let mut axes = Vec::with_capacity(width);
        for i in 0..width {
            let u = u16::from(chunk[i * 2]) | (u16::from(chunk[i * 2 + 1]) << 8);
            let v = if u >= 32768 {
                i32::from(u) - 65536
            } else {
                i32::from(u)
            };
            axes.push(v);
        }
        if !valid_axes(&axes, count) {
            return Err(MeshError::InvalidReport);
        }
        rows.push(axes);
    }
    Ok(rows)
}

fn valid_digest(value: i32) -> bool {
    value == value
}

fn parse_tick_header(text: &str) -> Result<u64, MeshError> {
    if text.is_empty() || text.len() > 16 {
        return Err(MeshError::InvalidReport);
    }
    if text.len() > 1 && text.as_bytes()[0] == b'0' {
        return Err(MeshError::InvalidReport);
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MeshError::InvalidReport);
    }
    let tick: u64 = text.parse().map_err(|_| MeshError::InvalidReport)?;
    if tick > MAX_SAFE_INTEGER {
        return Err(MeshError::InvalidReport);
    }
    Ok(tick)
}

/// Build a local election report (`makeReport`).
pub fn make_report(
    tick: u64,
    history: &BTreeMap<u64, Vec<i32>>,
    digests: &BTreeMap<u64, i32>,
    count: u8,
) -> Result<String, MeshError> {
    if tick > MAX_SAFE_INTEGER || !valid_grid_count(count) {
        return Err(MeshError::InvalidReport);
    }
    let oldest = tick.saturating_sub(MAX_REPORT_ROWS as u64 - 1).max(1);
    let mut rows = Vec::new();
    let mut before = false;
    if tick > 0 {
        let mut at = tick;
        loop {
            if at < oldest {
                break;
            }
            if let Some(row) = history.get(&at) {
                if before {
                    return Err(MeshError::InvalidReport);
                }
                rows.push(row.clone());
            } else {
                before = true;
            }
            if at == 0 {
                break;
            }
            at -= 1;
        }
    }
    if tick > 0 && rows.is_empty() {
        return Err(MeshError::InvalidReport);
    }
    rows.reverse();
    let mut hashes = Vec::new();
    if tick >= DIGEST_INTERVAL {
        let mut at = tick - tick % DIGEST_INTERVAL;
        loop {
            if at < oldest || at == 0 {
                break;
            }
            if let Some(digest) = digests.get(&at) {
                if !valid_digest(*digest) {
                    return Err(MeshError::InvalidReport);
                }
                hashes.push(format!("{at}={digest}"));
            }
            if at < DIGEST_INTERVAL {
                break;
            }
            at -= DIGEST_INTERVAL;
        }
    }
    let report = format!(
        "{tick}:{}:{}",
        encode_grid_tail(&rows, count)?,
        hashes.join(",")
    );
    if report.len() > MAX_REPORT_CHARS {
        return Err(MeshError::InvalidReport);
    }
    Ok(report)
}

#[derive(Clone, Debug)]
struct ParsedReport {
    tick: u64,
    rows: Vec<Vec<i32>>,
    first: u64,
    digests: BTreeMap<u64, i32>,
}

fn parse_digest_field(field: &str) -> Result<(u64, i32), MeshError> {
    let eq = field.find('=').ok_or(MeshError::InvalidReport)?;
    let at = parse_tick_header(&field[..eq])?;
    if at == 0 {
        return Err(MeshError::InvalidReport);
    }
    let raw = &field[eq + 1..];
    if raw.is_empty() {
        return Err(MeshError::InvalidReport);
    }
    if raw != "0" {
        let digits = raw.strip_prefix('-').unwrap_or(raw);
        if digits.is_empty()
            || digits.len() > 10
            || digits.as_bytes()[0] == b'0'
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(MeshError::InvalidReport);
        }
    }
    let digest: i64 = raw.parse().map_err(|_| MeshError::InvalidReport)?;
    if digest < i32::MIN as i64 || digest > i32::MAX as i64 {
        return Err(MeshError::InvalidReport);
    }
    Ok((at, digest as i32))
}

fn parse_report(report: &str, count: u8) -> Result<ParsedReport, MeshError> {
    if report.len() > MAX_REPORT_CHARS {
        return Err(MeshError::InvalidReport);
    }
    let mut parts = report.splitn(3, ':');
    let tick_text = parts.next().ok_or(MeshError::InvalidReport)?;
    let tail = parts.next().ok_or(MeshError::InvalidReport)?;
    let digest_text = parts.next().ok_or(MeshError::InvalidReport)?;
    if parts.next().is_some() {
        return Err(MeshError::InvalidReport);
    }
    let tick = parse_tick_header(tick_text)?;
    let rows = decode_grid_tail(tail, count)?;
    if rows.len() as u64 > tick || (tick > 0 && rows.is_empty()) {
        return Err(MeshError::InvalidReport);
    }
    let mut digests = BTreeMap::new();
    let mut previous = tick;
    if !digest_text.is_empty() {
        for field in digest_text.split(',') {
            let (at, digest) = parse_digest_field(field)?;
            if at > previous
                || digests.contains_key(&at)
                || at % DIGEST_INTERVAL != 0
                || at + MAX_REPORT_ROWS as u64 <= tick
            {
                return Err(MeshError::InvalidReport);
            }
            digests.insert(at, digest);
            previous = at;
        }
    }
    let first = if rows.is_empty() {
        tick + 1
    } else {
        tick - rows.len() as u64 + 1
    };
    Ok(ParsedReport {
        tick,
        rows,
        first,
        digests,
    })
}

fn seats_in(mask: u8, count: u8) -> Vec<u8> {
    (0..count).filter(|seat| mask & (1 << seat) != 0).collect()
}

fn compare_history(a: &ParsedReport, b: &ParsedReport) -> Result<(), MeshError> {
    if a.tick == 0 && b.tick == 0 {
        return Ok(());
    }
    let first = a.first.max(b.first);
    let last = a.tick.min(b.tick);
    if first > last {
        return Err(MeshError::NoOverlap);
    }
    for offset in 0..=last - first {
        let row_a = &a.rows[(first - a.first + offset) as usize];
        let row_b = &b.rows[(first - b.first + offset) as usize];
        if row_a != row_b {
            return Err(MeshError::DivergentHistory);
        }
    }
    for (at, hash) in &a.digests {
        if let Some(other) = b.digests.get(at) {
            if other != hash {
                return Err(MeshError::DivergentDigest);
            }
        }
    }
    Ok(())
}

/// Result of [`elect_grid`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectionResult {
    pub owner: u8,
    pub tick: u64,
    pub rows: BTreeMap<u64, Vec<i32>>,
}

/// Deterministic host migration matching `electGrid`.
pub fn elect_grid(
    count: u8,
    mask: u8,
    mut owner: u8,
    survivors: u8,
    reports: &BTreeMap<u8, String>,
    allow_branches: bool,
) -> Result<ElectionResult, MeshError> {
    let full = 1u16 << count;
    if !valid_grid_count(count)
        || mask == 0
        || u16::from(mask) >= full
        || owner >= count
        || (mask & (1 << owner)) == 0
        || survivors == 0
        || survivors > mask
        || (survivors & !mask) != 0
    {
        return Err(MeshError::InvalidRoster);
    }
    let voters = seats_in(survivors, count);
    let authorized = seats_in(mask, count);
    let quorum = if allow_branches {
        !voters.is_empty()
    } else {
        voters.len() >= 2 && voters.len() * 2 > authorized.len()
    };
    if !quorum
        || reports.len() != voters.len()
        || voters.iter().any(|seat| !reports.contains_key(seat))
    {
        return Err(MeshError::MissingQuorum);
    }
    let mut histories = Vec::new();
    for seat in &voters {
        histories.push(parse_report(&reports[seat], count)?);
    }
    let mut earliest = histories[0].tick;
    let mut latest_idx = 0;
    for (index, history) in histories.iter().enumerate() {
        for other in 0..index {
            compare_history(history, &histories[other])?;
        }
        earliest = earliest.min(history.tick);
        if history.tick > histories[latest_idx].tick {
            latest_idx = index;
        }
    }
    let latest = &histories[latest_idx];
    let mut rows = BTreeMap::new();
    if latest.tick > earliest {
        for offset in 1..=latest.tick - earliest {
            let at = earliest + offset;
            let idx = (at - latest.first) as usize;
            let row = latest.rows.get(idx).ok_or(MeshError::InvalidReport)?;
            rows.insert(at, row.clone());
        }
    }
    while survivors & (1 << owner) == 0 {
        owner = (owner + 1) % count;
    }
    Ok(ElectionResult {
        owner,
        tick: latest.tick,
        rows,
    })
}

/// Collect votes and run [`elect_grid`] once every survivor has voted.
pub fn tally_votes(
    count: u8,
    mask: u8,
    owner: u8,
    seat: u8,
    votes: &BTreeMap<u8, SurvivalVote>,
    allow_branches: bool,
) -> Result<ElectionResult, MeshError> {
    let self_bit = 1u8 << seat;
    let mut members = None;
    let mut reports = BTreeMap::new();
    for (from, vote) in votes {
        if vote.members > 255 {
            return Err(MeshError::InvalidVote);
        }
        let bits = vote.members as u8;
        if (bits & mask) != bits || (bits & self_bit) == 0 || (bits & (1 << from)) == 0 {
            return Err(MeshError::InvalidVote);
        }
        if let Some(prev) = members {
            if prev != bits {
                return Err(MeshError::InvalidVote);
            }
        }
        members = Some(bits);
        reports.insert(*from, vote.report.clone());
    }
    let survivors = members.ok_or(MeshError::MissingCoverage)?;
    let result = elect_grid(count, mask, owner, survivors, &reports, allow_branches)?;
    if result.tick > MAX_TICK {
        return Err(MeshError::InvalidReport);
    }
    Ok(result)
}

#[cfg(feature = "native-rooms")]
mod native_webrtc {
    use super::{
        acceptable_channel, has_turn, is_relay_candidate, ChannelReliability, EventWait,
        IceCandidate, IceConfig, LinkSignal, MeshError, SessionDesc, TransportError,
        CHANNEL_LATEST, CHANNEL_RELIABLE, MAX_FRAME_BYTES,
    };
    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc as tokio_mpsc;
    use tokio::sync::watch;
    use webrtc::api::media_engine::MediaEngine;
    use webrtc::api::setting_engine::SettingEngine;
    use webrtc::api::APIBuilder;
    use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
    use webrtc::data_channel::data_channel_message::DataChannelMessage;
    use webrtc::data_channel::RTCDataChannel;
    use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
    use webrtc::ice_transport::ice_server::RTCIceServer;
    use webrtc::peer_connection::configuration::RTCConfiguration;
    use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
    use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;
    use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
    use webrtc::peer_connection::RTCPeerConnection;

    type HandlerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

    #[derive(Clone, Debug)]
    pub enum NativeEvent {
        Signal(LinkSignal),
        ChannelOpen {
            label: String,
            spec: ChannelReliability,
        },
        Frame {
            bytes: Vec<u8>,
            latest: bool,
        },
        Failed,
        Closed,
    }

    const NATIVE_START_DEADLINE: Duration = Duration::from_secs(8);
    const NATIVE_CMD_DEADLINE: Duration = Duration::from_secs(5);

    struct EventHub {
        queue: Mutex<VecDeque<NativeEvent>>,
        wait: EventWait,
    }

    impl EventHub {
        fn new() -> Self {
            Self {
                queue: Mutex::new(VecDeque::new()),
                wait: EventWait::new(),
            }
        }

        fn lock_queue(&self) -> std::sync::MutexGuard<'_, VecDeque<NativeEvent>> {
            self.queue
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
        }

        fn push(&self, event: NativeEvent) {
            self.lock_queue().push_back(event);
            self.wait.notify();
        }

        fn drain(&self) -> Vec<NativeEvent> {
            self.lock_queue().drain(..).collect()
        }

        fn has_events(&self) -> bool {
            !self.lock_queue().is_empty()
        }

        fn shutdown(&self) {
            self.wait.close();
        }
    }

    type EventQueue = Arc<EventHub>;

    /// Dedicated start handshake. ICE and channel traffic notify the session
    /// [`EventWait`]; only this gate completes [`NativeSession::start`].
    struct ReadyGate {
        result: Mutex<Option<Result<(), MeshError>>>,
        wait: EventWait,
    }

    impl ReadyGate {
        fn new() -> Self {
            Self {
                result: Mutex::new(None),
                wait: EventWait::new(),
            }
        }

        fn lock_result(&self) -> std::sync::MutexGuard<'_, Option<Result<(), MeshError>>> {
            self.result
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
        }

        fn complete(&self, result: Result<(), MeshError>) {
            let mut slot = self.lock_result();
            if slot.is_none() {
                *slot = Some(result);
            }
            drop(slot);
            self.wait.notify();
        }

        fn take(&self) -> Option<Result<(), MeshError>> {
            self.lock_result().take()
        }

        fn is_ready(&self) -> bool {
            self.lock_result().is_some()
        }

        fn close(&self) {
            self.wait.close();
        }

        /// Block on this gate or the one-shot start deadline. Session ICE
        /// wakeups never complete start.
        fn wait_until(&self, deadline: Instant) -> Result<(), MeshError> {
            loop {
                if let Some(result) = self.take() {
                    return result;
                }
                if self.wait.closed() {
                    return self.take().unwrap_or(Err(MeshError::Closed));
                }
                if Instant::now() >= deadline {
                    return self.take().unwrap_or(Err(MeshError::WebrtcUnavailable));
                }
                let seen = self.wait.generation();
                if self.is_ready() || self.wait.closed() {
                    continue;
                }
                self.wait.wait_after(seen, Some(deadline));
            }
        }
    }

    enum Cmd {
        SetRemote {
            desc: SessionDesc,
            reply: Sender<Result<(), MeshError>>,
        },
        AddCandidate {
            candidate: Option<IceCandidate>,
            reply: Sender<Result<(), MeshError>>,
        },
        Answer {
            reply: Sender<Result<String, MeshError>>,
        },
        Send {
            bytes: Vec<u8>,
            latest: bool,
            buffer_limit: usize,
            reply: Sender<Result<(), MeshError>>,
        },
        Close,
    }

    /// Live native PeerConnection. The worker thread owns the `webrtc` runtime
    /// so callers stay event-driven and never nest a Tokio runtime.
    pub struct NativeSession {
        cmd: tokio_mpsc::UnboundedSender<Cmd>,
        stop: watch::Sender<bool>,
        local_sdp: Arc<Mutex<String>>,
        events: EventQueue,
        thread: Option<JoinHandle<()>>,
    }

    impl NativeSession {
        pub fn start(
            initiator: bool,
            ice: &IceConfig,
            relay_only: bool,
            parent: Option<&EventWait>,
        ) -> Result<Self, MeshError> {
            if relay_only && !has_turn(ice) {
                return Err(MeshError::RelayRequired);
            }
            let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
            let (stop_tx, stop_rx) = watch::channel(false);
            let local_sdp = Arc::new(Mutex::new(String::new()));
            let sdp_slot = Arc::clone(&local_sdp);
            let events: EventQueue = Arc::new(EventHub::new());
            if let Some(parent) = parent {
                events.wait.attach_parent(parent);
            }
            let event_slot = Arc::clone(&events);
            let ready = Arc::new(ReadyGate::new());
            let ready_slot = Arc::clone(&ready);
            let ice = ice.clone();
            let thread = thread::Builder::new()
                .name("native-webrtc".into())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(_) => {
                            ready_slot.complete(Err(MeshError::WebrtcUnavailable));
                            event_slot.shutdown();
                            return;
                        }
                    };
                    runtime.block_on(run_peer(
                        initiator, ice, relay_only, cmd_rx, stop_rx, ready_slot, sdp_slot,
                        event_slot,
                    ));
                })
                .map_err(|_| MeshError::WebrtcUnavailable)?;
            let deadline = Instant::now() + NATIVE_START_DEADLINE;
            match ready.wait_until(deadline) {
                Ok(()) => Ok(Self {
                    cmd: cmd_tx,
                    stop: stop_tx,
                    local_sdp,
                    events,
                    thread: Some(thread),
                }),
                Err(err) => {
                    ready.close();
                    abort_native_start(stop_tx, cmd_tx, thread, &events);
                    Err(err)
                }
            }
        }

        pub fn take_events(&self) -> Vec<NativeEvent> {
            self.events.drain()
        }

        pub fn has_events(&self) -> bool {
            self.events.has_events()
        }

        pub fn event_wait(&self) -> EventWait {
            self.events.wait.clone()
        }

        pub fn attach_wait(&self, parent: &EventWait) {
            self.events.wait.attach_parent(parent);
        }

        pub fn local_sdp(&self) -> String {
            self.local_sdp
                .lock()
                .map(|sdp| sdp.clone())
                .unwrap_or_else(|poison| poison.into_inner().clone())
        }

        fn wait_reply<T>(&self, rx: &Receiver<T>) -> Result<T, MeshError> {
            if self.events.wait.closed() {
                return rx.recv().map_err(|_| MeshError::Closed);
            }
            match rx.recv_timeout(NATIVE_CMD_DEADLINE) {
                Ok(value) => Ok(value),
                Err(RecvTimeoutError::Disconnected) => Err(MeshError::Closed),
                Err(RecvTimeoutError::Timeout) => {
                    if self.events.wait.closed() {
                        Err(MeshError::Closed)
                    } else {
                        Err(MeshError::WebrtcUnavailable)
                    }
                }
            }
        }

        pub fn set_remote(&self, desc: &SessionDesc) -> Result<(), MeshError> {
            let (reply, rx) = mpsc::channel();
            self.cmd
                .send(Cmd::SetRemote {
                    desc: desc.clone(),
                    reply,
                })
                .map_err(|_| MeshError::Closed)?;
            self.wait_reply(&rx)?
        }

        pub fn add_candidate(&self, candidate: Option<&IceCandidate>) -> Result<(), MeshError> {
            let (reply, rx) = mpsc::channel();
            self.cmd
                .send(Cmd::AddCandidate {
                    candidate: candidate.cloned(),
                    reply,
                })
                .map_err(|_| MeshError::Closed)?;
            self.wait_reply(&rx)?
        }

        pub fn answer(&self) -> Result<String, MeshError> {
            let (reply, rx) = mpsc::channel();
            self.cmd
                .send(Cmd::Answer { reply })
                .map_err(|_| MeshError::Closed)?;
            self.wait_reply(&rx)?
        }

        pub fn send(
            &self,
            bytes: &[u8],
            latest: bool,
            buffer_limit: usize,
        ) -> Result<(), MeshError> {
            let (reply, rx) = mpsc::channel();
            self.cmd
                .send(Cmd::Send {
                    bytes: bytes.to_vec(),
                    latest,
                    buffer_limit,
                    reply,
                })
                .map_err(|_| MeshError::Closed)?;
            self.wait_reply(&rx)?
        }

        pub fn close(mut self) {
            self.request_stop();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }

        fn request_stop(&self) {
            let _ = self.stop.send(true);
            let _ = self.cmd.send(Cmd::Close);
        }
    }

    impl Drop for NativeSession {
        fn drop(&mut self) {
            self.request_stop();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn abort_native_start(
        stop: watch::Sender<bool>,
        cmd: tokio_mpsc::UnboundedSender<Cmd>,
        thread: JoinHandle<()>,
        events: &EventQueue,
    ) {
        let _ = stop.send(true);
        drop(cmd);
        events.shutdown();
        let _ = thread.join();
    }

    async fn wait_stop(stop: &mut watch::Receiver<bool>) {
        loop {
            if *stop.borrow() {
                return;
            }
            if stop.changed().await.is_err() {
                return;
            }
        }
    }

    async fn run_peer(
        initiator: bool,
        ice: IceConfig,
        relay_only: bool,
        mut cmd_rx: tokio_mpsc::UnboundedReceiver<Cmd>,
        mut stop: watch::Receiver<bool>,
        ready_tx: Arc<ReadyGate>,
        local_sdp: Arc<Mutex<String>>,
        events: EventQueue,
    ) {
        let started = tokio::select! {
            biased;
            _ = wait_stop(&mut stop) => {
                ready_tx.complete(Err(MeshError::Closed));
                events.shutdown();
                return;
            }
            started = open_peer(
                initiator,
                &ice,
                relay_only,
                Arc::clone(&local_sdp),
                Arc::clone(&events),
            ) => started,
            _ = tokio::time::sleep(NATIVE_START_DEADLINE) => {
                ready_tx.complete(Err(MeshError::WebrtcUnavailable));
                events.shutdown();
                return;
            }
        };
        let Ok((pc, reliable, latest)) = started else {
            ready_tx.complete(Err(MeshError::WebrtcUnavailable));
            events.shutdown();
            return;
        };
        ready_tx.complete(Ok(()));
        events.wait.notify();
        loop {
            tokio::select! {
                biased;
                _ = wait_stop(&mut stop) => {
                    push_event(&events, NativeEvent::Closed);
                    let _ = pc.close().await;
                    break;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(Cmd::SetRemote { desc, reply }) => {
                            let result = set_remote(&pc, &desc).await;
                            finish_cmd(&events, reply, result);
                        }
                        Some(Cmd::AddCandidate { candidate, reply }) => {
                            let result = add_candidate(&pc, candidate).await;
                            finish_cmd(&events, reply, result);
                        }
                        Some(Cmd::Answer { reply }) => {
                            let result = create_answer(&pc, &local_sdp).await;
                            finish_cmd(&events, reply, result);
                        }
                        Some(Cmd::Send {
                            bytes,
                            latest: is_latest,
                            buffer_limit,
                            reply,
                        }) => {
                            let channel = if is_latest {
                                latest.lock().ok().and_then(|slot| slot.clone())
                            } else {
                                reliable.lock().ok().and_then(|slot| slot.clone())
                            };
                            let result = send_channel(channel.as_ref(), &bytes, buffer_limit).await;
                            finish_cmd(&events, reply, result);
                        }
                        Some(Cmd::Close) | None => {
                            push_event(&events, NativeEvent::Closed);
                            let _ = pc.close().await;
                            break;
                        }
                    }
                }
            }
        }
        cmd_rx.close();
        events.shutdown();
    }

    fn finish_cmd<T>(events: &EventQueue, reply: Sender<T>, result: T) {
        let _ = reply.send(result);
        events.wait.notify();
    }

    fn push_event(events: &EventQueue, event: NativeEvent) {
        events.push(event);
    }

    fn ice_server(server: &crate::room_transport::IceServer) -> RTCIceServer {
        RTCIceServer {
            urls: server.urls.clone(),
            username: server.username.clone().unwrap_or_default(),
            credential: server.credential.clone().unwrap_or_default(),
        }
    }

    fn reliability_from_native(
        ordered: bool,
        max_retransmits: Option<u16>,
        max_packet_lifetime: Option<u16>,
    ) -> ChannelReliability {
        ChannelReliability {
            ordered,
            max_retransmits,
            max_packet_lifetime,
        }
    }

    fn bind_channel(channel: Arc<RTCDataChannel>, events: EventQueue, latest: bool) {
        let spec = reliability_from_native(
            channel.ordered(),
            channel.max_retransmits(),
            channel.max_packet_lifetime(),
        );
        let label = channel.label().to_string();
        let open_events = Arc::clone(&events);
        let open_label = label.clone();
        channel.on_open(Box::new(move || -> HandlerFuture {
            let events = Arc::clone(&open_events);
            let label = open_label.clone();
            Box::pin(async move {
                push_event(&events, NativeEvent::ChannelOpen { label, spec });
            })
        }));
        let message_events = Arc::clone(&events);
        channel.on_message(Box::new(move |msg: DataChannelMessage| -> HandlerFuture {
            let events = Arc::clone(&message_events);
            Box::pin(async move {
                if msg.data.len() > MAX_FRAME_BYTES {
                    push_event(&events, NativeEvent::Failed);
                    return;
                }
                push_event(
                    &events,
                    NativeEvent::Frame {
                        bytes: msg.data.to_vec(),
                        latest,
                    },
                );
            })
        }));
        let close_events = Arc::clone(&events);
        channel.on_close(Box::new(move || -> HandlerFuture {
            let events = Arc::clone(&close_events);
            Box::pin(async move {
                push_event(&events, NativeEvent::Closed);
            })
        }));
        if channel.ready_state()
            == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
        {
            push_event(&events, NativeEvent::ChannelOpen { label, spec });
        }
    }

    async fn open_peer(
        initiator: bool,
        ice: &IceConfig,
        relay_only: bool,
        local_sdp: Arc<Mutex<String>>,
        events: EventQueue,
    ) -> Result<
        (
            Arc<RTCPeerConnection>,
            Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
            Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
        ),
        MeshError,
    > {
        let mut media = MediaEngine::default();
        media
            .register_default_codecs()
            .map_err(|_| MeshError::WebrtcUnavailable)?;
        let mut settings = SettingEngine::default();
        settings.set_receive_mtu(MAX_FRAME_BYTES + 2048);
        let api = APIBuilder::new()
            .with_media_engine(media)
            .with_setting_engine(settings)
            .build();
        let ice_servers = ice.ice_servers.iter().map(ice_server).collect();
        let config = RTCConfiguration {
            ice_servers,
            ice_transport_policy: if relay_only {
                RTCIceTransportPolicy::Relay
            } else {
                RTCIceTransportPolicy::All
            },
            ..Default::default()
        };
        let pc = Arc::new(
            api.new_peer_connection(config)
                .await
                .map_err(|_| MeshError::WebrtcUnavailable)?,
        );
        let reliable = Arc::new(Mutex::new(None));
        let latest = Arc::new(Mutex::new(None));
        let ice_events = Arc::clone(&events);
        pc.on_ice_candidate(Box::new(
            move |candidate: Option<RTCIceCandidate>| -> HandlerFuture {
                let events = Arc::clone(&ice_events);
                Box::pin(async move {
                    let signal = match candidate {
                        None => LinkSignal::Candidate(None),
                        Some(candidate) => match candidate.to_json() {
                            Ok(init) => {
                                if relay_only && !is_relay_candidate(&init.candidate) {
                                    return;
                                }
                                LinkSignal::Candidate(Some(IceCandidate {
                                    candidate: init.candidate,
                                    sdp_mid: init.sdp_mid,
                                    sdp_m_line_index: init.sdp_mline_index,
                                    username_fragment: init.username_fragment,
                                }))
                            }
                            Err(_) => return,
                        },
                    };
                    push_event(&events, NativeEvent::Signal(signal));
                })
            },
        ));
        let state_events = Arc::clone(&events);
        pc.on_peer_connection_state_change(Box::new(
            move |state: RTCPeerConnectionState| -> HandlerFuture {
                let events = Arc::clone(&state_events);
                Box::pin(async move {
                    if matches!(
                        state,
                        RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                    ) {
                        push_event(&events, NativeEvent::Failed);
                    }
                })
            },
        ));
        if initiator {
            let rel = pc
                .create_data_channel(
                    CHANNEL_RELIABLE,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|_| MeshError::WebrtcUnavailable)?;
            let lat = pc
                .create_data_channel(
                    CHANNEL_LATEST,
                    Some(RTCDataChannelInit {
                        ordered: Some(false),
                        max_retransmits: Some(0),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|_| MeshError::WebrtcUnavailable)?;
            bind_channel(Arc::clone(&rel), Arc::clone(&events), false);
            bind_channel(Arc::clone(&lat), Arc::clone(&events), true);
            *reliable.lock().unwrap() = Some(Arc::clone(&rel));
            *latest.lock().unwrap() = Some(Arc::clone(&lat));
            let offer = pc
                .create_offer(None)
                .await
                .map_err(|_| MeshError::WebrtcUnavailable)?;
            pc.set_local_description(offer.clone())
                .await
                .map_err(|_| MeshError::WebrtcUnavailable)?;
            if let Ok(mut slot) = local_sdp.lock() {
                *slot = offer.sdp;
            }
        } else {
            let rel_slot = Arc::clone(&reliable);
            let lat_slot = Arc::clone(&latest);
            let channel_events = Arc::clone(&events);
            pc.on_data_channel(Box::new(
                move |channel: Arc<RTCDataChannel>| -> HandlerFuture {
                    let rel_slot = Arc::clone(&rel_slot);
                    let lat_slot = Arc::clone(&lat_slot);
                    let events = Arc::clone(&channel_events);
                    Box::pin(async move {
                        bind_remote_channel(channel, rel_slot, lat_slot, events);
                    })
                },
            ));
        }
        Ok((pc, reliable, latest))
    }

    fn bind_remote_channel(
        channel: Arc<RTCDataChannel>,
        reliable: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
        latest: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
        events: EventQueue,
    ) {
        let label = channel.label().to_string();
        let spec = reliability_from_native(
            channel.ordered(),
            channel.max_retransmits(),
            channel.max_packet_lifetime(),
        );
        if label == CHANNEL_RELIABLE && acceptable_channel(spec, false) {
            bind_channel(Arc::clone(&channel), events, false);
            *reliable.lock().unwrap() = Some(channel);
        } else if label == CHANNEL_LATEST && acceptable_channel(spec, true) {
            bind_channel(Arc::clone(&channel), events, true);
            *latest.lock().unwrap() = Some(channel);
        }
    }

    async fn set_remote(pc: &RTCPeerConnection, desc: &SessionDesc) -> Result<(), MeshError> {
        let remote = if desc.kind == "offer" {
            RTCSessionDescription::offer(desc.sdp.clone())
        } else {
            RTCSessionDescription::answer(desc.sdp.clone())
        }
        .map_err(|_| MeshError::InvalidDescription)?;
        pc.set_remote_description(remote)
            .await
            .map_err(|_| MeshError::InvalidDescription)
    }

    async fn add_candidate(
        pc: &RTCPeerConnection,
        candidate: Option<IceCandidate>,
    ) -> Result<(), MeshError> {
        let Some(candidate) = candidate else {
            return Ok(());
        };
        pc.add_ice_candidate(RTCIceCandidateInit {
            candidate: candidate.candidate,
            sdp_mid: candidate.sdp_mid,
            sdp_mline_index: candidate.sdp_m_line_index,
            username_fragment: candidate.username_fragment,
        })
        .await
        .map_err(|_| MeshError::InvalidCandidate)
    }

    async fn create_answer(
        pc: &RTCPeerConnection,
        local_sdp: &Arc<Mutex<String>>,
    ) -> Result<String, MeshError> {
        let answer = pc
            .create_answer(None)
            .await
            .map_err(|_| MeshError::WebrtcUnavailable)?;
        pc.set_local_description(answer.clone())
            .await
            .map_err(|_| MeshError::WebrtcUnavailable)?;
        if let Ok(mut slot) = local_sdp.lock() {
            *slot = answer.sdp.clone();
        }
        Ok(answer.sdp)
    }

    async fn send_channel(
        channel: Option<&Arc<RTCDataChannel>>,
        bytes: &[u8],
        buffer_limit: usize,
    ) -> Result<(), MeshError> {
        let Some(channel) = channel else {
            return Err(MeshError::Closed);
        };
        // RTC owns the send queue and releases it when SCTP acknowledges data.
        // The scripted counters represent a different, caller-drained queue.
        if channel.buffered_amount().await.saturating_add(bytes.len()) > buffer_limit {
            return Err(MeshError::Transport(TransportError::QueueFull));
        }
        channel
            .send(&Bytes::copy_from_slice(bytes))
            .await
            .map(|_| ())
            .map_err(|_| MeshError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room_clock::{self, ManualClock, OWNER_LIVENESS};
    use crate::room_transport::{self, IceServer, MAX_SEATS, MIN_SEATS};

    fn stun_ice() -> IceConfig {
        IceConfig {
            ice_servers: vec![IceServer {
                urls: vec!["stun:stun.example.invalid".into()],
                username: None,
                credential: None,
            }],
            relay_only: false,
            expires_at: None,
        }
    }

    fn turn_ice() -> IceConfig {
        IceConfig {
            ice_servers: vec![IceServer {
                urls: vec!["turn:relay.example.invalid".into()],
                username: Some("u".into()),
                credential: Some("c".into()),
            }],
            relay_only: true,
            expires_at: Some(60_000),
        }
    }

    fn axes(tick: u64, count: u8) -> Vec<i32> {
        let mut out = Vec::new();
        for seat in 0..count {
            out.push(((tick as i32 + seat as i32) % 2001) - 1000);
            out.push(-((tick as i32) % 1001));
            out.push(seat as i32);
            out.push((tick % 1001) as i32);
        }
        out
    }

    fn history(first: u64, tick: u64, count: u8) -> BTreeMap<u64, Vec<i32>> {
        let mut map = BTreeMap::new();
        for at in first..=tick {
            map.insert(at, axes(at, count));
        }
        map
    }

    fn report(tick: u64, count: u8, first: u64) -> String {
        make_report(tick, &history(first, tick, count), &BTreeMap::new(), count).unwrap()
    }

    fn election_reports() -> BTreeMap<u8, String> {
        let mut reports = BTreeMap::new();
        reports.insert(1, report(30, 3, 1));
        reports.insert(2, report(35, 3, 1));
        reports
    }

    #[test]
    fn reliable_and_latest_limits_match_peer_link() {
        assert_eq!(MAX_FRAME_BYTES, 65_536);
        assert_eq!(MAX_PENDING_SIGNALS, 64);
        assert!(reliable_channel(ChannelReliability::reliable()));
        assert!(!reliable_channel(ChannelReliability {
            ordered: false,
            max_retransmits: None,
            max_packet_lifetime: None,
        }));
        assert!(latest_channel(ChannelReliability::latest()));
        assert!(latest_channel(ChannelReliability::latest_lifetime()));
        assert!(!latest_channel(ChannelReliability {
            ordered: false,
            max_retransmits: None,
            max_packet_lifetime: None,
        }));
        assert!(!latest_channel(ChannelReliability {
            ordered: true,
            max_retransmits: Some(0),
            max_packet_lifetime: None,
        }));
        assert!(acceptable_channel(ChannelReliability::reliable(), false));
        assert!(!acceptable_channel(ChannelReliability::latest(), false));

        let mut link = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        link.start(false).unwrap();
        assert_eq!(link.reliable_spec(), Some(ChannelReliability::reliable()));
        assert_eq!(link.latest_spec(), Some(ChannelReliability::latest()));
        assert!(link
            .on_channel_open(
                CHANNEL_RELIABLE,
                ChannelReliability {
                    ordered: false,
                    max_retransmits: None,
                    max_packet_lifetime: None,
                }
            )
            .is_err());

        let mut ok = PeerLink::new(
            false,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        ok.start(false).unwrap();
        ok.on_channel_open(CHANNEL_RELIABLE, ChannelReliability::reliable())
            .unwrap();
        ok.on_channel_open(CHANNEL_LATEST, ChannelReliability::latest_lifetime())
            .unwrap();
        assert!(ok.opened());
        ok.set_buffer_limit(4);
        assert!(ok.send(&[1, 2, 3, 4], false));
        assert!(!ok.send(&[5], false));
        assert!(ok.send(&[6, 7, 8, 9], true));
        assert!(!ok.send(&[1], true));
        assert!(!ok.send(&vec![0; MAX_FRAME_BYTES + 1], false));
        assert!(validate_link_frame(&vec![0; MAX_FRAME_BYTES]).is_ok());
        assert_eq!(
            validate_link_frame(&vec![0; MAX_FRAME_BYTES + 1]),
            Err(MeshError::OversizedFrame)
        );
        assert!(ok.on_frame(&vec![1; MAX_FRAME_BYTES + 1], false).is_err());
        assert!(ok.closed());

        let mut queued = PeerLink::new(
            false,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        queued.start(false).unwrap();
        for _ in 0..MAX_PENDING_SIGNALS {
            queued.pending_signals = MAX_PENDING_SIGNALS;
        }
        queued.pending_signals = MAX_PENDING_SIGNALS;
        assert_eq!(
            queued.receive_text("rtc:{\"candidate\":null}", false),
            Err(MeshError::SignalOverflow)
        );
        assert!(queued.closed());
        assert_eq!(room_transport::SIGNAL_QUEUE, 64);
        assert_eq!(room_transport::PEER_LINK_MAX_FRAME, 65_536);
    }

    #[test]
    fn two_seat_direct_falls_back_to_wss_relay() {
        let clock = ManualClock::new();
        let mut creator = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: false },
            &clock,
        );
        creator.start().unwrap();
        assert_eq!(creator.phase(), TwoSeatPhase::Relay);
        assert_eq!(creator.route(), Some(RouteKind::Relay));
        assert!(creator.admission_open());
        assert!(creator
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, MeshCommand::SendSignal { text, .. } if text == "relay")));

        let clock = ManualClock::new();
        let mut pending = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        pending.start().unwrap();
        assert_eq!(pending.phase(), TwoSeatPhase::Negotiating);
        clock.advance_ms(DIRECT_FALLBACK_MS - 1);
        pending.on_wakeup().unwrap();
        assert_eq!(pending.phase(), TwoSeatPhase::Negotiating);
        clock.advance_ms(1);
        pending.on_wakeup().unwrap();
        assert_eq!(pending.phase(), TwoSeatPhase::Relay);
        assert_eq!(pending.route(), Some(RouteKind::Relay));

        let clock = ManualClock::new();
        let mut guest = TwoSeatLink::new(
            false,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        guest.start().unwrap();
        guest.on_rtc_failed().unwrap();
        assert_eq!(guest.route(), Some(RouteKind::Relay));
        assert!(guest
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, MeshCommand::SendSignal { text, .. } if text == "fallback")));

        let clock = ManualClock::new();
        let mut live = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        live.start().unwrap();
        live.on_channels_open().unwrap();
        live.receive_signal("ready").unwrap();
        assert_eq!(live.phase(), TwoSeatPhase::Direct);
        assert!(!live.admission_open());
        live.note_peer_activity().unwrap();
        clock.advance_ms(room_clock::LIVENESS_MS);
        live.on_wakeup().unwrap();
        assert_eq!(live.phase(), TwoSeatPhase::Closed);
        assert_eq!(live.next_wakeup(), None);
    }

    #[test]
    fn standalone_grid_requires_direct_stun_only_mesh() {
        assert!(stun_only_servers(&IceConfig::lan()));
        assert!(stun_only_servers(&stun_ice()));
        assert!(!stun_only_servers(&turn_ice()));
        let mut creds = stun_ice();
        creds.ice_servers[0].username = Some("u".into());
        creds.ice_servers[0].credential = Some("c".into());
        assert!(!stun_only_servers(&creds));
        assert!(validate_standalone_grid(4, true, &stun_ice(), 0, false).is_ok());
        assert_eq!(
            validate_standalone_grid(4, true, &turn_ice(), 0, false),
            Err(MeshError::StandaloneRequired)
        );
        assert_eq!(
            validate_standalone_grid(4, false, &stun_ice(), 0, false),
            Err(MeshError::StandaloneRequired)
        );
        assert_eq!(
            validate_standalone_grid(2, true, &stun_ice(), 0, false),
            Err(MeshError::StandaloneRequired)
        );
        assert_eq!(
            validate_standalone_grid(4, true, &stun_ice(), 1, false),
            Err(MeshError::StandaloneRequired)
        );
        assert!(is_direct_stun_candidate(
            "candidate:1 1 UDP 1 192.168.0.5 9 typ host"
        ));
        assert!(is_direct_stun_candidate(
            "candidate:2 1 UDP 1 203.0.113.8 9 typ srflx raddr 192.168.0.5 rport 9"
        ));
        assert!(!is_direct_stun_candidate(
            "candidate:3 1 UDP 1 198.51.100.9 9 typ relay raddr 192.168.0.5 rport 9"
        ));

        let clock = ManualClock::new();
        assert!(GridMesh::new(
            4,
            1,
            turn_ice(),
            &clock,
            LinkDriver::Scripted { succeed: true }
        )
        .is_err());
        let mut mesh = GridMesh::new(
            4,
            1,
            stun_ice(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        mesh.start_relay().unwrap();
        assert_eq!(mesh.phase(), GridPhase::Relay);
        for seat in 0..4 {
            mesh.admit(seat).unwrap();
        }
        mesh.begin_mesh(0, 0b1111).unwrap();
        assert_eq!(mesh.phase(), GridPhase::Meshing);
        let relay_ice = encode_grid_rtc(&LinkSignal::Candidate(Some(IceCandidate {
            candidate: "candidate:3 1 UDP 1 198.51.100.9 9 typ relay".into(),
            sdp_mid: Some("0".into()),
            sdp_m_line_index: Some(0),
            username_fragment: None,
        })))
        .unwrap();
        mesh.receive_edge_signal(0, &relay_ice).unwrap();
        clock.advance_ms(MESH_MS - 1);
        mesh.on_wakeup().unwrap();
        assert_eq!(mesh.phase(), GridPhase::Meshing);
        clock.advance_ms(1);
        mesh.on_wakeup().unwrap();
        assert_eq!(mesh.phase(), GridPhase::Relay);
        assert!(mesh.admission_open());
    }

    #[test]
    fn mesh_commit_drops_admission() {
        let clock = ManualClock::new();
        let mut mesh = GridMesh::new(
            3,
            0,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        mesh.start_relay().unwrap();
        mesh.admit(0).unwrap();
        mesh.admit(1).unwrap();
        mesh.admit(2).unwrap();
        mesh.begin_mesh(0, 0b111).unwrap();
        mesh.on_edge_open(1).unwrap();
        assert!(mesh.admission_open());
        mesh.on_edge_open(2).unwrap();
        assert_eq!(mesh.phase(), GridPhase::Direct);
        assert!(!mesh.admission_open());
        assert_eq!(mesh.admit(2), Err(MeshError::AdmissionClosed));
        assert!(mesh
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, MeshCommand::CloseAdmission)));
        let events = mesh.drain_events();
        assert!(events
            .iter()
            .any(|event| matches!(event, MeshEvent::AdmissionDropped)));
        assert!(events
            .iter()
            .any(|event| matches!(event, MeshEvent::Route(RouteKind::Direct))));
    }

    #[test]
    fn survival_vote_round_trip_and_rejects_malformed() {
        let report = report(0, 3, 1);
        let encoded = encode_vote(6, &report).unwrap();
        assert!(encoded.starts_with("vote:6:"));
        let parsed = parse_vote(&encoded).unwrap();
        assert_eq!(parsed.members, 6);
        assert_eq!(parsed.report, report);
        assert_eq!(encode_vote(0, &report), Err(MeshError::InvalidVote));
        assert!(parse_vote("vote:06:0::").is_err());
        assert!(parse_vote("vote:0:0::").is_err());
        assert!(parse_vote("away").is_err());
        assert!(parse_vote(&format!("vote:6:{}", "x".repeat(8201))).is_err());
        let genesis = parse_vote("vote:6:0::").unwrap();
        assert_eq!(genesis.members, 6);
        assert_eq!(genesis.report, "0::");
    }

    #[test]
    fn elect_grid_is_deterministic_and_breaks_ties_clockwise() {
        let reports = election_reports();
        let first = elect_grid(3, 0b111, 0, 0b110, &reports, false).unwrap();
        let second = elect_grid(3, 0b111, 0, 0b110, &reports, false).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.owner, 1);
        assert_eq!(first.tick, 35);
        assert_eq!(first.rows, history(31, 35, 3));

        let kept = elect_grid(3, 0b111, 2, 0b110, &reports, false).unwrap();
        assert_eq!(kept.owner, 2);

        let mut wrap = BTreeMap::new();
        wrap.insert(0, report(30, 3, 1));
        wrap.insert(1, report(30, 3, 1));
        let wrapped = elect_grid(3, 0b111, 2, 0b011, &wrap, false).unwrap();
        assert_eq!(wrapped.owner, 0);

        let empty = report(0, 3, 1);
        let mut genesis = BTreeMap::new();
        genesis.insert(1, empty.clone());
        genesis.insert(2, empty);
        let zero = elect_grid(3, 0b111, 0, 0b110, &genesis, false).unwrap();
        assert_eq!(
            zero,
            ElectionResult {
                owner: 1,
                tick: 0,
                rows: BTreeMap::new()
            }
        );

        let mut minority = BTreeMap::new();
        minority.insert(1, report(0, 3, 1));
        minority.insert(2, report(0, 3, 1));
        assert_eq!(
            elect_grid(4, 0b1111, 0, 0b110, &minority, false),
            Err(MeshError::MissingQuorum)
        );

        let mut branch = BTreeMap::new();
        branch.insert(0, report(30, 4, 1));
        branch.insert(1, report(35, 4, 1));
        assert!(elect_grid(4, 0b1111, 0, 0b0011, &branch, false).is_err());
        let split = elect_grid(4, 0b1111, 0, 0b0011, &branch, true).unwrap();
        assert_eq!(split.owner, 0);
        assert_eq!(split.tick, 35);

        let mut solo = BTreeMap::new();
        solo.insert(1, report(12, 3, 1));
        assert_eq!(
            elect_grid(3, 0b111, 0, 0b010, &solo, true).unwrap().owner,
            1
        );
        assert!(elect_grid(3, 0b111, 0, 0b010, &solo, false).is_err());
    }

    #[test]
    fn dead_peer_eviction_uses_room_clock() {
        let clock = ManualClock::new();
        let mut mesh = GridMesh::new(
            3,
            1,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        mesh.start_relay().unwrap();
        mesh.admit(0).unwrap();
        mesh.admit(1).unwrap();
        mesh.admit(2).unwrap();
        mesh.begin_mesh(0, 0b111).unwrap();
        mesh.on_edge_open(0).unwrap();
        mesh.on_edge_open(2).unwrap();
        assert_eq!(mesh.phase(), GridPhase::Direct);
        mesh.note_peer_activity(0).unwrap();
        mesh.note_peer_activity(2).unwrap();
        clock.advance_ms(room_clock::OWNER_LIVENESS_MS);
        mesh.on_wakeup().unwrap();
        assert_eq!(mesh.mask() & 1, 0);
        assert!(mesh
            .drain_events()
            .iter()
            .any(|event| matches!(event, MeshEvent::Dropped { seat: 0 })));

        let clock = ManualClock::new();
        let mut live = GridMesh::new(
            3,
            0,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        live.start_relay().unwrap();
        live.begin_mesh(0, 0b111).unwrap();
        live.on_edge_open(1).unwrap();
        live.on_edge_open(2).unwrap();
        live.note_peer_activity(1).unwrap();
        live.note_peer_activity(2).unwrap();
        clock.advance_ms(room_clock::LIVENESS_MS - 1);
        live.on_wakeup().unwrap();
        assert_eq!(live.mask() & (1 << 1), 1 << 1);
        clock.advance_ms(1);
        live.on_wakeup().unwrap();
        assert_eq!(live.mask() & (1 << 1), 0);
        assert_eq!(live.phase(), GridPhase::Direct);

        let report_a = report(0, 3, 1);
        let mut votes = BTreeMap::new();
        votes.insert(
            1,
            parse_vote(&encode_vote(0b110, &report_a).unwrap()).unwrap(),
        );
        votes.insert(
            2,
            parse_vote(&encode_vote(0b110, &report_a).unwrap()).unwrap(),
        );
        let elected = tally_votes(3, 0b111, 0, 1, &votes, false).unwrap();
        assert_eq!(elected.owner, 1);
        live.apply_election(&elected).unwrap();
        assert_eq!(live.owner(), 1);
        assert_eq!(
            live.next_wakeup().is_some() || live.phase() == GridPhase::Direct,
            true
        );
        let _ = OWNER_LIVENESS;
        let _ = MAX_SEATS;
        let _ = MIN_SEATS;
        let _ = Role::Initiator;
    }

    #[test]
    fn ice_config_and_roles_match_transport_bounds() {
        assert_eq!(MIN_SEATS, 2);
        assert_eq!(MAX_SEATS, 8);
        assert!(validate_ice_config(&stun_ice(), 0).is_ok());
        assert!(validate_ice_config(&turn_ice(), 0).is_ok());
        assert!(validate_ice_config(&IceConfig::lan(), 0).is_ok());
        assert!(has_turn(&turn_ice()));
        assert!(!has_turn(&stun_ice()));
        let offerer = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        let answerer = PeerLink::new(
            false,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        assert_eq!(offerer.role(), Role::Initiator);
        assert_eq!(answerer.role(), Role::Responder);
        assert!(offerer.role().initiator());
        assert!(!answerer.role().initiator());
    }

    #[test]
    fn reliable_packet_sequencing_rejects_gaps_and_replays() {
        let mut outbound = PacketSeq::new();
        let mut inbound = PacketSeq::new();
        let first = outbound.stamp(b"alpha").unwrap();
        let second = outbound.stamp(b"bravo").unwrap();
        assert_eq!(outbound.next_out(), 3);
        assert_eq!(inbound.accept(&first).unwrap(), b"alpha");
        assert_eq!(inbound.accept(&first), Err(MeshError::InvalidSignal));
        assert_eq!(inbound.accept(&second).unwrap(), b"bravo");
        assert_eq!(inbound.next_in(), 3);
        assert_eq!(inbound.accept(b"short"), Err(MeshError::InvalidSignal));
        assert_eq!(
            outbound.stamp(&vec![0; MAX_FRAME_BYTES]),
            Err(MeshError::OversizedFrame)
        );

        let mut link = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        link.start(false).unwrap();
        link.on_channel_open(CHANNEL_RELIABLE, ChannelReliability::reliable())
            .unwrap();
        link.on_channel_open(CHANNEL_LATEST, ChannelReliability::latest())
            .unwrap();
        assert_eq!(link.reliable_seq(), 1);
        assert!(link.send(b"seq", false));
        assert_eq!(link.reliable_seq(), 2);
        assert!(link.send(b"latest", true));
        assert_eq!(link.reliable_seq(), 2);
    }

    #[cfg(feature = "native-rooms")]
    fn exchange_native_signals(offerer: &mut PeerLink, answerer: &mut PeerLink) {
        loop {
            let mut moved = false;
            for signal in offerer.drain_signals() {
                moved = true;
                answerer.receive_text(&signal, false).unwrap();
            }
            for signal in answerer.drain_signals() {
                moved = true;
                offerer.receive_text(&signal, false).unwrap();
            }
            if !moved {
                break;
            }
        }
    }

    #[cfg(feature = "native-rooms")]
    fn wait_native_pair(
        offerer: &PeerLink,
        answerer: &PeerLink,
        join: &EventWait,
        deadline: Instant,
    ) {
        if offerer.events_pending() || answerer.events_pending() {
            return;
        }
        let seen = join.generation();
        if offerer.events_pending() || answerer.events_pending() {
            return;
        }
        join.wait_after(seen, Some(deadline));
    }

    #[cfg(feature = "native-rooms")]
    #[test]
    fn native_peer_link_negotiates_and_transfers_frames() {
        let mut offerer = PeerLink::new(true, IceConfig::lan(), false, LinkDriver::Native);
        let mut answerer = PeerLink::new(false, IceConfig::lan(), false, LinkDriver::Native);
        let join = EventWait::new();
        offerer.attach_wait(&join);
        answerer.attach_wait(&join);
        offerer.start(false).expect("native offerer");
        answerer.start(false).expect("native answerer");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut offerer_open = false;
        let mut answerer_open = false;
        while Instant::now() < deadline {
            offerer.pump().unwrap();
            answerer.pump().unwrap();
            exchange_native_signals(&mut offerer, &mut answerer);
            offerer_open = offerer.opened()
                || offerer
                    .drain_events()
                    .iter()
                    .any(|event| matches!(event, MeshEvent::Open));
            answerer_open = answerer.opened()
                || answerer
                    .drain_events()
                    .iter()
                    .any(|event| matches!(event, MeshEvent::Open));
            if offerer.opened() && answerer.opened() {
                offerer_open = true;
                answerer_open = true;
                break;
            }
            wait_native_pair(&offerer, &answerer, &join, deadline);
        }
        assert!(
            offerer_open && answerer_open,
            "native channels did not open"
        );
        assert!(offerer.send(b"reliable-native", false));
        assert!(offerer.send(b"latest-native", true));
        let receive_deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_reliable = false;
        let mut saw_latest = false;
        while Instant::now() < receive_deadline && !(saw_reliable && saw_latest) {
            answerer.pump().unwrap();
            for event in answerer.drain_events() {
                if let MeshEvent::Frame { bytes, latest } = event {
                    if !latest && bytes == b"reliable-native" {
                        saw_reliable = true;
                    }
                    if latest && bytes == b"latest-native" {
                        saw_latest = true;
                    }
                }
            }
            if saw_reliable && saw_latest {
                break;
            }
            answerer.wait_for_events(Some(receive_deadline));
        }
        assert!(saw_reliable, "reliable native frame missing");
        assert!(saw_latest, "latest native frame missing");
        let mut payload = vec![0; 4096];
        for n in 0..=DEFAULT_BUFFERED_BYTES / payload.len() {
            payload[0] = n as u8;
            assert!(
                offerer.send(&payload, false),
                "healthy channel rejected frame {n}"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if answerer.drain_events().iter().any(|event| {
                    matches!(event, MeshEvent::Frame { bytes, latest: false } if bytes == &payload)
                }) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "sustained native frame {n} missing"
                );
                answerer.wait_for_events(Some(deadline));
            }
        }
        offerer.set_buffer_limit(1024);
        assert!(!offerer.send(&payload, false));
        assert!(offerer.opened());
        offerer.close();
        answerer.close();
    }

    #[test]
    fn peer_link_enforces_room_policy_and_stale_generation() {
        let mut direct = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        direct.set_policy(RoomPolicy::DirectOnly);
        direct.start(false).unwrap();
        let relay = encode_rendezvous_rtc(&LinkSignal::Candidate(Some(IceCandidate {
            candidate: "candidate:3 1 UDP 1 198.51.100.9 9 typ relay".into(),
            sdp_mid: Some("0".into()),
            sdp_m_line_index: Some(0),
            username_fragment: None,
        })))
        .unwrap();
        let offer = direct.drain_signals();
        assert!(!offer.is_empty());
        let mut answerer = PeerLink::new(
            false,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        answerer.set_policy(RoomPolicy::DirectOnly);
        answerer.start(false).unwrap();
        answerer.receive_text(&offer[0], false).unwrap();
        answerer.receive_text(&relay, false).unwrap();
        assert!(!answerer.closed());

        let mut gated = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        gated.set_signaling_allowed(false);
        assert_eq!(gated.start(false), Err(MeshError::SignalingBeforePermission));

        let mut server = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        server.set_policy(RoomPolicy::ServerOnly);
        assert_eq!(server.start(false), Err(MeshError::RelayRequired));

        let mut live = PeerLink::new(
            true,
            IceConfig::lan(),
            false,
            LinkDriver::Scripted { succeed: true },
        );
        live.start(false).unwrap();
        live.on_channel_open(CHANNEL_RELIABLE, ChannelReliability::reliable())
            .unwrap();
        live.on_channel_open(CHANNEL_LATEST, ChannelReliability::latest())
            .unwrap();
        assert!(live.send(b"ok", false));
        live.set_generation(2).unwrap();
        assert!(!live.send_at(b"old", false, 1));
        assert_eq!(
            live.receive_text_at("rtc:{\"candidate\":null}", false, 1),
            Err(MeshError::StaleGeneration)
        );
        assert_eq!(live.set_generation(1), Err(MeshError::StaleGeneration));
    }

    #[test]
    fn two_seat_policy_direct_only_fails_closed_and_server_only_relays() {
        let clock = ManualClock::new();
        let mut direct = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        direct.set_policy(RoomPolicy::DirectOnly);
        direct.start().unwrap();
        assert_eq!(direct.phase(), TwoSeatPhase::Negotiating);
        clock.advance_ms(DIRECT_FALLBACK_MS);
        assert_eq!(direct.on_wakeup(), Err(MeshError::InvalidRelayPolicy));
        assert_eq!(direct.phase(), TwoSeatPhase::Closed);
        assert_ne!(direct.route(), Some(RouteKind::Relay));
        assert!(!direct
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, MeshCommand::SendSignal { text, .. } if text == "relay")));

        let clock = ManualClock::new();
        let mut failed = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: false },
            &clock,
        );
        failed.set_policy(RoomPolicy::DirectOnly);
        assert_eq!(failed.start(), Err(MeshError::InvalidRelayPolicy));
        assert_ne!(failed.route(), Some(RouteKind::Relay));

        let clock = ManualClock::new();
        let mut server = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        server.set_policy(RoomPolicy::ServerOnly);
        server.start().unwrap();
        assert_eq!(server.phase(), TwoSeatPhase::Relay);
        assert_eq!(server.route(), Some(RouteKind::Relay));
        assert!(server
            .drain_commands()
            .iter()
            .any(|cmd| matches!(cmd, MeshCommand::SendSignal { text, .. } if text == "relay")));

        let clock = ManualClock::new();
        let mut overridden = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        overridden
            .set_member_policy(1, RoomPolicy::ServerOnly)
            .unwrap();
        overridden.start().unwrap();
        assert_eq!(overridden.phase(), TwoSeatPhase::Relay);
        assert_eq!(overridden.policy(), RoomPolicy::ServerOnly);

        let clock = ManualClock::new();
        let mut mixed = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        mixed.set_policy(RoomPolicy::DirectOnly);
        assert_eq!(
            mixed.set_member_policy(1, RoomPolicy::ServerOnly),
            Err(MeshError::Policy(PolicyError::IncompatibleDirectAndServer))
        );
    }

    #[test]
    fn two_seat_owner_migration_rejects_stale_events_and_route_failure() {
        let clock = ManualClock::new();
        let mut live = TwoSeatLink::new(
            true,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        live.start().unwrap();
        live.on_channels_open().unwrap();
        live.receive_signal("ready").unwrap();
        assert_eq!(live.phase(), TwoSeatPhase::Direct);
        assert_eq!(live.owner(), 0);
        assert_eq!(live.generation(), 1);
        assert!(live
            .drain_events()
            .iter()
            .any(|event| matches!(event, MeshEvent::Host { seat: 0, generation: 1, .. })));

        live.migrate_owner(1, 2, 12).unwrap();
        assert_eq!(live.owner(), 1);
        assert_eq!(live.generation(), 2);
        assert_eq!(
            live.accept_host_event(0, 1, 12),
            Err(MeshError::StaleGeneration)
        );
        assert_eq!(
            live.receive_signal_at("ready", 1),
            Err(MeshError::StaleGeneration)
        );
        assert!(!live.send_at(b"late", false, 1));
        assert_eq!(
            live.migrate_owner(0, 2, 13),
            Err(MeshError::StaleGeneration)
        );
        live.receive_signal("host:1:2:14").unwrap();
        assert_eq!(live.generation(), 2);

        let stale_route = live.route_generation();
        live.note_route_failed(stale_route).unwrap();
        assert_eq!(live.phase(), TwoSeatPhase::Closed);
        assert_eq!(
            live.note_route_failed(stale_route + 7),
            Err(MeshError::StaleRoute)
        );

        let clock = ManualClock::new();
        let mut guest = TwoSeatLink::new(
            false,
            IceConfig::lan(),
            LinkDriver::Scripted { succeed: true },
            &clock,
        );
        guest.start().unwrap();
        guest.on_channels_open().unwrap();
        guest.receive_signal("direct").unwrap();
        assert_eq!(guest.phase(), TwoSeatPhase::Direct);
        assert_eq!(guest.owner(), 0);
        clock.advance_ms(room_clock::OWNER_LIVENESS_MS);
        guest.on_wakeup().unwrap();
        assert_eq!(guest.owner(), 1);
        assert_eq!(guest.generation(), 2);
        assert_eq!(guest.phase(), TwoSeatPhase::Direct);
        assert_eq!(
            guest.note_route_failed(0),
            Ok(())
        );
        assert_eq!(guest.phase(), TwoSeatPhase::Closed);
    }

    #[test]
    fn mesh_direct_only_never_falls_back_to_relay() {
        let clock = ManualClock::new();
        let mut mesh = GridMesh::new(
            3,
            0,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        mesh.set_policy(RoomPolicy::DirectOnly);
        assert_eq!(mesh.start_relay(), Err(MeshError::InvalidRelayPolicy));
        mesh.begin_mesh(0, 0b111).unwrap();
        assert_eq!(mesh.phase(), GridPhase::Meshing);
        clock.advance_ms(MESH_MS);
        assert_eq!(mesh.on_wakeup(), Err(MeshError::InvalidRelayPolicy));
        assert_eq!(mesh.phase(), GridPhase::Closed);
        assert!(!mesh
            .drain_events()
            .iter()
            .any(|event| matches!(event, MeshEvent::Route(RouteKind::Relay))));

        let clock = ManualClock::new();
        let mut server = GridMesh::new(
            3,
            0,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        server.set_policy(RoomPolicy::ServerOnly);
        server.start_relay().unwrap();
        assert_eq!(server.phase(), GridPhase::Relay);
        assert_eq!(
            server.begin_mesh(0, 0b111),
            Err(MeshError::InvalidRelayPolicy)
        );
        assert_eq!(server.phase(), GridPhase::Relay);

        let clock = ManualClock::new();
        let mut live = GridMesh::new(
            3,
            1,
            IceConfig::lan(),
            &clock,
            LinkDriver::Scripted { succeed: true },
        )
        .unwrap();
        live.start_relay().unwrap();
        live.begin_mesh(0, 0b111).unwrap();
        live.on_edge_open(0).unwrap();
        live.on_edge_open(2).unwrap();
        assert_eq!(live.generation(), 1);
        live.migrate_owner(1, 2, 9).unwrap();
        assert_eq!(live.owner(), 1);
        assert_eq!(
            live.accept_host_event(0, 1, 9),
            Err(MeshError::StaleGeneration)
        );
        assert_eq!(
            live.receive_edge_signal_at(0, "grid:{}", 1),
            Err(MeshError::StaleGeneration)
        );
        let route = live.route_generation();
        live.note_route_failed(route).unwrap();
        assert_eq!(live.phase(), GridPhase::Closed);
        assert_eq!(
            live.note_route_failed(route + 7),
            Err(MeshError::StaleRoute)
        );
    }
}
