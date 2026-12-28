//! Server-authoritative Arena Protobuf v1 transport adapter.
//!
//! [`ArenaAdapter`] negotiates `arena.protobuf.v1`, keeps one fresh
//! [`arena_wire::Codec`] per connection, and reuses [`crate::Session`]
//! sequencing (open/input/receive, 32 pending commands, unacked reconnect
//! replay). Ordered authority frames are delivered to the caller so local
//! prediction stays a separate consumer. Ticket renewal stays caller-owned.
//!
//! With `native-rooms`, [`io::ArenaSession`] drives a real WebSocket:
//! Internet WSS uses Mozilla WebPKI by default and optional pinned roots,
//! the handshake must select `arena.protobuf.v1`, and reconnect replay is
//! written back onto the socket. `arena-protobuf` alone keeps this module
//! sans-I/O and does not pull Tokio or Tungstenite.

#[cfg(not(feature = "arena-protobuf"))]
compile_error!("room_arena requires the arena-protobuf feature");

use crate::{Session, Update};
use serde_json::{json, Value};
use std::fmt;

/// Arena Protobuf v1 WebSocket subprotocol.
pub const ARENA_PROTOBUF: &str = arena_wire::PROTOBUF;
/// Arena JSON v1 WebSocket subprotocol. Strict mode never selects it.
pub const ARENA_JSON: &str = arena_wire::JSON;
/// First-party strict offer: Protobuf only, no JSON downgrade.
pub const STRICT_PROTOCOLS: &[&str] = &[ARENA_PROTOBUF];
/// Browser `encoding: "auto"` offer order. This adapter still requires Protobuf.
pub const AUTO_PROTOCOLS: &[&str] = &[ARENA_PROTOBUF, ARENA_JSON];
/// Client Arena frames (`docs/wire.md`).
pub const CLIENT_MAX_FRAME: usize = 16 * 1024;
/// Server Arena frames (`docs/wire.md`).
pub const SERVER_MAX_FRAME: usize = 8 * 1024 * 1024;
/// Session pending window from [`crate::Session`].
pub const PENDING_CAP: usize = 32;
/// Arena auth protocol. Encoding is independent of this number.
pub const AUTH_PROTOCOL: u64 = 1;
const MAX_SEQ: u64 = 9_007_199_254_740_991;

/// Adapter encoding offer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Encoding {
    /// Offer only `arena.protobuf.v1`. JSON selection is rejected.
    #[default]
    StrictProtobuf,
    /// Offer Protobuf then JSON. This adapter still requires Protobuf bytes.
    Auto,
}

/// Adapter failure. Sequence, size, and protocol violations fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArenaError {
    Inactive,
    ProtocolMismatch,
    Unnegotiated,
    NotReady,
    SchemaRequired,
    SchemaMismatch,
    WrongMatch,
    WrongRelease,
    InvalidAuth,
    InvalidFrame,
    InvalidSeq,
    InvalidTick,
    InvalidAck,
    EmptyFrame,
    OversizedFrame,
    TextRejected,
    InputWindowFull,
    Rejected,
    Closed,
    InvalidUrl,
    ConnectFailed,
    TlsFailed,
}

impl fmt::Display for ArenaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inactive => "inactive seat",
            Self::ProtocolMismatch => "protocol mismatch",
            Self::Unnegotiated => "unnegotiated socket",
            Self::NotReady => "wait for synchronization",
            Self::SchemaRequired => "schema required",
            Self::SchemaMismatch => "schema mismatch",
            Self::WrongMatch => "wrong match",
            Self::WrongRelease => "wrong release",
            Self::InvalidAuth => "invalid auth",
            Self::InvalidFrame => "invalid arena frame",
            Self::InvalidSeq => "invalid sequence",
            Self::InvalidTick => "invalid tick",
            Self::InvalidAck => "invalid ack",
            Self::EmptyFrame => "empty frame",
            Self::OversizedFrame => "oversized frame",
            Self::TextRejected => "text frame rejected",
            Self::InputWindowFull => "input window full",
            Self::Rejected => "arena rejected frame",
            Self::Closed => "adapter closed",
            Self::InvalidUrl => "invalid arena url",
            Self::ConnectFailed => "arena connect failed",
            Self::TlsFailed => "arena tls failed",
        })
    }
}

impl std::error::Error for ArenaError {}

/// Kind of ordered authority frame delivered to callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    Schema,
    State,
    Ack,
    Finished,
    Signal,
    Reaction,
}

/// One decoded authority event. Prediction consumes this; it is not applied here.
#[derive(Debug, PartialEq)]
pub struct AuthorityFrame {
    pub kind: AuthorityKind,
    pub frame: Value,
    pub view: Option<Value>,
    pub result: Option<Value>,
    pub tick: Option<u64>,
    pub processed_ack: Option<u64>,
    pub ack: Option<u64>,
    /// Encoded unacked inputs to send in order after the first sync of a connection.
    pub resend: Vec<Vec<u8>>,
    pub update: Update,
}

/// Server-authoritative Protobuf v1 adapter for one seat.
pub struct ArenaAdapter {
    match_id: String,
    release: Option<String>,
    expected_schema: Option<Value>,
    accepted_schema: Option<Value>,
    encoding: Encoding,
    selected: Option<&'static str>,
    session: Session,
    codec: Option<arena_wire::Codec>,
    generation: u64,
    authed: bool,
    schema_ok: bool,
    synced: bool,
    finished: bool,
    closed: bool,
    last_processed: Option<u64>,
    last_input_seq: u64,
}

impl ArenaAdapter {
    pub fn new(match_id: impl Into<String>) -> Self {
        Self::with_options(match_id, None, None, Encoding::StrictProtobuf)
    }

    pub fn with_release(match_id: impl Into<String>, release: impl Into<String>) -> Self {
        Self::with_options(
            match_id,
            Some(release.into()),
            None,
            Encoding::StrictProtobuf,
        )
    }

    pub fn with_options(
        match_id: impl Into<String>,
        release: Option<String>,
        expected_schema: Option<Value>,
        encoding: Encoding,
    ) -> Self {
        let match_id = match_id.into();
        Self {
            session: Session::new(match_id.clone()),
            match_id,
            release,
            expected_schema,
            accepted_schema: None,
            encoding,
            selected: None,
            codec: None,
            generation: 0,
            authed: false,
            schema_ok: false,
            synced: false,
            finished: false,
            closed: false,
            last_processed: None,
            last_input_seq: 0,
        }
    }

    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn selected_protocol(&self) -> Option<&'static str> {
        self.selected
    }

    pub fn is_synced(&self) -> bool {
        self.synced
    }

    pub fn codec_ready(&self) -> bool {
        self.codec.as_ref().is_some_and(arena_wire::Codec::ready)
    }

    /// Offered WebSocket subprotocols. Unnegotiated sockets are rejected later.
    pub fn offer_protocols(&self) -> &'static [&'static str] {
        offer_protocols(self.encoding)
    }

    /// Accept the socket-selected subprotocol. Strict mode never downgrades to JSON.
    pub fn accept_protocol(&mut self, selected: Option<&str>) -> Result<&'static str, ArenaError> {
        self.ensure_open()?;
        let selected = accept_protocol(self.encoding, selected)?;
        self.selected = Some(selected);
        Ok(selected)
    }

    /// Start a new connection after detaching the previous socket callbacks.
    /// Creates a fresh Codec and returns the encoded auth frame.
    pub fn open(&mut self, ticket: &str) -> Result<Vec<u8>, ArenaError> {
        self.ensure_open()?;
        if self.selected != Some(ARENA_PROTOBUF) {
            return Err(if self.selected.is_none() {
                ArenaError::Unnegotiated
            } else {
                ArenaError::ProtocolMismatch
            });
        }
        if ticket.is_empty() {
            return Err(ArenaError::Inactive);
        }
        let auth = self.session.open(ticket).map_err(map_session)?;
        validate_auth(&auth)?;
        self.codec = Some(arena_wire::Codec::default());
        self.authed = false;
        self.schema_ok = false;
        self.synced = false;
        self.last_processed = None;
        let bytes = self.encode_client(&auth)?;
        self.generation = self.generation.saturating_add(1);
        self.authed = true;
        Ok(bytes)
    }

    /// Queue one sequenced input and return its encoded frame.
    pub fn input(&mut self, payload: Value) -> Result<Vec<u8>, ArenaError> {
        self.ensure_live()?;
        if !self.synced || !self.schema_ok {
            return Err(ArenaError::NotReady);
        }
        // Probe-encode before Session consumes a sequence number.
        let probe_seq = self.last_input_seq.saturating_add(1).max(1);
        self.encode_client(&json!({
            "type": "input",
            "seq": probe_seq,
            "payload": payload.clone()
        }))?;
        let frame = self.session.input(payload).map_err(map_session)?;
        let seq = frame["seq"].as_u64().ok_or(ArenaError::InvalidSeq)?;
        if seq == 0 || seq > MAX_SEQ || seq <= self.last_input_seq {
            return Err(ArenaError::InvalidSeq);
        }
        let bytes = self.encode_client(&frame)?;
        self.last_input_seq = seq;
        Ok(bytes)
    }

    /// Encode a signal frame. Authority still owns delivery.
    pub fn signal(&mut self, signal: &str, team_only: bool) -> Result<Vec<u8>, ArenaError> {
        self.ensure_sideband()?;
        if signal.is_empty() {
            return Err(ArenaError::InvalidFrame);
        }
        self.encode_client(&json!({
            "type": "signal",
            "matchId": self.match_id,
            "signal": signal,
            "teamOnly": team_only
        }))
    }

    /// Encode a reaction frame. Authority still owns delivery.
    pub fn react(&mut self, emoji: &str, team_only: bool) -> Result<Vec<u8>, ArenaError> {
        self.ensure_sideband()?;
        if emoji.is_empty() {
            return Err(ArenaError::InvalidFrame);
        }
        self.encode_client(&json!({
            "type": "reaction",
            "matchId": self.match_id,
            "emoji": emoji,
            "teamOnly": team_only
        }))
    }

    /// Encode a scoped leave frame. The bound schema names the match.
    /// Authority still owns the result.
    pub fn leave(&mut self) -> Result<Vec<u8>, ArenaError> {
        self.ensure_live()?;
        if !self.schema_ok {
            return Err(ArenaError::SchemaRequired);
        }
        self.encode_client(&json!({"type":"leave"}))
    }

    /// Protobuf sockets carry binary frames only.
    pub fn receive_text(&mut self, _text: &str) -> Result<AuthorityFrame, ArenaError> {
        self.ensure_live()?;
        Err(ArenaError::TextRejected)
    }

    /// Decode one inbound binary frame and deliver an ordered authority event.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<AuthorityFrame, ArenaError> {
        self.ensure_live()?;
        if !self.authed {
            return Err(ArenaError::InvalidAuth);
        }
        validate_server_frame(bytes)?;
        let codec = self.codec.as_mut().ok_or(ArenaError::Unnegotiated)?;
        let frame = codec.decode(bytes).map_err(|_| ArenaError::InvalidFrame)?;
        self.dispatch(frame)
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.codec = None;
        self.synced = false;
        self.schema_ok = false;
        self.authed = false;
    }

    fn dispatch(&mut self, frame: Value) -> Result<AuthorityFrame, ArenaError> {
        match frame["type"].as_str() {
            Some("schema") => self.on_schema(frame),
            Some("error") => Err(self.on_error(&frame)),
            Some("state") | Some("ack") | Some("finished") => self.on_authority(frame),
            Some("signal") => self.on_sideband(AuthorityKind::Signal, frame),
            Some("reaction") => self.on_sideband(AuthorityKind::Reaction, frame),
            Some("auth") | Some("input") | Some("leave") => Err(ArenaError::InvalidFrame),
            _ => Err(ArenaError::InvalidFrame),
        }
    }

    fn on_schema(&mut self, frame: Value) -> Result<AuthorityFrame, ArenaError> {
        if let Err(err) = self.accept_schema(&frame) {
            self.codec = Some(arena_wire::Codec::default());
            self.schema_ok = false;
            return Err(err);
        }
        Ok(AuthorityFrame {
            kind: AuthorityKind::Schema,
            frame,
            view: None,
            result: None,
            tick: None,
            processed_ack: None,
            ack: None,
            resend: Vec::new(),
            update: Update::default(),
        })
    }

    fn accept_schema(&mut self, frame: &Value) -> Result<(), ArenaError> {
        if !self.codec_ready() {
            return Err(ArenaError::SchemaRequired);
        }
        let match_id = frame["matchId"].as_str().ok_or(ArenaError::WrongMatch)?;
        if match_id != self.match_id {
            return Err(ArenaError::WrongMatch);
        }
        if let Some(expected) = self.release.as_deref() {
            let got = frame["release"].as_str().ok_or(ArenaError::WrongRelease)?;
            if got != expected {
                return Err(ArenaError::WrongRelease);
            }
        }
        let schema = frame.get("wireSchema").ok_or(ArenaError::SchemaMismatch)?;
        let canonical = canonical_schema(schema)?;
        if let Some(expected) = self.expected_schema.as_ref() {
            if canonical != canonical_schema(expected)? {
                return Err(ArenaError::SchemaMismatch);
            }
        }
        if let Some(accepted) = self.accepted_schema.as_ref() {
            if &canonical != accepted {
                return Err(ArenaError::SchemaMismatch);
            }
        } else {
            self.accepted_schema = Some(canonical);
        }
        self.schema_ok = true;
        Ok(())
    }

    fn on_error(&mut self, frame: &Value) -> ArenaError {
        if let Some(match_id) = frame.get("matchId").and_then(Value::as_str) {
            if match_id != self.match_id {
                return ArenaError::WrongMatch;
            }
        }
        if frame.get("code").and_then(Value::as_str) == Some("sequence_gap") {
            return ArenaError::InvalidSeq;
        }
        ArenaError::Rejected
    }

    fn on_authority(&mut self, frame: Value) -> Result<AuthorityFrame, ArenaError> {
        if !self.schema_ok {
            return Err(ArenaError::SchemaRequired);
        }
        if frame["matchId"] != self.match_id {
            return Err(ArenaError::WrongMatch);
        }
        let kind = match frame["type"].as_str() {
            Some("state") => AuthorityKind::State,
            Some("ack") => AuthorityKind::Ack,
            Some("finished") => AuthorityKind::Finished,
            _ => return Err(ArenaError::InvalidFrame),
        };
        if kind != AuthorityKind::Finished {
            self.validate_cursors(&frame)?;
        }
        let update = self.session.receive(&frame).map_err(map_session)?;
        let processed = processed_ack(&frame);
        let ack = frame.get("ack").and_then(Value::as_u64);
        let tick = frame.get("tick").and_then(Value::as_u64);
        if kind == AuthorityKind::State && tick.is_none() {
            return Err(ArenaError::InvalidTick);
        }
        let mut resend = Vec::new();
        for value in &update.resend {
            if let Some(seq) = value.get("seq").and_then(Value::as_u64) {
                self.last_input_seq = self.last_input_seq.max(seq);
            }
            resend.push(self.encode_client(value)?);
        }
        if let Some(applied) = processed {
            if self
                .last_processed
                .is_none_or(|previous| applied >= previous)
            {
                self.last_processed = Some(applied);
            }
        }
        if !self.synced && kind != AuthorityKind::Finished {
            self.synced = true;
        }
        if kind == AuthorityKind::Finished {
            self.finished = true;
            self.synced = false;
        }
        Ok(AuthorityFrame {
            kind,
            view: update.view.clone(),
            result: update.result.clone(),
            tick,
            processed_ack: processed,
            ack,
            resend,
            update,
            frame,
        })
    }

    fn on_sideband(
        &mut self,
        kind: AuthorityKind,
        frame: Value,
    ) -> Result<AuthorityFrame, ArenaError> {
        if !self.schema_ok {
            return Err(ArenaError::SchemaRequired);
        }
        if frame["matchId"] != self.match_id {
            return Err(ArenaError::WrongMatch);
        }
        Ok(AuthorityFrame {
            kind,
            frame,
            view: None,
            result: None,
            tick: None,
            processed_ack: None,
            ack: None,
            resend: Vec::new(),
            update: Update::default(),
        })
    }

    fn validate_cursors(&self, frame: &Value) -> Result<(), ArenaError> {
        let applied = processed_ack(frame).ok_or(ArenaError::InvalidAck)?;
        if applied > MAX_SEQ {
            return Err(ArenaError::InvalidAck);
        }
        if let Some(saved) = frame.get("ack").filter(|v| !v.is_null()) {
            let n = saved.as_u64().ok_or(ArenaError::InvalidAck)?;
            if n > MAX_SEQ || n > applied {
                return Err(ArenaError::InvalidAck);
            }
        }
        if frame["type"] == "state" {
            let tick = frame["tick"].as_u64().ok_or(ArenaError::InvalidTick)?;
            if tick > MAX_SEQ {
                return Err(ArenaError::InvalidTick);
            }
        }
        if let Some(previous) = self.last_processed {
            if applied < previous {
                return Err(ArenaError::InvalidSeq);
            }
        }
        Ok(())
    }

    fn encode_client(&mut self, value: &Value) -> Result<Vec<u8>, ArenaError> {
        let codec = self.codec.as_mut().ok_or(ArenaError::Unnegotiated)?;
        let bytes = codec.encode(value).map_err(|_| ArenaError::InvalidFrame)?;
        validate_client_frame(&bytes)?;
        Ok(bytes)
    }

    fn ensure_open(&self) -> Result<(), ArenaError> {
        if self.closed || self.finished {
            Err(if self.closed {
                ArenaError::Closed
            } else {
                ArenaError::Inactive
            })
        } else {
            Ok(())
        }
    }

    fn ensure_live(&self) -> Result<(), ArenaError> {
        self.ensure_open()?;
        if self.selected != Some(ARENA_PROTOBUF) {
            return Err(ArenaError::Unnegotiated);
        }
        Ok(())
    }

    fn ensure_sideband(&self) -> Result<(), ArenaError> {
        self.ensure_live()?;
        if !self.synced || !self.schema_ok {
            return Err(ArenaError::NotReady);
        }
        Ok(())
    }
}

/// Offered subprotocols for an encoding choice.
pub fn offer_protocols(encoding: Encoding) -> &'static [&'static str] {
    match encoding {
        Encoding::StrictProtobuf => STRICT_PROTOCOLS,
        Encoding::Auto => AUTO_PROTOCOLS,
    }
}

/// Accept a selected subprotocol. Missing values and strict JSON fail closed.
pub fn accept_protocol(
    encoding: Encoding,
    selected: Option<&str>,
) -> Result<&'static str, ArenaError> {
    let selected = selected
        .filter(|value| !value.is_empty())
        .ok_or(ArenaError::ProtocolMismatch)?;
    match encoding {
        Encoding::StrictProtobuf if selected == ARENA_PROTOBUF => Ok(ARENA_PROTOBUF),
        Encoding::Auto if selected == ARENA_PROTOBUF => Ok(ARENA_PROTOBUF),
        Encoding::StrictProtobuf | Encoding::Auto => Err(ArenaError::ProtocolMismatch),
    }
}

pub fn validate_client_frame(bytes: &[u8]) -> Result<(), ArenaError> {
    validate_sized(bytes, CLIENT_MAX_FRAME)
}

pub fn validate_server_frame(bytes: &[u8]) -> Result<(), ArenaError> {
    validate_sized(bytes, SERVER_MAX_FRAME)
}

fn validate_sized(bytes: &[u8], max: usize) -> Result<(), ArenaError> {
    if bytes.is_empty() {
        return Err(ArenaError::EmptyFrame);
    }
    if bytes.len() > max {
        return Err(ArenaError::OversizedFrame);
    }
    Ok(())
}

fn validate_auth(frame: &Value) -> Result<(), ArenaError> {
    if frame["type"] != "auth"
        || frame["protocol"].as_u64() != Some(AUTH_PROTOCOL)
        || frame["ticket"].as_str().is_none_or(str::is_empty)
    {
        return Err(ArenaError::InvalidAuth);
    }
    Ok(())
}

fn canonical_schema(schema: &Value) -> Result<Value, ArenaError> {
    arena_wire::validate(schema).map_err(|_| ArenaError::SchemaMismatch)?;
    let mut encoder = arena_wire::Codec::default();
    let bytes = encoder
        .encode(&json!({
            "type": "schema",
            "matchId": "_",
            "wireSchema": schema,
        }))
        .map_err(|_| ArenaError::SchemaMismatch)?;
    let mut decoder = arena_wire::Codec::default();
    let decoded = decoder
        .decode(&bytes)
        .map_err(|_| ArenaError::SchemaMismatch)?;
    decoded
        .get("wireSchema")
        .cloned()
        .ok_or(ArenaError::SchemaMismatch)
}

fn processed_ack(frame: &Value) -> Option<u64> {
    frame
        .get("processedAck")
        .and_then(Value::as_u64)
        .or_else(|| frame.get("ack").and_then(Value::as_u64))
}

fn map_session(err: &'static str) -> ArenaError {
    match err {
        "inactive seat" => ArenaError::Inactive,
        "wait for synchronization" => ArenaError::NotReady,
        "input window full" => ArenaError::InputWindowFull,
        "wrong match" => ArenaError::WrongMatch,
        "invalid ack" => ArenaError::InvalidAck,
        "invalid tick" => ArenaError::InvalidTick,
        "Arena rejected frame" => ArenaError::Rejected,
        _ => ArenaError::InvalidFrame,
    }
}

/// Real Arena WebSocket I/O. Compiled only with `native-rooms`.
#[cfg(feature = "native-rooms")]
pub mod io {
    use super::{
        accept_protocol, offer_protocols, validate_client_frame, ArenaAdapter, ArenaError,
        Encoding, SERVER_MAX_FRAME,
    };
    use crate::room_transport::{
        tls::internet_tls13_client_config, validate_rendezvous_url, ParsedRoomUrl, TransportError,
        UrlScheme,
    };
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::ServerName;
    use rustls::ClientConfig;
    use serde_json::Value;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    /// Internet WSS: dedicated roots when supplied, otherwise Mozilla WebPKI.
    pub fn arena_tls_config(roots: Option<&[u8]>) -> Result<Arc<ClientConfig>, ArenaError> {
        internet_tls13_client_config(roots).map_err(map_transport)
    }

    /// Admit a rendezvous Arena URL: `wss://` anywhere, or `ws://127.0.0.1`.
    pub fn admit_arena_url(url: &str) -> Result<ParsedRoomUrl, ArenaError> {
        validate_rendezvous_url(url).map_err(|_| ArenaError::InvalidUrl)
    }

    enum ArenaWs {
        Plain(WebSocketStream<TcpStream>),
        Tls(WebSocketStream<TlsStream<TcpStream>>),
    }

    impl ArenaWs {
        async fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), ArenaError> {
            validate_client_frame(&bytes)?;
            let message = Message::Binary(bytes.into());
            let sent = match self {
                Self::Plain(ws) => tokio::time::timeout(WRITE_TIMEOUT, ws.send(message)).await,
                Self::Tls(ws) => tokio::time::timeout(WRITE_TIMEOUT, ws.send(message)).await,
            };
            match sent {
                Ok(Ok(())) => Ok(()),
                _ => Err(ArenaError::ConnectFailed),
            }
        }

        async fn recv_binary(&mut self) -> Result<Vec<u8>, ArenaError> {
            loop {
                let incoming = match self {
                    Self::Plain(ws) => ws.next().await,
                    Self::Tls(ws) => ws.next().await,
                };
                match incoming {
                    Some(Ok(Message::Binary(data))) => {
                        let bytes = data.to_vec();
                        if bytes.is_empty() {
                            return Err(ArenaError::EmptyFrame);
                        }
                        if bytes.len() > SERVER_MAX_FRAME {
                            return Err(ArenaError::OversizedFrame);
                        }
                        return Ok(bytes);
                    }
                    Some(Ok(Message::Text(_))) => return Err(ArenaError::TextRejected),
                    Some(Ok(Message::Ping(payload))) => {
                        let pong = Message::Pong(payload);
                        let sent = match self {
                            Self::Plain(ws) => {
                                tokio::time::timeout(WRITE_TIMEOUT, ws.send(pong)).await
                            }
                            Self::Tls(ws) => {
                                tokio::time::timeout(WRITE_TIMEOUT, ws.send(pong)).await
                            }
                        };
                        if !matches!(sent, Ok(Ok(()))) {
                            return Err(ArenaError::Closed);
                        }
                    }
                    Some(Ok(Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        return Err(ArenaError::Closed);
                    }
                    Some(Ok(_)) => continue,
                }
            }
        }

        async fn close(&mut self) {
            let close = async {
                match self {
                    Self::Plain(ws) => {
                        let _ = ws.close(None).await;
                    }
                    Self::Tls(ws) => {
                        let _ = ws.close(None).await;
                    }
                }
            };
            let _ = tokio::time::timeout(WRITE_TIMEOUT, close).await;
        }
    }

    /// Event-driven Arena Protobuf v1 session over a real WebSocket.
    pub struct ArenaSession {
        adapter: ArenaAdapter,
        url: String,
        tls_roots: Option<Vec<u8>>,
        socket: Option<ArenaWs>,
    }

    impl ArenaSession {
        pub fn new(
            url: impl Into<String>,
            match_id: impl Into<String>,
        ) -> Result<Self, ArenaError> {
            Self::with_options(url, match_id, None, None, Encoding::StrictProtobuf, None)
        }

        pub fn with_release(
            url: impl Into<String>,
            match_id: impl Into<String>,
            release: impl Into<String>,
        ) -> Result<Self, ArenaError> {
            Self::with_options(
                url,
                match_id,
                Some(release.into()),
                None,
                Encoding::StrictProtobuf,
                None,
            )
        }

        pub fn with_options(
            url: impl Into<String>,
            match_id: impl Into<String>,
            release: Option<String>,
            expected_schema: Option<Value>,
            encoding: Encoding,
            tls_roots: Option<Vec<u8>>,
        ) -> Result<Self, ArenaError> {
            let url = url.into();
            let parsed = admit_arena_url(&url)?;
            if parsed.scheme == UrlScheme::Wss {
                arena_tls_config(tls_roots.as_deref())?;
            }
            Ok(Self {
                adapter: ArenaAdapter::with_options(match_id, release, expected_schema, encoding),
                url,
                tls_roots,
                socket: None,
            })
        }

        pub fn adapter(&self) -> &ArenaAdapter {
            &self.adapter
        }

        pub fn adapter_mut(&mut self) -> &mut ArenaAdapter {
            &mut self.adapter
        }

        pub fn url(&self) -> &str {
            &self.url
        }

        /// Dial, verify `arena.protobuf.v1`, open a fresh Codec, and send auth.
        pub async fn connect(&mut self, ticket: &str) -> Result<(), ArenaError> {
            self.drop_socket().await;
            let (ws, selected) = dial(
                &self.url,
                self.adapter.encoding(),
                self.tls_roots.as_deref(),
            )
            .await?;
            self.socket = Some(ws);
            if let Err(err) = self.finish_connect(ticket, &selected).await {
                self.drop_socket().await;
                return Err(err);
            }
            Ok(())
        }

        async fn finish_connect(&mut self, ticket: &str, selected: &str) -> Result<(), ArenaError> {
            self.adapter.accept_protocol(Some(selected))?;
            let auth = self.adapter.open(ticket)?;
            self.send_bytes(auth).await
        }

        /// Receive one authority frame. Reconnect replay is written to the socket
        /// before the event is returned.
        pub async fn next(&mut self) -> Result<super::AuthorityFrame, ArenaError> {
            let bytes = match self.socket.as_mut() {
                Some(socket) => socket.recv_binary().await,
                None => return Err(ArenaError::Closed),
            };
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.drop_socket().await;
                    return Err(err);
                }
            };
            let event = match self.adapter.receive(&bytes) {
                Ok(event) => event,
                Err(err) => {
                    self.drop_socket().await;
                    return Err(err);
                }
            };
            for frame in &event.resend {
                if let Err(err) = self.send_bytes(frame.clone()).await {
                    self.drop_socket().await;
                    return Err(err);
                }
            }
            Ok(event)
        }

        pub async fn send_input(&mut self, payload: Value) -> Result<Vec<u8>, ArenaError> {
            let bytes = self.adapter.input(payload)?;
            self.send_bytes(bytes.clone()).await?;
            Ok(bytes)
        }

        pub async fn send_signal(
            &mut self,
            signal: &str,
            team_only: bool,
        ) -> Result<Vec<u8>, ArenaError> {
            let bytes = self.adapter.signal(signal, team_only)?;
            self.send_bytes(bytes.clone()).await?;
            Ok(bytes)
        }

        pub async fn send_reaction(
            &mut self,
            emoji: &str,
            team_only: bool,
        ) -> Result<Vec<u8>, ArenaError> {
            let bytes = self.adapter.react(emoji, team_only)?;
            self.send_bytes(bytes.clone()).await?;
            Ok(bytes)
        }

        pub async fn leave(&mut self) -> Result<Vec<u8>, ArenaError> {
            let bytes = self.adapter.leave()?;
            self.send_bytes(bytes.clone()).await?;
            Ok(bytes)
        }

        /// Drop the current socket and open a new connection with a fresh Codec.
        pub async fn reconnect(&mut self, ticket: &str) -> Result<(), ArenaError> {
            self.connect(ticket).await
        }

        pub async fn close(&mut self) {
            self.drop_socket().await;
            self.adapter.close();
        }

        async fn send_bytes(&mut self, bytes: Vec<u8>) -> Result<(), ArenaError> {
            match self.socket.as_mut() {
                Some(socket) => socket.send_binary(bytes).await,
                None => Err(ArenaError::Closed),
            }
        }

        async fn drop_socket(&mut self) {
            if let Some(mut socket) = self.socket.take() {
                socket.close().await;
            }
        }
    }

    async fn dial(
        url: &str,
        encoding: Encoding,
        tls_roots: Option<&[u8]>,
    ) -> Result<(ArenaWs, String), ArenaError> {
        let parsed = admit_arena_url(url)?;
        let port = parsed.port.unwrap_or(match parsed.scheme {
            UrlScheme::Wss => 443,
            UrlScheme::Ws => 80,
        });
        let target = socket_target(&parsed, port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target))
            .await
            .map_err(|_| ArenaError::ConnectFailed)?
            .map_err(|_| ArenaError::ConnectFailed)?;
        let _ = tcp.set_nodelay(true);
        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(SERVER_MAX_FRAME);
        ws_config.max_frame_size = Some(SERVER_MAX_FRAME);
        let (ws, selected) = match parsed.scheme {
            UrlScheme::Ws => {
                let (ws, selected) = handshake(url, encoding, tcp, ws_config).await?;
                (ArenaWs::Plain(ws), selected)
            }
            UrlScheme::Wss => {
                let mut tls = (*arena_tls_config(tls_roots)?).clone();
                tls.alpn_protocols = vec![b"http/1.1".to_vec()];
                let connector = TlsConnector::from(Arc::new(tls));
                let name = ServerName::try_from(parsed.host.clone())
                    .map_err(|_| ArenaError::InvalidUrl)?;
                let stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
                    .await
                    .map_err(|_| ArenaError::TlsFailed)?
                    .map_err(|_| ArenaError::TlsFailed)?;
                let (ws, selected) = handshake(url, encoding, stream, ws_config).await?;
                (ArenaWs::Tls(ws), selected)
            }
        };
        if selected != super::ARENA_PROTOBUF {
            return Err(ArenaError::ProtocolMismatch);
        }
        Ok((ws, selected.to_string()))
    }

    async fn handshake<S>(
        url: &str,
        encoding: Encoding,
        stream: S,
        ws_config: WebSocketConfig,
    ) -> Result<(WebSocketStream<S>, String), ArenaError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut request = url
            .into_client_request()
            .map_err(|_| ArenaError::InvalidUrl)?;
        let offered = offer_protocols(encoding).join(", ");
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(&offered).map_err(|_| ArenaError::ProtocolMismatch)?,
        );
        let handshake =
            tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config));
        let (ws, response) = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
            .await
            .map_err(|_| ArenaError::ConnectFailed)?
            .map_err(|_| ArenaError::ConnectFailed)?;
        let selected = response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok());
        match accept_protocol(encoding, selected) {
            Ok(selected) if selected == super::ARENA_PROTOBUF => Ok((ws, selected.to_string())),
            Ok(_) | Err(_) => {
                let mut ws = ws;
                let _ = tokio::time::timeout(WRITE_TIMEOUT, ws.close(None)).await;
                Err(ArenaError::ProtocolMismatch)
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

    fn map_transport(err: TransportError) -> ArenaError {
        match err {
            TransportError::InvalidUrl | TransportError::UnencryptedLan => ArenaError::InvalidUrl,
            TransportError::MissingTlsRoots | TransportError::InvalidTlsRoots => {
                ArenaError::TlsFailed
            }
            TransportError::ProtocolMismatch => ArenaError::ProtocolMismatch,
            TransportError::Closed => ArenaError::Closed,
            _ => ArenaError::ConnectFailed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn table_schema() -> Value {
        json!({
            "Input": {"choice": [1, "uint32"]},
            "View": {"x": [1, "sint32"]},
            "Round": {"phase": [1, "string"]},
            "Result": {"winner": [1, "uint32"]}
        })
    }

    fn schema_frame() -> Value {
        json!({
            "type": "schema",
            "matchId": "table",
            "release": "rel-1",
            "wireSchema": table_schema()
        })
    }

    fn state_frame(tick: u64, ack: u64, x: i64) -> Value {
        json!({
            "type": "state",
            "matchId": "table",
            "tick": tick,
            "ack": ack,
            "view": {"x": x, "phase": "live"}
        })
    }

    struct Pair {
        adapter: ArenaAdapter,
        server: arena_wire::Codec,
    }

    impl Pair {
        fn connect() -> Self {
            let mut adapter = ArenaAdapter::with_release("table", "rel-1");
            adapter.accept_protocol(Some(ARENA_PROTOBUF)).unwrap();
            Self {
                adapter,
                server: arena_wire::Codec::default(),
            }
        }

        fn open_and_sync(&mut self, ack: u64) -> AuthorityFrame {
            let auth = self.adapter.open("example").unwrap();
            let decoded = self.server.decode(&auth).unwrap();
            assert_eq!(decoded["type"], "auth");
            assert_eq!(decoded["protocol"], 1);
            let schema = self.server.encode(&schema_frame()).unwrap();
            let hello = self.adapter.receive(&schema).unwrap();
            assert_eq!(hello.kind, AuthorityKind::Schema);
            assert!(self.adapter.codec_ready());
            let state = self.server.encode(&state_frame(1, ack, 1)).unwrap();
            self.adapter.receive(&state).unwrap()
        }
    }

    #[test]
    fn strict_offer_rejects_json_and_missing_protocol() {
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
            Err(ArenaError::ProtocolMismatch)
        );
        assert_eq!(
            accept_protocol(Encoding::Auto, Some(ARENA_JSON)),
            Err(ArenaError::ProtocolMismatch)
        );
        assert_eq!(
            accept_protocol(Encoding::StrictProtobuf, None),
            Err(ArenaError::ProtocolMismatch)
        );
        let mut adapter = ArenaAdapter::new("table");
        assert_eq!(
            adapter.accept_protocol(Some(ARENA_JSON)),
            Err(ArenaError::ProtocolMismatch)
        );
        assert_eq!(adapter.open("example"), Err(ArenaError::Unnegotiated));
        adapter.accept_protocol(Some(ARENA_PROTOBUF)).unwrap();
        assert!(adapter.open("example").is_ok());
    }

    #[test]
    fn fresh_codec_per_connection_roundtrip() {
        let mut pair = Pair::connect();
        assert!(!pair.adapter.codec_ready());
        let first = pair.open_and_sync(0);
        assert_eq!(first.kind, AuthorityKind::State);
        assert_eq!(first.view.unwrap()["x"], 1);
        assert!(pair.adapter.codec_ready());
        let gen = pair.adapter.generation();
        let auth = pair.adapter.open("renewed").unwrap();
        assert_eq!(pair.adapter.generation(), gen + 1);
        assert!(!pair.adapter.codec_ready());
        pair.server = arena_wire::Codec::default();
        assert_eq!(pair.server.decode(&auth).unwrap()["ticket"], "renewed");
        let stale = {
            let mut old = arena_wire::Codec::default();
            old.encode(&schema_frame()).unwrap();
            old.encode(&state_frame(2, 0, 2)).unwrap()
        };
        assert_eq!(pair.adapter.receive(&stale), Err(ArenaError::InvalidFrame));
    }

    #[test]
    fn rejects_wrong_match_release_and_schema() {
        let mut pair = Pair::connect();
        pair.adapter.open("example").unwrap();
        let mut wrong = schema_frame();
        wrong["matchId"] = json!("other");
        let bytes = pair.server.encode(&wrong).unwrap();
        pair.server = arena_wire::Codec::default();
        pair.adapter.open("example").unwrap();
        assert_eq!(pair.adapter.receive(&bytes), Err(ArenaError::WrongMatch));

        let mut pair = Pair::connect();
        pair.adapter.open("example").unwrap();
        let mut wrong_release = schema_frame();
        wrong_release["release"] = json!("other");
        let bytes = pair.server.encode(&wrong_release).unwrap();
        assert_eq!(pair.adapter.receive(&bytes), Err(ArenaError::WrongRelease));

        let mut adapter = ArenaAdapter::with_options(
            "table",
            Some("rel-1".into()),
            Some(json!({
                "Input": {"choice": [1, "uint32"]},
                "View": {"y": [1, "sint32"]},
                "Result": {"winner": [1, "uint32"]}
            })),
            Encoding::StrictProtobuf,
        );
        adapter.accept_protocol(Some(ARENA_PROTOBUF)).unwrap();
        adapter.open("example").unwrap();
        let mut server = arena_wire::Codec::default();
        let bytes = server.encode(&schema_frame()).unwrap();
        assert_eq!(adapter.receive(&bytes), Err(ArenaError::SchemaMismatch));
    }

    #[test]
    fn state_before_schema_and_text_are_rejected() {
        let mut pair = Pair::connect();
        pair.adapter.open("example").unwrap();
        let mut server = arena_wire::Codec::default();
        let _ = server.encode(&schema_frame()).unwrap();
        let state = server.encode(&state_frame(1, 0, 1)).unwrap();
        assert_eq!(pair.adapter.receive(&state), Err(ArenaError::InvalidFrame));
        assert_eq!(
            pair.adapter.receive_text("{\"type\":\"state\"}"),
            Err(ArenaError::TextRejected)
        );
        assert_eq!(pair.adapter.receive(&[]), Err(ArenaError::EmptyFrame));
        assert_eq!(
            pair.adapter.receive(&vec![1; SERVER_MAX_FRAME + 1]),
            Err(ArenaError::OversizedFrame)
        );
    }

    #[test]
    fn pending_window_and_input_roundtrip() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let encoded = pair.adapter.input(json!({"choice": 4})).unwrap();
        assert!(encoded.len() <= CLIENT_MAX_FRAME);
        let decoded = pair.server.decode(&encoded).unwrap();
        assert_eq!(decoded["type"], "input");
        assert_eq!(decoded["seq"], 1);
        assert_eq!(decoded["payload"]["choice"], 4);
        for seq in 2..=PENDING_CAP {
            let frame = pair.adapter.input(json!({"choice": seq})).unwrap();
            assert_eq!(pair.server.decode(&frame).unwrap()["seq"], seq as u64);
        }
        assert_eq!(
            pair.adapter.input(json!({"choice": 99})),
            Err(ArenaError::InputWindowFull)
        );
        assert_eq!(
            validate_client_frame(&vec![1; CLIENT_MAX_FRAME + 1]),
            Err(ArenaError::OversizedFrame)
        );
    }

    #[test]
    fn reconnect_replays_unacked_inputs() {
        let mut pair = Pair::connect();
        let first = pair.open_and_sync(0);
        assert!(first.resend.is_empty());
        pair.adapter.input(json!({"choice": 1})).unwrap();
        let second = pair.adapter.input(json!({"choice": 2})).unwrap();
        let state = pair.server.encode(&state_frame(2, 1, 2)).unwrap();
        let update = pair.adapter.receive(&state).unwrap();
        assert!(update.resend.is_empty());
        pair.adapter.open("renewed").unwrap();
        pair.server = arena_wire::Codec::default();
        let schema = pair.server.encode(&schema_frame()).unwrap();
        pair.adapter.receive(&schema).unwrap();
        let replay_state = pair.server.encode(&state_frame(3, 1, 3)).unwrap();
        let replay = pair.adapter.receive(&replay_state).unwrap();
        assert_eq!(replay.resend.len(), 1);
        let resent = pair.server.decode(&replay.resend[0]).unwrap();
        assert_eq!(resent["seq"], 2);
        assert_eq!(resent["payload"]["choice"], 2);
        assert_eq!(pair.server.decode(&second).unwrap()["seq"], 2);
        assert_eq!(replay.view.unwrap()["x"], 3);
    }

    #[test]
    fn sequence_and_ack_violations_fail_closed() {
        let mut pair = Pair::connect();
        pair.open_and_sync(4);
        let backwards = pair
            .server
            .encode(&json!({
                "type":"state","matchId":"table","tick":2,
                "processedAck":3,"ack":3,"view":{"x":2,"phase":"live"}
            }))
            .unwrap();
        assert_eq!(
            pair.adapter.receive(&backwards),
            Err(ArenaError::InvalidSeq)
        );

        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let bad_ack = pair
            .server
            .encode(&json!({
                "type":"state","matchId":"table","tick":2,
                "processedAck":1,"ack":2,"view":{"x":2,"phase":"live"}
            }))
            .unwrap();
        assert_eq!(pair.adapter.receive(&bad_ack), Err(ArenaError::InvalidAck));

        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let gap = pair
            .server
            .encode(&json!({
                "type":"error","matchId":"table","code":"sequence_gap","expectedSeq":1
            }))
            .unwrap();
        assert_eq!(pair.adapter.receive(&gap), Err(ArenaError::InvalidSeq));
    }

    #[test]
    fn stale_tick_is_dropped_from_view_and_frames_stay_ordered() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let newer = pair.server.encode(&state_frame(4, 0, 4)).unwrap();
        let applied = pair.adapter.receive(&newer).unwrap();
        assert_eq!(applied.kind, AuthorityKind::State);
        assert_eq!(applied.view.unwrap()["x"], 4);
        let stale = pair.server.encode(&state_frame(2, 0, 9)).unwrap();
        let dropped = pair.adapter.receive(&stale).unwrap();
        assert_eq!(dropped.kind, AuthorityKind::State);
        assert!(dropped.view.is_none());
        assert_eq!(dropped.tick, Some(2));
        let ack = pair
            .server
            .encode(&json!({"type":"ack","matchId":"table","ack":0}))
            .unwrap();
        let ordered = pair.adapter.receive(&ack).unwrap();
        assert_eq!(ordered.kind, AuthorityKind::Ack);
        assert!(ordered.view.is_none());
    }

    #[test]
    fn finished_is_server_authoritative() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let end = pair
            .server
            .encode(&json!({
                "type":"finished","matchId":"table","result":{"winner":1}
            }))
            .unwrap();
        let done = pair.adapter.receive(&end).unwrap();
        assert_eq!(done.kind, AuthorityKind::Finished);
        assert_eq!(done.result.unwrap()["winner"], 1);
        assert_eq!(
            pair.adapter.input(json!({"choice": 1})),
            Err(ArenaError::Inactive)
        );
        let again = pair.adapter.receive(&end);
        assert_eq!(again.unwrap_err(), ArenaError::Inactive);
    }

    #[test]
    fn schema_handshake_does_not_apply_prediction() {
        let mut pair = Pair::connect();
        pair.adapter.open("example").unwrap();
        let schema = pair.server.encode(&schema_frame()).unwrap();
        let hello = pair.adapter.receive(&schema).unwrap();
        assert_eq!(hello.kind, AuthorityKind::Schema);
        assert!(hello.view.is_none());
        assert!(hello.resend.is_empty());
        assert!(!pair.adapter.is_synced());
        assert_eq!(
            pair.adapter.input(json!({"choice": 1})),
            Err(ArenaError::NotReady)
        );
    }

    #[test]
    fn omitted_match_id_is_restored_and_leave_stays_binary() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let state = pair
            .server
            .encode(&json!({
                "type":"state","tick":2,"ack":0,"view":{"x":2,"phase":"live"}
            }))
            .unwrap();
        let applied = pair.adapter.receive(&state).unwrap();
        assert_eq!(applied.kind, AuthorityKind::State);
        assert_eq!(applied.frame["matchId"], "table");
        assert_eq!(applied.view.unwrap()["x"], 2);
        let leave = pair.adapter.leave().unwrap();
        assert!(leave.len() <= CLIENT_MAX_FRAME);
        // Same scoped leave as the browser. Protobuf v1 omits the
        // schema-bound match id and only restores it for authority frames,
        // signals and reactions. The client decoder must accept exactly leave.
        assert_eq!(leave, [0x08, 0x03]);
        assert_eq!(
            pair.server.decode_client(&leave).unwrap(),
            json!({"type":"leave"})
        );
    }

    #[test]
    fn reconnect_keeps_immutable_schema_and_replays_processed_suffix() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        assert!(!pair.adapter.input(json!({"choice": 1})).unwrap().is_empty());
        let retained = pair.adapter.input(json!({"choice": 2})).unwrap();
        let live = pair
            .server
            .encode(&json!({
                "type":"state","matchId":"table","tick":2,
                "processedAck":1,"ack":0,"view":{"x":2,"phase":"live"}
            }))
            .unwrap();
        assert!(pair.adapter.receive(&live).unwrap().resend.is_empty());
        pair.adapter.open("renewed").unwrap();
        pair.server = arena_wire::Codec::default();
        let schema = pair.server.encode(&schema_frame()).unwrap();
        pair.adapter.receive(&schema).unwrap();
        let replay = pair
            .server
            .encode(&json!({
                "type":"state","matchId":"table","tick":3,
                "processedAck":1,"ack":0,"view":{"x":3,"phase":"live"}
            }))
            .unwrap();
        let update = pair.adapter.receive(&replay).unwrap();
        assert_eq!(update.resend.len(), 1);
        let resent = pair.server.decode(&update.resend[0]).unwrap();
        assert_eq!(resent["seq"], 2);
        assert_eq!(resent["payload"]["choice"], 2);
        assert_eq!(pair.server.decode(&retained).unwrap()["seq"], 2);

        pair.adapter.open("again").unwrap();
        pair.server = arena_wire::Codec::default();
        let mut changed = schema_frame();
        changed["wireSchema"]["View"] = json!({"y": [1, "sint32"]});
        let bytes = pair.server.encode(&changed).unwrap();
        assert_eq!(
            pair.adapter.receive(&bytes),
            Err(ArenaError::SchemaMismatch)
        );
    }

    #[test]
    fn first_input_starts_after_processed_ack() {
        let mut pair = Pair::connect();
        pair.open_and_sync(4);
        let encoded = pair.adapter.input(json!({"choice": 7})).unwrap();
        let decoded = pair.server.decode(&encoded).unwrap();
        assert_eq!(decoded["seq"], 5);
        pair.adapter.close();
        assert_eq!(
            pair.adapter.input(json!({"choice": 8})),
            Err(ArenaError::Closed)
        );
    }

    #[test]
    fn invalid_input_does_not_consume_sequence() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        assert_eq!(
            pair.adapter.input(json!({"unknown": 1})),
            Err(ArenaError::InvalidFrame)
        );
        let encoded = pair.adapter.input(json!({"choice": 3})).unwrap();
        assert_eq!(pair.server.decode(&encoded).unwrap()["seq"], 1);
        let oversized = json!({"choice": 1, "pad": "x".repeat(CLIENT_MAX_FRAME)});
        assert_eq!(pair.adapter.input(oversized), Err(ArenaError::InvalidFrame));
        let next = pair.adapter.input(json!({"choice": 4})).unwrap();
        assert_eq!(pair.server.decode(&next).unwrap()["seq"], 2);
    }

    #[test]
    fn rejected_schema_resets_codec_and_stays_fail_closed() {
        let mut pair = Pair::connect();
        pair.adapter.open("example").unwrap();
        let mut wrong = schema_frame();
        wrong["matchId"] = json!("other");
        let bytes = pair.server.encode(&wrong).unwrap();
        assert_eq!(pair.adapter.receive(&bytes), Err(ArenaError::WrongMatch));
        assert!(!pair.adapter.codec_ready());
        let state = {
            let mut server = arena_wire::Codec::default();
            server.encode(&schema_frame()).unwrap();
            server.encode(&state_frame(1, 0, 1)).unwrap()
        };
        assert_eq!(pair.adapter.receive(&state), Err(ArenaError::InvalidFrame));
        pair.server = arena_wire::Codec::default();
        let schema = pair.server.encode(&schema_frame()).unwrap();
        assert_eq!(
            pair.adapter.receive(&schema).unwrap().kind,
            AuthorityKind::Schema
        );
    }

    #[test]
    fn signal_and_reaction_stay_ordered_binary_frames() {
        let mut pair = Pair::connect();
        pair.open_and_sync(0);
        let signal = pair.adapter.signal("ready", false).unwrap();
        let decoded = pair.server.decode(&signal).unwrap();
        assert_eq!(decoded["type"], "signal");
        assert_eq!(decoded["signal"], "ready");
        let reaction = pair.adapter.react("wave", true).unwrap();
        let decoded = pair.server.decode(&reaction).unwrap();
        assert_eq!(decoded["type"], "reaction");
        assert_eq!(decoded["emoji"], "wave");
        assert_eq!(decoded["teamOnly"], true);
        let inbound = pair
            .server
            .encode(&json!({
                "type":"signal","matchId":"table","signal":"go","teamOnly":false
            }))
            .unwrap();
        let event = pair.adapter.receive(&inbound).unwrap();
        assert_eq!(event.kind, AuthorityKind::Signal);
        assert!(event.view.is_none());
        assert_eq!(
            pair.adapter.signal("", false),
            Err(ArenaError::InvalidFrame)
        );
    }

    #[test]
    fn expected_schema_accepts_canonical_handshake() {
        let mut adapter = ArenaAdapter::with_options(
            "table",
            Some("rel-1".into()),
            Some(table_schema()),
            Encoding::StrictProtobuf,
        );
        adapter.accept_protocol(Some(ARENA_PROTOBUF)).unwrap();
        adapter.open("example").unwrap();
        let mut server = arena_wire::Codec::default();
        let schema = server.encode(&schema_frame()).unwrap();
        let hello = adapter.receive(&schema).unwrap();
        assert_eq!(hello.kind, AuthorityKind::Schema);
        assert!(hello.view.is_none());
        let state = server.encode(&state_frame(1, 0, 1)).unwrap();
        let applied = adapter.receive(&state).unwrap();
        assert_eq!(applied.kind, AuthorityKind::State);
        assert_eq!(applied.view.unwrap()["x"], 1);
    }

    #[cfg(feature = "native-rooms")]
    mod native_io {
        use super::*;
        use crate::room_arena::io::{admit_arena_url, arena_tls_config, ArenaSession};
        use futures_util::{SinkExt, StreamExt};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};

        const WAIT: Duration = Duration::from_secs(5);

        async fn timed<T>(fut: impl std::future::Future<Output = T>) -> T {
            tokio::time::timeout(WAIT, fut)
                .await
                .expect("arena io timeout")
        }

        async fn recv_binary<S>(ws: &mut WebSocketStream<S>) -> Vec<u8>
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        {
            loop {
                match timed(ws.next()).await {
                    Some(Ok(Message::Binary(data))) => return data.to_vec(),
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    other => panic!("expected binary frame, got {other:?}"),
                }
            }
        }

        async fn send_binary<S>(ws: &mut WebSocketStream<S>, bytes: Vec<u8>)
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        {
            timed(ws.send(Message::Binary(bytes.into())))
                .await
                .expect("server send");
        }

        async fn accept_arena(
            tcp: tokio::net::TcpStream,
            select: &'static str,
        ) -> WebSocketStream<tokio::net::TcpStream> {
            let mut config = WebSocketConfig::default();
            config.max_message_size = Some(SERVER_MAX_FRAME);
            config.max_frame_size = Some(SERVER_MAX_FRAME);
            timed(accept_hdr_async_with_config(
                tcp,
                move |request: &Request, mut response: Response| {
                    let offered = request
                        .headers()
                        .get("Sec-WebSocket-Protocol")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if select == ARENA_PROTOBUF
                        && !offered.split(',').any(|p| p.trim() == ARENA_PROTOBUF)
                    {
                        return Err(ErrorResponse::new(Some("protocol mismatch".into())));
                    }
                    response
                        .headers_mut()
                        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(select));
                    Ok(response)
                },
                Some(config),
            ))
            .await
            .expect("accept arena socket")
        }

        async fn spawn_loopback(
            select: &'static str,
        ) -> (
            String,
            mpsc::UnboundedReceiver<Value>,
            tokio::task::JoinHandle<()>,
        ) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = mpsc::unbounded_channel();
            let connections = Arc::new(AtomicUsize::new(0));
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let tx = tx.clone();
                    let conn = connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut ws = accept_arena(tcp, select).await;
                        if select != ARENA_PROTOBUF {
                            while let Some(Ok(message)) = ws.next().await {
                                if matches!(message, Message::Close(_)) {
                                    break;
                                }
                            }
                            return;
                        }
                        let mut codec = arena_wire::Codec::default();
                        let auth = codec.decode_client(&recv_binary(&mut ws).await).unwrap();
                        tx.send(auth).ok();
                        send_binary(&mut ws, codec.encode(&schema_frame()).unwrap()).await;
                        let (tick, ack, processed, x) = if conn == 0 {
                            (1, 0, 0, 1)
                        } else {
                            (3, 0, 1, 3)
                        };
                        let mut state = state_frame(tick, ack, x);
                        state["processedAck"] = json!(processed);
                        send_binary(&mut ws, codec.encode(&state).unwrap()).await;
                        loop {
                            let bytes = match ws.next().await {
                                Some(Ok(Message::Binary(data))) => data.to_vec(),
                                Some(Ok(Message::Ping(payload))) => {
                                    let _ = ws.send(Message::Pong(payload)).await;
                                    continue;
                                }
                                Some(Ok(Message::Pong(_))) => continue,
                                _ => break,
                            };
                            let frame = codec.decode_client(&bytes).unwrap();
                            tx.send(frame.clone()).ok();
                            if frame["type"] == "input" {
                                let seq = frame["seq"].as_u64().unwrap();
                                if conn == 0 && seq == 2 {
                                    let mut live = state_frame(2, 0, 2);
                                    live["processedAck"] = json!(1);
                                    send_binary(&mut ws, codec.encode(&live).unwrap()).await;
                                } else if conn == 1 && seq == 2 {
                                    let mut done = state_frame(4, 2, 4);
                                    done["processedAck"] = json!(2);
                                    send_binary(&mut ws, codec.encode(&done).unwrap()).await;
                                }
                            }
                        }
                    });
                }
            });
            (format!("ws://{addr}/arena"), rx, handle)
        }

        #[test]
        fn native_url_and_tls_defaults() {
            assert!(admit_arena_url("ws://127.0.0.1:9/arena").is_ok());
            assert!(admit_arena_url("wss://rooms.example.test/arena").is_ok());
            assert_eq!(
                admit_arena_url("ws://rooms.example.test/arena"),
                Err(ArenaError::InvalidUrl)
            );
            assert!(arena_tls_config(None).is_ok());
            assert!(matches!(
                arena_tls_config(Some(b"not-a-cert")),
                Err(ArenaError::TlsFailed)
            ));
            assert_eq!(
                ArenaSession::new("ws://10.0.0.8:9/arena", "table").err(),
                Some(ArenaError::InvalidUrl)
            );
            assert_eq!(
                ArenaSession::with_options(
                    "wss://rooms.example.test/arena",
                    "table",
                    None,
                    None,
                    Encoding::StrictProtobuf,
                    Some(b"not-a-cert".to_vec()),
                )
                .err(),
                Some(ArenaError::TlsFailed)
            );
        }

        #[tokio::test]
        async fn loopback_negotiates_protobuf_and_transfers_input() {
            let (url, mut inbox, server) = spawn_loopback(ARENA_PROTOBUF).await;
            let mut session = ArenaSession::with_release(&url, "table", "rel-1").unwrap();
            timed(session.connect("example")).await.unwrap();
            assert_eq!(session.adapter().selected_protocol(), Some(ARENA_PROTOBUF));
            let hello = timed(session.next()).await.unwrap();
            assert_eq!(hello.kind, AuthorityKind::Schema);
            let sync = timed(session.next()).await.unwrap();
            assert_eq!(sync.kind, AuthorityKind::State);
            assert_eq!(sync.view.unwrap()["x"], 1);
            let auth = timed(inbox.recv()).await.unwrap();
            assert_eq!(auth["type"], "auth");
            assert_eq!(auth["ticket"], "example");
            session.send_input(json!({"choice": 4})).await.unwrap();
            let input = timed(inbox.recv()).await.unwrap();
            assert_eq!(input["type"], "input");
            assert_eq!(input["seq"], 1);
            assert_eq!(input["payload"]["choice"], 4);
            timed(session.close()).await;
            server.abort();
        }

        #[tokio::test]
        async fn loopback_auto_offer_still_requires_protobuf() {
            let (url, mut inbox, server) = spawn_loopback(ARENA_PROTOBUF).await;
            let mut session = ArenaSession::with_options(
                &url,
                "table",
                Some("rel-1".into()),
                None,
                Encoding::Auto,
                None,
            )
            .unwrap();
            assert_eq!(
                session.adapter().offer_protocols(),
                &[ARENA_PROTOBUF, ARENA_JSON]
            );
            timed(session.connect("example")).await.unwrap();
            let hello = timed(session.next()).await.unwrap();
            assert_eq!(hello.kind, AuthorityKind::Schema);
            let _ = timed(session.next()).await.unwrap();
            let auth = timed(inbox.recv()).await.unwrap();
            assert_eq!(auth["protocol"], 1);
            timed(session.close()).await;
            server.abort();
        }

        #[tokio::test]
        async fn loopback_rejects_json_subprotocol() {
            let (url, _inbox, server) = spawn_loopback(ARENA_JSON).await;
            let mut session = ArenaSession::with_options(
                &url,
                "table",
                Some("rel-1".into()),
                None,
                Encoding::Auto,
                None,
            )
            .unwrap();
            assert_eq!(
                timed(session.connect("example")).await,
                Err(ArenaError::ProtocolMismatch)
            );
            server.abort();
        }

        #[tokio::test]
        async fn loopback_reconnect_replays_unacked_input_on_socket() {
            let (url, mut inbox, server) = spawn_loopback(ARENA_PROTOBUF).await;
            let mut session = ArenaSession::with_release(&url, "table", "rel-1").unwrap();
            timed(session.connect("first")).await.unwrap();
            assert_eq!(
                timed(session.next()).await.unwrap().kind,
                AuthorityKind::Schema
            );
            let first = timed(session.next()).await.unwrap();
            assert!(first.resend.is_empty());
            assert_eq!(timed(inbox.recv()).await.unwrap()["ticket"], "first");
            session.send_input(json!({"choice": 1})).await.unwrap();
            session.send_input(json!({"choice": 2})).await.unwrap();
            assert_eq!(timed(inbox.recv()).await.unwrap()["seq"], 1);
            assert_eq!(timed(inbox.recv()).await.unwrap()["seq"], 2);
            let live = timed(session.next()).await.unwrap();
            assert_eq!(live.kind, AuthorityKind::State);
            assert!(live.resend.is_empty());
            let gen = session.adapter().generation();
            timed(session.reconnect("renewed")).await.unwrap();
            assert_eq!(session.adapter().generation(), gen + 1);
            assert!(!session.adapter().codec_ready());
            assert_eq!(
                timed(session.next()).await.unwrap().kind,
                AuthorityKind::Schema
            );
            let replay = timed(session.next()).await.unwrap();
            assert_eq!(replay.kind, AuthorityKind::State);
            assert_eq!(replay.resend.len(), 1);
            assert_eq!(timed(inbox.recv()).await.unwrap()["ticket"], "renewed");
            let resent = timed(inbox.recv()).await.unwrap();
            assert_eq!(resent["type"], "input");
            assert_eq!(resent["seq"], 2);
            assert_eq!(resent["payload"]["choice"], 2);
            let done = timed(session.next()).await.unwrap();
            assert_eq!(done.kind, AuthorityKind::State);
            assert_eq!(done.view.unwrap()["x"], 4);
            timed(session.close()).await;
            server.abort();
        }
    }
}
