//! Authenticated regional endpoint bootstrapping and subscription recovery.
//!
//! Regional lists are Ed25519-signed over exact raw payload bytes and verified
//! with a pinned public key before JSON is parsed. Disk cache loads repeat every
//! verification rule. Subscription recovery is subscribe-before-snapshot with a
//! bounded overlap buffer and is driven only by caller-supplied events.

use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::Value;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use url::{Host, Url};

/// Ed25519 public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// Maximum signed regional payload size.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum endpoints in one regional list.
pub const MAX_ENDPOINTS: usize = 16;
/// Maximum length of scope, game, release, issuer, run, or URL strings.
pub const MAX_FIELD_LEN: usize = 256;
/// Maximum cache file size (signature plus payload plus envelope slack).
pub const MAX_CACHE_BYTES: usize = MAX_PAYLOAD_BYTES + SIGNATURE_LEN + 64;
/// Overlap buffer capacity between subscribe and snapshot.
pub const OVERLAP_CAP: usize = 32;
/// Disk cache magic.
const CACHE_MAGIC: &[u8; 4] = b"MBC1";

/// Verification or recovery failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    PayloadTooLarge,
    ListTooLarge,
    BadPublicKey,
    BadSignature,
    InvalidJson,
    InvalidField,
    ScopeMismatch,
    GameMismatch,
    ReleaseMismatch,
    InvalidEndpoint,
    Replay,
    Rollback,
    Expired,
    Cache,
    NotSubscribed,
    IdentityMismatch,
    StaleGeneration,
    Gap,
    Overflow,
    RecoveryExhausted,
    Closed,
    UnexpectedSnapshot,
}

/// One HTTPS or WSS regional endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub url: String,
}

/// Authenticated regional endpoint list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionalList {
    pub scope: String,
    pub game: String,
    pub release: String,
    pub revision: u64,
    pub expiry: u64,
    pub endpoints: Vec<Endpoint>,
}

/// Stateful verifier with a pinned key and expected identity.
#[derive(Clone, Debug)]
pub struct RegionalVerifier {
    pinned_key: [u8; PUBLIC_KEY_LEN],
    expected_scope: String,
    expected_game: String,
    expected_release: String,
    accepted_revision: Option<u64>,
}

impl RegionalVerifier {
    /// Pin a 32-byte Ed25519 public key and the expected scope, game, and release digest.
    pub fn new(
        pinned_key: &[u8],
        expected_scope: impl Into<String>,
        expected_game: impl Into<String>,
        expected_release: impl Into<String>,
    ) -> Result<Self, Error> {
        if pinned_key.len() != PUBLIC_KEY_LEN {
            return Err(Error::BadPublicKey);
        }
        let mut key = [0u8; PUBLIC_KEY_LEN];
        key.copy_from_slice(pinned_key);
        let expected_scope = expected_scope.into();
        let expected_game = expected_game.into();
        let expected_release = expected_release.into();
        bound_field(&expected_scope)?;
        bound_field(&expected_game)?;
        bound_field(&expected_release)?;
        Ok(Self {
            pinned_key: key,
            expected_scope,
            expected_game,
            expected_release,
            accepted_revision: None,
        })
    }

    /// Highest revision accepted by this verifier, if any.
    pub fn accepted_revision(&self) -> Option<u64> {
        self.accepted_revision
    }

    /// Verify a signature over exact raw payload bytes, then parse and validate.
    pub fn verify(
        &mut self,
        payload: &[u8],
        signature: &[u8],
        now: u64,
    ) -> Result<RegionalList, Error> {
        let list = verify_payload(
            &self.pinned_key,
            &self.expected_scope,
            &self.expected_game,
            &self.expected_release,
            payload,
            signature,
            now,
        )?;
        self.accept_revision(list.revision)?;
        Ok(list)
    }

    /// Persist a previously signed payload and signature as an opaque cache blob.
    pub fn store_cache(
        &self,
        path: &Path,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        if signature.len() != SIGNATURE_LEN {
            return Err(Error::BadSignature);
        }
        let mut blob = Vec::with_capacity(CACHE_MAGIC.len() + SIGNATURE_LEN + payload.len());
        blob.extend_from_slice(CACHE_MAGIC);
        blob.extend_from_slice(signature);
        blob.extend_from_slice(payload);
        fs::write(path, blob).map_err(|_| Error::Cache)
    }

    /// Load a disk cache and re-verify signature, bounds, identity, URLs, revision, and expiry.
    pub fn load_cache(&mut self, path: &Path, now: u64) -> Result<RegionalList, Error> {
        let blob = read_bounded_cache(path)?;
        if blob.len() < CACHE_MAGIC.len() + SIGNATURE_LEN || blob.len() > MAX_CACHE_BYTES {
            return Err(Error::Cache);
        }
        if &blob[..CACHE_MAGIC.len()] != CACHE_MAGIC {
            return Err(Error::Cache);
        }
        let signature = &blob[CACHE_MAGIC.len()..CACHE_MAGIC.len() + SIGNATURE_LEN];
        let payload = &blob[CACHE_MAGIC.len() + SIGNATURE_LEN..];
        self.verify(payload, signature, now)
    }

    fn accept_revision(&mut self, revision: u64) -> Result<(), Error> {
        if let Some(accepted) = self.accepted_revision {
            if revision == accepted {
                return Err(Error::Replay);
            }
            if revision < accepted {
                return Err(Error::Rollback);
            }
        }
        self.accepted_revision = Some(revision);
        Ok(())
    }
}

fn verify_payload(
    pinned_key: &[u8; PUBLIC_KEY_LEN],
    expected_scope: &str,
    expected_game: &str,
    expected_release: &str,
    payload: &[u8],
    signature: &[u8],
    now: u64,
) -> Result<RegionalList, Error> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::PayloadTooLarge);
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(Error::BadSignature);
    }
    UnparsedPublicKey::new(&ED25519, pinned_key)
        .verify(payload, signature)
        .map_err(|_| Error::BadSignature)?;
    parse_and_validate(
        expected_scope,
        expected_game,
        expected_release,
        payload,
        now,
    )
}

fn parse_and_validate(
    expected_scope: &str,
    expected_game: &str,
    expected_release: &str,
    payload: &[u8],
    now: u64,
) -> Result<RegionalList, Error> {
    let value: Value = serde_json::from_slice(payload).map_err(|_| Error::InvalidJson)?;
    let obj = value.as_object().ok_or(Error::InvalidJson)?;
    let scope = required_string(obj.get("scope"))?;
    let game = required_string(obj.get("game"))?;
    let release = required_string(obj.get("release"))?;
    let revision = required_u64(obj.get("revision"))?;
    let expiry = required_u64(obj.get("expiry"))?;
    if revision == 0 || expiry == 0 {
        return Err(Error::InvalidField);
    }
    if scope != expected_scope {
        return Err(Error::ScopeMismatch);
    }
    if game != expected_game {
        return Err(Error::GameMismatch);
    }
    if release != expected_release {
        return Err(Error::ReleaseMismatch);
    }
    if now >= expiry {
        return Err(Error::Expired);
    }
    let endpoints_val = obj
        .get("endpoints")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidField)?;
    if endpoints_val.is_empty() || endpoints_val.len() > MAX_ENDPOINTS {
        return Err(Error::ListTooLarge);
    }
    let mut endpoints = Vec::with_capacity(endpoints_val.len());
    for item in endpoints_val {
        let url = item.as_str().ok_or(Error::InvalidEndpoint)?;
        validate_endpoint(url)?;
        endpoints.push(Endpoint {
            url: url.to_string(),
        });
    }
    Ok(RegionalList {
        scope,
        game,
        release,
        revision,
        expiry,
        endpoints,
    })
}

fn required_string(value: Option<&Value>) -> Result<String, Error> {
    let s = value.and_then(Value::as_str).ok_or(Error::InvalidField)?;
    bound_field(s)?;
    Ok(s.to_string())
}

fn required_u64(value: Option<&Value>) -> Result<u64, Error> {
    value.and_then(Value::as_u64).ok_or(Error::InvalidField)
}

fn bound_field(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_FIELD_LEN {
        return Err(Error::InvalidField);
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidField);
    }
    Ok(())
}

/// Restrict endpoints to canonical HTTPS/WSS URLs with a valid host and port.
pub fn validate_endpoint(url: &str) -> Result<(), Error> {
    if url.is_empty() || url.len() > MAX_FIELD_LEN {
        return Err(Error::InvalidEndpoint);
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::InvalidEndpoint);
    }
    if url.contains('@') || url.contains('?') || url.contains('#') {
        return Err(Error::InvalidEndpoint);
    }
    if has_reserved_or_dangerous_encoding(url) {
        return Err(Error::InvalidEndpoint);
    }
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("wss://") {
        rest
    } else {
        return Err(Error::InvalidEndpoint);
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(Error::InvalidEndpoint);
    }
    if rest.contains('\\') {
        return Err(Error::InvalidEndpoint);
    }
    validate_original_authority(rest)?;
    if original_path_is_dangerous(rest) {
        return Err(Error::InvalidEndpoint);
    }
    let parsed = Url::parse(url).map_err(|_| Error::InvalidEndpoint)?;
    if parsed.cannot_be_a_base() {
        return Err(Error::InvalidEndpoint);
    }
    if parsed.scheme() != "https" && parsed.scheme() != "wss" {
        return Err(Error::InvalidEndpoint);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidEndpoint);
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(Error::InvalidEndpoint);
    }
    match parsed.host() {
        Some(Host::Domain(host)) if valid_domain_host(host) => {}
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
        _ => return Err(Error::InvalidEndpoint),
    }
    match parsed.port() {
        Some(0) => return Err(Error::InvalidEndpoint),
        Some(_) | None => {}
    }
    if parsed_path_is_dangerous(parsed.path()) || decoded_path_is_dangerous(parsed.path()) {
        return Err(Error::InvalidEndpoint);
    }
    if path_was_normalized(rest, parsed.path()) {
        return Err(Error::InvalidEndpoint);
    }
    if !serialized_matches_input(parsed.as_str(), url) {
        return Err(Error::InvalidEndpoint);
    }
    Ok(())
}

fn read_bounded_cache(path: &Path) -> Result<Vec<u8>, Error> {
    let mut file = File::open(path).map_err(|_| Error::Cache)?;
    let len = file.metadata().map_err(|_| Error::Cache)?.len();
    if len > MAX_CACHE_BYTES as u64 {
        return Err(Error::Cache);
    }
    let mut blob = vec![0u8; len as usize];
    file.read_exact(&mut blob).map_err(|_| Error::Cache)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).map_err(|_| Error::Cache)? != 0 {
        return Err(Error::Cache);
    }
    Ok(blob)
}

fn serialized_matches_input(serialized: &str, url: &str) -> bool {
    serialized == url || serialized.strip_suffix('/').is_some_and(|trimmed| trimmed == url)
}

fn validate_original_authority(rest: &str) -> Result<(), Error> {
    let authority = match rest.find('/') {
        Some(i) => &rest[..i],
        None => rest,
    };
    if authority.is_empty() {
        return Err(Error::InvalidEndpoint);
    }
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(Error::InvalidEndpoint)?;
        if end == 1 {
            return Err(Error::InvalidEndpoint);
        }
        let after = &authority[end + 1..];
        if after.is_empty() {
            return Ok(());
        }
        let port = after
            .strip_prefix(':')
            .ok_or(Error::InvalidEndpoint)?;
        return validate_port_text(port);
    }
    if authority.contains(']') || authority.bytes().filter(|b| *b == b':').count() > 1 {
        return Err(Error::InvalidEndpoint);
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(Error::InvalidEndpoint);
        }
        validate_port_text(port)?;
    }
    Ok(())
}

fn validate_port_text(port: &str) -> Result<(), Error> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidEndpoint);
    }
    if port.len() > 1 && port.starts_with('0') {
        return Err(Error::InvalidEndpoint);
    }
    let value: u32 = port.parse().map_err(|_| Error::InvalidEndpoint)?;
    if value == 0 || value > 65535 {
        return Err(Error::InvalidEndpoint);
    }
    Ok(())
}

fn path_was_normalized(rest: &str, parsed_path: &str) -> bool {
    let original = match rest.find('/') {
        Some(i) => &rest[i..],
        None => "",
    };
    if original.is_empty() {
        parsed_path != "/"
    } else {
        original != parsed_path
    }
}

fn decoded_path_is_dangerous(path: &str) -> bool {
    let Some(decoded) = percent_decode(path) else {
        return true;
    };
    parsed_path_is_dangerous(&decoded)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        if i + 2 >= bytes.len() {
            return None;
        }
        let decoded = match (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
            (Some(hi), Some(lo)) => (hi << 4) | lo,
            _ => return None,
        };
        out.push(decoded);
        i += 3;
    }
    String::from_utf8(out).ok()
}

fn valid_domain_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        first.is_ascii_alphanumeric()
            && last.is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

fn original_path_is_dangerous(rest: &str) -> bool {
    let path = match rest.find('/') {
        Some(i) => &rest[i..],
        None => return false,
    };
    parsed_path_is_dangerous(path)
}

fn parsed_path_is_dangerous(path: &str) -> bool {
    if path.contains('\\') || path.contains("//") {
        return true;
    }
    path.split('/').any(|segment| segment == "." || segment == "..")
}

fn has_reserved_or_dangerous_encoding(url: &str) -> bool {
    let bytes = url.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        if i + 2 >= bytes.len() {
            return true;
        }
        let decoded = match (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
            (Some(hi), Some(lo)) => (hi << 4) | lo,
            _ => return true,
        };
        if is_reserved_or_dangerous_byte(decoded) {
            return true;
        }
        i += 3;
    }
    false
}

fn is_reserved_or_dangerous_byte(byte: u8) -> bool {
    byte <= 0x20
        || byte == 0x7f
        || matches!(
            byte,
            b':' | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'\\'
                | b'.'
        )
}

fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Why a subscription closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    Expired,
    LastEvent,
    Gap,
    Overflow,
    Restart,
    Identity,
    RecoveryExhausted,
}

/// Result of applying one recovery event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    Buffered,
    Duplicate,
    Applied { revision: u64 },
    NeedSnapshot,
    Closed(CloseReason),
}

/// Snapshot installed only after subscribe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSnapshot {
    pub issuer: String,
    pub scope: String,
    pub run: String,
    pub generation: u64,
    pub revision: u64,
    pub expiry: u64,
}

/// Sequenced subscription event or grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEvent {
    pub issuer: String,
    pub scope: String,
    pub run: String,
    pub generation: u64,
    pub revision: u64,
    pub expiry: u64,
    pub last_event: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Subscribed,
    Live,
    Recovering,
    Closed(CloseReason),
}

/// Event-driven subscribe-before-snapshot recovery for one issuer/scope/run.
#[derive(Clone, Debug)]
pub struct Recovery {
    issuer: String,
    scope: String,
    run: String,
    phase: Phase,
    generation: Option<u64>,
    revision: u64,
    expiry: u64,
    overlap: Vec<StreamEvent>,
    initial_snapshot_done: bool,
    resnapshots_used: u8,
    last_event_seen: bool,
}

impl Recovery {
    /// Bind recovery to an expected issuer, scope, and run.
    pub fn new(
        issuer: impl Into<String>,
        scope: impl Into<String>,
        run: impl Into<String>,
    ) -> Result<Self, Error> {
        let issuer = issuer.into();
        let scope = scope.into();
        let run = run.into();
        bound_field(&issuer)?;
        bound_field(&scope)?;
        bound_field(&run)?;
        Ok(Self {
            issuer,
            scope,
            run,
            phase: Phase::Idle,
            generation: None,
            revision: 0,
            expiry: 0,
            overlap: Vec::new(),
            initial_snapshot_done: false,
            resnapshots_used: 0,
            last_event_seen: false,
        })
    }

    pub fn phase_closed(&self) -> Option<CloseReason> {
        match self.phase {
            Phase::Closed(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    pub fn resnapshots_used(&self) -> u8 {
        self.resnapshots_used
    }

    pub fn overlap_len(&self) -> usize {
        self.overlap.len()
    }

    /// One-shot deadline for the current grant. The caller schedules expiry; this crate never waits.
    pub fn deadline(&self) -> Option<u64> {
        match self.phase {
            Phase::Live | Phase::Recovering | Phase::Subscribed if self.expiry != 0 => {
                Some(self.expiry)
            }
            _ => None,
        }
    }

    /// Open the subscription. Required before the first snapshot or a recovery snapshot.
    pub fn subscribe(&mut self) -> Result<(), Error> {
        match self.phase {
            Phase::Closed(_) => Err(Error::Closed),
            Phase::Idle | Phase::Subscribed => {
                self.phase = Phase::Subscribed;
                Ok(())
            }
            Phase::Live => Ok(()),
            Phase::Recovering => {
                self.phase = Phase::Recovering;
                Ok(())
            }
        }
    }

    /// Install a snapshot after subscribe. Events newer than the snapshot revision are drained.
    pub fn snapshot(&mut self, snapshot: StreamSnapshot, now: u64) -> Result<RecoveryAction, Error> {
        if let Phase::Closed(reason) = self.phase {
            return Ok(RecoveryAction::Closed(reason));
        }
        if matches!(self.phase, Phase::Idle) {
            return Err(Error::NotSubscribed);
        }
        if matches!(self.phase, Phase::Live) {
            return Err(Error::UnexpectedSnapshot);
        }
        self.check_snapshot(&snapshot, now)?;
        if self.initial_snapshot_done {
            if self.resnapshots_used >= 1 {
                self.close(CloseReason::RecoveryExhausted);
                return Err(Error::RecoveryExhausted);
            }
            self.resnapshots_used = 1;
        } else {
            self.initial_snapshot_done = true;
        }
        self.generation = Some(snapshot.generation);
        self.revision = snapshot.revision;
        self.expiry = snapshot.expiry;
        self.last_event_seen = false;
        self.phase = Phase::Live;
        self.drain_overlap(now)
    }

    /// Buffer or apply one event. Duplicates are ignored. Gaps and overflow recover once.
    pub fn event(&mut self, event: StreamEvent, now: u64) -> Result<RecoveryAction, Error> {
        if let Phase::Closed(reason) = self.phase {
            return Ok(RecoveryAction::Closed(reason));
        }
        if matches!(self.phase, Phase::Idle) {
            return Err(Error::NotSubscribed);
        }
        self.check_event_identity(&event)?;
        if event.generation == 0 || event.revision == 0 || event.expiry == 0 {
            return Err(Error::InvalidField);
        }
        if now >= event.expiry {
            self.close(CloseReason::Expired);
            return Ok(RecoveryAction::Closed(CloseReason::Expired));
        }
        match self.phase {
            Phase::Subscribed | Phase::Recovering => self.buffer(event),
            Phase::Live => self.apply_live(event, now),
            Phase::Idle => Err(Error::NotSubscribed),
            Phase::Closed(reason) => Ok(RecoveryAction::Closed(reason)),
        }
    }

    /// Close at a known grant deadline. This is a one-shot caller action, not a poll.
    pub fn expire(&mut self, now: u64) -> Result<RecoveryAction, Error> {
        if let Phase::Closed(reason) = self.phase {
            return Ok(RecoveryAction::Closed(reason));
        }
        if self.expiry != 0 && now >= self.expiry {
            let reason = if self.last_event_seen {
                CloseReason::LastEvent
            } else {
                CloseReason::Expired
            };
            self.close(reason);
            return Ok(RecoveryAction::Closed(reason));
        }
        Ok(RecoveryAction::Duplicate)
    }

    fn check_snapshot(&self, snapshot: &StreamSnapshot, now: u64) -> Result<(), Error> {
        if snapshot.issuer != self.issuer || snapshot.scope != self.scope || snapshot.run != self.run
        {
            return Err(Error::IdentityMismatch);
        }
        bound_field(&snapshot.issuer)?;
        bound_field(&snapshot.scope)?;
        bound_field(&snapshot.run)?;
        if snapshot.generation == 0 || snapshot.revision == 0 || snapshot.expiry == 0 {
            return Err(Error::InvalidField);
        }
        if now >= snapshot.expiry {
            return Err(Error::Expired);
        }
        if let Some(generation) = self.generation {
            if snapshot.generation < generation {
                return Err(Error::StaleGeneration);
            }
        }
        Ok(())
    }

    fn check_event_identity(&self, event: &StreamEvent) -> Result<(), Error> {
        if event.issuer != self.issuer || event.scope != self.scope || event.run != self.run {
            return Err(Error::IdentityMismatch);
        }
        bound_field(&event.issuer)?;
        bound_field(&event.scope)?;
        bound_field(&event.run)?;
        Ok(())
    }

    fn buffer(&mut self, event: StreamEvent) -> Result<RecoveryAction, Error> {
        if self.overlap.iter().any(|held| {
            held.generation == event.generation && held.revision == event.revision
        }) {
            return Ok(RecoveryAction::Duplicate);
        }
        if self.overlap.len() >= OVERLAP_CAP {
            return self.on_overflow();
        }
        if self.expiry == 0 || event.expiry < self.expiry {
            self.expiry = event.expiry;
        }
        self.overlap.push(event);
        Ok(RecoveryAction::Buffered)
    }

    fn apply_live(&mut self, event: StreamEvent, now: u64) -> Result<RecoveryAction, Error> {
        let generation = self.generation.ok_or(Error::NotSubscribed)?;
        if event.generation < generation {
            return Err(Error::StaleGeneration);
        }
        if event.generation > generation {
            return self.begin_recovery(event, CloseReason::Restart);
        }
        if self.last_event_seen {
            return Ok(RecoveryAction::Duplicate);
        }
        if event.revision <= self.revision {
            return Ok(RecoveryAction::Duplicate);
        }
        let expected = self.revision.saturating_add(1);
        if event.revision != expected {
            return self.begin_recovery(event, CloseReason::Gap);
        }
        self.revision = event.revision;
        self.expiry = event.expiry;
        if event.last_event {
            self.last_event_seen = true;
        }
        if now >= self.expiry {
            let reason = if self.last_event_seen {
                CloseReason::LastEvent
            } else {
                CloseReason::Expired
            };
            self.close(reason);
            return Ok(RecoveryAction::Closed(reason));
        }
        Ok(RecoveryAction::Applied {
            revision: event.revision,
        })
    }

    fn drain_overlap(&mut self, now: u64) -> Result<RecoveryAction, Error> {
        let mut pending = std::mem::take(&mut self.overlap);
        pending.sort_by(|a, b| {
            a.generation
                .cmp(&b.generation)
                .then(a.revision.cmp(&b.revision))
        });
        let mut applied_any = false;
        for event in pending {
            match self.apply_live(event, now)? {
                RecoveryAction::Applied { .. } => applied_any = true,
                RecoveryAction::Duplicate => {}
                RecoveryAction::NeedSnapshot => return Ok(RecoveryAction::NeedSnapshot),
                RecoveryAction::Closed(reason) => return Ok(RecoveryAction::Closed(reason)),
                RecoveryAction::Buffered => {}
            }
        }
        if applied_any {
            Ok(RecoveryAction::Applied {
                revision: self.revision,
            })
        } else {
            Ok(RecoveryAction::Applied {
                revision: self.revision,
            })
        }
    }

    fn begin_recovery(
        &mut self,
        event: StreamEvent,
        reason: CloseReason,
    ) -> Result<RecoveryAction, Error> {
        if !self.initial_snapshot_done {
            return self.buffer(event);
        }
        if self.resnapshots_used >= 1 {
            let close = match reason {
                CloseReason::Restart => CloseReason::Restart,
                CloseReason::Overflow => CloseReason::Overflow,
                _ => CloseReason::RecoveryExhausted,
            };
            self.close(close);
            return Ok(RecoveryAction::Closed(close));
        }
        self.overlap.clear();
        self.phase = Phase::Recovering;
        self.last_event_seen = false;
        if event.generation > self.generation.unwrap_or(0) {
            self.generation = Some(event.generation);
        }
        let _ = self.buffer(event);
        Ok(RecoveryAction::NeedSnapshot)
    }

    fn on_overflow(&mut self) -> Result<RecoveryAction, Error> {
        if !self.initial_snapshot_done {
            self.close(CloseReason::Overflow);
            return Ok(RecoveryAction::Closed(CloseReason::Overflow));
        }
        if self.resnapshots_used >= 1 || matches!(self.phase, Phase::Recovering) {
            self.close(CloseReason::Overflow);
            return Ok(RecoveryAction::Closed(CloseReason::Overflow));
        }
        self.overlap.clear();
        self.phase = Phase::Recovering;
        Ok(RecoveryAction::NeedSnapshot)
    }

    fn close(&mut self, reason: CloseReason) {
        self.overlap.clear();
        self.phase = Phase::Closed(reason);
    }
}

#[cfg(test)]
mod tests;
