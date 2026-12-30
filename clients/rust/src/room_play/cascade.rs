//! Native LAN → DNS-SD → WAN ICE → permitted rendezvous relay admission.
//!
//! The broker's slots address signaling sockets. Only the creator's roster
//! assigns simulation seats. Every WAN edge remains idle until all seats have
//! opted in, including LAN seats. Relay permission is negotiated for the whole
//! room before any simulation frames can traverse the broker.

mod mesh;
mod quality;
pub(super) use mesh::{PlayMesh, MESH_PREFIX};

use super::*;
use crate::{
    room_invitation::{validate_lan_endpoints, RoomInvitation, MAX_LAN_ENDPOINTS},
    room_mesh::{stun_only_servers, EventWait, LinkDriver, MeshEvent, PeerLink},
    room_policy::{negotiate_member_policies, RoomPolicy},
    room_signal::{decode_arena_signal, encode_arena_signal, SignalEvent, SignalSession},
    room_transport::{
        Encoding, IceConfig, RoomConfig, RoomMode, MAX_SEATS, PENDING_QUEUE, SIGNAL_QUEUE,
    },
    rooms::{LanConfig, LanHostEvent, LanHostPeerId},
};
use std::{
    collections::{BTreeMap, VecDeque},
    future::pending,
    net::{SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc as asynchronous, watch};

const LAN_ATTEMPT: Duration = Duration::from_secs(2);
const DISCOVERY_BUDGET: Duration = Duration::from_millis(450);
const ICE_ATTEMPT: Duration = Duration::from_millis(crate::room_mesh::DIRECT_FALLBACK_MS);
pub(super) const ADMISSION_TIMEOUT: Duration = Duration::from_secs(42);
const PREFIX: &str = "cascade:";
const LAN_READY: &str = "cascade:lan-ready";
/// Aggregate play/ICE command queue. One full mesh drain can emit
/// [`SIGNAL_QUEUE`] signals on every seat; keep that burst bounded.
const CASCADE_COMMAND_QUEUE: usize = SIGNAL_QUEUE * MAX_SEATS as usize;
/// One admitted LAN/WAN seat can receive a full-room ICE fanout before the
/// driver drains. Bound the inbound event queue to the same mesh burst.
const CASCADE_INBOUND_QUEUE: usize = SIGNAL_QUEUE * MAX_SEATS as usize;
/// Per current_thread turn, host/guest ICE servicing yields back to inbound
/// SignalEvent and command arms. Sized under [`PENDING_QUEUE`] so a burst
/// cannot hide hellos; this does not lengthen [`ADMISSION_TIMEOUT`].
const EDGE_SERVICE_BUDGET: usize = PENDING_QUEUE / 2;

/// Caller-configured WAN signaling service. The URL comes from trusted product
/// configuration. An invitation cannot supply or override the relay policy.
pub struct CascadeWan {
    pub config: RoomConfig,
    pub allow_relay: bool,
}

/// One invitation and routing policy for one native peer room.
pub struct CascadeRoom {
    pub(super) invitation: RoomInvitation,
    policy: RoomPolicy,
    role: Role,
    wan: Option<CascadeWan>,
}

enum Role {
    Creator(Vec<LanRoom>),
    Guest(Vec<LanConfig>),
}

impl CascadeRoom {
    /// Listeners are bound to the advertised interfaces and use the same identity.
    /// Supply no WAN configuration to create a room offline.
    pub fn create(
        invitation: RoomInvitation,
        policy: RoomPolicy,
        listeners: Vec<LanRoom>,
        wan: Option<CascadeWan>,
    ) -> Result<Self, RoomError> {
        if listeners.len() != invitation.lan_endpoints.len()
            || !listeners
                .iter()
                .zip(&invitation.lan_endpoints)
                .all(|(listener, endpoint)| listener.socket().invite_url() == *endpoint)
        {
            return Err(RoomError::InvalidConfig);
        }
        Self::new(invitation, policy, Role::Creator(listeners), wan)
    }

    /// Try advertised LAN interfaces in order, then caller-supplied DNS-SD or
    /// mDNS results, then one bounded runtime DNS-SD browse. The same
    /// invitation pin authenticates each.
    pub fn join(
        invitation: RoomInvitation,
        policy: RoomPolicy,
        discovered_lan: Vec<String>,
        wan: Option<CascadeWan>,
        loopback_origin_port: Option<NonZeroU16>,
    ) -> Result<Self, RoomError> {
        if !policy.allows_direct() {
            return Err(RoomError::InvalidConfig);
        }
        invitation
            .validate()
            .map_err(|_| RoomError::InvalidConfig)?;
        validate_lan_endpoints(&discovered_lan).map_err(|_| RoomError::InvalidConfig)?;
        let mut endpoints = invitation.lan_endpoints.clone();
        for endpoint in discovered_lan {
            if !endpoints.contains(&endpoint) && endpoints.len() < MAX_LAN_ENDPOINTS {
                endpoints.push(endpoint);
            }
        }
        let mut lan = Vec::with_capacity(endpoints.len());
        if !endpoints.is_empty() {
            let fingerprint = invitation
                .tls_fingerprint
                .as_deref()
                .ok_or(RoomError::InvalidConfig)?;
            let pin = (0..fingerprint.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&fingerprint[index..index + 2], 16))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| RoomError::InvalidConfig)?;
            for endpoint in endpoints {
                let mut config = LanConfig::peer_room(endpoint, pin.clone());
                config.auto_reconnect = false;
                config.loopback_origin_port = loopback_origin_port;
                config.admit().map_err(|_| RoomError::InvalidConfig)?;
                lan.push(config);
            }
        }
        Self::new(invitation, policy, Role::Guest(lan), wan)
    }

    fn new(
        invitation: RoomInvitation,
        policy: RoomPolicy,
        role: Role,
        wan: Option<CascadeWan>,
    ) -> Result<Self, RoomError> {
        invitation
            .validate()
            .map_err(|_| RoomError::InvalidConfig)?;
        let has_lan = match &role {
            Role::Creator(listeners) => !listeners.is_empty(),
            Role::Guest(endpoints) => !endpoints.is_empty(),
        };
        if !policy.allows_direct() || (!has_lan && wan.is_none()) {
            return Err(RoomError::InvalidConfig);
        }
        if let Some(CascadeWan { config, .. }) = &wan {
            if config.room != invitation.room
                || config.ticket != invitation.ticket
                || config.release != invitation.content_release
                || config.count != invitation.count
                || config.mode != RoomMode::Rendezvous
                || config.encoding != Encoding::StrictProtobuf
                || !stun_only_servers(&config.ice)
            {
                return Err(RoomError::InvalidConfig);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis() as i64)
                .unwrap_or_default();
            config.validate(now).map_err(|_| RoomError::InvalidConfig)?;
        }
        Ok(Self {
            invitation,
            policy,
            role,
            wan,
        })
    }

    pub(super) fn creator(&self) -> bool {
        matches!(self.role, Role::Creator(_))
    }

    pub(super) fn matches(&self, config: &RoomConfig, creator: bool) -> bool {
        self.creator() == creator
            && self.invitation.count == config.count
            && self.invitation.ticket == config.ticket
            && self.invitation.room == config.room
            && self.invitation.content_release == config.release
    }

    pub(super) fn launch(self, output: SyncSender<Message>) -> Result<CascadeLink, RoomError> {
        let (tx, rx) = asynchronous::channel(CASCADE_COMMAND_QUEUE);
        let (stop, mut stopped) = watch::channel(false);
        let ice = self
            .wan
            .as_ref()
            .map(|wan| wan.config.ice.clone())
            .unwrap_or_default();
        let wan_used = Arc::new(AtomicBool::new(false));
        let worker_wan_used = wan_used.clone();
        std::thread::Builder::new()
            .name("room-play-cascade".into())
            .spawn(move || {
                let run = || -> Result<(), RoomError> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(transport_error)?;
                    runtime.block_on(async {
                        tokio::select! {
                            biased;
                            _ = stopped.changed() => Ok(()),
                            result = run(self, rx, &output, &worker_wan_used) => result,
                        }
                    })
                };
                let event = match run() {
                    Ok(()) => RoomEvent::Closed,
                    Err(error) => RoomEvent::Failed(error),
                };
                let _ = output.send(Message::network(event));
            })
            .map_err(transport_error)?;
        Ok(CascadeLink {
            commands: tx,
            stop,
            ice,
            wan_used,
        })
    }
}

fn transport_error(error: impl std::fmt::Display) -> RoomError {
    RoomError::Transport(error.to_string())
}

pub(super) struct CascadeLink {
    commands: asynchronous::Sender<SendFrame>,
    stop: watch::Sender<bool>,
    ice: IceConfig,
    wan_used: Arc<AtomicBool>,
}

impl CascadeLink {
    pub(super) fn mesh_uses_wan(&self) -> bool {
        self.wan_used.load(Ordering::Acquire)
    }

    pub(super) fn mesh_ice(&self, allow_stun: bool) -> IceConfig {
        if allow_stun {
            self.ice.clone()
        } else {
            IceConfig::lan()
        }
    }

    pub(super) fn admission_open(&self) -> bool {
        !*self.stop.borrow()
    }

    pub(super) fn close_admission(&self) {
        self.stop.send_if_modified(|stopped| {
            if *stopped {
                return false;
            }
            *stopped = true;
            true
        });
    }

    pub(super) fn send(&self, seat: u8, bytes: Vec<u8>) -> Result<(), RoomError> {
        if !self.admission_open() {
            return Err(RoomError::Closed);
        }
        self.commands
            .try_send(SendFrame { seat, bytes })
            .map_err(|error| match error {
                asynchronous::error::TrySendError::Full(_) => RoomError::QueueFull,
                asynchronous::error::TrySendError::Closed(_) => RoomError::Closed,
            })
    }
}

impl Drop for CascadeLink {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

struct SendFrame {
    seat: u8,
    bytes: Vec<u8>,
}

fn publish(output: &SyncSender<Message>, event: RoomEvent) -> Result<(), RoomError> {
    output
        .send(Message::network(event))
        .map_err(|_| RoomError::Closed)
}

fn frame(seat: u8, bytes: Vec<u8>) -> RoomEvent {
    RoomEvent::Frame {
        seat,
        bytes,
        latest: false,
        seq: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Consent {
    policy: RoomPolicy,
    relay: bool,
}

impl Consent {
    fn new(policy: RoomPolicy, wan: Option<&CascadeWan>) -> Self {
        Self {
            policy,
            relay: policy.allows_server() && wan.is_some_and(|wan| wan.allow_relay),
        }
    }

    fn code(self) -> &'static str {
        match (self.policy, self.relay) {
            (RoomPolicy::Auto, true) => "auto-relay",
            (RoomPolicy::Auto, false) => "auto",
            _ => "direct",
        }
    }

    fn parse(code: &str) -> Result<Self, RoomError> {
        match code {
            "auto-relay" => Ok(Self {
                policy: RoomPolicy::Auto,
                relay: true,
            }),
            "auto" => Ok(Self {
                policy: RoomPolicy::Auto,
                relay: false,
            }),
            "direct" => Ok(Self {
                policy: RoomPolicy::DirectOnly,
                relay: false,
            }),
            _ => Err(RoomError::Protocol),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Address {
    Lan(usize, LanHostPeerId),
    Wan(u8),
}

struct Member {
    address: Address,
    consent: Consent,
}

/// One host-owned sequence of seat assignments. A signaling slot or LAN peer
/// ID has meaning only together with its transport and never appears in play.
struct Roster {
    members: Vec<Option<Member>>,
}

impl Roster {
    fn new(count: u8) -> Self {
        Self {
            members: (1..count).map(|_| None).collect(),
        }
    }

    fn get(&self, seat: u8) -> Option<&Member> {
        self.members
            .get(usize::from(seat.checked_sub(1)?))?
            .as_ref()
    }

    fn seat(&self, address: Address) -> Option<u8> {
        self.members
            .iter()
            .position(|member| {
                member
                    .as_ref()
                    .is_some_and(|member| member.address == address)
            })
            .map(|index| index as u8 + 1)
    }

    fn seated(&self, address: Address) -> bool {
        self.seat(address).is_some()
    }

    fn admit(&mut self, address: Address, consent: Consent) -> Option<u8> {
        if self.seat(address).is_some() {
            return None;
        }
        let index = self.members.iter().position(Option::is_none)?;
        self.members[index] = Some(Member { address, consent });
        Some(index as u8 + 1)
    }

    fn full(&self) -> bool {
        self.members.iter().all(Option::is_some)
    }

    fn iter(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().flatten()
    }

    fn relay(&self, host: Consent) -> Result<bool, RoomError> {
        let policies: Vec<_> = std::iter::once(host.policy)
            .chain(self.iter().map(|member| member.consent.policy))
            .collect();
        let effective = negotiate_member_policies(&policies).map_err(transport_error)?;
        Ok(effective.allows_server()
            && host.relay
            && self
                .iter()
                .all(|member| !matches!(member.address, Address::Wan(_)) || member.consent.relay))
    }
}

/// Browser rendezvous starts only after `cascade:hello:*` on every broker
/// slot `1..count-1`. Native mixed rooms still start from a full roster so
/// LAN seats count; seated WAN members must already have an edge.
fn cascade_ready_to_negotiate(
    count: u8,
    admission: &Roster,
    edges: &BTreeMap<u8, Edge>,
) -> bool {
    if !admission.full() {
        return false;
    }
    let seated_wan_ready = admission.iter().all(|member| match member.address {
        Address::Wan(slot) => edges.contains_key(&slot),
        Address::Lan(_, _) => true,
    });
    if !seated_wan_ready {
        return false;
    }
    let wan_only = admission
        .iter()
        .all(|member| matches!(member.address, Address::Wan(_)));
    if wan_only {
        (1..count).all(|slot| edges.contains_key(&slot) && admission.seated(Address::Wan(slot)))
    } else {
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelloVerdict {
    Accept,
    Duplicate,
    Reject,
}

/// Classify a `cascade:hello:*` from a broker slot. Duplicate or already
/// seated hellos are ignored. Negotiating, invalid, excess, and post-seal
/// hellos are rejected. Slow or reordered first hellos stay admissible.
fn wan_hello_verdict(
    count: u8,
    slot: u8,
    negotiating: bool,
    duplicate: bool,
    consent_ok: bool,
    roster_full: bool,
) -> HelloVerdict {
    if slot == 0 || slot >= count {
        return HelloVerdict::Reject;
    }
    if duplicate {
        return HelloVerdict::Duplicate;
    }
    if negotiating || !consent_ok || roster_full {
        return HelloVerdict::Reject;
    }
    HelloVerdict::Accept
}

async fn run(
    room: CascadeRoom,
    mut commands: asynchronous::Receiver<SendFrame>,
    output: &SyncSender<Message>,
    wan_used: &AtomicBool,
) -> Result<(), RoomError> {
    let consent = Consent::new(room.policy, room.wan.as_ref());
    match room.role {
        Role::Creator(lan) => {
            host(
                room.invitation,
                consent,
                lan,
                room.wan,
                commands,
                output,
                wan_used,
            )
            .await
        }
        Role::Guest(lan) => {
            let mut failure = RoomError::NotReady;
            let attempted: Vec<String> = lan.iter().map(|config| config.url.clone()).collect();
            let template = lan.first().cloned();
            let mut tries = 0usize;
            for config in lan {
                tries += 1;
                match try_lan(config, &room.invitation, consent).await {
                    Ok(link) => return play_lan(link, commands, output).await,
                    Err(error) => failure = error,
                }
            }
            if let Some(configs) = discover_guest_lan(
                &room.invitation,
                consent.policy,
                template.as_ref(),
                &attempted,
                tries,
            )
            .await
            {
                for config in configs {
                    match try_lan(config, &room.invitation, consent).await {
                        Ok(link) => return play_lan(link, commands, output).await,
                        Err(error) => failure = error,
                    }
                }
            }
            let wan = room.wan.ok_or(failure)?;
            guest(consent, wan.config, commands, output).await
        }
    }
}

struct LanClient {
    session: RoomSession,
    events: asynchronous::Receiver<RoomEvent>,
}

async fn play_lan(
    mut link: LanClient,
    mut commands: asynchronous::Receiver<SendFrame>,
    output: &SyncSender<Message>,
) -> Result<(), RoomError> {
    publish(output, RoomEvent::Admitted { seat: 0 })?;
    publish(output, RoomEvent::Route { direct: true })?;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(frame) => link.session.send_reliable(frame.bytes)?,
                None => return Ok(()),
            },
            event = link.events.recv() => match event {
                Some(RoomEvent::Failed(error)) => return Err(error),
                Some(RoomEvent::Closed) | None => return Err(RoomError::Closed),
                Some(event @ RoomEvent::Frame { .. }) => publish(output, event)?,
                Some(_) => {},
            }
        }
    }
}

fn invitation_pin(invitation: &RoomInvitation) -> Option<Vec<u8>> {
    let fingerprint = invitation.tls_fingerprint.as_deref()?;
    (0..fingerprint.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&fingerprint[index..index + 2], 16).ok())
        .collect()
}

fn discovery_ready(
    invitation: &RoomInvitation,
    policy: RoomPolicy,
    template: Option<&LanConfig>,
) -> bool {
    policy.allows_direct()
        && invitation.tls_fingerprint.is_some()
        && invitation_pin(invitation).is_some()
        && template
            .map(|config| config.url.as_str())
            .or_else(|| invitation.lan_endpoints.first().map(String::as_str))
            .is_some_and(|url| crate::room_invitation::validate_lan_endpoint(url).is_ok())
}

fn rewrite_discovered_endpoint(template: &str, addr: SocketAddrV4) -> Option<String> {
    if !addr.ip().is_private() || addr.port() == 0 {
        return None;
    }
    let rest = template.strip_prefix("wss://")?;
    let path = rest.find('/').map(|index| &rest[index..]).unwrap_or("");
    let url = format!("wss://{}:{}{}", addr.ip(), addr.port(), path);
    crate::room_invitation::validate_lan_endpoint(&url).ok()?;
    Some(url)
}

fn discovered_lan_configs(
    invitation: &RoomInvitation,
    template: Option<&LanConfig>,
    attempted: &[String],
    found: &[SocketAddrV4],
    already_tried: usize,
) -> Vec<LanConfig> {
    let Some(pin) = invitation_pin(invitation) else {
        return Vec::new();
    };
    let template_url = template
        .map(|config| config.url.as_str())
        .or_else(|| invitation.lan_endpoints.first().map(String::as_str));
    let Some(template_url) = template_url else {
        return Vec::new();
    };
    if crate::room_invitation::validate_lan_endpoint(template_url).is_err() {
        return Vec::new();
    }
    let origin = template.and_then(|config| config.loopback_origin_port);
    let mut configs = Vec::new();
    let mut seen = attempted.to_vec();
    for addr in found {
        if already_tried + configs.len() >= MAX_LAN_ENDPOINTS {
            break;
        }
        let Some(url) = rewrite_discovered_endpoint(template_url, *addr) else {
            continue;
        };
        if seen.contains(&url) {
            continue;
        }
        seen.push(url.clone());
        let mut config = LanConfig::peer_room(url, pin.clone());
        config.auto_reconnect = false;
        config.loopback_origin_port = origin;
        if config.admit().is_ok() {
            configs.push(config);
        }
    }
    configs
}

fn host_discovery_addresses(lan: &[LanRoom]) -> Vec<SocketAddrV4> {
    let mut addrs = Vec::new();
    for listener in lan {
        let SocketAddr::V4(addr) = listener.socket().local_addr() else {
            continue;
        };
        if addr.ip().is_private()
            && addr.port() != 0
            && !addrs.contains(&addr)
            && addrs.len() < multiplayer_discovery::MAX_ADDRESSES
        {
            addrs.push(addr);
        }
    }
    addrs
}

fn advertise_host(
    invitation: &RoomInvitation,
    lan: &[LanRoom],
) -> Option<multiplayer_discovery::Publication> {
    let addrs = host_discovery_addresses(lan);
    if addrs.is_empty() {
        return None;
    }
    multiplayer_discovery::advertise(&invitation.room, &invitation.content_release, &addrs).ok()
}

async fn discover_guest_lan(
    invitation: &RoomInvitation,
    policy: RoomPolicy,
    template: Option<&LanConfig>,
    attempted: &[String],
    already_tried: usize,
) -> Option<Vec<LanConfig>> {
    if !discovery_ready(invitation, policy, template) || already_tried >= MAX_LAN_ENDPOINTS {
        return None;
    }
    let room = invitation.room.clone();
    let release = invitation.content_release.clone();
    let found = tokio::task::spawn_blocking(move || {
        multiplayer_discovery::resolve(&room, &release, DISCOVERY_BUDGET)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default();
    let configs = discovered_lan_configs(invitation, template, attempted, &found, already_tried);
    if configs.is_empty() {
        None
    } else {
        Some(configs)
    }
}

async fn try_lan(
    config: LanConfig,
    invitation: &RoomInvitation,
    consent: Consent,
) -> Result<LanClient, RoomError> {
    let session = RoomSession::connect_lan_with_policy(config, consent.policy, false)?;
    let subscription = session.subscribe();
    let (tx, mut events) = asynchronous::channel(CASCADE_INBOUND_QUEUE);
    std::thread::Builder::new()
        .name("room-play-cascade-lan".into())
        .spawn(move || {
            while let Some(event) = subscription.wait() {
                if tx.blocking_send(event).is_err() {
                    break;
                }
            }
        })
        .map_err(transport_error)?;
    let handshake = async {
        while let Some(event) = events.recv().await {
            match event {
                RoomEvent::Admitted { .. } => session.send_reliable(
                    encode_arena_signal(&format!(
                        "{PREFIX}lan:{}:{}:{}",
                        invitation.room,
                        invitation.ticket,
                        consent.code()
                    ))
                    .map_err(transport_error)?,
                )?,
                RoomEvent::Frame { bytes, .. }
                    if decode_arena_signal(&bytes).as_deref() == Ok(LAN_READY) =>
                {
                    return Ok(())
                }
                RoomEvent::Failed(error) => return Err(error),
                RoomEvent::Closed => break,
                _ => {}
            }
        }
        Err(RoomError::Closed)
    };
    tokio::time::timeout(LAN_ATTEMPT, handshake)
        .await
        .map_err(|_| RoomError::NotReady)??;
    Ok(LanClient { session, events })
}

fn lan_hello(bytes: &[u8], invitation: &RoomInvitation) -> Result<Consent, RoomError> {
    let hello = decode_arena_signal(bytes).map_err(|_| RoomError::Protocol)?;
    let body = hello
        .strip_prefix("cascade:lan:")
        .ok_or(RoomError::Protocol)?;
    let (room, proof) = body.split_once(':').ok_or(RoomError::Protocol)?;
    let (ticket, policy) = proof.split_once(':').ok_or(RoomError::Protocol)?;
    if room != invitation.room || ticket != invitation.ticket {
        return Err(RoomError::Protocol);
    }
    Consent::parse(policy)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WanRoute {
    Connecting,
    Direct,
    Relay,
}

struct Edge {
    link: Option<PeerLink>,
    remote_open: bool,
    route: WanRoute,
    quality: quality::HostCompare,
    guest_quality: quality::GuestEcho,
    quality_until: Option<tokio::time::Instant>,
    /// Outbound ICE waiting to signal. Capped at [`CASCADE_INBOUND_QUEUE`].
    pending_ice: VecDeque<String>,
    /// Mesh events waiting to apply. Capped at [`CASCADE_INBOUND_QUEUE`].
    pending_events: VecDeque<MeshEvent>,
}

impl Edge {
    fn new() -> Self {
        Self {
            link: None,
            remote_open: false,
            route: WanRoute::Connecting,
            quality: quality::HostCompare::default(),
            guest_quality: quality::GuestEcho::default(),
            quality_until: None,
            pending_ice: VecDeque::new(),
            pending_events: VecDeque::new(),
        }
    }

    fn work_pending(&self) -> bool {
        !self.pending_ice.is_empty() || !self.pending_events.is_empty()
    }

    fn enqueue_ice(&mut self, text: String) -> Result<(), RoomError> {
        if self.pending_ice.len() >= CASCADE_INBOUND_QUEUE {
            return Err(RoomError::QueueFull);
        }
        self.pending_ice.push_back(text);
        Ok(())
    }

    fn enqueue_event(&mut self, event: MeshEvent) -> Result<(), RoomError> {
        if self.pending_events.len() >= CASCADE_INBOUND_QUEUE {
            return Err(RoomError::QueueFull);
        }
        self.pending_events.push_back(event);
        Ok(())
    }

    fn start(
        &mut self,
        initiator: bool,
        ice: &IceConfig,
        wake: &EventWait,
    ) -> Result<(), RoomError> {
        let mut link = PeerLink::new(initiator, ice.clone(), false, LinkDriver::Native);
        // Both Auto and DirectOnly try host/STUN ICE first. Only the separate
        // rendezvous relay can be used after ICE fails and the roster permits it.
        link.set_policy(RoomPolicy::DirectOnly);
        link.attach_wait(wake);
        link.start(false).map_err(transport_error)?;
        self.link = Some(link);
        Ok(())
    }

    fn ice(&mut self, text: &str) -> Result<(), RoomError> {
        if self.route == WanRoute::Connecting {
            self.link
                .as_mut()
                .ok_or(RoomError::Protocol)?
                .receive_text(text, false)
                .map_err(transport_error)?;
        }
        Ok(())
    }

    fn send_direct(&mut self, bytes: &[u8]) -> Result<(), RoomError> {
        if self
            .link
            .as_mut()
            .is_some_and(|link| link.send(bytes, false))
        {
            Ok(())
        } else {
            Err(RoomError::NotReady)
        }
    }

    fn direct_ready(&self) -> bool {
        self.remote_open && self.link.as_ref().is_some_and(PeerLink::opened)
    }
}

async fn next_signal(signaling: &mut Option<SignalSession>) -> Result<SignalEvent, RoomError> {
    match signaling {
        Some(signal) => signal.next_event().await.map_err(transport_error),
        None => pending().await,
    }
}

async fn signal(
    session: &mut Option<SignalSession>,
    slot: u8,
    text: &str,
) -> Result<(), RoomError> {
    session
        .as_mut()
        .ok_or(RoomError::NotReady)?
        .send_mesh_signal(slot, text)
        .await
        .map_err(transport_error)
}

async fn offer(config: Option<RoomConfig>, creator: bool) -> Result<SignalSession, RoomError> {
    let Some(config) = config else {
        return pending().await;
    };
    SignalSession::connect_cascade(config, creator)
        .await
        .map_err(transport_error)
}

async fn deadline(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => pending().await,
    }
}

fn quality_signal(bytes: &[u8]) -> Option<String> {
    if !quality::signal_frame_prefix(bytes) {
        return None;
    }
    let text = decode_arena_signal(bytes).ok()?;
    quality::is_quality_text(&text).then_some(text)
}

fn earliest_quality_deadline(edges: &BTreeMap<u8, Edge>) -> Option<tokio::time::Instant> {
    edges
        .values()
        .filter(|edge| {
            edge.route == WanRoute::Connecting
                && edge.quality.started()
                && edge.quality.decided().is_none()
        })
        .filter_map(|edge| edge.quality_until)
        .min()
}

async fn send_quality_probes(
    edge: &mut Edge,
    signaling: &mut Option<SignalSession>,
    slot: u8,
) -> Result<(), RoomError> {
    edge.quality.start();
    edge.quality_until = Some(tokio::time::Instant::now() + quality::BUDGET);
    for index in 0..quality::SAMPLES as u8 {
        let request = quality::format_probe(quality::Kind::Request, quality::Path::Direct, index);
        let bytes = encode_arena_signal(&request).map_err(transport_error)?;
        let sent_at = Instant::now();
        if edge.send_direct(&bytes).is_ok() {
            edge.quality
                .mark_sent(quality::Path::Direct, index, sent_at);
        }
        let request = quality::format_probe(quality::Kind::Request, quality::Path::Relay, index);
        let sent_at = Instant::now();
        signal(signaling, slot, &request).await?;
        edge.quality
            .mark_sent(quality::Path::Relay, index, sent_at);
    }
    Ok(())
}

async fn commit_wan_edge(
    edge: &mut Edge,
    signaling: &mut Option<SignalSession>,
    slot: u8,
    direct: bool,
) -> Result<(), RoomError> {
    edge.quality_until = None;
    if direct {
        edge.route = WanRoute::Direct;
        signal(signaling, slot, "direct").await
    } else {
        edge.link = None;
        edge.route = WanRoute::Relay;
        signal(signaling, slot, "relay").await
    }
}

/// Same attach rule as the old `edge_events` drain: guests mark answers when
/// relay comparison is allowed; hosts leave offers unchanged.
fn drained_ice_text(ice: String, attach_quality: bool) -> String {
    if attach_quality {
        quality::with_answer_quality_v1(&ice)
    } else {
        ice
    }
}

fn refill_edge(edge: &mut Edge, attach_quality: bool) -> Result<(), RoomError> {
    let (signals, events) = match edge.link.as_mut() {
        Some(link) => {
            link.pump().map_err(transport_error)?;
            (link.drain_signals(), link.drain_events())
        }
        None => return Ok(()),
    };
    for ice in signals {
        if edge.route == WanRoute::Connecting {
            edge.enqueue_ice(drained_ice_text(ice, attach_quality))?;
        }
    }
    for event in events {
        edge.enqueue_event(event)?;
    }
    Ok(())
}

/// Send one pending ICE signal when budget remains. Host and guest round-robin
/// this helper so a full edge cannot consume the whole turn.
async fn flush_edge_ice(
    edge: &mut Edge,
    signaling: &mut Option<SignalSession>,
    slot: u8,
    budget: &mut usize,
) -> Result<bool, RoomError> {
    if *budget == 0 {
        return Ok(false);
    }
    let Some(text) = edge.pending_ice.pop_front() else {
        return Ok(false);
    };
    signal(signaling, slot, &text).await?;
    *budget -= 1;
    Ok(true)
}

fn apply_host_mesh_event(
    admission: &Roster,
    output: &SyncSender<Message>,
    slot: u8,
    edge: &mut Edge,
    event: MeshEvent,
) -> Result<(), RoomError> {
    match event {
        MeshEvent::Frame {
            bytes,
            latest: false,
        } => {
            if let Some(text) = quality_signal(&bytes) {
                if edge.route == WanRoute::Connecting {
                    if let Some(probe) = quality::parse_probe(&text) {
                        if probe.kind == quality::Kind::Answer
                            && probe.path == quality::Path::Direct
                        {
                            edge.quality.on_answer(
                                quality::Path::Direct,
                                probe.index,
                                Instant::now(),
                            );
                        }
                    }
                }
                return Ok(());
            }
            if edge.route == WanRoute::Direct {
                let seat = admission
                    .seat(Address::Wan(slot))
                    .ok_or(RoomError::Protocol)?;
                publish(output, frame(seat, bytes))?;
            }
        }
        MeshEvent::Closed if edge.route == WanRoute::Direct => return Err(RoomError::Closed),
        MeshEvent::Closed => {
            edge.link = None;
            edge.quality.abort();
            edge.quality_until = None;
            edge.pending_ice.clear();
            edge.pending_events.clear();
        }
        _ => {}
    }
    Ok(())
}

async fn maybe_commit_host_edge(
    edge: &mut Edge,
    signaling: &mut Option<SignalSession>,
    slot: u8,
    relay: bool,
) -> Result<(), RoomError> {
    if edge.route != WanRoute::Connecting || edge.work_pending() {
        return Ok(());
    }
    if edge.direct_ready() {
        if relay && edge.quality.capable() {
            if !edge.quality.started() {
                send_quality_probes(edge, signaling, slot).await?;
            }
            let expired = edge
                .quality_until
                .is_some_and(|until| tokio::time::Instant::now() >= until);
            if edge.quality.complete() || expired {
                let direct = edge.quality.decide(relay);
                if !direct && !relay {
                    return Err(transport_error("no direct room route"));
                }
                commit_wan_edge(edge, signaling, slot, direct).await?;
            }
        } else {
            commit_wan_edge(edge, signaling, slot, true).await?;
        }
    } else if edge.link.is_none() {
        if !relay {
            return Err(transport_error("no direct room route"));
        }
        commit_wan_edge(edge, signaling, slot, false).await?;
    }
    Ok(())
}

/// Round-robin a bounded ICE/event slice so inbound signaling stays live.
/// Returns true when another turn still has local edge work.
async fn service_host_edges(
    admission: &Roster,
    edges: &mut BTreeMap<u8, Edge>,
    signaling: &mut Option<SignalSession>,
    output: &SyncSender<Message>,
    relay: bool,
) -> Result<bool, RoomError> {
    let slots: Vec<u8> = edges.keys().copied().collect();
    for slot in &slots {
        if let Some(edge) = edges.get_mut(slot) {
            // Mark quality on drained answers when this room compares relay.
            refill_edge(edge, relay)?;
        }
    }
    let mut budget = EDGE_SERVICE_BUDGET;
    while budget > 0 {
        let mut progressed = false;
        for &slot in &slots {
            if budget == 0 {
                break;
            }
            let Some(edge) = edges.get_mut(&slot) else {
                continue;
            };
            if flush_edge_ice(edge, signaling, slot, &mut budget).await? {
                progressed = true;
                continue;
            }
            if let Some(event) = edge.pending_events.pop_front() {
                apply_host_mesh_event(admission, output, slot, edge, event)?;
                budget -= 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    for &slot in &slots {
        let Some(edge) = edges.get_mut(&slot) else {
            continue;
        };
        maybe_commit_host_edge(edge, signaling, slot, relay).await?;
    }
    Ok(edges.values().any(Edge::work_pending))
}

async fn host(
    invitation: RoomInvitation,
    consent: Consent,
    lan: Vec<LanRoom>,
    wan: Option<CascadeWan>,
    mut commands: asynchronous::Receiver<SendFrame>,
    output: &SyncSender<Message>,
    wan_used: &AtomicBool,
) -> Result<(), RoomError> {
    let mut admission = Roster::new(invitation.count);
    let _discovery = advertise_host(&invitation, &lan);
    let (lan_tx, mut lan_rx) = asynchronous::channel(CASCADE_INBOUND_QUEUE);
    for (index, listener) in lan.iter().enumerate() {
        let socket = listener.socket();
        let tx = lan_tx.clone();
        std::thread::Builder::new()
            .name("room-play-cascade-listener".into())
            .spawn(move || {
                while let Some(event) = socket.wait_event() {
                    let closed = matches!(event, LanHostEvent::Closed);
                    if tx.blocking_send((index, event)).is_err() || closed {
                        break;
                    }
                }
            })
            .map_err(transport_error)?;
    }
    drop(lan_tx);
    if !lan.is_empty() {
        publish(output, RoomEvent::Admitted { seat: 0 })?;
    }
    let ice = wan
        .as_ref()
        .map(|wan| wan.config.ice.clone())
        .unwrap_or_default();
    let dialing = offer(wan.map(|wan| wan.config), true);
    tokio::pin!(dialing);
    let mut dialed = false;
    let mut signaling = None;
    let mut edges = BTreeMap::<u8, Edge>::new();
    let wake = EventWait::new();
    let mut negotiating = false;
    let mut relay = false;
    let mut ice_deadline = None;
    let mut committed_route = None;
    let mut authenticated = 0u8;
    loop {
        let quality_deadline = earliest_quality_deadline(&edges);
        tokio::select! {
            result = &mut dialing, if !dialed => {
                dialed = true;
                match result {
                    Ok(session) => signaling = Some(session),
                    Err(error) if lan.is_empty() => return Err(error),
                    Err(_) => {},
                }
            }
            event = lan_rx.recv(), if !lan_rx.is_closed() || !lan_rx.is_empty() => {
                match event {
                    Some((index, LanHostEvent::Binary { peer, bytes })) => {
                        let addr = Address::Lan(index, peer);
                        if let Some(seat) = admission.seat(addr) {
                            authenticated |= 1 << seat;
                            publish(output, frame(seat, bytes))?;
                            continue;
                        }
                        let socket = lan[index].socket();
                        if negotiating || lan_hello(&bytes, &invitation).ok()
                            .and_then(|consent| admission.admit(addr, consent)).is_none()
                        {
                            let _ = socket.close_peer(peer);
                            continue;
                        }
                        socket.send(peer, encode_arena_signal(LAN_READY).map_err(transport_error)?)
                            .map_err(transport_error)?;
                    }
                    Some((index, LanHostEvent::PeerClosed { peer })) => {
                        if let Some(seat) = admission.seat(Address::Lan(index, peer)) {
                            if authenticated & (1 << seat) != 0 || negotiating {
                                return Err(RoomError::Closed);
                            }
                            admission.members[usize::from(seat - 1)] = None;
                        }
                    }
                    Some((index, LanHostEvent::Failed(_) | LanHostEvent::Closed)) => {
                        if admission.iter().any(|member| matches!(member.address, Address::Lan(i, _) if index == i)) {
                            return Err(RoomError::Closed);
                        }
                    }
                    _ => {},
                }
            }
            event = next_signal(&mut signaling) => match event {
                Ok(SignalEvent::Admitted { slot: 0 }) if lan.is_empty() => {
                    publish(output, RoomEvent::Admitted { seat: 0 })?;
                }
                Ok(SignalEvent::MeshSignal { slot, text }) => {
                    if let Some(code) = text.strip_prefix("cascade:hello:") {
                        let parsed = Consent::parse(code);
                        match wan_hello_verdict(
                            invitation.count,
                            slot,
                            negotiating,
                            edges.contains_key(&slot) || admission.seated(Address::Wan(slot)),
                            parsed.is_ok(),
                            admission.full(),
                        ) {
                            HelloVerdict::Duplicate => {}
                            HelloVerdict::Reject => {
                                let broker = signaling.as_mut().ok_or(RoomError::NotReady)?;
                                broker.leave(slot).await.map_err(transport_error)?;
                            }
                            HelloVerdict::Accept => {
                                let guest = parsed.map_err(|_| RoomError::Protocol)?;
                                if admission.admit(Address::Wan(slot), guest).is_none() {
                                    let broker = signaling.as_mut().ok_or(RoomError::NotReady)?;
                                    broker.leave(slot).await.map_err(transport_error)?;
                                    continue;
                                }
                                edges.insert(slot, Edge::new());
                            }
                        }
                    } else if let Some(edge) = edges.get_mut(&slot) {
                        if text.starts_with("rtc:") && edge.link.is_some() {
                            if edge.route == WanRoute::Connecting
                                && quality::answer_has_quality_v1(&text)
                            {
                                edge.quality.mark_capable();
                            }
                            edge.ice(&text)?;
                        } else if text == "ready" && edge.route == WanRoute::Connecting {
                            edge.remote_open = true;
                        } else if text == "fallback" && edge.route == WanRoute::Connecting {
                            edge.link = None;
                            edge.quality.abort();
                            edge.quality_until = None;
                            edge.pending_ice.clear();
                            edge.pending_events.clear();
                        } else if let Some(probe) = quality::parse_probe(&text) {
                            if edge.route == WanRoute::Connecting
                                && probe.kind == quality::Kind::Answer
                                && probe.path == quality::Path::Relay
                            {
                                edge.quality.on_answer(
                                    quality::Path::Relay,
                                    probe.index,
                                    Instant::now(),
                                );
                            }
                        }
                    }
                }
                Ok(SignalEvent::Match { slot, payload }) => {
                    if edges.get(&slot).is_some_and(|edge| edge.route == WanRoute::Relay)
                        && quality_signal(&payload).is_none()
                    {
                        let seat = admission.seat(Address::Wan(slot)).ok_or(RoomError::Protocol)?;
                        publish(output, frame(seat, payload))?;
                    }
                }
                Ok(SignalEvent::PeerClosed { slot }) => {
                    // Once committed, a direct connection has its own
                    // independent close notification from the DataChannel.
                    if edges
                        .get(&slot)
                        .is_some_and(|edge| edge.route == WanRoute::Direct)
                    {
                        continue;
                    }
                    if negotiating {
                        if edges.contains_key(&slot) {
                            return Err(RoomError::Closed);
                        }
                        continue;
                    }
                    // Pre-negotiation close frees the WAN seat so a later
                    // hello on this broker slot can admit.
                    if let Some(seat) = admission.seat(Address::Wan(slot)) {
                        admission.members[usize::from(seat - 1)] = None;
                    }
                    edges.remove(&slot);
                }
                Ok(SignalEvent::Closed | SignalEvent::Failed(_)) | Err(_) => {
                    if lan.is_empty() || edges.values().any(|edge| edge.route != WanRoute::Direct) {
                        return Err(RoomError::Closed);
                    }
                    signaling = None;
                }
                _ => {},
            },
            command = commands.recv() => {
                let Some(item) = command else { return Ok(()); };
                let member = admission.get(item.seat).ok_or(RoomError::InvalidCommand)?;
                match member.address {
                    Address::Lan(index, peer) => {
                        lan[index]
                            .socket()
                            .send_when_ready(peer, item.bytes)
                            .await
                            .map_err(transport_error)?;
                    }
                    Address::Wan(slot) => {
                        let edge = edges.get_mut(&slot).ok_or(RoomError::NotReady)?;
                        match edge.route {
                            WanRoute::Direct => edge.send_direct(&item.bytes)?,
                            WanRoute::Relay if relay => signaling.as_mut().ok_or(RoomError::Closed)?
                                .relay_match(slot, &item.bytes).await.map_err(transport_error)?,
                            _ => return Err(RoomError::NotReady),
                        }
                    }
                }
            }
            _ = wake.notified() => {},
            _ = deadline(ice_deadline) => {
                ice_deadline = None;
                for edge in edges.values_mut().filter(|edge| edge.route == WanRoute::Connecting && !edge.direct_ready()) {
                    edge.link = None;
                    edge.quality.abort();
                    edge.quality_until = None;
                    edge.pending_ice.clear();
                    edge.pending_events.clear();
                }
            }
            _ = deadline(quality_deadline) => {}
        }
        if !negotiating
            && cascade_ready_to_negotiate(invitation.count, &admission, &edges)
        {
            negotiating = true;
            wan_used.store(!edges.is_empty(), Ordering::Release);
            if edges.is_empty() {
                dialed = true;
            }
            relay = admission.relay(consent)?;
            for (&slot, edge) in &mut edges {
                let start = if relay {
                    "cascade:start:auto-relay"
                } else {
                    "cascade:start:direct"
                };
                signal(&mut signaling, slot, start).await?;
                // An unavailable WebRTC implementation follows the same
                // permission gate as a failed network path.
                let _ = edge.start(true, &ice, &wake);
            }
            if !edges.is_empty() {
                ice_deadline = Some(tokio::time::Instant::now() + ICE_ATTEMPT);
            }
        }
        if !negotiating {
            continue;
        }
        // One bounded ICE/event slice per turn. Remaining work keeps the
        // host loop alive so the next select can read hellos and commands.
        if service_host_edges(&admission, &mut edges, &mut signaling, output, relay).await? {
            wake.notify();
            continue;
        }
        if edges
            .values()
            .all(|edge| edge.route != WanRoute::Connecting)
        {
            ice_deadline = None;
            let direct = edges.values().all(|edge| edge.route == WanRoute::Direct);
            if direct {
                if let Some(mut broker) = signaling.take() {
                    broker.close().await.map_err(transport_error)?;
                }
            }
            if committed_route != Some(direct) {
                committed_route = Some(direct);
                publish(output, RoomEvent::Route { direct })?;
            }
        }
    }
}

async fn guest(
    consent: Consent,
    config: RoomConfig,
    mut commands: asynchronous::Receiver<SendFrame>,
    output: &SyncSender<Message>,
) -> Result<(), RoomError> {
    let ice = config.ice.clone();
    let mut signaling = Some(offer(Some(config), false).await?);
    let mut edge = Edge::new();
    let wake = EventWait::new();
    let mut relay = false;
    let mut started = false;
    loop {
        tokio::select! {
            event = next_signal(&mut signaling) => match event? {
                SignalEvent::Admitted { .. } => {
                    signal(&mut signaling, 0, &format!("{PREFIX}hello:{}", consent.code())).await?;
                }
                SignalEvent::MeshSignal { text, .. } => {
                    if let Some(mode) = text.strip_prefix("cascade:start:") {
                        if started { return Err(RoomError::Protocol); }
                        started = true;
                        relay = match mode {
                            "auto-relay" if consent.relay => true,
                            "direct" => false,
                            _ => return Err(RoomError::Protocol),
                        };
                        if edge.start(false, &ice, &wake).is_err() {
                            signal(&mut signaling, 0, "fallback").await?;
                        }
                    } else if text.starts_with("rtc:") && edge.link.is_some() {
                        edge.ice(&text)?;
                    } else if text == "direct" && edge.route == WanRoute::Connecting {
                        if !edge.link.as_ref().is_some_and(PeerLink::opened) { return Err(RoomError::Protocol); }
                        edge.route = WanRoute::Direct;
                        signaling = None;
                        publish(output, RoomEvent::Admitted { seat: 0 })?;
                        publish(output, RoomEvent::Route { direct: true })?;
                    } else if text == "relay" && edge.route == WanRoute::Connecting {
                        if !relay { return Err(transport_error("no direct room route")); }
                        edge.link = None;
                        edge.route = WanRoute::Relay;
                        publish(output, RoomEvent::Admitted { seat: 0 })?;
                        publish(output, RoomEvent::Route { direct: false })?;
                    } else if started && edge.route == WanRoute::Connecting {
                        if let Some(probe) = quality::parse_probe(&text) {
                            if let Some(answer) =
                                edge.guest_quality.on_request(probe, quality::Path::Relay)
                            {
                                signal(
                                    &mut signaling,
                                    0,
                                    &quality::format_probe(answer.kind, answer.path, answer.index),
                                )
                                .await?;
                            }
                        }
                    }
                }
                SignalEvent::Match { payload, .. } if edge.route == WanRoute::Relay && relay => {
                    if quality_signal(&payload).is_none() {
                        publish(output, frame(0, payload))?;
                    }
                }
                SignalEvent::Closed => return Err(RoomError::Closed),
                SignalEvent::Failed(error) => return Err(transport_error(error)),
                _ => {},
            },
            _ = wake.notified() => {},
            command = commands.recv() => {
                let Some(item) = command else { return Ok(()); };
                match edge.route {
                    WanRoute::Direct => edge.send_direct(&item.bytes)?,
                    WanRoute::Relay if relay => signaling.as_mut().ok_or(RoomError::Closed)?
                        .send_match(&item.bytes).await.map_err(transport_error)?,
                    _ => return Err(RoomError::NotReady),
                }
            }
        }
        refill_edge(&mut edge, relay)?;
        let mut budget = EDGE_SERVICE_BUDGET;
        while flush_edge_ice(&mut edge, &mut signaling, 0, &mut budget).await? {}
        while budget > 0 {
            let Some(event) = edge.pending_events.pop_front() else {
                break;
            };
            budget -= 1;
            match event {
                MeshEvent::Open => {
                    signal(&mut signaling, 0, "ready").await?;
                }
                MeshEvent::Frame {
                    bytes,
                    latest: false,
                } => {
                    if let Some(text) = quality_signal(&bytes) {
                        if edge.route == WanRoute::Connecting {
                            if let Some(probe) = quality::parse_probe(&text) {
                                if let Some(answer) =
                                    edge.guest_quality.on_request(probe, quality::Path::Direct)
                                {
                                    let reply = encode_arena_signal(&quality::format_probe(
                                        answer.kind,
                                        answer.path,
                                        answer.index,
                                    ))
                                    .map_err(transport_error)?;
                                    // A missed echo is a missing sample; the host
                                    // deadline still decides the edge.
                                    let _ = edge.send_direct(&reply);
                                }
                            }
                        }
                        continue;
                    }
                    if edge.route == WanRoute::Direct {
                        publish(output, frame(0, bytes))?;
                    }
                }
                MeshEvent::Closed if edge.route == WanRoute::Direct => {
                    return Err(RoomError::Closed)
                }
                MeshEvent::Closed => {
                    edge.link = None;
                    edge.pending_ice.clear();
                    edge.pending_events.clear();
                    signal(&mut signaling, 0, "fallback").await?;
                }
                _ => {}
            }
        }
        if edge.work_pending() {
            wake.notify();
            continue;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        room_signal::tests::{cascade_lan_host, BrokerProbe, TestBroker},
        rooms::{rendezvous_config, IceServer},
    };
    use std::collections::BTreeSet;

    fn invitation(count: u8) -> RoomInvitation {
        RoomInvitation::new(
            count,
            "aead7d2e-ad5d-4985-a4e7-0695d1195fb3",
            "9d5a8826-ab45-4176-9170-6a696a8f9265",
            "ab".repeat(32),
        )
        .unwrap()
    }

    fn wan(broker: &TestBroker, invite: &RoomInvitation, ice: IceConfig) -> CascadeWan {
        let mut config = rendezvous_config(
            &broker.url(),
            &invite.room,
            &invite.ticket,
            invite.count,
            None,
        );
        config.release = invite.content_release.clone();
        config.ice = ice;
        CascadeWan {
            config,
            allow_relay: true,
        }
    }

    struct Player {
        control: Control,
        events: asynchronous::UnboundedReceiver<Result<Event, RoomError>>,
    }

    impl Player {
        fn launch(room: CascadeRoom) -> Self {
            let (control, driver) = channel();
            let (tx, events) = asynchronous::unbounded_channel();
            std::thread::spawn(move || {
                if let Err(error) = driver.run_cascade(room, |event| {
                    tx.send(Ok(event)).map_err(|_| RoomError::Closed)
                }) {
                    let _ = tx.send(Err(error));
                }
            });
            control.send(Action::Loaded).unwrap();
            Self { control, events }
        }

        async fn next(&mut self) -> Result<Event, RoomError> {
            tokio::time::timeout(Duration::from_secs(12), self.events.recv())
                .await
                .expect("room event timeout")
                .expect("room closed")
        }

        async fn step(&mut self, tick: u64) -> (u8, bool, StateStep) {
            let mut seat = None;
            let mut route = None;
            loop {
                match self.next().await.unwrap() {
                    Event::Admitted { seat: value, .. } => seat = Some(value),
                    Event::Route { direct } => route = Some(direct),
                    Event::Frame { step, .. } if step.tick == tick => {
                        return (seat.unwrap(), route.unwrap(), step)
                    }
                    _ => {}
                }
            }
        }

        async fn step_in_generation(&mut self, generation: u64, tick: u64) -> StateStep {
            loop {
                if let Event::Frame { step, .. } = self.next().await.unwrap() {
                    if step.generation == generation && step.tick == tick {
                        return step;
                    }
                    assert!(step.generation <= generation && step.tick <= tick);
                }
            }
        }
    }

    impl Drop for Player {
        fn drop(&mut self) {
            self.control.stop();
        }
    }

    #[tokio::test]
    async fn offline_lan_uses_pinned_tls_without_stun_or_broker() {
        let probe = Arc::new(BrokerProbe::default());
        let broker = TestBroker::with_probe(None, probe.clone()).await;
        let stun = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        stun.set_nonblocking(true).unwrap();
        let mut ice = IceConfig::lan();
        ice.ice_servers.push(IceServer {
            urls: vec![format!("stun:{}", stun.local_addr().unwrap())],
            username: None,
            credential: None,
        });
        let (socket, pin) = cascade_lan_host();
        let invite = invitation(2)
            .with_lan(vec![socket.invite_url()], Some(pin))
            .unwrap();
        let mut host = Player::launch(
            CascadeRoom::create(
                invite.clone(),
                RoomPolicy::Auto,
                vec![LanRoom::new(socket)],
                None,
            )
            .unwrap(),
        );
        let mut guest = Player::launch(
            CascadeRoom::join(
                invite.clone(),
                RoomPolicy::DirectOnly,
                Vec::new(),
                Some(wan(&broker, &invite, ice)),
                None,
            )
            .unwrap(),
        );
        guest
            .control
            .send(Action::Input([1000, 600, 0, 0]))
            .unwrap();
        let (host_seat, host_direct, host_step) = host.step(6).await;
        let (guest_seat, guest_direct, guest_step) = guest.step(6).await;
        assert_eq!((host_seat, guest_seat), (0, 1));
        assert!(host_direct && guest_direct);
        assert_eq!(host_step, guest_step);
        assert_eq!(probe.connects.load(Ordering::Relaxed), 0);
        assert_eq!(
            stun.recv_from(&mut [0; 1024]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn closed_advertised_lan_falls_through_to_discovered_listener() {
        let (socket, pin) = cascade_lan_host();
        let live = socket.invite_url();
        let blocked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = format!("wss://{}/lan", blocked.local_addr().unwrap());
        drop(blocked);
        let host_invite = invitation(2)
            .with_lan(vec![live.clone()], Some(pin.clone()))
            .unwrap();
        let guest_invite = invitation(2).with_lan(vec![dead], Some(pin)).unwrap();
        let mut host = Player::launch(
            CascadeRoom::create(
                host_invite,
                RoomPolicy::Auto,
                vec![LanRoom::new(socket)],
                None,
            )
            .unwrap(),
        );
        let mut guest = Player::launch(
            CascadeRoom::join(guest_invite, RoomPolicy::Auto, vec![live], None, None).unwrap(),
        );
        assert_eq!(host.step(3).await.2, guest.step(3).await.2);
    }

    #[tokio::test]
    async fn eight_lan_seats_admit_loaded_input_before_the_first_frame() {
        let (socket, pin) = cascade_lan_host();
        let invite = invitation(8)
            .with_lan(vec![socket.invite_url()], Some(pin))
            .unwrap();
        let mut host = Player::launch(
            CascadeRoom::create(
                invite.clone(),
                RoomPolicy::Auto,
                vec![LanRoom::new(socket)],
                None,
            )
            .unwrap(),
        );
        let mut guests = (0..7)
            .map(|_| {
                Player::launch(
                    CascadeRoom::join(invite.clone(), RoomPolicy::Auto, Vec::new(), None, None)
                        .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        host.control
            .send(Action::Input([1000, 600, 0, 0]))
            .unwrap();
        for guest in &guests {
            guest
                .control
                .send(Action::Input([1000, 600, 0, 0]))
                .unwrap();
        }
        let (host_seat, host_direct, _) = host.step(1).await;
        let mut seats = vec![host_seat];
        assert!(host_direct);
        for guest in &mut guests {
            let (seat, direct, _) = guest.step(1).await;
            assert!(direct);
            seats.push(seat);
        }
        seats.sort_unstable();
        assert_eq!(seats, (0..8).collect::<Vec<_>>());
        let frame = host.step_in_generation(1, 6).await;
        for guest in &mut guests {
            assert_eq!(guest.step_in_generation(1, 6).await, frame);
        }
    }

    #[tokio::test]
    async fn cascade_command_queue_covers_seven_by_seven_ice_bursts() {
        let guests = usize::from(MAX_SEATS - 1);
        let directed = guests * guests;
        let pending_burst = crate::room_transport::PENDING_QUEUE * guests;
        assert!(CASCADE_COMMAND_QUEUE >= directed);
        assert!(CASCADE_COMMAND_QUEUE >= pending_burst);
        assert!(CASCADE_INBOUND_QUEUE >= directed);
        assert!(CASCADE_INBOUND_QUEUE >= pending_burst);
        assert_eq!(CASCADE_COMMAND_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);
        assert_eq!(CASCADE_INBOUND_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);
        assert!(CASCADE_INBOUND_QUEUE >= usize::from(SIGNAL_QUEUE) * usize::from(MAX_SEATS - 1));

        let (cmd_tx, mut cmd_rx) = asynchronous::channel(CASCADE_COMMAND_QUEUE);
        for index in 0..directed.max(pending_burst) {
            cmd_tx
                .try_send(SendFrame {
                    seat: (index % guests) as u8 + 1,
                    bytes: vec![index as u8, 7],
                })
                .unwrap_or_else(|_| panic!("cascade command burst dropped frame {index}"));
        }
        let mut seen = 0usize;
        while seen < directed.max(pending_burst) {
            let frame = cmd_rx.recv().await.expect("cascade command queue closed");
            assert_eq!(frame.bytes, vec![seen as u8, 7]);
            seen += 1;
        }

        let (in_tx, mut in_rx) = asynchronous::channel(CASCADE_INBOUND_QUEUE);
        for index in 0..directed {
            in_tx
                .try_send(frame((index % guests) as u8 + 1, vec![index as u8, 9]))
                .unwrap_or_else(|_| panic!("cascade inbound burst dropped frame {index}"));
        }
        let mut inbound = 0usize;
        while inbound < directed {
            match in_rx.recv().await {
                Some(RoomEvent::Frame { bytes, .. }) => {
                    assert_eq!(bytes, vec![inbound as u8, 9]);
                    inbound += 1;
                }
                other => panic!("expected inbound ICE frame, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn mixed_lan_and_wan_share_one_roster_and_survive_creator_loss() {
        let probe = Arc::new(BrokerProbe::default());
        let broker = TestBroker::with_probe(None, probe.clone()).await;
        let (socket, pin) = cascade_lan_host();
        let blocked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = format!("wss://{}/lan", blocked.local_addr().unwrap());
        drop(blocked);
        let invite = invitation(3)
            .with_lan(vec![socket.invite_url()], Some(pin.clone()))
            .unwrap();
        let remote = invitation(3).with_lan(vec![dead], Some(pin)).unwrap();
        let mut host = Player::launch(
            CascadeRoom::create(
                invite.clone(),
                RoomPolicy::Auto,
                vec![LanRoom::new(socket)],
                Some(wan(&broker, &invite, IceConfig::lan())),
            )
            .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(5), probe.registered.notified())
            .await
            .unwrap();
        let wan = wan(&broker, &remote, IceConfig::lan());
        let mut remote = Player::launch(
            CascadeRoom::join(remote, RoomPolicy::Auto, Vec::new(), Some(wan), None).unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(5), probe.hello.notified())
            .await
            .unwrap();
        assert_eq!(probe.signals.load(Ordering::Relaxed), 0);
        let mut local = Player::launch(
            CascadeRoom::join(invite, RoomPolicy::DirectOnly, Vec::new(), None, None).unwrap(),
        );
        let (host_seat, host_direct, step) = host.step(6).await;
        let (local_seat, local_direct, local_step) = local.step(6).await;
        let (remote_seat, remote_direct, remote_step) = remote.step(6).await;
        assert_eq!(host_seat, 0);
        assert_ne!(local_seat, remote_seat);
        assert!(local_seat > 0 && remote_seat > 0);
        assert!(host_direct && local_direct && remote_direct);
        assert_eq!(local_step, step);
        assert_eq!(remote_step, step);
        drop(host);
        let (local_migrated, remote_migrated) = tokio::join!(
            local.step_in_generation(2, 60),
            remote.step_in_generation(2, 60),
        );
        assert_eq!(local_migrated, remote_migrated);
        assert!(probe.signals.load(Ordering::Relaxed) > 0);
        assert_eq!(probe.matches.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn wan_pair_negotiates_direct_with_two_broker_slots() {
        let probe = Arc::new(BrokerProbe::default());
        let broker = TestBroker::with_probe(None, probe.clone()).await;
        let invite = invitation(2);
        let mut host = Player::launch(
            CascadeRoom::create(
                invite.clone(),
                RoomPolicy::DirectOnly,
                Vec::new(),
                Some(wan(&broker, &invite, IceConfig::lan())),
            )
            .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(5), probe.registered.notified())
            .await
            .unwrap();
        let wan = wan(&broker, &invite, IceConfig::lan());
        let mut guest = Player::launch(
            CascadeRoom::join(invite, RoomPolicy::DirectOnly, Vec::new(), Some(wan), None).unwrap(),
        );
        let (host_seat, host_direct, host_step) = host.step(6).await;
        let (guest_seat, guest_direct, guest_step) = guest.step(6).await;
        assert_eq!((host_seat, guest_seat), (0, 1));
        assert!(host_direct && guest_direct);
        assert_eq!(host_step, guest_step);
        assert_eq!(probe.configured_seats.load(Ordering::Relaxed), 2);
        assert_eq!(probe.matches.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn wan_auto_relay_compares_live_paths_then_plays() {
        let probe = Arc::new(BrokerProbe::default());
        let broker = TestBroker::with_probe(None, probe.clone()).await;
        let invite = invitation(2);
        let mut host = Player::launch(
            CascadeRoom::create(
                invite.clone(),
                RoomPolicy::Auto,
                Vec::new(),
                Some(wan(&broker, &invite, IceConfig::lan())),
            )
            .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(5), probe.registered.notified())
            .await
            .unwrap();
        let wan = wan(&broker, &invite, IceConfig::lan());
        let mut guest = Player::launch(
            CascadeRoom::join(invite, RoomPolicy::Auto, Vec::new(), Some(wan), None).unwrap(),
        );
        let (host_seat, host_direct, host_step) = host.step(6).await;
        let (guest_seat, guest_direct, guest_step) = guest.step(6).await;
        assert_eq!((host_seat, guest_seat), (0, 1));
        assert_eq!(host_direct, guest_direct);
        assert_eq!(host_step, guest_step);
        if host_direct {
            assert_eq!(probe.matches.load(Ordering::Relaxed), 0);
        } else {
            assert!(probe.matches.load(Ordering::Relaxed) > 0);
        }
        assert!(probe.signals.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn blocked_ice_needs_relay_consent_from_every_member() {
        for guest_policy in [RoomPolicy::Auto, RoomPolicy::DirectOnly] {
            let probe = Arc::new(BrokerProbe {
                block_ice: true,
                ..BrokerProbe::default()
            });
            let broker = TestBroker::with_probe(None, probe.clone()).await;
            let invite = invitation(2);
            let mut host = Player::launch(
                CascadeRoom::create(
                    invite.clone(),
                    RoomPolicy::Auto,
                    Vec::new(),
                    Some(wan(&broker, &invite, IceConfig::lan())),
                )
                .unwrap(),
            );
            tokio::time::timeout(Duration::from_secs(5), probe.registered.notified())
                .await
                .unwrap();
            let wan = wan(&broker, &invite, IceConfig::lan());
            let mut guest = Player::launch(
                CascadeRoom::join(invite, guest_policy, Vec::new(), Some(wan), None).unwrap(),
            );
            if guest_policy == RoomPolicy::Auto {
                let (_, host_direct, host_step) = host.step(6).await;
                let (_, guest_direct, guest_step) = guest.step(6).await;
                assert!(!host_direct && !guest_direct);
                assert_eq!(host_step, guest_step);
                assert!(probe.matches.load(Ordering::Relaxed) > 0);
            } else {
                loop {
                    match host.next().await {
                        Err(RoomError::Transport(reason)) => {
                            assert_eq!(reason, "no direct room route");
                            break;
                        }
                        Ok(Event::Admitted { .. } | Event::Route { direct: true }) => {}
                        other => panic!("unexpected route event {other:?}"),
                    }
                }
                assert_eq!(probe.matches.load(Ordering::Relaxed), 0);
            }
            assert!(probe.signals.load(Ordering::Relaxed) > 0);
        }
    }

    #[test]
    fn server_policy_cannot_construct_peer_routes() {
        let endpoints = vec!["wss://localhost:443/lan".into()];
        let invite = invitation(2)
            .with_lan(endpoints, Some("a0".repeat(32)))
            .unwrap();
        assert!(matches!(
            CascadeRoom::join(invite, RoomPolicy::ServerOnly, Vec::new(), None, None),
            Err(RoomError::InvalidConfig)
        ));
    }

    #[test]
    fn discovery_rewrites_only_authority_and_keeps_path() {
        let template = "wss://192.168.1.20:4433/lan";
        let rewritten = rewrite_discovered_endpoint(
            template,
            SocketAddrV4::new(std::net::Ipv4Addr::new(10, 0, 0, 8), 9001),
        )
        .unwrap();
        assert_eq!(rewritten, "wss://10.0.0.8:9001/lan");
        assert!(rewrite_discovered_endpoint(
            template,
            SocketAddrV4::new(std::net::Ipv4Addr::new(127, 0, 0, 1), 9001),
        )
        .is_none());
        assert!(rewrite_discovered_endpoint(
            template,
            SocketAddrV4::new(std::net::Ipv4Addr::new(8, 8, 8, 8), 9001),
        )
        .is_none());
    }

    #[test]
    fn discovery_requires_trusted_pin_and_skips_server_only() {
        let invite = invitation(2)
            .with_lan(vec!["wss://192.168.1.20:4433/lan".into()], Some("ab".repeat(32)))
            .unwrap();
        let template = LanConfig::peer_room("wss://192.168.1.20:4433/lan", vec![0xab; 32]);
        assert!(discovery_ready(&invite, RoomPolicy::Auto, Some(&template)));
        assert!(discovery_ready(
            &invite,
            RoomPolicy::DirectOnly,
            Some(&template)
        ));
        assert!(!discovery_ready(
            &invite,
            RoomPolicy::ServerOnly,
            Some(&template)
        ));
        let bare = invitation(2);
        assert!(!discovery_ready(&bare, RoomPolicy::Auto, None));
        assert_eq!(DISCOVERY_BUDGET, Duration::from_millis(450));
    }

    #[test]
    fn discovered_endpoints_dedup_and_cap_attempts() {
        let invite = invitation(2)
            .with_lan(vec!["wss://192.168.1.20:4433/lan".into()], Some("ab".repeat(32)))
            .unwrap();
        let mut template = LanConfig::peer_room("wss://192.168.1.20:4433/lan", vec![0xab; 32]);
        template.loopback_origin_port = NonZeroU16::new(4173);
        let attempted = vec!["wss://192.168.1.20:4433/lan".into()];
        let found = [
            SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 1, 20), 4433),
            SocketAddrV4::new(std::net::Ipv4Addr::new(10, 1, 2, 3), 4433),
            SocketAddrV4::new(std::net::Ipv4Addr::new(10, 1, 2, 3), 4433),
            SocketAddrV4::new(std::net::Ipv4Addr::new(10, 1, 2, 4), 4433),
            SocketAddrV4::new(std::net::Ipv4Addr::new(8, 8, 8, 8), 4433),
        ];
        let configs = discovered_lan_configs(&invite, Some(&template), &attempted, &found, 1);
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].url, "wss://10.1.2.3:4433/lan");
        assert_eq!(configs[1].url, "wss://10.1.2.4:4433/lan");
        assert_eq!(configs[0].tls_roots, template.tls_roots);
        assert_eq!(configs[0].loopback_origin_port, template.loopback_origin_port);
        let capped = discovered_lan_configs(
            &invite,
            Some(&template),
            &attempted,
            &found,
            MAX_LAN_ENDPOINTS,
        );
        assert!(capped.is_empty());
    }

    struct WanAdmitSim {
        count: u8,
        admission: Roster,
        present: BTreeSet<u8>,
        edges: BTreeSet<u8>,
        negotiating: bool,
        leaves: Vec<u8>,
        seats: BTreeMap<u8, u8>,
    }

    impl WanAdmitSim {
        fn new(count: u8) -> Self {
            Self {
                count,
                admission: Roster::new(count),
                present: BTreeSet::new(),
                edges: BTreeSet::new(),
                negotiating: false,
                leaves: Vec::new(),
                seats: BTreeMap::new(),
            }
        }

        fn ready_slot(&mut self, slot: u8) {
            if slot >= 1 && slot < self.count {
                self.present.insert(slot);
            }
        }

        fn hello(&mut self, slot: u8, code: &str) {
            let parsed = Consent::parse(code);
            match wan_hello_verdict(
                self.count,
                slot,
                self.negotiating,
                self.edges.contains(&slot) || self.admission.seated(Address::Wan(slot)),
                parsed.is_ok(),
                self.admission.full(),
            ) {
                HelloVerdict::Duplicate => {}
                HelloVerdict::Reject => self.leaves.push(slot),
                HelloVerdict::Accept => {
                    let guest = parsed.expect("accept requires valid consent");
                    let seat = self
                        .admission
                        .admit(Address::Wan(slot), guest)
                        .expect("accept requires a free roster seat");
                    self.present.insert(slot);
                    self.edges.insert(slot);
                    self.seats.insert(slot, seat);
                }
            }
            if !self.negotiating
                && self.admission.full()
                && (1..self.count).all(|slot| {
                    self.edges.contains(&slot) && self.admission.seated(Address::Wan(slot))
                })
            {
                self.negotiating = true;
            }
        }

        fn close_before_seal(&mut self, slot: u8) {
            self.present.remove(&slot);
            if self.negotiating {
                return;
            }
            if let Some(seat) = self.admission.seat(Address::Wan(slot)) {
                self.admission.members[usize::from(seat - 1)] = None;
            }
            self.edges.remove(&slot);
            self.seats.remove(&slot);
        }
    }

    #[test]
    fn eight_seat_wan_reordered_slow_and_duplicate_hellos_admit_without_leave() {
        let mut room = WanAdmitSim::new(MAX_SEATS);
        for slot in (1..MAX_SEATS).rev() {
            room.ready_slot(slot);
        }
        assert!(!room.admission.full());
        assert!(!room.negotiating);

        // Slow last slots stay admissible; duplicates never leave.
        for slot in [7, 2, 6, 1, 5] {
            room.hello(slot, "auto-relay");
            room.hello(slot, "auto-relay");
            assert!(room.leaves.is_empty());
            assert!(!room.negotiating);
        }
        room.hello(3, "auto");
        room.hello(4, "direct");
        room.hello(3, "auto");
        room.hello(4, "direct");

        assert!(room.leaves.is_empty());
        assert!(room.negotiating);
        assert_eq!(room.edges.len(), usize::from(MAX_SEATS - 1));
        let mut seats: Vec<u8> = room.seats.values().copied().collect();
        seats.sort_unstable();
        assert_eq!(seats, (1..MAX_SEATS).collect::<Vec<_>>());
        assert_eq!(ADMISSION_TIMEOUT, Duration::from_secs(42));
        assert_eq!(EDGE_SERVICE_BUDGET, PENDING_QUEUE / 2);
        assert!(EDGE_SERVICE_BUDGET < PENDING_QUEUE);
    }

    #[test]
    fn wan_hello_waits_for_every_present_slot_before_negotiate() {
        let mut room = WanAdmitSim::new(MAX_SEATS);
        for slot in 1..MAX_SEATS {
            room.ready_slot(slot);
            if slot < MAX_SEATS - 1 {
                room.hello(slot, "auto-relay");
            }
        }
        assert_eq!(room.edges.len(), usize::from(MAX_SEATS - 2));
        assert!(!room.admission.full());
        assert!(!room.negotiating);
        assert!(room.leaves.is_empty());
        room.hello(MAX_SEATS - 1, "auto-relay");
        assert!(room.negotiating);
        assert!(room.leaves.is_empty());
        assert_eq!(ADMISSION_TIMEOUT, Duration::from_secs(42));
        assert_eq!(crate::room_signal::REGISTRATION_MS, 12_000);
    }

    #[test]
    fn invalid_wan_hello_before_negotiate_leaves_without_seating() {
        let mut room = WanAdmitSim::new(MAX_SEATS);
        room.ready_slot(1);
        room.hello(1, "nope");
        assert_eq!(room.leaves, vec![1]);
        assert!(room.edges.is_empty());
        assert!(!room.admission.full());
        room.hello(1, "auto-relay");
        assert_eq!(room.leaves, vec![1]);
        assert_eq!(room.edges.len(), 1);
        assert!(!room.negotiating);
    }

    #[test]
    fn excess_and_post_seal_wan_hellos_are_rejected_without_readmitting() {
        let mut room = WanAdmitSim::new(MAX_SEATS);
        for slot in 1..MAX_SEATS {
            room.ready_slot(slot);
            room.hello(slot, "auto-relay");
        }
        assert!(room.negotiating);
        room.hello(1, "auto-relay");
        assert!(room.leaves.is_empty(), "duplicate after seal stays ignored");
        room.hello(1, "nope");
        assert!(
            room.leaves.is_empty(),
            "duplicate slot keeps the admitted edge even if a later hello is malformed"
        );

        // Broker cannot mint slot 8 at count 8; treat it as excess/invalid.
        room.hello(MAX_SEATS, "auto-relay");
        assert_eq!(room.leaves, vec![MAX_SEATS]);

        let mut late = WanAdmitSim::new(3);
        late.ready_slot(1);
        late.hello(1, "direct");
        late.ready_slot(2);
        late.hello(2, "direct");
        assert!(late.negotiating);
        late.ready_slot(2);
        late.hello(2, "direct");
        assert!(late.leaves.is_empty());
        late.hello(2, "auto-relay");
        assert!(late.leaves.is_empty());

        let mut refused = WanAdmitSim::new(2);
        refused.ready_slot(1);
        refused.hello(1, "direct");
        assert!(refused.negotiating);
        refused.hello(1, "direct");
        refused.hello(0, "direct");
        assert_eq!(refused.leaves, vec![0]);

        let mut after = WanAdmitSim::new(3);
        after.ready_slot(1);
        after.hello(1, "direct");
        after.negotiating = true;
        after.ready_slot(2);
        after.hello(2, "direct");
        assert_eq!(after.leaves, vec![2], "first hello after negotiate leaves");
        assert!(!after.edges.contains(&2));
        after.hello(1, "direct");
        assert_eq!(after.leaves, vec![2], "retried hello after negotiate stays ignored");

        assert_eq!(
            wan_hello_verdict(2, 1, true, false, true, true),
            HelloVerdict::Reject
        );
        assert_eq!(
            wan_hello_verdict(8, 7, false, false, false, false),
            HelloVerdict::Reject
        );
        assert_eq!(
            wan_hello_verdict(8, 7, false, false, true, true),
            HelloVerdict::Reject
        );
    }

    #[test]
    fn pre_seal_disconnect_releases_slot_for_slow_replacement_hello() {
        let mut room = WanAdmitSim::new(3);
        room.ready_slot(1);
        room.hello(1, "auto-relay");
        room.ready_slot(2);
        room.close_before_seal(2);
        room.ready_slot(2);
        room.hello(2, "auto");
        assert!(room.leaves.is_empty());
        assert!(room.negotiating);
        assert_eq!(room.seats.get(&2).copied(), Some(2));
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BurstSignal {
        Ice,
        Hello(u8),
    }

    fn eight_seat_ice_hello_burst() -> VecDeque<BurstSignal> {
        let guests = usize::from(MAX_SEATS - 1);
        let mut inbound = VecDeque::new();
        for _ in 0..guests * usize::from(SIGNAL_QUEUE) {
            inbound.push_back(BurstSignal::Ice);
        }
        for slot in (1..MAX_SEATS).rev() {
            inbound.push_back(BurstSignal::Hello(slot));
        }
        inbound
    }

    #[test]
    fn burst_ice_fair_service_keeps_inbound_signaling_under_pending_queue() {
        let guests = usize::from(MAX_SEATS - 1);
        let ice_burst = guests * usize::from(SIGNAL_QUEUE);
        assert!(ice_burst > PENDING_QUEUE);
        assert_eq!(EDGE_SERVICE_BUDGET, PENDING_QUEUE / 2);

        let mut room = WanAdmitSim::new(MAX_SEATS);
        for slot in (1..MAX_SEATS).rev() {
            room.ready_slot(slot);
            room.hello(slot, "auto-relay");
            room.hello(slot, "auto-relay");
        }
        assert!(room.leaves.is_empty());
        assert!(room.negotiating);

        // Old loop: one inbound read, then drain every ICE item while later
        // hellos stay unread. The unread hello suffix sits behind the burst.
        let unbounded = eight_seat_ice_hello_burst();
        let unbounded_unread_when_ice_done = unbounded
            .iter()
            .skip_while(|signal| matches!(signal, BurstSignal::Ice))
            .count();
        assert_eq!(unbounded_unread_when_ice_done, guests);
        assert!(
            ice_burst + guests > PENDING_QUEUE,
            "legacy pending cap overflows if hellos wait out the ICE drain"
        );
        let first_hello_unbounded = unbounded
            .iter()
            .position(|signal| matches!(signal, BurstSignal::Hello(_)))
            .expect("hello behind ICE");
        assert_eq!(first_hello_unbounded, ice_burst);

        // Fair loop: each turn reads one inbound signal, then services at
        // most EDGE_SERVICE_BUDGET local ICE items and yields.
        let mut fair = eight_seat_ice_hello_burst();
        let mut edge_work = 0usize;
        let mut hellos = Vec::new();
        let mut handled_ice = 0usize;
        let mut turns = 0usize;
        let mut hello_turns = Vec::new();
        while !fair.is_empty() || edge_work > 0 {
            turns += 1;
            assert!(turns < 10_000, "fair service stalled");
            if let Some(signal) = fair.pop_front() {
                match signal {
                    BurstSignal::Ice => {
                        edge_work += 1;
                        handled_ice += 1;
                    }
                    BurstSignal::Hello(slot) => {
                        hellos.push(slot);
                        hello_turns.push(turns);
                    }
                }
            }
            let served = edge_work.min(EDGE_SERVICE_BUDGET);
            edge_work -= served;
        }

        assert_eq!(handled_ice, ice_burst);
        assert_eq!(hellos, (1..MAX_SEATS).rev().collect::<Vec<_>>());
        assert_eq!(hello_turns.first().copied(), Some(ice_burst + 1));
        assert!(
            turns < ice_burst + guests + ice_burst,
            "budgeted slices still finish without waiting on product timeouts"
        );
        assert!(turns >= ice_burst.div_ceil(EDGE_SERVICE_BUDGET));
        assert_eq!(ADMISSION_TIMEOUT, Duration::from_secs(42));
        assert_eq!(crate::room_signal::REGISTRATION_MS, 12_000);
    }

    #[test]
    fn fair_budget_reads_slow_hellos_before_ice_burst_finishes() {
        let ice_burst = usize::from(MAX_SEATS - 1) * usize::from(SIGNAL_QUEUE);
        let mut inbound = VecDeque::new();
        inbound.push_back(BurstSignal::Ice);
        for slot in 1..MAX_SEATS {
            inbound.push_back(BurstSignal::Hello(slot));
        }
        for _ in 1..ice_burst {
            inbound.push_back(BurstSignal::Ice);
        }

        let mut unbounded_ice = 0usize;
        let mut unbounded_hellos_blocked = 0usize;
        for signal in &inbound {
            match signal {
                BurstSignal::Ice => unbounded_ice += 1,
                BurstSignal::Hello(_) if unbounded_ice < ice_burst => {
                    unbounded_hellos_blocked += 1;
                }
                BurstSignal::Hello(_) => {}
            }
        }
        assert_eq!(unbounded_hellos_blocked, usize::from(MAX_SEATS - 1));

        let mut edge_work = 0usize;
        let mut seen_hellos = 0usize;
        let mut ice_left = ice_burst;
        let mut turns_until_all_hellos = 0usize;
        while seen_hellos < usize::from(MAX_SEATS - 1) {
            turns_until_all_hellos += 1;
            assert!(turns_until_all_hellos < 10_000, "hello starved");
            if let Some(signal) = inbound.pop_front() {
                match signal {
                    BurstSignal::Ice => {
                        edge_work += 1;
                        ice_left -= 1;
                    }
                    BurstSignal::Hello(_) => seen_hellos += 1,
                }
            }
            edge_work -= edge_work.min(EDGE_SERVICE_BUDGET);
        }
        assert_eq!(seen_hellos, usize::from(MAX_SEATS - 1));
        assert!(
            ice_left > 0,
            "slow hellos are read while ICE work is still queued"
        );
        assert!(turns_until_all_hellos <= 1 + usize::from(MAX_SEATS - 1));
        assert_eq!(EDGE_SERVICE_BUDGET, PENDING_QUEUE / 2);
        assert!(EDGE_SERVICE_BUDGET < ice_burst);
    }

    #[test]
    fn wan_only_negotiate_requires_hello_on_every_broker_slot() {
        let mut admission = Roster::new(MAX_SEATS);
        let mut edges = BTreeMap::new();
        let consent = Consent::parse("auto-relay").unwrap();
        for slot in 1..MAX_SEATS - 1 {
            admission.admit(Address::Wan(slot), consent).unwrap();
            edges.insert(slot, Edge::new());
        }
        assert!(!cascade_ready_to_negotiate(MAX_SEATS, &admission, &edges));
        admission
            .admit(Address::Wan(MAX_SEATS - 1), consent)
            .unwrap();
        assert!(!cascade_ready_to_negotiate(MAX_SEATS, &admission, &edges));
        edges.insert(MAX_SEATS - 1, Edge::new());
        assert!(cascade_ready_to_negotiate(MAX_SEATS, &admission, &edges));
        assert_eq!(
            wan_hello_verdict(MAX_SEATS, MAX_SEATS - 1, false, true, true, true),
            HelloVerdict::Duplicate
        );
    }

    #[test]
    fn pre_negotiation_close_frees_wan_seat_for_later_hello() {
        let mut admission = Roster::new(3);
        let consent = Consent::parse("auto").unwrap();
        let first = admission.admit(Address::Wan(1), consent).unwrap();
        assert_eq!(first, 1);
        assert!(admission.seated(Address::Wan(1)));
        admission.members[usize::from(first - 1)] = None;
        assert!(!admission.seated(Address::Wan(1)));
        assert!(!admission.full());
        let replacement = admission.admit(Address::Wan(1), consent).unwrap();
        assert_eq!(replacement, 1);
        admission.admit(Address::Wan(2), consent).unwrap();
        let mut edges = BTreeMap::new();
        edges.insert(1, Edge::new());
        assert!(!cascade_ready_to_negotiate(3, &admission, &edges));
        edges.insert(2, Edge::new());
        assert!(cascade_ready_to_negotiate(3, &admission, &edges));
        assert_eq!(ADMISSION_TIMEOUT, Duration::from_secs(42));
        assert_eq!(crate::room_signal::REGISTRATION_MS, 12_000);
    }

    #[test]
    fn drained_answer_ice_attaches_quality_only_when_relay_compare_is_on() {
        let answer = r#"rtc:{"description":{"type":"answer","sdp":"v=0"}}"#.to_string();
        let offer = r#"rtc:{"description":{"type":"offer","sdp":"v=0"}}"#.to_string();
        assert_eq!(drained_ice_text(answer.clone(), false), answer);
        let marked = drained_ice_text(answer, true);
        assert!(quality::answer_has_quality_v1(&marked));
        assert_eq!(drained_ice_text(offer.clone(), true), offer);
        assert_eq!(drained_ice_text(offer.clone(), false), offer);
    }

    #[test]
    fn edge_pending_queues_fail_closed_at_cascade_inbound_cap() {
        assert_eq!(CASCADE_INBOUND_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);
        let mut edge = Edge::new();
        for index in 0..CASCADE_INBOUND_QUEUE {
            edge.enqueue_ice(format!("rtc:{index}")).unwrap();
            edge.enqueue_event(MeshEvent::Open).unwrap();
        }
        assert_eq!(edge.pending_ice.len(), CASCADE_INBOUND_QUEUE);
        assert_eq!(edge.pending_events.len(), CASCADE_INBOUND_QUEUE);
        assert_eq!(
            edge.enqueue_ice("rtc:overflow".into()),
            Err(RoomError::QueueFull)
        );
        assert_eq!(
            edge.enqueue_event(MeshEvent::Open),
            Err(RoomError::QueueFull)
        );
        assert_eq!(edge.pending_ice.len(), CASCADE_INBOUND_QUEUE);
        assert_eq!(edge.pending_events.len(), CASCADE_INBOUND_QUEUE);
        assert!(edge.work_pending());
    }

    #[test]
    fn admission_queue_overflow_fails_closed_at_cascade_cap() {
        use crate::room_transport::{BoundedQueue, TransportError, ADMISSION_QUEUE};

        assert_eq!(ADMISSION_QUEUE, SIGNAL_QUEUE * MAX_SEATS as usize);
        assert!(ADMISSION_QUEUE > PENDING_QUEUE);
        assert_eq!(CASCADE_INBOUND_QUEUE, ADMISSION_QUEUE);
        assert_eq!(CASCADE_COMMAND_QUEUE, ADMISSION_QUEUE);

        let guests = usize::from(MAX_SEATS - 1);
        let registration_burst = 1 + guests + guests;
        assert!(registration_burst <= ADMISSION_QUEUE);
        assert!(guests * (1 + usize::from(SIGNAL_QUEUE)) > PENDING_QUEUE);

        let mut admission = BoundedQueue::admission();
        assert_eq!(admission.cap(), ADMISSION_QUEUE);
        for index in 0..ADMISSION_QUEUE {
            admission
                .try_push(index)
                .unwrap_or_else(|_| panic!("admission burst dropped event {index}"));
        }
        assert_eq!(admission.len(), ADMISSION_QUEUE);
        assert_eq!(
            admission.try_push(ADMISSION_QUEUE),
            Err(TransportError::QueueFull)
        );
        assert_eq!(admission.len(), ADMISSION_QUEUE);

        let mut pending = BoundedQueue::<usize>::pending();
        for index in 0..PENDING_QUEUE {
            pending.try_push(index).unwrap();
        }
        assert_eq!(
            pending.try_push(PENDING_QUEUE),
            Err(TransportError::QueueFull)
        );
        assert_eq!(ADMISSION_TIMEOUT, Duration::from_secs(42));
        assert_eq!(crate::room_signal::REGISTRATION_MS, 12_000);
    }
}
