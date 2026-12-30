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
        Encoding, IceConfig, RoomConfig, RoomMode, MAX_SEATS, SIGNAL_QUEUE,
    },
    rooms::{LanConfig, LanHostEvent, LanHostPeerId},
};
use std::{
    collections::BTreeMap,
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
        }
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

async fn edge_events(
    edge: &mut Edge,
    signaling: &mut Option<SignalSession>,
    slot: u8,
    attach_quality: bool,
) -> Result<Vec<MeshEvent>, RoomError> {
    let Some(link) = &mut edge.link else {
        return Ok(Vec::new());
    };
    link.pump().map_err(transport_error)?;
    for ice in link.drain_signals() {
        if edge.route == WanRoute::Connecting {
            let text = if attach_quality {
                quality::with_answer_quality_v1(&ice)
            } else {
                ice
            };
            signal(signaling, slot, &text).await?;
        }
    }
    Ok(link.drain_events())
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
                        if edges.contains_key(&slot) { continue; }
                        if negotiating || Consent::parse(code).ok()
                            .and_then(|guest| admission.admit(Address::Wan(slot), guest)).is_none()
                        {
                            let broker = signaling.as_mut().ok_or(RoomError::NotReady)?;
                            broker.leave(slot).await.map_err(transport_error)?;
                            continue;
                        }
                        edges.insert(slot, Edge::new());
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
                    if let Some(edge) = edges.get(&slot) {
                        // Once committed, a direct connection has its own
                        // independent close notification from the DataChannel.
                        if edge.route == WanRoute::Direct { continue; }
                        if negotiating { return Err(RoomError::Closed); }
                        if let Some(seat) = admission.seat(Address::Wan(slot)) {
                            admission.members[usize::from(seat - 1)] = None;
                        }
                        edges.remove(&slot);
                    }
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
                }
            }
            _ = deadline(quality_deadline) => {}
        }
        if !negotiating && admission.full() {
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
        for (&slot, edge) in &mut edges {
            for event in edge_events(edge, &mut signaling, slot, false).await? {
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
                            continue;
                        }
                        if edge.route == WanRoute::Direct {
                            let seat = admission
                                .seat(Address::Wan(slot))
                                .ok_or(RoomError::Protocol)?;
                            publish(output, frame(seat, bytes))?;
                        }
                    }
                    MeshEvent::Closed if edge.route == WanRoute::Direct => {
                        return Err(RoomError::Closed)
                    }
                    MeshEvent::Closed => {
                        edge.link = None;
                        edge.quality.abort();
                        edge.quality_until = None;
                    }
                    _ => {}
                }
            }
            if edge.route != WanRoute::Connecting {
                continue;
            }
            if edge.direct_ready() {
                if relay && edge.quality.capable() {
                    if !edge.quality.started() {
                        send_quality_probes(edge, &mut signaling, slot).await?;
                    }
                    let expired = edge
                        .quality_until
                        .is_some_and(|until| tokio::time::Instant::now() >= until);
                    if edge.quality.complete() || expired {
                        let direct = edge.quality.decide(relay);
                        if !direct && !relay {
                            return Err(transport_error("no direct room route"));
                        }
                        commit_wan_edge(edge, &mut signaling, slot, direct).await?;
                    }
                } else {
                    commit_wan_edge(edge, &mut signaling, slot, true).await?;
                }
            } else if edge.link.is_none() {
                if !relay {
                    return Err(transport_error("no direct room route"));
                }
                commit_wan_edge(edge, &mut signaling, slot, false).await?;
            }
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
        for event in edge_events(&mut edge, &mut signaling, 0, relay).await? {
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
                    signal(&mut signaling, 0, "fallback").await?;
                }
                _ => {}
            }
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
}
