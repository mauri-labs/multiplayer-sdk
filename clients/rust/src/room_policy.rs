//! Feature-independent room routing policy for native and web callers.
//!
//! One validated [`RoomPolicy`] `{Auto, DirectOnly, ServerOnly}` governs
//! candidate selection. Decisions are event-driven: callers publish candidate,
//! permission, member, owner, and failure events. This module never polls,
//! sleeps, opens sockets, or inspects game types.
//!
//! Preference order after negotiation:
//! 1. authenticated LAN candidates on any network interface
//! 2. WAN WebRTC, and only after every seat has granted signaling permission
//! 3. a permitted relay or Arena path
//!
//! [`RoomPolicy::DirectOnly`] never sends to a relay or server. A member that
//! requires the server overrides [`RoomPolicy::Auto`]. Incompatible
//! [`RoomPolicy::DirectOnly`] fails closed. Route, owner, and trust stay
//! separate: selecting Arena or a relay never silently marks a match ranked.

pub mod tournament;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Minimum approved race seats.
pub const MIN_SEATS: u8 = 2;
/// Maximum approved race seats.
pub const MAX_SEATS: u8 = 8;
/// Lowest prediction horizon in ticks.
pub const MIN_HORIZON_TICKS: u8 = 1;
/// Highest prediction horizon in ticks (`PredictionLead` 1–16).
pub const MAX_HORIZON_TICKS: u8 = 16;
/// Furthest legal future target in ticks.
pub const MAX_FUTURE_TARGET_TICKS: u8 = 24;

/// Validated member routing policy. Unknown values fail closed at parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RoomPolicy {
    /// Prefer authenticated LAN, then permitted WAN WebRTC, then relay or Arena.
    Auto,
    /// Direct paths only. Never send to a relay or server.
    DirectOnly,
    /// Server path only. Direct signaling and LAN/WAN data stay unused.
    ServerOnly,
}

impl RoomPolicy {
    /// Canonical policy names accepted from native and web callers.
    pub fn parse(value: &str) -> Result<Self, PolicyError> {
        match value {
            "Auto" | "auto" => Ok(Self::Auto),
            "DirectOnly" | "directOnly" | "direct_only" | "direct-only" => Ok(Self::DirectOnly),
            "ServerOnly" | "serverOnly" | "server_only" | "server-only" => Ok(Self::ServerOnly),
            _ => Err(PolicyError::UnknownPolicy),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::DirectOnly => "DirectOnly",
            Self::ServerOnly => "ServerOnly",
        }
    }

    pub fn allows_direct(self) -> bool {
        !matches!(self, Self::ServerOnly)
    }

    pub fn allows_server(self) -> bool {
        !matches!(self, Self::DirectOnly)
    }

    /// DirectOnly never writes relay or server sockets.
    pub fn may_send_relay_or_server(self) -> bool {
        self.allows_server()
    }
}

/// Negotiate one room policy from every member. Empty membership fails closed.
///
/// A [`RoomPolicy::ServerOnly`] member overrides [`RoomPolicy::Auto`].
/// [`RoomPolicy::DirectOnly`] combined with [`RoomPolicy::ServerOnly`] is
/// incompatible and fails closed. Any remaining [`RoomPolicy::DirectOnly`]
/// member binds the room to direct paths.
pub fn negotiate_member_policies(members: &[RoomPolicy]) -> Result<RoomPolicy, PolicyError> {
    if members.is_empty() {
        return Err(PolicyError::EmptyMembership);
    }
    let mut any_direct = false;
    let mut any_server = false;
    for policy in members {
        match policy {
            RoomPolicy::DirectOnly => any_direct = true,
            RoomPolicy::ServerOnly => any_server = true,
            RoomPolicy::Auto => {}
        }
    }
    if any_direct && any_server {
        return Err(PolicyError::IncompatibleDirectAndServer);
    }
    if any_server {
        return Ok(RoomPolicy::ServerOnly);
    }
    if any_direct {
        return Ok(RoomPolicy::DirectOnly);
    }
    Ok(RoomPolicy::Auto)
}

/// Transport family considered by the selector. Route is not trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CandidateKind {
    /// Authenticated LAN on a named interface. Loopback is one interface.
    Lan,
    /// WAN WebRTC. Signaling starts only after permission.
    WanWebRtc,
    /// Permitted WSS relay.
    Relay,
    /// Permitted Arena server path.
    Arena,
}

impl CandidateKind {
    pub fn is_direct(self) -> bool {
        matches!(self, Self::Lan | Self::WanWebRtc)
    }

    pub fn is_server_path(self) -> bool {
        matches!(self, Self::Relay | Self::Arena)
    }

    pub fn requires_signaling(self) -> bool {
        matches!(self, Self::WanWebRtc)
    }
}

/// One discovered or configured candidate. Secrets stay out of this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteCandidate {
    pub id: String,
    pub kind: CandidateKind,
    /// LAN and WAN peers must be authenticated before selection.
    pub authenticated: bool,
    pub available: bool,
    /// Network interface name for LAN. Empty means "unspecified interface".
    pub interface: String,
}

impl RouteCandidate {
    pub fn lan(id: impl Into<String>, interface: impl Into<String>, authenticated: bool) -> Self {
        Self {
            id: id.into(),
            kind: CandidateKind::Lan,
            authenticated,
            available: true,
            interface: interface.into(),
        }
    }

    pub fn wan(id: impl Into<String>, authenticated: bool) -> Self {
        Self {
            id: id.into(),
            kind: CandidateKind::WanWebRtc,
            authenticated,
            available: true,
            interface: String::new(),
        }
    }

    pub fn relay(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: CandidateKind::Relay,
            authenticated: true,
            available: true,
            interface: String::new(),
        }
    }

    pub fn arena(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: CandidateKind::Arena,
            authenticated: true,
            available: true,
            interface: String::new(),
        }
    }

    fn usable_direct(&self) -> bool {
        self.available && self.authenticated && self.kind.is_direct() && !self.id.is_empty()
    }

    fn usable_server(&self) -> bool {
        self.available && self.kind.is_server_path() && !self.id.is_empty()
    }

    fn usable_trusted_arena(&self) -> bool {
        self.usable_server() && self.authenticated && self.kind == CandidateKind::Arena
    }
}

/// Signaling permission from every required seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalingPermission {
    Unknown,
    Granted,
    Denied,
}

/// Delivery route. Independent of owner and trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteState {
    pub kind: Option<CandidateKind>,
    pub candidate_id: Option<String>,
    pub generation: u64,
}

impl RouteState {
    pub fn idle() -> Self {
        Self {
            kind: None,
            candidate_id: None,
            generation: 0,
        }
    }
}

/// Simulation owner. Independent of route and trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerState {
    pub seat: Option<u8>,
    pub generation: u64,
}

impl OwnerState {
    pub fn idle() -> Self {
        Self {
            seat: None,
            generation: 0,
        }
    }
}

/// Authority / result trust. Independent of the delivery route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustState {
    /// Ranked and official results stay server-controlled.
    pub ranked: bool,
    /// Peer transport never grants rewards. Only an explicit grant may set this.
    pub rewards: bool,
}

impl TrustState {
    pub fn unranked() -> Self {
        Self {
            ranked: false,
            rewards: false,
        }
    }
}

/// Selected candidate after an event. Waiting means no poll is scheduled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Selected {
        candidate: RouteCandidate,
        effective: RoomPolicy,
    },
    Waiting {
        effective: RoomPolicy,
        reason: WaitReason,
    },
    Failed(PolicyError),
    IgnoredStale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitReason {
    CandidatesOpen,
    SignalingPermission,
    NoServerPathYet,
}

/// Policy failure. Validators fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    UnknownPolicy,
    EmptyMembership,
    IncompatibleDirectAndServer,
    RankedRequiresServer,
    InvalidSeatCount,
    InvalidSeat,
    InvalidTickPeriod,
    SignalingBeforePermission,
    DirectOnlyNoServerSend,
    NoDirectRoute,
    NoPermittedRoute,
    StaleGeneration,
    InvalidGeneration,
    TournamentRequiresServer,
    TournamentDowngradeForbidden,
    TournamentAwardServerOnly,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownPolicy => "unknown room policy",
            Self::EmptyMembership => "empty member policy set",
            Self::IncompatibleDirectAndServer => "direct-only incompatible with server-only",
            Self::RankedRequiresServer => "ranked matches require a server policy",
            Self::InvalidSeatCount => "invalid seat count",
            Self::InvalidSeat => "invalid seat",
            Self::InvalidTickPeriod => "invalid tick period",
            Self::SignalingBeforePermission => "signaling before permission",
            Self::DirectOnlyNoServerSend => "direct-only cannot send to relay or server",
            Self::NoDirectRoute => "no permitted direct route",
            Self::NoPermittedRoute => "no permitted route",
            Self::StaleGeneration => "stale generation",
            Self::InvalidGeneration => "invalid generation",
            Self::TournamentRequiresServer => {
                "tournament matches require an authenticated Arena server policy"
            }
            Self::TournamentDowngradeForbidden => {
                "tournament matches cannot be downgraded or unranked"
            }
            Self::TournamentAwardServerOnly => "tournament awards are server-controlled only",
        })
    }
}

impl std::error::Error for PolicyError {}

/// Bounded prediction horizon. Game state is not an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PredictionHorizon {
    pub ticks: u8,
    pub max_future_target: u8,
}

/// Compute a bounded horizon from one-way delay, jitter, and tick period.
///
/// `ticks = clamp(ceil((latency_ms + jitter_ms) / tick_period_ms), 1, 16)`.
/// A zero tick period fails closed. The future-target cap stays at 24 ticks.
pub fn bounded_prediction_horizon(
    latency_ms: u32,
    jitter_ms: u32,
    tick_period_ms: u32,
) -> Result<PredictionHorizon, PolicyError> {
    if tick_period_ms == 0 {
        return Err(PolicyError::InvalidTickPeriod);
    }
    let lead = latency_ms.saturating_add(jitter_ms);
    let raw = if lead == 0 {
        u32::from(MIN_HORIZON_TICKS)
    } else {
        lead.div_ceil(tick_period_ms)
    };
    let ticks = raw.clamp(u32::from(MIN_HORIZON_TICKS), u32::from(MAX_HORIZON_TICKS)) as u8;
    Ok(PredictionHorizon {
        ticks,
        max_future_target: MAX_FUTURE_TARGET_TICKS,
    })
}

/// Validate a caller-supplied policy against match trust.
pub fn validate_policy_for_trust(
    policy: RoomPolicy,
    ranked: bool,
) -> Result<RoomPolicy, PolicyError> {
    if ranked && policy == RoomPolicy::DirectOnly {
        return Err(PolicyError::RankedRequiresServer);
    }
    Ok(policy)
}

pub fn validate_seat_count(count: u8) -> Result<u8, PolicyError> {
    if (MIN_SEATS..=MAX_SEATS).contains(&count) {
        Ok(count)
    } else {
        Err(PolicyError::InvalidSeatCount)
    }
}

/// Event-driven policy engine. Idle engines report no wakeup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomPolicyEngine {
    count: u8,
    local: RoomPolicy,
    members: BTreeMap<u8, RoomPolicy>,
    ranked: bool,
    generation: u64,
    candidates: BTreeMap<String, RouteCandidate>,
    failed_ids: BTreeSet<String>,
    permission: SignalingPermission,
    permitted_seats: BTreeSet<u8>,
    candidates_settled: bool,
    route: RouteState,
    owner: OwnerState,
    trust: TrustState,
    tournament_mode: Option<tournament::TournamentMode>,
}

impl RoomPolicyEngine {
    pub fn new(count: u8, local: RoomPolicy, ranked: bool) -> Result<Self, PolicyError> {
        let count = validate_seat_count(count)?;
        validate_policy_for_trust(local, ranked)?;
        let mut members = BTreeMap::new();
        members.insert(0, local);
        Ok(Self {
            count,
            local,
            members,
            ranked,
            generation: 1,
            candidates: BTreeMap::new(),
            failed_ids: BTreeSet::new(),
            permission: SignalingPermission::Unknown,
            permitted_seats: BTreeSet::new(),
            candidates_settled: false,
            route: RouteState::idle(),
            owner: OwnerState::idle(),
            trust: TrustState {
                ranked,
                rewards: false,
            },
            tournament_mode: None,
        })
    }

    /// Create a server-controlled tournament policy engine.
    ///
    /// Forces [`RoomPolicy::ServerOnly`], ranked trust without client awards,
    /// no direct signaling, no peer or relay fallback, and authenticated
    /// available [`CandidateKind::Arena`] routes only.
    pub fn tournament(
        count: u8,
        mode: tournament::TournamentMode,
    ) -> Result<Self, PolicyError> {
        let count = validate_seat_count(count)?;
        let mut members = BTreeMap::new();
        members.insert(0, RoomPolicy::ServerOnly);
        Ok(Self {
            count,
            local: RoomPolicy::ServerOnly,
            members,
            ranked: true,
            generation: 1,
            candidates: BTreeMap::new(),
            failed_ids: BTreeSet::new(),
            permission: SignalingPermission::Denied,
            permitted_seats: BTreeSet::new(),
            candidates_settled: false,
            route: RouteState::idle(),
            owner: OwnerState::idle(),
            trust: TrustState {
                ranked: true,
                rewards: false,
            },
            tournament_mode: Some(mode),
        })
    }

    pub fn is_tournament(&self) -> bool {
        self.tournament_mode.is_some()
    }

    pub fn tournament_mode(&self) -> Option<tournament::TournamentMode> {
        self.tournament_mode
    }

    pub fn local_policy(&self) -> RoomPolicy {
        self.local
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn route(&self) -> &RouteState {
        &self.route
    }

    pub fn owner(&self) -> OwnerState {
        self.owner
    }

    pub fn trust(&self) -> TrustState {
        self.trust
    }

    pub fn signaling_permission(&self) -> SignalingPermission {
        self.permission
    }

    /// Idle sessions never poll and report no wakeup.
    pub fn next_wakeup(&self) -> Option<u64> {
        None
    }

    pub fn effective_policy(&self) -> Result<RoomPolicy, PolicyError> {
        if self.tournament_mode.is_some() {
            return Ok(RoomPolicy::ServerOnly);
        }
        let members: Vec<RoomPolicy> = self.members.values().copied().collect();
        let negotiated = negotiate_member_policies(&members)?;
        if self.ranked && negotiated == RoomPolicy::DirectOnly {
            return Err(PolicyError::RankedRequiresServer);
        }
        if self.ranked && negotiated == RoomPolicy::Auto {
            return Ok(RoomPolicy::ServerOnly);
        }
        Ok(negotiated)
    }

    /// Gate SDP/ICE. Signaling is illegal until every seat has granted permission.
    pub fn signaling_allowed(&self) -> Result<(), PolicyError> {
        let effective = self.effective_policy()?;
        if !effective.allows_direct() {
            return Err(PolicyError::SignalingBeforePermission);
        }
        match self.permission {
            SignalingPermission::Granted if self.permitted_seats.len() == usize::from(self.count) => {
                Ok(())
            }
            _ => Err(PolicyError::SignalingBeforePermission),
        }
    }

    pub fn may_send_relay_or_server(&self) -> Result<bool, PolicyError> {
        Ok(self.effective_policy()?.may_send_relay_or_server())
    }

    /// Apply one inbound event and recompute the candidate without polling.
    pub fn apply(&mut self, event: PolicyEvent) -> PolicyDecision {
        if event.generation() != 0 && event.generation() != self.generation {
            return PolicyDecision::IgnoredStale;
        }
        match self.apply_event(event) {
            Ok(()) => self.decide(),
            Err(err) => {
                let _ = self.decide();
                PolicyDecision::Failed(err)
            }
        }
    }

    /// Explicit ranked grant. Route changes never call this.
    pub fn set_ranked(&mut self, ranked: bool, generation: u64) -> Result<(), PolicyError> {
        self.check_generation(generation)?;
        if self.tournament_mode.is_some() && !ranked {
            return Err(PolicyError::TournamentDowngradeForbidden);
        }
        if ranked {
            validate_policy_for_trust(self.effective_policy()?, true)?;
        }
        self.ranked = ranked;
        self.trust.ranked = ranked;
        if !ranked {
            self.trust.rewards = false;
        }
        let _ = self.decide();
        Ok(())
    }

    /// Explicit reward grant. Selecting a server route does not set this.
    pub fn set_rewards(&mut self, rewards: bool, generation: u64) -> Result<(), PolicyError> {
        self.check_generation(generation)?;
        if self.tournament_mode.is_some() && rewards {
            return Err(PolicyError::TournamentAwardServerOnly);
        }
        if rewards && !self.trust.ranked {
            return Err(PolicyError::RankedRequiresServer);
        }
        self.trust.rewards = rewards;
        Ok(())
    }

    /// Owner migration. Older generations fail closed.
    pub fn migrate_owner(&mut self, seat: u8, generation: u64) -> Result<OwnerState, PolicyError> {
        if seat >= self.count {
            return Err(PolicyError::InvalidSeat);
        }
        if generation == 0 {
            return Err(PolicyError::InvalidGeneration);
        }
        if generation < self.owner.generation || generation < self.generation {
            return Err(PolicyError::StaleGeneration);
        }
        if generation == self.owner.generation && self.owner.seat == Some(seat) {
            return Ok(self.owner);
        }
        if self.owner.generation != 0 && generation <= self.owner.generation {
            return Err(PolicyError::StaleGeneration);
        }
        if generation > self.generation {
            self.generation = generation;
            self.route.generation = generation;
            self.failed_ids.clear();
            self.candidates_settled = false;
        }
        self.owner = OwnerState {
            seat: Some(seat),
            generation,
        };
        Ok(self.owner)
    }

    fn check_generation(&self, generation: u64) -> Result<(), PolicyError> {
        if generation == 0 {
            return Err(PolicyError::InvalidGeneration);
        }
        if generation != self.generation {
            return Err(PolicyError::StaleGeneration);
        }
        Ok(())
    }

    fn apply_event(&mut self, event: PolicyEvent) -> Result<(), PolicyError> {
        match event {
            PolicyEvent::MemberPolicy {
                seat,
                policy,
                generation,
            } => {
                self.check_generation(generation)?;
                if seat >= self.count {
                    return Err(PolicyError::InvalidSeat);
                }
                if self.tournament_mode.is_some() && policy != RoomPolicy::ServerOnly {
                    return Err(PolicyError::TournamentDowngradeForbidden);
                }
                validate_policy_for_trust(policy, self.ranked)?;
                self.members.insert(seat, policy);
                self.effective_policy()?;
                Ok(())
            }
            PolicyEvent::CandidateAvailable {
                candidate,
                generation,
            } => {
                self.check_generation(generation)?;
                if candidate.id.is_empty() {
                    return Err(PolicyError::NoPermittedRoute);
                }
                if self.failed_ids.contains(&candidate.id) {
                    return Ok(());
                }
                self.candidates.insert(candidate.id.clone(), candidate);
                Ok(())
            }
            PolicyEvent::CandidateUnavailable { id, generation } => {
                self.check_generation(generation)?;
                if let Some(candidate) = self.candidates.get_mut(&id) {
                    candidate.available = false;
                }
                Ok(())
            }
            PolicyEvent::CandidatesSettled { generation } => {
                self.check_generation(generation)?;
                self.candidates_settled = true;
                Ok(())
            }
            PolicyEvent::SignalingGrant { seat, generation } => {
                self.check_generation(generation)?;
                if seat >= self.count {
                    return Err(PolicyError::InvalidSeat);
                }
                if !self.effective_policy()?.allows_direct() {
                    return Err(PolicyError::SignalingBeforePermission);
                }
                self.permitted_seats.insert(seat);
                if self.permitted_seats.len() == usize::from(self.count) {
                    self.permission = SignalingPermission::Granted;
                }
                Ok(())
            }
            PolicyEvent::SignalingDenied { generation } => {
                self.check_generation(generation)?;
                self.permission = SignalingPermission::Denied;
                self.permitted_seats.clear();
                Ok(())
            }
            PolicyEvent::RouteFailed { id, generation } => {
                self.check_generation(generation)?;
                self.failed_ids.insert(id.clone());
                if let Some(candidate) = self.candidates.get_mut(&id) {
                    candidate.available = false;
                }
                if self.route.candidate_id.as_deref() == Some(id.as_str()) {
                    self.route = RouteState {
                        kind: None,
                        candidate_id: None,
                        generation: self.generation,
                    };
                }
                Ok(())
            }
            PolicyEvent::Owner {
                seat,
                generation: owner_generation,
            } => {
                self.migrate_owner(seat, owner_generation)?;
                Ok(())
            }
        }
    }

    fn decide(&mut self) -> PolicyDecision {
        let effective = match self.effective_policy() {
            Ok(policy) => policy,
            Err(err) => {
                self.clear_route();
                return PolicyDecision::Failed(err);
            }
        };
        if let Some(selected) = self.pick(effective) {
            self.route = RouteState {
                kind: Some(selected.kind),
                candidate_id: Some(selected.id.clone()),
                generation: self.generation,
            };
            return PolicyDecision::Selected {
                candidate: selected,
                effective,
            };
        }
        self.clear_route();
        if !self.candidates_settled {
            return PolicyDecision::Waiting {
                effective,
                reason: WaitReason::CandidatesOpen,
            };
        }
        if effective.allows_direct()
            && self.permission == SignalingPermission::Unknown
            && self.has_usable_wan()
        {
            return PolicyDecision::Waiting {
                effective,
                reason: WaitReason::SignalingPermission,
            };
        }
        if effective.allows_server() && !self.has_usable_server() {
            if self.ranked {
                return PolicyDecision::Failed(PolicyError::NoPermittedRoute);
            }
            return PolicyDecision::Waiting {
                effective,
                reason: WaitReason::NoServerPathYet,
            };
        }
        if effective == RoomPolicy::DirectOnly {
            PolicyDecision::Failed(PolicyError::NoDirectRoute)
        } else {
            PolicyDecision::Failed(PolicyError::NoPermittedRoute)
        }
    }

    fn pick(&self, effective: RoomPolicy) -> Option<RouteCandidate> {
        if self.ranked {
            return self.best_trusted_arena();
        }
        if effective.allows_direct() {
            if let Some(lan) = self.best_lan() {
                return Some(lan);
            }
            if self.permission == SignalingPermission::Granted {
                if let Some(wan) = self.best_wan() {
                    return Some(wan);
                }
            }
        }
        if effective.allows_server() {
            if let Some(relay) = self.best_kind(CandidateKind::Relay) {
                return Some(relay);
            }
            if let Some(arena) = self.best_kind(CandidateKind::Arena) {
                return Some(arena);
            }
        }
        None
    }

    fn clear_route(&mut self) {
        self.route = RouteState {
            kind: None,
            candidate_id: None,
            generation: self.generation,
        };
    }

    fn best_lan(&self) -> Option<RouteCandidate> {
        self.candidates
            .values()
            .filter(|c| c.kind == CandidateKind::Lan && c.usable_direct())
            .min_by(|a, b| a.interface.cmp(&b.interface).then(a.id.cmp(&b.id)))
            .cloned()
    }

    fn best_wan(&self) -> Option<RouteCandidate> {
        self.candidates
            .values()
            .filter(|c| c.kind == CandidateKind::WanWebRtc && c.usable_direct())
            .min_by(|a, b| a.id.cmp(&b.id))
            .cloned()
    }

    fn best_kind(&self, kind: CandidateKind) -> Option<RouteCandidate> {
        self.candidates
            .values()
            .filter(|c| c.kind == kind && c.usable_server())
            .min_by(|a, b| a.id.cmp(&b.id))
            .cloned()
    }

    fn best_trusted_arena(&self) -> Option<RouteCandidate> {
        self.candidates
            .values()
            .filter(|c| c.usable_trusted_arena())
            .min_by(|a, b| a.id.cmp(&b.id))
            .cloned()
    }

    fn has_usable_wan(&self) -> bool {
        self.candidates
            .values()
            .any(|c| c.kind == CandidateKind::WanWebRtc && c.usable_direct())
    }

    fn has_usable_server(&self) -> bool {
        if self.ranked {
            return self
                .candidates
                .values()
                .any(RouteCandidate::usable_trusted_arena);
        }
        self.candidates.values().any(RouteCandidate::usable_server)
    }
}

/// Inbound policy events. Generation 0 is treated as the current generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyEvent {
    MemberPolicy {
        seat: u8,
        policy: RoomPolicy,
        generation: u64,
    },
    CandidateAvailable {
        candidate: RouteCandidate,
        generation: u64,
    },
    CandidateUnavailable {
        id: String,
        generation: u64,
    },
    CandidatesSettled {
        generation: u64,
    },
    SignalingGrant {
        seat: u8,
        generation: u64,
    },
    SignalingDenied {
        generation: u64,
    },
    RouteFailed {
        id: String,
        generation: u64,
    },
    Owner {
        seat: u8,
        generation: u64,
    },
}

impl PolicyEvent {
    fn generation(&self) -> u64 {
        match self {
            Self::MemberPolicy { generation, .. }
            | Self::CandidateAvailable { generation, .. }
            | Self::CandidateUnavailable { generation, .. }
            | Self::CandidatesSettled { generation }
            | Self::SignalingGrant { generation, .. }
            | Self::SignalingDenied { generation }
            | Self::RouteFailed { generation, .. } => *generation,
            // Owner events carry the owner generation, which may advance the room.
            Self::Owner { .. } => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(policy: RoomPolicy) -> RoomPolicyEngine {
        RoomPolicyEngine::new(2, policy, false).unwrap()
    }

    fn grant_all(engine: &mut RoomPolicyEngine) {
        assert_eq!(
            engine.apply(PolicyEvent::SignalingGrant {
                seat: 0,
                generation: 1
            }),
            PolicyDecision::Waiting {
                effective: engine.effective_policy().unwrap(),
                reason: WaitReason::CandidatesOpen
            }
        );
        let _ = engine.apply(PolicyEvent::SignalingGrant {
            seat: 1,
            generation: 1,
        });
    }

    #[test]
    fn parse_accepts_canonical_names_and_rejects_unknown() {
        assert_eq!(RoomPolicy::parse("Auto").unwrap(), RoomPolicy::Auto);
        assert_eq!(
            RoomPolicy::parse("DirectOnly").unwrap(),
            RoomPolicy::DirectOnly
        );
        assert_eq!(
            RoomPolicy::parse("server-only").unwrap(),
            RoomPolicy::ServerOnly
        );
        assert_eq!(RoomPolicy::parse("ranked"), Err(PolicyError::UnknownPolicy));
        assert_eq!(RoomPolicy::parse(""), Err(PolicyError::UnknownPolicy));
        assert_eq!(RoomPolicy::parse("AUTO"), Err(PolicyError::UnknownPolicy));
    }

    #[test]
    fn negotiate_server_overrides_auto_and_direct_fails_closed() {
        assert_eq!(
            negotiate_member_policies(&[RoomPolicy::Auto, RoomPolicy::Auto]).unwrap(),
            RoomPolicy::Auto
        );
        assert_eq!(
            negotiate_member_policies(&[RoomPolicy::Auto, RoomPolicy::ServerOnly]).unwrap(),
            RoomPolicy::ServerOnly
        );
        assert_eq!(
            negotiate_member_policies(&[RoomPolicy::Auto, RoomPolicy::DirectOnly]).unwrap(),
            RoomPolicy::DirectOnly
        );
        assert_eq!(
            negotiate_member_policies(&[RoomPolicy::DirectOnly, RoomPolicy::ServerOnly]),
            Err(PolicyError::IncompatibleDirectAndServer)
        );
        assert_eq!(
            negotiate_member_policies(&[]),
            Err(PolicyError::EmptyMembership)
        );
    }

    #[test]
    fn direct_only_never_sends_to_relay_or_server() {
        assert!(!RoomPolicy::DirectOnly.may_send_relay_or_server());
        assert!(RoomPolicy::Auto.may_send_relay_or_server());
        assert!(RoomPolicy::ServerOnly.may_send_relay_or_server());
        let mut e = engine(RoomPolicy::DirectOnly);
        assert!(!e.may_send_relay_or_server().unwrap());
        e.apply(PolicyEvent::MemberPolicy {
            seat: 1,
            policy: RoomPolicy::Auto,
            generation: 1,
        });
        assert_eq!(e.effective_policy().unwrap(), RoomPolicy::DirectOnly);
        assert!(!e.may_send_relay_or_server().unwrap());
    }

    #[test]
    fn member_server_required_overrides_auto() {
        let mut e = engine(RoomPolicy::Auto);
        match e.apply(PolicyEvent::MemberPolicy {
            seat: 1,
            policy: RoomPolicy::ServerOnly,
            generation: 1,
        }) {
            PolicyDecision::Waiting { effective, .. } => {
                assert_eq!(effective, RoomPolicy::ServerOnly)
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(!e.effective_policy().unwrap().allows_direct());
        assert!(e.signaling_allowed().is_err());
    }

    #[test]
    fn incompatible_direct_only_fails_closed() {
        let mut e = engine(RoomPolicy::DirectOnly);
        assert_eq!(
            e.apply(PolicyEvent::MemberPolicy {
                seat: 1,
                policy: RoomPolicy::ServerOnly,
                generation: 1,
            }),
            PolicyDecision::Failed(PolicyError::IncompatibleDirectAndServer)
        );
    }

    #[test]
    fn authenticated_lan_on_any_interface_beats_wan_and_relay() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-wifi", "en0", true),
            generation: 1,
        });
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Lan);
                assert_eq!(candidate.interface, "en0");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unauthenticated_lan_is_skipped() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-open", "en0", false),
            generation: 1,
        });
        grant_all(&mut e);
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::WanWebRtc);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn signaling_is_gated_until_every_seat_permits() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        });
        assert_eq!(
            e.signaling_allowed(),
            Err(PolicyError::SignalingBeforePermission)
        );
        match e.apply(PolicyEvent::SignalingGrant {
            seat: 0,
            generation: 1,
        }) {
            PolicyDecision::Waiting {
                reason: WaitReason::CandidatesOpen,
                ..
            }
            | PolicyDecision::Waiting {
                reason: WaitReason::SignalingPermission,
                ..
            } => {}
            other => panic!("unexpected {other:?}"),
        }
        assert!(e.signaling_allowed().is_err());
        match e.apply(PolicyEvent::SignalingGrant {
            seat: 1,
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.id, "wan-a");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(e.signaling_allowed().is_ok());
    }

    #[test]
    fn wan_is_not_selected_before_permission_and_auto_can_wait() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        });
        match e.apply(PolicyEvent::CandidatesSettled { generation: 1 }) {
            PolicyDecision::Waiting {
                reason: WaitReason::SignalingPermission,
                ..
            } => {}
            other => panic!("unexpected {other:?}"),
        }
        assert_ne!(e.route().kind, Some(CandidateKind::WanWebRtc));
    }

    #[test]
    fn auto_falls_to_relay_then_arena_after_direct_exhausted() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        });
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Relay);
            }
            other => panic!("unexpected {other:?}"),
        }
        match e.apply(PolicyEvent::RouteFailed {
            id: "relay-a".into(),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Arena);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn direct_only_fails_closed_instead_of_relay() {
        let mut e = engine(RoomPolicy::DirectOnly);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        });
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        assert_eq!(
            e.apply(PolicyEvent::CandidatesSettled { generation: 1 }),
            PolicyDecision::Failed(PolicyError::NoDirectRoute)
        );
        assert!(!e.may_send_relay_or_server().unwrap());
        assert!(e.route().kind.is_none());
    }

    #[test]
    fn server_only_skips_lan_and_wan() {
        let mut e = engine(RoomPolicy::ServerOnly);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        });
        assert_eq!(
            e.apply(PolicyEvent::SignalingGrant {
                seat: 0,
                generation: 1
            }),
            PolicyDecision::Failed(PolicyError::SignalingBeforePermission)
        );
        assert_eq!(
            e.apply(PolicyEvent::SignalingGrant {
                seat: 1,
                generation: 1
            }),
            PolicyDecision::Failed(PolicyError::SignalingBeforePermission)
        );
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        });
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Arena);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            e.signaling_allowed(),
            Err(PolicyError::SignalingBeforePermission)
        );
    }

    #[test]
    fn stale_events_and_route_failures_are_handled() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        });
        assert_eq!(
            e.apply(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::wan("stale", true),
                generation: 9,
            }),
            PolicyDecision::IgnoredStale
        );
        match e.apply(PolicyEvent::RouteFailed {
            id: "lan-eth".into(),
            generation: 1,
        }) {
            PolicyDecision::Waiting { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.id, "relay-a");
            }
            other => panic!("unexpected {other:?}"),
        }
        // Failed LAN stays failed even if rediscovered.
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.id, "relay-a");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn route_owner_and_trust_stay_separate_without_silent_ranked_escalation() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        });
        assert_eq!(e.route().kind, Some(CandidateKind::Arena));
        assert!(!e.trust().ranked);
        assert!(!e.trust().rewards);
        assert_eq!(e.owner().seat, None);
        e.migrate_owner(1, 1).unwrap();
        assert_eq!(e.owner().seat, Some(1));
        assert_eq!(e.route().kind, Some(CandidateKind::Arena));
        assert!(!e.trust().ranked);
        assert_eq!(
            e.set_rewards(true, 1),
            Err(PolicyError::RankedRequiresServer)
        );
    }

    #[test]
    fn ranked_direct_only_fails_closed_and_ranked_auto_uses_server() {
        assert_eq!(
            RoomPolicyEngine::new(2, RoomPolicy::DirectOnly, true),
            Err(PolicyError::RankedRequiresServer)
        );
        let e = RoomPolicyEngine::new(2, RoomPolicy::Auto, true).unwrap();
        assert_eq!(e.effective_policy().unwrap(), RoomPolicy::ServerOnly);
        assert!(e.trust().ranked);
        assert!(!e.trust().rewards);
    }

    #[test]
    fn owner_migration_rejects_old_generation() {
        let mut e = engine(RoomPolicy::Auto);
        e.migrate_owner(0, 1).unwrap();
        e.migrate_owner(1, 2).unwrap();
        assert_eq!(e.owner().seat, Some(1));
        assert_eq!(e.generation(), 2);
        assert_eq!(e.migrate_owner(0, 1), Err(PolicyError::StaleGeneration));
        assert_eq!(
            e.apply(PolicyEvent::CandidateAvailable {
                candidate: RouteCandidate::lan("late", "en0", true),
                generation: 1,
            }),
            PolicyDecision::IgnoredStale
        );
    }

    #[test]
    fn prediction_horizon_uses_latency_jitter_and_tick_period_only() {
        let idle = bounded_prediction_horizon(0, 0, 16).unwrap();
        assert_eq!(idle.ticks, 1);
        assert_eq!(idle.max_future_target, 24);
        let mid = bounded_prediction_horizon(50, 10, 16).unwrap();
        assert_eq!(mid.ticks, 4);
        let capped = bounded_prediction_horizon(1_000, 1_000, 16).unwrap();
        assert_eq!(capped.ticks, MAX_HORIZON_TICKS);
        assert_eq!(
            bounded_prediction_horizon(10, 0, 0),
            Err(PolicyError::InvalidTickPeriod)
        );
    }

    #[test]
    fn idle_engine_never_polls() {
        let e = engine(RoomPolicy::Auto);
        assert_eq!(e.next_wakeup(), None);
        assert_eq!(
            RoomPolicyEngine::new(1, RoomPolicy::Auto, false),
            Err(PolicyError::InvalidSeatCount)
        );
        assert_eq!(
            RoomPolicyEngine::new(9, RoomPolicy::Auto, false),
            Err(PolicyError::InvalidSeatCount)
        );
    }

    #[test]
    fn debug_omits_no_candidate_secrets_because_candidates_carry_none() {
        let candidate = RouteCandidate::lan("lan-eth", "en1", true);
        let rendered = format!("{candidate:?}");
        assert!(!rendered.contains("ticket"));
        assert!(!rendered.contains("secret"));
        assert!(rendered.contains("lan-eth"));
    }

    #[test]
    fn ranked_selects_trusted_arena_only() {
        let mut e = RoomPolicyEngine::new(2, RoomPolicy::Auto, true).unwrap();
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-a", true),
            generation: 1,
        });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        });
        let mut untrusted = RouteCandidate::arena("arena-open");
        untrusted.authenticated = false;
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: untrusted,
            generation: 1,
        }) {
            PolicyDecision::Waiting { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, effective } => {
                assert_eq!(effective, RoomPolicy::ServerOnly);
                assert_eq!(candidate.kind, CandidateKind::Arena);
                assert_eq!(candidate.id, "arena-a");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(e.route().kind, Some(CandidateKind::Arena));
        assert!(e.trust().ranked);
    }

    #[test]
    fn unranked_auto_falls_back_to_relay() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        });
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Relay);
                assert_eq!(candidate.id, "relay-a");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn failed_apply_clears_disallowed_route() {
        let mut e = engine(RoomPolicy::DirectOnly);
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        });
        assert_eq!(e.route().kind, Some(CandidateKind::Lan));
        assert_eq!(
            e.apply(PolicyEvent::MemberPolicy {
                seat: 1,
                policy: RoomPolicy::ServerOnly,
                generation: 1,
            }),
            PolicyDecision::Failed(PolicyError::IncompatibleDirectAndServer)
        );
        assert_eq!(e.route().kind, None);
        assert_eq!(e.route().candidate_id, None);
    }

    #[test]
    fn set_ranked_clears_relay_and_selects_arena() {
        let mut e = engine(RoomPolicy::Auto);
        e.apply(PolicyEvent::SignalingDenied { generation: 1 });
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-a"),
            generation: 1,
        });
        assert_eq!(e.route().kind, Some(CandidateKind::Relay));
        e.set_ranked(true, 1).unwrap();
        assert!(e.trust().ranked);
        assert_eq!(e.route().kind, None);
        match e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-a"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Arena);
            }
            other => panic!("unexpected {other:?}"),
        }
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-b"),
            generation: 1,
        });
        assert_eq!(e.route().kind, Some(CandidateKind::Arena));
        assert_eq!(e.route().candidate_id.as_deref(), Some("arena-a"));
    }

    #[test]
    fn incompatible_member_policy_transition_clears_route() {
        let mut e = engine(RoomPolicy::Auto);
        match e.apply(PolicyEvent::MemberPolicy {
            seat: 1,
            policy: RoomPolicy::DirectOnly,
            generation: 1,
        }) {
            PolicyDecision::Waiting { effective, .. } => {
                assert_eq!(effective, RoomPolicy::DirectOnly);
            }
            other => panic!("unexpected {other:?}"),
        }
        e.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-eth", "en1", true),
            generation: 1,
        });
        assert_eq!(e.route().kind, Some(CandidateKind::Lan));
        assert_eq!(
            e.apply(PolicyEvent::MemberPolicy {
                seat: 0,
                policy: RoomPolicy::ServerOnly,
                generation: 1,
            }),
            PolicyDecision::Failed(PolicyError::IncompatibleDirectAndServer)
        );
        assert_eq!(e.route().kind, None);
    }
}
