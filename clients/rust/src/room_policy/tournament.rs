//! Server-enforced tournament contract and verification state machines.
//!
//! Tournaments always run on an authenticated available Arena server path
//! ([`RoomPolicy::ServerOnly`]). Direct signaling, peer/relay fallback, user
//! policy downgrades, unranking, and client-side awards fail closed.
//!
//! Two server enforcement modes are supported through trusted callback traits:
//! - [`TournamentMode::Checkpoints`]: the server independently validates
//!   periodic checkpoints and the final checkpoint via [`CheckpointVerifier`].
//! - [`TournamentMode::FullSimulation`]: the server executes every ordered tick
//!   via [`SimulationSolver`] and ignores client-submitted states.
//!
//! Both state machines are purely event-driven: they never poll, expose exact
//! one-shot deadlines via `next_deadline_ms()`, accept no client verdict
//! booleans, produce no result before final server verification, and fail
//! closed on gaps, missing/failed validation, deadline expiry, or server loss.

use crate::room_policy::{
    validate_seat_count, CandidateKind, RoomPolicy, RoomPolicyEngine,
};
use std::collections::BTreeMap;
use std::fmt;

/// Server-enforced tournament verification mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TournamentMode {
    /// Server independently validates periodic checkpoints and the final
    /// checkpoint via a trusted [`CheckpointVerifier`].
    Checkpoints,
    /// Server executes every ordered tick via a trusted [`SimulationSolver`]
    /// and ignores client-submitted state snapshots.
    FullSimulation,
}

/// Immutable identity binding for one server-controlled tournament match.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MatchIdentity {
    pub tournament_id: String,
    pub match_id: String,
    pub seat_count: u8,
    pub generation: u64,
}

impl MatchIdentity {
    pub fn new(
        tournament_id: impl Into<String>,
        match_id: impl Into<String>,
        seat_count: u8,
        generation: u64,
    ) -> Result<Self, TournamentError> {
        let identity = Self {
            tournament_id: tournament_id.into(),
            match_id: match_id.into(),
            seat_count,
            generation,
        };
        identity.validate()?;
        Ok(identity)
    }

    pub fn validate(&self) -> Result<(), TournamentError> {
        if self.tournament_id.is_empty() || self.match_id.is_empty() {
            return Err(TournamentError::InvalidIdentity);
        }
        if validate_seat_count(self.seat_count).is_err() {
            return Err(TournamentError::InvalidConfig);
        }
        if self.generation == 0 {
            return Err(TournamentError::WrongGeneration);
        }
        Ok(())
    }

    fn check_envelope(
        &self,
        tournament_id: &str,
        match_id: &str,
        generation: u64,
        seat: u8,
    ) -> Result<(), TournamentError> {
        if tournament_id != self.tournament_id || match_id != self.match_id {
            return Err(TournamentError::InvalidIdentity);
        }
        if generation != self.generation {
            return Err(TournamentError::WrongGeneration);
        }
        if seat >= self.seat_count {
            return Err(TournamentError::InvalidSeat);
        }
        Ok(())
    }
}

/// Validated bounds and deadlines for one tournament match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TournamentConfig {
    pub identity: MatchIdentity,
    pub mode: TournamentMode,
    /// Upper bound on legal match ticks (`>= 1`).
    pub max_tick: u64,
    /// Maximum allowed tick delta between consecutive checkpoints (in
    /// [`TournamentMode::Checkpoints`]) or per step advance / input lookahead
    /// (in [`TournamentMode::FullSimulation`]). Must be `1..=max_tick`.
    pub max_tick_gap: u64,
    /// Monotonic server start timestamp in milliseconds.
    pub started_at_ms: u64,
    /// Absolute monotonic server deadline for match completion (`> started_at_ms`).
    pub match_deadline_ms: u64,
    /// Maximum monotonic milliseconds allowed between verified progress events (`>= 1`).
    pub progress_timeout_ms: u64,
}

impl TournamentConfig {
    pub fn validate(&self) -> Result<(), TournamentError> {
        self.identity.validate()?;
        if self.max_tick == 0 || self.max_tick_gap == 0 || self.max_tick_gap > self.max_tick {
            return Err(TournamentError::InvalidConfig);
        }
        if self.match_deadline_ms <= self.started_at_ms || self.progress_timeout_ms == 0 {
            return Err(TournamentError::InvalidConfig);
        }
        Ok(())
    }
}

/// Terminal or active phase of a tournament verification session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TournamentPhase<R> {
    /// Active match. No authoritative result exists yet.
    Active,
    /// Final server verification succeeded and produced the authoritative result.
    Finalized(R),
    /// Session failed closed. No result will ever be produced.
    Failed(TournamentError),
}

/// Fail-closed tournament verification and enforcement errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TournamentError {
    InvalidConfig,
    InvalidIdentity,
    InvalidSeat,
    WrongGeneration,
    WrongMode,
    UntrustedRoute,
    ServerConnectionLost,
    NonMonotonicTick,
    TickGapExceeded,
    TickLimitExceeded,
    DeadlineExceeded,
    MissingValidation,
    ValidationFailed,
    SimulationFailed,
    AlreadyFinalized,
    AlreadyFailed,
}

impl fmt::Display for TournamentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid tournament configuration",
            Self::InvalidIdentity => "invalid tournament or match identity",
            Self::InvalidSeat => "invalid seat index",
            Self::WrongGeneration => "wrong match generation",
            Self::WrongMode => "tournament mode mismatch",
            Self::UntrustedRoute => "tournament requires an authenticated Arena server route",
            Self::ServerConnectionLost => "authoritative Arena server connection lost",
            Self::NonMonotonicTick => "tick is not strictly monotonic",
            Self::TickGapExceeded => "tick gap exceeds configured tournament bound",
            Self::TickLimitExceeded => "tick exceeds configured tournament maximum",
            Self::DeadlineExceeded => "tournament deadline exceeded",
            Self::MissingValidation => "required server validation is missing",
            Self::ValidationFailed => "server checkpoint validation failed",
            Self::SimulationFailed => "server simulation step failed",
            Self::AlreadyFinalized => "tournament session is already finalized",
            Self::AlreadyFailed => "tournament session already failed closed",
        })
    }
}

impl std::error::Error for TournamentError {}

/// Verify that a [`RoomPolicyEngine`] currently satisfies tournament routing
/// invariants: tournament mode active, `ServerOnly`, ranked trust without
/// client awards, direct signaling disallowed, and an active authenticated
/// Arena route.
pub fn verify_tournament_route(
    engine: &RoomPolicyEngine,
    expected_mode: TournamentMode,
    expected_generation: u64,
) -> Result<(), TournamentError> {
    if engine.tournament_mode() != Some(expected_mode) {
        return Err(TournamentError::WrongMode);
    }
    if engine.generation() != expected_generation {
        return Err(TournamentError::WrongGeneration);
    }
    if engine.effective_policy() != Ok(RoomPolicy::ServerOnly) {
        return Err(TournamentError::UntrustedRoute);
    }
    if !engine.trust().ranked || engine.trust().rewards {
        return Err(TournamentError::UntrustedRoute);
    }
    if engine.signaling_allowed().is_ok() {
        return Err(TournamentError::UntrustedRoute);
    }
    let route = engine.route();
    if route.kind != Some(CandidateKind::Arena)
        || route.candidate_id.as_deref().is_none_or(str::is_empty)
        || route.generation != expected_generation
    {
        return Err(TournamentError::ServerConnectionLost);
    }
    Ok(())
}

/// Server-received checkpoint payload for independent verification.
///
/// Intentionally carries no client verdict boolean and no client-claimed result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSubmission<P> {
    pub tournament_id: String,
    pub match_id: String,
    pub generation: u64,
    pub seat: u8,
    pub tick: u64,
    pub payload: P,
}

/// Outcome returned by a trusted server [`CheckpointVerifier`] for a periodic checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// Server independently verified the checkpoint.
    Verified,
    /// Verification input or proof was missing (fails closed).
    Missing,
    /// Server verification rejected the checkpoint (fails closed).
    Rejected,
}

/// Outcome returned by a trusted server verifier or solver at match finalization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalVerification<R> {
    /// Server independently verified the final state and computed the result.
    Verified(R),
    /// Required final verification data was missing (fails closed).
    Missing,
    /// Server verification rejected the final state (fails closed).
    Rejected,
}

/// Trusted server-side callback for [`TournamentMode::Checkpoints`].
///
/// Implementations run on the authoritative server and independently verify
/// every periodic checkpoint and the final checkpoint.
pub trait CheckpointVerifier<P, R> {
    fn verify_checkpoint(
        &mut self,
        identity: &MatchIdentity,
        previous_tick: u64,
        submission: &CheckpointSubmission<P>,
    ) -> VerificationOutcome;

    fn verify_final(
        &mut self,
        identity: &MatchIdentity,
        previous_tick: u64,
        submission: &CheckpointSubmission<P>,
    ) -> FinalVerification<R>;
}

/// Reusable server-side enforcement state machine for [`TournamentMode::Checkpoints`].
#[derive(Clone, Debug)]
pub struct CheckpointSession<P, R, V> {
    config: TournamentConfig,
    verifier: V,
    last_verified_tick: u64,
    verified_checkpoints: u64,
    last_progress_ms: u64,
    phase: TournamentPhase<R>,
    _payload: std::marker::PhantomData<P>,
}

impl<P, R, V> CheckpointSession<P, R, V>
where
    V: CheckpointVerifier<P, R>,
{
    pub fn new(config: TournamentConfig, verifier: V) -> Result<Self, TournamentError> {
        config.validate()?;
        if config.mode != TournamentMode::Checkpoints {
            return Err(TournamentError::WrongMode);
        }
        let started_at_ms = config.started_at_ms;
        Ok(Self {
            config,
            verifier,
            last_verified_tick: 0,
            verified_checkpoints: 0,
            last_progress_ms: started_at_ms,
            phase: TournamentPhase::Active,
            _payload: std::marker::PhantomData,
        })
    }

    pub fn config(&self) -> &TournamentConfig {
        &self.config
    }

    pub fn last_verified_tick(&self) -> u64 {
        self.last_verified_tick
    }

    pub fn verified_checkpoints(&self) -> u64 {
        self.verified_checkpoints
    }

    pub fn phase(&self) -> &TournamentPhase<R> {
        &self.phase
    }

    /// Authoritative result, available only after final server verification succeeds.
    pub fn result(&self) -> Option<&R> {
        match &self.phase {
            TournamentPhase::Finalized(result) => Some(result),
            TournamentPhase::Active | TournamentPhase::Failed(_) => None,
        }
    }

    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    /// Exact one-shot deadline in monotonic milliseconds for host scheduling.
    /// Returns `None` once finalized or failed closed.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if !matches!(self.phase, TournamentPhase::Active) {
            return None;
        }
        let progress_deadline = self
            .last_progress_ms
            .saturating_add(self.config.progress_timeout_ms);
        Some(self.config.match_deadline_ms.min(progress_deadline))
    }

    /// Enforce one-shot deadline expiry without polling.
    pub fn check_deadline(&mut self, now_ms: u64) -> Result<(), TournamentError> {
        self.ensure_active()?;
        if let Some(deadline) = self.next_deadline_ms() {
            if now_ms > deadline {
                return Err(self.fail_closed(TournamentError::DeadlineExceeded));
            }
        }
        Ok(())
    }

    /// Fail closed immediately if the authoritative Arena server connection is lost.
    pub fn on_server_lost(&mut self) -> TournamentError {
        match self.phase {
            TournamentPhase::Active => self.fail_closed(TournamentError::ServerConnectionLost),
            TournamentPhase::Failed(err) => err,
            TournamentPhase::Finalized(_) => TournamentError::AlreadyFinalized,
        }
    }

    /// Synchronize with the live [`RoomPolicyEngine`] and fail closed if the
    /// tournament Arena route or policy invariants are violated.
    pub fn sync_policy(&mut self, engine: &RoomPolicyEngine) -> Result<(), TournamentError> {
        self.ensure_active()?;
        if let Err(err) = verify_tournament_route(
            engine,
            TournamentMode::Checkpoints,
            self.config.identity.generation,
        ) {
            return Err(self.fail_closed(err));
        }
        Ok(())
    }

    /// Independently verify one periodic checkpoint on the server.
    pub fn submit_checkpoint(
        &mut self,
        submission: &CheckpointSubmission<P>,
        now_ms: u64,
    ) -> Result<u64, TournamentError> {
        self.check_deadline(now_ms)?;
        self.config.identity.check_envelope(
            &submission.tournament_id,
            &submission.match_id,
            submission.generation,
            submission.seat,
        )?;
        self.check_tick_bounds(submission.tick)?;

        match self.verifier.verify_checkpoint(
            &self.config.identity,
            self.last_verified_tick,
            submission,
        ) {
            VerificationOutcome::Verified => {
                self.last_verified_tick = submission.tick;
                self.verified_checkpoints += 1;
                self.last_progress_ms = now_ms.max(self.last_progress_ms);
                Ok(submission.tick)
            }
            VerificationOutcome::Missing => {
                Err(self.fail_closed(TournamentError::MissingValidation))
            }
            VerificationOutcome::Rejected => {
                Err(self.fail_closed(TournamentError::ValidationFailed))
            }
        }
    }

    /// Independently verify the final checkpoint and finalize the authoritative result.
    pub fn submit_final(
        &mut self,
        submission: &CheckpointSubmission<P>,
        now_ms: u64,
    ) -> Result<&R, TournamentError> {
        self.check_deadline(now_ms)?;
        self.config.identity.check_envelope(
            &submission.tournament_id,
            &submission.match_id,
            submission.generation,
            submission.seat,
        )?;
        self.check_tick_bounds(submission.tick)?;

        match self.verifier.verify_final(
            &self.config.identity,
            self.last_verified_tick,
            submission,
        ) {
            FinalVerification::Verified(result) => {
                self.last_verified_tick = submission.tick;
                self.last_progress_ms = now_ms.max(self.last_progress_ms);
                self.phase = TournamentPhase::Finalized(result);
                Ok(self.result().expect("finalized phase holds result"))
            }
            FinalVerification::Missing => {
                Err(self.fail_closed(TournamentError::MissingValidation))
            }
            FinalVerification::Rejected => {
                Err(self.fail_closed(TournamentError::ValidationFailed))
            }
        }
    }

    fn ensure_active(&self) -> Result<(), TournamentError> {
        match self.phase {
            TournamentPhase::Active => Ok(()),
            TournamentPhase::Finalized(_) => Err(TournamentError::AlreadyFinalized),
            TournamentPhase::Failed(_) => Err(TournamentError::AlreadyFailed),
        }
    }

    fn check_tick_bounds(&mut self, tick: u64) -> Result<(), TournamentError> {
        if tick <= self.last_verified_tick {
            return Err(TournamentError::NonMonotonicTick);
        }
        if tick > self.config.max_tick {
            return Err(self.fail_closed(TournamentError::TickLimitExceeded));
        }
        if tick - self.last_verified_tick > self.config.max_tick_gap {
            return Err(self.fail_closed(TournamentError::TickGapExceeded));
        }
        Ok(())
    }

    fn fail_closed(&mut self, err: TournamentError) -> TournamentError {
        self.phase = TournamentPhase::Failed(err);
        err
    }
}

/// Server-received player input for one ordered simulation tick.
///
/// Client-computed state snapshots and verdicts are excluded by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickInput<I> {
    pub tournament_id: String,
    pub match_id: String,
    pub generation: u64,
    pub seat: u8,
    pub tick: u64,
    pub input: I,
}

/// Outcome of executing one authoritative server simulation tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepOutcome<S> {
    /// Tick executed and produced the authoritative server state.
    Advanced(S),
    /// Required simulation data was missing (fails closed).
    Missing,
    /// Simulation step failed or detected an illegal input/state (fails closed).
    Failed,
}

/// Disposition for any client-submitted state snapshot in [`TournamentMode::FullSimulation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientStateDisposition {
    /// Client state is ignored; only server-executed simulation state is authoritative.
    Ignored,
}

/// Trusted server-side game callback for [`TournamentMode::FullSimulation`].
///
/// The server executes every ordered tick `1, 2, ..., N` strictly in order and
/// ignores client-computed states.
pub trait SimulationSolver<I, S, R> {
    fn step_tick(
        &mut self,
        identity: &MatchIdentity,
        tick: u64,
        inputs: &BTreeMap<u8, I>,
    ) -> StepOutcome<S>;

    fn finalize(
        &mut self,
        identity: &MatchIdentity,
        final_tick: u64,
        final_state: &S,
    ) -> FinalVerification<R>;
}

/// Reusable server-side enforcement state machine for [`TournamentMode::FullSimulation`].
#[derive(Clone, Debug)]
pub struct FullSimulationSession<I, S, R, V> {
    config: TournamentConfig,
    solver: V,
    current_tick: u64,
    last_state: Option<S>,
    last_input_tick_by_seat: BTreeMap<u8, u64>,
    pending_inputs: BTreeMap<u64, BTreeMap<u8, I>>,
    last_progress_ms: u64,
    phase: TournamentPhase<R>,
}

impl<I, S, R, V> FullSimulationSession<I, S, R, V>
where
    V: SimulationSolver<I, S, R>,
{
    pub fn new(config: TournamentConfig, solver: V) -> Result<Self, TournamentError> {
        config.validate()?;
        if config.mode != TournamentMode::FullSimulation {
            return Err(TournamentError::WrongMode);
        }
        let started_at_ms = config.started_at_ms;
        Ok(Self {
            config,
            solver,
            current_tick: 0,
            last_state: None,
            last_input_tick_by_seat: BTreeMap::new(),
            pending_inputs: BTreeMap::new(),
            last_progress_ms: started_at_ms,
            phase: TournamentPhase::Active,
        })
    }

    pub fn config(&self) -> &TournamentConfig {
        &self.config
    }

    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    pub fn state(&self) -> Option<&S> {
        self.last_state.as_ref()
    }

    pub fn phase(&self) -> &TournamentPhase<R> {
        &self.phase
    }

    /// Authoritative result, available only after final server finalization succeeds.
    pub fn result(&self) -> Option<&R> {
        match &self.phase {
            TournamentPhase::Finalized(result) => Some(result),
            TournamentPhase::Active | TournamentPhase::Failed(_) => None,
        }
    }

    pub fn solver(&self) -> &V {
        &self.solver
    }

    /// Exact one-shot deadline in monotonic milliseconds for host scheduling.
    /// Returns `None` once finalized or failed closed.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if !matches!(self.phase, TournamentPhase::Active) {
            return None;
        }
        let progress_deadline = self
            .last_progress_ms
            .saturating_add(self.config.progress_timeout_ms);
        Some(self.config.match_deadline_ms.min(progress_deadline))
    }

    /// Explicitly ignore any client-computed state snapshot without mutating server state.
    pub fn ignore_client_state<C>(&self, _client_state: &C) -> ClientStateDisposition {
        ClientStateDisposition::Ignored
    }

    /// Enforce one-shot deadline expiry without polling.
    pub fn check_deadline(&mut self, now_ms: u64) -> Result<(), TournamentError> {
        self.ensure_active()?;
        if let Some(deadline) = self.next_deadline_ms() {
            if now_ms > deadline {
                return Err(self.fail_closed(TournamentError::DeadlineExceeded));
            }
        }
        Ok(())
    }

    /// Fail closed immediately if the authoritative Arena server connection is lost.
    pub fn on_server_lost(&mut self) -> TournamentError {
        match self.phase {
            TournamentPhase::Active => self.fail_closed(TournamentError::ServerConnectionLost),
            TournamentPhase::Failed(err) => err,
            TournamentPhase::Finalized(_) => TournamentError::AlreadyFinalized,
        }
    }

    /// Synchronize with the live [`RoomPolicyEngine`] and fail closed if the
    /// tournament Arena route or policy invariants are violated.
    pub fn sync_policy(&mut self, engine: &RoomPolicyEngine) -> Result<(), TournamentError> {
        self.ensure_active()?;
        if let Err(err) = verify_tournament_route(
            engine,
            TournamentMode::FullSimulation,
            self.config.identity.generation,
        ) {
            return Err(self.fail_closed(err));
        }
        Ok(())
    }

    /// Queue one ordered seat input for a future server simulation tick.
    pub fn submit_input(
        &mut self,
        submission: TickInput<I>,
        now_ms: u64,
    ) -> Result<(), TournamentError> {
        self.check_deadline(now_ms)?;
        self.config.identity.check_envelope(
            &submission.tournament_id,
            &submission.match_id,
            submission.generation,
            submission.seat,
        )?;
        if submission.tick <= self.current_tick {
            return Err(TournamentError::NonMonotonicTick);
        }
        if let Some(&prev_seat_tick) = self.last_input_tick_by_seat.get(&submission.seat) {
            if submission.tick <= prev_seat_tick {
                return Err(TournamentError::NonMonotonicTick);
            }
        }
        if submission.tick > self.config.max_tick {
            return Err(self.fail_closed(TournamentError::TickLimitExceeded));
        }
        if submission.tick - self.current_tick > self.config.max_tick_gap {
            return Err(self.fail_closed(TournamentError::TickGapExceeded));
        }
        self.last_input_tick_by_seat
            .insert(submission.seat, submission.tick);
        self.pending_inputs
            .entry(submission.tick)
            .or_default()
            .insert(submission.seat, submission.input);
        Ok(())
    }

    /// Execute every ordered tick `(current_tick + 1)..=target_tick` on the server.
    pub fn advance_to(&mut self, target_tick: u64, now_ms: u64) -> Result<&S, TournamentError> {
        self.check_deadline(now_ms)?;
        if target_tick <= self.current_tick {
            return Err(TournamentError::NonMonotonicTick);
        }
        if target_tick > self.config.max_tick {
            return Err(self.fail_closed(TournamentError::TickLimitExceeded));
        }
        if target_tick - self.current_tick > self.config.max_tick_gap {
            return Err(self.fail_closed(TournamentError::TickGapExceeded));
        }

        for tick in (self.current_tick + 1)..=target_tick {
            let inputs = self.pending_inputs.remove(&tick).unwrap_or_default();
            match self.solver.step_tick(&self.config.identity, tick, &inputs) {
                StepOutcome::Advanced(state) => {
                    self.current_tick = tick;
                    self.last_state = Some(state);
                }
                StepOutcome::Missing => {
                    return Err(self.fail_closed(TournamentError::MissingValidation));
                }
                StepOutcome::Failed => {
                    return Err(self.fail_closed(TournamentError::SimulationFailed));
                }
            }
        }
        self.last_progress_ms = now_ms.max(self.last_progress_ms);
        Ok(self
            .last_state
            .as_ref()
            .expect("advance_to always executes at least one tick"))
    }

    /// Finalize the match from the authoritative server-simulated state at `final_tick`.
    pub fn finalize(&mut self, final_tick: u64, now_ms: u64) -> Result<&R, TournamentError> {
        self.check_deadline(now_ms)?;
        if final_tick == 0 || final_tick < self.current_tick {
            return Err(TournamentError::NonMonotonicTick);
        }
        if final_tick > self.current_tick {
            return Err(self.fail_closed(TournamentError::MissingValidation));
        }
        let Some(final_state) = self.last_state.as_ref() else {
            return Err(self.fail_closed(TournamentError::MissingValidation));
        };

        match self
            .solver
            .finalize(&self.config.identity, final_tick, final_state)
        {
            FinalVerification::Verified(result) => {
                self.last_progress_ms = now_ms.max(self.last_progress_ms);
                self.pending_inputs.clear();
                self.phase = TournamentPhase::Finalized(result);
                Ok(self.result().expect("finalized phase holds result"))
            }
            FinalVerification::Missing => {
                Err(self.fail_closed(TournamentError::MissingValidation))
            }
            FinalVerification::Rejected => {
                Err(self.fail_closed(TournamentError::ValidationFailed))
            }
        }
    }

    fn ensure_active(&self) -> Result<(), TournamentError> {
        match self.phase {
            TournamentPhase::Active => Ok(()),
            TournamentPhase::Finalized(_) => Err(TournamentError::AlreadyFinalized),
            TournamentPhase::Failed(_) => Err(TournamentError::AlreadyFailed),
        }
    }

    fn fail_closed(&mut self, err: TournamentError) -> TournamentError {
        self.pending_inputs.clear();
        self.phase = TournamentPhase::Failed(err);
        err
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room_policy::{PolicyDecision, PolicyError, PolicyEvent, RouteCandidate};

    const MAX_SPEED_PER_TICK: u32 = 10;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RaceCheckpoint {
        positions: Vec<u32>,
        digest: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RaceState {
        tick: u64,
        positions: Vec<u32>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RaceResult {
        winner: u8,
        final_tick: u64,
        positions: Vec<u32>,
    }

    fn checkpoint_digest(
        identity: &MatchIdentity,
        tick: u64,
        positions: &[u32],
    ) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |acc: &mut u64, byte: u8| {
            *acc ^= u64::from(byte);
            *acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
        };
        for &b in identity.tournament_id.as_bytes() {
            mix(&mut h, b);
        }
        mix(&mut h, 0xff);
        for &b in identity.match_id.as_bytes() {
            mix(&mut h, b);
        }
        for b in identity.generation.to_le_bytes() {
            mix(&mut h, b);
        }
        for b in tick.to_le_bytes() {
            mix(&mut h, b);
        }
        for &pos in positions {
            for b in pos.to_le_bytes() {
                mix(&mut h, b);
            }
        }
        h
    }

    struct DeterministicRaceVerifier {
        last_positions: Vec<u32>,
        verified_ticks: Vec<u64>,
    }

    impl DeterministicRaceVerifier {
        fn new(seat_count: u8) -> Self {
            Self {
                last_positions: vec![0; usize::from(seat_count)],
                verified_ticks: Vec::new(),
            }
        }

        fn validate_transition(
            &mut self,
            identity: &MatchIdentity,
            previous_tick: u64,
            submission: &CheckpointSubmission<RaceCheckpoint>,
        ) -> VerificationOutcome {
            if submission.payload.positions.is_empty() {
                return VerificationOutcome::Missing;
            }
            if submission.payload.positions.len() != usize::from(identity.seat_count) {
                return VerificationOutcome::Rejected;
            }
            let expected =
                checkpoint_digest(identity, submission.tick, &submission.payload.positions);
            if submission.payload.digest != expected {
                return VerificationOutcome::Rejected;
            }
            let dt = submission.tick.saturating_sub(previous_tick);
            let max_delta = (dt as u32).saturating_mul(MAX_SPEED_PER_TICK);
            for (prev, &next) in self
                .last_positions
                .iter()
                .zip(submission.payload.positions.iter())
            {
                if next < *prev || next - *prev > max_delta {
                    return VerificationOutcome::Rejected;
                }
            }
            self.last_positions = submission.payload.positions.clone();
            self.verified_ticks.push(submission.tick);
            VerificationOutcome::Verified
        }
    }

    impl CheckpointVerifier<RaceCheckpoint, RaceResult> for DeterministicRaceVerifier {
        fn verify_checkpoint(
            &mut self,
            identity: &MatchIdentity,
            previous_tick: u64,
            submission: &CheckpointSubmission<RaceCheckpoint>,
        ) -> VerificationOutcome {
            self.validate_transition(identity, previous_tick, submission)
        }

        fn verify_final(
            &mut self,
            identity: &MatchIdentity,
            previous_tick: u64,
            submission: &CheckpointSubmission<RaceCheckpoint>,
        ) -> FinalVerification<RaceResult> {
            match self.validate_transition(identity, previous_tick, submission) {
                VerificationOutcome::Missing => FinalVerification::Missing,
                VerificationOutcome::Rejected => FinalVerification::Rejected,
                VerificationOutcome::Verified => {
                    let winner = winner_from_positions(&self.last_positions);
                    FinalVerification::Verified(RaceResult {
                        winner,
                        final_tick: submission.tick,
                        positions: self.last_positions.clone(),
                    })
                }
            }
        }
    }

    struct DeterministicRaceSolver {
        positions: Vec<u32>,
        executed_ticks: Vec<u64>,
        require_all_seats: bool,
    }

    impl DeterministicRaceSolver {
        fn new(seat_count: u8, require_all_seats: bool) -> Self {
            Self {
                positions: vec![0; usize::from(seat_count)],
                executed_ticks: Vec::new(),
                require_all_seats,
            }
        }
    }

    impl SimulationSolver<i32, RaceState, RaceResult> for DeterministicRaceSolver {
        fn step_tick(
            &mut self,
            identity: &MatchIdentity,
            tick: u64,
            inputs: &BTreeMap<u8, i32>,
        ) -> StepOutcome<RaceState> {
            if self.require_all_seats && inputs.len() != usize::from(identity.seat_count) {
                return StepOutcome::Missing;
            }
            for seat in 0..identity.seat_count {
                let throttle = inputs.get(&seat).copied().unwrap_or(0);
                if !(0..=MAX_SPEED_PER_TICK as i32).contains(&throttle) {
                    return StepOutcome::Failed;
                }
                self.positions[usize::from(seat)] =
                    self.positions[usize::from(seat)].saturating_add(throttle as u32);
            }
            self.executed_ticks.push(tick);
            StepOutcome::Advanced(RaceState {
                tick,
                positions: self.positions.clone(),
            })
        }

        fn finalize(
            &mut self,
            _identity: &MatchIdentity,
            final_tick: u64,
            final_state: &RaceState,
        ) -> FinalVerification<RaceResult> {
            if final_state.tick != final_tick || final_state.positions.is_empty() {
                return FinalVerification::Missing;
            }
            FinalVerification::Verified(RaceResult {
                winner: winner_from_positions(&final_state.positions),
                final_tick,
                positions: final_state.positions.clone(),
            })
        }
    }

    fn winner_from_positions(positions: &[u32]) -> u8 {
        let mut best_seat = 0u8;
        let mut best_pos = 0u32;
        for (idx, &pos) in positions.iter().enumerate() {
            if pos > best_pos {
                best_pos = pos;
                best_seat = idx as u8;
            }
        }
        best_seat
    }

    fn sample_config(mode: TournamentMode) -> TournamentConfig {
        TournamentConfig {
            identity: MatchIdentity::new("cup-2026", "match-42", 2, 1).unwrap(),
            mode,
            max_tick: 120,
            max_tick_gap: 20,
            started_at_ms: 1_000,
            match_deadline_ms: 11_000,
            progress_timeout_ms: 2_500,
        }
    }

    fn make_checkpoint(
        identity: &MatchIdentity,
        seat: u8,
        tick: u64,
        positions: Vec<u32>,
    ) -> CheckpointSubmission<RaceCheckpoint> {
        let digest = checkpoint_digest(identity, tick, &positions);
        CheckpointSubmission {
            tournament_id: identity.tournament_id.clone(),
            match_id: identity.match_id.clone(),
            generation: identity.generation,
            seat,
            tick,
            payload: RaceCheckpoint { positions, digest },
        }
    }

    fn connected_tournament_engine(mode: TournamentMode) -> RoomPolicyEngine {
        let mut engine = RoomPolicyEngine::tournament(2, mode).unwrap();
        let decision = engine.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-eu-1"),
            generation: 1,
        });
        assert!(matches!(
            decision,
            PolicyDecision::Selected {
                effective: RoomPolicy::ServerOnly,
                ..
            }
        ));
        engine
    }

    #[test]
    fn tournament_policy_forces_server_only_arena_and_blocks_downgrade_or_awards() {
        assert_eq!(
            RoomPolicyEngine::tournament(1, TournamentMode::Checkpoints),
            Err(PolicyError::InvalidSeatCount)
        );
        assert_eq!(
            RoomPolicyEngine::tournament(9, TournamentMode::FullSimulation),
            Err(PolicyError::InvalidSeatCount)
        );

        let mut engine = RoomPolicyEngine::tournament(2, TournamentMode::Checkpoints).unwrap();
        assert!(engine.is_tournament());
        assert_eq!(engine.tournament_mode(), Some(TournamentMode::Checkpoints));
        assert_eq!(engine.local_policy(), RoomPolicy::ServerOnly);
        assert_eq!(engine.effective_policy().unwrap(), RoomPolicy::ServerOnly);
        assert!(engine.trust().ranked);
        assert!(!engine.trust().rewards);
        assert_eq!(
            engine.signaling_allowed(),
            Err(PolicyError::SignalingBeforePermission)
        );

        // No direct signaling or user downgrade.
        assert_eq!(
            engine.apply(PolicyEvent::SignalingGrant {
                seat: 0,
                generation: 1
            }),
            PolicyDecision::Failed(PolicyError::SignalingBeforePermission)
        );
        assert_eq!(
            engine.apply(PolicyEvent::MemberPolicy {
                seat: 1,
                policy: RoomPolicy::DirectOnly,
                generation: 1
            }),
            PolicyDecision::Failed(PolicyError::TournamentDowngradeForbidden)
        );
        assert_eq!(
            engine.apply(PolicyEvent::MemberPolicy {
                seat: 0,
                policy: RoomPolicy::Auto,
                generation: 1
            }),
            PolicyDecision::Failed(PolicyError::TournamentDowngradeForbidden)
        );
        assert_eq!(
            engine.set_ranked(false, 1),
            Err(PolicyError::TournamentDowngradeForbidden)
        );
        assert_eq!(
            engine.set_rewards(true, 1),
            Err(PolicyError::TournamentAwardServerOnly)
        );

        // Reject LAN, WAN, Relay, and unauthenticated Arena.
        engine.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::lan("lan-0", "en0", true),
            generation: 1,
        });
        engine.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::wan("wan-0", true),
            generation: 1,
        });
        engine.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-0"),
            generation: 1,
        });
        let mut unauth_arena = RouteCandidate::arena("arena-unauth");
        unauth_arena.authenticated = false;
        engine.apply(PolicyEvent::CandidateAvailable {
            candidate: unauth_arena,
            generation: 1,
        });
        assert_eq!(engine.route().kind, None);
        assert_eq!(
            engine.apply(PolicyEvent::CandidatesSettled { generation: 1 }),
            PolicyDecision::Failed(PolicyError::NoPermittedRoute)
        );

        // Authenticated available Arena is selected.
        match engine.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::arena("arena-auth"),
            generation: 1,
        }) {
            PolicyDecision::Selected {
                candidate,
                effective,
            } => {
                assert_eq!(effective, RoomPolicy::ServerOnly);
                assert_eq!(candidate.kind, CandidateKind::Arena);
                assert_eq!(candidate.id, "arena-auth");
            }
            other => panic!("unexpected {other:?}"),
        }

        // Arena loss fails closed rather than falling back to Relay or peers.
        assert_eq!(
            engine.apply(PolicyEvent::RouteFailed {
                id: "arena-auth".into(),
                generation: 1,
            }),
            PolicyDecision::Failed(PolicyError::NoPermittedRoute)
        );
        assert_eq!(engine.route().kind, None);
    }

    #[test]
    fn normal_unranked_and_ranked_engines_are_not_tournament() {
        let mut unranked = RoomPolicyEngine::new(2, RoomPolicy::Auto, false).unwrap();
        assert!(!unranked.is_tournament());
        assert_eq!(unranked.tournament_mode(), None);
        unranked.apply(PolicyEvent::SignalingDenied { generation: 1 });
        match unranked.apply(PolicyEvent::CandidateAvailable {
            candidate: RouteCandidate::relay("relay-1"),
            generation: 1,
        }) {
            PolicyDecision::Selected { candidate, .. } => {
                assert_eq!(candidate.kind, CandidateKind::Relay);
            }
            other => panic!("unexpected {other:?}"),
        }

        let mut ranked = RoomPolicyEngine::new(2, RoomPolicy::Auto, true).unwrap();
        assert!(!ranked.is_tournament());
        ranked.set_ranked(false, 1).unwrap();
        assert!(!ranked.trust().ranked);
    }

    #[test]
    fn checkpoints_happy_path_has_no_result_until_final() {
        let config = sample_config(TournamentMode::Checkpoints);
        let identity = config.identity.clone();
        let engine = connected_tournament_engine(TournamentMode::Checkpoints);
        let mut session =
            CheckpointSession::new(config, DeterministicRaceVerifier::new(2)).unwrap();

        session.sync_policy(&engine).unwrap();
        assert_eq!(session.result(), None);
        assert_eq!(session.next_deadline_ms(), Some(3_500));

        let cp1 = make_checkpoint(&identity, 0, 20, vec![100, 120]);
        assert_eq!(session.submit_checkpoint(&cp1, 1_500), Ok(20));
        assert_eq!(session.result(), None);
        assert_eq!(session.verified_checkpoints(), 1);
        assert_eq!(session.next_deadline_ms(), Some(4_000));

        let cp2 = make_checkpoint(&identity, 1, 40, vec![210, 240]);
        assert_eq!(session.submit_checkpoint(&cp2, 2_200), Ok(40));
        assert_eq!(session.result(), None);

        let fin = make_checkpoint(&identity, 0, 60, vec![350, 310]);
        let result = session.submit_final(&fin, 3_000).unwrap().clone();
        assert_eq!(
            result,
            RaceResult {
                winner: 0,
                final_tick: 60,
                positions: vec![350, 310],
            }
        );
        assert_eq!(session.result(), Some(&result));
        assert_eq!(session.next_deadline_ms(), None);
        assert_eq!(session.verifier().verified_ticks, vec![20, 40, 60]);

        let extra = make_checkpoint(&identity, 0, 80, vec![400, 350]);
        assert_eq!(
            session.submit_checkpoint(&extra, 3_100),
            Err(TournamentError::AlreadyFinalized)
        );
    }

    #[test]
    fn checkpoints_reject_bypass_gaps_wrong_generation_and_tampering() {
        let config = sample_config(TournamentMode::Checkpoints);
        let identity = config.identity.clone();

        // Bypass periodic checkpoints by jumping directly to final beyond max_tick_gap.
        let mut bypass =
            CheckpointSession::new(config.clone(), DeterministicRaceVerifier::new(2)).unwrap();
        let jump_final = make_checkpoint(&identity, 0, 60, vec![200, 180]);
        assert_eq!(
            bypass.submit_final(&jump_final, 1_200),
            Err(TournamentError::TickGapExceeded)
        );
        assert_eq!(bypass.phase(), &TournamentPhase::Failed(TournamentError::TickGapExceeded));
        assert_eq!(bypass.result(), None);

        // Wrong generation, wrong identity, invalid seat, and non-monotonic tick fail closed.
        let mut guarded =
            CheckpointSession::new(config.clone(), DeterministicRaceVerifier::new(2)).unwrap();
        let mut wrong_gen = make_checkpoint(&identity, 0, 10, vec![50, 40]);
        wrong_gen.generation = 2;
        assert_eq!(
            guarded.submit_checkpoint(&wrong_gen, 1_100),
            Err(TournamentError::WrongGeneration)
        );
        let mut wrong_match = make_checkpoint(&identity, 0, 10, vec![50, 40]);
        wrong_match.match_id = "other-match".into();
        assert_eq!(
            guarded.submit_checkpoint(&wrong_match, 1_100),
            Err(TournamentError::InvalidIdentity)
        );
        let bad_seat = make_checkpoint(&identity, 2, 10, vec![50, 40]);
        assert_eq!(
            guarded.submit_checkpoint(&bad_seat, 1_100),
            Err(TournamentError::InvalidSeat)
        );
        let tick_zero = make_checkpoint(&identity, 0, 0, vec![0, 0]);
        assert_eq!(
            guarded.submit_checkpoint(&tick_zero, 1_100),
            Err(TournamentError::NonMonotonicTick)
        );
        assert_eq!(guarded.last_verified_tick(), 0);
        assert_eq!(guarded.result(), None);

        // Missing validation fails closed permanently.
        let mut missing =
            CheckpointSession::new(config.clone(), DeterministicRaceVerifier::new(2)).unwrap();
        let empty_cp = CheckpointSubmission {
            tournament_id: identity.tournament_id.clone(),
            match_id: identity.match_id.clone(),
            generation: 1,
            seat: 0,
            tick: 10,
            payload: RaceCheckpoint {
                positions: vec![],
                digest: 0,
            },
        };
        assert_eq!(
            missing.submit_checkpoint(&empty_cp, 1_100),
            Err(TournamentError::MissingValidation)
        );
        assert_eq!(missing.result(), None);

        // Speed hack / tampered checkpoint fails closed permanently.
        let mut tampered =
            CheckpointSession::new(config, DeterministicRaceVerifier::new(2)).unwrap();
        let speed_hack = make_checkpoint(&identity, 0, 10, vec![500, 50]);
        assert_eq!(
            tampered.submit_checkpoint(&speed_hack, 1_100),
            Err(TournamentError::ValidationFailed)
        );
        let later_valid = make_checkpoint(&identity, 0, 15, vec![50, 50]);
        assert_eq!(
            tampered.submit_final(&later_valid, 1_200),
            Err(TournamentError::AlreadyFailed)
        );
        assert_eq!(tampered.result(), None);
    }

    #[test]
    fn checkpoints_fail_closed_on_server_loss_and_deadline() {
        let config = sample_config(TournamentMode::Checkpoints);
        let identity = config.identity.clone();
        let mut engine = connected_tournament_engine(TournamentMode::Checkpoints);

        // Server loss via policy sync fails closed.
        let mut lost =
            CheckpointSession::new(config.clone(), DeterministicRaceVerifier::new(2)).unwrap();
        let cp1 = make_checkpoint(&identity, 0, 10, vec![50, 60]);
        assert_eq!(lost.submit_checkpoint(&cp1, 1_200), Ok(10));
        engine.apply(PolicyEvent::RouteFailed {
            id: "arena-eu-1".into(),
            generation: 1,
        });
        assert_eq!(
            lost.sync_policy(&engine),
            Err(TournamentError::ServerConnectionLost)
        );
        let fin = make_checkpoint(&identity, 0, 20, vec![100, 120]);
        assert_eq!(
            lost.submit_final(&fin, 1_300),
            Err(TournamentError::AlreadyFailed)
        );
        assert_eq!(lost.result(), None);

        // Deadline expiry fails closed.
        let mut expired =
            CheckpointSession::new(config, DeterministicRaceVerifier::new(2)).unwrap();
        assert_eq!(
            expired.check_deadline(3_501),
            Err(TournamentError::DeadlineExceeded)
        );
        assert_eq!(expired.next_deadline_ms(), None);
        assert_eq!(expired.result(), None);
    }

    #[test]
    fn full_simulation_executes_every_ordered_tick_and_ignores_client_state() {
        let config = sample_config(TournamentMode::FullSimulation);
        let identity = config.identity.clone();
        let engine = connected_tournament_engine(TournamentMode::FullSimulation);
        let mut session =
            FullSimulationSession::new(config, DeterministicRaceSolver::new(2, false)).unwrap();

        session.sync_policy(&engine).unwrap();
        assert_eq!(session.result(), None);

        for tick in 1..=5 {
            session
                .submit_input(
                    TickInput {
                        tournament_id: identity.tournament_id.clone(),
                        match_id: identity.match_id.clone(),
                        generation: 1,
                        seat: 0,
                        tick,
                        input: 4,
                    },
                    1_000 + tick * 20,
                )
                .unwrap();
            session
                .submit_input(
                    TickInput {
                        tournament_id: identity.tournament_id.clone(),
                        match_id: identity.match_id.clone(),
                        generation: 1,
                        seat: 1,
                        tick,
                        input: 7,
                    },
                    1_000 + tick * 20,
                )
                .unwrap();
        }

        // Client-claimed state is explicitly ignored and never mutates server state.
        let fake_client_state = RaceState {
            tick: 5,
            positions: vec![99_999, 0],
        };
        assert_eq!(
            session.ignore_client_state(&fake_client_state),
            ClientStateDisposition::Ignored
        );

        let state = session.advance_to(5, 1_200).unwrap().clone();
        assert_eq!(state.tick, 5);
        assert_eq!(state.positions, vec![20, 35]);
        assert_eq!(session.solver().executed_ticks, vec![1, 2, 3, 4, 5]);
        assert_eq!(session.result(), None);

        let result = session.finalize(5, 1_250).unwrap().clone();
        assert_eq!(
            result,
            RaceResult {
                winner: 1,
                final_tick: 5,
                positions: vec![20, 35],
            }
        );
        assert_eq!(session.result(), Some(&result));
        assert_eq!(session.next_deadline_ms(), None);
    }

    #[test]
    fn full_simulation_rejects_bypass_gaps_wrong_generation_solver_failure_and_loss() {
        let config = sample_config(TournamentMode::FullSimulation);
        let identity = config.identity.clone();

        // Mode mismatch fails closed.
        assert!(matches!(
            FullSimulationSession::new(
                sample_config(TournamentMode::Checkpoints),
                DeterministicRaceSolver::new(2, false),
            ),
            Err(TournamentError::WrongMode)
        ));
        assert!(matches!(
            CheckpointSession::new(
                sample_config(TournamentMode::FullSimulation),
                DeterministicRaceVerifier::new(2),
            ),
            Err(TournamentError::WrongMode)
        ));

        // Bypass simulation by finalizing at an unsimulated tick fails closed.
        let mut bypass = FullSimulationSession::new(
            config.clone(),
            DeterministicRaceSolver::new(2, false),
        )
        .unwrap();
        assert_eq!(
            bypass.finalize(5, 1_100),
            Err(TournamentError::MissingValidation)
        );
        assert_eq!(bypass.result(), None);

        // Gap exceeded on advance_to fails closed.
        let mut gap = FullSimulationSession::new(
            config.clone(),
            DeterministicRaceSolver::new(2, false),
        )
        .unwrap();
        assert_eq!(
            gap.advance_to(21, 1_100),
            Err(TournamentError::TickGapExceeded)
        );
        assert_eq!(gap.result(), None);

        // Wrong generation input rejected without advancing.
        let mut gen_check = FullSimulationSession::new(
            config.clone(),
            DeterministicRaceSolver::new(2, false),
        )
        .unwrap();
        assert_eq!(
            gen_check.submit_input(
                TickInput {
                    tournament_id: identity.tournament_id.clone(),
                    match_id: identity.match_id.clone(),
                    generation: 99,
                    seat: 0,
                    tick: 1,
                    input: 5,
                },
                1_100,
            ),
            Err(TournamentError::WrongGeneration)
        );

        // Illegal input causes solver failure and fails closed permanently.
        let mut bad_input = FullSimulationSession::new(
            config.clone(),
            DeterministicRaceSolver::new(2, false),
        )
        .unwrap();
        bad_input
            .submit_input(
                TickInput {
                    tournament_id: identity.tournament_id.clone(),
                    match_id: identity.match_id.clone(),
                    generation: 1,
                    seat: 0,
                    tick: 1,
                    input: 999,
                },
                1_100,
            )
            .unwrap();
        assert_eq!(
            bad_input.advance_to(1, 1_120),
            Err(TournamentError::SimulationFailed)
        );
        assert_eq!(bad_input.finalize(1, 1_130), Err(TournamentError::AlreadyFailed));
        assert_eq!(bad_input.result(), None);

        // Missing required seat input fails closed.
        let mut missing_seat = FullSimulationSession::new(
            config.clone(),
            DeterministicRaceSolver::new(2, true),
        )
        .unwrap();
        assert_eq!(
            missing_seat.advance_to(1, 1_100),
            Err(TournamentError::MissingValidation)
        );
        assert_eq!(missing_seat.result(), None);

        // Server loss fails closed permanently.
        let mut lost =
            FullSimulationSession::new(config, DeterministicRaceSolver::new(2, false)).unwrap();
        lost.advance_to(1, 1_100).unwrap();
        assert_eq!(lost.on_server_lost(), TournamentError::ServerConnectionLost);
        assert_eq!(lost.finalize(1, 1_120), Err(TournamentError::AlreadyFailed));
        assert_eq!(lost.result(), None);
    }
}
