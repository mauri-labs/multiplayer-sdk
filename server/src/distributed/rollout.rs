//! Standalone rollout policy. Opt-in is per route and per cohort. Peer paths
//! are never default. Kill, limits, safety or budget stop new assignments.
//! Existing sessions drain, migrate if compatible, or abort if unsafe.
//! Dedicated control survives rollback. Diagnostics are redacted reason codes.

pub const MAX_GATES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Dedicated,
    Player,
    Relay,
    Turn,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cohort {
    Control,
    Trial,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Compatible,
    Unsafe,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Admit,
    Dedicated,
    Drain,
    Migrate,
    Abort,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Control,
    OptIn,
    Disabled,
    Kill,
    Limit,
    Safety,
    Budget,
    Ranked,
    Consent,
    Peer,
    Drain,
    Migrate,
    Abort,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gate {
    pub cohort: Cohort,
    pub route: Route,
    pub opt_in: bool,
    pub kill: bool,
    pub max_sessions: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub gates: Vec<Gate>,
    pub safety_ok: bool,
    pub budget_ok: bool,
}
impl Policy {
    pub fn dedicated_control() -> Self {
        Self {
            gates: Vec::new(),
            safety_ok: true,
            budget_ok: true,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admit {
    pub cohort: Cohort,
    pub route: Route,
    pub ranked: bool,
    pub live: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub cohort: Cohort,
    pub route: Route,
    pub health: Health,
    pub migrate: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub route: Route,
    pub reason: Reason,
}

pub fn admit(policy: &Policy, req: &Admit) -> Result<Decision, Reason> {
    check(policy)?;
    if req.route == Route::Dedicated || req.cohort == Cohort::Control {
        return Ok(control());
    }
    if req.ranked {
        return Ok(fallback(Reason::Ranked));
    }
    if !policy.safety_ok {
        return Ok(fallback(Reason::Safety));
    }
    if !policy.budget_ok {
        return Ok(fallback(Reason::Budget));
    }
    let Some(gate) = find(policy, req.cohort, req.route) else {
        return Ok(fallback(if req.route == Route::Player {
            Reason::Peer
        } else {
            Reason::Disabled
        }));
    };
    if gate.kill {
        return Ok(fallback(Reason::Kill));
    }
    if !gate.opt_in {
        return Ok(fallback(if req.route == Route::Player {
            Reason::Peer
        } else {
            Reason::Consent
        }));
    }
    if gate.max_sessions == 0 || req.live >= gate.max_sessions {
        return Ok(fallback(Reason::Limit));
    }
    Ok(Decision {
        action: Action::Admit,
        route: req.route,
        reason: Reason::OptIn,
    })
}

pub fn rollback(policy: &Policy, session: &Session) -> Result<Decision, Reason> {
    check(policy)?;
    if session.route == Route::Dedicated {
        return Ok(control());
    }
    if session.health == Health::Unsafe {
        return Ok(Decision {
            action: Action::Abort,
            route: session.route,
            reason: Reason::Abort,
        });
    }
    if open(policy, session.cohort, session.route) {
        return Ok(Decision {
            action: Action::Admit,
            route: session.route,
            reason: Reason::OptIn,
        });
    }
    if session.migrate && session.health == Health::Compatible {
        return Ok(Decision {
            action: Action::Migrate,
            route: Route::Dedicated,
            reason: Reason::Migrate,
        });
    }
    Ok(Decision {
        action: Action::Drain,
        route: session.route,
        reason: Reason::Drain,
    })
}

/// Redacted diagnostic: action, route class and reason code only.
pub fn diagnostic(decision: Decision) -> Decision {
    decision
}

fn control() -> Decision {
    Decision {
        action: Action::Admit,
        route: Route::Dedicated,
        reason: Reason::Control,
    }
}
fn fallback(reason: Reason) -> Decision {
    Decision {
        action: Action::Dedicated,
        route: Route::Dedicated,
        reason,
    }
}
fn check(policy: &Policy) -> Result<(), Reason> {
    if policy.gates.len() > MAX_GATES {
        return Err(Reason::Invalid);
    }
    for (i, gate) in policy.gates.iter().enumerate() {
        if policy.gates[..i]
            .iter()
            .any(|p| p.cohort == gate.cohort && p.route == gate.route)
        {
            return Err(Reason::Invalid);
        }
    }
    Ok(())
}
fn find(policy: &Policy, cohort: Cohort, route: Route) -> Option<&Gate> {
    policy
        .gates
        .iter()
        .find(|g| g.cohort == cohort && g.route == route)
}
fn open(policy: &Policy, cohort: Cohort, route: Route) -> bool {
    policy.safety_ok
        && policy.budget_ok
        && matches!(find(policy, cohort, route), Some(g) if g.opt_in && !g.kill)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn gate(route: Route, opt_in: bool, kill: bool, max: u32) -> Gate {
        Gate {
            cohort: Cohort::Trial,
            route,
            opt_in,
            kill,
            max_sessions: max,
        }
    }
    fn trial(route: Route, ranked: bool, live: u32) -> Admit {
        Admit {
            cohort: Cohort::Trial,
            route,
            ranked,
            live,
        }
    }
    fn sess(route: Route, health: Health, migrate: bool) -> Session {
        Session {
            cohort: Cohort::Trial,
            route,
            health,
            migrate,
        }
    }
    fn relay() -> Policy {
        Policy {
            gates: vec![gate(Route::Relay, true, false, 2)],
            safety_ok: true,
            budget_ok: true,
        }
    }

    #[test]
    fn default_keeps_dedicated_control_and_no_peer_path() {
        let p = Policy::dedicated_control();
        assert_eq!(
            admit(&p, &trial(Route::Dedicated, false, 0)).unwrap().route,
            Route::Dedicated
        );
        let peer = admit(&p, &trial(Route::Player, false, 0)).unwrap();
        assert_eq!(
            (peer.action, peer.reason),
            (Action::Dedicated, Reason::Peer)
        );
        let ctl = Admit {
            cohort: Cohort::Control,
            route: Route::Player,
            ranked: true,
            live: 9,
        };
        assert_eq!(
            (
                admit(&p, &ctl).unwrap().route,
                admit(&p, &ctl).unwrap().reason
            ),
            (Route::Dedicated, Reason::Control)
        );
    }

    #[test]
    fn opt_in_is_per_route_and_per_cohort() {
        let mut p = relay();
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)).unwrap().reason,
            Reason::OptIn
        );
        assert_eq!(
            admit(&p, &trial(Route::Turn, false, 0)).unwrap().reason,
            Reason::Disabled
        );
        assert_eq!(
            admit(&p, &trial(Route::Relay, true, 0)).unwrap().reason,
            Reason::Ranked
        );
        p.gates[0].opt_in = false;
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)).unwrap().reason,
            Reason::Consent
        );
        p.gates = vec![gate(Route::Player, true, false, 2)];
        assert_eq!(
            admit(&p, &trial(Route::Player, false, 0)).unwrap().reason,
            Reason::OptIn
        );
        let other = Policy {
            gates: vec![Gate {
                cohort: Cohort::Control,
                route: Route::Relay,
                opt_in: true,
                kill: false,
                max_sessions: 2,
            }],
            safety_ok: true,
            budget_ok: true,
        };
        assert_eq!(
            admit(&other, &trial(Route::Relay, false, 0))
                .unwrap()
                .reason,
            Reason::Disabled
        );
    }

    #[test]
    fn kill_limit_safety_and_budget_block_new_assignments() {
        let mut p = relay();
        p.gates[0].kill = true;
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)).unwrap().reason,
            Reason::Kill
        );
        p.gates[0].kill = false;
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 2)).unwrap().reason,
            Reason::Limit
        );
        p.safety_ok = false;
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)).unwrap().reason,
            Reason::Safety
        );
        p.safety_ok = true;
        p.budget_ok = false;
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)).unwrap().reason,
            Reason::Budget
        );
        assert_eq!(
            admit(&p, &trial(Route::Dedicated, true, 0)).unwrap().reason,
            Reason::Control
        );
    }

    #[test]
    fn rollback_drains_migrates_or_aborts() {
        let mut p = relay();
        p.gates[0].kill = true;
        let drain = rollback(&p, &sess(Route::Relay, Health::Healthy, false)).unwrap();
        assert_eq!((drain.action, drain.reason), (Action::Drain, Reason::Drain));
        let migrate = rollback(&p, &sess(Route::Relay, Health::Compatible, true)).unwrap();
        assert_eq!(
            (migrate.action, migrate.route),
            (Action::Migrate, Route::Dedicated)
        );
        assert_eq!(
            rollback(&p, &sess(Route::Relay, Health::Unsafe, true))
                .unwrap()
                .action,
            Action::Abort
        );
        assert_eq!(
            rollback(&p, &sess(Route::Dedicated, Health::Healthy, false))
                .unwrap()
                .reason,
            Reason::Control
        );
        let text = format!("{:?}", diagnostic(drain));
        assert!(
            text.contains("Drain")
                && !text.contains("seat")
                && !text.contains("ticket")
                && !text.contains("sdp")
        );
        p.gates.push(gate(Route::Relay, true, false, 1));
        assert_eq!(
            admit(&p, &trial(Route::Relay, false, 0)),
            Err(Reason::Invalid)
        );
    }
}
