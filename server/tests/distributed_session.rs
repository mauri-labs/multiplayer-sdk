// Session-level use of election, routing, migration, control and one-hop relay.
use multiplayer_server::authority::Owner;
use multiplayer_server::distributed::{control, election, relay, route};
use multiplayer_server::migration::{Coordinator, Initial, Reject};

#[derive(Default)]
struct Store {
    bytes: Option<Vec<u8>>,
}
impl Store {
    fn cas(&mut self, expected: Option<&[u8]>, next: &[u8]) -> Result<(), Reject> {
        if self.bytes.as_deref() != expected {
            return Err(Reject::Stale);
        }
        self.bytes = Some(next.to_vec());
        Ok(())
    }
}
fn cas<'a>(s: &'a mut Store) -> impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject> + 'a {
    move |e, n| s.cas(e, n)
}

fn cand(seat: u32, join: u32, uplink: u64, domain: u64) -> election::Candidate {
    election::Candidate {
        seat,
        opt_in: true,
        foreground: true,
        hardware_ok: true,
        data_ok: true,
        battery_pct: 80,
        thermal: 1,
        tick_us: 8_000,
        uplink_bps: uplink,
        version: 1,
        failure_domain: domain,
        join_seq: join,
    }
}
fn epath(to: u32, rtt: u32) -> election::Path {
    election::Path {
        to,
        rtt_ms: rtt,
        jitter_ms: rtt / 10,
        loss_permille: 2,
        relay_cost: 0,
    }
}
fn election_input() -> election::Input {
    election::Input {
        policy: election::Policy {
            player_host: true,
            dedicated: true,
            distributable: true,
            hidden: false,
            ranked: false,
            version: 1,
        },
        limits: election::Limits {
            max_tick_us: 12_000,
            min_battery_pct: 20,
            max_thermal: 2,
            max_worst_rtt_ms: 250,
            max_jitter_ms: 40,
            max_loss_permille: 50,
            min_uplink_bps_per_peer: 256_000,
        },
        hysteresis: election::Hysteresis {
            gain_rtt_ms: 10,
            cooldown_ms: 1_000,
        },
        seats: vec![1, 2, 3],
        candidates: vec![
            cand(1, 1, 1_000_000, 10),
            cand(2, 2, 1_000_000, 20),
            cand(3, 3, 100_000, 30),
        ],
        measurements: vec![
            election::Measurement {
                candidate: 1,
                paths: vec![epath(2, 80), epath(3, 90)],
            },
            election::Measurement {
                candidate: 2,
                paths: vec![epath(1, 40), epath(3, 45)],
            },
            election::Measurement {
                candidate: 3,
                paths: vec![epath(1, 30), epath(2, 35)],
            },
        ],
        current: None,
        now_ms: 5_000,
        last_elective_ms: 0,
    }
}
fn rpath(id: u32, kind: route::Kind, rtt: u32, hops: u8) -> route::Path {
    route::Path {
        id,
        kind,
        rtt_ms: rtt,
        cost: 1,
        hops,
        available: true,
    }
}
fn route_input(paths: Vec<route::Path>, relay_only: bool) -> route::Input {
    route::Input {
        relay_only,
        excluded: Vec::new(),
        paths,
        current: None,
        now_ms: 5_000,
        last_switch_ms: 0,
        hysteresis: route::Hysteresis {
            gain_rtt_ms: 10,
            cooldown_ms: 1_000,
        },
    }
}
fn limits(generation: u64) -> relay::Limits {
    relay::Limits {
        audience: 3,
        audience_revision: 1,
        generation,
        max_frame_bytes: 16,
        max_queue_bytes: 32,
        max_age: 20,
        window: 10,
        max_per_window: 4,
    }
}
fn packet(generation: u64, tick: u64, class: relay::Class) -> relay::Packet {
    relay::Packet {
        origin_verified: true,
        class,
        hops: 0,
        audience: 3,
        audience_revision: 1,
        generation,
        baseline: tick,
        tick,
        issued: 20,
        expiry: 40,
        bytes: 8,
        snapshot: true,
        replaceable: true,
    }
}
fn boot(store: &mut Store, worker: u64) -> Coordinator {
    Coordinator::create(
        17,
        worker,
        &[1, 2, 3],
        Initial {
            release: b"rel-a".to_vec(),
            schema: b"sch-a".to_vec(),
            checkpoint: b"tick0".to_vec(),
            clock: 10,
        },
        &mut cas(store),
    )
    .unwrap()
}

#[test]
fn elects_host_and_private_route_then_hands_off_backup() {
    let decision = election::elect(&election_input()).unwrap();
    assert_eq!(
        (decision.placement, decision.host, decision.backup),
        (election::Placement::Player, Some(2), Some(1))
    );
    let mut hidden = election_input();
    hidden.policy.hidden = true;
    assert_eq!(
        election::elect(&hidden).unwrap().placement,
        election::Placement::Dedicated
    );

    let mut private = route_input(
        vec![
            rpath(1, route::Kind::Direct, 12, 0),
            rpath(2, route::Kind::Turn, 38, 1),
        ],
        true,
    );
    assert_eq!(route::select(&private).unwrap().id, 2);
    private.paths[1].available = false;
    assert_eq!(route::select(&private), Err(route::Error::Privacy));

    let (host, backup) = (
        decision.host.unwrap() as u64,
        decision.backup.unwrap() as u64,
    );
    let mut store = Store::default();
    let mut coord = boot(&mut store, host);
    let source = coord.owner();
    let g1 = coord.grant(1, 0, 50, &mut cas(&mut store)).unwrap();
    coord
        .accept(g1, 1, b"a1".to_vec(), 1, &mut cas(&mut store))
        .unwrap();
    let mut standby = coord.standby();
    for command in coord.suffix() {
        standby
            .apply(command, 10, |state, command| {
                let mut next = state.to_vec();
                next.extend_from_slice(&command.payload);
                Ok(next)
            })
            .unwrap();
    }
    coord
        .publish(
            source,
            1,
            1,
            standby.state().to_vec(),
            11,
            &mut cas(&mut store),
        )
        .unwrap();
    let offer = coord
        .prepare(source, backup, 2, 8, &mut cas(&mut store))
        .unwrap();
    let next = coord
        .commit(offer, backup, coord.tick(), 3, 1, &mut cas(&mut store))
        .unwrap();
    assert_eq!(next.worker, backup);
    assert!(!coord.accepts(source));
    assert_eq!(
        coord.publish(source, 2, 1, b"stale".to_vec(), 12, &mut cas(&mut store)),
        Err(Reject::Stale)
    );
    assert_eq!(
        coord.accept(g1, 2, b"late".to_vec(), 4, &mut cas(&mut store)),
        Err(Reject::Stale)
    );
    let fresh = coord.grant(1, 4, 50, &mut cas(&mut store)).unwrap();
    assert_eq!(fresh.generation, next.generation);
    coord
        .accept(fresh, 2, b"a2".to_vec(), 4, &mut cas(&mut store))
        .unwrap();
}

#[test]
fn ranked_and_relay_only_fail_closed() {
    let mut input = election_input();
    input.policy.ranked = true;
    assert_eq!(
        election::elect(&input).unwrap().placement,
        election::Placement::Dedicated
    );
    let mut req = route_input(
        vec![
            rpath(1, route::Kind::Direct, 10, 0),
            rpath(2, route::Kind::PlayerHop, 12, 1),
        ],
        true,
    );
    assert_eq!(route::select(&req), Err(route::Error::Privacy));
    req.paths.push(rpath(3, route::Kind::Server, 30, 0));
    assert_eq!(route::select(&req).unwrap().kind, route::Kind::Server);
}

#[test]
fn missing_final_control_event_replays_from_durable_cursor() {
    let mut publisher = control::Publisher::new(7, 1, 100, 20, 8).unwrap();
    let mut follower = control::Follower::new(7);
    publisher
        .publish(control::Kind::Admission, Some(0), 10)
        .unwrap();
    publisher.commit(1).unwrap();
    assert_eq!(
        follower.snapshot(publisher.snapshot(10).unwrap(), 10),
        Err(control::Reject::NotSubscribed)
    );
    follower.subscribe().unwrap();
    follower
        .snapshot(publisher.snapshot(10).unwrap(), 10)
        .unwrap();
    follower.commit(1).unwrap();
    let lost = publisher
        .publish(control::Kind::Route, Some(1), 11)
        .unwrap();
    publisher.commit(2).unwrap();
    follower.end();
    assert_eq!(follower.closed(), Some(control::Closed::MissingFinal));
    assert!(!follower.protected(12));
    let mut restored = control::Follower::restore(7, follower.cursor().unwrap());
    restored.subscribe().unwrap();
    let cursor = restored.cursor().unwrap();
    let head = publisher.snapshot(12).unwrap();
    let replay: Vec<_> = publisher
        .replay(cursor.scope, cursor.epoch, cursor.durable)
        .unwrap()
        .collect();
    assert_eq!(replay, vec![lost]);
    restored.apply_replay(lost).unwrap();
    assert!(!restored.protected(12));
    restored.complete_replay(head, 12).unwrap();
    restored.commit(2).unwrap();
    assert!(restored.protected(12));
}

#[test]
fn relay_failure_reroutes_without_changing_owner() {
    let mut store = Store::default();
    let mut coord = boot(&mut store, 2);
    let owner = coord.owner();
    let grant = limits(owner.generation);
    let mut hop = relay::Relay::new();
    hop.grant(grant).unwrap();
    hop.admit(packet(owner.generation, 1, relay::Class::Common), 20)
        .unwrap();
    relay::Relay::accept(&grant, &hop.pop(21).unwrap(), None, 21).unwrap();
    assert_eq!(
        hop.admit(packet(owner.generation, 2, relay::Class::Private), 21),
        Err(relay::Reject::Forbidden)
    );
    assert_eq!(
        hop.admit(packet(owner.generation, 2, relay::Class::Command), 21),
        Err(relay::Reject::Forbidden)
    );
    hop.stall();
    assert_eq!(
        hop.admit(packet(owner.generation, 2, relay::Class::Common), 22),
        Err(relay::Reject::Revoked)
    );
    let mut req = route_input(
        vec![
            rpath(1, route::Kind::PlayerHop, 20, 1),
            rpath(2, route::Kind::Server, 45, 0),
        ],
        false,
    );
    req.current = Some(1);
    req.paths[0].available = false;
    let replaced = route::select(&req).unwrap();
    assert_eq!((replaced.id, replaced.reason), (2, route::Reason::Replaced));
    assert_eq!(coord.owner(), owner);
    assert_eq!(
        coord.publish(
            Owner {
                worker: 99,
                ..owner
            },
            1,
            0,
            b"x".to_vec(),
            11,
            &mut cas(&mut store)
        ),
        Err(Reject::Stale)
    );
}
