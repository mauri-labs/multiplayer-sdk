# Distributed network acceptance plan

See [local prediction](prediction.md#verification) for the 20 delivery profiles,
2–64 seat timeline stress test and device measurement boundaries.

Use this plan with the [implementation stages](distributed-network.md), [simulation and delivery](simulation.md) and [wire contract](wire.md). The [authority process test](../server/tests/authority_process.rs) covers same-coordinator group transfer.

This is the acceptance plan and local execution record. The private racing pilot covers migration for duels and groups of 3–8 seats. Other products require separate approval. Keep first-party Protobuf v1 over
WebTransport with WebSocket fallback as specified in [wire.md](wire.md).
For private unranked racing only, unanimous consent permits the same Protobuf
version on WebRTC DataChannels. Verify direct traffic on the wire before and
after owner loss. WebSocket should carry control signals and journal batches
only during each stable direct interval. Require matching digests after
handoff, explicit withdrawal and a cold return of the previous owner.

## Status

The [integration guide](distributed-network.md#integration-guide) maps stages
0–7 to public APIs and remaining consumer work. There is no pilot approval,
production deployment or measured capacity for a million connections.

## Local lab

Use Node 22+, Git, Rust with the `wasm32-wasip2` target and the tooling used
by [build-local](../sdk/browser/build-local.mjs). The optional browser run
needs Chrome, OpenSSL and `playwright-core` (installed locally or set
`PLAYWRIGHT_CORE` to its module directory). Run in the SDK checkout with
Cargo's default target directories. No accounts, external signaling servers or
persistent database are used. The browser lab creates a temporary certificate,
pins it for loopback, and deletes the temporary directory on exit.

```sh
cargo test --locked --all-targets --manifest-path host/Cargo.toml
cargo test --locked --all-targets --manifest-path examples/host-fixture/Cargo.toml
bun test --isolate sdk/browser/*.test.js sdk/browser/*.test.mjs tools/*.test.mjs
bun tools/distributed-load.mjs
bun tools/distributed-lab.mjs
bun tools/distributed-lab.mjs --browser --load 60 > distributed-report.json
bun tools/distributed-mcp.mjs distributed-report.json
```

The last command serves the read-only `distributed_status` MCP tool over
stdio. Pass the local report path at startup. No tool arguments select files
or execute code. Stop via EOF. Keep reports outside source control.
`--load N` accepts 1–3600 simulated seconds per seat count. The native trace
and resident comparison always run. Lab stdout contains one JSON report on
success. A nonzero exit means a failed run, never a successful zero sample.

### Local evidence, December 2026

Development tree on Apple M3 Pro, arm64, Node 22.18, rustc 1.101, Chrome
159.0.8154.113. Release Wasm and debug Rust examples. Three invocations of
`--browser --load 600` after a 60-second smoke. Each invocation simulated
36,000 steps per room, one input per seat per step and a projection every
third step. Replay is accelerated in one Node process. The timings include
input generation, game work and per-seat codec processing. They exclude the
separately timed checkpoint swap, browser rendering and network delay.

| Seats | Inputs per run | Step p99 across runs, µs | Steps over 16.67 ms across runs |
| ---: | ---: | ---: | ---: |
| 2 | 72,000 | 38–180 | 0 |
| 4 | 144,000 | 62–287 | 0 |
| 8 | 288,000 | 218–342 | 0 |
| 16 | 576,000 | 344–395 | 1 |
| 32 | 1,152,000 | 572–630 | 0 |

Across these three runs 6,696,000 inputs reached the expected seat cursor.
An earlier 60-second smoke also saw a late step with 32 seats. Treat this as
a reproducible workload and an initial observation. Run paced, warmed trials
with isolated generators before making a latency or capacity decision.

- The [lab](../tools/distributed-lab.mjs) compares native and browser-compatible
  Wasm outputs for five moves and 360 ticks, replacing the host at 2 and 153.
  Compare the full trace with an uninterrupted reference as well as an
  independently restored native copy. Corrupt, stale and wrong-release cases
  fail closed. Checkpoints measured 409 and 431 bytes.
- [Chrome](../tools/distributed-browser.mjs) used two isolated player contexts,
  real worker instances and a local RTC data channel until move two. The test
  bridge carried signaling and the snapshot, closed the original context and
  supplied the last three commands to the successor. Election, durable CAS
  and network partition handling have separate Rust tests.
- [Transport conformance](../tools/distributed-transport.mjs) sent the same
  synthetic v1 authentication and input bytes to the Rust match channel on
  WT, WS and automatic WS fallback after a bad WT certificate pin. This
  checks negotiation and delivery with scripted responses. It does not run
  the game service, user database or real ticket issuer.
- The [TCP example](../server/examples/resident_lab.rs) used two loopback
  workers on separate threads for 120 ticks. For 100, 300 and 1,000 synthetic
  actors, framed bytes in both directions were 125,040 / 6,384,
  365,040 / 9,384 and 1,205,040 / 19,884 respectively (full / resident).
  Both paths produced equal final states. The model exchanges one boundary
  value per worker per tick and includes initial images and two checkpoints.
  The connected-chain test checks grouping separately. These results cannot
  predict dense collision costs, server egress or savings on a real map.
- Ten idle minutes are simulated with a virtual clock. A live ten-minute
  outage drill, real TURN, mobile suspension, cross-region routes, operator
  costs, cohort rollback and independent device trials remain external.

### Private browser integration

Use two independent browser contexts with the same Wasm digest. The game
acceptance suite exercises the following with a real loopback Arena router.

| Scenario | Expected result |
| --- | --- |
| One direct opt-in | Zero peer connections, local projections, both clients advance |
| Both opt in | Direct steps and inputs on reliable channel. WebSocket sends checkpoint cursors every 30 ticks, no per-tick state. Each seat computes one projection |
| Loss of owner and coordinator | After opt-in, survivor drains its queue, retires the lost seat and advances locally with no new sends |
| Fresh private connection to survivor | Restart the local signaling service, require fresh opt-ins, reject wrong and reused codes. Replay past previous returns without enabling input. Compare both vehicles after the returning client drives. |
| Silent data loss | One-shot expiry triggers relay recovery or isolated continuation. No status queries |
| Voluntary transfer | Generation increments, equal position and speed at common ticks |
| Withdrawal or forced RTC closure | Both sides compute locally, no new host generation |
| Drop only replaceable sends | Missing jobs recompute on deadline and the consumer reverts to relay |
| Close current owner after handoff | The original owner returns under a third generation and retires the lost vehicle |
| Keep owner socket open without sending steps | Arena socket test verifies automatic lease expiry and next committed tick |

Run `bun test --isolate sdk/browser/duel*.test.js sdk/browser/subhost.test.js`
for deterministic protocol and scheduling tests. Loopback evidence does not
establish external ICE success, capacity or latency gains.

## Reproducible fixtures

Use fixed public values. Record seed, tick, generation, recipient filter, and host mode with every run. Keep tickets, signing keys, and account fields out of fixtures.

| Fixture | Status | Public example |
| --- | --- | --- |
| Body snapshot | built | [body-frame.json](../sdk/browser/body-frame.json) with generation 1, body 42, position `[1,2,3]` |
| Protobuf boundaries | built | [state.hex](../sdk/wire/state.hex) |
| Paired group | built | visits `[7, 300]`, `started: 400`, `x: 23` in the process test |
| Dedicated room | native fixture and scripted loopback transport | public match `lab`, seed 42 |
| Player-hosted room | local Chrome, standby policy separately | A hosts B, then repeat with C as a potential standby |
| One-hop relay | in-memory data and policy | B forwards a shared view from A to C while C retains an independent control path |
| Regional path | synthetic route costs | A in `east`, B in `west`, relay `relay-1` |

Observers receive public projections only.

## Baseline commands

From the SDK root, extend the [simulation checks](simulation.md#checks) to both browser test extensions and the wire codec.

```sh
bun test --isolate sdk/browser/*.test.js sdk/browser/*.test.mjs
cargo test --locked --all-features --all-targets --manifest-path server/Cargo.toml
cargo test --locked --all-features --all-targets --manifest-path sdk/wire/Cargo.toml
cargo test --locked --all-features --all-targets --manifest-path clients/rust/Cargo.toml
swiftc -typecheck native/Motion.swift native/Session.swift
```

The server suite runs the authority process test under `--all-targets`. The scenarios below include outstanding deployment checks. Only the local evidence above and executable test assertions have been verified here.

Check first-party Protobuf negotiation separately. WebSocket selects `arena.protobuf.v1`. WebTransport negotiates a byte on the stream as described in [wire.md](wire.md#direct-webtransport-for-ordered-matches). A failed WT handshake before authentication selects WS with that same encoding. Reject JSON downgrade.

## Dedicated hosting

Dedicated workers and coordinator primitives exist. Service orchestration across machines remains to be tested.

Accept a dedicated run when the operator host authenticates workers, binds owner identity to the transport, and clients complete the v1 admission sequence on WT or WS. Worker loss recovers from the committed coordinator record with a fresh generation. Clients keep WT first and WS fallback.

## Player hosting

Run the turn fixture for five moves with a checkpoint after move two. Run the real-time fixture for 360 ticks at 60 Hz, checkpoint at tick 153, publish every third tick. Replay identical ordered input, timers and RNG through both adapters. Compare all subsequent views, final state and outcome with an uninterrupted reference. Drop one discrete command and require detection or replay. Repeat with a delayed replaceable position.

Verify operator admission of every seat, foreground and background transitions, explicit consent withdrawal, worker suspension and process death. Deny peer placement for private data, ranked play and incompatible rules. Require zero reward writes even if all peers report a win.

## Election

Coordinator `recover` replaces a worker. Test the election separately. Start A first, give B a slower CPU within budget but better worst-seat RTT and C an insufficient uplink. Then tie the scores, remove consent and remove all eligible candidates. Verify deterministic ranking and the declared fallback. Repeat with A as host and disconnect it while B and C remain.

Accept when exactly one remaining eligible seat becomes host, generation increments, publications from A are rejected as stale, pending inputs replay from the last committed cursor, and two simultaneous hosts fail closed. Election follows membership events. Idle seats wait on those events.

Proposed loopback target with three eligible seats is 2 s from failure detection to committed replacement. Also report time from the last good frame, including detection.

## Migration

[Process recovery](../server/tests/migration_process.rs) checks restored ownership and stale writes. [Game recovery](../host/tests/handoff.rs) replays through a real Rust game checkpoint. Test independent stores and machines separately.

The process test already requires a current destination install before commit, `Behind` on a stale tick, rejection of source publications after commit, restore from the serialized coordinator after the destination dies before publication, and replay of pending movement while visits `[7, 300]` stay together.

A later dedicated or player-host move must keep those fencing rules, apply cooldown to elective reversals and expire an abandoned offer. Kill the source and destination separately before install, after install, after commit and before announcement. Restart the coordinator from its durable record. Reconnect the old writer with the same numeric ID. Inject simultaneous promotions and storage unavailability. A partition without proven authority must stop writes.

With `processedAck=84` and `ack=60`, restore at 60 and replay 61–84 exactly once, then test a surviving owner at 84. Reject corrupt, truncated, oversized and wrong-release copies. Exercise missing input after page reload. Report rollback in ticks and commands. Require zero lost durable inputs and one terminal effect. A proposed planned-cutover target is a gap under 250 ms at 20 Hz on loopback. Measure crashes separately.

## One-hop relay

Send only shared authorized data through B. Inject a duplicate, altered payload, wrong audience, stale revision, second hop and slow receiver. Reject invalid data and bound the queue. Remove B and switch C to the trusted path with a fresh baseline. No change to writer generation, no repeated action and no transmission of seat credentials, private views or recovery images through B. Test direct connectivity, forced TURN, blocked UDP, relay exhaustion and opt-out.

## Group ownership

Local resident groups and transfer primitives exist. Compare per-step full copies with resident state over an actual network. Cross a boundary repeatedly with a pair, occupied vehicle and held item. Merge before contact, split after separation and race two claims for the same object. Require one decision, no loss, no duplication and no transfer oscillation inside the cooldown.

Keep linked actors, stable IDs, and an active pair window in one checkpoint. A pair may move as a unit. After commit, publications carry the new group generation. Authorize writes from the authenticated transport identity.

## Regional paths

In-process region labels and filtered counts exist. Place A in `east` and B in `west`. Try a relay that wins, a relay that loses and two routes within the hysteresis margin. Compare the same owner first. Move the owner in a separate experiment.

Accept when each seat keeps one ordered session, interest and block filters still apply after a path change, a region label leaves visibility unchanged, and the chosen path is recorded with the run. Region membership arrives as events.

## Fault, privacy, zero polling, and load

Apply the [no polling rule](../AGENTS.md#no-polling) at every stage. Test transitions with the following injections on an isolated deployment.

| Injection | Required observation |
| --- | --- |
| Drop the final assignment or revocation without a successor. Kill the publisher after commit and restart it with a new epoch. | Durable redelivery or expiry blocks stale access. Restore from cursor or one snapshot after subscribing. No state reads to discover a change. |
| Leave a turn idle for 10 minutes with healthy links and no deadlines. Repeat during an event stream outage. | Zero discovery reads across clients, services, queues and stores. Transport heartbeats do no lookups. Stop protected output while authorization is uncertain. |
| Reuse an admission, switch seats, block a member, revoke a spectator or expire a grant during handoff. | Denied recipients get no new frames. Admitted spectators see only their public projection. No prior audience baseline survives a scope change. |
| Require relay-only privacy, then disable TURN. | No direct candidate disclosure or silent downgrade. Use an allowed server route or stop. Logs contain no network addresses, tickets or raw signaling. |
| Fill queues, delay storage and disconnect during final commit. | Memory stays bounded. Only replaceable frames coalesce. Reject excess work explicitly. A durable result survives restart and is applied once. |
| Start the same shared save twice, revoke a member during save, then restart with a different member. | One authorized writer and one committed version. No stale overwrite. No running simulation after the last successful close. |

## Load campaign

1. Use 2, 4, 8, 16 and 32 seats. Compare dedicated WT and WS, one player host, forced TURN and one-hop shared delivery separately. Add a deterministic mesh control at 2 and 4 seats only. Hold input trace, release, tick rate, view rate, visibility and render mode constant.
2. Start on loopback. Repeat on distinct physical devices, across household and mobile networks, then across regions. Include Chrome, Firefox, Safari and actual mobile devices. Record version and power mode. Compare foreground with suspend, resume and network changes.
3. Use proposed RTT profiles of 10, 50, 120 and 220 ms, then vary jitter (0/10/30 ms), loss (0/1/5%), reordering, burst loss and uplink caps independently. Report applied direction and measured RTT. Repeat the worst valid combinations. Test variable seat departure and reconnect storms separately.
4. Run smoke checks for 60 s. For comparisons warm up for 30 s and collect at least three 10-minute runs per selected profile. Soak shortlisted configurations for an hour. Separate the generator from the owner, monitor generator saturation and reject runs missing the input rate or actual movement target.
5. Scale independent rooms by doubling until the first budget fails. Test dense and separated groups at 100, 300 and 1,000 synthetic participants separately. Exercise steady state, arrival bursts, node loss and rebalancing. A million-seat scenario requires measured independent shards, spare failover capacity and a separate admission, broker, storage and relay saturation test. Report any extrapolation as a model.

## Metrics

Keep a machine-readable run manifest with Git revisions, build flags, hardware, seed, trace checksum, network profile, topology, limits, actual offered load, sample counts, failures and reasons for skipped cases. Use monotonic durations. For cross-device timing record clock uncertainty or measure round trips. Never subtract unsynchronized client clocks.

- Report per-seat and worst-seat p50/p95/p99 for RTT, input to application, input to durable commit, age of remote state at display, frame gaps, jitter, queue wait and tick cost. Separate detection, election, restore and time to first usable frame. Count late ticks, corrections, disconnects, rejected generations and lost inputs.
- Measure CPU time, peak memory, queue high-water marks, upload, drain and thermal behavior on devices. Separate server egress, relay traffic, peer traffic, worker request and response bytes, signaling, retries and checkpoint traffic. Compare cost per successful player-hour including fallback.
- Publish per-run distributions and failure rates by transport. Report the direct connection success fraction and fallback rate. Count failed launches in the denominator. Missing samples are unknown. Averages cannot establish a tail latency budget.

## Release decision

Go only when all of these hold:

1. Baseline commands pass on the revision under test.
2. Match clients still negotiate protocol 1 Protobuf on WT and WS as in [wire.md](wire.md).
3. Built authority transfer tests still reject stale state and keep the pair together.
4. Every case for the enabled stage and its dependencies passes. Record disabled branches explicitly.
5. No unauthorized delivery, duplicate commit, stale publication accepted or loss of a durably acknowledged command occurs.
6. Idle traces show zero polling probes.
7. Predeclared limits hold across repeated trials. Require a measurable improvement in the target metric without exceeding other budgets. As a starting experiment, target 20% less operator egress for a relay or 10 ms lower worst-seat p95 RTT for routing, while keeping p99 remote state age within 5% of the control. Review these example targets before running.
8. WebRTC stays outside the match path unless separately approved. Approval still leaves protocol 1 WT/WS in place.

Block rollout on a safety failure, exposed credentials, a protocol regression or missing rollback drill. A route-only trial must survive relay loss without election. A player-host trial with recovery enabled must also pass election, fencing and replay. Mark abort-only sessions explicitly and verify the agreed terminal outcome.

## Scope

Renderer checks, portal accounts, and production region maps stay with consumer repositories. Presence broker pulse timing belongs to the presence package.
