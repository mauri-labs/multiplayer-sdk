# Distributed multiplayer network

Experimental SDK implementation · December 2026 · [SDK overview](../README.md) · [Test plan](distributed-testing.md)

The first experiment is a private, unranked match with two seats. Run the same
rules on a dedicated host and on a player's device. Compare time to see another
player's action, server cost and recovery after a crash. Change one variable at
a time. A million players across rooms, a million in separate areas of one world
and a million in one crowd are three different workloads.

## Standalone peer host

Use [peerRoom](../sdk/browser/peer-room.js) for a dedicated unrated session on a player device without a coordinator. Supply unique internal seat grants and an optional shared invitation for the remaining seats, bind seat zero locally and carry Protobuf v1 over an authenticated channel such as a pinned TLS WebSocket. Validate the pinned release and schema before accepting the assigned seat. Use connectGrid with standalone and direct for 3–8 participants. The admission listener forwards seat-bound WebRTC signals. Each participant establishes a reliable and a latest channel to every other participant. Once all seats acknowledge their links the listener commits the roster, the clients drop their admission sockets and the elected owner starts at step one. On departure, surviving devices compare the recent command log and available digests, replay the missing suffix, park the vacant car and advance the generation. Frames from the old generation cannot drive the new one. Incompatible histories stop the race. The optional allowBranches policy permits independent unrated branches. If the complete mesh cannot open, the creator continues over the original sockets. That route depends on the creator. Two-seat sessions can delegate input ordering with a bounded lease. Results never carry authority and discovery records contain no grants.

## Unrated group delivery

Use the browser `./distributed` entry. The two-seat topology uses
`connectDuel` with player ordering. For 3–8 seats use [connectGrid](../sdk/browser/grid.js)
with an elected player clock or Arena fallback. Both paths require an unrated room and matching direct
route selections at every seat before SDP or ICE exchange. Configure
`validateIceConfig` for short-lived ICE credentials. Never ship the TURN
shared secret. An invalid relay-only policy must not open a direct route.

Each active pair establishes a reliable WebRTC edge (3 to 28 total) and an optional hint channel. After every reliable edge is ready, Arena names an activation step, owner
and generation. Guests send input changes directly to that owner. The owner
sequences 60 steps per second and sends one Protobuf v1 frame per step to
each guest. Arena receives the journal in 30-step batches plus applied
acknowledgements and digests. There is no server round trip per step.

Use `onHost({seat,generation,tick})` for each activation and `onRoute` for
delivery changes. A browser losing visibility can call `yieldHost()`.
On loss or yield, stop sequencing, report up to 90 recent steps and reconcile
the common prefix. Arena fills gaps over the server route. With at least
two eligible seats, it can rotate to the next connected owner and negotiate
a new mesh. The original seat numbers survive. Explicit `relay()` disables
direct exchange for the room. Returning clients catch up via Arena. Remember the original direct choice
alongside the private seat grant for this race. A consenting client sends
`peer` for cold replay and `resume-peer` with a retained solver cursor.
Arena reopens the mesh with the current owner once replay catches up.
An initial server choice or later withdrawal prevents this for the entire race.

Save the private third argument of `onSeat(index, count, grant)` instead of
the consumed invitation. On an actual loss, discard queued steps and pass
the retained solver's confirmed tick as `cursor`. Without that exact state
replay from zero. `createCheckpointStore` is a bounded optional snapshot
store for adapters with a canonical binary save format. The racing adapter
retains its live solver in memory. It still needs the input journal after a
cold restart.

After activation, peers report control loss over preconnected channels.
`onAutonomous()` marks detachment. Survivors compare membership, up to 90
steps of overlapping inputs and common digests. Keep the current owner if
present, otherwise elect the next occupied seat cyclically. Conflicting
reports stop the election. Default policy requires a strict majority and
at least two seats.

### Private group recovery

Only cooperating, unranked games may opt into `allowBranches: true` for
3–8 seats. Fully connected partitions may proceed independently, including
a single seat. On reconnection, prefer the larger roster, breaking ties
by lowest occupied seat. Discard the other history. This cannot provide
authoritative results or prevent cheating. The initial room and admission
still require Arena. A detached group never creates new seats.

Pass `recovery` to `connectGrid` with an absolute `until` in milliseconds,
`save(value)`, the previously `saved` string, `reset()` and `sources(topic)`.
Keep that private value with the grant for just this room and release.
An empty value revokes peer recovery. Bootstrap pair secrets over the
initial authorized RTC mesh. Discovery sends authenticated encrypted
envelopes with fresh handshake challenges. Discovery endpoints cannot
authorize a seat. Do not log keys, SDP or ticket material.

A discovery source takes `{message, available, closed}` and returns
`{send, close}`. Report availability on events only. Combine
`webSocketSource({url, topic})`, native DNS-SD or other sources. The sample
broker speaks Protobuf v1 on a separate socket, capped at 64 connections
and 12 per topic. Use WSS outside a trusted local environment. Signal
reappearance with `mauri-discovery` or a network `online` event. Surviving
members can bridge opaque offers. Discovery never sequences simulation.

The Swift adapter advertises `_mauri-grid._tcp.local.`. A compatible
DNS-SD implementation can use a service name consisting of the first
24 lowercase hex digits of SHA-256 over the UTF-8 topic, a hyphen and
12 random lowercase hex digits. The smaller name dials the larger one.
Each TCP frame is a four-byte big-endian length followed by 1–24576 bytes
of ASCII envelope. Ignore unknown topics. DNS-SD names confer no trust.

The host streams ordered rows in batches of at most 60 over reliable RTC.
The returning adapter must restore the exact initial solver on `reset()`,
then report `played(tick)` and `digest(tick, hash)` at the normal cadence.
Admission requires catch-up and a matching checkpoint. A bounded journal
of 108000 rows at eight seats uses up to 6.95 MB of typed array storage.
At least one process must retain the history and a signaling path must
exist to rebuild lost links. Browser cold starts also require the assets.
Test the discovery boundary with `GridDiscoveryChecks.swift` and the
protocol with `bun test --isolate sdk/browser/*.test.js`.

Use `pairOwner` to distribute optional collision forecasts. Ownership rotates
every 120 steps. All peers integrate all cars. Compare digests every 30
steps and end a divergent room. Agreement is a diagnostic, never proof of
fair play. A malicious forwarder can disrupt the race. Never award results
from a private group.

## Private two-seat adapter

[connectDuel](../sdk/browser/duel.js) is available from the browser
`./duel` and `./distributed` entries. Use it only after explicit opt-in and
a successful `choosePlacement` decision. Supply the Arena WebSocket URL,
matchId, release, single-use ticket and onSeat, onHost, onStep and onClose
callbacks. The URL contains only the build and room identifiers. Both players
must be able to see the full simulation. The service admits each seat once.

Call ready after game initialization. Pass changed controls to input as
integer steer and gas in [-1000, 1000], brake and hand in [0, 1000]. Until
the first host assignment the adapter holds the latest local sample. Both
clients receive only committed steps in onStep, each containing tick, generation, a and b.
A direct step also provides ack (last consumed sequence per seat) and lead
(suggested speculative ticks). See [local prediction](prediction.md).
Return false from onStep to abort on queue overflow or invalid game state.

Native shells can pass an optional `scheduler` to `connectDuel`. Supply
`schedule(callback, delayMs)` returning a handle and `cancel(handle)`.
An optional monotonic `now()` returns milliseconds and defaults to
`performance.now()`. Support two concurrent one-shot timers, one for
steps and one for transport expiry. Cancelled handles must never fire.
This applies to relay, direct and local continuation. Browser defaults
use DOM timers. A native host must consume committed steps independently
of drawing and keep the transport alive when its view is occluded.
See the [scheduler tests](../sdk/browser/duel.test.js).

Set `autoHost: true` to request an initial election. During admission,
`measureHostCost` observes the socket authentication-to-seat time, ten
animation intervals and eight fixed batches of integer work. Frames above
the 60 Hz budget plus 1 ms tolerance and jitter above 1 ms dominate capped
admission time and CPU cost. The sample expires after 800 ms. A hidden page
or unavailable measurement omits the score. There is no recurring probe.
Timing measures the SDK environment and the path to the coordinator. It
does not measure peer throughput or guarantee physics performance.
The coordinator breaks close ties in favor of the creator. Consume
`onHost` even for generation one. Invitation, seat and authority are distinct.

The elected host sequences input pairs at up to 60 Hz. The relay path allows up to eight frames in flight. yieldHost stops the sending clock immediately. A new generation
continues at the next tick. Call finished once the local simulation is done.
The host continues sequencing until the other client drains its queue or the
server closes the room. Use close for cancellation and backgrounding. There
is no transparent rejoin. A new shared session requires new tickets.

Use `createWorkerScheduler` to wake the browser independently of animation
frames. Pass visibility changes and confirmed lag/backlog samples into
`createHostReassessment`. A hidden owner yields once. Reassignment for
performance requires a sustained advantage and a cooldown. A frozen
document cannot provide a continuous service. Two disconnected local
branches are never merged.

### Consented peer transport

Set `direct: true` only after approval for an unrated mode (including random matching) and when the selected route is direct. An approved game may preselect direct without a second prompt. Without a route selection the underlying SDK stays off.
The adapter advertises `ready-direct` only when RTC is supported. It creates
no RTCPeerConnection until Arena confirms both seats opted in. Arena forwards
only seat-scoped SDP and ICE signals. No external ICE servers are configured
by default. Supply `iceServers` only under an approved deployment policy.
Do not log candidates, SDP or admission tickets.

[duel-route.js](../sdk/browser/duel-route.js) opens two Protobuf v1 channels.
Once both seats report `linked`, Arena emits a `peer` barrier with the last
relay tick and current generation. The guest sends each control change reliably and duplicates it
on the latest channel, with one additional fast copy of the most recent
outstanding change on the next step. The per-seat timeline deduplicates by
generation and sequence. The owner sequences its own controls locally.
Reliable steps include both controls and the two consumed input cursors.
The receiver checks writer, tick, ranges, ACK progression and the exact
local command. The latest channel also carries replaceable subhost results.
Never use this
untrusted mode for official scores, hidden information or rewards.

The guest reports a `checkpoint` every 30 accepted ticks over WebSocket.
These are cursors, not durable state snapshots. Acknowledgements renew the
host lease. No step waits for a network round trip. `yieldHost()` stops the
owner clock and announces its last tick via `pass`. The other seat sends
`take` only upon reaching that frontier. Arena fences the old writer before
emitting the next generation. A bounded early queue handles cross-channel
reordering at the barrier. The direct game clock catches up at most four
steps per wake and does no work when stopped.

Observe `onRoute("direct" | "relay" | "solo")`. Call `relay()` to withdraw.
Negotiation failure keeps the relay. If the established channel fails,
the owner replays the suffix from Arena's last guest checkpoint, bounded
to 240 steps. Both clients check overlapping pairs and simulate only unseen
steps. After replay, both sides refresh their controls through the relay. Wait
for both echoes before the next new step so a held pedal never gets a
synthetic release. The relay again validates the live stream. A missing or irreconcilable
history cannot be used to claim a new shared result.

Use `offlineContinuation: true` with `onDeparted` only for independent
unrated local play. After at least one accepted step, losing the coordinator
or the other participant allows a separate local branch. Retire the missing
seat after draining the accepted prefix and before simulating the next tick.
The surviving player owns that branch. If it takes over, its local generation
increments. No publication, ticket reuse, host handoff or later merge is
allowed. A partition can produce two independent single-player finishes.
Explicit close, malformed frames, queue overflow and pre-start failure still
abort. Without opt-in, coordinator loss closes the client.

### Rejoining a surviving private branch

The old room stays closed. Both players must have opted into direct
connectivity for the private match. After the direct channel is confirmed,
seat 1 can grant seat 0 permission to reconnect to that same match by sending
a random 256-bit key on the reliable peer channel. Keep the key out of URLs,
invitations, logs and Arena tickets. Expire the grant with the match or
journal, and revoke it on withdrawal. Relay-only sessions have no grant.

Either seat can retain the running branch. The returning seat starts
from the seed. A pinned signaling server accepts either arrival order and
pairs opposite seats on the exact key and release for up to two minutes.
A pending client can trigger a local discovery event after a server restart.
Discovery conveys no authority. Close signaling after WebRTC opens. There is
no old relay, result submission, subhost authority or host transfer on this branch.

Use [duelJournal](../sdk/browser/duel-journal.js) for contiguous quantized
inputs and departure/return boundaries up to 108000 steps. Start a fresh
deterministic client with the agreed seed. [resumeDuel](../sdk/browser/duel-resume.js)
uses ordered Protobuf v1 batches of up to 32 pairs and a 96-step window.
Call `played` after physics consumes the prefix. With at most four steps
outstanding, schedule the return at the next step and mark it with a host
ACK. The client must apply that step before sending controls. Earlier
returns in replay cannot activate it. The surviving sequencer alone calls
`soloInput` for the other seat. Missing ACKs or steps expire after four
seconds. Return to solo after a disconnect. Journal exhaustion disables
recovery without blocking local play.

### Optional subhost work

Use `createSubhosts({seat,compute,send,onResult,timeoutMs})` from
`./distributed`. Both replicas call `run(tick)` for the same increasing ticks.
Each side keeps the original bounded inputs available until completion.
`compute(tick,seat)` returns 1 to 16 signed 32-bit integers. In direct mode
each device computes its own group. Pass `send: job => link.sendWork(job)`
and forward `onWork` to `receive`. Use `setDirect` on route changes.
Local mode computes both groups. Eight pending and eight early jobs are the
limits. Check the return value of run to shed optional work on overload.
Results arrive in tick order with source `split`, `local` or `fallback`.
After 160 ms by default, recompute the missing projection. Route loss
invalidates early replies and resolves outstanding work locally.
Never apply untrusted projections to authoritative physics or rewards.

Run `bun test --isolate sdk/browser/duel*.test.js sdk/browser/subhost.test.js`.
The consumer's real two-browser smoke test also verifies bidirectional
DataChannel traffic, opt-out, silent loss and ownership cutover.

## What exists today

| Starting point | Boundary |
| --- | --- |
| [Game](../sdk/rust/src/lib.rs), [rules ABI](../wit/rules.wit), [runtime](../server/src/runtime.rs) and [Wasm host](../wasm-host/) | Rules can advance and project a view per seat. Save and restore depend on the game. The server runtime includes scheduling and thread management. |
| [Browser extractor](../sdk/browser/build-local.mjs) and [local practice](../sdk/browser/local.js) | A self-contained core module can run in a tab. The practice entry point assumes a bot. The shared ABI adapter now also saves and restores bounded binary images. The separate distributed worker hosts human seats. |
| [Match protocol](wire.md) and [browser codec](../sdk/browser/match-v1.js) | Keep match protocol 1 and first-party Protobuf over WebTransport or WebSocket. Keep explicit third-party encoding negotiation separate. Allow peer paths only for approved private rooms with unanimous consent. |
| [Authority](../server/src/authority.rs), [workers](../server/src/workers.rs) and [remote lanes](../server/src/remote.rs) | A coordinator sequences inputs and fences writers. Trusted processes exchange a complete group state in both directions per step. The coordinator accepts a matching reply without independently simulating it. Never expose a private worker endpoint or credential to a player. |
| [Interest](../server/src/cells.rs), [replication](../server/src/replication.rs), [objects](../server/src/objects.rs) and [transfers](../server/src/transfers.rs) | Visibility, delivery and revisions are reusable. A spatial bucket grants no ownership or access. A local registry still needs host-provided serialization and persistence across processes. |

## Choose three things independently

1. **Simulation.** Who advances each group of interacting objects? Exactly one
   writer per group and generation. Prediction on other devices has no commit rights.
2. **Delivery.** Which route carries each authorized stream? Changing route must
   preserve simulation ownership, release, seats and command history.
3. **Recovery.** Which storage or standby can restore which checkpoint? Receiving a
   copy gives no permission to publish. The service owns assignment and durability.

| Candidate | Where it helps | Cost or exclusion |
| --- | --- | --- |
| Dedicated regional server | Official results, hidden information, contested resources | Compute and egress on the operator. Baseline for every comparison. |
| Player listen server | Small opt-in cooperative rooms with distributable state | Host advantage, uplink, battery, suspension and an untrusted outcome. |
| Full mesh with deterministic replay | Tiny turn-based sessions with common state | Every peer computes the entire game. With N seats there are N(N−1)/2 links versus N−1 in a star. Test divergence and slow peers before adopting. |
| Server with one-hop player relays | Identical public events or spectator snapshots | Server still computes. Extra hop, upload, address exposure and relay failure. Do not chain player relays. |
| Regional operator relays | Better measured routes or required privacy | Count both paths and transit costs. A nearby endpoint alone says little about end-to-end RTT. |
| Multiple resident owners | Separate rooms, islands, noninteracting groups | Synchronization and handoff costs dominate frequent cross-group contact. Start on trusted nodes in one region. |

### Responsibilities

The SDK supplies portable Rust state machines, the rules adapter, wire
codecs, transport interfaces, route scoring, replication, recovery and reusable
fixtures. Physics and rendering stay with the engine. The game defines what
may be distributed, interaction boundaries, validation and recovery policy.
Use synthetic fixtures in this repository.

The embedding service (Arena for matches, an independent world service for
persistent spaces) authenticates, admits seats, chooses a policy, owns
assignments, issues scoped grants, stores recovery records and settles results.
It provides signaling and relay credentials through adapters. The platform
integration SDK supplies launch options and capability discovery. A transport
gateway forwards prepared messages. It does no matchmaking or domain reads.
No global runtime dependency, shared deployment or account provider is required.

Possible placement labels are `local`, `player`, `dedicated` and `auto`. They
are design vocabulary only. Leave existing manifests unchanged. An eventual
automatic policy may choose only allowed placements. Keep host consent, IP
disclosure, economy, spectator policy, fallback and rollback limits independent.
When required policy or capability is missing, choose an allowed dedicated
session before play or explain why launch is unavailable.

## Control and data paths

```text
                    embedding service
         admission · assignment · durable checkpoint
               | control events to each seat
               v
        host or resident group owner ------> read-only standby
               |           ^                  snapshot + log
   shared view |           | commands and private replies (direct link)
               v           |
        optional relay --> seats
```

These logical records live outside the v1 match schema. Consumers supply authenticated transport bindings and persistence.

| Record | Minimum contents and checks |
| --- | --- |
| Assignment | Session, immutable release, group, owner identity, generation, policy, validity deadline and revision. The authenticated coordinator is the sole publisher. Bind the seat and role to the connection. |
| Control event | Scope, publisher process epoch, revision, effective tick when applicable and expiry. Separate admission, route, transfer, checkpoint commit, revocation and terminal events. |
| Simulation input | Seat, original sequence, target tick and bounded payload. Bind to the current grant. Preserve the input identity across route switches and replay. Record canonical ordering across seats. |
| Publication | Group, generation, tick, audience revision and baseline. Reject stale writers and undecodable deltas. A dependent update waits for its baseline. |
| Recovery record | Full coordinator record including allocated generations and pending inputs, rules and schema versions, simulation clock, tick, deadlines, RNG state, group members, per-seat cursors, checkpoint bytes and ordered suffix. Keep private coordinator metadata on trusted storage. |

Subscribe before reading a snapshot. Deduplicate by scope, epoch and revision.
After gaps or restarts resume from a cursor or take one snapshot on the new
subscription. Persist critical changes and their delivery intent together.
Require acknowledged delivery and replay even if the **last** event is lost
and no successor exists. Stop protected delivery on uncertain rights. Use
one-shot deadlines to expire grants. No periodic state reads, synthetic
reconnects, health probes for changes, or polling from ticks or keepalives.

An assigned player can see the full state it executes. Exclude hidden decks,
private maps, protected inputs and official rewards from that path. The same
exclusion applies to standby copies. Validate limits and authorized effects
on trusted infrastructure. Neither agreement between peers nor later transfer
to a server converts untrusted history into an official result.

## Integration guide

All new paths are opt-in. No account, gateway or existing game is wired to this
experiment. Run the [local lab](distributed-testing.md#local-lab) before adding a consumer.

| Stage | Implemented surface | What the embedding service still owns |
| --- | --- | --- |
| 0 | [Synthetic game](../examples/host-fixture/src/lib.rs), native [trace](../host/examples/trace.rs), worker byte and latency counters via `Pool::take_simulation_stats` | Per-game budgets, network and display measurements |
| 1 | [Host](../host/src/lib.rs) drives a Rust `Game`. [Worker session](../sdk/browser/host-session.js) runs self-contained Wasm with a codec per seat. | Validate the exact release, module and public schema. Native and browser host envelopes differ. Restore in the same adapter. |
| 2 | [Browser exports](../sdk/browser/distributed.js) and [loopback example](../tools/distributed-browser.mjs) | Seat-bound signaling, verification of the assignment, voluntary participation, TURN provisioning and approved transports |
| 3 | [Election](../server/src/distributed/election.rs) and [placement](../sdk/browser/placement.js) accept measurements and policies. [Control](../server/src/distributed/control.rs) gates access during replay. | Supply peer paths and device budgets from actual events. Only the trusted service elects and assigns. |
| 4 | [Migration](../server/src/migration.rs), [exclusive saves](../server/src/shared_save.rs) and [native recovery test](../host/tests/handoff.rs) | Transactional compare-and-swap (CAS), strict loss budgets, one-shot timeouts and checks of the actual installed state |
| 5 | [Relay admission](../server/src/distributed/relay.rs), [spectator delivery](../sdk/browser/shared-delivery.js) and [route selection](../server/src/distributed/route.rs) | Verify the exact bytes and metadata against a trusted source. Enforce per-sink access and supply measured complete path costs. |
| 6 | [Resident state, contact groups and item transfers](../server/src/resident.rs), [two-worker comparison](../server/examples/resident_lab.rs) | Collision rules, byte bounds on game data, a tick barrier and atomic ownership transaction for all affected groups |
| 7 | [Rollout controls](../server/src/distributed/rollout.rs), [CLI](../tools/distributed-lab.mjs) and [read-only MCP](../tools/distributed-mcp.mjs) | Enforce cohort size atomically, drain or abort on rollback, pin and test consumers before any pilot |

### Browser contract

Import `choosePlacement`, `openPlayerHost`, `drivePlayerHost`, `createPeerLink` and
`createSharedDelivery` from `@mauri-labs/multiplayer-sdk/distributed`. The local
adapter makes no lobby decisions. A modified player program can ignore every
client-side restriction. The service must **withhold** releases or state that
could expose secrets. Never give a player a database credential or official
result authority.

1. Subscribe to the trusted assignment stream. Supply `authorize(assignment, policy, module)`
   as a synchronous lookup of that projection, covering the exact match, release,
   generation, role, consent and expiry. Give the worker only game configuration.
   Pass the same abort signal to the worker and clock. Revoke and close links
   immediately on loss of authority. The worker also stops on page suspension.
2. Send only `initial.packets[seat]` to that admitted seat, in schema then state
   order. All subsequent projections remain indexed by the authenticated seat.
   Use `baseline(seat)` for a fresh stream. Never derive seat from input bytes.
3. Use `step(nowUs, commands, project)` for manual replay or the serial driver
   for live ticks. The driver assumes validated ordered inputs. It returns false
   on pressure. Keep the command at its sender until durable acknowledgement.
   Invalid manual batches reject before mutation. A failed driver stops and
   hands the batch to `onError` for recovery. Use fixed 60 Hz with
   `projectEvery: 3` for the realtime fixture. The turn clock sleeps until
   input or a known wake time. The assigned clock mode stays fixed for a run.
4. For a new owner, restore `{bytes, fromGeneration}` from the trusted checkpoint
   stream and include the expected lower-case SHA-256 hex `checkpointDigest`
   in the new assignment. A matching digest checks the selected image only.
   A trusted service must decide which image and cursor to accept.
5. The experimental link defaults to relay-only. It requires supplied TURN
   configuration for that policy. Handle a false reliable send by pausing and
   resuming on `onDrain`. Allow expiry only on the independent latest lane.
   Keep each frame within 64 KiB. Cap input at 16 KiB per command and 128 commands
   or 256 KiB per step. One outstanding worker operation is allowed.
6. Use a separate spectator relay per audience revision. Bind fixed destinations
   before granting. The verifier must authenticate the original public snapshot,
   revision, generation, scope, issue time and expiry at **both** ends. Never
   treat a packet's own verification flag as evidence. A stall needs a trusted
   route and new baseline. This adapter carries independent snapshots only.

### Coordinator contract

Start a unique group with `Coordinator::create`. Serialize updates for one
group and compare the complete previous record in the same transaction that
stores the replacement. CAS failure fences that instance. Reload from the
trusted store, never from the former player's claims. The reference coordinator
serializes the entire bounded record on every change. Measure storage cost
before using this model on a hot path. Limits are 32 seats, 64 KiB per image,
512 pending commands and 1 MiB for the encoded record, whichever binds first.

Bind each granted seat to its authenticated connection. Persist revocation,
reject stale group, revision and generation, and keep accepted commands in
canonical order. `publish` records processed state. `commit_recovery` advances
durable cursors. Include tick placement, timers and any nondeterminism in the
game journal or checkpoint. For a planned handoff install and validate the
destination before commit. For failure call `recover`, restore the durable
image and replay the suffix. `finish` records one outcome. External effects
require the operator's transactional outbox and an idempotency key.

Subscribe before snapshot. Publish committed events only. Bind acknowledgement
and replay to scope and process epoch. Buffer live events during replay,
apply the missing prefix and call `complete_replay` with an authenticated head.
A gap, truncated log, new epoch or uncertain rights requires a fresh snapshot.
Arm one-shot expiry and stop protected delivery on disconnect. The in-memory
publisher needs a consumer-provided durable log. Shared saves use one trusted
process and a local filesystem lock, with a version check on every write.
No cross-region lock service is included.

## Implementation sequence

The checkboxes below track acceptance of complete scenarios. The integration guide describes the implemented subset. Start with the [baseline](distributed-testing.md#baseline-commands).
Run the fault and privacy checks at every stage, including successful rollback.
Stages 5 and 6 can proceed independently of player simulation. Stop a branch if
its measured benefit fails the agreed budget.

| Stage | Depends on | Deliverable for review | Acceptance |
| --- | --- | --- | --- |
| 0 | Existing SDK | Frozen traces and resource budgets | [Dedicated control](distributed-testing.md#dedicated-hosting) |
| 1 | 0 | Portable loop and browser worker with no account dependency | [Replay parity](distributed-testing.md#player-hosting) |
| 2 | 1 and transport decision | Two-device session and capability rejection | [Player hosting](distributed-testing.md#player-hosting) |
| 3 | 2 for live trials | Deterministic shortlist and selection trace | [Election](distributed-testing.md#election) |
| 4 | 3 and durable coordinator | Transfer, crash recovery and shared-save fixtures | [Migration](distributed-testing.md#migration) |
| 5 | 0, authorized stream and approved transport for each path | Switchable delivery adapters | [Relay](distributed-testing.md#one-hop-relay) and [routes](distributed-testing.md#regional-paths) |
| 6 | 0 and durable fencing for trusted nodes, 4 for players | Two resident owners and a boundary-crossing fixture | [Group ownership](distributed-testing.md#group-ownership) |
| 7 | All enabled branches | Consumer pins, measured budgets and rollback record | [Load campaign](distributed-testing.md#load-campaign) and [release decision](distributed-testing.md#release-decision) |

### 0. Baseline and policy

- [ ] Freeze a turn-based fixture and a two-seat 60 Hz simulation with 20 Hz
  views. Record seed, releases, schema, per-tick inputs and expected per-seat
  projections. Capture dedicated WT, forced WS and local practice separately.
- [ ] Instrument movement request and response bytes in addition to delivery
  counters. Read simulation and delivery counters separately. Separate queue wait, simulation, encoding,
  network and playback time. Report client and operator costs independently.
- [ ] Approve supported modes, consent, privacy, device budgets, recovery point
  and time objectives per fixture. Freeze thresholds before comparing runs.

### 1. Portable host loop

- [x] Isolate the smallest step, clock, ordering, timers, projection and
  checkpoint contracts from Tokio, filesystem, sockets and Wasmtime. Keep the
  existing server adapter. Build a browser worker adapter with a simulated
  clock for tests and an independent render loop for play.
- [x] Extend the local ABI adapter with bounded binary save and restore,
  ownership-safe copies and post-return cleanup. Reject missing exports,
  required host imports and incompatible releases up front. Support multiple
  human seats without assuming a bot. Sleep until input or a known deadline
  in turn-based mode.
- [x] Drive two seats over an in-memory link. Compare traces, outcomes and
  restored state with the dedicated fixture. Check identical inputs across
  native and Wasm builds before allowing deterministic replay.

### 2. One player host

- [x] Add a bounded transport adapter with explicit open, reliable send,
  replaceable send, pressure, failure and close events. Keep one codec and
  round baseline per authorized connection. Establish the server case first.
- [x] Test private WebRTC DataChannel in isolation and exchange
  offers and ICE candidates through authenticated, seat-scoped signaling.
- [ ] Test external STUN and short-lived TURN access where required. Enforce
  relay-only privacy **before** gathering or sharing direct candidates.
- [ ] Send admission, commands with one-time effects, dependent deltas,
  checkpoints and results reliably. Only independent, sequenced snapshots
  or replaceable absolute targets may expire. Bound message size, fragments,
  buffered bytes and concurrent reassemblies. On pressure shed replaceable
  frames, retain critical commands or pause admission explicitly.
- [ ] Run a private two-seat session on separate devices. Confirm no server
  simulation on the peer path. Test refusal, unsupported devices and direct
  failure with relay or pre-start dedicated fallback. A live authority change
  requires stage 4.

### 3. Admission and host selection

- [ ] Separate lobby creator from technical owner. At formation select a bounded
  shortlist of willing, foreground devices with compatible versions. Measure a
  representative tick alongside rendering, upload headroom for all recipients,
  loss, jitter and the actual route to every seat. Disallow candidates that
  fail privacy, thermal, battery, data or tick limits.
- [ ] Minimize the worst participant RTT among eligible candidates, then jitter,
  loss and relay cost. Use a stable tie-breaker. Compare with first-join and
  dedicated-region policies. For a duel the pair RTT is shared. Prefer the
  steadier device. Select a backup in a different failure domain where possible.
- [ ] Collect passive metrics from real traffic. Reconsider on membership,
  consent, sustained degradation or lifecycle events. Require a gain margin
  and cooldown for elective moves. Never wait for cooldown to revoke access.

### 4. Migration and shared saves

- [ ] Offer three explicit policies. Abort-only needs no standby. Checkpoint
  recovery sends a snapshot at a turn or simulation milestone plus an ordered
  log. A warm standby also executes the log read-only and costs extra CPU.
  Record actual recovery lag. The save interval alone cannot bound rollback.
- [ ] For a planned move, prepare a fresh generation, install the exact state
  read-only, catch up through a tick boundary and atomically commit the directory
  record with its pending suffix. Cancel expired offers. Reject stale generations
  at recipients and storage. Give reconnecting seats new grants and baselines.
- [ ] For a crash, fence the lost owner through the coordinator before promotion.
  Restore committed state, replay pending input in order and resume publication.
  If exclusive authority cannot be established, pause. If data is incomplete or
  the loss budget is exceeded, use the declared abort policy. A peer cannot
  promote itself during a partition.
- [ ] Preserve [cursor semantics](wire.md#two-cumulative-input-cursors).
  `processedAck` reports application. Only a trusted durable commit advances
  `ack`. A standby receipt is not durable. Replay from the recovered cursor,
  deduplicate effects and test a fresh page without a replay buffer.
- [ ] For a shared save, authorize each start, acquire one writer, load the
  committed version and conditionally store the final state on last exit.
  Release resources after commit. Test concurrent starts, revoked membership,
  process death during save and restart by another permitted member.

### 5. Shared delivery and routing

- [ ] Split public common bytes from individual projections. Group only recipients
  with identical authorization, generation and baseline. Start with spectator
  snapshots. Keep commands, private replies and access control on direct trusted
  paths. Require verifiable origin and freshness before accepting relayed data.
- [ ] Limit player forwarding to one hop and an explicit audience, rate, lifetime
  and upload budget. No arbitrary destinations. On revocation or a stalled
  relay, stop forwarding, reset the baseline and restore authorized delivery
  without transferring ownership. Exercise direct, operator relay and TURN paths.
- [ ] Compare complete regional routes including return transit and processing.
  A route change keeps the same writer. Estimate relay RTT as the sum of both
  leg RTTs plus forwarding time, then verify end to end under the same load.
  Measure input-to-display time separately from network RTT.

### 6. Resident simulation groups

- [ ] Start with trusted nodes in one region. Install state once and advance
  locally for multiple ticks. Exchange boundary changes, commands and recovery
  images. Keep the existing full-step worker as a measured control. At 60 Hz
  a sequential 40 ms round trip alone exceeds the 16.67 ms tick budget.
- [ ] Keep neighboring replicas read-only. Size overlap for interaction range,
  maximum speed and transfer delay. Transfer connected actors together. Before
  contact, merge groups under one writer or defer the interaction to a trusted
  arbiter. Split after separation with hysteresis. Keep item transfers atomic.
- [ ] Under dense load reduce distant detail and share authorized publications.
  Partition by interaction locality and measured cost. Geographic splits alone
  cannot solve a single crowd. Place only weakly coupled areas across regions.
- [ ] Evaluate player-owned groups last, initially for independent cosmetic
  motion. Require bounded correction and a trusted resolution for collisions
  or scarce objects. Discard the branch if validating work costs more than
  executing it centrally.

### 7. Consumer rollout

- [ ] Deliver conformance fixtures, CLI diagnostics and machine-readable
  reports before a manual editor. Expose route, generation, lag and failure
  reason without identities or raw signaling data. Add equivalent inspection
  through the host's agent tooling.
- [ ] Update producers, consumers, examples and tests together on pinned Git
  revisions. Test independent host builds without platform services. Start
  with an opt-in unranked cohort. Enable each additional route separately.
- [ ] Disable new assignments on a safety failure or budget breach. Drain
  healthy sessions or explicitly migrate compatible ones. Stop unsafe sessions
  immediately. Retain a dedicated control cohort and repeat the fault suite
  after rollback. No new package or release tag is required for an experiment.

## Design references

Compare [listen server tradeoffs](https://dev.epicgames.com/documentation/en-us/unreal-engine/networking-overview-for-unreal-engine),
[host selection measurements](https://learn.microsoft.com/en-us/gaming/gdk/docs/services/multiplayer/matchmaking/concepts/live-matchmaking-target-session?view=gdk-2604)
and [host migration](https://docs.unity.com/en-us/mps-sdk/session-host-migration).
For browser constraints see [WebRTC](https://www.w3.org/TR/webrtc/),
[TURN](https://webrtc.org/getting-started/turn-server) and
[page suspension](https://developer.chrome.com/docs/web-platform/page-lifecycle-api).
Other useful comparisons include [physics ownership](https://create.roblox.com/docs/physics/network-ownership),
[interest filtering](https://dev.epicgames.com/documentation/unreal-engine/replication-graph-in-unreal-engine?lang=en-US),
[relay routing](https://partner.steamgames.com/doc/features/multiplayer/steamdatagramrelay)
and [mesh coordination](https://www.factorio.com/blog/post/fff-147).
