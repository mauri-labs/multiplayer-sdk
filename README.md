# Multiplayer SDK

[Reconnect, local channels and exclusive save writers](docs/session-ownership.md)

Independent Rust and browser components for native worlds and hosted matches.
There is no shared running service. Each host owns its process, state, database,
admission policy and release schedule. No renderer or account provider is required.

Planning a multiplayer deployment? Start with [simulation and delivery](docs/simulation.md)
and the [match protocol](docs/wire.md). The [distributed network roadmap](docs/distributed-network.md)
and [acceptance plan](docs/distributed-testing.md) cover opt-in player hosts,
relays and resident simulation. Run the [local lab](docs/distributed-testing.md#local-lab)
to compare native and Wasm outcomes, verify handoff and measure synthetic load.

| Package | Purpose |
| --- | --- |
| host | Portable Rust game loop for trusted, embedded or test hosts |
| ./distributed | Browser worker, placement, clock, experimental peer link and spectator relay |
| motion | Optional no_std + alloc crate with a bounded prediction journal and a packed pose delta codec |
| server | Room loading, membership transfers, movement budgets, visibility, compact pose replication, scheduling, metrics and bounded snapshot writes |
| wasm-host | Optional Wasmtime component host for isolated rules |
| sdk/rust | Rules ABI, turn and round helpers, timers, teams and deterministic randomness |
| sdk/wire | Rust Protobuf codec and schema |
| sdk/browser | WebSocket client, reconnect and replay, diagnostics, local Wasm execution |
| sdk/typescript | TypeScript rule authoring tools |

Use the Git revision for Cargo packages and the same commit archive for JavaScript.
Browser imports are @mauri-labs/multiplayer-sdk/match and /local.
See the [wire contract](docs/wire.md). Native applications can use arena-wire
with their own socket. World-specific messages remain application contracts.

The motion journal reports overflow before overwriting unacknowledged input.
Hosts own the resync policy. The pose codec takes quantized positions, a roster
and a baseline. It can address changed slots by list, bitmap or full roster.
Using the journal alone does not change the packet format. For server delivery,
pass structured values directly to the writer to avoid intermediate JSON text.
Browser `motionReader` and Swift `MultiplayerMotion` keep roster revision, base
tick and poses after `reset`. Each `read` or `decode` requires that roster and
base to match the packet header. Capacity stays at most 255 slots.

A fixed match assigns seats up front. Dynamic rooms use Rooms::load to serialize
initialization per key and Rooms::unload to release idle instances without
evicting active handles. Persist durable state before allowing eviction. Zones
checks capacity before transferring membership inside a single owner. It does
not coordinate cross-process migration. Frame sends an initial roster, then
compact deltas and catches up slow readers. Use a separate Frame per visibility
group. The application validates geometry, ownership and access.

Saving supports none, periodic, on-turn, on-event and strict. CheckpointWriter
is the storage boundary. The caller must fence ownership and await final writes.
Keep account transactions separate from recoverable simulation snapshots.

Run cargo test --manifest-path server/Cargo.toml and cargo test
--manifest-path sdk/wire/Cargo.toml. Build the optional host separately.

Native rules implement server::runtime::Rules. The same execution step handles
projection, scheduling and optional snapshots for native and Wasm instances.
MemoryStore retains a single in-process recovery image. Arena supplies its
own lease-fenced PostgreSQL writer. The browser exports `motionReader` from
/motion. Call `reset(roster, tick, poses)` before applying deltas. Swift hosts
can compile native/Motion.swift into their target with the same reset contract.

For a live room, give each recipient a replication::Delivery cursor. Reset it
at the admission revision when switching visibility groups. Supply an ordered
snapshot to replication::publish and use sessions::Connections to fence stale
disconnects after replacement. The host chooses the grace period and validates
the seat before attaching a new generation.

Browser clients can import socketSession and peerRoster from
@mauri-labs/multiplayer-sdk/session. Attach a socket on each attempt, call ready
after admission, and stop on terminal rejection. See sdk/browser/session.test.js
for reconnect and interpolation examples.

Native hosts can compile native/{Session,Motion,Wire}.swift and include Wire.h
in the bridging header. Implement the three C callbacks with multiplayer-native
convert and release, supplying the application's codec. Swift copies each result
before releasing it. Use MultiplayerSession on the main thread and call ready
after admission. A disconnect callback can schedule a retry or end the session.

### Transient presence

`multiplayer_server::presence::Rooms<T>` groups visits into bounded instances.
The host authenticates each visit and supplies metadata, room keys, allowed codes,
cooldown and lifetime. Always call leave on disconnect. Send a four-number pose
or an object containing pose, code and target. Zero targets the current instance.
Directed signals appear only in sender and recipient snapshots. They are transient
UI cues, not reliable messages. The host controls which metadata is public.
Use `signalChannel()` from the browser session module to queue a single action,
encode the next pose and deduplicate snapshot effects. Reset on reconnect.

Enable optional paired actions with `Rooms::with_pairs(codes, invite_ttl,
pair_ttl, near)`. Supply a symmetric proximity check for your pose format.
Send a paired code to a nonzero peer ID. Only the two participants see
`[seq, code, recipientId]` on the inviter row. Reply with
`queue("accept", inviterId, seq)` or `queue("decline", inviterId, seq)`.
The packet adds the numeric `invite` field. Only one pending or active pair
per visit is allowed. Leaving range cancels a pending invitation. Declining
clears it. Acceptance publishes `[newSeq, "pair:"+code, recipientId]` on
the inviter row to current observers. Deduplicate by inviter and new sequence.
The server compares reported poses. Hosts needing authoritative movement
must validate poses before calling update.

Use `with_pair_lifetime(code, Some(duration))` for a custom animation time,
or `None` for a persistent pair. A persistent pair stays in every snapshot,
including those of later arrivals. Render it while present and clear it when
absent. Either participant can end it with `queue("release", otherId, pairSeq)`,
using the accepted sequence. Release takes priority over queued actions.
Separation or disconnect also ends it.

For live display changes, validate the update in the host and edit the active
visit through `Rooms::metadata_mut`. Later snapshots carry the updated metadata.
Keep private account fields outside this public projection.

### Ordered room commands

Use `multiplayer_server::commands::CommandStream` per authenticated participant
for ordered mutations. Supply a fresh server epoch for a new session, start at
sequence 1 and keep the stream across reconnects. Execute under the room lock.
Cache domain outcomes including denials. A replay returns the original reply.
Broadcast effects only on a fresh successful execution. After an expired retry
or reconnect, send the current authoritative snapshot and cursor. The cache is
in memory. Rotate the epoch after a restart unless command state and mutations
were persisted together. Existing transports and wire formats are unchanged.

### Ordered row deltas

Use one `rows::RowStream` per recipient on a reliable ordered connection.
Filter the roster and every private
field for this recipient before calling encode. Column zero is a unique u32
ID. Keep retained rows in stable order. On membership changes, remove lists
ascending old slots and insert lists [final slot, row] pairs in ascending
order. Apply these edits together before patching final slots. A reordered
baseline or changed width requires replacement. Send explicit null when
access expires. Send every packet, including empty patches. On write failure
discard the stream and reconnect with a fresh baseline.

A replacement is `{rev,rows}`. Otherwise `{rev,patch}` increments rev by one.
Each patch entry contains the zero-based row index followed by ascending
column/value pairs. Rows are also ordered by increasing index. Revision wrap
sends a replacement. In the browser create `rowStream()` from /session per
socket and pass parsed packets to read. Treat returned snapshots as immutable.
A gap or invalid patch clears the decoder and throws. Reconnect or request a
full replacement before applying further patches. Clear displayed peers on
disconnect. Never log raw packets containing credentials or private fields.

Presence hosts may negotiate ActionFrame<F,A> in the welcome message. Wrap the existing frame and game-specific intent or receipt only after negotiation. The browser helpers in sdk/browser/action-frame.js preserve the inner row codec. Rooms::update_checked applies a host predicate to signals, invitations and both actors at acceptance. Decline and release remain available. Validate or replace movement with Input::set_pose before calling it. The SDK does not infer terrain or trust client permissions.

### Scene handles from row snapshots

Import `createSceneReplica` from `@mauri-labs/multiplayer-sdk/scene`. Supply a row projection returning `{owner, properties}`, an explicit property allowlist and callbacks to create, update and remove game handles. The replica uses the existing row stream. Apply decoded protocol-1 snapshots and deltas with `apply(packet, epoch)`. Call `reconnect(nextEpoch)` when the connection changes. Wait for a full snapshot and `baselineReady` before local writes.

`writeLocal` is a client-side convenience for locally owned objects. The host still validates commands, ownership and visibility before sending any rows. The projection cannot hide data that has already been transmitted. Release handles with `dispose()`. See the [declarations](sdk/browser/scene.d.ts) and [lifecycle tests](sdk/browser/scene.test.js).

### Continuous presence worlds

Configure a public namespace with `Rooms::with_spatial_world(name, Interest { cell_size, near, enter, leave, far_interval })` before admission. Other namespaces keep bounded instances. Use authenticated `join_unique` and one `cells::Subscription` per socket with `Rooms::subscribed`. A visit keeps its ID when moving between cells. IDs in spatial mode are unique for the process lifetime and exact in float32. Rotate the world epoch before exhausting 16,777,215 admissions. Never persist a visit ID as an account identity.

The XZ index searches neighbouring buckets and filters by horizontal distance. Enter and leave radii give hysteresis. Visibility and current actions are checked on every snapshot. Only distant poses are held between samples. Assign a separate host label with set_region after movement to obtain a block-filtered region_count independent of the camera. Dense regions still require a presentation budget and traffic measurements. There is one authority per world in this implementation.

Browser startSnapshotSender samples on its own clock, suppresses unchanged idle packets until heartbeat and checks WebSocket backlog before consuming actions. Give discrete events a null idleKey. Use nearbySelection for local presentation budgets without changing network membership.

### Short room reads

For large audiences use `Rooms::capture_selected` with cheap immutable metadata
such as `Arc<Profile>`. Capture under the room read lock after any spatial query
returns. Release the lock before calling `Captured::project` with the receiver's
ordered subscription. Projection handles radius hysteresis, ranking, sampling,
target visibility and pair windows. Its callback receives both the display pose
and the current pair of poses from the observation when available. Use the
current pair for proximity checks.

An observation can outlive a block or replacement. Check the policy generation
and visit ownership again before sending. If authorization changed after encoding,
call `Delivery::discard`. After a successful write call `Delivery::commit` to
release the rollback baseline and reuse empty row storage via `begin_rows`.
Revalidate live authority when consuming any interaction credential.

`Rooms::subscribed_region_count` reuses the filtered count for a single viewer
while region membership and block policy remain unchanged. It must use that
viewer's subscription. This count is independent of the fast pose budget.

### Dense spatial subscriptions

Use one Subscription::with_fast_limit(n) per receiver to sample the closest n
nearby peers at full rate. Self and direct interactions bypass the budget.
Use with_priority_margin to stabilize ranking when neighbors repeatedly exchange places. Subscription::focus optionally promotes one visible target, for example the ID from ActionFrame.focus. Clear it when selection closes. It never expands visibility or grants an interaction. Other poses are staggered over far_interval. Membership, privacy and signals
are evaluated on every snapshot. This bounds routine full-rate pose count,
not bytes or admission. Large displacements are sent immediately.

RowStream::encode_components(rows, column)
can replace one changed array element with a negative column and [index,value].
For snapshots with at least eight rows, vector edits with up to eight
components can share a vectors field [column, bin, "xor1"]. The middle element is
raw MessagePack binary (`serialize_bytes` / `Uint8Array`), kept on `RowPacket`
outside the JSON body until wire encode. Each record contains an unsigned LEB128
header (twice the gap from the next final slot plus a mode bit), a one-byte
component mask and values in ascending bit order. Mode zero sends little-endian
f32 values. Mode one sends unsigned LEB128 XORs of old and new f32 bits when
smaller. Each old component must be exactly representable as finite f32.
Normalize either old zero to positive zero before XOR. The first gap starts at
slot zero. Only exactly representable changes enter this stream. Other columns
of the same slot may change in patch in the same revision. Reject duplicate
writes to a column across streams, including negative component keys. Apply
membership first. Deploy the matching browser rowStream decoder with the sender.

timing::InputQueue reads ahead on a caller-supplied executor while the session
prepares a snapshot. Give it a positive capacity and a reader returning the
transport and one item, or None at EOF. It reserves space before reading,
drains in order, timestamps arrival and cancels the reader on drop. Bound the
transport frame size too. Keep rate limits and authoritative time at consumption.

delivery::CaptureQueue bounds concurrent view preparation. Keep one
CaptureRequest per session, request on a publication tick and select ready
alongside input. Repeated requests retain the same FIFO reservation. Capture
the latest state after admission and release the permit after encoding.

delivery::OrderedSlot moves a recipient's write state into one publication job.
Capture the world view, command acknowledgement and durability receipt together.
Keep consuming input while Running, coalesce missed ticks and recover the state
with finish before starting another frame. A failed job ends the session.

Delivery::publish_on finishes one encoded revision on a caller-supplied Tokio
executor. Move the socket into the future, wait for any required durable receipt,
then validate the current session and policy. Return WriteOutcome::Sent only after
a successful write or WriteOutcome::Withheld when nothing was written. The SDK
commits or restores the baseline before returning the socket. On cancellation
or failure drop the stream and reconnect. Keep the executor alive for all sessions.

Delivery::encode_fields accepts owned JSON and immutable Field::shared values.
Share unchanged metadata across recipients only after filtering access.
Rooms::spatial_query freezes horizontal cell positions for Query::run on a
private worker pool running spatial::serve. Release room locks while awaiting
the query. Pass its optional result to subscribed_selected under a fresh read
lock. Live access checks still run there. Worker statistics count successful
request bytes before and after dictionary substitution and replyBytes separately.

Pass the server publication time in milliseconds as the second argument to
peerRoster.sync to interpolate on a shared timeline. The receiver estimates
relative clock offset and buffers 75–220 ms according to arrival jitter.
For staggered updates pass Subscription::sample_interval in the row and
provide sampleIntervalMs(row) to peerRoster. Zero means every publication.
Repeated slow poses are held samples. The player adds roughly one sampling
interval minus one publication period to the display delay, bounds catch-up
and holds on underrun. Teleports reset history. The optional fifth sample
callback argument gives the interpolated server timeline position.
Run bun sdk/bench/pose-playback.mjs to compare smoothness and age under
deterministic delivery jitter. An optional path selects a previous JS module. Authorization
uses current server state. For temporary interest loss, set signalChannel's
retainMs above the lifetime of one-shot signals. Reset on reconnect.

Rooms::spatial creates a separate continuous index for each authorized namespace and reclaims it on final departure. Use this constructor when every namespace follows the same spatial policy.

Finite pair actions can reserve a delivery lead with with_pair_lead. After
subscribed, Subscription::pair_window exposes the original monotonic start, end
and accepted endpoints only for visible pairs. Serialize both timestamps against the same host epoch as
receivedMs and serverMs. Connect startSnapshotSender.onSend to serverClock.sent
and observe each acknowledgement. Feed authorized windows to timedPairs on
each rendered frame, including an empty map on disconnect.

### Moving a simulation group between workers

The [authority coordinator](server/src/authority.rs) owns one record per
indivisible group. Keep linked actors, their stable IDs and any active pair
window in the same checkpoint. Namespace group IDs across restarts. Use a
single serialized coordinator or a transactional compare-and-swap store.
Persist its entire record before acknowledging inputs, offers or publications.
A worker snapshot alone cannot recover allocated fencing generations.

1. Authenticate the worker and bind the worker field to its transport identity.
   Verify group and generation on every publication, including downstream
   writes. Never authorize a write from an untrusted packet's owner field.
2. Sequence accepted inputs once. Apply backpressure on Full. Forward late
   inputs via the coordinator with their original sequence. Use idempotent
   effects for any external writes that could be replayed.
3. Prepare a destination and install the checkpoint read-only. The source
   continues publishing. Refresh on Behind. Commit at a tick boundary only
   after the destination confirms the installed revision. Deliver the returned
   pending suffix before newer commands.
4. Cancel an abandoned offer or let it expire. After failure recover from the
   committed record with a fresh generation, even on the original worker.
   Use coordinator time for deadlines and reverse-transfer cooldowns.

The [process test](server/tests/authority_process.rs) runs two child workers,
rejects stale state and kills the destination before publication. It restores
a serialized coordinator and replays pending movement. Transport security,
durable storage and game-specific checkpoint contents belong to the host.

For local deterministic simulation, workers::Pool runs bounded length-prefixed
requests on private child pipes. Start the child with the configured argument
and call workers::serve before initializing the network runtime. The child
inherits no environment credentials. Use one workers::Stream per stable group
and serialize calls. Lane zero is local. Every request carries the last
committed state, input and authority token. The destination computes one
speculative tick, then the coordinator validates and publishes. Failed
requests retry locally under a fresh generation. Callbacks must have no
external effects. The coordinator remains the sole writer and must stay
alive. This path does not provide recovery from gateway loss.

For restart-safe replay protection, open admission::Admissions once on a
dedicated persistent local directory. It takes an exclusive owner lock.
After signature and policy validation consume the opaque 128-bit admission
ID and expiry on a blocking thread before exposing the visit. Reject on
storage errors. Lost acknowledgements require fresh credentials. This
protects one shared directory on a filesystem with durable directory sync
and advisory locks. Independent disks cannot fence competing coordinators.

### Private compute nodes

Enable the remote feature for workers::Pool::remote and remote::serve. Each
ordered endpoint replaces one local child lane. Serve one fixed executable
and argument per listener. Use separate dedicated trust roots for clients
and servers, short-lived certificates, DNS or IP subject alternative names,
and private network rules. Anyone with an accepted client certificate can
use that listener. Never trust a public CA for client admission.

TLS 1.3 authenticates both endpoints. Supply a matching 32-byte deployment
fingerprint that covers the worker protocol, code and simulation inputs.
Only a matching role and fingerprint can open a worker pipe. Keep executable
paths immutable for the listener lifetime. The coordinator retains all
commit authority. On disconnect discard the entire channel, dictionary and
partial reply. Reconnection runs in the background across short deadlines.
Restart processes to rotate trust roots and terminate existing sessions.

For checkpointed simulation, assign Stream::step owners from 1 through
Pool::simulation_count() in first endpoint order. Repeating an identical remote
address adds round-robin connections to that owner. Pool::count() still counts
physical lanes for dictionary-based exchanges, which require socket affinity.

### Fixed-tick input confirmation

Keep one server `timing::TickWindow` per authenticated visit. Transfer it
with the simulation checkpoint and use the same monotonic coordinator clock
across workers. Supply the simulation frequency, maximum burst in ticks,
initial credit and current milliseconds. Limit transport size before decoding.
`apply` skips confirmed overlap, rejects gaps, and commits only the prefix
covered by elapsed time. The simulation callback validates each command and
mutates only the candidate state. A rejection rolls the entire prefix back.
Publish the resulting state and `ack()` together. Bind both to the visit and
discard stale worker generations before publication.

On the browser, keep immutable inputs in `predictionJournal` from the motion
module. Append before predicting. Send `batch(limit)` in sequence order and
keep resending outstanding inputs. On a snapshot, `reconcile` starts at the
confirmed state and replays the unconfirmed tail with a pure step function.
Ignore snapshots from other visits and order snapshots sharing an ack by
server revision. If append returns false, stop prediction and resynchronize.
Use a fresh journal only when starting a new sequence.

For optional per-peer data, call `Subscription::ranked_targets(limit, eligible)`
with distinct, currently authorized IDs and application scores. The lowest scores
win, with one additional slot for an eligible focused peer. This selection leaves
the visible roster intact. Recompute eligibility from live state each publication.

For records made of fixed choices, `catalog::pack` and the browser
`catalogReader` use one ASCII character per field. Pin the same catalog on both
ends, including choice order. Validate application permissions and required
fields separately. Changing a catalog changes its wire contract.

Use `Checkpoints::submit_timed` to distinguish queueing, batch assembly,
durable persistence and notification. The persistence interval includes
compaction when needed. Compare the consumer's resume time against the later
of notification and the start of its await to exclude work that overlapped I/O.

For mostly stable rosters, use `Delivery::publication` on one ordered socket.
Call `retain_if` only after authorizing the row again. Its predicate must
verify every non-ID field against current recipient state. Push a fresh row
when it returns false. Encode once, then commit after a successful write or
discard before retrying a withheld frame. Delegated encoding requests full rows.

[Exclusive shared saves and restart recovery](docs/shared-saves.md)

## Portable sessions and simulation

Use [clients/rust](clients/rust) for a Rust seat. The optional arena-protobuf
feature enables the binary wire codec. Only the example uses a rendering
engine as a development dependency. See [simulation and backpressure](docs/simulation.md).

## Binary browser sessions

Enable the Rust server feature `transport`. Pass the same session handler to
`transport::listen` and `transport::websocket`. The host validates WS origin
before upgrade and supplies an exact origin predicate and HTTP/3 path for QUIC.
Use one `gameConnector()` per browser session manager. Pass a trusted HTTPS
URL, wsUrl, AbortSignal and a replaceable predicate. `binarySocket` accepts a
ticket string then JSON-compatible application values, encodes them as
MessagePack, and replaces each inbound `message` `data` with the plain decoded
value. Host `Reader::recv` deserializes each frame body into a typed value.
A new connection needs a fresh ticket once the previous one has sent credentials.

WS messages and QUIC datagrams carry one frame each. The single client-opened
bidirectional stream prefixes each frame with a big-endian u32 byte length.
Client frames have two big-endian u32 words before the MessagePack value.
Sequence starts at one. Reliable frames set the second word to their own
sequence. Datagrams repeat the most recent reliable sequence. Ignore duplicates,
late datagrams and datagrams ahead of their reliable barrier. Never put a
one-shot event or dependent delta in a datagram. Retry unconfirmed input with
the same simulation ticks. Every tenth input frame including the initial ticket
in the count, large frames and congested writes use the stream. Limit input
to 4096 bytes including both words. Server messages carry a MessagePack value
up to 8 MiB. The stream reserves closeCode for terminal control. The optional
onstate callback handles independent snapshots from try_state and must reject
stale simulation ticks. Keep reliable checkpoints for loss repair. See
sdk/browser/transport.test.js and the server transport typed-frame tests for
focused coverage of encode, decode and rejection paths.

### Internet introductions for standalone rooms

Use `connectRoom` with an explicit WSS endpoint scoped to one release and
room, a random v4 UUID ticket in a private invitation, and STUN servers chosen
by the caller. Use its returned grant for match admission. The server adapter
owns TLS, origin and path checks and connects binary messages to one
`rendezvousBroker` per room. Never record tickets, candidates or payloads.
The room expires after five minutes of waiting or 35 minutes total.

Two players try a reliable WebRTC channel first. Both peers must confirm the
channel before game traffic switches to it. Otherwise the socket forwards
opaque frames. For 3–8 players, pass the socket via `connectGrid.socketFactory`
with standalone and direct enabled. The full mesh releases the introduction
connections and supports a departing creator. Forwarding needs the creator
and the service until the end. Standalone sessions grant no rewards.
