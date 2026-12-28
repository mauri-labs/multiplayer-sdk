# Simulation and delivery

The host owns its simulation, admission policy and durable writes. No physics
backend is linked. Server modules and browser package exports can be used
independently.

| Purpose | Server | Browser |
|---|---|---|
| Connection and replay | sessions, admission, commands | match, session |
| Time and motion | timing, authority | session.serverClock, motion |
| Interest and delivery | cells, spatial, delivery, outbox | session, events |
| Body snapshots | bodies | bodies, body-clock |
| Object revisions and exclusive leases | objects | interaction |
| Load | workers, pressure, metrics | link-metrics |
| Recovery | persistence, checkpoints, runtime | session |

## Receiving bodies

Use the [shared JSON fixture](../sdk/browser/body-frame.json) as a complete
absolute snapshot. Validate BodyFrame against the connection generation and
body limit before serialization. IDs and owner IDs are unsigned 32-bit integers.
Use a new generation before sequence wrap. Tick identifies the simulation
step. Sequence counts publications to this receiver. Use integer milliseconds
on the server timeline. Position is in metres, velocity in metres per second,
rotation a unit XYZW quaternion and angular velocity in world radians per second.

```js
import {bodyStream, decodeBodyFrame} from '@mauri-labs/multiplayer-sdk/bodies'
const stream = bodyStream(generation, 500)
stream.accept(decodeBodyFrame(bytes, 500), performance.now())
const now = serverClock.now()
if (now !== undefined) {
  const time = held ? avatarDisplayTime : now - stream.delayMs()
  draw(stream.sample(id, time))
}
```

Use Rust `BodyFrame::pack(limit)` once per publication when the generation,
sequence and **authorized** body list are identical. Reuse its immutable bytes across
these receivers. Validate the expected generation separately at the connection
boundary. MessagePack transports the result as one binary field. The JSON fixture
describes the decoded object.

All integers and floats use little-endian order. The 26-byte header contains
generation and sequence (u32), tick and timeMs (u64, at most 2⁵³−1), then count
(u16). Each record has id (u32), flags (u8), optional owner (u32), position (3 f32),
rotation (4 f32), optional linear velocity (3 f32) and optional angular velocity
(3 f32). Bits 0 through 5 mean contact, supported, sleeping, owner present,
linear present, angular present. Bits 6 and 7 must be zero. Absent velocities
are zero. A body occupies 33 to 61 bytes. No quantization is applied.
The decoder rejects duplicate IDs, nonfinite motion, invalid orientations,
out-of-budget counts, truncation and trailing data before updating the stream.

Remove the visual when sample returns undefined. Reset on generation change.
Omitted IDs leave interest immediately. A host using sparse deltas must first
reconstruct a full snapshot, including sleeping objects. The client keeps
16 frames. A publication gap above two seconds invalidates interpolation
history. A known, free trajectory can continue for up to 100 ms. Owner
changes, sleep, contact, or uncertain support disable extrapolation. The
playout buffer uses observed arrival variation and publication spacing.
serverClock.metrics() reports RTT net of processing time and jitter. After
five seconds without a clock call, wait for a new observation. Instantiate a
fresh clock for a new server epoch.

## Authority and pressure

Use predictInteraction to choose presentation only. The server checks
session, distance and permission before granting a Slots lease. Apply durable
object changes with an expected revision. A rejected prediction never changes
the server baseline. Apply correctionMs only to rendering and pass safe=false
if the correction path intersects an obstacle.

Queue critical events in order before sending to the socket. On critical
capacity exhaustion the caller retains the failed value and must stop
admission or retry. Coalesce replaceable states by ID with priority 1–4.
Pressure consumes step microseconds and queue utilization in percent.
After 30 consecutive bad observations it advances one level, after 180 healthy
ones it recovers one. The host applies the returned budget and must keep
connected bodies together. Importing the module alone changes no host policy.

## Checks

```sh
bun test --isolate sdk/browser/*.test.js
cargo test --locked --all-features --all-targets --manifest-path server/Cargo.toml
cargo test --locked --all-features --all-targets --manifest-path clients/rust/Cargo.toml
swiftc -typecheck native/Motion.swift native/Session.swift
```

`server::history::History` bounds undo snapshots to 64 entries. Store the history with its authoritative object and apply an undo under the same revision check. Keep previous values out of peer frames.

`transfers::Registry` tracks one space per item, grants, held state and retry receipts. Authenticate the owner and authorise both endpoints outside the registry. Persist its snapshot atomically before acknowledging a transfer. Use unique request IDs, retire receipts only after retries have expired, and restore with the original limits. Multiple processes need a single writer or conditional storage.
