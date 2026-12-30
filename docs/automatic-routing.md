# Automatic cascade path comparison

Native and browser cascade rooms keep the same admission order: LAN first,
then WAN ICE, then a permitted rendezvous relay. `DirectOnly` and legacy
non-cascade rooms never run this comparison. Broker wire v1 is unchanged;
quality messages travel as ordinary opaque `signal` payloads.

## Capability

Path comparison runs only after the room has negotiated relay
(`cascade:start:auto-relay`). A capable guest attaches the top-level JSON
property `qualityV1: true` to the outgoing `rtc:` answer, alongside
`description`, and then sends `ready`. There is no standalone capability
signal: an extra opaque string would close a host that does not recognize it.

A host recognizes `qualityV1` only on an `rtc:` answer. A host that does not
understand the extra JSON field ignores it and commits as soon as both sides
of the edge are ready, matching the previous cascade. A capable host that
never receives `qualityV1: true` also commits as today. Direct-only
negotiation (`cascade:start:direct`) never attaches or waits for this
property. Ordinary match packets stay on the simulation path; quality
handling inspects Arena `signal` frames only.

## Probes

Once a capable host sees both local and remote ready, and before it commits
the edge, it sends three bounded paired probes at once:

- reliable direct RTC data, encoded with the existing Arena `signal` helper
- broker signaling, using the normal cascade signal helper

Request strings are exactly `quality:q:d:0`, `quality:q:d:1`, `quality:q:d:2`
on the direct path and `quality:q:r:0`, `quality:q:r:1`, `quality:q:r:2` on
the relay path. The guest, while the edge is still negotiating, echoes each
index once on the same channel: `quality:a:d:0` and `quality:a:r:0`, and so
on. A probe received on the other path is ignored. Direct probes travel as
reliable RTC `signal` frames before the edge commits; those frames are
consumed during negotiation and do not close the link. Unknown `quality:*`
signals are ignored. Quality frames are never delivered as game data,
including late copies after commit.

## Decision

The host decides once per edge when all six echoes have arrived or when a
single 1000 ms deadline expires. There is no polling: the deadline is one
scheduled wakeup. Round-trip times use a monotonic clock in milliseconds.

For each path the score is:

`median + (max - min) / 2 + 100 × missing samples`

The median is the upper middle value after sorting the received samples. A
path with no samples scores as infinity.

The host prefers direct unless relay is permitted, relay produced at least
two samples, and `relay score + 25 < direct score`. Relay is never selected
when the room prohibited it. ICE failure still falls back to relay only when
the roster allowed it, without waiting for quality probes.

Late answers, the quality timer, and edge close cannot drop simulation
frames. After commit, leftover `quality:*` payloads are discarded.

## Native WAN admission under 8-seat contention

Concurrent native WAN joins at eight seats run on the cascade worker's
`current_thread` runtime. Two historic guest disconnects occurred during
registration. A previous native test binary passed 12 loops despite those
two disconnects. There is no empirical proof that the queue or scheduling
items below caused those failures. Current sources in this checkout have
not been compiled here, so this section records source constraints and
working hypotheses only. Gameplay frames, broker wire v1, and the quality
messages above stay the same.

### Hypotheses

These items are working hypotheses about an 8-seat burst. They are not
confirmed causes of the historic disconnects.

`SignalSession` events may need more depth than the native-channel
`PENDING_QUEUE` of 32. Seven concurrent guests can each emit accept,
hello, and ICE. A full queue would fail closed with `QueueFull`.

Unbudgeted ICE and mesh-event work on the same runtime thread may delay
inbound `cascade:hello:*` and command reads. A hello that arrived after
the roster filled could then meet a closed admission gate.

A retried hello on an already seated WAN slot may have been treated as a
failed admit. Slow or reordered guests that resent the same hello during
registration would then leave before ICE.

Native WAN-only start from roster `full()` alone may begin negotiation
before every broker slot `1..count-1` has a hello edge. Browser
`beginCascade` waits for those hellos.

### Bounded queues

Session admission events use `ADMISSION_QUEUE`, equal to
`SIGNAL_QUEUE * MAX_SEATS` (512). `PENDING_QUEUE` remains 32 for the
native channel. Cascade command and inbound queues use the same 512 cap.
Each WAN edge bounds pending ICE and mesh events at
`CASCADE_INBOUND_QUEUE` (512). The play-driver mesh hold uses
`MESH_PENDING_CAP` of 512. Overflow still fails closed: `BoundedQueue`
rejects the extra item, `collect_events` returns `QueueFull`, and a full
edge ICE or event queue returns `RoomError::QueueFull`.

### Edge servicing

After each `select!`, the host and each guest call `refill_edge` with the
room relay bool. That drain enqueues bounded ICE and events. Host turns
then service at most `EDGE_SERVICE_BUDGET` (`PENDING_QUEUE / 2`, 16) ICE
signals and mesh events, round-robin across WAN slots, then yield so the
next `select!` can read hellos and commands. Guests apply the same budget
to their single edge. Remaining work wakes the loop.

Mesh bootstrap relays drained `SendSignal` items through
`fair_signal_refs`, which round-robins those signals by seat and keeps
every drained signal. That helper orders mesh payloads. Admission ICE
budgeting is the separate `EDGE_SERVICE_BUDGET` path above.

### Hello and roster invariants

Broker slots address signaling sockets. The host roster assigns simulation
seats.

A `cascade:hello:*` is accepted only for slot `1..count-1` with a valid
consent code while the roster still has a free seat and negotiation has
not started. Duplicate hellos on an already seated slot or existing edge
are ignored. Invalid codes, excess slots, a full roster, and hellos after
negotiation starts are rejected with `leave`. A pre-negotiation broker
close frees the WAN seat so a later hello on that slot can admit.
Negotiation starts only when `cascade_ready_to_negotiate` is true.

### Native and browser parity

WAN-only native rooms require a hello edge on every broker slot
`1..count-1` and a matching roster seat, matching browser `beginCascade`.
Mixed LAN and WAN rooms still start from a full native roster, because
LAN seats never send a WAN hello. Browser cascade remains WAN-broker
only. Duplicate hellos on an admitted browser edge are ignored the same
way.

### Preserved deadlines and security

Registration stays 12 seconds (`REGISTRATION_MS`). Cascade admission
stays 42 seconds (`ADMISSION_TIMEOUT`). Quality comparison stays one
1000 ms wakeup. ICE fallback stays the existing 6500 ms attempt. These
limits stay fail-closed: each timeout is one scheduled wakeup. The
invitation still cannot supply the WAN URL or relay policy. Invalid
hellos, queue overflow, and post-seal excess joins still leave or close.
Quality frames still never enter simulation.
