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
