# Local 60 Hz prediction

The browser SDK owns the per-seat input timeline, prediction lead and
interaction groups. A game owns its simulation fork, fixed clock,
presentation and effects. The private duel remains limited to two seats.

Related: [simulation and delivery](simulation.md), [match transport](wire.md), [distributed network](distributed-network.md).

## Decision

Each client keeps a full-world speculative fork and advances it at a fixed 60 Hz from local steering. The authority keeps the ordered control stream for the current generation. Only accepted ordered controls feed the committed journal and the race result.

A network round trip sits outside the 16.67 ms tick. Local prediction lets the driver see steer, gas, brake and hand on the next simulation tick. The authority still chooses which controls apply, in which order, and on which tick. The local fork affects presentation only.

```text
local steer -> journal + 60 Hz speculative fork -> display
                 |                                 ^
                 v                                 |
            authority sequences target ticks -- per-seat ack
                 |
                 v
            committed journal and result
```

## Steering target and per-seat acknowledgement

A steering command carries seat, generation, sequence, target tick and a bounded payload: steer, gas, brake and hand. The target is the earliest legal tick. Host consumption of a fresh command stays on that earliest slot when the visual prediction horizon grows.

Each seat has its own sequence and acknowledgement. The per-seat ack is the last contiguous sequence consumed for that seat. The authority consumes at most one due command per seat per tick, so a short tap remains a distinct step. After each step, that seat holds the last payload until the next due command. A missing next sequence holds that seat until the gap is filled. A retransmit of a still-buffered command is accepted when target and payload match the buffered command. A sequence already covered by that seat's ack is ignored. A command for another generation, an invalid seat, or a target past the lookahead bound is rejected.

## Reconciliation and recovery

Reset speculative state on writer or route change. Keep the committed state
and use only committed commands for transfer and private replay. The new
writer starts at the next agreed tick, resets the direct input cursors and
receives fresh held controls. A stale fast duplicate cannot cross this barrier.

A consumer can keep one canonical solver and one speculative solver. Retire
matching pairs from the speculative queue. On disagreement fork again from
the latest committed state, then replay only outstanding local ticks with
the last known remote axes. Include contacts, wheels, control filters, race
clocks, random state, recovery and movable props. Emit sound, achievements,
finish and checkpoints only once from committed ticks. Smooth small pose
corrections in the renderer. The duel awards no official score.

Call `digest(tick, int32)` after every 30th committed step. Peers compare the
same tick and generation over the reliable lane. Keep at most eight unmatched
values per side. A mismatch calls `onDesync` and stops the session. These
optional consistency diagnostics cannot establish trust or replace snapshots.

| Limit | Value |
| --- | --- |
| Fixed simulation | 60 Hz |
| Input seats | 2–64 |
| Pending changes per seat | 32 by default |
| Maximum future target | 24 ticks |
| PredictionLead | 1–16 ticks, initially 2, median and EWMA from applied ACKs |
| Relay recovery history | 240 confirmed steps |
| Interaction pass | 1–128 bodies, pairwise, 0.25 s horizon, 0.5 m margin, 1 m hysteresis |

## N cars, islands and admission

Each client still advances a full-world speculative fork. For N cars and the props that can interact with them, prediction groups bodies into islands from XZ disk overlap under swept relative motion across a short horizon. A prop joins the island of the cars that can touch it. Chained contacts merge as one group. A previous island stays joined inside an extra hysteresis band and splits after the bodies have separated beyond that band.

The planner returns groups for the caller. It does not change simulation
ownership, visibility or admission. The live duel always predicts both
cars. Larger races need a membership protocol, an admission policy and
measurements before switching distant bodies to interpolation.

## Verification

Run `node --test sdk/browser/prediction*.test.js sdk/browser/duel*.test.js`
and `node --experimental-test-module-mocks tools/duel-network.mjs` on Node 22.
The latter connects two real sequencers through virtual peers. It covers
0, 10, 50, 120 and 250 ms symmetric RTT, deterministic 0/1/5/10% loss on
the unordered lane, packet reordering, an ordered delivery stall and a 10 ms
pulse. Compare all 74 accepted changes and the entire common prefix per run.
Also test a burst of 200 same-direction samples and termination on a mismatched digest. A lost datagram on the ordered lane is represented by delay. The experiment
does not model congestion control, TURN or radio conditions.

Run `node tools/prediction-load.mjs` to exercise 2, 4, 8, 16, 32 and 64
seats for 3,600 ticks each. Alternate between isolated and touching bodies.
On macOS arm64 and Node 22.18 one 64-seat run processed 230,400 changes plus
duplicates at 315 µs p95 per tick including assertions. This covers the input
timeline and grouping only. It excludes the solver, transport and rendering.

For a game, record local input to first speculative step separately from
input to authoritative echo and display latency. Compare the same scene in
solo, host and guest modes. Include long frame tails, replay CPU and memory,
contact correction distance and clock drift. A release qualification should
exercise genuine packet loss, long races, restarts and hardware changes.

## Background

* [Rocket League physics and networking](https://media.gdcvault.com/gdc2018/presentations/Cone_Jared_It_Is_Rocket.pdf#page=135)
* [Unreal Engine networked physics](https://dev.epicgames.com/documentation/unreal-engine/networked-physics-overview)
* [Unity prediction switching](https://docs.unity.cn/Packages/com.unity.netcode%401.4/manual/prediction-switching.html)
* [iRacing on uncertain contacts](https://www.iracing.com/code-of-uncertainty-2/)
