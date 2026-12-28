# Match WebSocket transport

Offer an explicit `arena.protobuf.v1` or `arena.json.v1` subprotocol on every WebSocket. Arena selects Protobuf when the immutable match release declares a wire schema. A release without one uses JSON. Unnegotiated sockets are rejected. A room can mix encodings and spectator clients. Forward Sec-WebSocket-Protocol through reverse proxies.

Use the [browser client](../sdk/browser/match-v1.js) for negotiation: `encoding: "auto"` (default) offers Protobuf then JSON, `encoding: "json"` offers only `arena.json.v1`, and `encoding: "protobuf"` offers only `arena.protobuf.v1` with no JSON downgrade for first-party clients. WT failures fall back to WebSocket with the same encoding choice. For a custom transport, create one JS WireCodec or Rust [arena_wire::Codec](../sdk/wire/src/lib.rs) per socket and call encode and decode in delivery order. Generate native bindings from [arena.proto](../sdk/wire/arena.proto) and the game schema below. The discarded experimental generic binary format is unsupported.

## Optional private duel peer path

The [two-seat adapter](distributed-network.md#consented-peer-transport) keeps
Arena admission and generation control on Protobuf v1 WebSocket. Only after mutual
opt-in does it exchange peer messages over DataChannel. Peer frames include
the room ID and sender seat. Peer state frames carry a tick and signed
integer array at View field 1. A control uses seq as the sender sequence,
tick as earliest application tick and six integers (steer, gas, brake,
hand, generation, kind). Kind 1 travels reliably and kind 2 is a fast
unordered copy. A reliable step uses seq as the writer generation and ten
integers (seat 0 axes, seat 1 axes, ACK 0, ACK 1). A reliable digest uses the writer generation, a multiple of 30 for the tick and one signed 32-bit value. An unordered advisory
work result has no seq and one to sixteen integers. The authenticated
WebSocket uses its own unchanged schema. Each packet is at most 1024 bytes. The
[peer codec](../sdk/browser/duel-packets.js) rejects noncanonical frames and
uses a separate fixed schema. This path accepts no admission or authority
frames, schema updates, arbitrary JSON or scores.

## Connection sequence

1. Send one Frame per binary message, or one JSON object per text message. Authenticate within five seconds using auth, ticket and protocol 1. Protocol 1 is the only Arena auth protocol: immutable modern sequenced input and nested state, independent of encoding.
2. For binary, the first server message is schema. It binds matchId, immutable release and typed field descriptors to this connection. Check the expected match and release before accepting state. A generated client can compare descriptors against its bundled definitions. Never infer a schema from game ID alone. Close on incompatibility; do not restart as JSON.
3. Read state with tick, processedAck, optional ack and the recipient's view. Subsequent binary messages can omit matchId. Restore it from schema. The first state carries the complete round baseline for games using Round. Replace this baseline whenever round appears. Merge its fields into each independent view. A reconnect sends the schema and baseline again.
4. Send input with seq and payload. Start at processedAck + 1. On reconnect wait for the first state and replay the retained suffix above its processedAck in order. A sequence_gap error includes expectedSeq. Signal and reaction have no sequence number and may specify teamOnly.
5. Leave resigns. A disconnect permits recovery. Finished carries status and can include a player result. Observers receive public projections only. Binary clients see spectatorView as the observer's top-level projection. Arena removes this nested duplicate from player packets.

Client frames are limited to 16 KiB. JSON uses lower camel case and lowercase kinds. This is the original JSON contract, independent of ProtoJSON. Lobby HTTP and launch context stay as before. The rules guest ABI (`mauri:match-rules@1.0.0`) carries MessagePack `list<u8>` for map reads, init config, advance events, view, save and restore. Payload schemas follow the JSON data model selected by the game release.

## Two cumulative input cursors

| JSON | Protobuf | Meaning |
| --- | --- | --- |
| processedAck | processed_ack, field 25 | Last contiguous input consumed by the current simulation, including rule-level no-ops |
| ack | ack, field 8 | Last contiguous input covered by a committed recovery image or final result |

An example live frame can contain processedAck 84 and ack 60. Show the view,
release flow-control slots through 84 and keep commands 61 onward for replay.
If a replacement owner starts at 60, replay from 61. If the same owner still
has 84, replay only from 85. Re-read both cursors on every connection.
A fresh page lacks the old in-memory replay history. A crash can therefore
lose visible progress. Even successful replay can change simulation timing.

Live abort-only matches omit ack and need no durable replay buffer. Local
practice also has no persistent cursor. Spectators have no input stream.
Older hosts that only supply ack use it for both cursors. Upgrade clients
before switching hosts, particularly for abort-only games.

Browser onAck reports processing. onSavedAck reports persistence when present.
Both callbacks may repeat. A client may have 32 commands waiting for processing
and retain up to 512 commands total. During a long replay or a database stall
sendInput can return false. Retry actions or retain the latest continuous
control. Neither acknowledgement is a network-only latency measurement.

## Author a game schema

Set multiplayer.wireSchema in game.json. The CLI copies it into the hashed release manifest. Changing the schema produces a separate release. Existing matches keep their original mappings. For example, a two-player counter can use

```json
{
  "Input": {"amount": [1, "sint32"]},
  "View": {"count": [1, "uint32"]},
  "Round": {"score": [1, "uint32[]"]},
  "Result": {"winner": [1, "uint32?"]}
}
```

Generate the exact game messages with `node cli/match.mjs proto examples/tele-pong > game.proto`. Compile both files with your language's Protobuf tooling. The Frame fields payload, view, round and result contain serialized game.Input, game.View, game.Round and game.Result respectively. Round is optional and its field names must be disjoint from View. The wire contains numeric tags and typed values. Field names travel once in the schema handshake. Keep numbers stable and avoid reusing removed numbers.

Each field declaration contains a positive Protobuf number and a type. Use uint32, uint64, sint32, sint64, float, double, bool, string or a named record. Use finite numbers. Arrays append [] and nullable values append ?. A list wrapper holds repeated values at field 1 with packed numeric elements. A nullable wrapper holds an optional value at field 1. An empty nullable wrapper means explicit null. Omitted fields stay absent. These wrappers preserve empty collections, nested arrays and nullable elements. The envelope represents a null terminal result with null_result.

Include every possible input, result and projected field, including public spectator variants. Undeclared fields fail encoding. Publication checks schema structure and initial projections. Exercise later phases in game tests. Schema limits are 32 KiB, 64 messages and 24 nested value levels. No uploaded code runs in the transport.

JS returns bigint outside the safe Number integer range. Supply bigint for large integer inputs. Use strings for large IDs shared with ordinary JSON clients. The [protoc fixture](../sdk/wire/state.hex) covers integer boundaries, explicit null, false, packed scores and a round baseline in Rust and JS. The PostgreSQL test combines binary and JSON players with a binary observer.

## Direct WebTransport for ordered matches

A trusted host can supply `wtUrl` (an exact HTTPS URL ending in `/wt/{matchId}`)
alongside `wsUrl`. For loopback development only, `wtPin` carries the base64
SHA-256 certificate digest. Only the host controls these fields. Never use a
query parameter or an invitation to select the ticket destination.

The client opens one bidirectional HTTP/3 stream and offers one byte: 2 for
Protobuf (`auto`, with JSON selection still allowed unless strict), 1 for JSON,
or only 2/3 under `encoding: "protobuf"` with JSON selection rejected. The server
replies with the selected byte before authentication. The 1800 ms deadline covers
stream and codec negotiation. Failure before authentication selects WS with the
same encoding choice and suppresses new QUIC probes for 60 seconds. On a broken
established stream, refresh the admission context where supported and replay only
unacknowledged inputs.

Each message has a big-endian u32 length and the unchanged Protobuf or UTF-8
JSON payload. Client inputs are limited to 16 KiB and server payloads to 8 MiB.
Zero is a heartbeat echoed by the client. A server control word 0x80000000
plus a 16-bit close code ends the session. Match commands, delta chains and
final results all need ordered delivery. Independent replaceable snapshots
can use the separate real-time session adapter. Absolute match inputs can also use the option below.

### Latest position inputs

Use `connectMatch({inputDelivery:"latest", ...})` only for absolute, replaceable
targets. All `sendInput` payloads of that game must have this property. Buttons,
increments and discrete events must not be sent as positions. The manifest
must independently permit this mode. A non-spectator can offer byte 3 on the
bidirectional stream. Reply 3 selects binary plus datagrams. Replies 2 and 1
select the ordinary ordered protocol (`encoding: "protobuf"` rejects reply 1).
A client must reject unsolicited 3.
Authentication, state, deltas, signals, leave and final results remain reliable.

After initial state, one datagram contains a single raw binary Input envelope
(no length prefix, at most 1000 bytes). Its nonzero uint32 sequence increases
without wrapping. It is independent of the reliable replay cursor. Missing
numbers are normal. The receiver keeps one newest target per authenticated
connection, ignoring duplicates and older samples. On a tick Arena consumes
at most one target per seat and passes an input event with `sampleSeq`.
Live snapshots trigger a separate four-byte big-endian datagram containing
the highest applied sample sequence. The acknowledgement can supersede
skipped targets and makes no claim about checkpoint persistence.

The browser marks callbacks `onInputSent(seq,"latest")` and `onAck(seq,"latest")`.
Only the most recent unacknowledged target is retried after 100 ms of silence.
On reconnection the last target is restored even after acknowledgement, using
the new transport's sequence space. WebSocket and JSON continue to use the
reliable command protocol. The SDK never sends a ticket in a datagram.

### Initial sequencer for private duels

In Protobuf v1 the signals `ready` and `ready-direct` may include an
integer cost in `tick` (1–10000, absent if no sample). This field has
no simulation meaning until authority is assigned. At tick zero, generation
one, choose the second seat only when both supplied a cost and the second
saves strictly more than three units and 15% of the first seat’s cost.
Direct transport still requires two explicit opt-ins. No offer, ICE or
control sample confers authority. See [distributed sessions](distributed-network.md).
