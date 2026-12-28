Keep shared contracts, client codecs and server mechanics here. Keep product
rules, credentials, maps and deployment configuration in consumer repositories.
Update pinned consumer revisions together when contracts change. No registry
publication or release tags before the first portal beta.

Before first launch, replace contracts in place across clients, servers, tests and docs. Remove previous formats, aliases and migration readers. Match sessions use protocol 1 only. First-party games require Protobuf. Arena developers may explicitly negotiate JSON. Preserve WebTransport and WebSocket for server connections. WebRTC DataChannel with Protobuf v1 is an additional peer path only for explicitly approved private unrated matches of 2–8 players. Require all participants to opt in after network address disclosure before exchanging SDP or ICE. Default to the Arena relay and revert to it on withdrawal or failure. Peer transport grants no authority or rewards. Revisit compatibility after launch.

## No polling

Never poll for state changes or work, including long polling, sleep-and-read loops, periodic reconciliation or fallback polling during outages. This applies to clients, servers, SDKs, games and background workers. Treat existing polling as a defect.

Subscribe before taking a snapshot. Use owner events or local notifications, replay from a cursor or resync once after a detected gap. Fail closed when permissions are uncertain. Schedule one-shot actions for known deadlines. Keepalives and simulation ticks must not trigger state queries. Verify zero idle probes, recovery after a lost final event and restart.
