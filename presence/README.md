# Multiplayer presence

Use one authoritative Source per NATS subject prefix. All replicas follow the same prefix. The host authenticates the visit, assigns an opaque subject and instance, and calls set only on a state change. Remove the visit on departure or replacement. The expiry is in Unix seconds. Never send raw credentials or names. Keep authority and replica clocks synchronized.

Run Source::publish and Replica::follow once each in their respective processes with a private broker, a shared prefix and a high-entropy signing key. Use a dedicated account or subject ACLs and encrypted transport across hosts. HMAC authenticates frames among key holders and does not encrypt data. Only the authority should be granted publish access to the events subject. The authority also needs its snapshot subscription and permission to reply to authenticated inboxes. Replicas subscribe to events and their inboxes and publish snapshot requests.

A watch receiver signals that the subject may have changed. Subscribe before reading visits and read again on a notification. An empty set means no authorization, including during recovery. Validate the session and application policy separately. Do not infer a durable audit log from these notifications.

Revisions are scoped to a process UUID. The follower subscribes before loading a signed snapshot. It discards duplicate revisions, invalidates on a gap, a different process, or a lost connection, and reconciles after a 15-second pulse timeout. A process pulse every five seconds carries the current revision. A dropped final change can stay invisible until the next pulse. Snapshots must fit one broker payload. Partition the authority by prefix before exceeding this limit.

Run cargo test --locked. For the fault test point PRESENCE_TEST_NATS at a disposable loopback NATS server and run cargo test --locked restore_and_expire -- --ignored.
