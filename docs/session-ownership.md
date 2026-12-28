# Session ownership

Use the [space cursor](../sdk/browser/space-cursor.js) on each connection. Start a new generation when entering a space or reconnecting, including a return to the same space. Close the old generation first. On a gap, request a single authoritative snapshot and ignore further deltas until the missing range is covered. Keep the identity and authorization checks at the service.

## Reconnect in Node

Run from the repository root.

```sh
node --input-type=module <<'EOF'
import assert from "node:assert/strict";
import { createSpaceCursor } from "./sdk/browser/space-cursor.js";

const cursor = createSpaceCursor();
const first = cursor.begin("demo-space");

assert.equal(first.accept(10), true);
assert.equal(first.accept(9), false);
assert.equal(first.snapshot({ epoch: 1, revision: 4 }), true);
assert.equal(first.delta({ epoch: 1, base: 4, revision: 5 }), "apply");
assert.equal(first.delta({ epoch: 1, base: 6, revision: 7 }), "recover");
assert.equal(first.delta({ epoch: 1, base: 7, revision: 8 }), "ignore");
assert.equal(first.snapshot({ epoch: 1, revision: 7 }), false);
assert.equal(first.snapshot({ epoch: 1, revision: 8 }), true);

first.close();
const next = cursor.begin("demo-space");
assert.equal(first.accept(11), false);
assert.equal(first.delta({ epoch: 1, base: 8, revision: 9 }), "ignore");
assert.equal(next.accept(11), true);
assert.equal(next.snapshot({ epoch: 2, revision: 1 }), true);
assert.equal(next.delta({ epoch: 2, base: 1, revision: 2 }), "apply");
assert.equal(next.rows(11, 1), true);
next.close();

console.log("space cursor example passed");
EOF
```

## Local channel

Enable `loopback-channel` in the [native crate](../native/Cargo.toml) for a local fixture. [Channel](../native/src/channel.rs) uses WebSocket on 127.0.0.1. The channel accepts 32 queued outgoing frames of at most 64 KiB each and rejects incoming messages above 1 MiB. A successful send means the frame was queued. Application acknowledgements belong to the session. Handle a full queue explicitly. Closing allows two seconds for outstanding writes to drain.

## Exclusive writer

[Shared saves](../server/src/shared_save.rs) require one trusted coordinator and a local directory with a stable lock file. Authorize the member before granting access. Persist the generation before returning the writer handle and persist the conditional snapshot before acknowledging it. Close the writer explicitly. A crash releases the kernel lock. Recovery fences the old generation before a new grant. Peers cannot acquire ownership on a timeout. The lock only coordinates processes sharing that local volume.

## Tests

Run the unit tests from the repository root.

```sh
cargo test --locked --manifest-path native/Cargo.toml --features loopback-channel --lib channel::tests
node --test sdk/browser/space-cursor.test.js
cargo test --locked --manifest-path server/Cargo.toml --lib shared_save::tests
```
