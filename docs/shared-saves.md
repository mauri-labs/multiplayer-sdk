# Shared saves

[`multiplayer_server::shared_save`](../server/src/shared_save.rs) stores shared
save snapshots for one trusted coordinator. Each save has a durable member list,
at most one writer, and one committed snapshot. The module is a local
filesystem primitive in the `multiplayer-server` crate and needs no Cargo
feature.

## Public API

Save and member identifiers are nonzero `u64` values. Snapshot contents are
opaque bytes. Every `SharedSave` method returns `Result<_, Error>`.

### Types

| Type | Contents |
| --- | --- |
| `Limits` | `max_bytes` per snapshot (1 to 1,048,576), `max_members` per save (1 to 256), and `max_saves` per directory (1 to 4,096). |
| `SharedSave` | The coordinator handle. Methods take `&self`, so threads can share it through an `Arc`. |
| `Holder` | `save`, `member`, and `generation`. Identifies one writer session. |
| `Opened` | `holder`, the committed `version`, and the committed `snapshot`. |
| `Committed` | `version`, the save's current `generation`, and `snapshot`. |
| `Receipt` | `save`, `member`, `generation`, and the final `version` of a closed session. |
| `Error` | `Error::Reject(Reject)` or `Error::Io(std::io::Error)`. |

### Methods

| Method | Behavior |
| --- | --- |
| `open(path, limits)` | Validates `limits`, creates the directory if needed, takes the owner lock, loads every record, and fences any leftover writer. |
| `grant(save, member)` | Adds a member durably. The first grant creates the save. Repeating a grant succeeds without writing. |
| `revoke(save, member)` | Removes a member durably. If that member is the writer, the same write clears the writer and advances the generation. Revoking an absent member succeeds without writing. |
| `start(save, member)` | Requires a current grant and no active writer. Persists a new generation and writer, then returns `Opened`. |
| `store(holder, expected, snapshot)` | Replaces the snapshot if the holder is live and `expected` equals the committed version. Returns the new version. The writer stays active. |
| `close(holder, expected, final_snapshot)` | Ends the session and records a `Receipt`. With `Some(bytes)`, it also stores those bytes under the same version check. With `None`, it keeps the current snapshot and ignores `expected`. |
| `fence(save)` | Clears an active writer, advances the generation, and returns it. With no active writer, returns the current generation unchanged. |
| `committed(save)` | Returns the last committed snapshot. An unknown save reads as version 0, generation 0, and empty bytes. |

A new save starts at version 0 with an empty snapshot. Each stored snapshot
increments the version by one. `Committed.generation` is the save's latest
generation, which also advances on `start`, `fence`, revocation of the writer,
and crash recovery.

### Rejections

| `Reject` | Meaning |
| --- | --- |
| `Busy` | Another `SharedSave` owns the directory, or the save already has a writer. |
| `Stale` | The holder does not match the live writer or a replayable close receipt. |
| `Forbidden` | The member has no grant at `start`, or a revoked member replays a close. |
| `Conflict` | `expected` differs from the committed version. |
| `Invalid` | A limit is out of range, a save identifier is 0, `grant`, `revoke`, or `start` receives member 0, or a snapshot exceeds `max_bytes`. |
| `Exhausted` | The save or member limit is reached, or a version or generation counter would overflow. |
| `Malformed` | Storage is invalid, the handle has failed after a persistence error, or the internal mutex is poisoned. |

## Example

This function compiles in a crate that depends on `multiplayer-server`.

```rust
use std::path::Path;

use multiplayer_server::shared_save::{Error, Limits, Receipt, SharedSave};

pub fn save_session(dir: &Path, save: u64, member: u64) -> Result<Receipt, Error> {
    let saves = SharedSave::open(
        dir,
        Limits {
            max_bytes: 64 * 1024,
            max_members: 8,
            max_saves: 128,
        },
    )?;

    // The caller has already authorized this member for this save.
    saves.grant(save, member)?;
    let opened = saves.start(save, member)?;
    let version = saves.store(opened.holder, opened.version, b"checkpoint")?;
    let receipt = saves.close(opened.holder, version, Some(b"final"))?;

    assert_eq!(saves.committed(save)?.version, receipt.version);
    Ok(receipt)
}
```

A long-running coordinator should keep one `SharedSave` open for its lifetime.
Use a dedicated directory that holds nothing else. `Error` implements `Debug`
and converts from `Reject` and `std::io::Error`. It does not implement
`Display` or `std::error::Error`, so map it explicitly when propagating into
another error type.

## Authority

The coordinator that holds `SharedSave` has full authority over the directory.

- Callers decide who may join before calling `grant`. The module only enforces
  the grants it has recorded.
- `start` checks that the member is currently granted.
- `store` and `close` load the record named by `holder.save` and recheck that
  the member and generation match its live writer and that the member is still
  granted. `close` first checks for a replayable receipt.
- `Holder` is a plain value with public fields. The coordinator must bind each
  request to an authenticated member and keep holders on the trusted side.
- `committed`, `grant`, `revoke`, and `fence` perform no caller authorization.
  Expose them only through coordinator logic.
- Snapshots are private coordinator records. Do not send them to unauthorized
  seats or standbys.

## Single owner and contention

`open` takes a nonblocking exclusive lock on `owner.lock`. A second live opener
of the same directory fails immediately with `Busy`. Dropping the handle
explicitly unlocks the file, including when recovery fails during `open`.

Within one handle, a mutex serializes every operation. When several granted
members call `start` on the same save, one receives a holder and the others get
`Busy`. The same member also gets `Busy` while that writer is active. Different
saves can each have their own writer.

Writer identity is a durable generation that only increases. `start` persists
the new generation before returning the holder. Once the writer is closed,
fenced, or revoked, the old holder can no longer store.

## Integrity and durability

Each save is stored as `<16 lowercase hex digits>.bin`. The record uses the
`SHSV` magic and format version 1, and holds the generation, version, grants,
snapshot, optional writer, and optional close receipt.

A mutation is written to a sibling `.pending` file, synced, renamed over the
`.bin` file, and followed by a directory sync. Only then does the in-memory
state change and the call succeed. Grants, the writer, the snapshot, and the
receipt for one save therefore change together.

Any of the following conditions makes `open` reject the entire directory with `Malformed`.

- an unexpected or non-UTF-8 file name, or a recognized entry that is not a
  regular file;
- more saves than `max_saves`, or a record larger than the configured limits
  allow;
- a wrong magic or format, unknown flags, truncation, or trailing bytes;
- zero, duplicate, or unsorted member identifiers, or counts and payloads above
  the limits;
- an inconsistent writer or receipt, such as a writer who is not granted.

If writing, syncing, or renaming fails, the call returns `Error::Io` and the
handle is marked failed. If the directory sync fails, the call returns
`Malformed` and the handle is also marked failed. Later operations on that
handle fail with `Malformed`, except that `grant`, `revoke`, and `start` still
reject member 0 with `Invalid`. Drop it and reopen to learn which state is
durable.

## Close and retries

`close` commits the optional final snapshot and releases the writer in one
write. Repeating `close` with the same holder returns the original receipt and
ignores the new `expected` and `final_snapshot` arguments. Replay remains
available across restarts until a later `start` advances the generation.

`store` has no retry receipt. Retrying a successful `store` with the same
`expected` returns `Conflict`.

## Revocation

`revoke` removes the grant durably. Revoking the active writer also fences that
writer in the same record update, so later `store` and `close` calls from the
old holder return `Stale`. The last committed snapshot is kept, and another
granted member can start a newer generation.

Revoking a member who is not the writer leaves the current writer in place. If
the revoked member had already closed, replaying that close returns `Forbidden`.
Granting the member again restores that replay while the generation is
unchanged. A fenced writer session is never restored by a new grant.

## Restart and recovery

The operating system releases the owner lock when the process dies. On the next
`open`, every save that still has a writer is fenced: the writer is cleared and
the generation advances before `open` returns. Committed snapshots and grants
survive. A holder that was still writing before the restart is `Stale`. A
holder that had already closed can still replay its close receipt.

Dropping `SharedSave` does not close active writers, so a clean shutdown also
fences them on the next `open`. Recovery fences one save at a time. If `open`
fails partway through, the saves already fenced stay fenced and a later `open`
fences the rest.

Leftover `.pending` files are ignored. They are never used to replace or repair
a `.bin` record. The next write to that save overwrites its `.pending` file.

Dropping a `Holder` does nothing. If a writer is lost while the coordinator
keeps running, call `fence` after detecting that loss. `fence` clears whichever
writer is currently active, so the coordinator must confirm that the lost
session is still the active one before calling it. There are no leases,
timeouts, or background checks.

## Limitations

- **Local scope.** This is one coordinator on one local filesystem. It is not a
  distributed or cross-region lock service, and it does not replicate data.
- **Trusted directory.** Contenders must use the same local volume and must not
  delete or replace `owner.lock`. Anyone who can write the directory can alter
  saves. `owner.lock` is opened before its file type is checked.
- **Structural checks only.** Records have no checksum, signature, or
  encryption. Corruption that preserves the layout can go unnoticed, and the
  save identifier is taken from the file name.
- **Filesystem requirements.** The platform must support file locking, atomic
  replacement by rename, and opening and syncing a directory. `File::open` on a
  directory fails on Windows. `File::try_lock` requires Rust 1.89 or later.
  Creating the directory does not sync its parent.
- **Holder scope.** A `Holder` carries no directory identity. Keep each holder
  with the `SharedSave` that issued it.
- **Inspection.** There is no API to list saves, list members, or ask whether a
  writer is active.
- **Uncertain failures.** After a failed directory sync, the new record may
  already be in place even though the caller saw an error.
- **Fixed capacity.** There is no API to delete a save. Revoking every member
  leaves the record in place. When the directory is full, `revoke`, `start`,
  `store`, `close`, and `fence` on an unknown save return `Exhausted`.
- **Limits on reopen.** Reopening with smaller limits fails with `Malformed` if
  any stored record exceeds them.
- **Blocking I/O.** Operations are synchronous and share one mutex across all
  saves. Every record is held in memory.
- **Snapshot contents.** The module does not validate game state, keep history,
  or merge concurrent edits. An empty snapshot is accepted.
- **Integration.** No other server module calls `shared_save`. Authentication,
  transport, loss detection, and stopping the simulation after the last close
  are the caller's responsibility.

## Tests

Run the checks from the repository root.

```sh
cargo test --locked --manifest-path server/Cargo.toml --lib shared_save::tests
cargo test --locked --manifest-path server/Cargo.toml --lib shared_save::tests::revoke_fences_writer_and_restart_accepts_another_member -- --exact
cargo test --locked --all-features --all-targets --manifest-path server/Cargo.toml
```

The unit tests cover versioned stores and closes, concurrent starts, the owner
lock, explicit fencing, revocation, restart fencing, receipt replay, leftover
`.pending` files, and malformed or oversized storage. `duplicated_descriptor_does_not_delay_handoff` runs only on Unix.
Restart tests drop and reopen the handle in the same process. The wider
acceptance scenario is in [distributed testing](distributed-testing.md#fault-privacy-zero-polling-and-load).
