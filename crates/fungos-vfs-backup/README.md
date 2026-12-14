# fungos-vfs-backup continuation semantics

This crate is an orchestration layer over existing primitives:

- VFS snapshot: `Vfs::snapshot()` plus `Vfs::content()`
- Records snapshot: SQLite `VACUUM INTO`
- durable objects: existing `R2Replica`
- encryption: AES-256-GCM with an independent key file
- canonical continuation state: the Records `meta` table

It is not a new storage or sync engine.

## Consistent cut

A checkpoint is a **boundary**, not a transaction spanning VFS and Records.
Each store's snapshot is internally consistent:

- VFS carries its own `SyncCursor` watermark.
- Records is a SQLite snapshot with `integrity_check=ok`.

The manifest's `cut` records both and states `cross_store_atomic=false`. There
is no claim of cross-store ACID. A caller that needs a cross-store transaction
must implement and prove that protocol; this crate does not pretend the
checkpoint is one.

## Pointer commit

`create --continuation` writes a pointer in the canonical Records `meta` table
under `fpl.backup.continuation.v1`:

```json
{
  "schema": "fpl.backup.continuation.v1",
  "generation": 2,
  "previous_backup_id": "blake3:...",
  "backup_id": "blake3:...",
  "content_ids": ["blake3:..."],
  "cut": { "kind": "checkpoint-boundary", "cross_store_atomic": false, "...": "..." }
}
```

Before the pointer transaction, and again inside it immediately before the
write, every ciphertext named by the manifest is fetched and:

1. hashed against its ciphertext ContentId; and
2. decrypted and hashed against its plaintext ContentId.

A pointer therefore names content this worker has just verified. If any object
is missing, corrupt, or under the wrong key, no pointer is committed.

The write uses SQLite `BEGIN IMMEDIATE`, `synchronous=FULL`, and a generation
compare-and-swap. A stale worker (`--expect-generation` lower than canonical
Records) is fenced. A same-backup replay is an idempotent no-op. There is no
outbox in this increment: the continuation pointer is local canonical state,
not a delivery event. Records' own sync/outbox path is not repurposed or claimed.

The pointer is only as durable as the canonical Records file. This increment
does not replicate that file to another store. If it lives only on a disposable
VM disk, losing the disk loses the pointer; canonical Records must be on durable
storage (or synced by its existing owner) before continuation can resume a
replacement worker.

## Crash recovery

- crash before the pointer: previous pointer remains; new objects/manifest are
  unpointed orphans.
- crash during the pointer transaction: SQLite rolls back; previous pointer
  remains.
- crash after commit: new pointer remains; `resume` restores the new checkpoint.

`resume` reads the pointer from canonical Records and restores that checkpoint
into fresh storage. No cron, sleep, or background daemon is required.

## Orphan staging

The Records `VACUUM INTO` is staged under `.fpl-backup-staging/<pid>-<nonce>`.
A normal return removes it. A killed process leaves it; the next `create`
removes directories whose owning PID no longer exists.

Remote S3 objects that were uploaded before a crash are content-addressed and
idempotent. They are left unpointed; this increment does not list/delete the
bucket. Bucket lifecycle policy is the operator's boundary.

## Commands

```sh
fungos-vfs-backup create ... --continuation
fungos-vfs-backup resume --records-db ... --vfs-root ... --records-out ...
```

`create` without `--continuation` keeps the earlier create-only behavior.
