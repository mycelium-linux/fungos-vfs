# FUSE-T range/verified-identity follow-up — 2026-12-07

Status: local follow-up branch; not landed because the authorized GitHub key is
read-only. Linux/FUSE3 fixture only; no macOS claim.

## Why

The previous cache slice avoided a network fetch on a warm CID, but a FUSE read
still called `Vfs::content`, which read and hashed the whole immutable object on
every request. A 64 MiB CAD/video object therefore cost a full object read and
BLAKE3 pass for one 64 KiB page.

## Change

- `ContentStore::object_identity` exposes a cheap identity tuple:
  device, inode, size, and mtime. This is not a replacement for the digest; it
  only says whether a prior digest verification is still valid.
- `Vfs::content_identity` and `Vfs::content_range` expose the identity and a
  bounded local-CAS range read.
- `State::local_range` verifies the digest on the first access (or when the
  object identity changes), then reads only the requested range. A replacement,
  truncation, or in-place corruption changes the identity and forces another
  full verification; a corrupt object is never returned.
- `State::pinned_read` uses the verified range path. Open handles still pin the
  version/CID; the range path cannot retarget an open descriptor to a newer path.
- `ContentStore::put_verified` remains the ingestion/publish verification point.
  No ACL, eviction, dirty-buffer, or pinned-content policy was changed.

## Tests

```text
cargo test -p fungos-vfs --lib store::tests
3 passed
cargo test -p fungos-vfs-fuse --features fuse
14 passed
```

Range/identity cases:

```text
a_range_read_is_bounded_and_identity_changes_with_replacement ... ok
a_verified_identity_reads_ranges_without_trusting_a_later_corruption ... ok
an_open_handle_keeps_the_version_it_opened ... ok
```

## Large immutable-object benchmark

Fixture: private 64 MiB object in a disposable VFS; 100 random 64 KiB reads via
`pread`; same Linux host, same FUSE path, separate mounts.

| Binary | p50 | p95 | max | wall |
|---|---:|---:|---:|---:|
| baseline `0635430` | 45.79 ms | 56.84 ms | 60.43 ms | 4.66 s |
| range/identity follow-up | 0.0845 ms | 0.1122 ms | 64.70 ms | 0.09 s |

The first access still performs a full verification (the max includes it).
Subsequent random reads use the verified identity and bounded range. FUSE process
RSS stayed approximately 1.5–1.6 MiB in both runs.

## Remaining explicit gaps

- No cross-process hydration lock yet. Singleflight is process-local in
  `UnibusHydrator`; cross-process coalescing needs an existing store lock with a
  bounded waiter and crash recovery.
- No controlled mock-Unibus network-counter/offline-warm test was run.
- No macOS FUSE-T canary or deployment was performed.
- ACL-negative/revocation tests are absent from this branch; no ACL behavior was
  changed.
