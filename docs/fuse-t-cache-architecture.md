# FUSE-T pull-through cache architecture — 2026-12-07

## Scope and platform boundary

This is the Linux fixture/source-audit slice for the architecture requirement.
Studio SSH was unavailable (`Connection reset by peer`), so no Studio PID was
sampled, no Studio mount was changed, and none of the Linux numbers are claimed
as macOS/FUSE-T measurements. The existing OS mount options are unchanged.

## Source audit before change

The installed Studio lineage is PR24 `ed3392c`. The current branch starts from
PR24 `0635430`, which includes stable mtimes, atomic replace-on-rename, and the
cache-role write refusal. The old paths still had:

- `State::handle()` returning one mount-wide generation handle for every open.
  It did not pin the path's version/CID.
- `State::data()` doing `vfs.get(path)` and `get_or_hydrate(path)`; a local
  object was trusted without re-checking its digest, and an immutable CID had no
  first-class local-verified path before the network.
- `State::direct_children()` calling `vfs.list(prefix)` on every readdir, which
  materializes every descendant row for one directory enumeration.
- 1-second attribute TTL and no readdir cache. The mtime-freeze fix from
  `f798102` is present in the current branch; `ed3392c` lacked it.

## Implemented slice
### Exact `ed3392c` lines/operations

At `ed3392c`, `lookup` (main.rs:464–515) and `getattr` (518–545) each did one
`state.entry()` → `vfs.file()` SQLite lookup; `open` (594–611) did another;
`read_at` (342–347) called `data()` which called `vfs.get()`; `readdir`
(732+) called `direct_children` (363–380), whose `vfs.list(prefix)` materializes
every descendant row. `seed_namespace` (210–217) scans the whole namespace once
at mount. `statfs` (1011+) is one `statvfs`; xattr had no handler. The 1-second
`ttl()` was the only metadata cache. None of those paths performed a global
refresh on each read, but readdir was operation-amplifying and attributes were
not pinned/versioned.


- `--cas PATH` explicitly selects the shared persistent CAS.
- Open handles are per-open tokens (not the mount generation) pinned to the
  entry's `version` and `content_id`. Reads use the pinned CID; a replace or
  remote edit does not retarget an already-open descriptor.
- `local_verified(cid)` reads the local CAS and re-hashes before returning it.
  It is checked before the hydrator. A missing/corrupt local object is a miss,
  not a successful read.
- `Vfs::hydrate` now uses `ContentStore::put_verified`, which atomically replaces
  a damaged existing object with a temp-file rename.
- A verified cold miss is published into the shared CAS once; subsequent reads
  hit `local_verified` and do not call the hydrator.
- `readdir` results are cached per prefix and invalidated from the durable VFS
  `changes` cursor. The cache has a 30-second reconcile bound for missed events.
  It does not perform a global namespace refresh.
- Existing atomic-replace and stable-mtime code is preserved.

The Unibus hydrator now has a per-authorised-CID singleflight: concurrent cold
callers wait on the leader's verified result instead of issuing duplicate
fetches. Not implemented in this slice: a process-wide Unibus advisory
subscription, cross-process coordination, and macOS FUSE-T cache-option tuning.
The mount mutex also serializes a cold miss within one mount. Those remaining
cross-process/platform pieces need the Studio process/network counters that
were unavailable.

## Tests

```text
cargo test -p fungos-vfs-fuse --features fuse
13 passed
```

Relevant tests:

```text
an_open_handle_keeps_the_version_it_opened ... ok
a_missing_or_corrupt_local_object_is_not_a_verified_hit ... ok
readdir_cache_is_invalidated_from_the_change_cursor ... ok
replacing_an_existing_target_keeps_its_path_and_advances_its_version ... ok
```

```text
cargo test -p fungos-vfs --lib store::tests
2 passed
```

## Benchmark

`scripts/fuse-perf-bench.sh` builds a disposable 5,000-file/50-directory VFS,
mounts a supplied binary with its own CAS, and reports idle CPU, cold/warm
traversal, distinct metadata reads, repeated root readdir, FUSE-process CPU,
DB `rchar`, and network bytes (zero without a hydrator).

Baseline `0635430`: `89eb463110e8f6b6f260a3fe64bc0ef195eb33a3d8eab965906b85f7b05ce20f`  
Patched: `2c6651c11c41cb3f7d8cf5bb6de8745d18ed45ebee7b3451627320a9f6999fa5`

```text
baseline:
idle_2s fuse_cpu_ticks=0 db_rchar_delta=0
find_cold=0.07s find_warm=0.06s
stat1000_distinct elapsed=3.25s fuse_cpu_ticks=6 db_rchar_delta=52829
readdir100_bulk elapsed=1.11s fuse_cpu_ticks=80 db_rchar_delta=32839

patched:
idle_2s fuse_cpu_ticks=0 db_rchar_delta=0
find_cold=0.04s find_warm=0.00s
stat1000_distinct elapsed=3.24s fuse_cpu_ticks=5 db_rchar_delta=52829
readdir100_bulk elapsed=0.31s fuse_cpu_ticks=1 db_rchar_delta=32744
```

The repeated root readdir improves from 80 to 1 FUSE CPU tick in 100 calls
because only the first call scans; later calls use the change-cursor-backed
directory cache. Metadata reads remain one local SQLite lookup per distinct
path, and no hydrator is configured in this fixture (`network_bytes=0`).

Disposable Linux latency samples (Python caller overhead included; 5,000 distinct
files, 1,000 repeated reads):

```text
baseline 0635430:
stat  p50=0.0268 ms p95=0.0396 ms max=0.6508 ms
read  p50=0.1009 ms p95=0.1421 ms max=0.5143 ms

patched:
stat  p50=0.0256 ms p95=0.0387 ms max=0.2200 ms
read  p50=0.1136 ms p95=0.1579 ms max=0.3939 ms
```

These are Linux/FUSE3 fixture numbers, not macOS FUSE-T measurements. The read
path was not made faster in this slice; it now rejects unverified local bytes and
pins the descriptor's CID.

## Invariants preserved

- ACL/mode handling is unchanged; no ACL or device changes were made.
- Dirty write buffers remain in `pending`; release writes the pinned handle's
  inode path as before, and atomic replace-on-rename remains available.
- Pinned and unsynced content is never evicted by this slice.
- Shared CAS path is explicit when `--cas` is supplied.
- No whole-namespace refresh is triggered by metadata or read operations.
