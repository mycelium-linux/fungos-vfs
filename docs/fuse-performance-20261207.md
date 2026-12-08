# FUSE metadata/readdir performance RCA — 2026-12-07

## Scope and evidence boundary

The Studio snapshot (PID 76452 on `fungos-vfs-fuse-pr24-ed3392c`, 31.4% CPU;
Finder 29.6%, cloudd 72.9%, launchd 52.4%; 10 GiB swap; 16.1 GiB disk) is a
snapshot, not a causal trace. Studio SSH was unavailable during this pass, so no
Studio process was sampled and no production mount/binary was changed. The
measurements below come from a disposable Linux fixture and the exact PR24
source commit `ed3392c`; they are not Studio measurements.

## Binary/source lineage

- Installed Studio lineage under audit: PR24 `ed3392c`
  (`fuse: scope test-only content import`).
- The repo's later `f798102` adds stable mtimes; installed `ed3392c` does not
  contain it.
- This worktree starts at `ed3392c` and applies only the stable-mtime correction.
- Old PR24 fixture binary SHA-256:
  `9e4336ebba263305b3ec2ed79b0f69a5b41d46502edc618df5c6c2fe9aa98f34`.
- Fixed fixture binary SHA-256:
  `6a89de1bcb1a67b9f8437c8dbb304e6bd53011a45d2560298666c41d2e7a9d1f`.

## Source trace

At `ed3392c`, `crates/fungos-vfs-fuse/src/main.rs`:

| Operation | Path | Database/OS work |
|---|---|---|
| `lookup` | lines 464–515 | one `state.entry()` → `vfs.file()` SQLite `SELECT ... WHERE path=?` |
| `getattr` | lines 518–545 | one SQLite lookup per call |
| `open` | lines 594–611 | one SQLite lookup for a read-only open |
| `read` | lines 342–347 | `data()` → `vfs.get()` (metadata + CAS read) per FUSE read |
| `readdir` | lines 732–? → `direct_children` 363–380 | one `vfs.list(prefix)` SQLite `LIKE 'prefix%'`, scanning every descendant and materializing every `FileEntry` |
| `seed_namespace` | lines 210–217 | one full `vfs.list("")` plus one full `directories("")` at mount |
| `statfs` | lines 1011–? | one `statvfs` syscall |
| attributes | `ttl()` line 459 | 1 second for all entries/attrs |
| xattr | no handler | kernel gets `ENOSYS`; no DB/network work |

No network path is active on the PR24 mount unless `--unibus-config` is supplied.
The reported Studio plist is not being changed here, so this audit makes no claim
about its hydration retries or ACLs.

The source-level defect is `attr()`: it sets `atime`, `mtime`, `ctime`, and
`crtime` to `SystemTime::now()` on every attribute reply. Finder/cloudd/launchd
and editors compare mtimes; an unchanged file therefore appears changed on every
poll. Later PR24 commit `f798102` already replaced this with the entry's
`updated_at_ms`. The backport here also keeps one entry lookup for both size and
mtime instead of querying the same row twice.

## Disposable benchmark

`scripts/fuse-perf-bench.sh` creates a private 5,000-file / 50-directory VFS and
mounts the supplied binary with its own CAS. It reports mtime stability, distinct
metadata operations, root-directory `readdir` amplification, FUSE-process CPU
ticks, DB `rchar`, and explicitly `network_bytes=0` because no hydrator is set.

Fixture results (Linux, 5,000 files):

```text
old ed3392c:
mtime_1=2026-12-07 17:01:49.196...
mtime_2=2026-12-07 17:01:50.310...
mtime_3=2026-12-07 17:01:51.422...
stat1000_distinct elapsed=9.00s user=1.51 sys=3.84
readdir100_bulk elapsed=2.27s user=0.13 sys=0.37
stat1000_distinct fuse_cpu_ticks=13 db_rchar_delta=53682
readdir100_bulk fuse_cpu_ticks=122 db_rchar_delta=33029

fixed stable-mtime:
mtime_1=mtime_2=mtime_3=2026-12-07 17:01:28.084...
stat1000_distinct elapsed=8.95s user=1.59 sys=3.64
readdir100_bulk elapsed=2.09s user=0.14 sys=0.35
stat1000_distinct fuse_cpu_ticks=13 db_rchar_delta=53673
readdir100_bulk fuse_cpu_ticks=114 db_rchar_delta=33085
```

The stable-mtime change fixes the repeated invalidation signal. It does not
claim to remove the 11.4 ms/readdir root scan (114 CPU ticks / 100 reads), which
remains a separate candidate amplification for a large Desktop and is not
changed without an invalidation design. The benchmark's shell CPU is louder than
the FUSE CPU delta; the per-operation DB/readdir counters are the useful part.

## Test

```text
cargo test -p fungos-vfs-fuse --features fuse
running 9 tests
... unchanged_file_has_a_stable_mtime ... ok
test result: ok. 9 passed
```

No Studio mount, service, ACL, cache, reboot, or production data was changed.
