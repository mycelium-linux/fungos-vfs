# FPL Canvas FUSE read regression — 2026-12-07

## Artifact

`vfs://fpl/artifacts/media/canvas/00-base-2560x1440.png`

| Field | Value |
|---|---|
| Size | 744,776 bytes |
| BLAKE3 content id | `blake3:0776c66326397b1112bac9454097ec55952f53f44af1fc83806f1e40d1fe0437` |
| SHA-256 | `b993fad42fe440f3cdb3a654ba4f18a1849081e45b91dc3d4cb8664bfb8f4706` |
| MCP stat | present, version 5, `image/png` |

The exact bytes are committed at
`crates/fungos-vfs-fuse/tests/fixtures/canvas/00-base-2560x1440.png`.

## Failure

The existing `/home/ajmwagar/Desktop/fpl` mount was created by a pre-shared-store
binary. `stat`/`ls` and MCP `vfs_stat` succeeded, while:

```text
sha256sum /home/ajmwagar/Desktop/fpl/artifacts/media/canvas/00-base-2560x1440.png
sha256sum: failed to read input: Input/output error
```

The same failure occurred for every file in `artifacts/media/canvas`. Logical
`fungos-vfs get --output` and MCP stat still succeeded:

```text
b993fad42fe440f3cdb3a654ba4f18a1849081e45b91dc3d4cb8664bfb8f4706
```

This is the old per-root object layout versus the current shared content store,
not missing artifact metadata.

## Fix and regression

`fungos-vfs-fuse` now accepts an explicit `--cas PATH`. This keeps a mount on the
same shared store regardless of the launching service's `HOME` or
`XDG_DATA_HOME`. The regression test writes a legacy root, moves it through the
existing `migrate_storage_with_cas` lifecycle, then reads the exact Canvas bytes
through `State::data`.

```text
cargo test -p fungos-vfs-fuse --features fuse
test exact_canvas_artifact_reads_after_a_legacy_root_moves_to_the_shared_store ... ok
7 passed
```

A fresh mount using the fixed binary and explicit shared store returned the same
SHA-256:

```text
fungos-vfs-fuse --root <fpl> --cas /home/ajmwagar/.local/share/fungos-vfs \
  --mount <fresh-mount> --allow-other
b993fad42fe440f3cdb3a654ba4f18a1849081e45b91dc3d4cb8664bfb8f4706
```

## Production mount limitation

The existing FPL mount was not replaced in this pass. Its service still points at
the pre-shared binary. A user-session restart currently fails before mount:

```text
fungos-vfs-fuse: mount ...: Permission denied (os error 13)
openat("/dev/fuse", O_RDWR) = -1 EACCES
```

`/dev/fuse` was recreated as `root:root 0660`; the live process holds a deleted
old device fd. Recreating the mount therefore needs either the device permission
to be available to the user service or an owned root mount. No ACL or device
mode change was made, and no reboot was performed.

## Cross-node

No off-node copy was available to checksum. The FPL root reports no replicas, its
pending queue contains the old pre-Canvas rows, and both Studio SSH and Studio's
MCP backend were unavailable (`Connection reset by peer`; `18796` refused). The
public OAuth gateway rejects the local backend token. Cross-node durability
therefore remains unclaimed rather than inferred from local metadata.
