# FUSE authorization boundary — 2026-12-08

The mount now has an explicit authorization context and `VfsAuthorizer` check
before cached bytes, open-handle reads, bounded ranges, and path operations.

## Mount modes

- No `--principal`/`--tenant`: explicit **local owner** mode. The process already
  owns the VFS root and mount; `LocalOwnerAuthorizer` allows local access. This
  is not a remote grant.
- `--principal` and `--tenant` together: remote context. The mount uses a
  fail-closed `DenyAllAuthorizer` until the host/ACL owner supplies the canonical
  evaluator. It does not fall back to a CID or local cache.
- `--namespace` binds the mount to the VFS namespace; it defaults to
  `FUNGOS_VFS_NAMESPACE` or the root name.

A CID is never authority. Content authorization is asked about the live and
historical paths in this namespace that name the CID. An unnamed CID is denied
even when the shared CAS contains its bytes.

## Read ordering

```text
path authorization
  -> content authorization for the pinned CID
    -> verified local identity/range cache
      -> network hydration only on a verified miss
```

Authorization is checked on every read, including an already-open cached handle
and a bounded range. There is no allow decision cached across reads. A revoke,
tenant mismatch, missing evaluator, or namespace mismatch therefore denies the
next read rather than serving the old cache.

Open handles still pin the version/CID; replacement and corruption checks remain
in the verified-identity/range path. Atomic replace-on-rename and dirty write
buffers are unchanged.

## Local tests

```text
cargo test -p fungos-vfs-fuse --features fuse
17 passed
```

Includes:

```text
cached_open_handle_is_denied_immediately_after_revocation
guessed_cid_and_tenant_mismatch_are_denied_before_cache
offline_or_missing_authority_is_fail_closed
a_verified_identity_reads_ranges_without_trusting_a_later_corruption
replacing_an_existing_target_keeps_its_path_and_advances_its_version
```

Actual Linux FUSE mounts:

```text
local owner:   read succeeds, size=11, sha256 a0f8512...
remote context: stat/read -> Permission denied (EACCES)
```

Remote mount is fail-closed until an authorized evaluator is wired; no ACL
support is claimed from this repository alone.

The separate ACL owner remains `pi:studio:files-acl`; Loam PR #234 is the
reviewed integration point. A combined FUSE/Loam canary is not claimed here.
