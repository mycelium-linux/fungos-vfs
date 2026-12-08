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

## Canonical Mycelium ACL projection

The optional `mycelium` feature adds `MyceliumGrantAuthorizer`, which consumes
the canonical signed `mycelium_peer_protocol::AccessRecord` grant and its
revocation tombstones. It does not allocate identities, UIDs/GIDs, groups, or a
second ACL store.

```text
--mycelium-grant <grant+revocations.json>
--mycelium-issuer <hex public key>   (repeatable)
--principal <signed grant principal>
--tenant <fleet:<id> or <id>>
--workload <role in the signed grant>
```

Each request re-reads and verifies the document, so an expiry, revocation,
missing file, malformed signature, unknown issuer, wrong principal, wrong fleet,
or wrong workload denies the next read (including a held handle). The canonical
`AccessStatement::resource_decision` is used with:

```text
vfs:desktop/<namespace>[/<path>]
```

`viewer` allows `List`/`Read`; `editor` and `owner` allow all VFS operations;
unknown roles deny. A `team:` scope is not a VFS resource selector: without an
explicit `vfs:desktop/...` selector, access is denied. Signed `unix_ids` are
ownership metadata, never authorization; the authorizer has no UID/GID input.

Local-owner mode remains explicit and separate: no `--principal`/`--tenant`
selects `LocalOwnerAuthorizer`, not a remote grant.

### Live identity audit (read-only)

On Agora at the time of this work:

```text
local user: uid=1000(ajmwagar) gid=1000(ajmwagar)
managed 3000..5999 accounts: none
/etc/mycelium/access.json: absent
/var/lib/mycelium/access/evidence.json: absent
mycelium-host-access.timer/service: inactive
SSH: trustedusercakeys=/etc/ssh/mycelium/user_ca.pub
     revokedkeys=/etc/ssh/mycelium/revoked.krl
     principal file: /etc/ssh/mycelium/principals/mames
     passwordauthentication yes; permitrootlogin prohibit-password
```

No live account, sudoers, PAM, SSH config, grant, or KRL was changed. There is
no live managed ACL to project on this host yet; the tests use a signed
fixture generated through the canonical Mycelium types. The separate
`wa-file-acl-share` / Loam PR #234 surface is an application-level
owner/editor/reader ACL, not the canonical Mycelium resource-grant authority;
it must not become a second VFS authority.
