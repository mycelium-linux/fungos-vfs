# Content and snapshot authorization — increment 1

Date: 2026-12-06. Task: `mycelium-qfsm`. Parent epic: `mycelium-7d68`.
Status: **bounded first increment; no production cutover.** Review PR:
https://github.com/mycelium-linux/fungos-vfs/pull/17. The matching VFS
coordination note is
`fpl/architecture/decisions/2026-12-06-qfsm-content-snapshot-authorization-inc1.md`
(`blake3:205bbc9390ef543f73d0a805c9e52f3a58acba1b4761d37875734a04623b799c`).

This is the storage-enforcement half of the federated resource-sovereignty ADR
(`fpl/architecture/decisions/ADR-2026-12-05-federated-fleet-identity-resource-sovereignty.md`)
and the inc-1 grant contract (`2026-12-06-resource-grant-contract-inc1.md`).
It consumes an authorization decision. It does **not** issue identity, fleet
membership, grants, roles or revocations, and it adds no second CAS or ACL.

## The boundary

A content id is a storage address, not a capability. A path is the thing a
resource grant can name. A snapshot replaces a whole namespace, so it is a
namespace/tenant decision, not a path decision.

The seam is `fungos_vfs::authz`:

```text
AccessContext     principal, optional tenant, namespace, local|remote trust
Operation         List | Read | Write | Delete
AccessDecision    allowed, effective_role, source, reason
PathAccessRequest operation + path + context
VfsAuthorizer     authorize_path / authorize_content / authorize_snapshot
```

`AccessContext.tenant` is opaque. **9vcg/mycelium owns fleet/tenant identity**;
this crate consumes the context and never infers a tenant from a site label,
hostname or path. `AccessDecision` mirrors the inc-1 evaluator shape
(`allowed`, `role`, `source`, `reason`); **5b24 owns grant evaluation**.

The VFS provides two implementations only as boundaries:

- `LocalOwnerAuthorizer` — the local process already has the store open. It
  allows `AccessTrust::Local` and refuses remote contexts. It is not a resource
  grant.
- `DenyAllAuthorizer` — fail closed for a boundary with no decision yet.

## Boundary inventory

| Surface | What it exposes | Status |
|---|---|---|
| `Vfs::content_authorized` | bytes by CID after a path decision | **Enforced** |
| `Vfs::paths_naming_content` | live + historical paths naming a CID | Read-only helper; no bytes |
| `Vfs::content_storage` | bytes by CID, no decision | **Crate-private** |
| `Vfs::get` | path read | Path normalization only; host must authorize the path. Unchanged in inc-1. |
| `Vfs::find_by_content` | path metadata for a CID | Metadata only; **not authorized**; used by the Unibus provider. Next increment. |
| `Vfs::content_ids` | namespace CID list | Metadata only; local maintenance/backup. Next increment if exposed. |
| `Vfs::snapshot` | live namespace entries | Metadata only; sender authorization happens in `serve_sync_authorized`/`stream::serve`. |
| `Vfs::serve_sync_authorized` | ops, snapshot, content to a peer | **Enforced**: snapshot decision + `List` for every delta op path + `Read` before content + one content decision per CID. |
| `Vfs::serve_sync` | unchecked sender answer | **Crate-private/test-only** |
| `Vfs::apply_snapshot_authorized` | whole-namespace replacement | **Enforced** before decode/stage/commit. |
| `Vfs::apply_sync_authorized` | snapshot + delta application | **Enforced**: snapshot decision and entry write/delete paths; delta ops require `Write` (upsert/mkdir) or `Delete` (remove/rmdir) before apply. |
| `Vfs::apply_snapshot`, `apply_sync`, `apply_sync_with` | unchecked application | **Crate-private/test-only** |
| `Vfs::begin_snapshot`, `SnapshotStaging::stage/commit` | streaming staging | **Crate-private**; reachable through `PullClient`/`stream::serve` with a decision. |
| `stream::serve` | framed sender | **Requires context + authorizer**; re-checks snapshot before each entry. |
| `stream::PullClient::attempt` | framed receiver | **Requires context + authorizer**; re-checks snapshot and path writes/deletes immediately before atomic commit. |
| `quic::SyncServer::accept_one`, `pull_over_quic` | QUIC carrier | **Requires context + authorizer** |
| `sync::pull_over_ssh` | ssh carrier | **Requires context + authorizer** |
| `crates/fungos-vfs-unibus::ContentService` | Unibus content fetch/availability | Transport provider; **not per-resource authorized** yet. Next increment. |
| `export_dir` / `ingest_dir` / FUSE | path views | Path-based local views; not CID routes. Next increment if exposed cross-tenant. |
| replica push/verify/receipts | local storage maintenance | **Unchanged**; local owner context; receipts remain durable evidence. |

The unchecked methods are deliberately crate-private so a future CID/blob route
cannot be built on the old "read by CID" shortcut without noticing. Existing
in-tree callers use the local owner context; network carriers now require a
context and authorizer.

The `fungos-vfs sync` CLI still uses `LocalOwnerAuthorizer` because it runs as
the local store owner. That is an operator-trusted path, not a tenant-aware
listener. A host that accepts peers must supply the 5b24/9vcg decision to
`SyncServer::accept_one`, `pull_over_quic` or `pull_over_ssh`. This increment
does not ship a second tenant-aware daemon; it makes the unchecked calls
unreachable from outside the crate.

## Rules this increment enforces

1. **No path, no CID read.** `content_authorized` fails if no live or historical
   path in *this namespace* names the CID. The machine-wide CAS may hold the
   bytes because another root wrote them; that is not access. Identical bytes in
   another tenant are not a grant.
2. **The authorizer sees the naming paths.** A `vfs:<desktop>/<path>` grant can
   be evaluated against a real path. The VFS does not choose a path or infer a
   grant from the CID.
3. **Metadata is an operation.** A metadata-only delta (`content=false`) still
   requires `List` on every op path. A path name and content id are facts about
   a resource and may not leak merely because the bytes were not sent.
4. **Delta apply is an operation.** Upsert/mkdir requires `Write`; remove/rmdir
   requires `Delete`. Normalization, duplicate detection and divergence are
   correctness rules, not authorization.
5. **Snapshots are authorized as a namespace/tenant operation.** The decision
   names the context, session digest, watermark and entry count. The VFS also
   checks `Write` for every entry and `Delete` for every live path the snapshot
   does not keep. A cross-tenant or replayed snapshot is refused before content
   is decoded, staged or committed.
6. **Namespace binding is checked.** `context.namespace` must equal the root's
   bound namespace (`Vfs::namespace`, set with `set_namespace` or the local
   root/`FUNGOS_VFS_NAMESPACE` default). A decision for another namespace is
   denied.
7. **Receiver identity is checked.** A remote context needs a non-empty
   principal and tenant and a non-empty namespace. Missing proof is denial, not
   anonymous access.
8. **Revocation is evaluated at read/apply/commit time.** A previous allowed
   read, delta, or snapshot is not a cached grant. A stream re-checks the
   snapshot decision (and content/entry paths) before the atomic commit; the
   sender re-checks before each entry.
9. **Denial is not deletion.** A denied content read or snapshot does not evict
   bytes, remove versions, delete replica receipts, or change the namespace.
10. **No second authority.** There is no grant table, ACL table, tenant
    registry or revocation store in `fungos-vfs`.

## Tests

`tests/authz.rs` (13 tests):

- guessed CID with no naming path is denied
- path grant allows only content named by that path
- revocation denies an old CID immediately
- denied read preserves content and replica receipts
- sync sender does not pack content after revocation
- metadata-only delta requires `List`
- delta apply requires `Write`
- stale write grant is refused on the next apply
- identical CID across tenants is not a grant
- namespace binding and receiver identity are required
- snapshot write and delete paths are checked individually
- cross-tenant snapshot is refused before the namespace changes
- snapshot replay after revocation is denied

`src/stream.rs` (2 additional tests):

- receiver re-check before atomic commit refuses a snapshot revoked mid-stream
- sender stops sending when the snapshot grant is revoked mid-stream

The existing namespace/sync/QUIC/stream/worktree suites also run against the
same seam; local CLI paths use `LocalOwnerAuthorizer`.

## Fixed vs deferred

Fixed in this increment:

- CID bytes require a path decision; guessed and cross-tenant identical CIDs are
  denied.
- Metadata-only delta responses require `List`.
- Delta apply requires `Write`/`Delete`.
- Snapshot apply requires namespace/tenant + per-entry `Write` + per-removed-path
  `Delete`.
- Namespace binding and receiver/tenant identity are validated.
- Revocation is re-checked during streams and immediately before the atomic
  commit.
- Unchecked content/apply/serve/staging methods are crate-private or test-only;
  the SSH/QUIC/framed/local carriers go through the authorized methods.

Still deferred, not claimed as full enforcement:

- `Vfs::get` (path read) is still path-normalized only; the host must authorize
  the path. This increment protects CID and sync/snapshot boundaries.
- `find_by_content`/availability metadata and `content_ids` are not
  per-resource gated.
- The Unibus content provider (`ContentService`) remains transport-level and
  needs per-request resource context.
- Export/ingest and FUSE/NFS views are path-based and not yet per-request
  authorized.
- The `fungos-vfs sync` CLI still uses `LocalOwnerAuthorizer` as the local
  store owner; a tenant-aware host/listener must supply the 9vcg/5b24 decision.
- Second-node revocation-after-sync proof and the six-node canary are not run.

## Coordination with 9vcg and 5b24

- Resource IDs follow the inc-1 contract: `vfs:<desktop>/<path>`; selectors are
  exact or a bounded `.../` subtree. No wildcard/glob or scope inference here.
- `AccessContext.tenant` is the canonical context from 9vcg, not a site label.
  A missing/unknown tenant is the authorizer's explicit denial, not a guessed
  fallback.
- `AccessDecision` is the projection 5b24's evaluator should return:
  `allowed + effective_role + source + reason`.
- No grant issuer, revocation store or identity record was added.

## Deferred to the next increment

- Wire the real 5b24 grant evaluator at the host/Unibus/Loam/MCP boundary.
- Gate `find_by_content`/availability metadata and `content_ids` if exposed.
- Authorize each delta op path on sync apply.
- Add per-request context to the Unibus content provider, export/ingest and
  FUSE/NFS views.
- Second-node revocation-after-sync proof and the six-node canary
  (`mycelium-kv34`).
