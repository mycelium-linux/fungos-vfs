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
AccessDecision    allowed, effective_role, source, reason
VfsAuthorizer     authorize_content(request) / authorize_snapshot(request)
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
| `Vfs::serve_sync_authorized` | ops, snapshot, content to a peer | **Enforced**: snapshot decision + one decision per content id. |
| `Vfs::serve_sync` | unchecked sender answer | **Crate-private/test-only** |
| `Vfs::apply_snapshot_authorized` | whole-namespace replacement | **Enforced** before decode/stage/commit. |
| `Vfs::apply_sync_authorized` | snapshot + delta application | **Enforced for snapshots**; delta ops are path writes and remain next-increment work for per-path authorization. |
| `Vfs::apply_snapshot`, `apply_sync`, `apply_sync_with` | unchecked application | **Crate-private/test-only** |
| `Vfs::begin_snapshot`, `SnapshotStaging::stage/commit` | streaming staging | **Crate-private**; reachable through `PullClient`/`stream::serve` with a decision. |
| `stream::serve` | framed sender | **Requires context + authorizer** |
| `stream::PullClient::attempt` | framed receiver | **Requires context + authorizer** |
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
   bytes because another root wrote them; that is not access.
2. **The authorizer sees the naming paths.** A `vfs:<desktop>/<path>` grant can
   be evaluated against a real path. The VFS does not choose a path or infer a
   grant from the CID.
3. **Revocation is evaluated at read time.** A previous allowed read is not a
   cached grant. An old CID after a path grant is revoked is denied on the next
   call.
4. **Snapshots are authorized as a namespace/tenant operation.** The decision
   names the context, session digest, watermark and entry count. A
   cross-tenant or replayed snapshot is refused before content is decoded,
   staged or committed.
5. **Denial is not deletion.** A denied content read or snapshot does not evict
   bytes, remove versions, delete replica receipts, or change the namespace.
6. **No second authority.** There is no grant table, ACL table, tenant registry
   or revocation store in `fungos-vfs`.

## Tests

`tests/authz.rs`:

- `a_guessed_content_id_with_no_naming_path_is_denied`
- `a_path_grant_allows_only_content_named_by_that_path`
- `revocation_denies_the_old_content_id_immediately`
- `a_denied_read_preserves_content_and_replica_receipts`
- `a_sync_sender_does_not_pack_content_after_revocation`
- `a_cross_tenant_snapshot_is_refused_before_the_namespace_changes`
- `a_snapshot_replay_after_revocation_is_denied`

The existing namespace/sync/QUIC/stream/worktree suites also run against the
same seam; local CLI paths use `LocalOwnerAuthorizer`.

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
