# VFS provider sequence — 2026-12-08

Status: planning/coordination only. No cloud upload, bucket, DHT publication,
credential, production replica, or mount was changed.

This note records the founder-ordered sequence under the existing VFS durability
epic. The canonical provider path remains the existing traits:

- `Replica` / `ReplicaConfig` / `ProviderServer` in `fungos-vfs`
- `Hydrator` in `fungos-vfs/src/hydrate.rs`
- `R2Replica` / `fungos-vfs-r2-provider` in `crates/fungos-vfs-r2`
- `KuboHydrator` / Kubo provider in `crates/fungos-vfs-kubo`
- `UnibusHydrator` for the host/Unibus seam

No second storage engine or registry is introduced.

## Ordered gates

1. **Native overlay ring acceptance**
   `vfs-native-quic-overlay-20261208`
   depends on `mycelium-3rba`, `mcp-70fb9b0efd626d83`,
   `vfs-fleet-durability-replica-acl-20261208`.

   Required: reviewed iroh-tun fragment/reassembly commit and CI; 1200-byte UDP
   both directions; native Mycelium overlay IPv6 QUIC with certificate pin;
   metadata-only sync; lazy fetch; durable disk holder receipts with nonempty
   host/storage-domain; CID/SHA readback; source-offline read; reverse write;
   reconnect; stale/revoked fail closed. No SSH/tailnet data plane.

2. **S3-compatible provider and hydrator**
   `vfs-s3-r2-hydrator-20261208`
   depends on `vfs-native-quic-overlay-20261208` and
   `vfs-fleet-durability-replica-acl-20261208`.

   Reuse `R2Replica` and `ProviderServer`. Required: scoped Geode credential
   refs, private bucket, CID-addressed immutable objects, digest-verified
   readback, range/resume, retries, encryption for restricted data, explicit
   owner ACL, retention/GC, independent storage-domain receipts, separate
   metadata/catalog backup+restore, no bucket listing as authority. Start with a
   local fake/MinIO or approved nonbillable fixture; no cloud upload without
   explicit scope/spend approval.

3. **Kubo/IPFS provider and pinning**
   `vfs-kubo-ipfs-provider-20261208`
   depends on `vfs-s3-r2-hydrator-20261208`.

   Reuse `KuboHydrator`/Kubo provider. Required: private authorized provider,
   map VFS `blake3:<hex>` to the actual IPFS CID codec/hash, verify bytes,
   distinguish cache vs durable pin vs independent holder, no public DHT
   publication of private content, no new registry.

4. **Canonical architecture note**
   `vfs-provider-architecture-note-20261208` records the sequence, trait reuse,
   cache/holder distinction, ACL/credential/tenant authority, and dependencies.

## Existing constraints from `vfs-storage-archive.md`

- `Vfs::evict_to` changes hydration state but does not reclaim versioned CAS
  bytes.
- No single archive operation verifies a destination before eviction.
- Content-id hydration exists for current paths, not historical/session
  payloads.
- Host hydrator is not wired to `ReplicaConfig` in native hosts.
- Shared machine CAS makes per-root GC unsafe.
- No retention/archive/principal/tenant/encryption policy in VFS schema.
- `R2Replica` is a provider behind the existing contract, not an archive service.
- Provider protocol currently has no caller authentication or tenant policy.

## Non-goals until ring acceptance

No S3/R2 upload, bucket creation, Kubo pinning, public DHT announcement, new
credential, paid resource, production mount, or broad replication. No PR26
atomic-save change is included here.
