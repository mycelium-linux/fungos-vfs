# Outbound SSH identity and signing — architecture note

Status: roadmap/documentation only. No implementation, credential, grant, key
copy, signer, external Git write, or production change is authorized here.

This note covers outbound identity used by Git and fleet administration. It is
adjacent to, not a replacement for, inbound SSH certificate/UID/GID acceptance
(`mycelium-ygdx`, `mycelium-5vds`, `mycelium-9vcg`). The authoritative UID/GID
mapping remains a local Unix ownership projection, not a VFS ACL.

## Existing surfaces audited

- **Geode (`geode`, `geoded`)** is an owner-local encrypted credential store.
  `geoded` exposes lease-only operations over a same-UID Unix socket (0600),
  with purpose allowlists, bounded 1s–1h leases, credential expiry, redaction,
  a bounded audit ring, and fail-closed backend selection. It returns secret
  bytes to the client; it is not a non-exporting SSH signing broker. Purposes
  such as `ssh_key` exist, but there is no OpenSSH agent protocol or signature
  operation.
- **SSH/agent integration** today is file-based: `mycelium ssh` selects an
  existing key/certificate profile or device certificate. No `SSH_AUTH_SOCK`
  broker, agent identity listing/signing, destination binding, or commit-signing
  path was found.
- **gitmycd** provides manifest/hydrate/find/mount/replicate over content-
  addressed trees. It does not own Git authentication keys, an SSH agent, or
  commit signing.
- **Signed grants/host access** cover inbound roles, `unix_users`, signed
  `unix_ids`, host policy, SSH CA trust, KRL, principals and bounded sudo.
  They do not define outbound principal/project/workload key custody, agent
  signing scope, or Git repository/verb authorization.
- **Issuer/custody** is the existing access authority/SSH CA path. The SSH CA
  private key stays with the authorized authority; Geode's local encrypted
  store is separate. No new signer or key-distribution authority is proposed.

## Identity model

Use the existing principal and signed-grant authority; do not create a second
identity registry. A future outbound grant should bind, at minimum:

- `principal` — human/org identity, stable existing principal;
- `project` — canonical project/repo identity (not a local path);
- `org` / tenant — existing authority scope;
- `workload` — agent/service workload identity, distinct from a human;
- `device` — enrolled device/node;
- `key_id` and public-key fingerprint — public metadata only;
- `purpose` — `ssh.host`, `git.ssh`, `git.commit`, or another explicit verb;
- `resource` — host, repository URL/ref, or signing namespace;
- `not_before`/`not_after` — short lease bound to the grant;
- `confirmation` policy — human presence/consent where required;
- `revocation` generation/KRL or signed revocation reference.

Private key material stays in its existing authorized custody. The design must
support broker-mediated signature operations without exporting private keys.
Optional hardware-backed keys are a backend choice, not a new identity.

## OpenSSH-compatible agent

The transport should be the standard OpenSSH agent protocol over a Unix socket,
so stock `ssh`, `git`, and `ssh-keygen` can use it without a custom client.

Required behavior:

- list only identities authorized for the requesting principal, device,
  workload and current destination/purpose;
- sign only within a short lease and exact grant scope;
- reject expired/revoked/wrong-principal/wrong-destination requests;
- bind host authentication to the actual destination and known_hosts policy;
- return no private key bytes; no key export verb;
- fail closed when the broker, custody backend, policy, clock, or revocation
  state is unavailable;
- no blanket agent forwarding (`ForwardAgent no` by default) and no root
  impersonation.

An SSH agent signature proves possession of a key. It does **not** by itself
enforce a Git repository, branch, or operation. Git server-side authorization,
the signed grant's resource/verb binding, and broker audit remain authoritative.
Do not claim otherwise.

## Host authentication, Git SSH authentication, commit signing

These are separate:

1. **Host authentication** — SSH login/admin to a host. Existing inbound cert,
   principal, UID/GID, sudo and KRL policy remain the host-side authority.
2. **Git SSH authentication** — proving an outbound identity to a Git/forge
   transport. The broker may sign an SSH auth request, but repository/verb
   authorization remains server-side and grant-bound.
3. **Commit signing** — a signature over a Git object. It is not host login or
   transport authentication. Its purpose and namespace must be explicit, and
   audit must record the repository/workload binding where available. A commit
   signature alone does not prove merge/review authority.

## UID/GID, sockets and VFS

Signed UID/GID is used for local account and socket ownership isolation, not for
authorizing outbound signatures. Multi-user hosts need explicit peer-credential
checks; never run the broker as root merely to bypass socket permissions. No
root impersonation. A user's ability to connect to the agent socket must not
grant another principal's identities.

VFS stores public certificates, metadata, content IDs, audit artifacts and
receipts. It must not become a private-key store, a second key registry, or a
VFS ACL substitute. VFS ACL continues to authorize resources independently of
UID/GID ownership and SSH identity.

## External providers and custody

External Git hosting/provider tokens remain subject to provider scopes and the
existing credential authority. Do not copy provider keys/tokens into VFS or a
new registry. Existing keys stay in authorized custody (existing SSH authority,
Geode where appropriate, OS keychain/agent, or optional hardware-backed key).
Geode's current byte-returning lease is not sufficient for non-exporting SSH
signing; that requires an explicit signing interface owned by the access
authority, not a local bypass.

## Known_hosts and forwarding

Destination host keys must be verified with the existing known_hosts/host-key
policy before authentication. Unknown or changed hosts fail closed unless an
explicit owner policy allows acceptance. Agent forwarding is disabled by
default; enabling it requires an explicit host/resource grant and must never
forward the whole agent to an untrusted host.

## Required policy and audit

- short-lived lease and per-operation confirmation where policy requires it;
- audit: principal, device, workload, key fingerprint, purpose, destination,
  repo/ref where applicable, result, reason, and timestamps; no secrets;
- revocation: signed revocation/KRL/grant withdrawal disables future signing;
- fail closed on missing policy, custody, clock, revocation, or confirmation;
- no key copying, no new signer, no new grants, no external Git write from this
  documentation request.

## Gaps / prerequisites

1. No OpenSSH agent protocol implementation or non-exporting signing interface
   exists in Geode today.
2. No outbound key inventory/custody binding to principal/project/org/workload/
   device or signed resource/verb scope.
3. No agent socket policy for multi-user hosts, known_hosts binding, forwarding
   denial, commit-signing purpose, or outbound revocation/audit receipt.
4. No hardware-backed signing backend or provider-constrained external Git
   access is selected.
5. Inbound UID/GID/SSH acceptance and VFS/OTA P0 remain first; this note does not
   displace `mycelium-ygdx`, `mycelium-5vds`, `mycelium-9vcg`, OTA or VFS ring
   work.

This is a roadmap note for the canonical identity/access epic and its
dependency-linked child task. Implementation requires a separate accepted
design and explicit authorization.

## Warpgate reference (optional third-party gateway)

Founder-approved research/UX reference and potential future optional Spore Store
package. This is not an installation, fork, public deployment, credential
integration, or implementation authorization. The canonical identity/access
child remains **`mycelium-c227`**; Spore inventory remains existing
`mycelium-g5c6` / `mycelium-cpci` work, not a new registry.

### Upstream verified 2026-12-08

- Repository: `https://github.com/warp-tech/warpgate`
- License: **Apache-2.0** (GitHub API and upstream `LICENSE`)
- Default branch: `main`; current main commit
  `d6fa05fe69bb81ceef21ec3b042e0a3fad0f596c`
  (2026-12-03T22:18:20Z).
- Latest release: **v0.31.1**, published 2026-12-01T17:13:34Z,
  not draft/prerelease.
- Release artifacts verified:
  - `warpgate-v0.31.1-x86_64-linux` — 168,161,144 bytes,
    sha256 `ac0782021124588a96e817b77539b56df23630bf81ee20ebae4e99152a0f4032`;
  - `warpgate-v0.31.1-arm64-linux` — 160,216,016 bytes,
    sha256 `de527d54091a9e6795c01bdf8101a37f5c0b6474d9de24742eb2ae2f54a30938`;
  - matching CycloneDX SBOMs:
    x86_64 sha256 `b030ad0acf29040cb9dd6d682f94d4df4e98d8725af4436cbb0182c9a0dfae36`,
    arm64 sha256 `2134b1b783d8dd1cd9b186bf22e5bd01c9d2e806fef3884c071482078585f24a`.
- Documentation endpoints responded HTTP 200: `/`, `/docs/`, `/sso/`,
  `/tickets/`, `/login-protection/`.
- No release `.sig` asset was observed in the release listing; do not claim
  signed-binary provenance. Pin the exact artifact digest and SBOM, and require
  an independent update/rollback acceptance before packaging.

### Verified capabilities

From the upstream README and workspace `Cargo.toml`, the current project
describes and contains protocol crates for:

- SSH (`warpgate-protocol-ssh`);
- HTTPS (`warpgate-protocol-http`);
- Kubernetes (`warpgate-protocol-kubernetes`);
- MySQL and PostgreSQL (`warpgate-protocol-mysql`,
  `warpgate-protocol-postgres`);
- RDP and VNC (`warpgate-protocol-rdp`, `warpgate-protocol-vnc`);
- SSO, OIDC/TOTP, tickets, login protection, session viewing/recording and a
  built-in admin web UI.

Treat these as upstream product claims and crate presence, not verified
Mycelium interoperability. Only isolated install/health/uninstall acceptance
can promote a package capability.

### Compatibility and authority boundaries

Native Mycelium SSH, Geode, Frontdoor, Palisade, discovery and Canvas remain
the authority for identity, grants, routing, policy and presentation.
Warpgate would be an **optional outbound gateway/UX reference**, never a
parallel identity authority, ACL authority, or default public listener.

- Host authentication, Git SSH authentication and commit signing remain
  distinct; a gateway session does not collapse them.
- Warpgate private listeners/SSO/ACL must be explicit, owner-configured, and
  fail closed. No default public listener or blanket exposure.
- Any Warpgate credential must be an explicit Geode `geode://` reference or
  existing authorized custody. Do not copy SSH keys, provider tokens, or CA
  material into Warpgate config, VFS, a recipe, or a new registry.
- External target discovery is a projection only; it must not become a second
  inventory authority.
- Session recording/audit requires explicit consent, retention policy,
  access control, and deletion/export semantics. No implicit recording.
- Existing native discovery/Canvas/Frontdoor/Palisade authority is unchanged.
- Update/rollback must pin upstream artifact digest and SBOM, retain the prior
  artifact, and pass health/rollback acceptance before replacement.

### Delivery gates

Reference first; package only after the existing five-node VFS ring, OTA,
UID/GID and managed-SSH acceptance gates pass. A draft Spore Store catalog
recipe is blocked until an isolated install/health/uninstall test proves:

- exact artifact digest/SBOM and Apache-2.0 attribution;
- private loopback/owner listener only;
- SSO/ACL/Geode-reference configuration with no copied secrets;
- SSH, HTTPS, database, Kubernetes, RDP/VNC capability claims match the tested
  build;
- recording consent/retention and discovery projection are bounded;
- uninstall/rollback leaves no listener, credential, account, or authority
  residue.

Until then the recipe is a blocked draft, not an installable package.

Catalog-owner coordination: `4ae94824` (gitmycd/Projects) and `49ec3344`
(inventory/catalog). Existing catalog task:
`mycelium-gitmyc-catalog-20261208`; existing Spore inventory:
`mycelium-g5c6` / `mycelium-cpci`. No new catalog or inventory authority.
