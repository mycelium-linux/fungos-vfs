# Hardware resource model — read-only inventory and proposed contract

Status: **architecture proposal, 2026-11-29. No live peripheral, service, WIT,
or production change was made.** This reuses the existing capability model in
`mycelium/docs/soil-capabilities.md` and the VFS principal/attachment boundary;
it does not add a driver stack or a second capability database.

## Scope and exact sources

| Surface | Repository / revision | What exists |
|---|---|---|
| Canvas presentation / compositor | `fungOS/canvas` `e4d5d9ad2ed64cdd502bf24d3c8a3e5c6c8d1f37` | `canvas` native presentation host; `canvas-linux` Sway and Smithay compositor profiles; `canvas-workspace-capture` Weston headless; `DisplayInfo`/display targeting; no hardware WIT |
| Isochrone | `fpl/isochrone` `361aa56` | AES67-style RTP audio, CoreAudio/ALSA capture/playback, endpoint patching, owner token. **No WiFi/BLE code** |
| Mycelium hardware inventory | `fungOS/mycelium-frontdoor-tls` `0fbab02d844b5d84775e38e807fe6e722690fb8b` | `myceliumd/src/hardware.rs` observes Linux PCI/USB/block/TPM and macOS displays/PCI/USB/NVMe/storage; `resources.rs` projects only GPU/storage attachments |
| BLE WIT/host | `fungOS/loam` `wit/soil-ble.wit`; `fungOS/soil/crates/soil-ble-host` | `soil:ble@1.2.0`; btleplug real backend, simulator, link/session leases, scan handles, no MAC exposure |
| Audio WIT/host | `fungOS/loam/wit/wasi-audio.wit`, `soil/codec`; `soil/crates/wasi-audio-wasmtime` | `wasi:audio@0.1.0` playback only; `soil:codec@0.1.0`; optional Isochrone UDP sink |
| Input/surface WIT/host | `soil:input@1.0.0`, `soil:surface@0.1.0`; `soil-webgpu`, `canvas-winit`, `soil-shell/evdev` | normalized input and retained surface; no raw evdev, camera or display handle |
| Semantic device | `soil:device@0.1.0` (`soil/wit/soil-device.wit`) | battery, estimate, lid only; S22 core-Wasm lowering |
| S22 | `soil/crates/s22-canvas-surface` `fb27c1c` | actual Canvas owner surface + typed HAL key adapter; no GPIO/I2C/SPI/camera/USB WIT |
| Unmerged GPU/audio | `canvas` `origin/pi/wasm-caps-manifest` (`303e2e8`; WITs at `a0dbb62`/`4638d76`) | `soil:gpu@1.0.0`, `soil:audio@1.0.0` defined, not shipped; no runtime link |

## Coverage matrix

| Resource | Inventory / observation | Guest WIT | Canonical host | Status |
|---|---|---|---|---|
| PCI devices / GPUs | Mycelium PCI + macOS displays | `soil:gpu@1.0.0` unmerged | Canvas/wgpu | defined on unmerged branch, not shipped |
| USB devices | Mycelium USB graph; parent/locator/serial hash | none | none | raw topology only; not a guest resource |
| Storage | Mycelium block/NVMe/volumes | `soil:vfs`, `soil:storage` | fungos-vfs / Soil | handled as VFS, not raw disk |
| Audio playback | isochrone CoreAudio/ALSA; `wasi:audio` | `wasi:audio@0.1.0`, `soil:audio@1.0.0` unmerged | `wasi-audio-wasmtime` (Isochrone sink) | playback only |
| ADC / DAC / audio capture | isochrone devices/endpoints | none (capture absent) | isochrone native endpoints | no guest capture handle |
| BLE | Mycelium `soil:ble` | `soil:ble@1.2.0` | `soil-ble-host` (btleplug) | implemented; real hardware qualification limited |
| WiFi / WLAN | none in isochrone or Soil WIT | none | none | **no implementation found** |
| GPIO | none | none | none | gap |
| I2C / SPI / serial | none | none | none | gap |
| Camera | `canvas-frigate` streams Frigate as images | none | none | app-specific stream, no typed camera resource |
| Input (key/pointer) | `soil:input` + surface hosts | `soil:input@1.0.0` | Soil WebGPU / Canvas / S22 evdev | implemented for surfaces; no global input capture |
| Battery/lid | `soil:device@0.1.0` | battery/estimate/lid | Soil runtime / S22 | implemented semantically |

## Proposed model — reuse, do not duplicate

### 1. One typed resource handle

Use a component-model `resource`, not `u64`, for every hardware grant. A handle
carries no raw path, MAC, fd, display id, ioctl, or bus address:

```wit
resource device-handle {
  class: func() -> resource-class;       // audio, camera, ble, bus-line, ...
  generation: func() -> u64;
  lease: func() -> lease-state;
  close: func() -> result<_, error>;
}
```

The host owns the object table; dropping/closing cancels. A stale handle fails
`stale-generation`, never silently retargets a reused device.

### 2. Resource classes, one vocabulary

Keep the existing split:

- `soil:ble@1.2.0` for BLE (already canonical; reuse).
- `wasi:audio@0.1.0` / `soil:audio@1.0.0` for PCM sinks; add **capture** only as
  `wasi:audio` capture or a separate `soil:mic` after a deliberate decision
  (see `mycelium/docs/soil-capabilities.md` §A6). Do not add a second audio WIT.
- `soil:surface@0.1.0` + `soil:input@1.0.0` for windows/input.
- `soil:device@0.1.0` for semantic battery/lid.
- For USB/GPIO/I2C/SPI/serial/camera, **define one `soil:resource@0.1.0`**
  interface with class-specific operations, not one WIT per driver. No raw
  `/dev`, ioctl, USB descriptor, camera path, or GPIO number crosses it.
  Start with read-only capability descriptors; add bounded operations only
  after an owner and a physical test exist.

### 3. Advertisements are descriptive and privacy-scoped

Extend the existing `ResourceObservation`/Mycelium attachment shape, not a new
catalog:

```text
ResourceAdvertisement {
  resource_id, class, host, transport,
  visibility: local | site | fleet | public,
  capabilities, generation, observed_at, expires_at
}
```

- No serials, MACs, paths, credentials, or device handles are gossiped.
  Mycelium already hashes serials and keeps BLE addresses host-side.
- Visibility defaults to `local`; public/remote requires owner consent and a
  signed lease. Advertisement never grants use authority.
- `local` means same host + owner/session; `site` means enrolled same-site
  peers; `fleet` requires the existing Mycelium grant; `public` is not a default
  and is not used for raw devices.

### 4. Local vs remote

- Local: a host-issued resource handle, bounded calls, host-selected device.
- Remote: a **signed, expiring lease** names the resource and holder; the remote
  side gets a handle over an existing transport (iroh/stream) and never a raw
  device path. This is the same lease model as `soil:ble` B.4.
- Audio remote paths stay Isochrone RTP/UDP (not through control); the control
  endpoint selects an endpoint ID, never an arbitrary device.
- A remote handle is not a copy of the local handle and is not valid after
  revocation, expiry, or peer generation change.

### 5. Hotplug, leases, consent

- Resource generation increments on add/remove/reconfigure. Consumers receive
  `added`/`removed`/`changed`/`stale` events; handles from an older generation
  fail.
- Lease: `(holder, resource, generation, claimed_at, expires_at, nonce)`,
  signed by the holder's Mycelium identity, verified locally and by the owner;
  BLE already has this shape; generalize only when a second owning class exists.
- Consent: per principal/Desktop/owner, purpose, class, capability, expiry;
  default deny; revoke terminates active handles. No admin or blanket "all
  hardware" grant. Camera/mic have separate visible consent and kill state.
- Safe permissions: manifest ∩ grant ∩ policy, enforced at link time,
  handle creation, and per call; bounded queues/bytes/rates; no callbacks into
  wasm; no raw ioctls or arbitrary shell.

## Missing gaps / blockers

1. **Isochrone is audio-only.** No WiFi/BLE implementation in `fpl/isochrone`
   at `361aa56`; WiFi/BLE source must be named if it lives elsewhere.
2. **No GPIO/I2C/SPI/serial/camera WIT or host.** Do not create per-driver WITs;
   one typed resource interface is proposed.
3. **USB is inventory only.** Mycelium exposes parent/locator/serial-hash
   topology; it deliberately does not auto-project raw USB into a resource.
   Function probes for camera/audio are future work.
4. **Audio capture is absent.** `wasi:audio` is playback only; capture needs a
   separate consent/grant decision.
5. **GPU/audio slice-2 contracts are unmerged** (`origin/pi/wasm-caps-manifest`);
   no runtime import or host grant exists. Do not ship a parallel WIT.
6. **BLE real hardware qualification** is limited; simulator/link lease tests
   exist, but no ring/CAT S22 attached in this environment.
7. **Alpine and S22 Buildroot owners are not discoverable** in the current
   repositories/Marbles. `~/src/s22` is firmware artifacts, not a Buildroot
   tree; no owner task was found. This needs an explicit owner before any
   cross-build change.
8. **VFS principal boundary**: resource advertisements must remain outside VFS
   content and workspace leases; VFS principals/Desktop scope are upstream of
   device grants.

## Related evidence

- `mycelium/docs/soil-capabilities.md` — capability intersection, BLE, streams,
  leases, surface proposal, unmerged `fleet:`→`soil:` migration.
- `mycelium/docs/advertisement-recognizers.md` — advertisements are descriptive,
  no access authority, no credentials.
- `mycelium/crates/myceliumd/src/hardware.rs` / `resources.rs` — actual
  observation and GPU/storage projection.
- `loam/wit/soil-ble.wit` — canonical BLE v1.2.0.
- `soil/crates/soil-ble-host` — real/simulated BLE host.
- `canvas/crates/canvas-linux/src/{compositor,runner}.rs` — compositor and
  headless profiles.
Markdown
git add docs/hardware-resource-model.md && git commit -q -m 'docs: inventory hardware surfaces and propose typed resource handles' && git rev-parse HEAD && git push -q -u origin docs/hardware-resource-model 2>&1 | tail -2; git ls-remote origin refs/heads/docs/hardware-resource-model

---

# Agent-led afternoon recipes

This is a **catalog plan**, not a new registry. A recipe uses one of the two
formats already in the tree:

| Recipe kind | Existing format | Used when |
|---|---|---|
| Sandboxed app | Spore `spore.toml` + `spore.lock` package and `[catalog]`/`[docs]` listing, published through the existing Spore Store | code runs inside Soil with manifest ∩ grant ∩ policy |
| Host service / device adapter | Mycelium `docs/managed-installs.md` signed `manifest.json` + check/install/verify/uninstall + runbook | code needs a host service, root, a native driver, or an external runtime |

No third format and no parallel registry. The machine-readable recipe record is
the existing `catalog.record` CID (Store) or the signed managed manifest; the
human tutorial is `docs/man.md` (Spore) or `runbook.md` (managed install).

## Machine-readable fields (existing fields only)

```text
id, version, maturity (proven|staged|concept), platforms,
requires (root/network/credentials/commands), provides,
capabilities/grants, denied, consent, install, validate, rollback,
evidence (command + artifact/digest), version_pin
```

For a Spore these are `[spore]`, `[engine]`, `[catalog]`, `[grants]`,
`[denied]`, `[docs]`, `[presentation]`, `spore.lock`. For a host service they
are the managed manifest fields plus `runbook.md`. Do not add a recipe-specific
service or index; the Store and managed catalogue already carry these.

## First bounded recipe — `files.myc` (VFS), maturity: staged-proven

Chosen because the VFS path is already proven and the installer is in-tree,
unlike an inference or VM recipe whose host/runtime evidence is less direct.

```text
id:        dev.fungos.files
kind:      host service + Spore view (current installer path)
version:   0.1.0
pin:       spores/files/tools/install.sh at the repository commit
requires:  fungos-vfs/soil:vfs@1.0.0; lua; mycelium service catalog; no root
grants:    soil:vfs (read-only namespace), soil:canvas; no vfs-mut, no transport
consent:   local owner only; VFS root is the user's workspace; no remote peer
install:   spores/files/tools/install.sh --vfs <workspace> --bind 127.0.0.1:8803 --no-anycast
validate:  curl -k https://files.myc/scene.json?w=400&h=300; mycelium services --kind files --json
cleanup:   tools/install.sh --uninstall (removes unit, route/token, this lease)
rollback:  install --dry-run first; uninstall leaves the VFS content untouched
evidence:  Spore tests + files-serve snapshot/scan tests; VFS CLI put/ls/stat/history
maturity:  view/service proven locally; guest `module.wasm` build not shipped,
           so this is not a Store package yet
```

This is deliberately local and read-only. It does not use `--root` (Full Disk
Access) or public anycast. A website worker can render the Store listing only
after a guest `module.wasm` and `spore.lock` exist; until then the recipe points
at the supported installer and says so.

## Concept recipes — not runnable

These are catalog design entries only. They have no tested host package, no
signed artifact and no acceptance receipt in this audit; do **not** present them
as installable.

### RTX 3060 Sunshine / Moonlight

```text
kind: host service (managed install)
requires: Windows/Linux host, NVIDIA driver + NVENC, Sunshine, Moonlight client,
          private network/Tailscale; no public port
capabilities: display capture, HID input injection, video/audio encode/decode
consent: owner pairing PIN + explicit screen/input consent per session
validate: Sunshine version/health, pair, 1080p60 stream, input round-trip, stop
rollback: uninstall Sunshine, restore prior display/input config
maturity: concept; no tested package or host receipt
```

### PS5 Remote Play adapter

```text
kind: host adapter (managed install)
requires: PSN account/session and console pairing; unofficial protocol review
capabilities: console discovery, pairing, video/audio, controller input
consent: owner-owned console only; no credential sharing; no public relay
validate: pairing, stream, input, disconnect/revoke
rollback: remove adapter, revoke pairing/credentials
maturity: concept; protocol/legal/support evidence not established
```

### VST3 DSP graph

```text
kind: host service/Spore host (managed install)
requires: VST3 SDK/host, audio device, ASIO/CoreAudio/ALSA, realtime priority
capabilities: bounded audio graph, plugin scan/load, parameter/transport control
consent: per-plugin/path allowlist; no arbitrary filesystem or network
validate: offline graph render, sample-rate/latency, bypass/restore
rollback: unload graph, restore prior host config
maturity: concept; no VST3 host or sandbox receipt
```

### BLE / sensors

```text
kind: Spore (`soil:ble@1.2.0`)
requires: BLE adapter; claimed device; owner link lease
capabilities: scan/connect/read/write/subscribe; device protocol in Spore
consent: claim device while it is the only candidate; per-link radio lease
validate: synthetic simulator tests; real hardware pass still required
rollback: disconnect/release lease; forget claim
maturity: contract/simulator proven; real hardware qualification limited
```

## Owner coordination

- **Website worker**: consume the existing Store listing/`catalog.record` shape;
  no new recipe API. A concept entry must render with a `concept` badge and an
  explicit “not runnable until tested” line.
- **Alpine / S22 Buildroot owners**: not discoverable in current repositories or
  Marbles. `~/src/s22` is firmware artifacts, not a Buildroot tree. Do not add a
  cross-build recipe until an owner is named.
- **Spores/Singularity**: recipe listing and Spore Store are already the
  integration point; no new scheduler or registry.
