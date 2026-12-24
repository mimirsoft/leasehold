# Phase 1 Design: Single Server, Floating Seats (v0.1)

- **Status:** Draft for review. **No implementation starts until the decisions in §14 are made.**
- **Date:** 2026-12-24
- **Platform:** Linux only, amd64 and arm64 ([ADR-0004](../adr/0004-linux-only.md))
- **Licensing model:** every license is bound to exactly one `leaseholdd`. There are no
  serverless licenses ([ADR-0005](../adr/0005-server-bound-only.md)).
- **Related:** [license format spec](../spec/license-format.md), [threat model](../threat-model.md)

## 1. Scope

At the end of Phase 1:

1. A vendor generates a signing key, embeds the public key in their app via the Go SDK,
   and issues licenses with `lh-vendor`.
2. A customer installs `leaseholdd` on a Linux server, generates an **activation request**,
   and receives a license **bound to that one server**.
3. The vendor's app checks out seats from `leaseholdd`, renews them with heartbeats, and
   returns them. Seats held by crashed clients return to the pool automatically.
4. The same license **can't** be served by a second `leaseholdd`, and cloning the server is
   **detected** (§8).

**Out of scope for Phase 1:** HA/quorum, borrowing, overdraft, named users and
reservations, web UI, usage reports, the C and Python SDKs, and cloud instance identity.
See [PLAN.md](../PLAN.md).

## 2. Components and trust chain

```
 VENDOR (offline)                          CUSTOMER SITE
┌───────────────────┐                     ┌──────────────────────────────────────────┐
│ lh-vendor         │  activation request │ leaseholdd (Linux, systemd)              │
│  vendor.key ──────┼──◄── (signed by ────┤  instance.key  (generated on first start)│
│  (Ed25519)        │       instance key) │  host fingerprint (hashed)               │
│                   │                     │  SQLite: licenses, leases, event chain   │
│  signs license ───┼──► license file ───►│  verifies license, enforces counts       │
│  binding:         │                     └──────▲───────────────────────▲───────────┘
│   instance_key    │                  TLS (pinned│to instance key)      │ unix socket
│   host fingerprint│                  lease tokens (signed)             │
└───────────────────┘                     ┌──────┴─────────┐        ┌────┴────┐
                                          │ Vendor app     │        │ lhctl   │
                                          │ + Go SDK       │        └─────────┘
                                          │ (vendor pubkey │
                                          │  embedded)     │
                                          └────────────────┘
```

The chain of trust, from the vendor's point of view:

1. **Vendor key → license.** The vendor's Ed25519 key signs the license.
2. **License → server instance.** The license names exactly one `instance_key` and the
   hashed hardware fingerprint of the server that generated it.
3. **Server instance → lease.** `leaseholdd` signs every lease token with that instance key.
4. **The app checks the whole chain** using only the vendor public key compiled into it.
   It doesn't need to contact the vendor.

## 3. Server host fingerprint

`leaseholdd` runs as a dedicated system user with one extra capability,
`CAP_DAC_READ_SEARCH` (§10.1). That lets it read the root-only DMI values without running
as root, so the server gets the **full** fingerprint.

### 3.1 Components

Weight reflects how stable, unique, and spoof-resistant the component is. **Strong**
components have weight ≥ 3.

| Kind | Source | Weight | Changes when… | Spoof difficulty |
|------|--------|--------|---------------|------------------|
| `smbios-uuid` | `/sys/class/dmi/id/product_uuid` | **4** | Motherboard replaced; VM recreated | Hard on bare metal; easy for a hypervisor admin |
| `system-serial` | `/sys/class/dmi/id/product_serial` / `board_serial`; arm64 without SMBIOS: `/proc/device-tree/serial-number` | **3** | Board replaced | Hard |
| `disk-serial` | Boot disk serial (§3.2) | **3** | Boot disk replaced | Hard (firmware) |
| `machine-id` | `/etc/machine-id` | **2** | OS reinstalled, image regenerated | Easy for root |
| `volume-uuid` | UUID of the filesystem at `/` | **1** | Reformat or reinstall | Moderate |
| `mac` | **Permanent** MAC of each physical, non-USB NIC (§3.3) | **1 each, cap 2** | NIC replaced | Hard for the permanent address |
| `hostname` | | **0, off** | Rename | Trivial |
| `cloud-instance` | Signed AWS/Azure/GCP instance identity | **4** | New instance | Cryptographic. **Phase 3.** |

**Known-bad values are discarded** before hashing:
- Placeholder UUIDs: `00000000-…`, `ffffffff-…`, `03000200-0400-0500-0006-000700080009`.
- OEM placeholder serials: "To be filled by O.E.M.", "Default string", "System Serial Number", "None".
- Generic virtual disks: `QEMU_HARDDISK` without a unique suffix.
- An uninitialized machine-id.

### 3.2 Finding the boot disk's serial
1. Read the `maj:min` of `/` from `/proc/self/mountinfo` and resolve
   `/sys/dev/block/<maj:min>`. If it's a partition, go to its parent disk.
2. If it's a device-mapper device (LVM, LUKS) or md RAID, follow `slaves/` to the physical
   disks. For RAID members, each serial counts, and any one of them matches (weight capped at 3).
3. Read the serial from `/sys/block/<dev>/device/serial` (NVMe), then the udev database
   (`/run/udev/data/b<maj>:<min>`, `ID_SERIAL_SHORT`), then the `/dev/disk/by-id/` names.

### 3.3 Why MACs are weak, and how we use them anyway
Problems: one command spoofs them (`ip link set … address`); virtual interfaces (docker0,
veth, bridges, bonds, VLANs, tun) carry random MACs; bonding rewrites member MACs; and
hypervisors assign them.

How we use them:
- Only interfaces backed by a physical device. Nothing under `/sys/devices/virtual`, and
  nothing on USB.
- Only the **burned-in** address from the `ETHTOOL_GPERMADDR` ioctl, which survives
  bonding and `ip link set address`.
- Locally administered addresses (bit `0x02`) are discarded.
- At most 2 points come from MACs, so MACs can never satisfy the policy alone.

### 3.4 Hashing
```
hash = base64url( SHA-256( "lh1" 0x00 vendor 0x00 kind 0x00 normalized_value )[0:16] )
```
Raw serials never leave the server. The per-vendor salt prevents correlation across
vendors. The limitation is documented: low-entropy values such as MACs can be
brute-forced from their hashes.

### 3.5 Matching policy
The license carries `policy: { min_score, require_strong, allow_virtual }`. By default
`lh-vendor` sets `min_score = ceil(0.6 × bound weight)` and `require_strong = true`.

**Typical bare-metal server** (bound: smbios 4, serial 3, disk 3, machine-id 2,
volume 1, 2 MACs = 15, so min_score 9):

| Event | Score | Result |
|-------|-------|--------|
| Kernel/distro upgrade, reboot | 15 | ✅ |
| NIC replaced | 14 | ✅ |
| OS reinstalled (new machine-id and root FS) | 12 | ✅ |
| Boot disk replaced + reinstall | 9 | ✅ |
| Motherboard replaced | 8 | ❌ reactivate |
| License + data dir copied to another server; attacker edits machine-id and MACs | 4 | ❌ refuses to start |

**Typical VM** (VMware/Hyper-V: smbios 4, disk 3, machine-id 2, volume 1, mac 1 = 11,
so min_score 7): the same picture. Copying the license to another VM fails, but
**cloning this VM produces an identical fingerprint** (§8.3).

If the match fails at startup, `leaseholdd` stays up but serves **no seats** for that
license. It logs which component kinds matched (never their values) and exposes
`lhctl hostid --check` for support.

## 4. Activation (offline-capable)

```
 Customer admin                                       Vendor
 1. install leaseholdd package; service starts
    → generates /var/lib/leasehold/instance.key
 2. lhctl activation-request --vendor acme \
       > acme-request.lhreq                    ──►   3. lh-vendor issue --key acme.key \
                                                          --spec order-1234.yaml \
                                                          --request acme-request.lhreq \
                                                          --out acme.lic
 5. lhctl install acme.lic --vendor-key acme.pub ◄──  4. send acme.lic + acme.pub
    → server verifies, pins vendor key,
      seats available immediately
```

**Activation request** (`.lhreq`): JSON containing the instance public key, the hashed
fingerprint for that vendor, and platform facts (arch, kernel, virtualization, container).
It's **signed by the instance key**, which proves possession, so nobody can request a
license for an instance key they don't hold. `lh-vendor issue` verifies the request
signature, applies the policy defaults, and warns the vendor about weak bindings or
virtualized servers.

**Vendor key pinning on the server.** The server needs the vendor's public key to check
licenses. On the first install for a vendor, the admin supplies `acme.pub`; `lhctl`
prints its fingerprint so the admin can compare it with what the vendor published. The
key is then pinned, and later licenses for `acme` must verify against a pinned key.
Server-side verification catches corrupted or hand-edited license files. The *real*
enforcement of the chain happens in the app's SDK (§7), which has the vendor key compiled
in, so a wrong key pinned on the server only means the apps reject that server.

**Adding seats later:** the vendor issues another license bound to the same instance.
Counts for the same vendor/product/feature **add up** across installed licenses.
**Hardware change:** run a new activation request (same instance key, new fingerprint);
the vendor issues a replacement with `supersedes: [old_id]`, and the server drops the
superseded license on install.

## 5. Lease protocol

### 5.1 Transport
**connect-go** (`connectrpc.com/connect`, Apache-2.0) over HTTPS. One protobuf definition
in `proto/leasehold/v1alpha/` serves **both** gRPC and plain HTTP POST with JSON bodies.
The Go SDK uses gRPC; a future C SDK can use libcurl and JSON, with no gRPC dependency.
(This resolves open question 3 in PLAN.md; see D1.)

Default port: TCP **7470**, configurable.

### 5.2 Calls

| RPC | Request | Response |
|-----|---------|----------|
| `GetServerInfo` | — | installed licenses (signed files), instance key, server time, chain head |
| `Checkout` | vendor, product, feature, version, count, client nonce, client info (user, host, pid, app version), last-seen chain position (§8.2) | `LeaseToken` or a typed denial (`NO_SUCH_FEATURE`, `ALL_SEATS_IN_USE`, `VERSION_NOT_COVERED`, `EXPIRED`, `HOST_MISMATCH`, …) |
| `Heartbeat` | lease ID, client nonce | renewed `LeaseToken` |
| `Checkin` | lease ID | — |

Client info is sent **in clear to the customer's own server**, because admins need to see
who holds a seat. It never leaves the site.

### 5.3 Lease token
Canonical JSON (JCS) signed with the instance key, with domain prefix
`"leasehold-lease-v1" 0x00`:

```json
{ "lease_id": "01JG…", "license_id": "01JF…", "vendor": "acme", "product": "solver",
  "feature": "solver-pro", "count": 1, "attributes": { "max_cores": "64" },
  "client_nonce": "r4nd…", "issued_at": "…Z", "expires_at": "…Z",
  "chain": { "seq": 18342, "head": "b64url…" } }
```

### 5.4 Timing and failure behavior
- Default lease TTL is **5 min**, and the SDK heartbeats every **60 s**. Both are set by the
  server and capped by the vendor's license (`max_lease_ttl`).
- If the server is unreachable, the SDK keeps retrying, and the app stays licensed until
  `expires_at`. When the lease actually lapses, the SDK fires `lease.Lost()`. What happens
  next (save and exit, degrade, warn) is **the vendor's decision**, not Leasehold's.
- A seat held by a crashed client becomes free at `expires_at`.
- **Server restart:** leases are persisted in SQLite. Clients keep heartbeating with their
  lease IDs, so seats are neither lost nor double-granted across a restart.

### 5.5 Seat counting
Each `Checkout` normally takes `count` seats, one per process. A feature in the license
may declare a `dup_group` so repeated checkouts share a seat:

| `dup_group` | Repeated checkouts share one seat when the same… |
|-------------|------------------------------------------------|
| `none` (default) | never; each process uses its own seat |
| `user` | username |
| `host` | client host |
| `user_host` | username *and* host. This is typical for engineering tools where one person opens several windows. |

## 6. License verification on the server

On install and at startup, for each license:
1. Check the signature against the pinned vendor key (spec §7).
2. `binding.type == "server"`, and `binding.instance_key` equals our instance key.
3. Host fingerprint score ≥ policy (§3.5). If `allow_virtual: false` and we detect a VM, refuse.
4. Time window, using the clock guard (§9).

Licenses that fail any step stay installed but **inactive**, and the failed step is
visible in `lhctl licenses`. The server re-checks hourly and immediately after `install`.

## 7. Client-side verification (Go SDK)

The SDK trusts **only** the vendor public key compiled into the app:

1. Connect over TLS. The server presents a self-signed certificate **whose key is the
   instance key**.
2. Call `GetServerInfo` and verify the returned license with the embedded vendor key. The
   license names `instance_key`.
3. **TLS pinning:** require that the TLS peer key equals that instance key. If it doesn't,
   disconnect. This gives MITM protection with zero configuration and no CA. (A customer
   who wants a corporate-CA certificate for the web UI later can add a second listener;
   SDK traffic stays pinned. See D2.)
4. On each token, verify the instance-key signature, that `client_nonce` is ours, that
   `vendor/product/feature` match the request, and that `expires_at` is in the future.
5. Cache the verified license and the latest chain position (§8.2) in
   `$XDG_STATE_HOME/leasehold/<vendor>/`.

**Server discovery:**
1. `Config.Servers` set in code
2. `$LEASEHOLD_SERVER` (comma-separated `host:port` list)
3. `/etc/leasehold/client.conf`
4. DNS SRV `_leasehold._tcp.<search domain>`

With several servers listed, the SDK tries them in order.

The SDK contains only networking and crypto, with no host-fingerprint code, so it compiles
for any OS Go supports. Only `leaseholdd` must run on Linux.

## 8. One license, one server

This is the central security property. There are three ways to run a second server, and
three layers of defense against them.

### 8.1 A different machine with the same license → **prevented**
- The license names the instance key. A fresh `leaseholdd` generates a different key, so
  the license is inactive there (§6 step 2).
- Copying the data directory, private key included, fails the host fingerprint (§3.5):
  a score of 4 against a minimum of 9.
- A homemade or modified server without the instance private key can't sign tokens that
  apps accept (§7).

### 8.2 A cloned VM or a restored snapshot → **detected** by fork detection
A clone has an identical fingerprint *and* instance key, so §8.1 can't stop it. Instead,
we make clones **visible**:

- **Event chain:** every seat grant, renewal, and return appends to a hash chain,
  `head_n = SHA-256(head_{n-1} ‖ event_n)`, stored with each `seq` in SQLite. Each lease
  token carries `(seq, head)`.
- **Clients act as witnesses:** the SDK remembers the latest `(seq, head)` it has seen for
  each instance key and sends it with every `Checkout`.
- **The server checks it against its own history:**
  - A `seq` that it recorded with a **different head** means a **fork**. Two copies of this
    server have diverged, so a clone exists.
  - A `seq` **greater than its own** means the server was **rolled back**, for example by a
    snapshot restore.
- On either finding, the server logs a critical event, sets the
  `leasehold_integrity_violation` metric, records it in the event chain, and applies the
  license's `on_fork` policy: `warn` (default) or `deny` (see D5).

**Limits:** detection needs at least one client to talk to both copies. This happens
naturally when users roam, when the failover list includes both servers, or after a clone
replaces the original. Fully isolated networks defeat it.

- **LAN beacon:** as a second signal, every instance broadcasts `(instance key id, random
  boot nonce)` by UDP multicast every 30 s. Seeing its own key id with a different nonce
  means a clone on the same network. This costs little; VLANs or firewalls defeat it.
- **Research item:** the VM Generation ID (vmgenid) changes on clone and snapshot restore
  in Hyper-V, VMware, and QEMU. If Linux exposes a usable signal to an unprivileged daemon
  (for example the `NEW_VMGENID` uevent), it can feed the same detection.

### 8.3 VM cloning remains a known residual risk
No offline mechanism can prevent a bit-for-bit VM clone on an isolated network. Vendors
who need certainty can:
- set `allow_virtual: false` (bare-metal servers only), or
- use `on_fork: deny`, or
- wait for TPM-bound instance keys (post-1.0), where a **physical** TPM can't be cloned.

Phase 2's hash-chained, signed usage reports add **after-the-fact evidence**: two diverging
report histories under one instance key prove cloning at true-up time.

### 8.4 A modified `leaseholdd` → **out of scope; stated plainly**
`leaseholdd` is open source and runs on hardware the customer controls. A customer can
rebuild it to ignore seat counts while still signing with the genuine instance key, and
apps can't tell, because only the server knows how many seats are out. Any on-prem license
manager has the same weakness; proprietary ones only make it harder with obfuscation.

Our position, consistent with the threat model: rebuilding the server to defeat counting
is deliberate fraud, not casual over-use, and it's a contractual and legal matter. Vendors
who want more friction may ship **their own build** of `leaseholdd` with their vendor key
compiled in and their own obfuscation or code signing. Apache-2.0 allows this, and we
should keep it easy with a build-time vendor-key option (later phase).

## 9. Clock-rollback protection (server)

1. **High-water mark** of verified time, stored in SQLite and appended to the event chain.
2. **Filesystem evidence:** compare the clock with the newest mtime of
   `/var/lib/systemd/timesync/clock`, `/var/log/wtmp`, and the active journal file.
3. **Clients as witnesses:** SDKs send their local time with `Checkout`. If many clients
   disagree with the server by more than the tolerance, the server raises a clock-skew
   warning.
4. A server clock behind the evidence by more than the tolerance (default 24 h) means
   licenses go **inactive** with reason `CLOCK_TAMPERED` until the clock is corrected.

## 10. Operations

### 10.1 Packaging and service
- deb and rpm packages (goreleaser nfpm) plus tar.gz. The packages create the system user
  `leasehold` via `sysusers.d`.
- systemd unit with these settings:
  - `User=leasehold`
  - `AmbientCapabilities=CAP_DAC_READ_SEARCH` and `CapabilityBoundingSet=CAP_DAC_READ_SEARCH`
  - `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`
  - `StateDirectory=leasehold`, `ConfigurationDirectory=leasehold`, `RuntimeDirectory=leasehold`
  - `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`
- **Paths:**
  - `/etc/leasehold/leaseholdd.yaml` (config)
  - `/var/lib/leasehold/` (`instance.key` at mode 0600, `leasehold.db`)
  - `/run/leasehold/admin.sock`
- **Containers:** `leaseholdd` inside Docker/Kubernetes is not supported in v0.1, because
  container fingerprints are meaningless (D4). Run it on a VM or bare metal.

### 10.2 Administration (`lhctl`)
`lhctl` talks to the server over the **unix socket** `/run/leasehold/admin.sock`. Access is
controlled by file permissions: group `leasehold-admin`. There's no network admin API in
v0.1.

| Command | Purpose |
|---------|---------|
| `lhctl status` | version, instance key id, uptime, integrity state, clock state |
| `lhctl licenses` | installed licenses, active/inactive + reason, features, counts, expiry |
| `lhctl leases [--feature f]` | who holds what (user, host, since, expires) |
| `lhctl revoke <lease-id>` | free a seat now. The client loses it at its next heartbeat. |
| `lhctl activation-request --vendor v` | produce `.lhreq` |
| `lhctl install <file.lic> [--vendor-key k.pub]` | install, verify, and pin |
| `lhctl hostid [--check]` | show collected component *kinds* and the match score per license |

### 10.3 Observability
- JSON logs to stdout (journald).
- Prometheus endpoint on a separate listener, off by default.
- Metrics:
  - `leasehold_seats_total{vendor,product,feature}`
  - `leasehold_seats_in_use{…}`
  - `leasehold_checkout_denied_total{…,reason}`
  - `leasehold_license_expiry_timestamp_seconds{license_id}`
  - `leasehold_integrity_violation`
  - `leasehold_clock_tampered`

## 11. Go packages

```
proto/leasehold/v1alpha/    protobuf service + messages (source of truth)
pkg/jcs/                    RFC 8785 canonical JSON, restricted profile
pkg/license/                license model, parse, sign, verify
pkg/hostid/                 server fingerprint: collect, normalize, hash, match
  internal/sysfs/           DMI, device-tree, boot-disk resolution, ethtool, udev db
  internal/virt/            VM/container detection
pkg/lease/                  lease token format, sign/verify, chain types
pkg/client/                 Go SDK
internal/server/            config, store (SQLite, modernc.org/sqlite), activation,
                            lease engine, chain/fork detection, beacon, clockguard, API
cmd/leaseholdd, cmd/lhctl, cmd/lh-vendor
examples/floating/          sample vendor app
```

Dependencies are all Apache-2.0-compatible:
- `connectrpc.com/connect` and `google.golang.org/protobuf`
- `modernc.org/sqlite` (pure Go, so the build stays `CGO_ENABLED=0`)
- `golang.org/x/sys`
- a YAML library

Code generation uses `buf`, which gets added to the dev image.

### 11.1 SDK surface

```go
c, err := client.New(client.Config{
    Vendor: "acme", Product: "solver",
    TrustedKeys:    []string{acmePub},   // embedded "lhpub1:…"
    ProductVersion: "2027.03",
    // Servers: optional; otherwise $LEASEHOLD_SERVER, client.conf, DNS SRV
})
lease, err := c.Checkout(ctx, "solver-pro")      // typed errors: ErrAllSeatsInUse, ErrNoSuchFeature, ...
if err != nil { /* tell the user who holds seats: errors.As(err, &client.DeniedError{}) */ }
defer lease.Release()

go func() { <-lease.Lost(); saveAndExit() }()    // renewal failed past expiry
fmt.Println(lease.Attributes()["max_cores"])
```

## 12. Testing

All tests run in the dev container (`make test`).

- **Unit tests:**
  - spec test vectors for licenses and lease tokens
  - JCS vectors
  - hostid fixture trees: `x86-baremetal-nvme`, `x86-sata-lvm-luks`, `x86-mdraid1`, `arm64-server`, `arm64-rpi`, `kvm-virtio-noserial`, `vmware`, `hyperv`, `ec2-nitro`, `docker`
  - matching tables from §3.5
  - fork and rollback detection tables
- **Fuzzing:** license parser, JCS, `.lhreq` parser, sysfs/mountinfo/udev parsers, and the
  API request decoders.
- **E2E via docker compose** (`make e2e`):
  - **Setup:** one `leaseholdd` plus N clients. The fingerprint comes from a fixture tree
    mounted in, which lets the server run in a container *for tests only*.
  - **Basic lease flow:** activate → install → check out to the limit, and confirm the next
    request is denied → `kill -9` a client, and its seat is free after the TTL.
  - **Server restart:** leases survive.
  - **Clone:** copy the data dir to a second server whose fixture is identical. A client that
    talks to both makes the fork get detected.
  - **Snapshot rollback:** restore an old DB, and rollback is detected.
  - **Copy to a different fixture:** the license is inactive there.
- **Load test** (`make load`): 1,000 concurrent clients heartbeating against one server;
  measure p99 latency and memory.

## 13. Work breakdown

| # | Task | Est. |
|---|------|------|
| 1 | `pkg/jcs` + vectors | 2 d |
| 2 | `pkg/license` model, sign/verify, vectors, fuzz | 4 d |
| 3 | `pkg/hostid` core + Linux collectors + boot-disk resolution + virt detection + fixtures | 7 d |
| 4 | `lh-vendor` keygen / issue (from `.lhreq`) / inspect / verify | 3 d |
| 5 | `proto/` + buf/connect codegen in dev image | 2 d |
| 6 | Server skeleton: config, SQLite store + migrations, admin socket | 3 d |
| 7 | Activation: instance key, `.lhreq`, install, vendor-key pinning | 2 d |
| 8 | Lease engine: checkout/heartbeat/checkin, expiry, dup groups, restart persistence | 4 d |
| 9 | `pkg/lease` tokens + event chain + fork/rollback detection + LAN beacon | 4 d |
| 10 | TLS with instance-key certificate + SDK pinning | 2 d |
| 11 | Clock guard | 2 d |
| 12 | Go SDK: discovery, checkout, heartbeat loop, Lost(), typed errors, state cache | 4 d |
| 13 | `lhctl` commands | 3 d |
| 14 | Metrics + logging | 1 d |
| 15 | systemd unit, sysusers, deb/rpm, release config | 2 d |
| 16 | E2E compose suite + load test | 3 d |
| 17 | Docs: admin install guide, vendor integration guide | 2 d |
| | **Total** | **~50 d (≈10 weeks at 1 FTE)** |

**Order:** 1 → 2 → (3 ∥ 5) → 4 → 6 → 7 → 8 → 9 → 10 → 11 → 12 → 13 → 14/15 → 16 → 17.

**Milestones:**
- **M1** (end of task 4): sign and inspect licenses.
- **M2** (end of task 8): seats work end to end without crypto pinning.
- **M3** (end of task 12): full trust chain.
- **M4**: packaged release `v0.1.0`.

**Exit criteria:**
- 1,000 concurrent clients on one modest node.
- A seat is freed within the TTL after `kill -9`.
- A copied license is inactive on another host.
- A cloned server is detected in the E2E scenario.

## 14. Decisions needed

| # | Question | Recommendation |
|---|----------|----------------|
| **D1** | Wire protocol | **connect-go**: one proto definition, serving gRPC for Go and HTTP+JSON for a future C SDK without gRPC. |
| **D2** | TLS trust model | **Pin TLS to the instance key** (zero config, no CA). Optional customer-CA listener later for a web UI. |
| **D3** | Default seat grouping | **`none`** (one seat per process). Vendors set `dup_group` per feature. |
| **D4** | `leaseholdd` in containers/Kubernetes | **Not in v0.1.** Run on a VM or bare metal. Revisit with host-mounted identity or cloud instance identity in Phase 3. |
| **D5** | When a fork or rollback is detected | **Default `warn`** (alert, metric, logged evidence), because legitimate snapshot restores happen. Vendors can choose `deny` per license. |
| **D6** | VM servers | **Allowed by default** and recorded in the license. Vendors can set `allow_virtual: false`. |
| **D7** | Modified-server risk (§8.4) | **Accept and document.** Make vendor-built daemons easy in a later phase. |
| **D8** | Fingerprint threshold | **60% of bound weight + at least one strong match.** |
| **D9** | Default port | **7470**, configurable. Any preference? |
