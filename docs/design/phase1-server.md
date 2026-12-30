# Phase 1 Design: Single Server, Floating Seats (v0.1)

- **Status:** Approved 2026-12-29. All decisions (D1–D10 here, K1–K3 in
  [instance-key.md](instance-key.md)) are made; ready for implementation.
- **Date:** 2026-12-24
- **Platform:** Linux only, amd64 and arm64 ([ADR-0004](../adr/0004-linux-only.md))
- **Licensing model:** every license is bound to exactly one `leaseholdd`. There are no
  serverless licenses ([ADR-0005](../adr/0005-server-bound-only.md)).
- **Deployment model:** vendors build their own `leaseholdd`, one vendor per daemon, with keys
  baked in ([ADR-0008](../adr/0008-vendor-built-daemons.md)).
- **Related:** [instance key design](instance-key.md), [license format spec](../spec/license-format.md), [threat model](../threat-model.md)

## 1. Scope

At the end of Phase 1:

1. A vendor generates a signing key, embeds the public key in their app via the Go SDK,
   builds **their own `leaseholdd`** with `make vendor-build` (vendor keys and sealing
   secret baked in), and issues licenses with `lh-vendor`.
2. A customer installs the vendor's `leaseholdd` on a Linux server, generates an
   **activation request**, and receives a license **bound to that one server**.   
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
│  vendor.key ──────┼──◄── (signed by ────┤  instance key (sealed to host + vendor)  │
│  (Ed25519)        │       instance key) │  session key (memory only, 24 h)         │
│                   │                     │  SQLite: licenses, leases, event chain   │
│  signs license ───┼──► license file ───►│  verifies license, enforces counts       │
│  binding:         │                     └──────▲───────────────────────▲───────────┘
│   instance_key    │                  TLS (pinned│via session cert)     │ unix socket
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
3. **Server instance → session → lease.** Once a day the instance key signs a 24 h session
   certificate for an in-memory session key, and the session key signs every lease token
   ([instance-key.md](instance-key.md) §5).
4. **The app checks the whole chain** using only the vendor public key compiled into it.
   It doesn't need to contact the vendor.

### 2.1 Per-customer vendor keys (default deployment model)

By default, a vendor uses **one signing key per customer site** and ships each customer
an app build and a `leaseholdd` build with that customer's public key embedded
([ADR-0007](../adr/0007-per-customer-vendor-keys.md)). Each customer's `leaseholdd`
also has its own sealing secret. One shared key for all customers is an explicit opt-in
(`--shared-key`). Nothing in the trust chain
changes: "vendor key" in steps 1 and 4 simply means *this customer's* key.

```
 lh-vendor keystore            customer A site                    customer B site
 ├─ acme/cust-A.key ──signs──► license A ─► leaseholdd A ◄── app build A (cust-A.pub)
 └─ acme/cust-B.key ──signs──► license B ─► leaseholdd B ◄── app build B (cust-B.pub)
                                                 ▲
                         app build A ── ✗ ───────┘  (license B is signed by key B, not key A)
```

What it adds:

| Benefit | How |
|---------|-----|
| **No cross-customer seat sharing** | App build A trusts only key A. Pointed at customer B's server (a partner company, a subsidiary over VPN, a leaked hostname), it finds no license it can verify and refuses before sending any client data. With one shared vendor key, app A would accept B's server. |
| **Leaked binaries are traceable and contained** | A binary found on a warez site carries one customer's public key (key-id), which identifies its source. It works only against that customer's server. |
| **Smaller blast radius** (if keys are stored separately, see D10) | A compromised customer key can forge licenses only for that customer's app builds. |
| **Per-customer retirement** | Ending a customer relationship means retiring one key. No other customer is affected. |

What it costs the vendor:
- **A build per customer.** Each app build embeds that customer's key, via `//go:embed`
  or `-ldflags -X`. `lh-vendor customer init <id> --bundle-dir <dir>` (or `customer export`)
  writes the Go, C, and JSON artifacts for the build pipeline.
- **Key management at scale.** `lh-vendor` gets a keystore that maps customer IDs to
  keys and key-ids. `lh-vendor issue --customer <id>` selects the right key automatically,
  so the wrong customer's key can't be used by mistake.
- **Backup is critical.** A lost customer key means that customer needs a new app build
  before they can receive new licenses. Key rotation, planned for v1.0, eases this.

With vendor-built daemons (ADR-0008), the customer's `leaseholdd` build also has that
customer's public key baked in, so it accepts no other key, and there's no pinning step.
Vendors who opt into shared-key mode use the same library and protocol; they give up the isolation in the table above.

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
- Locally administered addresses (bit `0x02`) are discarded. Note that this includes the
  defaults of common hypervisors and clouds: libvirt/QEMU's `52:54:00:…` and AWS ENA's
  `02:…`/`0a:…`/`0e:…` are locally administered. VMs there get no `mac` component.
  VMware (`00:50:56`) and Hyper-V (`00:15:5d`) use registered prefixes and do get one.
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
 1. install the vendor's leaseholdd package; service starts
    → generates the instance key, seals it to this host
      (/var/lib/leasehold/acme/instance.sealed)
 2. lhctl activation-request \
       > acme-request.lhreq                    ──►   3. lh-vendor issue --customer cust-1234 \
                                                          --spec order-1234.yaml \
                                                          --request acme-request.lhreq \
                                                          --out acme.lic
 5. lhctl install acme.lic                     ◄──  4. send acme.lic
    → server verifies against its baked-in
      vendor key; seats available immediately
```

**Activation request** (`.lhreq`): JSON containing the instance public key (with its
algorithm), the hashed fingerprint for that vendor, and platform facts (arch, kernel, virtualization, container).
It's **signed by the instance key**, which proves possession, so nobody can request a
license for an instance key they don't hold. `lh-vendor issue` verifies the request
signature, applies the policy defaults, and warns the vendor about weak bindings or
virtualized servers.

**Vendor key trust on the server.** A **vendor build** has the vendor's public key(s)
compiled in (ADR-0008) and accepts licenses only from them. There's nothing to configure.
The **open-source reference build** has no baked-in key: on the first install the admin
supplies `--vendor-key acme.pub`, `lhctl` prints its fingerprint for comparison with what
the vendor published, and the key is pinned. Either way the *real* enforcement of the
chain happens in the app's SDK (§7), which has the vendor key compiled in.

**Adding seats later:** the vendor issues another license bound to the same instance.
Counts for the same vendor/product/feature **add up** across installed licenses.
**Hardware change:** run a new activation request (same instance key, new fingerprint);
the vendor issues a replacement with `supersedes: [old_id]`, and the server drops the
superseded license on install.

## 5. Lease protocol

### 5.1 Transport
**Decided (D1, [ADR-0006](../adr/0006-protocol-and-transport-security.md)):**
**connect-go** (`connectrpc.com/connect`, Apache-2.0) over HTTPS. One protobuf definition
in `proto/leasehold/v1alpha/` serves **both** gRPC and plain HTTP POST with JSON bodies.
The Go SDK uses gRPC. Client libraries for other languages are built in this project as
needed, from the same `.proto`; a C SDK can use libcurl and JSON with no gRPC dependency.

**TLS 1.3 only (D2).** Server and SDK set `MinVersion: TLS 1.3`. Anything older fails
the handshake: no fallback and no override setting. TLS 1.3 fixes the cipher suites
(AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) and always provides forward secrecy. Key
exchange prefers the hybrid post-quantum **X25519MLKEM768** group and falls back to X25519.
This protects recorded traffic against future quantum decryption ("harvest now, decrypt
later"). There is no 0-RTT early data, so there's no replay risk.

Default port: set per vendor build (`DEFAULT_PORT`); the reference build uses TCP **7470** (D9). Always configurable.

### 5.2 Calls

| RPC | Request | Response |
|-----|---------|----------|
| `GetServerInfo` | — | installed licenses (signed files), current and previous session certificates, server time, chain head |
| `Checkout` | vendor, product, feature, version, count, client nonce, client info (user, host, pid, app version), the most recent lease token received from this instance and the session certificate that signed it (§8.2) | `LeaseToken` or a typed denial (`NO_SUCH_FEATURE`, `ALL_SEATS_IN_USE`, `VERSION_NOT_COVERED`, `EXPIRED`, `HOST_MISMATCH`, …) |
| `Heartbeat` | lease ID, client nonce | renewed `LeaseToken` |
| `Checkin` | lease ID | — |

Client info is sent **in clear to the customer's own server**, because admins need to see
who holds a seat. It never leaves the site.

### 5.3 Lease token
Canonical JSON (JCS) signed with the **session key** ([instance-key.md](instance-key.md) §5),
with domain prefix `"leasehold-lease-v1" 0x00`. The token names its `session_key_id`, so
the client knows which session certificate verifies it:

```json
{ "format_version": 1, "lease_id": "01JG…", "license_id": "01JF…", "vendor": "acme",
  "product": "solver", "feature": "solver-pro", "count": 1,
  "attributes": { "max_cores": "64" }, "client_nonce": "r4nd…",
  "issued_at": "…Z", "expires_at": "…Z", "heartbeat_interval": 60,
  "session_key_id": "…", "chain": { "seq": 18342, "head": "b64url…" } }
```

`chain` is the event-chain position when the token was issued: just after the grant
event for a checkout, the current head for a renewal (§8.2).

**A token can outlive its session certificate.** Certificates last 24 h and rotate after
20 h, so a token issued shortly before a certificate expires may run past it if the lease
TTL is longer than the time left. Clients accept a token whose signing certificate was
valid at the token's `issued_at`; they don't require it to be valid at `expires_at`. The
server keeps the previous certificate in `GetServerInfo` for exactly this window.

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

**Trust note:** the username is **reported by the client** and can be faked. For grouping,
"host" is the **TCP source address the server observes**, not a hostname the client
reports. This way `host` and `user_host` grouping can't be abused from other machines.
`user`-only grouping is trust-based and documented as such (see D3).

Grouping never applies to an empty identity: a client that reports no username, or a
request with no observable source address, takes its own seat. Otherwise every anonymous
client would share one seat.

**Rules as implemented (task 8, `internal/server/leases`):**
- **Pools:** a feature's seats add up across every license that can grant it right now
  (license spec §6). A `count` of 0 anywhere makes the pool unlimited. Live leases are
  capped at 100,000 per server, so an unlimited feature can't be used to fill the disk.
- **Granting license:** each grant and renewal is attributed to the eligible license that
  stays valid longest. Its feature entry supplies the token's `attributes` and
  `max_lease_ttl`, and its expiry caps `expires_at`.
- **Shrinking pools:** if a license expires, goes inactive or is replaced by one with fewer
  seats, existing leases aren't cut off at once. At their next heartbeat, seat groups are
  ranked oldest first, and those beyond the new count are refused (`ALL_SEATS_IN_USE`).
  The newest users lose seats first.
- **Renewal re-checks everything:** a heartbeat re-runs the feature, version and time
  checks against the current licenses. It's refused with the matching reason, and the
  lease ends, if they no longer pass.
- **Refusals:**
  - An expired lease is not revived; the client checks out again (`LEASE_EXPIRED`).
  - A wrong `client_nonce` is a `PERMISSION_DENIED` error, not a denial. Lease ids are shown
    to administrators and aren't secrets; the nonce is.
- **Revocation:** a revoked lease frees its seats at once. The row stays until its
  expiry, so the client's next heartbeat gets `REVOKED`.
- **No token, no seat:** a checkout is refused with `UNAVAILABLE` when there's no session
  key to sign a token. If signing fails after the seat was taken, the seat is released.
- **Durability:** every grant, renewal, checkin and revocation is committed
  (`synchronous=FULL`) before the reply. Expired rows are swept every 30 s. The licenses
  are re-evaluated against the host at the same interval and after every install.
- **TLS:** the client API serves a self-signed X.509 wrapper around the current session's
  TLS key. Clients trust it by pinning `tls_spki_sha256` from the session certificate
  (`pkg/client`, task 10), not through the X.509 chain.

## 6. License verification on the server

On install and at startup, for each license:
1. Check the signature against the vendor key: baked in (vendor build) or pinned (reference build) (spec §7).
2. `binding.type == "server"`, `binding.instance_key` equals our instance key, and the license's `vendor` is this daemon's vendor.
3. Host fingerprint score ≥ policy (§3.5). If `allow_virtual: false` and we detect a VM, refuse.
4. Time window, using the clock guard (§9).

Licenses that fail any step stay installed but **inactive**, and the failed step is
visible in `lhctl licenses`. The server re-checks hourly and immediately after `install`.

## 7. Client-side verification (Go SDK)

The SDK trusts **only** the vendor public key compiled into the app:

1. Connect with TLS 1.3. The server presents a self-signed certificate for its **TLS
   key**, an ECDSA P-256 key generated in memory with each session, separate from the
   instance key. The SDK records the peer's public key; it doesn't use a CA trust store.
2. Call `GetServerInfo`. This sends no user or host data. The response carries the
   installed licenses and the current **session certificate**
   ([instance-key.md](instance-key.md) §5), which is signed by the instance key and names
   the session key and the TLS key's SPKI hash.
3. Verify a license with the embedded vendor key. The license names `instance_key`.
4. Verify the session certificate with that `instance_key`, check that it's within its
   validity window, and require its `tls_spki_sha256` to equal the TLS peer key from
   step 1. If any check fails, disconnect **before** sending `Checkout` or any client
   information. This gives MITM protection with zero configuration, no CA, and no
   long-lived certificate to expire. (A corporate-CA listener for a future web UI would be
   separate; SDK traffic always stays pinned.)

   *Why a separate P-256 TLS key:* Ed25519 certificates are valid in TLS 1.3, but some TLS
   stacks that future client libraries may use don't accept them, notably Windows SChannel
   (used by .NET on Windows) and some Java and embedded stacks. P-256 works everywhere.
   The session certificate keeps it chained to the vendor-certified instance key, and the
   TLS key rotates with each session without reactivating the license.
5. On each token, verify the session-key signature (via `session_key_id`), that
   `client_nonce` is ours, that `vendor/product/feature` match the request, and that
   `expires_at` is in the future.
6. Cache the verified license and the latest signed lease token (§8.2) in
   `$XDG_STATE_HOME/leasehold/<vendor>/`.

**As implemented (task 10, `pkg/client`):**
- **Every connection is checked in the handshake.** `client.Dial` fetches and verifies
  `GetServerInfo`, then hands out an API client whose TLS `VerifyConnection` accepts
  only keys named by a session certificate that is valid now (within `MaxClockSkew`,
  default 24 h). The check covers every connection, including ones opened later by
  HTTP/2 or by a retry, so a refused connection carries no request bytes.
- **Rotation:** a key no known certificate names makes the client fetch `GetServerInfo`
  again, over a separate connection that carries nothing but that call, and check
  again. That's safe because a key is pinned only through a certificate that verifies
  back to the vendor key: a man in the middle can relay genuine certificates but can't
  present the TLS key they name. These on-demand fetches are limited to one per second.
- **Licenses:** only those signed by a compiled-in vendor key, for this vendor, count.
  Others (for example another customer's) are skipped. All of them must name the same
  instance key.
- **Tokens:** `VerifyToken` finds the signing certificate by `session_key_id` (current
  or previous), fetching again once if it's unknown. It then checks the vendor, product,
  feature and nonce, that the token names one of the verified licenses, and that it was
  issued within its certificate's validity (§5.3). Expiry is judged on the server's
  clock: the client records the offset from `server_time`, so a wrong local clock
  doesn't make valid leases look expired.
- The result carries the token and the certificate that signed it, the pair the SDK
  presents as evidence with its next checkout (§8.2). Discovery, the heartbeat loop and
  the state cache (steps 6 and the list below) are task 12.

**Server discovery:**
1. `Config.Servers` set in code
2. `$LEASEHOLD_<VENDOR>_SERVER`, then `$LEASEHOLD_SERVER` (comma-separated `host:port` lists)
3. `/etc/leasehold/<vendor>/client.conf`
4. DNS SRV `_leasehold-<vendor>._tcp.<search domain>`

Because each vendor runs its own daemon (ADR-0008), discovery is per vendor.

With several servers listed, the SDK tries them in order.

**As implemented (task 12, `pkg/client`):**
- **`client.New`** checks the configuration and touches no network. **`Checkout`** runs
  discovery once, in the order above. The first source that names any server wins;
  addresses without a port get 7470 (`Config.DefaultPort`). `client.conf` holds
  `server host[:port]` lines; other keys are ignored, for later versions. A missing SRV
  record isn't an error. Discovery needs no trust of its own: whatever it returns gets
  only a `GetServerInfo` until it proves itself (task 10).
- **Servers are tried in order.** A server that is unreachable or untrusted is skipped.
  A refusal also moves on to the next server, since another may have free seats. If
  all refuse, the first refusal is returned. If none can be used, the error wraps
  `ErrNoServer` and each server's failure, so `errors.Is(err, ErrUntrusted)` still works.
- **Typed errors:** `*DeniedError` carries the reason, the detail and the seat holders.
  It matches `ErrDenied` plus `ErrNoSuchFeature`, `ErrAllSeatsInUse`,
  `ErrVersionNotCovered`, `ErrExpired`, `ErrLicenseInactive`, `ErrRevoked` or
  `ErrLeaseExpired`.
- **Each checkout** sends a fresh 32-byte nonce and the local `client_time` (§9). It also
  sends the user, host, pid and app version (OS defaults, overridable), plus the
  evidence below.
- **Renewal:** a `Lease` heartbeats at the token's `heartbeat_interval`. After a failure
  it retries every sixth of the interval (at least 1 s), up to the lease's expiry. The
  expiry is converted from the server's clock to a local monotonic deadline. `Lost()`
  closes at that deadline, or at once when the server says the lease no longer exists
  (`REVOKED`, `LEASE_EXPIRED`), since retrying can't help then. Other refusals
  (`LICENSE_INACTIVE` while a clock is corrected, say) are retried, because they may
  clear. `Err()` wraps `ErrLeaseLost` and the cause. `Release()` stops renewing and
  checks the seats in; it never closes `Lost()`. `Client.Close()` releases everything.
- **A server restart** costs nothing: renewals reconnect, the pin check picks up the new
  session's TLS key, and tokens from the new session key verify.
- **State cache:** after every grant and renewal, the token and the certificate that
  signed it are written atomically (mode 0600, directory 0700). They go in
  `evidence-<instance key id>.json` under `Config.StateDir`. That defaults to
  `$XDG_STATE_HOME/leasehold/<vendor>`, else `~/.local/state/...`, or `%LocalAppData%`
  on Windows; `"off"` disables it. The next checkout to a server with that instance key
  presents them as evidence (§8.2). Keying by instance key is what catches a clone,
  which has the same key as the original. Licenses aren't cached, because each
  connection verifies them afresh from `GetServerInfo`.
- **Portable:** the SDK builds for Linux, macOS and Windows (checked with `GOOS`).

The SDK contains only networking and crypto, with no host-fingerprint code, so it compiles
for any OS Go supports. Only `leaseholdd` must run on Linux.

## 8. One license, one server

This is the central security property. There are three ways to run a second server, and
three layers of defense against them.

### 8.1 A different machine with the same license → **prevented**
- The license names the instance key. A fresh `leaseholdd` generates a different key, so
  the license is inactive there (§6 step 2).
- Copying the data directory copies only the **sealed** instance key. It can't be unsealed
  on other hardware, because the threshold sealing enforces the same policy as §3.5
  cryptographically ([instance-key.md](instance-key.md) §4). The genuine daemon also
  refuses on the fingerprint check (a score of 4 against a minimum of 9).
- A homemade or modified server without the instance private key can't sign session
  certificates or tokens that apps accept (§7). The stock open-source build can't unseal
  a vendor build's key, because it lacks the vendor's sealing secret.

### 8.2 A cloned VM or a restored snapshot → **detected** by fork detection
A clone has an identical fingerprint *and* instance key, so §8.1 can't stop it. Instead,
we make clones **visible**:

- **Event chain:** every seat grant, return, revocation and expiry appends to a hash
  chain, `head_n = SHA-256(head_{n-1} ‖ event_n)`, stored with each `seq` in SQLite.
  Each lease token carries `(seq, head)`.
- **Clients act as witnesses:** the SDK keeps the most recent **signed lease token** it
  received from each instance key, with the session certificate that signed it, and
  presents both with every `Checkout`. Only the signed token counts as evidence. A bare `(seq, head)` pair would let any user fake a fork
  with made-up numbers and trigger the `on_fork` reaction, which with `deny` amounts to a
  denial of service. Because the token is signed by a session key that the instance key certified, only a genuine
  server could have produced it.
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

**As implemented (task 9):**
- **Chain format:** `head_n = SHA-256("leasehold-chain-v1" 0x00 ‖ head_{n-1} ‖ body_n)`,
  with `head_0` all zeros. `body_n` is the JCS form of
  `{"seq", "at", "kind", "data"}` and is stored as hashed, so `lhctl integrity` can
  recompute every head. A test vector is in `internal/server/store/chain_test.go`.
- **Events:** `chain.start` (names the instance key), `session.issue`, `license.install`,
  `lease.grant`, `lease.checkin`, `lease.end` (refused renewal), `lease.revoke`,
  `lease.expire` (one per sweep), `integrity.fork|rollback|clone`, `integrity.ack`. Each
  is written in the same transaction as the change it records.
- **Renewals aren't events.** A renewed token carries the current head instead. That is
  enough for detection: a clone diverges at its first grant, and a rollback shows as a
  `seq` beyond the chain's end. It also keeps 1,000 clients heartbeating every 60 s from
  adding 1.4 million rows a day.
- **Evidence is the token *plus* its session certificate.** A clone mints its own
  session keys, which the original has never seen, so the server checks the certificate
  against its own instance key and then the token against the certificate's session key.
  Expiry doesn't matter: an old genuine token is still evidence. Anything that doesn't
  verify is ignored, and the checkout goes ahead.
- **Findings:** a `seq` beyond the chain's end is recorded as `rollback`, and a different
  head at a known `seq` as `fork`. Each token position is recorded once, under the first
  kind found: a restored server's chain later grows past the token, and the same
  rollback then looks like a fork.
- **`on_fork: deny`:** a finding makes every `deny` license **issued before it was
  detected** inactive (`LICENSE_INACTIVE`, on checkout and renewal). The checkout that
  carried the evidence is already refused. A license the vendor issues afterwards is
  unaffected, which is how the vendor lifts it. `lhctl integrity ack --reason` records the
  customer's explanation in the chain but doesn't lift `deny`, or `deny` would be no
  stronger than `warn`.
- **Beacon:** the datagram is the session certificate plus a payload signed by the
  session key (domain `leasehold-beacon-v1`), with `instance_key_id`, `boot_nonce`,
  `session_key_id`, `sent_at` and `chain_seq`. An unsigned beacon would let anyone on the
  LAN raise clone findings, which under `deny` is a denial of service. A beacon counts
  only if `sent_at` is within 2 minutes of the receiver's clock and after the receiver
  started, so a recorded beacon can't be replayed against a later boot. The default group
  is `239.255.76.72` (organization-local scope) on the client API's port, over UDP, with
  TTL 1. It's configurable with `beacon:`, or set to `off`. If the group can't be
  joined, a warning is logged and only client witnesses remain.
- **Not yet:** the `leasehold_integrity_violation` metric (task 14), and the Phase 2
  usage reports that carry findings to the vendor. Until then, `lhctl status` and the
  error log show them.
- **Research item:** the VM Generation ID (vmgenid) changes on clone and snapshot restore
  in Hyper-V, VMware, and QEMU. If Linux exposes a usable signal to an unprivileged daemon
  (for example the `NEW_VMGENID` uevent), it can feed the same detection.

### 8.3 VM cloning remains a known residual risk
No offline mechanism can prevent a bit-for-bit VM clone on an isolated network. Vendors
who need certainty can:
- set `allow_virtual: false` (bare-metal servers only), or
- use `on_fork: deny`, or
- wait for TPM-resident instance keys ([instance-key.md](instance-key.md) §6), where a
  **physical** TPM can't be cloned.

Phase 2's hash-chained, signed usage reports add **after-the-fact evidence**: two diverging
report histories under one instance key prove cloning at true-up time.

### 8.4 A modified `leaseholdd` → **mitigated by vendor builds** (D7, ADR-0008)
The seat count is enforced by code running on customer hardware, so the question is what
it takes to run *different* code with the genuine identity:

- **Rebuilding from the open-source code no longer works.** The instance key is sealed
  with the vendor's build-time secret, so a stock or modified open-source build can't
  unseal it, even on the genuine machine.
- **What remains is reverse engineering the vendor's binary:** recover the sealing
  secret and unseal logic, or patch the binary in place, or dump the in-memory session
  key every 24 h. Vendors raise this bar further with obfuscation and anti-tamper in
  their builds.
- That residual risk is the same one every proprietary on-prem license manager accepts.
  Beyond that point it's a contractual and legal matter. See
  [instance-key.md](instance-key.md) §7 for the full comparison, including TPM.

## 9. Clock-rollback protection (server)

1. **High-water mark** of verified time, stored in SQLite and appended to the event chain.
2. **Filesystem evidence:** compare the clock with the newest mtime of
   `/var/lib/systemd/timesync/clock`, `/var/log/wtmp`, and the active journal file.
3. **Clients as witnesses:** SDKs send their local time with `Checkout`. If many clients
   disagree with the server by more than the tolerance, the server raises a clock-skew
   warning.
4. A server clock behind the evidence by more than the tolerance (default 24 h) means
   licenses go **inactive** with reason `CLOCK_TAMPERED` until the clock is corrected.

**As implemented (task 11, `internal/server/clockguard`):**
- **The daemon decides by a verified time, not the system clock.** The verified time
  is the later of the system clock and the high-water mark, advanced by the monotonic
  clock while the daemon runs. License windows, lease expiry, token times, session
  certificates and beacons all use it. A clock set back therefore extends nothing, even
  within the tolerance: time carries on from the mark. Setting the clock back a little
  every day doesn't freeze it either; the gap grows until it trips.
- **High-water mark:** stored in `meta` (`clock_verified`) at every license evaluation
  (every 30 s) and at shutdown. On start the mark is the later of that and the last
  event's time. A `clock.mark` event goes into the chain every hour as an audit trail.
- **Tampering** means the system clock is more than the tolerance (24 h, not
  configurable by the customer) behind the strongest of these:
  1. the verified time;
  2. the newest modification time of `/var/lib/systemd/timesync/clock`,
     `/var/log/wtmp`, or the active journal (`/var/log/journal/*/system.journal`,
     `/run/log/journal/*/system.journal`). Missing files are skipped;
  3. the newest installed license's `issued_at`, which the vendor signed.

  Every license is then inactive with a reason starting `CLOCK_TAMPERED:`, so checkouts
  and renewals are denied with `LICENSE_INACTIVE`. The change is recorded as
  `clock.tamper`, and correcting the clock records `clock.ok` and lifts it at the next
  evaluation. File times and `issued_at` are evidence only, never folded into the
  verified time. The files are rewritten with the corrected clock and so heal by
  themselves.
- **Forward steps are taken as they come.** A step can't be told apart from an NTP
  correction, and it only shortens licenses. A clock once set far ahead (say, a wrong
  date at boot) leaves the mark there, though, and the server tampered after the
  correction. **Recovery:** the vendor issues a new license. Installing a license newer
  than every installed one, while the mark is more than the tolerance ahead of the
  system clock, sets the verified time back to the later of its `issued_at` and the
  system clock (`clock.reanchor`). The session is rotated too. Each new license can do
  this once. The most an operator gains by abusing it is the time between the vendor
  issuing the license and its install.
- **Client witnesses:** `CheckoutRequest.client_time` is recorded per client (observed
  address plus reported host, last hour, at most 256 clients). If at least 3 clients'
  median clock is more than the tolerance from the server's, `lhctl status` shows a
  warning. Client clocks never make licenses inactive: the customer controls them as
  much as the server's. The Go SDK sends `client_time` from task 12.
- **Residual risk:** an operator who deletes the database also deletes the mark. What
  remains then is the file evidence, the license's `issued_at`, and fork/rollback
  detection through client witnesses (§8.2). Faking file times as well defeats the
  rest, the residual risk threat model A6 accepts.
- `lhctl status` shows a `clock:` line: ok, ok with the system clock behind the verified
  time, or the `CLOCK_TAMPERED` reason, plus any client warning.

## 10. Operations

### 10.1 Packaging and service
- deb and rpm packages (goreleaser nfpm) plus tar.gz, built **by the vendor** with
  `make vendor-build` (ADR-0008). The packages create the system user
  `leasehold-<vendor>` via `sysusers.d`. One vendor per daemon, so several vendors'
  daemons install side by side.
- systemd unit `leaseholdd@<vendor>.service` (or the vendor's own name) with these
  settings:
  - `User=leasehold-<vendor>`
  - `LimitCORE=0` (no core dumps containing key material)
  - `AmbientCapabilities=CAP_DAC_READ_SEARCH` and `CapabilityBoundingSet=CAP_DAC_READ_SEARCH`
  - `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`
  - `StateDirectory=leasehold/<vendor>`, `ConfigurationDirectory=leasehold/<vendor>`, `RuntimeDirectory=leasehold/<vendor>`
  - `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`
- **Paths:**
  - `/etc/leasehold/<vendor>/leaseholdd.yaml` (config)
  - `/var/lib/leasehold/<vendor>/` (`instance.sealed`, `leasehold.db`)
  - `/run/leasehold/<vendor>/admin.sock`
- **Containers:** `leaseholdd` inside Docker/Kubernetes is not supported in v0.1, because
  container fingerprints are meaningless (D4). Run it on a VM or bare metal.

### 10.2 Administration (`lhctl`)
`lhctl` talks to the server over the **unix socket** `/run/leasehold/<vendor>/admin.sock`,
choosing the vendor with `--vendor`, or automatically when only one daemon is installed.
Access is controlled by file permissions: group `leasehold-admin`. There's no network
admin API in v0.1.

| Command | Purpose |
|---------|---------|
| `lhctl status` | version, instance key id, uptime, integrity state, clock state |
| `lhctl licenses` | installed licenses, active/inactive + reason, features, counts, expiry |
| `lhctl leases [--feature f]` | who holds what (user, host, since, expires) |
| `lhctl revoke <lease-id>` | free a seat now. The client loses it at its next heartbeat. |
| `lhctl activation-request` | produce `.lhreq` |
| `lhctl install <file.lic> [--vendor-key k.pub]` | install and verify (`--vendor-key` only for the reference build, which pins it) |
| `lhctl hostid [--check]` | show collected component *kinds* and the match score per license |
| `lhctl integrity [ack --reason "…"]` | show fork/rollback events; record an admin acknowledgment in the chain (D5) |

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
pkg/lease/                  lease token + session certificate formats, sign/verify, chain types
pkg/instancekey/            KeyStore interface, SealedStore (threshold sealing), session keys,
                            memory hygiene (mlock, wipe, PR_SET_DUMPABLE)
internal/vendorbuild/       code generation for vendor builds (baked keys, sealing secret)
pkg/client/                 Go SDK
internal/server/            config, store (SQLite, modernc.org/sqlite), activation,
                            lease engine, chain/fork detection, beacon, clockguard, API
cmd/leaseholdd, cmd/lhctl, cmd/lh-vendor   (lh-vendor gains `build-secret`)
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
    VendorKeys:     []string{acmePub},   // embedded "lhpub1:…"
    ProductVersion: "2027.03",
    // Servers: optional; otherwise $LEASEHOLD_ACME_SERVER, $LEASEHOLD_SERVER, client.conf, DNS SRV
})
defer c.Close()
lease, err := c.Checkout(ctx, "solver-pro")      // typed errors: ErrAllSeatsInUse, ErrNoSuchFeature, ...
var denied *client.DeniedError
if errors.As(err, &denied) { /* tell the user who holds seats: denied.Holders */ }
defer lease.Release()

go func() { <-lease.Lost(); saveAndExit(lease.Err()) }() // renewal failed past expiry, or revoked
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
| 4 | `lh-vendor` keystore / customer / issue (from `.lhreq`) / inspect / verify | 3 d |
| 5 | `proto/` + buf/connect codegen in dev image | 2 d |
| 6 | Server skeleton: config, SQLite store + migrations, admin socket | 3 d |
| 7 | Activation: `.lhreq`, install, baked-in vendor keys / reference-build pinning | 2 d |
| 7a | `pkg/instancekey`: KeyStore interface, threshold sealing (Shamir + AES-GCM), vectors | 4 d |
| 7b | Session certificates + rotation; SDK chain update | 2 d |
| 7c | Memory hygiene (mlock, wipe, non-dumpable) | 1 d |
| 7d | `make vendor-build`, `lh-vendor build-secret`, codegen, per-vendor namespacing (paths, units, discovery) | 3 d |
| 8 | Lease engine: checkout/heartbeat/checkin, expiry, dup groups, restart persistence | 4 d |
| 9 | `pkg/lease` tokens + event chain + fork/rollback detection + LAN beacon | 4 d |
| 10 | TLS with session-certified key + SDK pinning | 2 d |
| 11 | Clock guard | 2 d |
| 12 | Go SDK: discovery, checkout, heartbeat loop, Lost(), typed errors, state cache | 4 d |
| 13 | `lhctl` commands | 3 d |
| 14 | Metrics + logging | 1 d |
| 15 | systemd unit, sysusers, deb/rpm, release config | 2 d |
| 16 | E2E compose suite + load test | 3 d |
| 17 | Docs: admin install guide, vendor integration guide | 2 d |
| 18 | License renewal ([license-renewal.md](license-renewal.md)): formats, server + SDK enforcement, checkpoint check, `lhctl`/`lh-vendor` commands, alerts | 5 d |
| | **Total** | **~65 d (≈13 weeks at 1 FTE)** |

**Order:** 1 → 2 → (3 ∥ 5) → 4 → 6 → 7 → 7a → 7b → 7c → 8 → 9 → 10 → 11 → 12 → 13 → 7d → 14/15 → 16 → 17.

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
- A vendor build's sealed key can't be opened by the reference build or on a different fixture host.


## 14. Decisions (all decided 2026-12-29)

New to the trust chain? [instance-key.md §1.3](instance-key.md) explains why the vendor key
signs the license but not the lease tokens.

Each decision lists the question, why it matters, the alternatives, a recommendation, and
what changes if you choose otherwise. Summary:

| # | Decision | Recommendation |
|---|----------|----------------|
| D1 | Wire protocol | ✅ **Decided 2026-12-29:** connect-go (gRPC + HTTP/JSON from one definition) |
| D2 | TLS trust model | ✅ **Decided 2026-12-29:** pin TLS to the instance key; TLS 1.3 only |
| D3 | Default seat grouping | ✅ **Decided 2026-12-29:** `none` (one seat per process) |
| D4 | `leaseholdd` in containers/Kubernetes | ✅ **Decided 2026-12-29:** not in v0.1 |
| D5 | Reaction to fork/rollback | ✅ **Decided 2026-12-29:** `warn` by default; `deny` per license |
| D6 | Servers running in VMs | ✅ **Decided 2026-12-29:** allowed, and recorded in the license |
| D7 | Modified-server risk | ✅ **Revised 2026-12-29:** mitigated by vendor builds + sealed instance key (ADR-0008) |
| D8 | Fingerprint threshold | ✅ **Decided 2026-12-29:** 60% of bound weight + one strong match |
| D9 | Default port | ✅ **Decided 2026-12-29:** 7470 for the reference build (IANA check before v0.1); vendor builds set their own |
| D10 | Storing per-customer vendor keys | ✅ **Decided 2026-12-29:** independent key per customer, encrypted keystore |
| K1 | Instance key protection at rest | ✅ **Decided 2026-12-29:** threshold host sealing + vendor secret ([instance-key.md](instance-key.md) §8) |
| K2 | In-memory session keys | ✅ **Decided 2026-12-29:** 24 h session certificates |
| K3 | Instance key algorithm | ✅ **Decided 2026-12-29:** algorithm-agile field (Ed25519 now, P-256 for TPM) |

---

### D1: Wire protocol

> **Decided 2026-12-29: Option A (connect-go).** Client libraries for other languages are built in this project as needed, from the same `.proto`. See [ADR-0006](../adr/0006-protocol-and-transport-security.md).

**Question.** Which protocol do clients use to talk to `leaseholdd`?

**Why it matters.** The protocol is the hardest thing to change after release: every
vendor's shipped application embeds a client. It also decides how hard non-Go SDKs are
to write, especially the C SDK planned for Phase 3, which most other language bindings
will build on.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. connect-go** (Connect protocol + gRPC + gRPC-Web from one handler) | One `.proto` is the schema for every language. The same endpoint answers gRPC (Go SDK) and plain `POST /leasehold.v1alpha.LeaseService/Checkout` with JSON (C SDK via libcurl, or `curl` for debugging). Works over HTTP/1.1 and HTTP/2, so it passes old proxies. Small dependency tree. Apache-2.0, CNCF project. | Smaller ecosystem than grpc-go. Non-Go Connect client libraries are fewer, though plain JSON over HTTP makes that matter less. |
| B. grpc-go + grpc-gateway (REST translation) | The most widely used RPC stack; mature tooling. | Two servers to configure (gRPC plus a REST proxy layer); a heavier dependency tree. A C client means either gRPC C-core (a large C++ dependency, painful to embed in vendor apps) or the REST gateway. gRPC requires HTTP/2 end to end, which some corporate proxies break. |
| C. Hand-written REST/JSON (net/http + OpenAPI) | Simplest possible stack; every language has HTTP and JSON. | No single schema enforced by codegen, so the schema drifts between SDKs unless OpenAPI is maintained carefully. We'd write by hand what Connect generates. |
| D. Custom binary TCP protocol (the FlexLM approach) | Smallest messages; no HTTP stack. | Everything by hand: framing, versioning, TLS integration, every SDK. Firewall teams dislike unknown protocols. No benefit at our message rates (heartbeats once a minute). |

**Recommendation: A (connect-go).** It gives a schema-first protocol with gRPC for Go
*and* a JSON-over-HTTP path for C, with no proxy layer. It also settles PLAN.md open
question 3.

**If you choose differently.** B adds a gateway component and makes the C SDK harder.
C means maintaining an OpenAPI spec as the source of truth. D adds roughly 2–3 weeks to
Phase 1 and to every future SDK.

---

### D2: TLS trust model

> **Decided 2026-12-29: Option A, TLS 1.3 only.** The TLS key is ECDSA P-256, for compatibility with every client stack. It's certified through the session certificate, which the instance key signs (§7, [instance-key.md](instance-key.md) §5). Key exchange prefers hybrid post-quantum X25519MLKEM768. See [ADR-0006](../adr/0006-protocol-and-transport-security.md).

**Question.** How does a client know it's talking to the real licensed server, and how is
the connection encrypted?

**Why it matters.** Lease tokens are already signed (via the instance key's session certificate), so an attacker
on the network **can't forge seats** whatever TLS does. TLS protects two things: the
**privacy** of what clients send (usernames, hostnames) and **reliability**, meaning a
man-in-the-middle can't silently drop or delay traffic undetected. The bigger operational
issue is that **certificate expiry is a classic cause of license outages**: when the
certificate expires, every user of every licensed product stops at once.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Self-signed certificate using the instance key; SDK pins it to the `instance_key` in the vendor-signed license** | No configuration and no certificate authority, which suits air-gapped sites. The certificate never needs renewal, because the pin is on the key, not on an expiry date. The client verifies "this is *the* licensed server," which is stronger than "some server with a valid certificate." | Enterprise PKI teams sometimes require certificates from the corporate CA. TLS-inspecting middleboxes would break the connection (rare between hosts on an internal LAN). Ed25519 TLS certificates need OpenSSL 1.1.1+ in a future C SDK. *Variant:* use an ECDSA P-256 TLS key certified by the instance key, for maximum client compatibility. |
| B. Customer-supplied certificate from the corporate CA; SDK uses the system trust store | Satisfies PKI policy; familiar to admins. | Setup on every install. Expiry causes outages. It proves "a server the CA trusts," not "the licensed server," so we'd still need instance-key checks on top. |
| C. Leasehold runs its own private CA and distributes the CA certificate to clients | Standard TLS on the wire. | Client machines must get the CA certificate somehow, which is a deployment burden for every vendor app. Still subject to expiry. |
| D. No TLS; rely on signed tokens only | Simplest. | Usernames and hostnames go over the network in cleartext. Security reviewers will reject it. |

**Recommendation: A**, using the ECDSA P-256 variant if we want the widest compatibility
for the C SDK. Add B later as an *optional second listener* for the web UI only. SDK
traffic stays pinned.

**If you choose differently.** B or C adds certificate lifecycle work (renewal, alerts)
to Phase 1, plus admin documentation; the instance-key check remains either way. D isn't
recommended.

**Per-customer vendor keys** (§2.1) work unchanged with Option A. The client's single
trust anchor is the customer-specific public key in its build. It verifies the license,
which certifies the instance key, which endorses the TLS key. An app build for customer A
connecting to customer B's server fails at step 4 of §7, before it sends any client
data. How the vendor stores many keys is D10.

---

### D3: Default seat grouping (`dup_group`)

> **Decided 2026-12-29: Option A (`none`).** Host grouping uses the server-observed source address.

**Question.** When the same user starts the app several times, does each instance take a
seat?

**Why it matters.** This decides how far a customer's purchased seats stretch, so vendors
care about it commercially and end users notice it immediately. The default also applies
to every license that doesn't set the field, so changing it later silently changes
existing customers' entitlements.

**Options** (all remain available per feature; the question is only the default)

| Default | For | Against |
|---------|-----|---------|
| **A. `none`**: every checkout takes a seat | Strictest and simplest to explain ("50 seats = 50 running copies"). It can't be gamed. Vendors who want more generous counting set it explicitly. | Users who open three windows use three seats, which may cause complaints if the vendor forgets to set grouping. |
| B. `user_host`: one seat per user per machine | Matches how engineering tools are commonly licensed; friendly to end users. | Vendors who expected strict counting get generous counting by surprise. |
| C. `user`: one seat per user across machines | Close to "named user" licensing. | **Spoofable:** the username is reported by the client. A modified or misconfigured client claiming the same username could share one seat across a whole team. |
| D. `host`: one seat per machine | Good for "per workstation" products. | Shared multi-user hosts (VDI, build servers) count many users as one. |

**Security detail (applies to every option).** The server identifies the "host" by the
**TCP source address it observes**, not a hostname the client reports, so `host` and
`user_host` grouping can't be abused from other machines. NAT and VDI gateways can merge
many users onto one address, which the vendor guide will cover. `user`-only grouping is
inherently trust-based.

**Recommendation: A (`none`).** A conservative default can be loosened per license
without surprises; a generous default can't be tightened without breaking customers.

**If you choose differently.** Only the default constant and the documentation change;
the engine supports all four modes either way.

---

### D4: Running `leaseholdd` in containers / Kubernetes

> **Decided 2026-12-29: Option A.** Not supported in v0.1. Revisit in Phase 3 with cluster identity combined with cloud instance identity.

**Question.** Do we support running the license server as a container in v0.1?

**Why it matters.** Many customers deploy everything to Kubernetes, and some will ask for
it immediately. But our "one license, one server" guarantee rests on a **host
fingerprint**, and a container has no stable host identity: MACs and hostnames are
random, machine-id comes from the image, and pods move between nodes.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Not supported in v0.1**: run on a VM or bare metal (the container image is used only for tests) | The security model stays intact and simple. A license server is a small, stable service that fits easily on one VM. | Kubernetes-only shops must run one VM, which is some friction. |
| B. Container with host identity mounted in (read-only `/sys`, `/etc/machine-id`, `hostNetwork`, pinned to one node) | Works with the existing fingerprint code. | If the pod moves to another node, the fingerprint no longer matches and licensing stops. Pinning the pod to a node defeats much of Kubernetes' value. Mounting host paths needs privileges that security teams often refuse. |
| C. Bind to Kubernetes cluster identity (for example the `kube-system` namespace UID) plus a persistent volume for the key | Survives pod rescheduling; Kubernetes-native. | That UID is readable by anyone with API access and is copied by an etcd backup/restore, so a cloned cluster passes. Weaker than hardware binding, and it needs a separate design and threat analysis. |
| D. Instance key only, with no host fingerprint; rely on fork detection | Works anywhere. | Copying a Kubernetes Secret clones the server in one command, so the only protection left is detection, which network isolation defeats. |

**Recommendation: A for v0.1.** Revisit in Phase 3 with C combined with **cloud instance
identity** (signed by the cloud provider). That would give managed-Kubernetes customers a
strong binding.

**If you choose differently.** B adds about 2 days (docs, manifests, a node-pinning
guide) and an outage risk when pods move. C or D need a new binding type in the license
format and a threat-model revision, which adds roughly 1–2 weeks.

---

### D5: Reaction to a detected fork (clone) or rollback

> **Decided 2026-12-29: Option A (`warn`)** by default; vendors may set `on_fork: deny` per license. `lhctl integrity ack` records admin acknowledgments in the chain.

**Question.** When the server proves it has been cloned, or restored from an older
snapshot, what does it do by default?

**Why it matters.** Detection is only useful if something happens next. But **legitimate
operations trigger the same signals**, so a harsh default can take a customer's licensing
down during their own disaster recovery:
- **Backup restore** after a disk failure looks like a rollback.
- **Disaster-recovery failover**, where a cold-standby copy of the VM is brought up when
  the primary dies, looks like a clone if any client still holds a token from the old
  primary.
- A **VM snapshot revert** after a bad OS update looks like a rollback.

**Abuse resistance (already part of the design, §8.2).** Only lease tokens **signed by
the instance key** count as evidence. A user can't fake a fork with made-up numbers, so
false alarms come only from real duplicate or restored servers.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. `warn`** (default): critical log entry, metric, event recorded permanently in the chain; seats keep working | DR and backup restores never cause an outage. The evidence stays in the chain, and Phase 2's signed usage reports carry it to the vendor. | A real clone keeps serving seats until a human acts. |
| B. `deny`: stop granting new seats for the affected licenses until reactivated | Strongest enforcement. | Customers' DR procedures break exactly when they're needed. Support burden falls on the vendor. |
| C. `degrade`: freeze at the current seat usage, or cut capacity to a percentage | A middle ground. | Harder to explain. Clones still get some capacity. |
| D. `reactivate`: requires a vendor-issued unlock file to clear | The vendor is in the loop. | Turns every DR event into a support ticket with the vendor, possibly at 3 a.m. on a weekend. |

In every option, `lhctl integrity ack --reason "…"` lets an admin acknowledge an event.
The acknowledgment is recorded in the chain, so the vendor sees both the event and the
customer's explanation.

**Recommendation: A by default; vendors may set `on_fork: deny` per license.** C and D
are possible later as additional values without a format change.

**If you choose differently.** Making B the default only changes a constant, but the
admin guide must then cover DR procedures (such as requesting a standby license in
advance). D requires an unlock-file format, roughly 3 more days.

---

### D6: Servers running in virtual machines

> **Decided 2026-12-29: Option A.** VMs are allowed; `virtualization` is recorded in the license; vendors may set `allow_virtual: false`.

**Question.** Are licenses valid on a `leaseholdd` that runs in a VM?

**Why it matters.** Most enterprise servers are virtual machines. A VM's hardware IDs are
set by whoever controls the hypervisor, which is what makes cloning possible (§8.3).

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Allow by default**; record `virtualization` in the activation request and the license; `lh-vendor issue` warns; vendor can set `allow_virtual: false` | Works for the majority of real deployments. The vendor sees the platform when issuing and can decide per customer. | Clone risk on VMs is mitigated only by detection (D5). |
| B. Deny by default; vendor opts in per license | Strongest default. | Fails most customers on day one; vendors would override it almost everywhere. |
| C. Allow VMs but force stricter settings there (for example `on_fork: deny` automatically) | Tighter where the risk is. | Combines with D5's false-positive problem: VM snapshot reverts are common. |
| D. Allow VMs only with cloud instance identity | Cryptographic binding in clouds. | Doesn't cover on-prem VMware/Hyper-V, which is the main market. Cloud identity also isn't built until Phase 3. |

**Note on enforceability.** VM *detection* can be hidden too. Hypervisors can present
host-like DMI strings (VMware's `SMBIOS.reflectHost`, custom QEMU SMBIOS settings).
`allow_virtual: false` is a speed bump for determined admins, not a guarantee.

**Recommendation: A.**

**If you choose differently.** B or C only change defaults and warnings. D needs the
Phase 3 cloud work pulled forward.

---

### D7: The modified-server risk (§8.4)

> **Revised 2026-12-29 (ADR-0008):** vendors build their own daemons with keys baked in, and the instance key is sealed with a vendor secret, so the open-source build can't use it. Option A's "vendor-built daemons" moved into Phase 1 and became the primary model. Residual risk: reverse engineering the vendor binary. See §8.4 and [instance-key.md](instance-key.md) §7.

**Question.** What do we do about customers rebuilding `leaseholdd` to ignore seat
counts?

**Why it matters.** Only the server knows how many seats are out, and it's open source
running on customer hardware. A rebuilt server still holds the genuine instance key, so
apps can't tell the difference.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Accept and document**; make vendor-built daemons easy later (a build-time vendor key, reproducible builds, so vendors can ship and sign their own binary) | Honest; consistent with the "keep honest customers honest" stance. Rebuilding is deliberate fraud, which contracts and audits handle. | No technical barrier against a motivated customer. |
| B. Remote attestation: the TPM measures the `leaseholdd` binary, and the vendor verifies attestation evidence | A real technical barrier. | Requires TPM hardware, IMA/measured boot, and either an online vendor check or evidence shipped in usage reports. Very complex, and doesn't work in most VMs. Post-1.0 at best. |
| C. Split counting into a closed-source "vendor daemon" (FlexLM's model) | Obfuscation raises the bar. | Contradicts the project's open-source purpose. Vendors can still do it themselves under Apache-2.0. |
| D. Client-side corroboration (clients gossip their leases to each other, or countersign usage) | Would let clients detect over-counting. | Clients are often on different subnets and the server controls what they see. Complex, and still defeatable. |

**Recommendation: A**, with the vendor-build tooling planned for Phase 2 (already in
PLAN.md).

**If you choose differently.** B is a major post-1.0 project of its own. C changes the
project's positioning. D isn't recommended.

---

### D8: Fingerprint match threshold

> **Decided 2026-12-29: Option A at 60%** plus at least one strong match; vendors may override `min_score` per license.

**Question.** How much of the server's recorded hardware must still match for its
licenses to stay active?

**Why it matters.** Set it too strict, and every NIC swap or OS reinstall becomes a
support ticket and a licensing outage. Set it too loose, and copying the license to
another machine with a few spoofed values works.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Weighted: score ≥ 60% of bound weight, plus at least one strong (weight ≥ 3) match** | Adapts to machines with fewer components (VMs, arm64 boards). Tolerates common maintenance (§3.5 tables). Spoofing only easy components (machine-id, volume, MACs) can never pass. | More complex to explain. Needs good diagnostics (`lhctl hostid --check`). |
| B. Fixed "N of M" component count (for example 2 of 3) | Simple to explain. | Treats a MAC like a motherboard UUID, so attackers spoof the two easiest components. |
| C. All components must match | Strictest. | Every NIC replacement or reinstall requires reactivation, a large support burden. |
| D. Any one strong component matches | Very tolerant. | On a VM the SMBIOS UUID is a hypervisor setting, so one config line would clone the binding. |

**How the percentage plays out** (bare metal, 15 points bound):

| Threshold | Minimum score | Reinstall | Disk + reinstall | Motherboard swap | Copy + spoof easy IDs |
|-----------|---------------|-----------|------------------|------------------|-----------------------|
| 50% | 8 | ✅ | ✅ | ✅ (8) | ❌ (4) |
| **60%** | **9** | ✅ | ✅ | ❌ reactivate | ❌ |
| 75% | 12 | ✅ (12) | ❌ | ❌ | ❌ |

On VMs (11 points, every value hypervisor-controlled), a lower threshold makes cloning
via the hypervisor config easier: at 50% (minimum 6), setting the SMBIOS UUID and
machine-id is enough; at 60% (minimum 7), the disk serial is needed too.

**Recommendation: A at 60%.** A motherboard swap is a reasonable point to require
reactivation, and the vendor can override `min_score` per license.

**If you choose differently.** Only `lh-vendor`'s default calculation changes. B, C, or
D change the policy fields in the license format (§5 of the spec).

---

### D9: Default network port

> **Decided 2026-12-29: 7470.** Check the IANA registry and apply for a registered port before v0.1; claim a metrics port on the Prometheus default-port list.

**Question.** Which TCP port does `leaseholdd` listen on by default?

**Why it matters.** Firewall rules and the client's zero-config experience depend on a
well-known default. Colliding with a port another common service uses causes confusing
failures.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. 7470** for the API (metrics on a separate opt-in port) | Not used by any well-known license manager or common infrastructure service that we know of. | Must be confirmed against the IANA registry before v0.1. |
| B. Near FlexLM's range (27000–27009) | License admins already open that range in firewalls. | Risk of colliding with FlexLM on the same host, which is common during migrations; confusing in firewall audits. |
| C. 443 | Passes every firewall. | Needs root or a capability to bind, and conflicts with web servers. |
| D. Register an IANA port for "leasehold" | An official assignment; no future conflicts. | Takes time. Can be done alongside A and adopted if granted. |

For reference, other license managers' defaults: FlexLM 27000–27009, RLM 5053,
Sentinel 1947, LM-X 6200.

**Recommendation: A (7470) now; check the IANA registry and apply for a registered port
(D) before the v0.1 release.** Claim a metrics port on the Prometheus project's
default-port list at the same time.

**If you choose differently.** It's a one-line constant change plus documentation, at
any time before v0.1. After release, changing it breaks firewall rules at customer sites.

---

### D10: How `lh-vendor` stores per-customer keys

> **Decided 2026-12-29: Option A, independent keys.** Each customer key is random, and its key file is encrypted individually with [age](https://age-encryption.org) (`filippo.io/age`, BSD-3), using either a passphrase (scrypt) or post-quantum age recipients (`age1pq…`, ML-KEM-768 + X25519; classic X25519 recipients are rejected). A plaintext index maps customer ID → key-id → file and contains no secrets. Because the files are separate, vendors can split them across machines, operators, or backups. Option D (HSM, one key object per customer) follows in v1.0. See [ADR-0007](../adr/0007-per-customer-vendor-keys.md).

**Question.** When a vendor uses one signing key per customer (§2.1), how are those keys
generated and stored?

**Why it matters.** The per-customer model is only as strong as the separation between
keys. If every customer key can be recovered from one secret, or all sit unencrypted in
one directory, stealing that one secret forges licenses for every customer anyway. On
the other hand, more independent secrets means more backups to get right, and losing
one forces a new app build for that customer.

**Options**

| Option | For | Against |
|--------|-----|---------|
| **A. Independent random key per customer, in an encrypted keystore** (each key file encrypted with a passphrase or with `age`; an index maps customer ID → key-id) | True isolation is *possible*: keys can be split across machines, operators, or HSM slots, and one leaked key affects one customer. Each key can be rotated or retired on its own. | The whole keystore must be backed up, and every new customer adds a key to it. Isolation is only real if the vendor actually separates storage; a single keystore on one laptop is still one target. |
| B. Keys derived from one master seed: `seed_c = HKDF(master, "leasehold-customer-key-v1" ‖ customer_id)` | Only one secret to back up; any customer key can be regenerated on demand. Simple operations. | **The master seed is the single point of failure:** its compromise forges licenses for every customer, which removes the blast-radius benefit. The other benefits remain: binaries stay tied to one customer and cross-customer sharing is still blocked. Rotating one customer means changing the derivation label. |
| C. Two-level chain: one embedded **vendor root key** plus per-customer **issuing keys** certified by the root | One app build for everyone; the root can stay offline. | Doesn't give your model's main property: an app trusting the root accepts *any* customer's server unless it also has a customer ID compiled in. Needs a key-certificate field in the license format. Better suited to vendors who *don't* want per-customer builds. |
| D. HSM/PKCS#11 with one key object per customer | Strongest; keys can't be extracted. | HSMs limit the number of key objects and cost money. Planned for v1.0 in any case. A builds toward it naturally. |

**Recommendation: A** for Phase 1. It's the only option that delivers every §2.1
benefit, and it extends directly to D (HSM, one object per customer) in v1.0. The vendor
guide will recommend keeping the keystore offline and backed up in two places. B could be
added later as an opt-in "convenience mode" with its trade-off spelled out. C is worth
offering in a later phase for vendors who prefer a single build, since the two models
can coexist.

**If you choose differently.** B is a smaller keystore implementation (about 1 day less).
C needs a license-format addition (a `key_cert` field, verified in the SDK), roughly
3–4 days, and a spec change before the format freezes at v0.1.
