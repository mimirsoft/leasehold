# Phase 1 Design: Node-Locked Licensing (v0.1)

- **Status:** Draft for review. **No implementation starts until the decisions in §10 are made.**
- **Date:** 2026-12-24
- **Platform:** Linux only, amd64 and arm64 ([ADR-0004](../adr/0004-linux-only.md))
- **Related:** [license format spec](../spec/license-format.md), [threat model](../threat-model.md)

## 1. Scope

At the end of Phase 1, a vendor can:

1. Generate a signing key and embed the public key in their app.
2. Receive a **host fingerprint file** from a customer's Linux machine.
3. Issue a license file bound to that machine.
4. Have their app verify it **fully offline**: signature, expiry, version, features, and
   host match.

**Out of scope for Phase 1:** `leaseholdd` and floating seats, borrowing, cloud instance
identity documents, TPM/dongles, and non-Go SDKs.

The host ID code built here (`pkg/hostid`) is reused in Phase 2 to bind `leaseholdd` to
its server (§6.3).

## 2. The core problem: what identifies a Linux machine?

No single identifier is ideal. Each one trades off four properties:

- **Stable:** survives reboots, kernel and distro upgrades, and routine maintenance.
- **Unique:** two machines don't share it.
- **Hard to spoof:** an admin can't easily make machine B report machine A's value.
- **Readable without root:** the vendor's app usually runs as a normal user.

So we collect **several components**, give each a weight, and accept the machine if
enough weight matches. The license tolerates *some* hardware or OS change without
reactivation, while copying the license to another machine fails unless the attacker
spoofs several hard-to-spoof values at once.

### 2.1 Why MAC addresses alone are not enough

MACs are the classic license-lock component, and they are also the weakest one we'll use:

| Problem | Detail |
|---------|--------|
| **Trivially spoofable** | `ip link set eth0 address …` changes it in one command. |
| **Virtual interfaces everywhere** | docker0, veth\*, virbr\*, br-\*, bond\*, VLANs, tun/tap, and WireGuard each have a MAC, which is often random and appears or disappears at runtime. |
| **Bonding/teaming** | Bond members take on the bond's MAC, so the visible address isn't the card's own. |
| **Randomization** | NetworkManager can randomize Wi-Fi MACs, and `systemd-networkd` can assign stable but software-generated ones. |
| **Hardware churn** | NIC replacement, USB Ethernet adapters. |
| **VMs** | The hypervisor assigns the MAC, and a VM copy can keep or regenerate it at the admin's choice. |

**How we use MACs:**
- Only **physical** interfaces: `/sys/class/net/<if>/device` exists and the interface isn't
  under `/sys/devices/virtual/`.
- Only the **permanent (burned-in) address**, read with the `ETHTOOL_GPERMADDR` ioctl.
  No root is needed for that ioctl, and it returns the factory address even when the
  interface is bonded or has been reassigned with `ip link set address`. This defeats the
  one-command spoof. If the driver doesn't report a permanent address, we fall back to
  `/sys/class/net/<if>/address`, but only when `addr_assign_type == 0` (permanent).
- Exclude **locally administered** addresses (bit `0x02` of the first octet set), because
  those are random or assigned by software.
- Exclude **USB-attached** NICs (the resolved device path contains `/usb`).
- **Weight 1 each, with at most 2 points from MACs in total.** MACs can contribute but can
  never satisfy the policy on their own.

### 2.2 Component catalog (Linux)

Weight reflects how stable, unique, and spoof-resistant the component is. **Strong**
components have weight ≥ 3.

| Kind | Source | Readable by | Weight | Changes when… | Spoof difficulty |
|------|--------|-------------|--------|---------------|------------------|
| `smbios-uuid` | `/sys/class/dmi/id/product_uuid` | **root only** (mode 0400) | **4** | Motherboard replaced; VM recreated | Hard on bare metal; easy for a hypervisor admin |
| `system-serial` | `/sys/class/dmi/id/product_serial`, `board_serial`; on arm64 boards without SMBIOS: `/proc/device-tree/serial-number` | DMI: **root only**; device-tree: anyone | **3** | Board replaced | Hard |
| `disk-serial` | Serial of the **boot disk** (§2.4) | anyone | **3** | Boot disk replaced | Hard (firmware-level) |
| `machine-id` | `/etc/machine-id` (fallback `/var/lib/dbus/machine-id`) | anyone | **2** | OS reinstalled; `systemd-machine-id-setup`; golden-image regeneration | **Easy for root** (edit one file) |
| `volume-uuid` | UUID of the filesystem mounted at `/` | anyone | **1** | Reformat or reinstall | Moderate (`tune2fs -U`) |
| `mac` | Permanent MAC of each physical, non-USB NIC (§2.1) | anyone | **1 each, cap 2** | NIC replaced | Hard for the permanent address |
| `hostname` | `uname -n` | anyone | **0 (off by default)** | Rename | Trivial; also leaks a readable name. See D2. |
| `cloud-instance` | AWS/Azure/GCP signed instance identity | anyone (metadata endpoint) | **4** | New instance | Cryptographically signed by the cloud provider. **Phase 4.** |

**Known-bad values are discarded** before hashing:
- UUIDs such as `00000000-…`, `ffffffff-…`, and `03000200-0400-0500-0006-000700080009`
  (a common default on cheap boards).
- Serials such as "To be filled by O.E.M.", "Default string", "System Serial Number",
  "0123456789", "None", and "Not Specified".
- An uninitialized machine-id (`uninitialized`, or all zeros).

The blocklist lives in code with tests and is extended through issues.

### 2.3 What a typical machine yields

| Machine | Components collected | Total weight |
|---------|----------------------|--------------|
| Bare metal x86 server/workstation, app runs **unprivileged** | disk-serial 3, machine-id 2, volume-uuid 1, mac 1–2 | **7–8** |
| Same, process runs **as root** or with `CAP_DAC_READ_SEARCH` | + smbios-uuid 4, system-serial 3 | **14–15** |
| arm64 server (UEFI/SMBIOS, e.g. Ampere, Graviton bare metal) | Same as x86 | 7–8 / 14–15 |
| arm64 board (device-tree, e.g. Raspberry Pi, Jetson) | system-serial 3 (device-tree), disk-serial 3 if NVMe/SATA (SD cards: §2.4), machine-id 2, mac 1 | 6–9 |
| KVM/QEMU VM, virtio-blk disk **without** serial | machine-id 2, volume-uuid 1, mac 1 | **4: weak**, no strong component |
| VMware / Hyper-V VM (disk serials usually exposed) | disk-serial 3, machine-id 2, volume-uuid 1, mac 1 | 7 (but cloneable, §6.1) |
| Docker/Kubernetes container | random MAC, image-baked or missing machine-id | **unusable**, see §6.2 |

### 2.4 Finding the boot disk's serial

"The disk" means the physical device that backs `/`, found without root:

1. Read the `maj:min` of the `/` mount from `/proc/self/mountinfo`.
2. Resolve `/sys/dev/block/<maj:min>`. If it's a partition, go to its parent disk.
3. If it's a **device-mapper** device (LVM, LUKS) or **md** RAID, follow `slaves/`
   recursively to the physical disks. For RAID, every member disk counts as a separate
   `disk-serial` component, and any one of them matches (capped at weight 3 in total).
4. Read the serial from, in order: `/sys/block/<dev>/device/serial` (NVMe), the udev
   database `/run/udev/data/b<maj>:<min>` (`E:ID_SERIAL_SHORT=`), then the
   `/dev/disk/by-id/` symlink names. All of these are readable by any user.
5. Skip it if the result is empty, blocklisted, or a generic virtual-disk string such as
   `QEMU_HARDDISK` or `VBOX_HARDDISK` without a unique suffix. SD/eMMC: use
   `/sys/block/mmcblk*/device/serial` (CID serial) when present.

Btrfs/ZFS root pools spanning several devices are handled like RAID. Network root (NFS,
iSCSI) yields no disk component.

## 3. Host ID scheme `lh1`

### 3.1 Normalization
Each kind has a normalizer that is fixed by the spec, so all SDKs produce identical hashes:
- UUIDs: lowercase canonical 8-4-4-4-12 form.
- Serials: trim, collapse internal whitespace, uppercase.
- MACs: lowercase, colon-separated, `aa:bb:cc:dd:ee:ff`.
- machine-id: lowercase 32 hex characters.

### 3.2 Hashing (privacy)

The customer's raw serial numbers and MACs never appear in fingerprint or license files:

```
hash = base64url( SHA-256( "lh1" 0x00 vendor 0x00 kind 0x00 normalized_value )[0:16] )
```

- The **vendor** salt means two vendors' license files for the same machine can't be
  correlated.
- The hash is truncated to 128 bits: collisions are irrelevant at this scale, and files stay short.
- **Limitation, documented:** low-entropy values (a MAC with a known OUI has about 24 bits
  of entropy) can be brute-forced from the hash. Hashing protects against casual reading,
  not against a determined analyst. This is acceptable because the data is
  hardware inventory, not secrets.

### 3.3 Matching

The license stores the hashed components captured at activation plus a policy:

```json
"policy": { "min_score": 5, "require_strong": true, "allow_virtual": true }
```

At verification time:

1. Collect the current components and hash them.
2. `score` = the sum of the weights of bound components that are present now. The MAC
   and RAID caps still apply.
3. Pass if `score ≥ min_score`, and also, if `require_strong` is set, at least one matched
   component has weight ≥ 3.

`lh-vendor issue` fills in the policy automatically, and the vendor can override it:
- `min_score = ceil(0.6 × total bound weight)`
- `require_strong = true` if any strong component was captured; otherwise `false`, and
  `lh-vendor` prints a warning that the binding is weak.

### 3.4 What happens in practice

**Bare metal, unprivileged app** (disk 3 + machine-id 2 + volume 1 + 2 MACs = 8, so
min_score 5, strong required):

| Event | Score | Result |
|-------|-------|--------|
| Kernel or distro upgrade | 8 | ✅ still licensed |
| NIC replaced | 7 | ✅ |
| OS reinstalled (new machine-id, new root FS) | 5 | ✅ |
| Boot disk replaced + reinstall | 2 | ❌ reactivate |
| Disk replaced, system restored from image | 5, but no strong match | ❌ reactivate. This is also exactly how someone would clone to new hardware. |
| License copied; attacker edits machine-id and sets MACs | 4–5, no strong match | ❌ |

**Bare metal, root-capable process** (adds smbios-uuid 4 + system-serial 3, so total 15
and min_score 9):

| Event | Score | Result |
|-------|-------|--------|
| OS reinstall | 12 | ✅ |
| Boot disk replaced + reinstall | 9 | ✅ |
| Motherboard replaced (keeps disk + OS) | 8 | ❌ reactivate |
| License copied; attacker edits machine-id and sets MACs | 4 | ❌ |

## 4. Activation flow (offline)

```
 Customer (Linux host)                            Vendor
 ─────────────────────                            ──────
 1. myapp --leasehold-hostid > host.lhid   ──►   2. lh-vendor issue \
    (or: lhctl hostid --vendor acme)                    --spec order-1234.yaml \
                                                         --hostid host.lhid \
                                                         --key acme.key > acme.lic
 4. Copy acme.lic to the license dir       ◄──   3. Send acme.lic (email/portal/USB)
 5. myapp starts → SDK verifies offline
```

**`host.lhid`** is a JSON file. It is *not* signed, because the customer produces it:

```json
{
  "scheme": "lh1",
  "vendor": "acme",
  "product": "solver",
  "collected_at": "2026-12-24T18:00:00Z",
  "tool": "leasehold-go/0.1.0",
  "platform": { "arch": "amd64", "kernel": "5.14.0", "virtualization": "none", "container": false, "privileged": false },
  "components": [
    { "kind": "disk-serial", "hash": "kM3…" },
    { "kind": "machine-id",  "hash": "Q9a…" },
    { "kind": "mac",         "hash": "xT0…" }
  ]
}
```

The tool also prints a plain-English summary of *which kinds* were collected (never their
values), so customer security teams can approve sending the file. If it isn't running as
root, it says which extra components `sudo` would add.

**License discovery order** (first match wins; all of these are configurable by the vendor):
1. A path passed explicitly by the app
2. `$LEASEHOLD_LICENSE_FILE` (colon-separated path list)
3. `$XDG_CONFIG_HOME/leasehold/<vendor>/` (default `~/.config/leasehold/<vendor>/`)
4. `/etc/leasehold/<vendor>/`

**Hardware change / reactivation:** the customer sends a new `host.lhid`, and the vendor
issues a new license with `supersedes: [old_id]`. Offline, the old license keeps working on
the old hardware if that hardware still exists. No offline system can revoke a file it
can't see. Vendors handle this through their own records. Phase 2's server and Phase 3's
reports make it enforceable.

## 5. Clock-rollback protection

Expiry is only meaningful if the clock is honest. Offline we can't be certain of the time,
so we make rollback inconvenient and detectable:

1. **High-water mark:** the SDK records the latest verified time in a small per-vendor
   state file at `$XDG_STATE_HOME/leasehold/<vendor>/` (and also
   `/var/lib/leasehold/<vendor>/` if it's writable). If `now < high_water − tolerance`,
   verification fails with `ErrClockTampered`.
2. **Filesystem evidence:** the SDK compares `now` with the newest mtime among files the
   OS touches routinely and any user may `stat`:
   - `/var/lib/systemd/timesync/clock`, which `systemd-timesyncd` updates on every sync
   - `/var/log/wtmp` and `/var/log/lastlog`
   - the active journal file under `/var/log/journal/*/`

   A clock behind those files has been rolled back.
3. **Tolerance:** the default is 24 h, which absorbs NTP step corrections and RTC drift
   on machines without NTP. The vendor can configure it.
4. The state file carries an HMAC so casual edits are detected. **This is obfuscation, not
   security.** The key is derived from public data, and we say so in the docs. Deleting the
   state file *and* defeating the filesystem check still works. That's acceptable: the
   attack takes deliberate effort.
5. `ErrClockTampered` is a **distinct error**. The vendor decides whether to refuse to run,
   warn, or run in a degraded mode.

## 6. VMs, containers, and the daemon

### 6.1 Virtual machines
Detected from data any user can read:
- `/sys/class/dmi/id/sys_vendor`, `product_name`, `board_vendor`: VMware, QEMU, KVM,
  Microsoft Corporation (Hyper-V), Xen, innotek (VirtualBox), Parallels, Amazon EC2,
  Google, OpenStack, Nutanix AHV.
- `/sys/hypervisor/type` (Xen).
- The `hypervisor` flag in `/proc/cpuinfo` (x86).

The result goes into the fingerprint's `platform.virtualization` field.

- A hypervisor admin controls every hardware ID, so **a VM can always be cloned with an
  identical fingerprint**. This is unavoidable offline (threat model A5).
- The vendor chooses per license: allow (the default, recorded in the license), or deny
  with `allow_virtual: false`.
- Docs steer VM deployments toward floating licenses (Phase 2), where the server detects
  concurrent use.

### 6.2 Containers
Detected via `/.dockerenv`, `/run/.containerenv`, `KUBERNETES_SERVICE_HOST`, and
cgroup/mountinfo markers. Container MACs and hostnames are random per container, and
machine-id is either missing or baked into the image. **Node-locking in containers is not
supported in v0.1.** `lhctl hostid` refuses inside a container with a clear message.
Alternatives: floating (Phase 2), or `binding: none` with a short expiry.

### 6.3 Looking ahead: binding `leaseholdd` (Phase 2)
The daemon can do better than an unprivileged app because it runs as a systemd service
that we control. The unit runs as an unprivileged `DynamicUser` with only
`AmbientCapabilities=CAP_DAC_READ_SEARCH`, which lets it read the root-only
`product_uuid` and serials without running as root. Servers are therefore bound with the
full 14–15 point fingerprint. The unit also gets `ProtectSystem=strict`,
`NoNewPrivileges`, and the other standard hardening options.

## 7. Go packages and APIs

Constraint: **pure Go, `CGO_ENABLED=0`**, for static binaries. The only external
dependency is `golang.org/x/sys/unix`, used for the `ETHTOOL_GPERMADDR` ioctl.

```
pkg/jcs/              RFC 8785 canonical JSON, restricted profile (no floats)
pkg/license/          model, Parse, Sign, Verify, feature/version/expiry checks
pkg/hostid/           Collect, Normalize, Hash, Match
  internal/sysfs/     boot-disk resolution, DMI, device-tree, net, udev db readers
  internal/virt/      VM/container detection
internal/clockguard/  high-water mark + filesystem evidence
pkg/client/           the Go SDK vendors import
cmd/lh-vendor/        keygen | issue | inspect | verify
cmd/lhctl/            hostid | inspect | diagnose
examples/nodelocked/  sample app
```

All collectors read through an injected filesystem root (`fs.FS` rooted at `/`) and an
ioctl interface, so tests run against fixture trees (§8).

### 7.1 SDK surface (what a vendor writes)

```go
import "github.com/mimirsoft/leasehold/pkg/client"

//go:embed acme.pub
var acmePub string // "lhpub1:<base64>", printed by `lh-vendor keygen`

func main() {
    if len(os.Args) > 1 && os.Args[1] == "--leasehold-hostid" {
        client.WriteHostID(os.Stdout, "acme", "solver") // customer sends this to the vendor
        return
    }
    lic, err := client.Open(client.Config{
        Vendor:         "acme",
        Product:        "solver",
        TrustedKeys:    []string{acmePub},
        ProductVersion: "2027.03",
    })
    if err != nil { log.Fatal(err) } // ErrNoLicense, ErrHostMismatch, ErrExpired, ErrClockTampered, ...

    ent, err := lic.Feature("solver-pro")
    if errors.Is(err, client.ErrFeatureNotLicensed) { /* run community edition */ }
    fmt.Println("licensed until", ent.Expires, "cores:", ent.Attributes["max_cores"])
}
```

Errors are typed, so apps can show useful messages. `lic.Diagnose()` and
`lhctl diagnose` report which component kinds matched or missed and the score against the
threshold, **without revealing raw values**. This is essential for vendor support.

### 7.2 Vendor CLI

```sh
lh-vendor keygen --vendor acme --out acme.key       # writes acme.key (0600) + acme.pub
lh-vendor issue  --key acme.key --spec order.yaml --hostid host.lhid --out cust.lic
lh-vendor inspect cust.lic                          # pretty-print, no verification
lh-vendor verify  --pub acme.pub cust.lic [--hostid host.lhid]
```

`order.yaml` maps directly to the payload schema: customer, product, expiry, features,
and optional policy overrides.

### 7.3 Dependencies
Standard library, `golang.org/x/sys` (BSD-3), and one YAML library (Apache/MIT). The CLIs
use the stdlib `flag` package with subcommands.

## 8. Testing strategy

All tests run in the dev container (`make test`).

- **Collector fixtures:** `testdata/hostid/<scenario>/` holds sanitized snapshots of the
  relevant `/sys`, `/proc`, `/etc`, `/run/udev` files, plus recorded ioctl results, from
  real machines:
  - `x86-baremetal-nvme`, `x86-baremetal-sata-lvm-luks`, `x86-mdraid1`, `x86-root`
  - `arm64-server`, `arm64-rpi`
  - `kvm-virtio-noserial`, `vmware`, `hyperv`, `ec2-nitro`
  - `docker`, `k8s-pod`

  A helper script, `scripts/capture-hostid-fixture.sh`, lets contributors add their own
  hardware.
- **Matching:** table tests encode every row of §3.4. Property test: spoofing only weight
  < 3 components never passes when `require_strong` is set.
- **License vectors:** `testdata/license/` must-pass and must-reject cases from the spec
  (§8 there), shared with future SDKs.
- **Fuzzing:** `go test -fuzz` targets for the license parser, JCS, `.lhid` parser, and
  mountinfo/udev parsers. Short runs in CI, longer ones nightly.
- **Live smoke test:** `make test` also runs the real collector against the container
  itself and expects the "container detected" refusal. A separate `make hostid-live`
  target runs `lhctl hostid` on the host, read-only, for manual checks.
- **E2E (container):** keygen → hostid (from a fixture) → issue → example app verifies →
  mutate the license (expect failure) → roll back the clock with `faketime`-style injection
  (expect `ErrClockTampered`).

## 9. Work breakdown

| # | Task | Est. |
|---|------|------|
| 1 | `pkg/jcs` + RFC 8785 test vectors | 2 d |
| 2 | `pkg/license`: model, sign/verify, checks, spec test vectors, fuzz | 4 d |
| 3 | `pkg/hostid` core: normalize, hash, match, policy defaults, blocklist | 2 d |
| 4 | Linux collectors: DMI, device-tree, machine-id, net/ethtool | 2 d |
| 5 | Boot-disk resolution (partitions, LVM, LUKS, md, NVMe/SATA/eMMC serials) | 2 d |
| 6 | VM/container detection + fixture set + capture script | 2 d |
| 7 | `internal/clockguard` | 2 d |
| 8 | `pkg/client` SDK + typed errors + Diagnose | 2 d |
| 9 | `lh-vendor` keygen/issue/inspect/verify | 3 d |
| 10 | `lhctl` hostid/inspect/diagnose | 2 d |
| 11 | Example app, E2E test, user docs (vendor guide, customer guide) | 2 d |
| | **Total** | **~25 d (≈4–5 weeks at 1 FTE)** |

Order: 1 → 2 → 3, then 4/5/6 in parallel, then 7 → 8 → 9/10 → 11. Tasks 1–3 can start as
soon as the §10 decisions are made, because they don't depend on any of them.

## 10. Decisions needed

| # | Question | Recommendation |
|---|----------|----------------|
| **D1** | `product_uuid` and DMI serials are **root-only**. For node-locked apps, should we (a) use only components a normal user can read, adding DMI only when the process happens to have root or `CAP_DAC_READ_SEARCH`, or (b) add an install-time `sudo lhctl hostid --cache` that stores root-only values in a world-readable file? | **(a).** A cache file can be copied to another machine along with the license, which weakens binding more than it helps. Bare metal still gets a strong component from the disk serial, and vendors whose installer runs as root can grant the capability to their app. |
| **D2** | Include hostname? | **No** (weight 0, opt-in). It's trivial to spoof, changes on rename, and leaks a readable name. |
| **D3** | VM default policy? | **Allow, but record `virtualization` in the license and warn the vendor at issue time.** Vendors can set `allow_virtual: false`. |
| **D4** | Containers in v0.1? | **Not supported for node-locking**; use floating (Phase 2) or `binding: none`. |
| **D5** | Default threshold: 60% of bound weight + require a strong match? | **Yes.** See the §3.4 tables for how it behaves. |
| **D6** | Pull cloud instance identity (AWS/Azure/GCP signed documents) into Phase 1? | **No, keep it in Phase 4.** Cloud VMs get weak node-locking until then, and floating licenses cover them. |
| **D7** | Hardware roots of trust (TPM 2.0-bound key via `/dev/tpmrm0`, USB dongle/YubiKey)? | **Later.** These are the only real answer to VM cloning. TPM is especially attractive on Linux servers, but it's complex. Track it as a post-1.0 feature. |
