# Phase 1 Design: Node-Locked Licensing (v0.1)

- **Status:** Draft for review. **No implementation starts until the decisions in §10 are made.**
- **Date:** 2026-12-24
- **Related:** [license format spec](../spec/license-format.md), [threat model](../threat-model.md)

## 1. Scope

At the end of Phase 1, a vendor can:

1. Generate a signing key and embed the public key in their app.
2. Receive a **host fingerprint file** from a customer.
3. Issue a license file bound to that machine.
4. Have their app verify it **fully offline**: signature, expiry, version, features, and
   host match.

**Out of scope for Phase 1:** the license server, floating seats, borrowing, cloud
instance identity documents, TPM/dongles, and non-Go SDKs.

## 2. The core problem: what identifies a machine?

No single identifier is ideal. Each one trades off four properties:

- **Stable:** survives reboots, OS updates, and routine maintenance.
- **Unique:** two machines don't share it.
- **Hard to spoof:** an admin can't easily make machine B report machine A's value.
- **Readable without admin rights:** the vendor's app usually runs as a normal user.

So we collect **several components**, give each a weight, and accept the machine if
enough weight matches. The license tolerates *some* hardware or OS change without
reactivation, while copying the license to another machine fails unless the attacker
spoofs several hard-to-spoof values at once.

### 2.1 Why MAC addresses alone are not enough

You asked specifically about MACs. They are the classic license-lock component, and they
are also the weakest one we'll use:

| Problem | Detail |
|---------|--------|
| **Trivially spoofable** | `ip link set eth0 address …` on Linux, a registry value or adapter setting on Windows, `ifconfig ether` on macOS. Spoofing takes seconds and needs no special tools. |
| **Randomized by default** | Windows, macOS, iOS, and Android all use private, randomized Wi-Fi MACs per network. |
| **Virtual interfaces everywhere** | docker0, veth*, virbr*, bridges, VPN tun/tap, Hyper-V vEthernet, and WSL each have a MAC, which is often random and appears or disappears at runtime. |
| **Hardware churn** | USB Ethernet dongles, docking stations, and NIC replacement. |
| **VMs** | The hypervisor assigns the MAC, and a VM copy can keep or regenerate it at the admin's choice. |

**How we use MACs:**
- Only **physical** interfaces (Linux: has `/sys/class/net/<if>/device`, not under
  `/sys/devices/virtual`; Windows/macOS: hardware adapter types).
- Only the **permanent (burned-in) address** where the OS exposes it (Linux
  `ETHTOOL_GPERMADDR` / `addr_assign_type == 0`; macOS IOKit `IOMACAddress`). This is the
  factory address, not the currently configured one, which defeats simple
  `ip link set address` spoofing on Linux and macOS.
- Exclude **locally administered** addresses (bit `0x02` of the first octet set), because
  those are random or assigned by software.
- Exclude **USB-attached** NICs (Linux: the device path contains `/usb`).
- **Weight 1 each, with at most 2 points from MACs in total.** MACs can contribute but can
  never satisfy the policy on their own.

### 2.2 Component catalog

Weight reflects how stable, unique, and spoof-resistant the component is. **Strong**
components have weight ≥ 3.

| Kind | Linux | Windows | macOS | Weight | Changes when… | Spoof difficulty |
|------|-------|---------|-------|--------|---------------|------------------|
| `smbios-uuid` | `/sys/class/dmi/id/product_uuid` (**root-only**, mode 0400) | `GetSystemFirmwareTable('RSMB')`, parse type 1 (unprivileged) | n/a | **4** | Motherboard replaced; VM recreated | Hard on bare metal (needs a firmware/DMI edit tool); easy for a hypervisor admin |
| `platform-uuid` | n/a | n/a | IOKit `IOPlatformUUID` | **4** | Logic board replaced | Hard |
| `system-serial` | `/sys/class/dmi/id/product_serial` (**root-only**) | SMBIOS type 1/2 serial | IOKit `IOPlatformSerialNumber` | **3** | Board replaced | Hard |
| `disk-serial` | Boot disk: `/sys/class/nvme/*/serial` (world-readable) or serial parsed from the `/dev/disk/by-id/*` name | `IOCTL_STORAGE_QUERY_PROPERTY` on the boot PhysicalDrive (unprivileged) | n/a (APFS volume UUID below) | **3** | Boot disk replaced | Hard (firmware-level) |
| `machine-id` | `/etc/machine-id` | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | n/a | **2** | OS reinstalled, sysprep, image re-generalized | **Easy for root/admin** (edit a file or registry value) |
| `volume-uuid` | Root filesystem UUID (`/dev/disk/by-uuid` + `/proc/self/mountinfo`) | System volume GUID | APFS root volume UUID (`diskutil`) | **1** | Reformat or reinstall | Moderate |
| `mac` | Permanent MAC of each physical, non-USB NIC | Physical adapters | IOKit `IOMACAddress` of built-in interfaces | **1 each, cap 2** | NIC replaced | Current MAC easy; permanent MAC hard |
| `hostname` | | | | **0 (off by default)** | Rename | Trivial; also leaks a readable name. See D2. |
| `cloud-instance` | AWS/Azure/GCP signed instance identity | ← | n/a | **4** | New instance | Cryptographically signed by the cloud provider. **Phase 4.** |

**Known-bad values are discarded** before hashing. Cheap motherboards and OEM images ship
placeholder values such as UUIDs `00000000-…`, `FFFFFFFF-…`, and
`03000200-0400-0500-0006-000700080009`, or serials like "To be filled by O.E.M.",
"Default string", "System Serial Number", "0123456789", and "None". The blocklist lives in
code with tests and is extended through issues.

### 2.3 What a typical machine yields

| Machine | Components collected (unprivileged) | Total weight |
|---------|------------------------------------|--------------|
| Windows desktop/server, bare metal | smbios-uuid 4, system-serial 3, disk-serial 3, machine-id 2, volume-uuid 1, mac 1–2 | ~14 |
| macOS (Intel or Apple silicon) | platform-uuid 4, system-serial 3, volume-uuid 1, mac 1 | ~9 |
| Linux bare metal, NVMe/SATA | disk-serial 3, machine-id 2, volume-uuid 1, mac 1–2 | ~7–8 |
| Linux bare metal, app runs as root | + smbios-uuid 4, system-serial 3 | ~14 |
| Linux KVM VM, virtio disk without serial | machine-id 2, volume-uuid 1, mac 1 | **4: weak**, no strong component |
| Docker/Kubernetes container | random MAC, often no machine-id | **unusable**, see §6 |

## 3. Host ID scheme `lh1`

### 3.1 Normalization
Each kind has a normalizer that is fixed by the spec, so all SDKs produce identical hashes:
- UUIDs: lowercase canonical 8-4-4-4-12 form. The SMBIOS byte-order quirk (the first
  three fields are little-endian in SMBIOS ≥ 2.6) is resolved to match what the OS reports.
- Serials: trim, collapse internal whitespace, uppercase.
- MACs: lowercase, colon-separated, `aa:bb:cc:dd:ee:ff`.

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
"policy": { "min_score": 6, "require_strong": true }
```

At verification time:

1. Collect the current components and hash them.
2. `score` = the sum of the weights of bound components that are present now. The MAC cap
   still applies.
3. Pass if `score ≥ min_score`, and also, if `require_strong` is set, at least one matched
   component has weight ≥ 3.

`lh-vendor issue` fills in the policy automatically, and the vendor can override it:
- `min_score = ceil(0.6 × total bound weight)`
- `require_strong = true` if any strong component was captured; otherwise `false`, and
  `lh-vendor` prints a warning that the binding is weak.

### 3.4 What happens in practice

**Windows bare metal** (bound total 14, so min_score 9, strong required):

| Event | Score | Result |
|-------|-------|--------|
| NIC replaced | 13 | ✅ still licensed |
| Windows reinstalled (new MachineGuid, new volume) | 11 | ✅ |
| Boot disk replaced + reinstall | 8 | ❌ reactivate |
| Motherboard replaced (keeps disk + OS) | 7 | ❌ reactivate |
| License copied to another PC; attacker spoofs MachineGuid + MACs | 4 | ❌ |

**Linux bare metal, unprivileged** (disk 3 + machine-id 2 + volume 1 + 2 MACs = 8, so
min_score 5, strong required):

| Event | Score | Result |
|-------|-------|--------|
| NIC replaced | 7 | ✅ |
| OS reinstalled (new machine-id, new root FS) | 5 | ✅ |
| Disk replaced, system restored from image | 5, but no strong match | ❌ reactivate. This is also exactly how someone would clone to new hardware. |
| License copied; attacker sets machine-id + MAC addresses | 4–5, no strong match | ❌ |

## 4. Activation flow (offline)

```
 Customer                                         Vendor
 ────────                                         ──────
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
  "platform": { "os": "linux", "arch": "amd64", "virtualization": "none", "container": false },
  "components": [
    { "kind": "disk-serial", "hash": "kM3…" },
    { "kind": "machine-id",  "hash": "Q9a…" },
    { "kind": "mac",         "hash": "xT0…" }
  ]
}
```

The tool also prints a plain-English summary of *which kinds* were collected (never their
values), so customer security teams can approve sending the file.

**License discovery order** (first match wins; all of these are configurable by the vendor):
1. A path passed explicitly by the app
2. `$LEASEHOLD_LICENSE_FILE` (path list)
3. Per-user: `~/.config/leasehold/<vendor>/` · `%APPDATA%\Leasehold\<vendor>\` · `~/Library/Application Support/Leasehold/<vendor>/`
4. System: `/etc/leasehold/<vendor>/` · `%ProgramData%\Leasehold\<vendor>\` · `/Library/Application Support/Leasehold/<vendor>/`

**Hardware change / reactivation:** the customer sends a new `host.lhid`, and the vendor
issues a new license with `supersedes: [old_id]`. Offline, the old license keeps working on
the old hardware if that hardware still exists. No offline system can revoke a file it
can't see. Vendors handle this through their own records. Phase 2's server and Phase 3's
reports make it enforceable.

## 5. Clock-rollback protection

Expiry is only meaningful if the clock is honest. Offline we can't be certain of the time,
so we make rollback inconvenient and detectable:

1. **High-water mark:** the SDK records the latest verified time in a small per-vendor
   state file, in the per-user dir and also the system dir if it's writable. If
   `now < high_water − tolerance`, verification fails with `ErrClockTampered`.
2. **Filesystem evidence:** the SDK compares `now` with the newest mtime among files the
   OS touches routinely (Linux `/var/log/wtmp` and `/var/lib/systemd/timesync/clock`;
   Windows `System32\winevt\Logs\System.evtx`; macOS `/var/db/diagnostics`). A clock
   behind those files has been rolled back.
3. **Tolerance:** the default is 24 h, which absorbs time zone mistakes and NTP corrections.
   The vendor can configure it.
4. The state file carries an HMAC so casual edits are detected. **This is obfuscation, not
   security.** The key is derived from public data, and we say so in the docs. Deleting the
   state file *and* defeating the filesystem check still works. That's acceptable: the
   attack takes deliberate effort.
5. `ErrClockTampered` is a **distinct error**. The vendor decides whether to refuse to run,
   warn, or run in a degraded mode.

## 6. Virtual machines and containers

**VMs:** detected from world-readable DMI strings (`sys_vendor` and `product_name`:
VMware, QEMU/KVM, Microsoft Hyper-V, Xen, VirtualBox, Parallels, Amazon EC2, Google), from
`/sys/hypervisor/type`, and from Windows/macOS equivalents. The result goes into the
fingerprint's `platform.virtualization` field.
- A hypervisor admin controls every hardware ID, so **a VM can always be cloned with an
  identical fingerprint**. This is unavoidable offline (threat model A5).
- The vendor chooses per license: allow (default, recorded in the license), or deny with
  `"policy": { "allow_virtual": false }`.
- Docs steer VM deployments toward floating licenses (Phase 2), where the server detects
  concurrent use.

**Containers:** detected via `/.dockerenv`, `/run/.containerenv`, and cgroup/mountinfo
markers. Container MACs and hostnames are random per container, and machine-id is either
missing or baked into the image. **Node-locking in containers is not supported in v0.1.**
`lhctl hostid` refuses inside a container with a clear message. Alternatives:
floating (Phase 2), or `binding: none` with a short expiry.

## 7. Go packages and APIs

Constraint: **pure Go, `CGO_ENABLED=0`**, for static binaries and trivial cross-compiling.
Windows uses `golang.org/x/sys/windows` (syscalls, registry, IOCTLs). macOS execs
`/usr/sbin/ioreg` and `/usr/sbin/diskutil` by absolute path (see D6).

```
pkg/jcs/            RFC 8785 canonical JSON, restricted profile (no floats)
pkg/license/        model, Parse, Sign, Verify, feature/version/expiry checks
pkg/hostid/         Collect, Normalize, Hash, Match; per-OS collectors via build tags
  internal/smbios/  raw SMBIOS table parser (Windows RSMB; Linux when root)
  internal/virt/    VM/container detection
internal/clockguard/  high-water mark + filesystem evidence
pkg/client/         the Go SDK vendors import
cmd/lh-vendor/      keygen | issue | inspect | verify
cmd/lhctl/          hostid | inspect | diagnose
examples/nodelocked/  sample app
```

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
Standard library plus `golang.org/x/sys` (BSD-3) and one YAML library (Apache/MIT). The
CLIs use the stdlib `flag` package with subcommands. No cobra in Phase 1.

## 8. Testing strategy

- **Collector fixtures:** every collector reads through an injected filesystem and command
  runner. `testdata/hostid/<scenario>/` holds sanitized snapshots from real machines:
  `linux-baremetal-nvme`, `linux-baremetal-sata`, `linux-kvm-virtio`, `linux-docker`,
  `linux-root`, `windows-baremetal` (RSMB dump + registry), `windows-hyperv`,
  `macos-arm64`, `macos-intel`. These run in the Linux container like everything else.
- **Matching:** table tests encode every row of §3.4. Property test: spoofing only weight
  < 3 components never passes when `require_strong` is set.
- **License vectors:** `testdata/license/` must-pass and must-reject cases from the spec
  (§8 there), shared with future SDKs.
- **Fuzzing:** `go test -fuzz` targets for the license parser, JCS, SMBIOS parser, and
  `.lhid` parser. Short runs in CI, longer ones nightly.
- **Native runs:** CI's Windows and macOS runners execute the real collectors. They're VMs,
  which also exercises VM detection.
- **E2E (container):** keygen → hostid → issue → example app verifies → mutate the license
  (expect failure) → roll back the clock (expect `ErrClockTampered`).

## 9. Work breakdown

| # | Task | Est. |
|---|------|------|
| 1 | `pkg/jcs` + RFC 8785 test vectors | 2 d |
| 2 | `pkg/license`: model, sign/verify, checks, spec test vectors, fuzz | 4 d |
| 3 | `pkg/hostid` core: normalize, hash, match, policy defaults, blocklist | 2 d |
| 4 | Linux collectors + VM/container detection + fixtures | 3 d |
| 5 | Windows collectors (RSMB/SMBIOS parser, IOCTL disk serial, registry, adapters) | 3 d |
| 6 | macOS collectors (ioreg/diskutil parsing) | 2 d |
| 7 | `internal/clockguard` | 2 d |
| 8 | `pkg/client` SDK + typed errors + Diagnose | 2 d |
| 9 | `lh-vendor` keygen/issue/inspect/verify | 3 d |
| 10 | `lhctl` hostid/inspect/diagnose | 2 d |
| 11 | Example app, E2E test, user docs (vendor guide, customer guide) | 2 d |
| | **Total** | **~27 d (≈5–6 weeks at 1 FTE)** |

Order: 1 → 2 → 3, then 4/5/6 in parallel, then 7 → 8 → 9/10 → 11. Tasks 1–3 can start as
soon as the §10 decisions are made, because they don't depend on any of them.

## 10. Decisions needed

| # | Question | Recommendation |
|---|----------|----------------|
| **D1** | Linux SMBIOS UUID and serials are **root-only**. Should we (a) use only unprivileged components unless the app happens to run as root, or (b) add an install-time `sudo lhctl hostid --cache` that stores root-only values in a world-readable file? | **(a).** A cache file can be copied to another machine along with the license, which weakens binding more than it helps. On bare metal, Linux gets its strong component from the disk serial. |
| **D2** | Include hostname? | **No** (weight 0, opt-in). It's trivial to spoof, changes on rename, and leaks a readable name. |
| **D3** | VM default policy? | **Allow, but record `virtualization` in the license and warn the vendor at issue time.** Vendors can set `allow_virtual: false`. |
| **D4** | Containers in v0.1? | **Not supported for node-locking**; use floating (Phase 2) or `binding: none`. |
| **D5** | Default threshold: 60% of bound weight + require a strong match? | **Yes.** See the §3.4 tables for how it behaves. |
| **D6** | macOS: exec `/usr/sbin/ioreg` (simple, no cgo) or call IOKit via `purego` (no subprocess)? | **Exec ioreg.** It's simpler and has no dependency. We can revisit if the subprocess cost matters. |
| **D7** | Pull cloud instance identity (AWS/Azure/GCP signed documents) into Phase 1? | **No, keep it in Phase 4**, but note that cloud VMs get weak node-locking until then. |
| **D8** | Hardware roots of trust (TPM-bound key, USB dongle/YubiKey)? | **Later.** These are the only real answer to VM cloning, but they're complex. Track them as a post-1.0 feature. |
