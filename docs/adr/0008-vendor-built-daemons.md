# ADR-0008: Vendor-built daemons, one vendor per daemon, key protection in Phase 1

- **Status:** Accepted
- **Date:** 2026-12-29
- **Detail:** [instance key design](../design/instance-key.md), [Phase 1 design](../design/phase1-server.md)

## Context

Vendors will use this project to build **their own** `leaseholdd` and their own app, with
keys baked into both, often per customer (ADR-0007). This changes the main risk from D7
(a customer rebuilding the open-source daemon to ignore seat counts). The public source
helps an attacker only if the stock build can use the vendor's instance key. A vendor
build that seals that key with a secret only it holds removes that path.

## Decision

### 1. Vendor-built daemons are the primary deployment model
- `make vendor-build` produces a `leaseholdd` with these build-time inputs:

  | Input | Effect |
  |-------|--------|
  | `VENDOR` (id) | The daemon serves exactly this vendor. |
  | `VENDOR_PUBKEYS` | Baked-in trust; no runtime key pinning. |
  | `SEAL_SECRET` | **Per customer** (ADR-0007), from `lh-vendor build-secret --customer <id>`; protects the instance key at rest. |
  | `DEFAULT_PORT` | The daemon's listen port. |
  | `BINARY_NAME` | Install name, for example `acme-licd`. |

  The secrets are emitted as a generated Go file that is never committed. Vendors may add
  an obfuscator such as `garble` and their own code signing.
- The **open-source reference build** stays available for development, evaluation, and
  vendors who don't need hardening. It configures its vendor at runtime, pins the vendor
  key when a license is installed, and seals with a **public** constant. That gives host
  binding but no secrecy.

### 2. One vendor per daemon
- Each daemon serves **one vendor** (one `vendor` ID; any number of that vendor's
  licenses and products). A customer with three Leasehold-based vendors runs three
  daemons, the same model as FlexLM vendor daemons.
- Everything is namespaced per vendor:

  | Resource | Path or name |
  |----------|--------------|
  | systemd unit | `leaseholdd@<vendor>.service` (or the vendor's own name) |
  | System user | `leasehold-<vendor>` |
  | Config | `/etc/leasehold/<vendor>/` |
  | State | `/var/lib/leasehold/<vendor>/` |
  | Admin socket | `/run/leasehold/<vendor>/admin.sock` |
  | SDK server variable | `LEASEHOLD_<VENDOR>_SERVER`, before the generic `LEASEHOLD_SERVER` |
  | DNS SRV | `_leasehold-<vendor>._tcp` |
  | Port | Set per vendor build; the reference build uses 7470 |

- `lhctl` talks to the socket of the vendor named with `--vendor`, or to the only socket
  present if there's just one.
- **Multi-vendor support in one daemon is dropped** from the MVP feature list.

### 3. Instance key protection is in Phase 1
Details and decisions K1–K3 are in [instance-key.md](../design/instance-key.md):
- A `KeyStore` interface, selected at build time.
- `SealedStore`: the instance key is sealed with threshold sharing over the host's raw
  hardware IDs plus the vendor sealing secret. It can't be opened on another machine,
  and it can't be opened by a build without the vendor's secret.
- In-memory session keys: the long-term instance key is unsealed briefly to sign a 24 h
  session certificate, then wiped. Leases are signed by the in-memory session key.
- The license's `instance_key` gets an algorithm field, so a later `TPMStore` can use
  ECDSA P-256 inside a TPM.

## Consequences

- **D7 changes** from "accepted" to "**mitigated**: vendor builds + sealed key; residual
  risk is reverse engineering the vendor binary," the same exposure as proprietary
  license managers. The threat model's A9 entry is updated to match.
- Phase 1 grows by about 10 days (vendor build target and codegen, key store and sealing,
  session delegation, memory hygiene, per-vendor namespacing).
- The vendor-key build option moves from Phase 2 into Phase 1.
- Customers with several vendors run several small daemons. Each is about one static
  binary and a few MB of RAM.
- Release artifacts of vendor builds contain a secret. Vendors must distribute them to
  their customers only, not publicly. The open-source reference release stays public.
