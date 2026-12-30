# ADR-0007: Per-customer keys and customer-specific builds are the default model

- **Status:** Accepted (revised 2026-12-29: per-customer is now the default, with per-customer sealing secrets)
- **Date:** 2026-12-29
- **Detail:** [Phase 1 design](../design/phase1-server.md) §2.1 and D10,
  [instance key design](../design/instance-key.md) §4.3, [renewal design](../design/license-renewal.md)

## Context

Vendors using Leasehold want to stop one customer's app from using another customer's
license server, to make leaked binaries traceable to a customer, and to limit the damage
from any one compromised key or reverse-engineered binary. The way to get all three is
to give each customer site its own keys and its own builds.

## Decision

### 1. Per-customer is the default
For every customer, the vendor holds a separate set of key material and produces a
separate pair of builds:

| Per-customer item | Private part lives | Public part / use |
|-------------------|--------------------|-------------------|
| **License key** (Ed25519) | Vendor keystore, offline | Public key baked into **that customer's vendor app build** and **that customer's `leaseholdd` build**. Signs licenses. |
| **Renewal key** | Vendor keystore or renewal service; may be online, because it can only extend time ([renewal design](../design/license-renewal.md)) | Named inside the license, **not** baked into any build, so it can be rotated with a new license instead of new builds. Signs renewal certificates. |
| **Sealing secret** | Only inside **that customer's `leaseholdd` build** | Protects the instance key at rest ([instance-key.md](../design/instance-key.md) §4.3). |

| Per-customer build | Contains |
|--------------------|----------|
| Vendor app | Customer license public key |
| `leaseholdd` | Customer license public key, customer sealing secret, vendor ID, port, binary name |

### 2. `lh-vendor` works per customer by default
- `lh-vendor customer init <id>` creates the license key, renewal key, and sealing secret
  together, and emits a build bundle (Go source, C header, JSON) for the vendor's build
  pipeline.
- `issue`, `renew`, and `build-secret` **require `--customer <id>`**, and the key is
  selected from the keystore by that id, so a license can't be signed with another
  customer's key by mistake. `customer export` re-writes a customer's public bundle.
- **Shared-key mode** (one key and one build for all customers) remains available for
  vendors who don't want per-customer builds. It must be chosen explicitly
  (`--shared-key`), and `lh-vendor` warns that it gives up the isolation properties
  below. The library and protocol are identical in both modes.

### 3. Keystore (D10, decided 2026-12-29)
- Every customer key and secret is independent and random. There is no master secret.
- Each file is encrypted individually with age: a passphrase (scrypt), or post-quantum
  age recipients (`age1pq…`, ML-KEM-768 + X25519). Classic X25519 recipients are
  rejected. Each file's plaintext names its type and customer, so a key file copied over
  another customer's is detected, and decrypted keys are checked against the index. A plaintext index maps customer ID → key-ids → files and contains no
  secrets.
- Files can be stored and backed up separately. HSM storage (one object per customer)
  follows in v1.0.

### 4. Per-customer sealing secrets
Each customer's `leaseholdd` gets its **own** sealing secret, never one shared across a
vendor's customers.

## Consequences

- **Cross-customer isolation is cryptographic.** Customer A's app refuses customer B's
  server before sending any client data, and A's `leaseholdd` accepts no license from B's key.
- **A reverse-engineered binary compromises one customer, not all.** The sealing secret
  recovered from customer A's `leaseholdd` can't unseal the instance key at any other site.
- **Leaks are traceable.** Every vendor app and `leaseholdd` binary carries one
  customer's key-id.
- **Vendor costs:** two builds per customer, and a keystore to back up. A lost license key
  means new builds for that customer until key rotation (v1.0) exists. A lost renewal key
  needs only a re-issued license naming a new renewal key.
- The isolation is only as strong as the keystore storage. The docs must explain that a
  single unencrypted directory of keys is still one target.
- A later two-level model (vendor root plus certified per-customer issuing keys, for
  vendors who want one app build) can coexist with this. It would add a `key_cert` field
  to the format.
