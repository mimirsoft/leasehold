# ADR-0007: Per-customer vendor signing keys are a first-class deployment model

- **Status:** Accepted
- **Date:** 2026-12-29
- **Detail:** [Phase 1 design](../design/phase1-server.md) §2.1 and D10

## Context

Some vendors want a separate signing keypair for each customer site, and a separate app
build for each customer that embeds that customer's public key. The goals are to stop
one customer's app from using another customer's license server, to make leaked
binaries traceable, and to limit the damage if a key is compromised.

## Decision

- Leasehold supports **one vendor key per customer** as well as the classic single vendor
  key. The license format and wire protocol need no changes: the SDK trusts whatever keys
  are compiled into the build, and `key-id` selects among them.
- `lh-vendor` provides a **keystore** that maps customer IDs to keys:
  - `keygen --customer <id>` creates a key and emits the public key in forms a build
    pipeline can use (Go source, C header, JSON).
  - `issue --customer <id>` selects the key from the keystore, and refuses if the license's
    `customer.id` doesn't match the key's customer.
- **Keystore (D10, decided 2026-12-29):** every customer key is an independent random
  Ed25519 key. Each key file is encrypted individually with age (passphrase via scrypt,
  or age recipients). A plaintext index maps customer ID → key-id → file and contains no
  secrets. There is no master secret, so the files can be stored and backed up separately.
  HSM storage (one key object per customer) follows in v1.0.
- `leaseholdd` pins vendor keys per site as before. Each site simply pins its own
  customer key.

## Consequences

- An app build for customer A refuses customer B's server cryptographically, before it
  sends any client data.
- Vendors take on per-customer builds and key backup. A lost customer key means a new
  app build for that customer, until key rotation (v1.0) exists.
- The isolation is only as strong as the keystore storage (D10). The docs must explain
  that a single unencrypted directory of keys is still one target.
- A later two-level model (vendor root + certified per-customer issuing keys, for
  vendors who want one build) can coexist; it would add a `key_cert` field to the format.
