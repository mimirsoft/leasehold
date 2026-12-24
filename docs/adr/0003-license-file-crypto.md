# ADR-0003: License file format and cryptography

- **Status:** Proposed
- **Date:** 2026-12-24

## Decision (draft)

- **Signatures:** Ed25519 only. It has small keys and signatures, deterministic signing, no
  parameter choices to get wrong, and support in every language's standard library.
  There is no RSA/ECDSA support unless a concrete customer requirement (FIPS) appears. A
  FIPS profile using ECDSA P-256 is a possible later addition behind a `alg` field.
- **Format:** a human-readable text file, so customer admins can read what they bought:

  ```
  -----BEGIN LEASEHOLD LICENSE-----
  { canonical JSON payload (RFC 8785 JCS) }
  -----BEGIN LEASEHOLD SIGNATURE-----
  key-id: <8-byte fingerprint of vendor pubkey>
  alg: ed25519
  <base64 signature over the canonical payload bytes>
  -----END LEASEHOLD LICENSE-----
  ```

- **Payload fields (v1):** `format_version`, `license_id`, `vendor`, `customer`, `issued_at`,
  `not_before`, `not_after`, `binding` (node-locked host ID or server instance pubkey +
  host ID), `features[]` (`name`, `version_max`, `count`, `type`, `expires`, `borrow_max_days`),
  `supersedes` (optional prior `license_id`).
- Unknown fields are allowed and ignored, which gives forward compatibility. Unknown
  `format_version` majors are rejected.

The full spec will live in `docs/spec/license-format.md` before v0.1.
