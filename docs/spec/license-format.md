# Leasehold License File Format, v1

- **Status:** Draft (frozen at v0.1 release; changes after that need a `format_version` bump)
- **Decision record:** [ADR-0003](../adr/0003-license-file-crypto.md)

Key words MUST, SHOULD, and MAY are used as in RFC 2119.

## 1. Goals

1. **Integrity:** a single changed byte of meaning causes verification to fail.
2. **Survives transport:** email, copy/paste, CRLF conversion, and trailing whitespace
   don't break a valid license.
3. **Human-readable:** a customer admin can read what they're licensed for without tools.
4. **Simple to implement:** a correct verifier in any language fits in about 300 lines,
   with no ASN.1 or X.509.

## 2. File layout

A license file is UTF-8 text. Line endings MAY be LF or CRLF.

```
-----BEGIN LEASEHOLD LICENSE-----
{
  "format_version": 1,
  "license_id": "01JFX3K9Q2V7T8M4N6P0R5S1W3",
  ...
}
-----BEGIN LEASEHOLD SIGNATURE-----
alg: ed25519
key-id: 9f2c4e1a7b3d5f60
sig: 3q2+7w...base64...==
-----END LEASEHOLD LICENSE-----
```

- Text before the first `BEGIN LEASEHOLD LICENSE` line and after the `END` line is ignored.
  Vendors MAY put a plain-language header there; it is not signed.
- The **payload** is everything between the `BEGIN LEASEHOLD LICENSE` and
  `BEGIN LEASEHOLD SIGNATURE` lines. It MUST parse as one JSON object.
- The **signature block** contains `name: value` lines. Unknown names are ignored.
- A file MAY contain several license blocks one after another, such as a bundle for
  multiple products. Each block is verified independently.

## 3. Canonicalization and signing

The signature covers the canonical form of the payload, not its raw bytes. That's why
reformatting the payload's whitespace doesn't invalidate it.

1. Parse the payload as JSON. Reject duplicate object keys.
2. Canonicalize it with **RFC 8785 (JCS)**: keys sorted by UTF-16 code units, no
   insignificant whitespace, and minimal string escaping.
3. Build the signing input as `"leasehold-license-v1" || 0x00 || canonical_bytes`. The
   prefix gives domain separation, so a signature over a license can never be valid for
   another Leasehold message type.
4. Compute `sig = Ed25519.Sign(vendor_private_key, signing_input)` and base64-encode it
   (RFC 4648 standard alphabet, with padding).

**Restricted JSON profile.** To make JCS trivial and remove float ambiguity, payloads MUST
NOT contain floating-point numbers or integers outside ±(2^53−1). Verifiers MUST reject
any payload that violates this. Times are strings, not numbers.

**`key-id`** is the first 8 bytes of `SHA-256(raw 32-byte Ed25519 public key)`, as
lowercase hex. It selects the verifying key from the set of trusted keys embedded in the
application. It is a hint, not a security property: the signature check is what matters.

## 4. Payload schema (format_version 1)

| Field | Type | Req | Meaning |
|-------|------|-----|---------|
| `format_version` | int | ✔ | `1`. Verifiers MUST reject unknown major versions. |
| `license_id` | string | ✔ | Globally unique ID (ULID recommended). |
| `vendor` | string | ✔ | Vendor identifier, `[a-z0-9-]{2,64}`. Also salts host ID hashes. |
| `product` | string | ✔ | Product identifier, same charset. |
| `customer` | object | ✔ | `{ "id": string, "name": string }`. Informational. |
| `issued_at` | time | ✔ | When the license was signed. |
| `not_before` | time | | Not valid before this time. |
| `not_after` | time | | License-wide expiry. Absent means perpetual. |
| `binding` | object | ✔ | What the license is locked to (§5). |
| `features` | array | ✔ | One or more entitlements (§6). |
| `supersedes` | array of string | | `license_id`s this license replaces (v1.0 revocation chain). |
| `renewal` | object | | `{ "period_days": int (7–365), "renewal_key": { "alg", "key" } }`. If present, the license is usable only while a valid **renewal certificate** signed by `renewal_key` covers the current time ([renewal design](../design/license-renewal.md)). |
| `metadata` | object | | Free-form vendor data (string values only). Signed, but not interpreted by Leasehold. |

**time** is an RFC 3339 string in UTC with a `Z` suffix and second precision, for example
`"2027-06-30T23:59:59Z"`.

Unknown top-level fields MUST be ignored, which gives forward compatibility. They are
still covered by the signature.

## 5. Binding

```json
"binding": {
  "type": "server",
  "instance_key": { "alg": "ed25519", "key": "base64 raw public key of the leaseholdd instance" },
  "hostid": {
    "scheme": "lh1",
    "components": [
      { "kind": "smbios-uuid", "hash": "b64url..." },
      { "kind": "machine-id",  "hash": "b64url..." },
      { "kind": "mac",         "hash": "b64url..." }
    ],
    "policy": { "min_score": 5, "require_strong": true, "allow_virtual": true }
  }
}
```

`type` MUST be `"server"`. It is the only binding type
([ADR-0005](../adr/0005-server-bound-only.md)). `instance_key` is the only `leaseholdd`
instance allowed to serve this license and certify session keys for it. Its `alg` is
`"ed25519"` (32-byte raw key) or `"ecdsa-p256"` (65-byte uncompressed SEC1 point, used
for TPM-resident keys). Verifiers MUST reject unknown algorithms.
(Decision K3 in the [instance key design](../design/instance-key.md).) `hostid` is that server's
hashed host fingerprint plus its match policy (`min_score`, `require_strong`,
`allow_virtual`). The optional `on_fork` field (`"warn"` or `"deny"`) sets the reaction
to detected clones.

The host ID scheme `lh1`, the component kinds, hashing, and match scoring are defined in
the [Phase 1 design](../design/phase1-server.md) §3 and will move to
`docs/spec/hostid.md` once approved.

## 6. Features

```json
{
  "name": "solver-pro",
  "version_max": "2027.06",
  "count": 1,
  "not_after": "2027-06-30T23:59:59Z",
  "borrow_max_days": 0,
  "attributes": { "max_cores": "64" }
}
```

| Field | Type | Req | Meaning |
|-------|------|-----|---------|
| `name` | string | ✔ | `[a-z0-9._-]{1,64}`. Unique within the license. |
| `version_max` | string | | Highest product version this entitlement covers. Compared as dot-separated integers (`2027.06` > `2027.5`). Absent means any version. |
| `count` | int | ✔ | Concurrent seats; `0` means unlimited. Counts for the same vendor/product/feature add up across installed licenses. |
| `dup_group` | string | | `none` (default), `user`, `host`, or `user_host`: which repeated checkouts share one seat. |
| `max_lease_ttl` | int | | Upper bound on lease TTL in seconds. |
| `not_after` | time | | Feature-specific expiry. The effective expiry is the earlier of this and the license-wide one. |
| `borrow_max_days` | int | | Floating licenses only *(Phase 3)*. |
| `attributes` | object | | String→string vendor parameters (edition, limits). The SDK passes them to the app without interpreting them. |

## 7. Verification algorithm

A verifier MUST perform all of these steps in order and fail closed:

1. Locate the block. Split it into the payload and the signature block.
2. Require `alg: ed25519`. Look up the trusted key by `key-id`; if none matches, fail.
3. Parse the payload (no duplicate keys, restricted profile). Canonicalize it with JCS.
   Verify the signature over the domain-separated input.
4. Check that `format_version == 1`.
5. Check the time window: `not_before ≤ now ≤ not_after`, where `now` comes from the
   clock-integrity guard (see the threat model).
6. Check the binding (§5). The server checks instance key + host fingerprint; the SDK checks that `instance_key` matches the server it is talking to.
7. If `renewal` is present, require a renewal certificate that is signed by `renewal.renewal_key`, names this `license_id` and instance key, and covers `now`; its window may not exceed `period_days` or end after the license's `not_after`. Both the server and the SDK MUST perform this check.
8. On feature lookup, check `version_max` and the feature's own `not_after`.

Implementations MUST verify the signature (step 3) before acting on any payload field.

## 8. Test vectors

[`testdata/license/`](../../testdata/license/) contains the vectors. `manifest.json`
names the trusted vendor public key and lists each file with the expected result per
block: `ok`, `malformed`, `unsupported_alg`, `unknown_key`, `bad_signature`,
`unsupported_version`, or `invalid`. They cover valid, CRLF, reformatted (keys
reordered, compacted, with surrounding text), and bundle files that must *pass*, and
tampered, float, duplicate-key, untrusted-key, unsupported-alg, wrong-domain,
format-v2, uppercase-key, and truncated files that must be *rejected*.

Every SDK in every language must produce the manifest's results. The Go implementation
regenerates the vectors with `make vectors`. Because Ed25519 signatures are
deterministic, the files are byte-for-byte reproducible.
