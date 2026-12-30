# Threat Model

Leasehold protects software vendors' license terms on machines the vendor doesn't control.
This document states plainly what we defend against and what we don't, so vendors can
make informed choices.

## Assets

| Asset | Owner | Impact if compromised |
|-------|-------|-----------------------|
| Vendor signing private key | Vendor | **Total:** attacker can mint unlimited licenses for that vendor's products. |
| Server instance private key | Customer site | Forged leases for that one site, limited to products bound to that server. |
| License file integrity | Vendor | Over-use: more seats, later expiry, more features. |
| Seat accounting | Vendor and customer | Over-use, or denial of service to legitimate users. |
| Usage/audit records | Customer and vendor | Billing disputes, compliance evidence. |
| Customer host data (serials, MACs) | Customer | Privacy leak. Hence host IDs are hashed (see the host ID design). |

## Adversaries

1. **Casual over-user** (most common). An employee copies the license file to a second
   machine, runs a second instance, or sets the clock back to extend a trial.
   **We defend fully.**
2. **Motivated admin.** Edits the license JSON, spoofs MAC addresses, edits
   `/etc/machine-id`, clones VMs, or replays network responses.
   **We defend in most cases** (see the gaps below).
3. **Reverse engineer.** Patches the vendor's binary to skip `Check()` or swaps the
   embedded public key. **Out of scope.** No on-prem license manager can stop this. Vendors
   who face this threat need obfuscation or anti-tamper tooling, which is outside Leasehold.
4. **Network attacker** on the customer LAN. Tampers with or replays
   client↔server traffic. **We defend** with TLS and signed, expiring, nonce-bound lease tokens.
5. **Compromised vendor infrastructure.** Steals the signing key.
   **Mitigated** by offline signing, HSM support (v1.0), and key rotation (v1.0).

## Attacks and mitigations

| # | Attack | Mitigation | Residual risk |
|---|--------|------------|---------------|
| A1 | Edit a field in the license file | Ed25519 signature over JCS-canonical payload | None (barring a crypto break) |
| A2 | Swap in a license signed for another vendor/product | `vendor`/`product` checked against SDK config; per-vendor `key-id` | None |
| A3 | Install the same license on a second `leaseholdd` | License names one instance key + server fingerprint; a new instance has a different key, and a copied data dir holds only a sealed key that can't be unsealed on other hardware | Defeated only by cloning the whole server (A5) |
| A4 | Spoof host identifiers (MAC, machine-id, hostname) | Prefer hardware IDs that are hard to change from user space (SMBIOS UUID, disk serials); a single weak component can't satisfy the policy | A root user with a hypervisor can set any SMBIOS value; see A5 |
| A5 | Clone the `leaseholdd` VM (identical key + fingerprint) or restore a snapshot | **Detected, not prevented:** fork/rollback detection through the hash-chained event log with clients as witnesses, LAN beacon; optional `allow_virtual: false` or `on_fork: deny` | A clone on a fully isolated network with no shared clients goes unnoticed until usage reports diverge. TPM-bound keys (later) close this on physical hardware. |
| A6 | Roll back the system clock to extend expiry | The server decides by a verified time (persisted high-water mark advanced by the monotonic clock), so a clock set back extends nothing. More than 24 h behind the mark, system file times or the newest license's `issued_at` makes licenses inactive (`CLOCK_TAMPERED`). Client clocks raise a warning (phase1-server.md §9). | Deleting the database *and* faking file timestamps defeats it, though deleting the database also trips rollback detection with clients that hold newer tokens. Raises the effort; not airtight offline. |
| A7 | Forge a "seat granted" response from a fake server | Lease tokens signed by a session key, certified by the instance key, which the vendor certifies in the license | None, unless the sealed instance key is unsealed by an attacker (A9) or a session key is extracted from memory (valid ≤ 24 h) |
| A8 | Replay an old lease token | Token includes client nonce, lease ID, and short expiry | Within one TTL window only |
| A9 | Rebuild or patch `leaseholdd` to ignore seat counts | **Mitigated** ([ADR-0008](adr/0008-vendor-built-daemons.md)): vendors ship their own builds; the instance key is sealed with a vendor secret, so the open-source build can't use it; leases are signed by 24 h in-memory session keys | Reverse engineering the vendor binary (secret extraction or in-place patching), the same exposure as proprietary license managers. TPM-resident keys (later) stop key extraction but not same-host patching. |
| A10 | Exhaust seats (DoS by a rogue client) | Per-user/host limits, admin revoke, lease TTL | Policy-dependent |
| A11 | Malformed license or activation file crashes the parser | Fuzzing in CI, strict size limits, memory-safe language | Bugs in non-Go SDKs (C), mitigated by fuzzing and shared test vectors |
| A12 | Host ID data leaks customer hardware inventory | Components are hashed with a vendor-specific salt before leaving the host | Brute-forcing low-entropy components (hostname) is possible; we document what is collected |

## Explicit non-goals

- Preventing binary patching of the vendor's application.
- Hiding the embedded public key. It's a public key, so secrecy isn't needed.
- Preventing a bit-for-bit server VM clone on an isolated network (A5). We detect it where
  possible; prevention needs a hardware root of trust (TPM, planned for later).
- Fully preventing a determined reverse engineer from patching a vendor's `leaseholdd`
  build (A9). We raise the bar to reverse engineering; beyond that it's a contractual matter.
