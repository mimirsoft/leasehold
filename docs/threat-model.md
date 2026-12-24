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
| A3 | Copy a node-locked license to another machine | Host ID binding with multiple components and scoring | Defeated if *all* matched components are spoofed (A4) |
| A4 | Spoof host identifiers (MAC, machine-id, hostname) | Prefer hardware IDs that are hard to change from user space (SMBIOS UUID, disk serials); a single weak component can't satisfy the policy | A root user with a hypervisor can set any SMBIOS value; see A5 |
| A5 | Clone a VM running a node-locked license | Offline: **not fully preventable.** Optional VM-disallow policy. Floating licenses with a server detect concurrent use. | Documented. Vendors are steered to floating licenses for virtualized deployments. |
| A6 | Roll back the system clock to extend expiry | Persisted high-water mark of "latest time seen", plus filesystem timestamp heuristics; tolerance window for legitimate clock correction | Deleting the state file *and* faking file timestamps defeats it. Raises the effort; not airtight offline. |
| A7 | Forge a "seat granted" response from a fake server | Lease tokens signed by the instance key, which the vendor certifies in the license | None, unless the instance key is stolen |
| A8 | Replay an old lease token | Token includes client nonce, lease ID, and short expiry | Within one TTL window only |
| A9 | Run two `leaseholdd` instances from one license | Server binding to host ID; instance key bound at activation | Same caveats as A4/A5 for the server host |
| A10 | Exhaust seats (DoS by a rogue client) | Per-user/host limits, admin revoke, lease TTL | Policy-dependent |
| A11 | Malformed license or activation file crashes the parser | Fuzzing in CI, strict size limits, memory-safe language | Bugs in non-Go SDKs (C), mitigated by fuzzing and shared test vectors |
| A12 | Host ID data leaks customer hardware inventory | Components are hashed with a vendor-specific salt before leaving the host | Brute-forcing low-entropy components (hostname) is possible; we document what is collected |

## Explicit non-goals

- Preventing binary patching of the vendor's application.
- Hiding the embedded public key. It's a public key, so secrecy isn't needed.
- Detecting over-use on fully offline node-locked machines after cloning (A5). This is
  physically impossible without a hardware root of trust (TPM/dongle, planned for later).
