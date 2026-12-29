# Design: Short-Lived License Validity and Renewal

- **Status:** Approved 2026-12-29 (R1–R5 decided, §6)
- **Date:** 2026-12-29
- **Related:** [Phase 1 design](phase1-server.md), [instance key design](instance-key.md),
  [license format spec](../spec/license-format.md), ADR-0007 (per-customer keys)

## 1. The idea

Instead of a license that's valid for its full commercial term (say a year), the license
is **only usable for a short period, for example 30 days**, and the vendor must sign a
renewal each month to keep it working. The customer still buys a year; they just can't
*use* that year without the vendor's periodic involvement.

## 2. What it buys

| Problem today | With 30-day validity |
|---------------|----------------------|
| **No revocation.** Once issued, a 1-year license works for a year, whatever happens. | **The vendor can revoke** for non-payment, contract end, or abuse by simply not renewing. The worst case is 30 days. |
| **Superseded licenses live on.** After a hardware change, the old server's license keeps working until expiry. | The old license dies at its next renewal date. |
| **A patched or cloned server runs indefinitely** if it escapes detection (instance-key.md §7). | **Every server, genuine or not, stops being accepted by apps** within 30 days unless the vendor keeps renewing. The vendor becomes a periodic checkpoint. |
| **Fork detection needs a client to talk to both copies** (§8.2 of the Phase 1 design). | **The vendor sees every renewal request.** Two requests from the same instance key with diverging event chains prove a clone, even on fully isolated networks. |
| **No usage visibility** until Phase 2 reports. | Each renewal request carries a signed usage summary, so true-up data arrives monthly. |

What it **doesn't** change: a determined reverse engineer who patches the vendor's binary
*and* keeps the vendor renewing (by passing the renewals through from the genuine server)
is still the residual risk. Short validity narrows the window; it doesn't close it.

## 3. What it costs

| Cost | Detail |
|------|--------|
| **Outage risk** | If a renewal is missed (vendor system down, holiday, a lost email, an air-gap transfer delay), **every user of the product at that site stops** when the validity ends. This is the main risk and must be designed against (§5.4). |
| **Air-gapped sites** | Monthly renewal means carrying a file in and out of the secure network every month. Many defense and regulated customers will push back, so the period must be configurable per license. |
| **Vendor operations** | Signing renewals for every customer every month has to be automated. Automation means a signing key that is routinely online, which conflicts with keeping license keys offline. This is the most important design problem; see §4.2. |
| **Data leaves the site** | Renewal requests carry usage data to the vendor. That's acceptable for a commercial relationship, but it must be documented and visible to the customer (they can inspect the request file before sending it). |

## 4. Proposed design

### 4.1 Two documents instead of re-signing the license

Re-signing the **full license** monthly would work, but it means using the vendor's
most powerful key monthly, and every re-issue risks accidentally changing seats or
features. Instead, split the two jobs:

| Document | Signed by | Lifetime | Contains |
|----------|-----------|----------|----------|
| **License** (entitlement) | Vendor license key, **offline** | Commercial term (e.g. 1 year) | Everything it has now (features, counts, binding, term) **plus** `renewal: { period_days, renewal_key }` |
| **Renewal certificate** | **Renewal key** named in the license | ≤ `period_days` (e.g. 30 days) | Which license and instance it renews, a validity window, and the event-chain checkpoint it was issued against |

A license with a `renewal` block is **inactive unless a valid renewal certificate covers
the current time**. A license without one behaves as today, so vendors can choose per
license.

### 4.2 A separate, limited-power renewal key

The renewal key is the solution to the "online key" problem:

- Each customer license names its own renewal key. It fits ADR-0007: one renewal key
  per customer, in the same encrypted keystore.
- **A renewal certificate can only extend time within the license's own limits.** It can't
  add seats, add features, extend past the license's `not_after`, or apply to any other
  license or instance. Verifiers enforce this; it's not just a convention.
- So the renewal key can live on an automated, online renewal service while the license
  key stays offline. **If the renewal key leaks**, an attacker can keep *existing*
  licenses alive until their commercial end date, but can't create anything new. That's
  a much smaller blast radius.

### 4.3 Renewal certificate

Canonical JSON (JCS), signed by the renewal key with domain prefix
`"leasehold-renewal-v1" 0x00`:

```json
{
  "license_id": "01JF…",
  "instance_key_id": "…",
  "not_before": "2027-03-01T00:00:00Z",
  "not_after":  "2027-03-31T00:00:00Z",
  "checkpoint": { "seq": 18342, "head": "b64url…" },
  "usage_report_sha256": "…"
}
```

### 4.4 Who enforces it: server **and** clients

- **`leaseholdd`** treats the license as inactive outside a valid renewal window and
  stops granting new seats.
- **The SDK** also checks it. `GetServerInfo` returns the current renewal certificate,
  and the app verifies it against the renewal key named in the (vendor-signed) license.
  **This is what makes the bound real:** a patched server can skip its own check, but it
  can't make the vendor's app accept an expired renewal. The client allows a clock-skew
  tolerance (default 24 h).

The client's chain becomes:

```
vendor key → license ─┬─→ renewal_key → renewal cert (valid now?)
                      └─→ instance key → session cert → lease token
```

### 4.5 Renewal flow

```
 leaseholdd                                   Vendor
 1. lhctl renewal-request > r.lhrenreq   ──►  2. lh-vendor renew r.lhrenreq > r.lhren
    (or automatic, see R5)                       - verifies request signature (instance key)
                                                 - checks the chain against previous requests
                                                 - checks the vendor's own rules (payment, contract)
 4. lhctl install r.lhren                ◄──  3. send r.lhren
```

The **renewal request** is signed by the instance key and contains:
- `license_id` and instance key id
- the current event-chain checkpoint `(seq, head)` and the last checkpoint renewed
- a usage summary: peak and average seats per feature, denials, integrity events (forks,
  rollbacks, admin acknowledgments)

It's a readable JSON file, so the customer can see exactly what leaves the site.

### 4.6 What the vendor checks before renewing

| Check | Catches |
|-------|---------|
| The request's chain **extends** the chain from the last renewal (the previous head is an ancestor) | **Rollback** (`seq` went backwards) and **cloning** (two requests whose chains diverge after a common point) |
| Integrity events in the usage summary | Forks or rollbacks the server already detected |
| Usage versus entitlement | Over-use or grace-period use, which feeds true-up |
| The vendor's business rules | Non-payment, contract end |

`lh-vendor` keeps a small per-customer renewal history (the last checkpoint per
license) next to the keystore.

### 4.7 Cloned servers can't share renewals

A renewal certificate names the checkpoint it was issued against. The **genuine daemon
only installs a renewal whose checkpoint is in its own event chain**. A clone's chain
diverges from the original's after the clone point, so a renewal issued to the
original is rejected by the clone. The clone stops serving within one period.

Getting around this requires patching the vendor's binary, which is back to reverse
engineering. So with renewal, **VM cloning goes from "detected" to "detected and
self-limiting"** (at most one period), even on isolated networks.

### 4.8 Timing, so renewals never cause outages

| Parameter | Default (30-day period) | Purpose |
|-----------|-------------------------|---------|
| Certificate validity | 30 days | The bound on revocation and abuse |
| Renewal window opens | Day 15 | A request is generated, or an alert raised, with half the period left |
| Alerts | 10, 5, 2, and 1 days remaining | Log, metric `leasehold_renewal_expires_in_seconds`, `lhctl status`, optional webhook |
| Client-side warnings | Final 5 days | The SDK exposes `lease.RenewalExpiresIn()` so the app can show a banner |

With renewal starting at day 15, a site has **two weeks of slack** for a failed or delayed
renewal before anything stops. This replaces a grace period *after* expiry, which would
weaken the bound (R4).

## 5. Phasing

| Phase | Work | Est. |
|-------|------|------|
| **1** (format must be in place before v0.1 freezes it) | `renewal` block in the license spec; renewal certificate and request formats; server and SDK enforcement; checkpoint check against own chain; `lhctl renewal-request`/`install`; `lh-vendor renew` with renewal history; alerts and metrics | ~5 d |
| **2** | Optional online renewal: an `lh-renewd` service the vendor runs, and automatic outbound renewal from `leaseholdd` for sites that opt in (R5) | ~5 d |

## 6. Decisions (all decided 2026-12-29)

### R1: Renewal mechanism

> **Decided 2026-12-29: Option A.** A separate renewal certificate signed by a limited-power, per-customer renewal key.

| Option | For | Against |
|--------|-----|---------|
| **A. Separate renewal certificate signed by a limited-power renewal key named in the license** | The license key stays offline. A leaked renewal key can't create seats or features. Renewals can be automated. | One more key per customer to manage (same keystore). One more link for the SDK to verify. |
| B. Re-issue the full license every month with the vendor license key | No new concepts. | The most powerful key is used monthly, and in practice ends up online for automation. Every re-issue risks an accidental entitlement change. Larger files to move monthly. |
| C. Renewal certificate signed by the license key itself | No extra key. | Same key-exposure problem as B, minus the large files. |

**Recommendation: A.**

### R2: Renewal period

> **Decided 2026-12-29: Option A.** Set by the vendor per license; `lh-vendor` defaults to 30 days; range 7–365 days, or no renewal.

| Option | For | Against |
|--------|-----|---------|
| **A. Vendor sets it per license; `lh-vendor` defaults to 30 days; allowed range 7–365 days; no renewal at all also allowed** | Fits connected sites (30 days) and air-gapped ones (90 days is common) without forcing either. | Vendors must choose; the docs need guidance. |
| B. Fixed 30 days for every license | Simple, uniform. | Air-gapped customers carry files monthly with no alternative. |
| C. Fixed 90 days | Gentler operationally. | Weaker revocation and abuse bounds than what you asked for. |

**Recommendation: A.**

### R3: Who enforces the renewal window

> **Decided 2026-12-29: Option A.** Server and SDK both.

| Option | For | Against |
|--------|-----|---------|
| **A. Server and SDK both** | A patched server can't keep apps working past the window. This is the property that makes renewal a security control. | The client needs a reasonable clock (24 h tolerance). |
| B. Server only | Simpler client. | A patched server ignores renewal, and the vendor gains nothing against D7 or cloning. |

**Recommendation: A.**

### R4: What happens when the window lapses

> **Decided 2026-12-29: Option A.** Hard stop for new checkouts; existing leases run to their TTL; slack comes from renewing early.

| Option | For | Against |
|--------|-----|---------|
| **A. Hard stop for new checkouts; existing leases run to their TTL; slack comes from renewing early (§4.8)** | The bound is exact. Two weeks of slack before the window ends. | A site that ignores two weeks of alerts goes down. |
| B. Post-expiry grace of N days in a warning mode | Softer failure. | Extends every bound by N days; effectively a longer period. |
| C. Degrade (for example, cap at 50% of seats) after expiry | Partial service. | Complex, and the vendor's app has to explain it to users. |

**Recommendation: A.** Vendors who want softer behavior choose a longer period instead.

### R5: Online renewal

> **Decided 2026-12-29: Option A.** File-based in Phase 1; optional automatic online renewal (`lh-renewd`) in Phase 2, opt-in per site.

| Option | For | Against |
|--------|-----|---------|
| **A. File-based renewal in Phase 1; optional automatic online renewal (`lh-renewd`) in Phase 2, opt-in per site** | Connected sites get zero-touch monthly renewal, and air-gapped sites still work. The "no phone-home" principle holds, because it's opt-in and the customer can see what's sent. | Two flows to support. |
| B. File-based only, permanently | Simplest; no outbound traffic ever. | Monthly manual work for every customer, which makes 30-day periods impractical at scale. |
| C. Online renewal in Phase 1 | Automation from day one. | Adds a vendor-side service to Phase 1 (~5 d) before the core is proven. |

**Recommendation: A.**
