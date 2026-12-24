# ADR-0005: Every license is bound to exactly one leaseholdd

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The first draft had two licensing modes:
- **Serverless node-locked:** the app checks a license file bound to its own machine.
- **Server-bound floating:** the license is bound to one `leaseholdd`.

The serverless mode is trivial for vendors to build themselves. It's not why anyone would
adopt an on-prem license manager, and it doubles the attack surface: host fingerprinting
runs inside unprivileged apps, plus clock guards on every client.

## Decision

- Leasehold supports **only server-bound licenses**. Every license names one `leaseholdd`
  instance key and that server's host fingerprint.
- The license format's `binding.type` has the single value `"server"`. There are no
  `"node"` or unbound licenses. Trials are short-expiry server-bound licenses.
- A "single-user" product is just a license with `count: 1` served by `leaseholdd`.

## Consequences

- Host fingerprinting runs only in the daemon. It runs with `CAP_DAC_READ_SEARCH`, so it
  can read strong hardware IDs, and it is tested in one place.
- The client SDK is pure networking and crypto. It has no OS-specific code and compiles for
  any platform Go supports, although only `leaseholdd` must run on Linux.
- Customers must run `leaseholdd` even for a single seat. This is acceptable for the
  target market of on-prem enterprise deployments.
- Old Phase 1 (node-locked) and Phase 2 (floating) merge into a new Phase 1.
- Seat borrowing (later phase) will issue a time-limited, server-signed token bound to the
  borrowing client's host. That reintroduces client-side fingerprinting only for that
  feature.
