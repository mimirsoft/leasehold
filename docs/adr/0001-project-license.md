# ADR-0001: Project license is Apache-2.0

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Vendors embed Leasehold's SDK directly into **proprietary, closed-source** applications and
ship its server to their customers. The license must allow this without friction, or
nobody will adopt the project. Legal departments at enterprise software vendors review
every dependency.

## Options considered

| License | Embed SDK in proprietary app | Ship server to customers | Patent grant | Legal-review friction | Verdict |
|---|---|---|---|---|---|
| **Apache-2.0** | Yes | Yes | **Yes, explicit** | Very low, widely pre-approved | **Chosen** |
| MIT / BSD-3 | Yes | Yes | No | Lowest | Good, but no patent protection for a crypto/protocol project |
| MPL-2.0 | Yes (file-level copyleft) | Yes, with modified-file disclosure | Yes | Low-medium | Workable; copyleft on modifications adds review overhead |
| LGPL-3.0 | Awkward (relinking requirement, static Go binaries) | Yes | Yes | High | Rejected: conflicts with Go static linking and anti-tamper goals |
| AGPL-3.0 / GPL-3.0 | No (forces the vendor app open) | Disclosure required | Yes | Very high, often banned | Rejected: defeats the purpose |
| BSL / SSPL / "source-available" | n/a | n/a | n/a | n/a | Rejected: not open source |

## Decision

**Apache License 2.0** for the entire repository (server, CLIs, all SDKs, docs).

- The explicit patent grant and patent-retaliation clause matter for a project in the
  licensing/DRM-adjacent space, where patent assertions are common.
- Apache-2.0 is on almost every corporate pre-approved list, so a vendor can adopt Leasehold without legal escalation.
- It is the same license used by Kubernetes, Envoy, and most CNCF projects, the ecosystem our users already run.

## Sustainability model

Leasehold is a **community project**. Anyone, including the maintainers, may offer paid
support, hosting, integration, or consulting. Apache-2.0 permits this, and it needs no
change to the license or contribution model. We deliberately don't plan an open-core
split, so a CLA isn't needed.

## Consequences

- Contributions come in under Apache-2.0 with a **DCO sign-off** (`git commit -s`), not a CLA,
  to keep contributing lightweight. If we later need relicensing flexibility (for example,
  open-core), we revisit this choice. Moving to a CLA requires consent from past contributors.
- Each source file carries an SPDX header: `// SPDX-License-Identifier: Apache-2.0`.
- Third-party dependencies must be Apache-2.0-compatible (MIT, BSD, ISC, Apache, MPL-2.0 as an
  unmodified dependency). GPL-family dependencies are not allowed. CI enforces this with a license scanner.
- Anyone, including competitors, can fork Leasehold or sell it as a product. We accept this trade-off for adoption.
