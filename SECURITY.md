# Security Policy

Leasehold is security-sensitive software. A flaw in signature verification, the
canonical encoding, or the lease protocol could let licenses be forged for every product
that uses it.

## Reporting a vulnerability

**Don't open a public issue.** Report privately through GitHub's
[private vulnerability reporting](https://github.com/mimirsoft/leasehold/security/advisories/new).

We aim to acknowledge reports within 3 business days and agree on a disclosure timeline
with you, normally no more than 90 days.

## Scope

**In scope:**
- Forging or altering a license file or lease token that the SDK accepts
- Bypassing expiry, seat counts, or host binding through protocol or parsing flaws
- Crashes or memory-safety bugs from malformed license files, activation files, or network input
- Key material leakage

**Out of scope** (see [docs/threat-model.md](docs/threat-model.md)):
- Patching a vendor's application binary to skip the license check
- Attacks that require the vendor's private signing key

## Supported versions

Before 1.0, only the latest release receives security fixes.
