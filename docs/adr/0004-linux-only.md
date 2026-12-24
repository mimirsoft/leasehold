# ADR-0004: Linux is the only supported platform

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`leaseholdd` is a daemon deployed on customer Linux servers. Supporting Windows and macOS
would roughly double the host-fingerprinting work (SMBIOS via firmware tables, registry,
IOKit), the service integration, and the CI matrix, and nobody has asked for it.

## Decision

- All Leasehold components target **Linux only**, on `amd64` and `arm64`: `leaseholdd`,
  `lhctl`, `lh-vendor`, and the node-locked verification in the Go SDK.
- Binaries are static (`CGO_ENABLED=0`), so they don't depend on a particular glibc or
  distro. Supported baseline: kernel ≥ 4.18 (RHEL/Rocky/Alma 8+, Ubuntu 20.04+,
  Debian 11+, SLES 15+).
- The service integrations are systemd and containers. Packages: tar.gz, deb, and rpm.

## Consequences

- One code path for host IDs (sysfs/procfs/udev). CI runs entirely in the dev container.
- `lh-vendor` also runs on Linux. Vendors on other desktops can use the container image.
- **Future extension:** node-locked checks run inside the *vendor's application*, not the
  daemon. If a vendor needs node-locked licensing for an app that runs on Windows or macOS
  workstations, the SDK would need collectors for those platforms. That would be a new ADR,
  and the license format is already platform-neutral, so no format change would be needed.
  Floating licenses (Phase 2) already cover such apps, because only the server must be Linux.
