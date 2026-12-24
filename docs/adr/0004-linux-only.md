# ADR-0004: Linux is the only supported platform

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`leaseholdd` is a daemon deployed on customer Linux servers. Supporting Windows and macOS
would roughly double the host-fingerprinting work (SMBIOS via firmware tables, registry,
IOKit), the service integration, and the CI matrix, and nobody has asked for it.

## Decision

- All Leasehold components target **Linux only**, on `amd64` and `arm64`: `leaseholdd`,
  `lhctl`, and `lh-vendor`.
- Binaries are static (`CGO_ENABLED=0`), so they don't depend on a particular glibc or
  distro. Supported baseline: kernel ≥ 4.18 (RHEL/Rocky/Alma 8+, Ubuntu 20.04+,
  Debian 11+, SLES 15+).
- The service integrations are systemd and containers. Packages: tar.gz, deb, and rpm.

## Consequences

- One code path for host IDs (sysfs/procfs/udev). CI runs entirely in the dev container.
- `lh-vendor` also runs on Linux. Vendors on other desktops can use the container image.
- Since [ADR-0005](0005-server-bound-only.md), host fingerprinting lives only in the
  daemon. The Go client SDK is pure networking + crypto, so vendor apps that use it build
  for any OS Go supports. Only `leaseholdd` is required to run on Linux, and other client
  OSes are not part of the CI matrix.
