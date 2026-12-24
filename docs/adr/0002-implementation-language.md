# ADR-0002: Go for server, CLIs, and reference SDK

- **Status:** Proposed
- **Date:** 2026-12-24

## Context

The server runs on customer hardware we don't control: old RHEL boxes and
air-gapped Linux networks. Installation must be a single file with no runtime. We also need a
C-ABI SDK for vendors writing C/C++/Python/Java apps.

## Decision

- **Go** for `leaseholdd`, `lhctl`, `lh-vendor`, and the reference Go SDK. Go gives us a
  static cross-compiled binary, mature gRPC/TLS/crypto in the standard library or close to
  it, and hashicorp/raft for HA. SQLite comes from `modernc.org/sqlite` (pure Go, no cgo),
  which keeps cross-compiling trivial.
- **C SDK** is a separate small library (C or Rust exposing a C ABI), *not* Go `c-shared`.
  Embedding a Go runtime in a vendor's process causes signal-handling and fork conflicts
  and adds roughly 10 MB to the binary.
  The language choice between C and Rust is deferred to Phase 4 (ADR to follow).

## Consequences

- The wire protocol (`proto/`) is the contract. Non-Go SDKs implement it independently, and
  a shared conformance test suite keeps them in agreement.
- The project targets Go 1.27 (`go.mod`). Contributors **don't install Go locally**: all
  build, test, lint, and release steps run in the pinned dev container via `make`
  (`build/dev.Dockerfile`). CI uses the same targets. Bumping Go means changing
  `GO_VERSION` in the Makefile and the `go`/`toolchain` lines in `go.mod`.
- Linux is the only target ([ADR-0004](0004-linux-only.md)), so all CI runs in the same
  container. Host-fingerprint code is tested against captured sysfs/procfs fixtures.
