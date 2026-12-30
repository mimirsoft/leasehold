# Project Plan

See [FEATURES.md](FEATURES.md) for what we're building. Decisions are recorded in [adr/](adr/). **Platform: Linux only** ([ADR-0004](adr/0004-linux-only.md)).

## Architecture

```
 VENDOR SIDE (offline)                 CUSTOMER SITE (possibly air-gapped)
┌──────────────────────┐              ┌──────────────────────────────────────────┐
│ lh-vendor            │  activation  │  leaseholdd  (1 node, or 3-node quorum)  │
│  - Ed25519 priv key  │◄── request ──│   - license store (SQLite)               │
│  - issue licenses    │── license ──►│   - lease engine (checkout/heartbeat)    │
└──────────────────────┘    file      │   - instance signing key                 │
                                      │   - gRPC + REST, metrics, audit log      │
                                      └───────────▲──────────────▲───────────────┘
                                         lease    │              │ admin
                                         tokens   │              │
                                      ┌───────────┴───┐    ┌─────┴─────┐
                                      │ Vendor app +  │    │ lhctl /   │
                                      │ Leasehold SDK │    │ web UI    │
                                      │ (vendor pubkey│    └───────────┘
                                      │  embedded)    │
                                      └───────────────┘
```

### Trust chain

1. The vendor's **Ed25519 public key** is compiled into the vendor's application through the SDK.
2. A **license file** is a signed document (canonical JSON + detached signature, see ADR-0003)
   listing features, counts, expiry, and the bound host ID of the server.
3. At activation, `leaseholdd` generates an **instance keypair**. The activation request carries
   the instance public key and host fingerprint. The vendor's signed license embeds that
   instance public key, so the vendor certifies the server.
4. `leaseholdd` signs every **lease token** with its instance key. The client verifies the
   token's chain (vendor key → license → instance key → lease) without contacting the vendor.
5. There are no serverless licenses: every license is bound to exactly one `leaseholdd`
   ([ADR-0005](adr/0005-server-bound-only.md)).

### Lease protocol (sketch)

- `Checkout(feature, version, count, client_info) → LeaseToken{id, expires_at, sig}`
- `Heartbeat(lease_id) → LeaseToken` (renewed). The default lease TTL is 5 min with a 1 min heartbeat.
- `Checkin(lease_id)`
- Missed heartbeats return the seat to the pool when the lease expires.
- The client tolerates transient server loss for the remaining TTL, then the app decides
  what to do: warn, degrade, or exit. That policy belongs to the vendor, not to Leasehold.

## Repository layout

```
cmd/leaseholdd/   license server
cmd/lhctl/        customer admin CLI
cmd/lh-vendor/    vendor tooling
pkg/license/      license format, signing, verification (public, importable)
pkg/hostid/       server host fingerprinting
pkg/lease/        lease token format and event chain
pkg/client/       Go SDK
internal/server/  lease engine, storage, API
proto/            gRPC definitions (source of truth for the wire protocol)
sdk/              non-Go SDKs (c/, python/, ...)
docs/             plan, features, ADRs, specs
```

## Roadmap

### Phase 0: Foundations (2 weeks)
- [x] Repo, license, plan, feature set
- [x] Containerized toolchain: `Makefile` + `build/dev.Dockerfile` (Go 1.27.5, golangci-lint, goreleaser, go-licenses); no host Go needed
- [x] CI (GitHub Actions: `make ci` on Linux; DCO check), release workflow + goreleaser config
- [x] CONTRIBUTING, CODE_OF_CONDUCT, SECURITY.md (GitHub private vulnerability reporting), MAINTAINERS
- [x] License file format spec drafted (`docs/spec/license-format.md`), to be frozen at v0.1
- [x] Threat model (`docs/threat-model.md`)
- [x] Phase 1 detailed design for review (`docs/design/phase1-server.md`)

### Phase 1: v0.1 "Single server, floating seats" (≈13 weeks). Detailed design: [design/phase1-server.md](design/phase1-server.md)
- [x] `pkg/jcs`, `pkg/license`: canonical JSON, Ed25519 sign/verify, test vectors
- [x] `pkg/hostid`: Linux server fingerprint (amd64, arm64), weighted matching; fixtures + `hostidcapture` tool
- [x] `lh-vendor keystore init | customer init/list/show/export | issue | inspect | verify`; signed activation requests (`pkg/activation`); per-customer keystore (`pkg/keystore`, ADR-0007)
- [x] `proto/` v1alpha + connect-go v2 codegen (`make generate`)
- [x] `leaseholdd`: SQLite store, activation, lease engine (seat pools, `dup_group`, expiry, restart persistence), connect-go API (gRPC + HTTP/JSON, TLS 1.3 only)
- [ ] Vendor builds (ADR-0008): `make vendor-build`, `lh-vendor customer init` / `build-secret` (per-customer, ADR-0007), baked-in customer keys, one vendor per daemon with per-vendor paths, units, and discovery
- [x] Instance key sealing ([design/instance-key.md](design/instance-key.md)): `KeyStore`, threshold host sealing with the sealing secret, reseal on license install
- [x] 24 h in-memory session keys and certificates (`pkg/session`, `pkg/sigdoc`), rotation every 20 h
- [x] Memory hygiene (`internal/secmem`: locked, non-dumpable key buffers; process non-dumpable, no core dumps)
- [x] Lease tokens signed by the session key (`pkg/lease`), carrying the event-chain position
- [x] TLS pinned via the session certificate (`pkg/client`: per-connection pin check, rotation, token verification)
- [x] One-license-one-server: host binding, hash-chained event log, fork/rollback detection via client witnesses, signed LAN beacon, `on_fork: deny`, `lhctl integrity [ack]`
- [x] Clock-rollback detection (verified time from a persisted high-water mark and the monotonic clock, file-time and license evidence, client-clock warnings, `CLOCK_TAMPERED`)
- [ ] Short-lived license validity + renewal certificates ([design/license-renewal.md](design/license-renewal.md)): renewal key per customer, `lhctl renewal-request`, `lh-vendor renew`, server + SDK enforcement, expiry alerts
- [x] Go SDK (`pkg/client`): discovery, checkout/heartbeat/checkin, `Lost()`, typed errors, evidence state cache
- [ ] `lhctl status | licenses | leases | revoke | activation-request | install | hostid | integrity`
- [ ] Prometheus metrics, JSON logs; hardened systemd unit, deb/rpm
- [ ] Before release: check port 7470 against the IANA registry and apply for registration; claim a Prometheus default port
- **Exit criteria:** 1,000 concurrent clients on one modest node; a seat is freed within the TTL after kill -9; a copied license is inactive on another host; a cloned server is detected in E2E.

### Phase 2: v0.2 "Enterprise basics" (6 weeks)
- [ ] Borrowing, grace/overdraft, named-user reservations, policy file
- [ ] Hash-chained audit log, usage report export (plain + vendor-signed); fork evidence in reports
- [ ] Read-only web dashboard (embedded in the binary)
- [ ] Optional online renewal: vendor-run `lh-renewd`, opt-in automatic renewal from `leaseholdd`

### Phase 3: v0.3 "Bindings & cloud" (6 weeks)
- [ ] C SDK with a stable ABI (`libleasehold.so`), using HTTP+JSON
- [ ] Python SDK
- [ ] Token / weighted licensing
- [ ] Cloud instance identity (AWS/Azure/GCP signed documents); `leaseholdd` on Kubernetes

### Phase 4: v1.0 (8 weeks)
- [ ] HA: 3-node Raft quorum (hashicorp/raft) + active/passive mode
- [ ] Protocol frozen as `v1`, with a compatibility guarantee
- [ ] Vendor key rotation, HSM/PKCS#11 signing
- [ ] Web UI management features
- [ ] External security audit of the crypto and protocol
- [ ] Docs site (install, vendor integration guide, admin guide)

### Later
- [ ] TPM-resident instance keys (`TPMStore`; prevents copying and VM cloning on physical hardware)
- [ ] Research: confidential-computing attestation (SEV-SNP/TDX) so apps can verify they're talking to a genuine vendor daemon
- [ ] Post-quantum license signatures (ML-DSA) via the `alg` field (ADR-0006)

Timelines assume about one full-time-equivalent contributor. They are estimates, not commitments.

## Open questions
1. ~~Final name~~: **Leasehold** (decided 2026-12-24).
2. ~~Sustainability model~~: **community project**; third parties may sell support/services (decided 2026-12-24, see ADR-0001).
3. ~~Wire format~~: **connect-go** (gRPC + HTTP/JSON); TLS 1.3 only, pinned to the instance key (decided 2026-12-29, ADR-0006).
4. ~~Minimum host ID match~~: **60% of bound weight + one strong component** (decided 2026-12-29, Phase 1 design D8).
6. ~~Phase 1 design decisions D1–D10~~: **all decided 2026-12-29**, see [design/phase1-server.md §14](design/phase1-server.md).
5. ~~Serverless node-locked licenses~~: **dropped** (decided 2026-12-24, ADR-0005).
