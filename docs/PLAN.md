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
5. Node-locked licenses skip the server: the SDK verifies the license file directly against
   the local host ID.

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
pkg/hostid/       host fingerprinting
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
- [x] Phase 1 detailed design for review (`docs/design/phase1-node-locking.md`)

### Phase 1: v0.1 "Node-locked" (4–5 weeks). Detailed design: [design/phase1-node-locking.md](design/phase1-node-locking.md)
- [ ] `pkg/license`: schema, canonical encoding, Ed25519 sign/verify, expiry/version checks
- [ ] `pkg/hostid`: Linux fingerprints (amd64, arm64) with weighted matching
- [ ] `lh-vendor keygen | issue | inspect | verify`
- [ ] Go SDK: offline node-locked verification
- [ ] Example app + end-to-end test
- **Exit criteria:** a vendor can ship a node-locked product today.

### Phase 2: v0.2 "Floating" (6 weeks)
- [ ] `proto/` v1alpha: Checkout / Heartbeat / Checkin / Status
- [ ] `leaseholdd`: SQLite store, lease engine, TLS, gRPC + REST gateway
- [ ] Offline activation flow (request file → `lh-vendor activate` → bound license)
- [ ] Server-signed lease tokens; SDK verifies the full chain
- [ ] Clock-rollback detection
- [ ] `lhctl status | leases | revoke | install | activation-request`
- [ ] Prometheus metrics, JSON logs; systemd unit (hardened, `DynamicUser`), deb/rpm via goreleaser nfpm, container image
- **Exit criteria:** 1,000 concurrent clients on one modest node; seats are freed within TTL after kill -9.

### Phase 3: v0.3 "Enterprise basics" (6 weeks)
- [ ] Borrowing, grace/overdraft, named-user reservations, policy file
- [ ] Multi-license / multi-vendor per server
- [ ] Hash-chained audit log, usage report export (plain + vendor-signed)
- [ ] Read-only web dashboard (embedded in the binary)

### Phase 4: v0.4 "Bindings" (6 weeks)
- [ ] C SDK with a stable ABI (`libleasehold.so/.dll/.dylib`)
- [ ] Python SDK (on top of the C ABI or a pure-Python protocol client)
- [ ] Token / weighted licensing; cloud instance host IDs

### Phase 5: v1.0 (8 weeks)
- [ ] HA: 3-node Raft quorum (hashicorp/raft) + active/passive mode
- [ ] Protocol frozen as `v1`, with a compatibility guarantee
- [ ] Vendor key rotation, HSM/PKCS#11 signing
- [ ] Web UI management features
- [ ] External security audit of the crypto and protocol
- [ ] Docs site (install, vendor integration guide, admin guide)

Timelines assume about one full-time-equivalent contributor. They are estimates, not commitments.

## Open questions
1. ~~Final name~~: **Leasehold** (decided 2026-12-24).
2. ~~Sustainability model~~: **community project**; third parties may sell support/services (decided 2026-12-24, see ADR-0001).
3. **Wire format for non-Go SDKs:** gRPC everywhere, or REST/JSON as the lowest common denominator for the C SDK?
4. **Minimum host ID match:** how many fingerprint components must match by default (2 of 3?).
