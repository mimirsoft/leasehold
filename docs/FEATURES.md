# Feature Set

Leasehold is an open-source, on-premises license manager. A software vendor uses it to
enforce license terms for software that runs inside a customer's network. The customer's
network may be air-gapped.

**Design stance:** keep honest customers honest. Leasehold uses strong cryptography for
license integrity, and it is not DRM or anti-reverse-engineering. Anyone with root on the
customer's machine and a debugger can patch a client binary, and no on-prem license
manager can prevent that. We make tampering detectable and inconvenient, and we make
compliance easy.

## Roles

| Role | Runs | Purpose |
|------|------|---------|
| **Vendor** | `lh-vendor` CLI (offline, vendor's machine) | Holds the signing key, defines products and features, issues license files |
| **Customer admin** | `leaseholdd` server + `lhctl` CLI / web UI | Installs the license, monitors usage, manages seats |
| **End user / app** | Vendor's app with a Leasehold SDK embedded | Checks out and returns seats |

## Tiers

- **MVP (v0.x).** The minimum needed for a vendor to ship real software with it.
- **v1.0.** Production-grade for enterprise customers.
- **Later.** Valuable, deferred until there is demand.

### Licensing models

| Feature | Tier |
|---------|------|
| Floating / concurrent seats (N simultaneous users, served by `leaseholdd`); a single-seat product is just `count: 1`. Every license is bound to one server ([ADR-0005](adr/0005-server-bound-only.md)). | MVP |
| Per-feature entitlements (one license file, many named features with their own counts) | MVP |
| Expiry dates, start dates, maintenance/version ceilings ("valid for versions released before 2027-06-01") | MVP |
| Named-user licenses (seat reserved for a specific user or group) | v1.0 |
| Seat borrowing (check out for N days to a laptop going offline) | v1.0 |
| Token / weighted licensing (feature A costs 1 token, feature B costs 5, from a shared pool) | v1.0 |
| Metered / usage-based (count of runs, CPU-hours) with signed usage reports for billing | Later |
| Grace periods & overdraft (allow N% over the limit, flagged in reports) | v1.0 |
| Trial / evaluation licenses | MVP (a short-expiry server-bound license) |
| Short-lived validity with renewal certificates (vendor-set period, default 30 days; vendor revokes by not renewing) | MVP (file-based); online renewal v0.2 |

### Server (`leaseholdd`)

| Feature | Tier |
|---------|------|
| Single static Linux binary (amd64, arm64), runs as a systemd service or container; deb/rpm packages | MVP |
| Embedded storage (SQLite), so no external DB is needed | MVP |
| Lease-based checkout: seats expire unless the client sends heartbeats, so crashed clients free their seats automatically | MVP |
| gRPC API plus REST/JSON gateway, TLS by default (self-signed generated on first run) | MVP |
| Multiple license files per server; seat counts add up across licenses. **One vendor per daemon**: customers with several vendors run several daemons ([ADR-0008](adr/0008-vendor-built-daemons.md)) | MVP |
| **Vendor builds**: `make vendor-build` bakes in vendor keys and a sealing secret, with vendor-chosen binary name and port | MVP |
| High availability: 3-node quorum (Raft), so seat counts survive the loss of one node | v1.0 |
| Simple active/passive failover (an alternative to quorum for small sites) | v1.0 |
| Seat reservations & exclusions per user/group/host (customer-side policy file) | v1.0 |
| LDAP / AD / OIDC group lookups for reservation policies | Later |

### Activation & host binding

| Feature | Tier |
|---------|------|
| Host ID fingerprints: SMBIOS/platform UUID, system & disk serials, machine-id, permanent physical MACs; weighted scoring tolerates partial hardware change (see [Phase 1 design](design/phase1-server.md) §3) | MVP |
| Cloud/VM instance IDs (AWS/Azure/GCP metadata), container-aware | v1.0 |
| TPM-backed host identity | Later |
| **Offline activation:** server emits a request file, which goes to the vendor (portal, email, USB); the vendor returns a license file bound to that server | MVP |
| Online activation against an optional vendor-hosted endpoint | Later |
| License revocation / replacement via a signed "supersedes" chain | v1.0 |

### Tamper resistance

| Feature | Tier |
|---------|------|
| Ed25519-signed license files; vendor public key embedded in the app/SDK | MVP |
| Server-signed lease tokens, so clients reject forged "you have a seat" responses | MVP |
| Instance key sealed to host hardware + vendor secret (threshold sealing); lease signing by 24 h in-memory session keys ([instance-key design](design/instance-key.md)) | MVP |
| TPM-resident instance keys | Later |
| Clock-rollback detection (monotonic high-water mark persisted and signed) | MVP |
| Tamper-evident hash-chained audit log | v1.0 |
| Key rotation (multiple trusted vendor keys, with expiry) | v1.0 |

### Observability & admin

| Feature | Tier |
|---------|------|
| `lhctl` CLI: status, list leases, revoke a lease, install license, generate activation request | MVP |
| Structured logs (JSON) | MVP |
| Prometheus metrics (seats in use / total / denied per feature) | MVP |
| Web admin UI (read-only dashboard first, then management) | v1.0 |
| Usage reports (CSV/JSON export, peak-usage history), so customers can right-size | v1.0 |
| Signed usage reports the customer can send back to the vendor for true-up | v1.0 |
| Denial alerts (webhook / email when a feature hits its limit) | Later |

### Client SDKs

| SDK | Tier |
|-----|------|
| Go (reference implementation) | MVP |
| C (stable ABI `libleasehold`, the base for other bindings) | v1.0 |
| Python | v1.0 |
| Java, .NET, Rust, Node | Later (community-driven on top of the C ABI or native protocol) |

Every SDK supports: checkout/checkin, background heartbeat, verification of the vendor → license → server → lease chain,
server discovery (env var, config file, DNS SRV), and failover across a server list.

### Vendor tooling (`lh-vendor`)

| Feature | Tier |
|---------|------|
| Key generation; private key in a file, or via PKCS#11/HSM | MVP (file), v1.0 (HSM) |
| **Per-customer keys and builds (default)**: `lh-vendor customer init` creates license key, renewal key, and sealing secret per customer; build bundle for per-customer app and `leaseholdd` builds; shared-key mode is opt-in ([ADR-0007](adr/0007-per-customer-vendor-keys.md)) | MVP |
| Issue licenses from a YAML/JSON spec; verify / inspect license files | MVP |
| Process signed activation requests into server-bound license files | MVP |
| Library API so vendors can embed issuing in their own portal/CRM | v1.0 |

## Non-goals

- Code obfuscation, anti-debugging, binary packing (pair Leasehold with a dedicated tool if needed).
- Payments, billing, CRM, or a hosted vendor portal. Leasehold produces signed artifacts that those systems can consume.
- Serverless node-locked licenses (app checks a file bound to its own machine). Trivial, and not why anyone adopts a license server ([ADR-0005](adr/0005-server-bound-only.md)).
- Phone-home telemetry. Nothing leaves the customer network unless the customer exports it.
