# ADR-0006: connect-go protocol, TLS 1.3 only, pinned to the server instance

- **Status:** Accepted
- **Date:** 2026-12-29
- **Detail:** [Phase 1 design](../design/phase1-server.md) §5.1, §7, decisions D1–D2

## Decision

### Protocol (D1)
- The client↔server API is defined once in protobuf (`proto/leasehold/<version>/`) and
  served with **connect-go**. The same endpoint speaks gRPC, gRPC-Web, and the Connect
  protocol (HTTP POST with JSON or protobuf bodies) over HTTP/1.1 or HTTP/2.
- Client libraries for other languages are part of this project and built as needed from
  the same `.proto`. Bindings that can't use gRPC (C/libcurl) use HTTP+JSON.

### Transport security (D2)
- **TLS 1.3 only**, on server and in every SDK. Older versions fail the handshake: no
  fallback, and no configuration to re-enable them.
- **Key exchange:** prefer the hybrid post-quantum `X25519MLKEM768` group, fall back to
  `X25519`. No 0-RTT.
- **Trust:** no certificate authorities. The server's TLS key (ECDSA P-256) is certified
  through a short-lived session certificate signed by its instance key, which the vendor
  certifies in the license ([ADR-0008](0008-vendor-built-daemons.md)). Clients pin the TLS
  peer key to that chain and disconnect before sending any client data if it doesn't
  verify.
- The web UI and metrics listeners (later phases) may use customer-supplied certificates;
  they're still TLS 1.3 only. The admin API is a local unix socket, not exposed on the
  network.

## Rationale

- One schema for every language; gRPC where it's convenient, plain HTTP+JSON where it isn't.
- TLS 1.3 removes legacy negotiation, weak cipher suites, and renegotiation, and always
  provides forward secrecy. Every client stack we would target supports it.
- Pinning to the vendor-certified instance key proves the client is talking to *the*
  licensed server, needs zero configuration on air-gapped sites, and has no certificate
  expiry that could cause licensing outages.
- P-256 for the TLS key rather than Ed25519, because some client TLS stacks (Windows
  SChannel/.NET, some Java and embedded stacks) don't accept Ed25519 certificates.
- Hybrid post-quantum key exchange protects recorded license traffic against future
  decryption at negligible cost.

## Consequences

- Customers with TLS-inspecting middleboxes between clients and `leaseholdd` must exempt
  it. This is documented in the admin guide.
- Very old client platforms without TLS 1.3 (for example RHEL 7's OpenSSL 1.0.2) can't be
  supported by any SDK.
- **Crypto agility for license signatures:** licenses are signed with Ed25519 (ADR-0003).
  Long-lived licenses would be exposed to a future quantum attack on signatures. The
  `alg` field in the license format allows adding a post-quantum signature scheme
  (ML-DSA, FIPS 204) later without changing the format. Tracked as a post-1.0 item.
