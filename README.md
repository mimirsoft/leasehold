# Leasehold

**Open-source, on-premises license manager for commercial software.**

Leasehold lets software vendors enforce floating (concurrent) licenses, served by one license server per customer site, for
products that run inside customer networks, including air-gapped ones. Vendors don't have
to build their own license system or pay per-seat royalties to a proprietary license
manager vendor.

> Status: **planning / pre-alpha**. Nothing here is usable yet.

- **Vendors** sign license files offline with `lh-vendor` and embed a small SDK in their app.
- **Customers** run one static binary (`leaseholdd`) that hands out seats as heartbeat-renewed leases.
- **No phone-home.** Activation works over a file you can carry on a USB stick.

## Docs
- [Feature set](docs/FEATURES.md)
- [Project plan & roadmap](docs/PLAN.md)
- [Architecture decisions](docs/adr/) (Linux-only: [ADR-0004](docs/adr/0004-linux-only.md))
- [License file format](docs/spec/license-format.md)
- [Threat model](docs/threat-model.md)
- [Phase 1 design: single server, floating seats](docs/design/phase1-server.md)

## Development
Requires Docker and make. No local Go toolchain needed.
```sh
make help    # list targets
make ci      # lint, vet, test, race, license scan, cross-compile
```
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License
[Apache License 2.0](LICENSE). See [ADR-0001](docs/adr/0001-project-license.md) for why.
