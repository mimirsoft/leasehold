# Host fingerprint fixtures

Each `.txt` file is a snapshot of the files `pkg/hostid` reads on one kind of machine:
parts of `/sys`, `/proc`, `/etc`, `/dev`, and `/run/udev`. The format is described in
[`internal/hostidfixture`](../../internal/hostidfixture/fixture.go). Tests run every
fixture twice, as an unprivileged process and as root, and check the exact components
collected (`pkg/hostid/hostid_test.go`).

The fixtures here are synthetic but follow real sysfs layouts. Real captures are very
welcome, especially for hardware we don't cover yet: other RAID controllers,
NVMe-over-fabrics, unusual cloud instances, ARM servers.

## Contributing a capture from your machine

```sh
make tools                                    # builds bin/hostidcapture in the dev container
sudo ./bin/hostidcapture > testdata/hostid/<vendor-model-storage>.txt
```

Run it as root so root-only files (SMBIOS UUID, serials) are included; the tool works
without root but records those files without content.

What it does:
- Runs the real collector through a recording filesystem, so the fixture contains
  exactly the files the collector touches, plus the symbolic links on the way.
- Keeps only the relevant lines of `mountinfo` (the `/` mount), `cpuinfo` (the flags
  line), and udev data (`ID_SERIAL_SHORT`, `ID_FS_UUID`).
- **Replaces every identifier the collector accepted** (serials, UUIDs, MACs,
  machine-id) with a fake value of the same shape, derived from a random key per run.
  MACs keep their vendor prefix. Placeholder values the collector rejects ("To be filled
  by O.E.M.") are kept, because those are what the tests need.

Before committing, **review the file** and replace the description at the top with
what the machine is (vendor, model, storage layout, virtualization). Then add a case
to `TestCollectFixtures` with the components you expect.
