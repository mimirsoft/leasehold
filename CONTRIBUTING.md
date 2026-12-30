# Contributing to Leasehold

Thanks for your interest! Leasehold is a community project licensed under
[Apache-2.0](LICENSE).

## Development environment

You need **Docker** and **GNU make**. You don't need a local Go toolchain: every target
runs inside a pinned container image (`build/dev.Dockerfile`).

```sh
make help       # list targets
make test       # unit tests
make lint       # golangci-lint
make ci         # everything CI runs on Linux
make shell      # shell inside the dev container
```

Caches live in `.cache/` in the repo. `make clean` removes them.

## Sign your commits (DCO)

We use the [Developer Certificate of Origin](https://developercert.org/) instead of a CLA.
Add a sign-off to every commit:

```sh
git commit -s -m "pkg/license: verify not_before"
```

This certifies that you wrote the change, or otherwise have the right to submit it under
the project license. CI rejects pull requests that contain unsigned commits.

## Pull requests only

Nobody pushes to `main`, maintainers included: every change goes through a pull
request. The repository ships a pre-push hook that refuses pushes to `main`, so a
mistake is caught before it reaches GitHub. Enable it once per clone:

```sh
git config core.hooksPath .githooks
```

## Conventions

- Every source file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Commit subjects are prefixed with the area: `pkg/hostid: ...`, `docs: ...`, `ci: ...`.
- Dependencies must use Apache-2.0-compatible licenses. `make licenses` enforces this.
- Significant design changes need an ADR in `docs/adr/`. Copy the format of an existing one
  and open a PR with status `Proposed`.
- Changes to the license file format or wire protocol must update the spec in `docs/spec/`
  in the same PR.

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
