# SPDX-License-Identifier: Apache-2.0
#
# All targets run inside the dev container (build/dev.Dockerfile).
# Host requirements: Docker and GNU make. No local Go toolchain is used.

GO_VERSION      ?= 1.27.5
DEV_IMAGE       ?= leasehold-dev:go$(GO_VERSION)
VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CROSS_PLATFORMS ?= linux/amd64 linux/arm64
CMDS            := leaseholdd lhctl lh-vendor
LDFLAGS         := -s -w -X github.com/mimirsoft/leasehold/internal/version.Version=$(VERSION)

FUZZTIME        ?= 30s

DOCKER ?= docker
TTY    := $(shell [ -t 0 ] && echo -t)
RUN     = $(DOCKER) run --rm -i $(TTY) \
            -u $(shell id -u):$(shell id -g) \
            -v $(CURDIR):/src -w /src \
            -e GOCACHE=/src/.cache/go-build \
            -e GOMODCACHE=/src/.cache/mod \
            -e GOPATH=/src/.cache/gopath \
            -e GOLANGCI_LINT_CACHE=/src/.cache/golangci \
            -e BUF_CACHE_DIR=/src/.cache/buf \
            -e GOTOOLCHAIN=local \
            $(DOCKER_ENV) $(DEV_IMAGE)

.DEFAULT_GOAL := help
.PHONY: help image build tools test race lint fmt vet tidy licenses cross generate check-generate vectors fuzz snapshot release ci shell clean

help: ## Show targets
	@awk 'BEGIN{FS=":.*## "} /^[a-zA-Z_-]+:.*## /{printf "  \033[36m%-10s\033[0m %s\n",$$1,$$2}' $(MAKEFILE_LIST)

image: ## Build the dev container image
	$(DOCKER) build --build-arg GO_VERSION=$(GO_VERSION) -t $(DEV_IMAGE) -f build/dev.Dockerfile build

build: image ## Build binaries for the host platform into bin/
	$(RUN) sh -c 'for c in $(CMDS); do go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$$c ./cmd/$$c || exit 1; done'

tools: image ## Build developer tools into bin/ (hostidcapture: see testdata/hostid/README.md)
	$(RUN) go build -trimpath -o bin/hostidcapture ./internal/tools/hostidcapture

test: image ## Run unit tests
	$(RUN) go test ./...

race: image ## Run tests with the race detector (needs cgo)
	$(RUN) env CGO_ENABLED=1 go test -race ./...

lint: image ## Run golangci-lint (includes gofmt/goimports checks)
	$(RUN) golangci-lint run ./...

fmt: image ## Format code in place
	$(RUN) golangci-lint fmt ./...

vet: image ## Run go vet
	$(RUN) go vet ./...

tidy: image ## go mod tidy
	$(RUN) go mod tidy

licenses: image ## Fail if any dependency has a forbidden/restricted (e.g. GPL) license
	$(RUN) go-licenses check ./... --disallowed_types=forbidden,restricted

cross: image ## Build all binaries for linux/amd64 and linux/arm64 into dist/cross/
	$(RUN) sh -c 'set -e; for p in $(CROSS_PLATFORMS); do os=$${p%/*}; arch=$${p#*/}; \
	  for c in $(CMDS); do GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
	    -o dist/cross/$$os-$$arch/$$c ./cmd/$$c; done; echo "ok $$p"; done'

generate: image ## Lint the protobuf definitions and regenerate gen/ (buf + connect-go)
	$(RUN) sh -c 'buf lint && buf format --diff --exit-code && buf generate'

check-generate: generate ## Fail if generated code in gen/ is out of date
	@git diff --exit-code -- gen/ || { echo "gen/ is out of date: run make generate and commit"; exit 1; }
	@test -z "$$(git status --porcelain -- gen/)" || { echo "untracked files in gen/: run make generate and commit"; exit 1; }

vectors: image ## Regenerate testdata/license and testdata/instancekey vectors (after an intentional format change)
	$(RUN) go test ./pkg/license -run '^TestVectors$$' -update
	$(RUN) go test ./pkg/instancekey -run '^TestSealedVector$$' -update

fuzz: image ## Run each fuzz target for FUZZTIME (default 30s)
	$(RUN) sh -c 'set -e; for t in "pkg/jcs FuzzTransform" "pkg/license FuzzParseAndVerify" "pkg/hostid FuzzParseMountinfo" "pkg/instancekey FuzzOpenSealedFile"; do set -- $$t; go test ./$$1 -run "^$$" -fuzz "^$$2$$" -fuzztime $(FUZZTIME); done'

snapshot: image ## Local goreleaser build (no publish)
	$(RUN) goreleaser release --snapshot --clean

release: DOCKER_ENV = -e GITHUB_TOKEN
release: image ## Publish a release with goreleaser (CI only; needs a tag and GITHUB_TOKEN)
	$(RUN) goreleaser release --clean

ci: lint vet test race licenses cross check-generate ## Everything CI runs on Linux

shell: image ## Interactive shell in the dev container
	$(RUN) bash

clean: ## Remove build outputs and caches
	rm -rf bin dist .cache
