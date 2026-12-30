# SPDX-License-Identifier: Apache-2.0
#
# Development/CI image. Every build, test, lint, and release step runs in this
# container, so the host only needs Docker and make. Tools are compiled with the
# same Go toolchain as the project, which avoids "linter built with older Go" errors.

ARG GO_VERSION=1.27.5
FROM golang:${GO_VERSION}-bookworm

ARG GOLANGCI_LINT_VERSION=v2.16.0
ARG GORELEASER_VERSION=v2.20.5
ARG GO_LICENSES_VERSION=v2.0.1
ARG BUF_VERSION=v1.76.0
ARG PROTOC_GEN_GO_VERSION=v1.36.12
ARG CONNECT_VERSION=v2.2.0

ENV GOBIN=/usr/local/bin \
    CGO_ENABLED=0

RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
 && go install github.com/goreleaser/goreleaser/v2@${GORELEASER_VERSION} \
 && go install github.com/google/go-licenses/v2@${GO_LICENSES_VERSION} \
 && go install github.com/bufbuild/buf/cmd/buf@${BUF_VERSION} \
 && go install google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION} \
 && go install connectrpc.com/connect/v2/cmd/protoc-gen-connect-go@${CONNECT_VERSION} \
 && rm -rf /root/.cache /go/pkg/mod

# The Makefile runs this image as the invoking host user (uid/gid), with caches
# under the repo's .cache/ directory, so nothing is written as root.
ENV HOME=/tmp \
    GOFLAGS=-buildvcs=false
WORKDIR /src
