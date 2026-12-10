#!/usr/bin/env bash
# Builds the node agent inside the builder image, so that the host needs no Go
# toolchain, clang or kernel headers:
#   1. the builder image from build/Dockerfile.builder;
#   2. in it: bpf2go compiles agent/dlp.c three times (small tables, large
#      table, kernel TLS), then go vet, the unit tests and a static binary at
#      agent/bin/dlp-agent.
# The unit tests exercise the rule compiler and its Go twin of the kernel
# logic; they load nothing into a kernel. Running the script again rebuilds.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker

step "builder image $BUILDER_IMAGE"
docker build -t "$BUILDER_IMAGE" -f "$ROOT/build/Dockerfile.builder" "$ROOT/build/"

step "agent binary"
docker run --rm --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOMODCACHE=/tmp/go-mod \
  -v "$ROOT/agent":/src -w /src "$BUILDER_IMAGE" bash -c '
set -e
go generate
go mod tidy
go vet .
go test -count=1 -skip TestGrowth .
CGO_ENABLED=0 go build -o bin/dlp-agent .
ls -l bin/dlp-agent'
