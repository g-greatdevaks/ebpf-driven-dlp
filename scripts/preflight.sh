#!/usr/bin/env bash
# Checks the host before anything is built or deployed: operating system,
# architecture, kernel version and the tools the lab calls. Changes nothing.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

step "host"
check_kernel
check_arch

step "tools"
need docker kind kubectl python3
docker info >/dev/null 2>&1 || fail "the Docker daemon is not reachable for this user"
echo "docker  $(docker version --format '{{.Server.Version}}')"
echo "kind    $(kind version)"
echo "kubectl $(kubectl version --client 2>/dev/null | head -n 1)"
echo "python3 $(python3 --version 2>&1)"

step "optional tools"
optional() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "$1: found"
  else
    echo "$1: not found; needed for '$2' only"
  fi
}
optional gcloud "make cloud-gateway"
optional pre-commit "make run-pre-commit"

echo "preflight passed"
