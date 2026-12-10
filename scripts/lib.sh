# shellcheck shell=bash
# Settings and checks shared by the scripts in this folder.
# This file is sourced, not executed, so it has no interpreter line.

CLUSTER=edge-dlp
CTX=kind-$CLUSTER
NODE=$CLUSTER-worker
BUILDER_IMAGE=edge-dlp-builder:dev
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export CLUSTER CTX NODE BUILDER_IMAGE ROOT

# kubectl against the lab cluster, whatever the current context is.
k() { kubectl --context "$CTX" "$@"; }

step() { echo "== $*"; }

fail() {
  echo "error: $*" >&2
  exit 1
}

# need TOOL...: stops if a tool is missing.
need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not installed or not on PATH"
  done
}

# The guard's programs were accepted by the verifier on kernels 7.1.6 and
# 7.3.0 and rejected on 6.1.0, 6.12.118 and 7.0.0 (docs/kernel-tls-experiment.md).
# kind nodes and dev containers share the kernel of the host, so this check
# is the same wherever the script runs.
check_kernel() {
  local release major minor
  [ "$(uname -s)" = Linux ] || fail "this lab needs Linux; found $(uname -s)"
  release=$(uname -r)
  major=${release%%.*}
  minor=${release#*.}
  minor=${minor%%[!0-9]*}
  [[ $major =~ ^[0-9]+$ && $minor =~ ^[0-9]+$ ]] || fail "cannot read a version from kernel release '$release'"
  if ((major < 7 || (major == 7 && minor < 1))); then
    fail "kernel $release is older than 7.1. The verifier rejected the guard's programs on every older kernel that was tested (6.1.0, 6.12.118, 7.0.0). See docs/kernel-tls-experiment.md, section 'Kernel matrix'."
  fi
  echo "kernel $release: 7.1 or newer"
}

# build/Dockerfile.builder installs linux-headers-amd64, and no other
# architecture was tested.
check_arch() {
  [ "$(uname -m)" = x86_64 ] || fail "architecture $(uname -m) was not tested and the builder image is written for x86-64"
  echo "architecture x86_64"
}

cluster_exists() { kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; }

require_cluster() {
  cluster_exists || fail "kind cluster '$CLUSTER' does not exist; run 'make cluster' first"
}

require_namespace() {
  k get namespace "$1" >/dev/null 2>&1 || fail "namespace '$1' does not exist; run '$2' first"
}

# preload IMAGE: copies an image from the host into the worker node, pulling
# it to the host first if it is not there yet.
preload() {
  docker image inspect "$1" >/dev/null 2>&1 || docker pull "$1"
  kind load docker-image "$1" --name "$CLUSTER" --nodes "$NODE"
}

# The stand-in model, the benchmark clients, the sidecar configuration and the
# cloud gateway reach their pods through this ConfigMap.
apply_bench_code() {
  k -n dlp-demo create configmap bench-code --from-file="$ROOT/demo/bench/" --dry-run=client -o yaml | k apply -f -
}
