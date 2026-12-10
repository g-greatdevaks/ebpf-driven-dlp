#!/usr/bin/env bash
# Creates the kind cluster described in cluster/kind-config.yaml: one
# control-plane node and one worker node labelled tier=edge. Does nothing if
# the cluster already exists.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl

if cluster_exists; then
  echo "kind cluster '$CLUSTER' already exists; not creating it again"
else
  step "creating kind cluster '$CLUSTER'"
  kind create cluster --config="$ROOT/cluster/kind-config.yaml" --wait 120s
fi
k version
k get nodes --show-labels
