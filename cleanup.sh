#!/usr/bin/env bash

# ==============================================================================
# Teardown script for the ONE Summit Japan lab (December 2026).
#
# Removes the guard from the kernel, then deletes the kind cluster. The guard
# is removed first because the agents keep it attached under a name when they
# stop; the node shares the kernel of the host, so the removal is done
# explicitly and its result is printed instead of being left to the deletion
# of the node. Docker images stay on the host. Safe to run again.
# ==============================================================================

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/scripts/lib.sh"
need docker kind

if cluster_exists; then
  if command -v kubectl >/dev/null 2>&1 && docker exec "$NODE" true >/dev/null 2>&1; then
    "$HERE/scripts/reset-guard.sh" || echo "warning: the guard could not be removed cleanly; continuing with the deletion of the cluster" >&2
  fi
  step "deleting kind cluster '$CLUSTER'"
  kind delete cluster --name "$CLUSTER"
else
  echo "kind cluster '$CLUSTER' does not exist; nothing to delete"
fi
echo "teardown complete"
