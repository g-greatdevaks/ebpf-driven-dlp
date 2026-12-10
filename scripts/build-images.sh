#!/usr/bin/env bash
# Packs agent/bin/dlp-agent into the runtime image (build/Dockerfile.agent)
# and copies the image into the worker node. The image is tagged with every
# edge-dlp-agent tag that the manifests in deploy/ and demo/ name, so that
# each manifest finds its image on the node.
#
# A tag that already exists on this host is kept as it is and only copied to
# the node, so that running the script again does not replace an image that
# pods are using. REBUILD=1 replaces every tag with the current build; the
# agents use the new image after their next restart.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind
require_cluster

tags=$(grep -rhoE 'edge-dlp-agent:[0-9A-Za-z._-]+' "$ROOT/deploy" "$ROOT/demo" --include='*.yaml' | sort -u)
[ -n "$tags" ] || fail "no edge-dlp-agent image tag found in deploy/ or demo/"

for tag in $tags; do
  step "$tag"
  if [ "${REBUILD:-0}" != 1 ] && docker image inspect "$tag" >/dev/null 2>&1; then
    echo "image $tag already exists on this host; keeping it (REBUILD=1 replaces it with the current build)"
  else
    [ -x "$ROOT/agent/bin/dlp-agent" ] || fail "agent/bin/dlp-agent does not exist; run 'make build' first"
    docker build -t "$tag" -f "$ROOT/build/Dockerfile.agent" "$ROOT"
  fi
  kind load docker-image "$tag" --name "$CLUSTER" --nodes "$NODE"
done
