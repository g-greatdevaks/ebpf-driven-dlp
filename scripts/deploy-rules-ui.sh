#!/usr/bin/env bash
# Deploys Headlamp, the web UI in which the rules are shown and edited, with
# the account rules-editor: read access to the cluster, and write access to
# one object, the ConfigMap dlp-system/dlp-rules. Safe to run again.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl
require_cluster
require_namespace dlp-system "make deploy"

step "Headlamp"
preload ghcr.io/headlamp-k8s/headlamp:v0.46.0
k apply -f "$ROOT/deploy/headlamp.yaml"
k -n headlamp rollout status deployment/headlamp --timeout=180s

cat <<'EOF'

To open the rules:
  1. make rules-ui-token     prints a login token for the account rules-editor, valid for 8 hours
  2. make rules-ui-forward   forwards http://localhost:4466 to Headlamp until it is stopped with Ctrl-C
  3. In the browser: log in with the token, then open and edit the ConfigMap
     dlp-rules in the namespace dlp-system.
EOF
