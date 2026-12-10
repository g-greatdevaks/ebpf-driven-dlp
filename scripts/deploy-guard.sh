#!/usr/bin/env bash
# Deploys the guard on the worker node: the rules (ConfigMap dlp-rules) and
# the two agents of deploy/agent-daemonset.yaml (dlp-agent guards port 8080
# with small tables, dlp-agent-large guards port 8081 with one large table).
# It waits until both agents report ready, which they do only once the rules
# are loaded and the guard is attached. Safe to run again.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl
check_kernel
require_cluster

"$ROOT/scripts/mount-bpffs.sh"

step "rules and agents"
k apply -f "$ROOT/deploy/dlp-rules.yaml"
k apply -f "$ROOT/deploy/agent-daemonset.yaml"
k -n dlp-system rollout status daemonset/dlp-agent --timeout=180s
k -n dlp-system rollout status daemonset/dlp-agent-large --timeout=180s

step "what the agents report"
for ds in dlp-agent dlp-agent-large; do
  k -n dlp-system logs "daemonset/$ds" | grep -E "attached:|WARNING" || true
done
