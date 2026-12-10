#!/usr/bin/env bash
# Runs the comparison benchmark from the sender pod against the bench-model pod.
# Usage: bench-compare.sh [ROUNDS] [quick|demo]
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
HERE=$(cd "$(dirname "$0")" && pwd)
MODEL_IP=$(kubectl --context "$CTX" -n "$NS" get pod bench-model -o jsonpath='{.status.podIP}')
# The agents serve their counters on port 9100; the benchmark reads from them
# how long the kernel spent inside the guard for every case.
agent_ip() { kubectl --context "$CTX" -n dlp-system get pod -l "app=$1" --field-selector=status.phase=Running -o jsonpath='{.items[0].status.podIP}' 2>/dev/null || true; }
SMALL=$(agent_ip dlp-agent); LARGE=$(agent_ip dlp-agent-large)
kubectl --context "$CTX" -n "$NS" exec -i sender -- env \
  "GUARD_SMALL=${SMALL:+$SMALL:9100}" "GUARD_LARGE=${LARGE:+$LARGE:9100}" \
  python3 -u - "$MODEL_IP" "$@" < "$HERE/bench/bench_compare.py"
