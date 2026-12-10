#!/usr/bin/env bash
# Deploys the pods of the core demo and of the stand-in benchmark:
#   demo/01-baseline.yaml  sender and receiver (an echo server on port 8080)
#   demo/03-bench.yaml     bench-model: stand-in model, agentgateway sidecar,
#                          processor-time reporter
# Safe to run again. A pod reads the ConfigMap bench-code when it starts;
# after changing a file in demo/bench/, delete the pod and run this again.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl
require_cluster

step "sender and receiver"
k apply -f "$ROOT/demo/01-baseline.yaml"
k -n dlp-demo wait --for=condition=Ready pod/receiver pod/sender --timeout=120s

step "stand-in model with the agentgateway sidecar"
preload cr.agentgateway.dev/agentgateway:v1.8.1
apply_bench_code
k apply -f "$ROOT/demo/03-bench.yaml"
k -n dlp-demo wait --for=condition=Ready pod/bench-model --timeout=180s
