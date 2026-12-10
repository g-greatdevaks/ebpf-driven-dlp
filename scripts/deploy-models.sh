#!/usr/bin/env bash
# Deploys the real models:
#   demo/02-model.yaml         pod "model": Ollama on port 8080 with gemma4:e2b,
#                              used by demo/ask-model.sh
#   demo/04-bench-models.yaml  pod "bench-llm": three Ollama servers (ports
#                              9000, 8080, 8081) and the agentgateway sidecar,
#                              used by demo/bench-models.sh
# Both pods share one model store (a 10 GiB volume claim). The Ollama image
# and the model are several gigabytes; the first run takes a while. Safe to
# run again: a model that is already in the store is not downloaded twice.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker kind kubectl
require_cluster
require_namespace dlp-demo "make demo-pods"

MODEL=gemma4:e2b

step "model server"
preload ollama/ollama:0.40.21
k apply -f "$ROOT/demo/02-model.yaml"
k -n dlp-demo wait --for=condition=Ready pod/model --timeout=300s

# The pod is Ready before the server inside it answers.
for _ in $(seq 150); do
  k -n dlp-demo exec model -- ollama list >/dev/null 2>&1 && break
  sleep 2
done
k -n dlp-demo exec model -- ollama list >/dev/null 2>&1 || fail "the Ollama server in pod 'model' does not answer"

step "model $MODEL"
if ! k -n dlp-demo exec model -- ollama list | awk '{print $1}' | grep -qx "$MODEL"; then
  k -n dlp-demo exec model -- ollama pull "$MODEL"
fi
k -n dlp-demo exec model -- ollama list

step "benchmark pod for real models"
preload cr.agentgateway.dev/agentgateway:v1.8.1
apply_bench_code
k apply -f "$ROOT/demo/04-bench-models.yaml"
k -n dlp-demo wait --for=condition=Ready pod/bench-llm --timeout=300s
