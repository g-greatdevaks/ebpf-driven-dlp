#!/usr/bin/env bash
# Adds a rule to the dlp-rules ConfigMap, measures how long the agent takes to
# load it, then removes the rule again and measures that too.
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-system

loads() { kubectl --context "$CTX" -n "$NS" logs daemonset/dlp-agent | grep -c 'rules: loaded version' || true; }

wait_for_reload() {
  local before=$1 start now
  start=$(date +%s%N)
  until [ "$(loads)" -gt "$before" ]; do sleep 0.5; done
  now=$(date +%s%N)
  echo "  the agent loaded the change after $(( (now - start) / 1000000 )) ms"
  kubectl --context "$CTX" -n "$NS" logs daemonset/dlp-agent | grep 'rules: loaded version' | tail -n 1 | sed 's/^/  /'
}

echo "adding rule TimingProbe"
before=$(loads)
kubectl --context "$CTX" -n "$NS" patch configmap dlp-rules --type merge -p '{"data":{"TimingProbe":"PROBE-[0-9]{6}"}}' >/dev/null
wait_for_reload "$before"

echo "removing rule TimingProbe"
before=$(loads)
kubectl --context "$CTX" -n "$NS" patch configmap dlp-rules --type json -p '[{"op":"remove","path":"/data/TimingProbe"}]' >/dev/null
wait_for_reload "$before"
