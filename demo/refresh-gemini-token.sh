#!/usr/bin/env bash
# Refreshes the short-lived Google Cloud access token stored in the
# dlp-demo/gemini-token Secret and recreates the cloud-gateway pod so the
# new token takes effect immediately without waiting for kubelet secret sync.
# Never prints the token value.
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

echo "1/3 Obtaining fresh Google Cloud access token via gcloud..."
TOKEN=$(gcloud auth print-access-token)
if [ -z "$TOKEN" ]; then
  echo "error: gcloud auth print-access-token returned an empty token; run 'gcloud auth login' first." >&2
  exit 1
fi

echo "2/3 Updating Secret ${NS}/gemini-token..."
kubectl --context "$CTX" -n "$NS" create secret generic gemini-token \
  --from-literal=token="$TOKEN" \
  --dry-run=client -o yaml | kubectl --context "$CTX" apply -f -
unset TOKEN

echo "3/3 Recreating pod ${NS}/cloud-gateway so the new Secret mount is active..."
kubectl --context "$CTX" -n "$NS" delete pod cloud-gateway --ignore-not-found --wait=true
kubectl --context "$CTX" apply -f "$SCRIPT_DIR/05-cloud-gateway.yaml"
kubectl --context "$CTX" -n "$NS" wait --for=condition=Ready pod/cloud-gateway --timeout=120s
echo "Done: gemini-token refreshed and cloud-gateway is Ready."
