#!/usr/bin/env bash
# Deploys the node-local gateway to a cloud model (demo/05-cloud-gateway.yaml).
# Pods send plain HTTP to its port 8080, which the guard watches; the gateway
# forwards over HTTPS to aiplatform.googleapis.com and adds an access token.
#
# The token is a short-lived access token of the account that is signed in to
# gcloud. It is stored in the Secret dlp-demo/gemini-token and is never
# printed. Running this again stores a fresh token and recreates the pod, so
# that the pod starts with the new token. 'make cloud-clean' deletes both.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need gcloud kubectl
require_cluster
require_namespace dlp-demo "make demo-pods"

step "access token into Secret dlp-demo/gemini-token"
token=$(gcloud auth print-access-token)
[ -n "$token" ] || fail "gcloud returned no access token; run 'gcloud auth login' first"
k -n dlp-demo create secret generic gemini-token --from-literal=token="$token" --dry-run=client -o yaml | k apply -f -
unset token

step "gateway pod"
apply_bench_code
k -n dlp-demo delete pod cloud-gateway --ignore-not-found
k apply -f "$ROOT/demo/05-cloud-gateway.yaml"
k -n dlp-demo wait --for=condition=Ready pod/cloud-gateway --timeout=120s
