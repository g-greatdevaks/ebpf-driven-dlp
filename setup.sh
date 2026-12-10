#!/usr/bin/env bash

# ==============================================================================
# Setup script for the ONE Summit Japan lab (December 2026)
# "Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs".
#
# Creates the kind cluster, builds the node agent, loads its image into the
# worker node, deploys the guard, the demo pods and Headlamp. Every step checks
# what is already there, so the script can be run again at any time.
#
# Not included, because they download several gigabytes or need a Google Cloud
# project: the real models ('make models') and the cloud gateway
# ('make cloud-gateway').
# ==============================================================================

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)

"$HERE/scripts/preflight.sh"
"$HERE/scripts/create-cluster.sh"
"$HERE/scripts/build-agent.sh"
"$HERE/scripts/build-images.sh"
"$HERE/scripts/deploy-guard.sh"
"$HERE/scripts/deploy-demo.sh"
"$HERE/scripts/deploy-rules-ui.sh"

cat <<'EOF'

Setup complete. Next steps:
  make demo           send prompts with sensitive data through the guard
  make bench-demo     compare the guard with the agentgateway sidecar (about a minute)
  make models         add the real models (large download), then: make ask-model
  workshop.md         the same steps as a Runme notebook
EOF
