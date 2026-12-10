#!/usr/bin/env bash
# Runs every benchmark in one go and keeps the results together:
#   1. bench-all.sh: the stand-in model behind the four paths (unguarded, guard
#      with small tables, guard with one large table, sidecar), all sizes and
#      the heavy-masking cases;
#   2. bench-models.sh: the real models (Gemma and SmolLM2 unless MODELS says
#      otherwise) behind the same four paths.
# Both runs go into one folder, results/<time>-suite/, with one report.html.
# Usage: bench-suite.sh [ROUNDS] [REQUESTS] [quick|demo]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ALL=${RESULTS_DIR:-$HERE/../results}
SUITE=$ALL/$(date -u +%Y%m%dT%H%M%SZ)-suite
mkdir -p "$SUITE"
RESULTS_DIR=$SUITE "$HERE/bench-all.sh" "${1:-3}" ${3:+"$3"}
RESULTS_DIR=$SUITE "$HERE/bench-models.sh" "${2:-5}"
python3 "$HERE/report.py" "$SUITE"
python3 "$HERE/report.py" "$ALL"   # the report over all runs, refreshed
