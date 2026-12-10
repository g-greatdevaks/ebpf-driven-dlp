#!/usr/bin/env bash
# Runs the real-model benchmark from the sender pod against the bench-llm pod:
# the same four paths as bench-all.sh, but with real models instead of the
# stand-in. Downloads a model into the shared model store if it is missing.
# Usage: bench-models.sh [REQUESTS]
# Environment: MODELS=gemma4:e2b,smollm2:1.7b   MATRIX=full|reduced|off   MATRIX_REQUESTS=3
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
HERE=$(cd "$(dirname "$0")" && pwd)
MODELS=${MODELS:-gemma4:e2b,smollm2:1.7b}
# Every run is kept: raw output, numbers as CSV, and a record of what was running.
RUN=${RESULTS_DIR:-$HERE/../results}/$(date -u +%Y%m%dT%H%M%SZ)-models
mkdir -p "$RUN"
OUT=$RUN
python3 - "$RUN/meta.json" "models" "$*" <<PY
import json, subprocess, sys, time
def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:
        return ""
k = "kubectl --context $CTX "
agent = lambda ds: {"image": sh(k + "-n dlp-system get ds %s -o jsonpath='{.spec.template.spec.containers[0].image}'" % ds),
                    "settings": sh(k + "-n dlp-system get ds %s -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value} {end}'" % ds)}
rules = sh(k + "-n dlp-system get configmap dlp-rules -o jsonpath='{.data}'")
json.dump({"benchmark": sys.argv[2], "arguments": sys.argv[3], "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "kernel": sh("uname -r"), "processors": sh("nproc"), "sample_seconds": "${SAMPLE_SECONDS:-0.5}",
           "agent_small": agent("dlp-agent"), "agent_large": agent("dlp-agent-large"),
           "rules": json.loads(rules) if rules.startswith("{") else rules,
           "pod_images": sh(k + "-n dlp-demo get pod bench-llm -o jsonpath='{.spec.containers[*].image}'")}, open(sys.argv[1], "w"), indent=1)
PY
# The recorder reads memory and processor time once per SAMPLE_SECONDS (0 = off)
# from /proc in the node container. It is not in the path of any request.
if [ "${SAMPLE_SECONDS:-0.5}" != 0 ]; then
  "$HERE/sample-usage.sh" start "$RUN/samples.raw" "${SAMPLE_SECONDS:-0.5}"
  trap '"$HERE/sample-usage.sh" stop' EXIT
fi

for m in ${MODELS//,/ }; do
  if ! kubectl --context "$CTX" -n "$NS" exec bench-llm -c ollama-plain -- ollama list | awk '{print $1}' | grep -qx "$m"; then
    echo "downloading $m into the model store"
    kubectl --context "$CTX" -n "$NS" exec bench-llm -c ollama-plain -- ollama pull "$m" 2>&1 | tr '\r' '\n' | grep -v -E '^\s*$' | tail -n 1
  fi
done

MODEL_IP=$(kubectl --context "$CTX" -n "$NS" get pod bench-llm -o jsonpath='{.status.podIP}')
agent_ip() { kubectl --context "$CTX" -n dlp-system get pod -l "app=$1" --field-selector=status.phase=Running -o jsonpath='{.items[0].status.podIP}' 2>/dev/null || true; }
SMALL=$(agent_ip dlp-agent); LARGE=$(agent_ip dlp-agent-large)
kubectl --context "$CTX" -n "$NS" exec -i sender -- env \
  "GUARD_SMALL=${SMALL:+$SMALL:9100}" "GUARD_LARGE=${LARGE:+$LARGE:9100}" "MODELS=$MODELS" "REQUESTS=${1:-5}" "MATRIX=${MATRIX:-full}" "MATRIX_REQUESTS=${MATRIX_REQUESTS:-3}" \
  python3 -u - "$MODEL_IP" < "$HERE/bench/bench_models.py" | tee "$OUT/run.txt" | grep -v '^RESULT '

python3 - "$OUT" <<'PY'
import json, sys
rows = json.loads([l for l in open(f"{sys.argv[1]}/run.txt") if l.startswith("RESULT ")][-1][7:])
show = lambda v, f="%.0f": "not measured" if v is None else f % v
print("\n=== summary: one request with a prompt of about 1 KiB that holds three sensitive items")
print("    (masking changes the prompt, so the model may write a different number of tokens; compare ms per token, not seconds)")
print(f"{'model':<14} | {'path':<20} | {'median request, s':>17} | {'tokens':>6} | {'ms per token':>12} | {'eBPF program, us':>16} | {'sidecar process, us':>19}")
for r in rows:
    if "error" in r:
        print(f"{r['model']:<14} | {r['path']:<20} | failed: {r['error'][:80]}")
    else:
        print(f"{r['model']:<14} | {r['path']:<20} | {r['median_s']:>17.2f} | {r['tokens']:>6.0f} | {r['median_s'] * 1000 / max(r['tokens'], 1):>12.0f} | {show(r['guard_us']):>16} | {show(r['sidecar_us']):>19}")
models = []
for r in rows:
    if r["model"] not in models:
        models.append(r["model"])
by = {(r["model"], r["path"]): {c["case"]: c for c in r.get("matrix", [])} for r in rows}
paths = ["direct", "guard, small tables", "guard, large table", "sidecar"]
for m in models:
    cases = list(by.get((m, "direct"), {}))
    if not cases:
        continue
    print(f"\n=== {m}: cost of the inspection per request, microseconds (inside the eBPF program for the guards, sidecar process for the sidecar)")
    print(f"{'case':<48} | {paths[1]:>19} | {paths[2]:>18} | {paths[3]:>8}")
    for c in cases:
        cell = lambda p, k: show(by.get((m, p), {}).get(c, {}).get(k))
        print(f"{c:<48} | {cell(paths[1], 'guard_us'):>19} | {cell(paths[2], 'guard_us'):>18} | {cell(paths[3], 'sidecar_us'):>8}")
    print(f"\n=== {m}: request time at the median, seconds, after the model has read the prompt once")
    print(f"{'case':<48} | {paths[0]:>8} | {paths[1]:>19} | {paths[2]:>18} | {paths[3]:>8}")
    for c in cases:
        cell = lambda p: show(by.get((m, p), {}).get(c, {}).get("median_s"), "%.2f")
        print(f"{c:<48} | {cell(paths[0]):>8} | {cell(paths[1]):>19} | {cell(paths[2]):>18} | {cell(paths[3]):>8}")
print("\n=== what happened to sensitive data")
for r in rows:
    if "error" not in r:
        print(f"{r['model']:<14} | {r['path']:<20} | prompt: {r['prompt_check']} | reply: {r['reply_check']} | streamed reply: {r['stream_check']}")
PY
"$HERE/sample-usage.sh" stop 2>/dev/null || true
sleep 1
python3 "$HERE/bench/store_results.py" "$RUN" models
echo "everything from this run is in $RUN"
