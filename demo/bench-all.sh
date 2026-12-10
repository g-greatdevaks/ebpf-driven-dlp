#!/usr/bin/env bash
# Runs the comparison benchmark once, with both table layouts of the kernel
# guard and the sidecar taking turns, and prints them side by side: latency
# added per case, processor time added per case (measured for every case and
# path, see bench/bench_compare.py), the masking check, and memory.
# The run is stored under results/ (or $RESULTS_DIR): run.txt, meta.json,
# cases.csv, windows.csv, samples.csv, pods.csv. Set SAMPLE_SECONDS=0 to switch the usage recorder off.
# Usage: bench-all.sh [ROUNDS] [quick|demo]
set -euo pipefail
CTX=kind-edge-dlp
export NODE=${NODE:-edge-dlp-worker}
HERE=$(cd "$(dirname "$0")" && pwd)
# Every run is kept: raw output, numbers as CSV, and a record of what was running.
RUN=${RESULTS_DIR:-$HERE/../results}/$(date -u +%Y%m%dT%H%M%SZ)-compare
mkdir -p "$RUN"
OUT=$RUN
python3 - "$RUN/meta.json" "compare" "$*" <<PY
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
           "pod_images": sh(k + "-n dlp-demo get pod bench-model -o jsonpath='{.spec.containers[*].image}'")}, open(sys.argv[1], "w"), indent=1)
PY
# The recorder reads memory and processor time once per SAMPLE_SECONDS (0 = off)
# from /proc in the node container. It is not in the path of any request.
if [ "${SAMPLE_SECONDS:-0.5}" != 0 ]; then
  "$HERE/sample-usage.sh" start "$RUN/samples.raw" "${SAMPLE_SECONDS:-0.5}"
  trap '"$HERE/sample-usage.sh" stop' EXIT
fi

# Memory is read after the run: resident and peak resident size of each process,
# and the kernel memory of each guard's maps.
memory() {
  for try in $(seq 30); do  # the sidecar may still be starting
    docker exec "$NODE" pidof agentgateway >/dev/null 2>&1 && break
    sleep 1
  done
  echo "sidecar_kb $(docker exec "$NODE" sh -c 'grep -E "VmHWM|VmRSS" /proc/$(pidof agentgateway | cut -d" " -f1)/status 2>/dev/null' | awk '{printf "%s ", $2}')"
  for layout in small large; do
    echo "agent_kb_$layout $(docker exec "$NODE" sh -c 'for p in $(pidof dlp-agent); do if tr "\0" " " < /proc/$p/cmdline | grep -q -- "-tables='"$layout"'"; then grep -E "VmHWM|VmRSS" /proc/$p/status; fi; done' | awk '{printf "%s ", $2}')"
  done
  echo "maps $(docker run --rm --privileged edge-dlp-builder:dev bpftool -j map show | python3 -c '
import json, sys
maps = json.load(sys.stdin)
rules = sorted(m["bytes_memlock"] for m in maps if m.get("name") == "rules")
shared = max([m["bytes_memlock"] for m in maps if m.get("name") == "sock_hash"] or [0])
print(rules[0] + shared if rules else 0, rules[-1] + shared if rules else 0)')"
}

"$HERE/bench-compare.sh" "$@" | tee "$OUT/run.txt" | grep -v '^RESULT '
memory > "$OUT/memory"

python3 - "$OUT" <<'PY'
import json, sys
out = sys.argv[1]
cases = json.loads([l for l in open(f"{out}/run.txt") if l.startswith("RESULT ")][-1][7:])
mem = dict((l.rstrip("\n").split(" ", 1) + [""])[:2] for l in open(f"{out}/memory"))
names = ["guard, small tables", "guard, large table", "sidecar"]
groups = (("few sensitive items", lambda c: not c["prompt_percent"] and not c["reply_percent"]),
          ("heavy masking", lambda c: c["prompt_percent"] or c["reply_percent"]))

def added(case, name):
    p = case["p50"]
    return f"{p[name] - p['direct']:+.0f}" if name in p and "direct" in p else "failed"

def cpu_added(case, name):
    """Processor time per request on this path minus the same on the unguarded path."""
    c = case.get("cpu", {})
    a, d = c.get(name, {}).get("total"), c.get("direct", {}).get("total")
    return None if a is None or d is None else a - d

def cpu_cell(case, name):
    a = cpu_added(case, name)
    if a is None:
        return "not measured"
    g = case["cpu"][name].get("guard")
    return f"{a:+.0f}" if name == "sidecar" or g is None else f"{a:+.0f} ({g:.0f})"

for title, pick in groups:
    print(f"\n=== latency added to the unguarded path at the median, microseconds: {title}")
    print(f"{'case':<64} | {names[0]:>19} | {names[1]:>18} | {names[2]:>8}")
    for c in cases:
        if pick(c):
            print(f"{c['case']:<64} | {added(c, names[0]):>19} | {added(c, names[1]):>18} | {added(c, names[2]):>8}")

for title, pick in groups:
    print(f"\n=== processor time added per request, microseconds, measured per case: {title}")
    print("    client + model + sidecar processes on this path, minus the same on the unguarded path;")
    print("    in brackets: the part of it spent inside the guard's eBPF program")
    print(f"{'case':<64} | {names[0]:>19} | {names[1]:>18} | {names[2]:>12}")
    for c in cases:
        if pick(c):
            print(f"{c['case']:<64} | {cpu_cell(c, names[0]):>19} | {cpu_cell(c, names[1]):>18} | {cpu_cell(c, names[2]):>12}")

bad = [f"{c['case']}: {name}: {' / '.join(check)}" for c in cases for name, check in c["checks"].items()
       if name != "direct" and any(not s.startswith("0 readable") for s in check)]
print("\n=== masking check")
print("every guarded path left 0 sensitive items readable in every case" if not bad else "\n".join(bad))

print("\n=== processor time over the whole run, from the per-case measurements")
for name in names:
    rows = [(c, cpu_added(c, name)) for c in cases]
    rows = [(c, a) for c, a in rows if a is not None]
    if not rows:
        print(f"{name}: not measured")
        continue
    seconds = sum(a * c["cpu"][name]["requests"] for c, a in rows) / 1e6
    handled = sum(c["cpu"][name]["requests"] * (c["prompt"] + c["reply"]) for c, a in rows) / 2**30
    print(f"{name}: {seconds:.2f} s added for {handled:.2f} GiB of prompts and replies = {seconds / handled:.2f} s per GiB")

def size(text):
    parts = text.split()
    return f"{int(parts[1]) / 1024:.1f} MiB resident ({int(parts[0]) / 1024:.1f} peak)" if len(parts) == 2 else "not measured"

print("\n=== memory after the run")
maps = (mem.get("maps", "").split() + ["0", "0"])[:2]
for i, (layout, label) in enumerate((("small", names[0]), ("large", names[1]))):
    print(f"{label}: agent {size(mem.get('agent_kb_' + layout, ''))}, kernel maps {int(maps[i]) / 1048576:.1f} MiB; once per node")
print(f"sidecar: {size(mem.get('sidecar_kb', ''))}; once per pod")
PY
"$HERE/sample-usage.sh" stop 2>/dev/null || true
sleep 1
python3 "$HERE/bench/store_results.py" "$RUN" compare
echo "everything from this run is in $RUN"
