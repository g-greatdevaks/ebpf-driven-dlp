#!/usr/bin/env bash
# Records, once per interval, the memory and processor time of the processes
# that matter for the benchmarks (agents, sidecars, model servers, the Python
# client and stand-in model) and of the whole machine. It only reads /proc
# inside the node container; it is not in the path of any request.
# SAMPLE_NAMES overrides the list of process names that are recorded.
#
# Usage: sample-usage.sh start FILE [SECONDS]   (returns at once; the recorder keeps running)
#        sample-usage.sh stop
# Lines written to FILE:
#   proc,TIME,PID,COMMAND LINE                     whenever the set of processes changes
#   sample,TIME,PID,NAME,RESIDENT_KB,CPU_TICKS     per process; CPU_TICKS is cumulative, 100 per second
#   sample,TIME,0,machine,USED_KB,BUSY_TICKS       the whole machine, all processors together
#   pod,TIME,POD,TOTAL_KB,SOCK_KB,ANON_KB,FILE_KB,KERNEL_KB
#       memory charged to a pod of the dlp-demo namespace, from its cgroup:
#       TOTAL is memory.current; the others are the lines of memory.stat with
#       those names. "sock" is the memory used in network buffers.
set -euo pipefail
NODE=${NODE:-edge-dlp-worker}
FLAG=/tmp/dlp-sampler.run   # inside the node container; the recorder stops when it is gone
if [ "${1:-}" = stop ]; then
  docker exec "$NODE" rm -f "$FLAG"
  exit 0
fi
[ "${1:-}" = start ] && [ -n "${2:-}" ] || { echo "usage: $0 start FILE [SECONDS] | stop" >&2; exit 1; }
docker exec "$NODE" touch "$FLAG"
# name=uid of every pod whose memory is recorded; the node finds the cgroup by the uid
PODS=${SAMPLE_PODS-$(kubectl --context "${CTX:-kind-edge-dlp}" -n dlp-demo get pods -o jsonpath='{range .items[*]}{.metadata.name}={.metadata.uid} {end}' 2>/dev/null || true)}
docker exec -e EVERY="${3:-1}" -e FLAG="$FLAG" -e NAMES="${SAMPLE_NAMES:-dlp-agent agentgateway ollama llama-server python3}" -e PODS="$PODS" -e CGROOT="${SAMPLE_CGROUP_ROOT:-/sys/fs/cgroup}" "$NODE" sh -c '
kb=$(( $(getconf PAGESIZE 2>/dev/null || echo 4096) / 1024 ))
last=""; n=0; dirs=""
for pod in $PODS; do
  uid=${pod#*=}
  dir=$(find "$CGROOT" -maxdepth 6 -type d \( -name "*pod$uid*" -o -name "*pod$(echo "$uid" | tr - _)*" \) 2>/dev/null | head -n 1)
  [ -n "$dir" ] && dirs="$dirs ${pod%%=*}=$dir"
done
while [ -e "$FLAG" ] && [ "$n" -lt 20000 ]; do
  n=$((n + 1))
  now=$(date +%s.%N | cut -c1-14)
  pids=$(pidof $NAMES 2>/dev/null || true)
  if [ "$pids" != "$last" ]; then
    for p in $pids; do
      echo "proc,$now,$p,$(tr "\0," "  " < /proc/$p/cmdline 2>/dev/null | cut -c1-120)"
    done
    last=$pids
  fi
  files=""; for p in $pids; do files="$files /proc/$p/stat"; done
  [ -n "$files" ] && awk -v now="$now" -v kb="$kb" "{ gsub(/[()]/, \"\", \$2); print \"sample,\" now \",\" \$1 \",\" \$2 \",\" \$24 * kb \",\" \$14 + \$15 }" $files 2>/dev/null
  awk -v now="$now" "FNR == NR && \$1 == \"cpu\" { busy = \$2 + \$3 + \$4 + \$7 + \$8 } \$1 == \"MemTotal:\" { total = \$2 } \$1 == \"MemAvailable:\" { free = \$2 } END { print \"sample,\" now \",0,machine,\" total - free \",\" busy }" /proc/stat /proc/meminfo
  for pod in $dirs; do
    awk -v now="$now" -v pod="${pod%%=*}" "FNR == NR { total = \$1; next } \$1 == \"sock\" { sock = \$2 } \$1 == \"anon\" { anon = \$2 } \$1 == \"file\" { file = \$2 } \$1 == \"kernel\" { kernel = \$2 } END { printf \"pod,%s,%s,%d,%d,%d,%d,%d\\n\", now, pod, total / 1024, sock / 1024, anon / 1024, file / 1024, kernel / 1024 }" "${pod#*=}/memory.current" "${pod#*=}/memory.stat" 2>/dev/null
  done
  sleep "$EVERY"
done' > "$2" 2>/dev/null &
