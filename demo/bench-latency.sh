#!/usr/bin/env bash
# Measures request latency from the sender pod to the echo receiver pod.
# Usage: ./demo/bench-latency.sh [requests]        (default 1000)
#   CONNECTION=new    a new connection per request (default)
#   CONNECTION=reuse  one connection for all requests
#   PAD=65536         add this many bytes of extra context to each prompt
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
COUNT=${1:-1000}
CONNECTION=${CONNECTION:-new}
PAD=${PAD:-0}
RECEIVER_IP=$(kubectl --context "$CTX" -n "$NS" get pod receiver -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n "$NS" exec sender -- python3 -c '
import http.client, json, socket, sys, time
host, count, reuse, pad = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "reuse", int(sys.argv[4])
body = json.dumps({"prompt": "My card number is 4111111111111111. Summarise my bill.", "context": "x" * pad}).encode()

def connect():
    conn = http.client.HTTPConnection(host, 8080, timeout=10)
    conn.connect()
    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return conn

times, masked, failed = [], 0, 0
conn = connect() if reuse else None
for _ in range(count):
    start = time.perf_counter()
    try:
        if not reuse:
            conn = connect()
        conn.request("POST", "/bench", body=body, headers={"Content-Type": "application/json"})
        reply = conn.getresponse().read()
        if not reuse:
            conn.close()
    except OSError:
        failed += 1
        if reuse:
            conn = connect()
        continue
    times.append((time.perf_counter() - start) * 1e6)
    masked += b"****************" in reply
times.sort()
head = "connection=%s requests=%d body=%dB ok=%d failed=%d masked=%d" % (sys.argv[3], count, len(body), len(times), failed, masked)
if times:
    pick = lambda q: times[min(len(times) - 1, int(q * len(times)))]
    print("%s  p50=%.0f us  p90=%.0f us  p99=%.0f us  mean=%.0f us" % (head, pick(0.50), pick(0.90), pick(0.99), sum(times) / len(times)))
else:
    print(head)
' "$RECEIVER_IP" "$COUNT" "$CONNECTION" "$PAD"
