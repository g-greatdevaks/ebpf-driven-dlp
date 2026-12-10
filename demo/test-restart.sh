#!/usr/bin/env bash
# Shows what happens to traffic while the agent restarts. For 40 seconds the
# sender pod opens a new connection to the guarded port of the bench-model pod
# about 20 times a second and sends a prompt with three sensitive items; one
# more connection stays open the whole time. Five seconds in, the agent's
# DaemonSet is restarted. At the end it prints how many requests arrived with
# readable sensitive data. With -pin the answer should be 0.
# Usage: test-restart.sh [DAEMONSET] [PORT]     defaults: dlp-agent 8080
set -euo pipefail
CTX=kind-edge-dlp
DS=${1:-dlp-agent}
PORT=${2:-8080}
IP=$(kubectl --context "$CTX" -n dlp-demo get pod bench-model -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n dlp-demo exec -i sender -- python3 -u - "$IP" "$PORT" 40 <<'PY' &
import http.client, json, sys, time
host, port, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
SECRETS = ["4111 1111 1111 1111", "john.doe@example.com", "123-45-6789"]
body = json.dumps({"model": "mock", "stream": False, "messages": [{"role": "user", "content": "echo=1 card 4111 1111 1111 1111 mail john.doe@example.com ssn 123-45-6789"}]})

def leaked(c):
    c.request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
    text = json.loads(c.getresponse().read())["choices"][0]["message"]["content"]
    return any(s in text for s in SECRETS)

kept = http.client.HTTPConnection(host, port, timeout=20)
count = {"new": 0, "new_leaked": 0, "kept": 0, "kept_leaked": 0}
first_leak, end = None, time.time() + seconds
while time.time() < end:
    c = http.client.HTTPConnection(host, port, timeout=20)
    for name, conn in (("new", c), ("kept", kept)):
        count[name] += 1
        if leaked(conn):
            count[name + "_leaked"] += 1
            first_leak = first_leak or time.strftime("%H:%M:%S")
    c.close()
    time.sleep(0.05)
print("new connections:  %d requests, %d arrived with readable sensitive data" % (count["new"], count["new_leaked"]))
print("open connection:  %d requests, %d arrived with readable sensitive data" % (count["kept"], count["kept_leaked"]))
if first_leak:
    print("first readable data at %s" % first_leak)
PY
sleep 5
echo "restarting $DS at $(date +%H:%M:%S)"
kubectl --context "$CTX" -n dlp-system rollout restart "daemonset/$DS"
kubectl --context "$CTX" -n dlp-system rollout status "daemonset/$DS" --timeout=120s
echo "restart finished at $(date +%H:%M:%S)"
wait
