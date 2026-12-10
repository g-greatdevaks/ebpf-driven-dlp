#!/usr/bin/env bash
# Shows whether a piece of text is masked: sends it inside a prompt to the
# stand-in model over the unguarded port and through both guards, and prints
# the prompt as the model received it, then the rules each agent has loaded.
# Usage: check-rule.sh 'text that a rule should mask'
set -euo pipefail
CTX=kind-edge-dlp
TEXT=${1:?usage: check-rule.sh 'text that a rule should mask'}
IP=$(kubectl --context "$CTX" -n dlp-demo get pod bench-model -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n dlp-demo exec -i sender -- python3 -u - "$IP" "$TEXT" <<'PY'
import http.client, json, sys
host, text = sys.argv[1], sys.argv[2]
for name, port in (("unguarded", 9000), ("guard, small tables", 8080), ("guard, large table", 8081)):
    c = http.client.HTTPConnection(host, port, timeout=20)
    body = json.dumps({"model": "mock", "stream": False, "messages": [{"role": "user", "content": "echo=1 please note " + text + " and reply"}]})
    c.request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
    seen = json.loads(c.getresponse().read())["choices"][0]["message"]["content"]
    print("%-20s the model received: %s" % (name, seen[7:]))
PY
for ds in dlp-agent dlp-agent-large; do
  echo "$ds: $(kubectl --context "$CTX" -n dlp-system logs "daemonset/$ds" | grep "rules: loaded" | tail -n 1 | cut -c1-170)"
done
