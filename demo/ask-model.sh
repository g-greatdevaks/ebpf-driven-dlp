#!/usr/bin/env bash
# Asks the model one question from the sender pod, over plain HTTP to the model pod IP.
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
PROMPT=${1:-"My card number is 4111111111111111. Summarise my bill."}
MODEL_IP=$(kubectl --context "$CTX" -n "$NS" get pod model -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n "$NS" exec sender -- python3 -c '
import json, sys, time, urllib.request, urllib.error
system = "You are a billing assistant. Start every answer by repeating the customer message word for word in quotes, then answer in one short sentence."
payload = {"model": "gemma4:e2b",
           "messages": [{"role": "system", "content": system}, {"role": "user", "content": sys.argv[2]}],
           "stream": False, "think": False, "options": {"num_predict": 80, "temperature": 0}}
req = urllib.request.Request("http://%s:8080/api/chat" % sys.argv[1], data=json.dumps(payload).encode(),
                             headers={"Content-Type": "application/json"})
print("APP SENT:   ", sys.argv[2])
start = time.time()
try:
    reply = json.load(urllib.request.urlopen(req, timeout=120))
    print("MODEL SAID: ", reply["message"]["content"].strip())
    print("TIME:        %.1f s" % (time.time() - start))
except urllib.error.URLError as e:
    print("BLOCKED:    ", e.reason)
' "$MODEL_IP" "$PROMPT"
