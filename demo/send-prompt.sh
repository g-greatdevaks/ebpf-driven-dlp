#!/usr/bin/env bash
# Sends one prompt from the sender pod to the receiver pod IP over plain HTTP.
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
PROMPT=${1:-"My card number is 4111111111111111. Summarise my bill."}
RECEIVER_IP=$(kubectl --context "$CTX" -n "$NS" get pod receiver -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n "$NS" exec sender -- python3 -c '
import json, sys, urllib.request
body = json.dumps({"prompt": sys.argv[2]}).encode()
req = urllib.request.Request("http://%s:8080/v1/chat" % sys.argv[1], data=body, headers={"Content-Type": "application/json"})
print("SENT:  ", body.decode())
print("REPLY: ", urllib.request.urlopen(req, timeout=5).read().decode())
' "$RECEIVER_IP" "$PROMPT"
