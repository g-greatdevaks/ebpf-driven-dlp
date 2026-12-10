#!/usr/bin/env bash
# Sends one prompt that carries several kinds of sensitive data from the sender
# pod to the receiver pod IP over plain HTTP, and prints what came back.
set -euo pipefail
CTX=kind-edge-dlp
NS=dlp-demo
PROMPT=${1:-"I am John Doe. My card is 4111 1111 1111 1111, my SSN is 123-45-6789, my mail is john.doe@example.com, my phone is +81 90 1234 5678 and my API key is AIzaSyA1234567890abcdefghijklmnopqrstuv. Summarise my bill."}
RECEIVER_IP=$(kubectl --context "$CTX" -n "$NS" get pod receiver -o jsonpath='{.status.podIP}')
kubectl --context "$CTX" -n "$NS" exec sender -- python3 -c '
import json, sys, urllib.request, urllib.error
body = json.dumps({"prompt": sys.argv[2]}).encode()
req = urllib.request.Request("http://%s:8080/v1/chat" % sys.argv[1], data=body, headers={"Content-Type": "application/json"})
print("SENT:  ", body.decode())
try:
    print("REPLY: ", urllib.request.urlopen(req, timeout=5).read().decode())
except urllib.error.URLError as e:
    print("BLOCKED:", e.reason)
' "$RECEIVER_IP" "$PROMPT"
