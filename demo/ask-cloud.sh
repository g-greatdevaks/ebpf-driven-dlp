#!/usr/bin/env bash
# Sends two prompts from the sender pod to Gemini on Google Cloud through the
# cloud-gateway pod, over the plain-text hop that the guard watches:
#   1. a prompt with an email address, asking the model to spell it out;
#   2. a prompt with nothing sensitive, asking for an email address.
# Prints what the model answered, as the sender received it, and how many
# items the guard masked meanwhile.
set -euo pipefail
CTX=kind-edge-dlp
IP=$(kubectl --context "$CTX" -n dlp-demo get pod cloud-gateway -o jsonpath='{.status.podIP}')
AGENT=$(kubectl --context "$CTX" -n dlp-system get pod -l app=dlp-agent --field-selector=status.phase=Running -o jsonpath='{.items[0].status.podIP}')
kubectl --context "$CTX" -n dlp-demo exec -i sender -- python3 -u - "$IP" "$AGENT" \
  "${PROJECT:-ebpf-demos-aks-00}" "${LOCATION:-global}" "${MODEL:-gemini-3.8-flash}" <<'PY'
import json, re, sys, urllib.error, urllib.request
gateway, agent, project, location, model = sys.argv[1:6]
url = "http://%s:8080/v1/projects/%s/locations/%s/publishers/google/models/%s:generateContent" % (gateway, project, location, model)

def masked():
    try:
        return int(re.search(r"^dlp_masked (\d+)$", urllib.request.urlopen("http://%s:9100/metrics" % agent, timeout=10).read().decode(), re.M).group(1))
    except Exception:
        return None

def ask(title, prompt):
    before = masked()
    body = json.dumps({"contents": {"role": "user", "parts": {"text": prompt}}}).encode()
    try:
        raw = urllib.request.urlopen(urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=180).read()
        answer = " ".join(p.get("text", "") for c in json.loads(raw).get("candidates", []) for p in c.get("content", {}).get("parts", []))
    except urllib.error.HTTPError as e:
        answer = "HTTP %d: %s" % (e.code, e.read().decode("utf-8", "replace")[:300])
    after = masked()
    print("\n" + title)
    print("  the sender sent:      " + prompt.replace("\n", " / "))
    print("  the model answered:   " + answer.strip().replace("\n", " / "))
    if "q7x.kz3" in prompt:
        saw = "q7x.kz3" in answer.replace(" ", "")
        print("  -> the answer %s the real address, so the model %s" % (("contains", "SAW it") if saw else ("does not contain", "never saw it; any address in the answer is one the model made up")))
    print("  the guard masked %s item(s) during this request" % ("?" if before is None or after is None else after - before))

# The model is asked to spell the address out with spaces. Spelled like that it matches no rule, so the
# guard leaves the reply alone, and the answer shows what the model itself saw: the address, or asterisks.
# The address is one that nobody would guess, so an answer that does not contain "q7x.kz3" means the
# model never saw it.
ask("1. sensitive data in the prompt", "Spell out the email address in the next line with a space between every character, and add nothing else:\nContact the customer at q7x.kz3@example.com")
ask("2. sensitive data in the reply", "Write the work email address of Jane Doe. Her company uses the domain example.org. Answer with the address only.")
PY
echo
echo "What arrived at the gateway, before it went on to Google (from the gateway's log):"
kubectl --context "$CTX" -n dlp-demo logs cloud-gateway --tail=2 | cut -c1-330
