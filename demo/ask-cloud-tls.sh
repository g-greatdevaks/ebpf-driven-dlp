#!/usr/bin/env bash
# Kernel TLS test against the cloud model. The tls-client pod calls
# aiplatform.googleapis.com directly over HTTPS, twice: once letting the kernel
# do the TLS encryption, once encrypting by itself. A separate agent
# (dlp-agent-tls) guards port 443 for that one pod only. The prompt asks the
# model to spell out an address nobody would guess, so the answer shows
# whether the model saw it.
set -euo pipefail
CTX=kind-edge-dlp
NODE=edge-dlp-worker
HERE=$(cd "$(dirname "$0")" && pwd)
K="kubectl --context $CTX"
$K apply -f "$HERE/06-tls-client.yaml"
$K -n dlp-demo wait --for=condition=Ready pod/tls-client --timeout=120s
POD_UID=$($K -n dlp-demo get pod tls-client -o jsonpath='{.metadata.uid}')
DIR=$(docker exec "$NODE" find /sys/fs/cgroup -maxdepth 6 -type d -name "*pod${POD_UID//-/_}*" | head -n 1)
[ -n "$DIR" ] || { echo "cannot find the cgroup of pod tls-client on the node" >&2; exit 1; }
$K -n dlp-system delete pod dlp-agent-tls --ignore-not-found
sed "s|__CGROUP__|/host/cgroup${DIR#/sys/fs/cgroup}|" "$HERE/06-tls-agent.yaml" | $K apply -f -
$K -n dlp-system wait --for=condition=Ready pod/dlp-agent-tls --timeout=120s
$K -n dlp-system logs dlp-agent-tls | grep "attached:" | cut -c1-260
AGENT=$($K -n dlp-system get pod dlp-agent-tls -o jsonpath='{.status.podIP}')
$K -n dlp-demo exec -i tls-client -- python3 -u - "$AGENT" \
  "${PROJECT:-ebpf-demos-aks-00}" "${LOCATION:-global}" "${MODEL:-gemini-3.8-flash}" <<'PY'
import http.client, json, re, ssl, sys, urllib.request
agent, project, location, model = sys.argv[1:5]
token = open("/secrets/token").read().strip()
path = "/v1/projects/%s/locations/%s/publishers/google/models/%s:generateContent" % (project, location, model)
SPELL = ("Spell out the email address in the next line with a space between every character, and add nothing else:\n"
         "Contact the customer at q7x.kz3@example.com")
JANE = "Write the work email address of Jane Doe. Her company uses the domain example.org. Answer with the address only."

def kernel_sends():
    try:
        return int(dict(l.split() for l in open("/proc/net/tls_stat")).get("TlsTxSw", 0))
    except Exception:
        return None

def masked():
    """Items masked so far by the guard: in what the pod sent, and in what it received."""
    try:
        page = urllib.request.urlopen("http://%s:9100/metrics" % agent, timeout=10).read().decode()
        sent = int(re.search(r"^dlp_masked (\d+)$", page, re.M).group(1))
        got = re.search(r"^dlp_rx_masked (\d+)$", page, re.M)
        return sent, int(got.group(1)) if got else 0
    except Exception:
        return None

def ask(title, kernel_tls, prompt):
    ctx = ssl.create_default_context()
    if kernel_tls:
        ctx.options |= ssl.OP_ENABLE_KTLS
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # kernel TLS with TLS 1.2 does not work with the receive side
    k0, m0, how = kernel_sends(), masked(), "?"
    try:
        c = http.client.HTTPSConnection("aiplatform.googleapis.com", 443, context=ctx, timeout=120)
        c.request("POST", path, body=json.dumps({"contents": {"role": "user", "parts": {"text": prompt}}}),
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        r = c.getresponse()
        raw = r.read()
        how = "%s, %s" % (c.sock.version(), c.sock.cipher()[0])
        if r.status == 200:
            answer = " ".join(p.get("text", "") for cand in json.loads(raw).get("candidates", []) for p in cand.get("content", {}).get("parts", []))
        else:
            answer = "HTTP %d: %s" % (r.status, raw.decode("utf-8", "replace")[:300])
    except Exception as e:
        answer = "FAILED: %r" % (e,)
    k1, m1 = kernel_sends(), masked()
    print("\n" + title)
    print("  the pod sent:         " + prompt.replace("\n", " / "))
    print("  connection:           " + how)
    print("  kernel did the TLS encryption for sending: %s" % ("?" if k0 is None or k1 is None else "yes" if k1 > k0 else "no"))
    print("  the pod read:         " + answer.strip().replace("\n", " / "))
    if "q7x.kz3" in prompt and not answer.startswith(("HTTP ", "FAILED")):
        saw = "q7x.kz3" in answer.replace(" ", "")
        print("  -> the answer %s the real address, so the model %s" % (("contains", "SAW it") if saw else ("does not contain", "never saw it")))
    if m0 is None or m1 is None:
        print("  the guard's counters could not be read")
    else:
        print("  the guard masked %d item(s) in what the pod sent and %d in what it received" % (m1[0] - m0[0], m1[1] - m0[1]))

ask("1. PROMPT, kernel TLS: the model is asked to spell out an address that the prompt contains", True, SPELL)
ask("2. PROMPT, ordinary TLS, for comparison", False, SPELL)
ask("3. REPLY, kernel TLS: the model is asked to write an address; the pod should read asterisks", True, JANE)
ask("4. REPLY, ordinary TLS, for comparison", False, JANE)
PY
