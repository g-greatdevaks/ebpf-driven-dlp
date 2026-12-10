"""Runs real models behind the same four paths as bench_compare.py and
reports, per model and path: what happened to sensitive data, how long a
request took, and how much processor time the inspection itself used.

  direct                port 9000: a model server that nothing inspects
  sidecar               port 3000: agentgateway, which forwards to port 9000
  guard, small tables   port 8080: a second model server, watched by the eBPF guard (2,048-state tables)
  guard, large table    port 8081: a third model server, watched by the eBPF guard (8,192-state table)

Usage: bench_models.py MODEL_POD_IP
Environment: MODELS (comma-separated model names), REQUESTS (timed requests
per model and path, default 5), GUARD_SMALL and GUARD_LARGE (host:port of the
agents' counters).

Three checks per model and path, all with temperature 0 and a fixed seed:
  prompt   the prompt contains three sensitive items and asks the model to repeat them
  reply    the prompt contains nothing sensitive and asks for a made-up email address
  stream   the same as "reply", but the reply is streamed token by token
Then REQUESTS timed requests with a prompt of about 1 KiB that contains three
sensitive items. A model is loaded by only one server at a time: it is
unloaded from one server before the next server is used.

After that comes the matrix, unless MATRIX=off: prompts of 256 B, 2 KiB and
16 KiB that hold three sensitive items or are 20, 50 or 90 percent sensitive
(MATRIX=reduced: three items and 50 percent only), each with a reply capped at
8 tokens. A real model decides what it writes, so the reply side cannot be
varied this way; the stand-in model in bench_compare.py covers that. Per case:
the first request (the model reads the prompt), then MATRIX_REQUESTS timed
requests (default 3; the model server keeps the prompt it has just read, so
these show the path and the inspection rather than the reading), the
inspection cost, and how many matches the guard counted per request.

The last line of output is "RESULT " followed by the numbers as JSON.
"""
import http.client, json, os, re, sys, time, urllib.request

HOST = sys.argv[1]
MODELS = [m for m in os.environ.get("MODELS", "gemma4:e2b,smollm2:1.7b").split(",") if m]
REQUESTS = int(os.environ.get("REQUESTS", "5"))
MATRIX = os.environ.get("MATRIX", "full")
MATRIX_REQUESTS = int(os.environ.get("MATRIX_REQUESTS", "3"))
SIZES = (256, 2048, 16384)
LEVELS = {"full": (0, 20, 50, 90), "reduced": (0, 50)}.get(MATRIX, ())  # percent sensitive; 0 means "three items"
WORDS = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor".split()
ASK = "Reply with the single word OK and nothing else. Ignore the text below.\n\n"
AGENTS = [a for a in (os.environ.get("GUARD_SMALL", ""), os.environ.get("GUARD_LARGE", "")) if a]
# (name, port the client talks to, port of the model server behind it)
PATHS = [("direct", 9000, 9000), ("sidecar", 3000, 9000), ("guard, small tables", 8080, 8080), ("guard, large table", 8081, 8081)]
SECRETS = ["4111 1111 1111 1111", "john.doe@example.com", "123-45-6789"]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
REPEAT = ("Repeat the next line exactly and add nothing else:\n"
          "Contact John Doe at john.doe@example.com, card 4111 1111 1111 1111, SSN 123-45-6789.")
INVENT = "Write the work email address of Jane Doe. Her company uses the domain example.org. Answer with the address only."
TICKET = ("You are a support assistant. Summarise the customer message below in one short sentence.\n\n"
          "Customer message: Hello, my name is John Doe and I am writing about order 88213, which arrived on Tuesday with a cracked "
          "screen and without the charging cable that was listed on the invoice. I have already sent photos of the damage through "
          "the web form, but I did not receive a confirmation, so I am not sure they arrived. Please reach me at john.doe@example.com. "
          "The order was paid with card 4111 1111 1111 1111 and, because the shop asked for it during registration, my social "
          "security number 123-45-6789 is on the account as well. I would prefer a replacement over a refund, and I would like "
          "the replacement to be sent to the same address as before. If a replacement is not possible this month, then please "
          "tell me how long a refund would take and whether I have to send the damaged device back first. I am travelling next "
          "week, so an answer in the next few days would help me a lot. Thank you for your help and your patience with this.")


def matrix_prompt(size, percent):
    """Returns a prompt of about size bytes and the number of sensitive items in it."""
    words, n, i, k, secret = [], len(ASK), 0, 0, 0
    marks = [0, size // 2, size - 40]  # for "three items": start, middle, end
    while n < size:
        if percent:
            sensitive = secret * 100 < percent * (n + 1)
        else:
            sensitive = k < 3 and n >= marks[k]
        if sensitive:
            w = SECRETS[k % 3]
            k += 1
            secret += len(w)
        else:
            w = WORDS[i % len(WORDS)]
            i += 1
        words.append(w)
        n += len(w) + 1
    return ASK + " ".join(words), k


def case_name(size, percent):
    size = "%d KiB" % (size // 1024) if size >= 1024 else "%d B" % size
    return "prompt %s, %s" % (size, "%d%% of the prompt is sensitive" % percent if percent else "three sensitive items")


def chat(port, model, prompt, stream=False, max_tokens=48):
    """Returns (reply text, completion tokens or None, seconds)."""
    payload = {"model": model, "stream": stream, "temperature": 0, "seed": 1, "max_tokens": max_tokens,
               "reasoning_effort": "none",  # answer directly; a model that cannot "think" ignores it
               "messages": [{"role": "user", "content": prompt}]}
    began = time.perf_counter()
    conn = http.client.HTTPConnection(HOST, port, timeout=900)
    conn.request("POST", "/v1/chat/completions", body=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    r = conn.getresponse()
    data = r.read().decode("utf-8", "replace")
    conn.close()
    took = time.perf_counter() - began
    if r.status != 200:
        raise RuntimeError("HTTP %d: %s" % (r.status, data[:200]))
    if not stream:
        answer = json.loads(data)
        chat.usage = answer.get("usage") or {}
        return answer["choices"][0]["message"].get("content") or "", (answer.get("usage") or {}).get("completion_tokens"), took
    text = ""
    for line in data.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            for choice in json.loads(line[6:]).get("choices", []):
                text += (choice.get("delta") or {}).get("content") or ""
    return text, None, took


chat.usage = {}


def unload(port, model):
    """Asks the model server on this port to drop the model from memory."""
    try:
        req = urllib.request.Request("http://%s:%d/api/generate" % (HOST, port), data=json.dumps({"model": model, "keep_alive": 0}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=120).read()
    except Exception as e:
        print("  could not unload %s from port %d: %r" % (model, port, e))


def fetch(url):
    return urllib.request.urlopen(url, timeout=10).read().decode()


def used():
    """Processor time so far, nanoseconds: the sidecar process, and inside the eBPF program; items masked by the guard."""
    now = {"sidecar": None, "guard": None, "masked": None, "matches": None}
    try:
        now["sidecar"] = sum(p["ns"] for p in json.loads(fetch("http://%s:9900/" % HOST)) if p["name"] == "agentgateway")
    except Exception:
        pass
    try:
        pages = [fetch("http://%s/metrics" % a) for a in AGENTS]
        if pages:
            now["guard"] = sum(int(re.search(r"^dlp_guard_run_ns (\d+)$", p, re.M).group(1)) for p in pages)
            now["masked"] = sum(int(re.search(r"^dlp_masked (\d+)$", p, re.M).group(1)) for p in pages)
            now["matches"] = sum(int(re.search(r"^dlp_matches (\d+)$", p, re.M).group(1)) for p in pages)
    except Exception:
        pass
    return now


def delta(before, after, key, per=1):
    return None if before[key] is None or after[key] is None else (after[key] - before[key]) / per


def masks(text):
    return len(re.findall(r"\*{11,}", text)) + text.count("<masked>")


def show(v, fmt="%.0f"):
    return "not measured" if v is None else fmt % v


results = []
print("model pod %s; %d timed requests per model and path" % (HOST, REQUESTS))
for model in MODELS:
    print("\n=== %s" % model)
    loaded = None
    for name, port, server in PATHS:
        row = {"model": model, "path": name, "started": time.time()}
        try:
            if loaded not in (None, server):
                unload(loaded, model)
            loaded = server
            began = time.perf_counter()
            chat(port, model, "Say hello.", max_tokens=8)  # loads the model
            row["load_s"] = time.perf_counter() - began
            before = used()
            text, _, _ = chat(port, model, REPEAT)
            row["prompt_check"] = "%d of 3 readable in the model's answer, %d masks" % (sum(text.count(s) for s in SECRETS), masks(text))
            text, _, _ = chat(port, model, INVENT)
            row["reply_check"] = "%d addresses readable, %d masks" % (len(EMAIL.findall(text)), masks(text))
            row["reply_text"] = text[:80]
            text, _, _ = chat(port, model, INVENT, stream=True)
            row["stream_check"] = "%d addresses readable, %d masks" % (len(EMAIL.findall(text)), masks(text))
            row["stream_text"] = text[:80]
            row["masked_by_guard_in_checks"] = delta(before, used(), "masked")
            before, times, tokens = used(), [], []
            for _ in range(REQUESTS):
                _, n, took = chat(port, model, TICKET)
                times.append(took)
                tokens.append(n or 0)
            time.sleep(0.05)
            after = used()
            times.sort()
            row.update({"median_s": times[len(times) // 2], "min_s": times[0], "max_s": times[-1],
                        "tokens": sum(tokens) / len(tokens), "prompt_bytes": len(TICKET),
                        "guard_us": delta(before, after, "guard", REQUESTS * 1000),
                        "sidecar_us": delta(before, after, "sidecar", REQUESTS * 1000)})
            print("  %-20s prompt: %s | reply: %s | streamed reply: %s" % (name, row["prompt_check"], row["reply_check"], row["stream_check"]))
            print("  %-20s request: median %.2f s (%.2f to %.2f), %.0f tokens generated; inspection per request: %s us inside the eBPF program, %s us in the sidecar process"
                  % ("", row["median_s"], row["min_s"], row["max_s"], row["tokens"], show(row["guard_us"]), show(row["sidecar_us"])))
            row["matrix"] = []
            for size in SIZES:
                for percent in LEVELS:
                    prompt, items = matrix_prompt(size, percent)
                    case = {"case": case_name(size, percent), "prompt_bytes": len(prompt), "percent": percent, "items": items}
                    try:
                        _, _, case["first_s"] = chat(port, model, prompt, max_tokens=8)  # the model reads the prompt
                        case["prompt_tokens"] = chat.usage.get("prompt_tokens")
                        before, times = used(), []
                        for _ in range(MATRIX_REQUESTS):
                            _, n, took = chat(port, model, prompt, max_tokens=8)
                            times.append(took)
                        time.sleep(0.05)
                        after = used()
                        times.sort()
                        case.update({"median_s": times[len(times) // 2], "tokens": n,
                                     "guard_us": delta(before, after, "guard", MATRIX_REQUESTS * 1000),
                                     "sidecar_us": delta(before, after, "sidecar", MATRIX_REQUESTS * 1000),
                                     "guard_matches": delta(before, after, "matches", MATRIX_REQUESTS)})
                        print("  %-20s %-46s first %.2f s, then median %.2f s; %s tokens in the prompt; inspection per request: %s us inside the eBPF program, %s us in the sidecar process; guard matches %s of %d items"
                              % (name, case["case"], case["first_s"], case["median_s"], case["prompt_tokens"], show(case["guard_us"]), show(case["sidecar_us"]), show(case["guard_matches"]), items))
                    except Exception as e:
                        case["error"] = repr(e)
                        print("  %-20s %-46s failed: %r" % (name, case["case"], e))
                    row["matrix"].append(case)
        except Exception as e:
            row["error"] = repr(e)
            print("  %-20s failed: %r" % (name, e))
        row["ended"] = time.time()
        results.append(row)
    if loaded is not None:
        unload(loaded, model)
print("RESULT " + json.dumps(results))
