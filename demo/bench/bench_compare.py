"""Compares four ways to reach the same stand-in model from one client:

  direct                port 9000: nothing inspects the traffic
  guard, small tables   port 8080: the eBPF guard with tables of 2,048 states
  guard, large table    port 8081: the eBPF guard with tables of 8,192 states
  sidecar               port 3000: agentgateway, in the model's pod

Usage: bench_compare.py MODEL_POD_IP [ROUNDS] [quick|demo]

Two groups of cases are run. "Few items": the prompt and the reply each carry
three pieces of sensitive data, and their sizes vary. "Heavy": 20, 50 or 90
percent of the prompt, or of the reply, is sensitive data.

For every case it first checks what each path does to the sensitive data, then
times requests on a connection that stays open. The paths take turns inside
every round, so that a change in machine load affects them alike.

It also measures processor time for every case and path, directly: before and
after each timed loop it reads how much processor time the client (this
process), the model process and the sidecar process have used, and how long
the kernel has spent inside the guard's eBPF program. The first three add up
to the processor time of the request; the eBPF program runs inside the
sender's send call, so its time is already part of the client's (for prompts)
or the model's (for replies) and is shown separately, not added again.
These come from the reporter on port 9900 of the model pod and from the
agents' counters; the agents' addresses are given in the environment as
GUARD_SMALL and GUARD_LARGE (host:port). Whatever cannot be read is shown as
"not measured".

The last line of output is "RESULT " followed by the numbers as JSON, for
scripts that combine them with other measurements.
"""
import http.client, json, os, re, socket, sys, time, urllib.request

HOST = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 3
MODE = sys.argv[3] if len(sys.argv) > 3 else ""  # "quick": four small cases; "demo": four cases that show the trend
QUICK = MODE == "quick"
PATHS = [("direct", 9000), ("guard, small tables", 8080), ("guard, large table", 8081), ("sidecar", 3000)]
SECRETS = ["4111 1111 1111 1111", "john.doe@example.com", "123-45-6789"]
WORDS = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor".split()
KB, MB = 1024, 1024 * 1024
AGENTS = [a for a in (os.environ.get("GUARD_SMALL", ""), os.environ.get("GUARD_LARGE", "")) if a]
BUDGET = 2.0  # seconds after which a path stops sending more requests for one case in one round

# (prompt bytes, reply bytes, percent of the prompt that is sensitive, percent of the reply);
# 0 percent means "three items".
FEW = [(256, 256), (2 * KB, 256), (16 * KB, 256), (128 * KB, 256), (MB, 256), (5 * MB, 256),
       (256, 2 * KB), (256, 16 * KB), (256, 128 * KB), (256, MB), (256, 5 * MB), (16 * KB, 16 * KB)]
CASES = [(p, r, 0, 0) for p, r in FEW]
for size in (2 * KB, 16 * KB, MB, 5 * MB):
    for percent in (20, 50, 90):
        CASES.append((size, 256, percent, 0))
    for percent in (20, 50, 90):
        CASES.append((256, size, 0, percent))
if QUICK:
    CASES = [(256, 256, 0, 0), (16 * KB, 256, 0, 0), (16 * KB, 256, 50, 0), (256, 16 * KB, 0, 50)]
if MODE == "demo":  # small, medium, large, and large with heavy masking: about a minute in total
    CASES = [(256, 256, 0, 0), (16 * KB, 256, 0, 0), (MB, 256, 0, 0), (MB, 256, 50, 0)]


def prompt_text(size, reply, prompt_percent, reply_percent, echo=False):
    if echo:
        head = "echo=1 "
    elif reply_percent:
        head = "reply_bytes=%d reply_density=%d " % (reply, reply_percent)
    else:
        head = "reply_bytes=%d reply_secrets=3 " % reply
    words, n, i, k, secret = [], len(head), 0, 0, 0
    marks = [0, size // 2, size - 40]  # for "three items": start, middle, end
    while n < size:
        if prompt_percent:
            sensitive = secret * 100 < prompt_percent * (n + 1)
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
    return head + " ".join(words)


def body(case, echo=False):
    size, reply, prompt_percent, reply_percent = case
    return json.dumps({"model": "mock", "stream": False,
                       "messages": [{"role": "user", "content": prompt_text(size, reply, prompt_percent, reply_percent, echo)}]}).encode()


def connect(port):
    c = http.client.HTTPConnection(HOST, port, timeout=120)
    c.connect()
    c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return c


def ask(conn, payload):
    conn.request("POST", "/v1/chat/completions", body=payload, headers={"Content-Type": "application/json"})
    r = conn.getresponse()
    data = r.read()
    if r.status != 200:
        raise RuntimeError("HTTP %d: %r" % (r.status, data[:200]))
    return data


def fetch(url):
    return urllib.request.urlopen(url, timeout=10).read().decode()


def used_elsewhere():
    """Processor time used so far outside this process, in nanoseconds:
    by the model process, by the sidecar process, and inside the eBPF program."""
    now = {"model": None, "sidecar": None, "guard": None}
    try:
        procs = json.loads(fetch("http://%s:9900/" % HOST))
        now["model"] = sum(p["ns"] for p in procs if "mock_model.py" in p["args"])
        now["sidecar"] = sum(p["ns"] for p in procs if p["name"] == "agentgateway")
    except Exception:
        pass
    try:
        total = 0
        for agent in AGENTS:
            total += int(re.search(r"^dlp_guard_run_ns (\d+)$", fetch("http://%s/metrics" % agent), re.M).group(1))
        now["guard"] = total if AGENTS else None
    except Exception:
        pass
    return now


def what_happened(text):
    """Counts the sensitive items that are still readable, and the masks."""
    raw = sum(text.count(s) for s in SECRETS)
    masks = len(re.findall(r"\*{11,}", text)) + text.count("<masked>")
    return "%d readable, %d masks" % (raw, masks)


def percentile(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))]


def size_name(n):
    return "%d MiB" % (n // MB) if n >= MB else "%d KiB" % (n // KB) if n >= KB else "%d B" % n


def describe(case):
    size, reply, prompt_percent, reply_percent = case
    what = "three sensitive items on each side"
    if prompt_percent:
        what = "%d%% of the prompt is sensitive" % prompt_percent
    if reply_percent:
        what = "%d%% of the reply is sensitive" % reply_percent
    return "prompt %s, reply %s, %s" % (size_name(size), size_name(reply), what)


print("model pod %s, %d rounds; times are microseconds per request on an open connection" % (HOST, ROUNDS))
results = []
for case in CASES:
    size, reply = case[0], case[1]
    count = max(30, min(300, 3000000 // (size + reply)))
    print("\n%s; up to %d requests per path per round" % (describe(case), count))
    checks, started = {}, time.time()
    for name, port in PATHS:
        try:
            c = connect(port)
            seen = json.loads(ask(c, body(case, echo=True)))["choices"][0]["message"]["content"]
            got = json.loads(ask(c, body(case)))["choices"][0]["message"]["content"]
            c.close()
            checks[name] = [what_happened(seen), what_happened(got)]
            print("  %-20s prompt as the model saw it: %s; reply as the client saw it: %s" % (name, checks[name][0], checks[name][1]))
        except Exception as e:
            checks[name] = ["check failed: %r" % e]
            print("  %-20s check failed: %r" % (name, e))
    payload = body(case)
    times = {name: [] for name, _ in PATHS}
    failed = {name: 0 for name, _ in PATHS}
    used = {name: {"client": 0, "model": 0, "sidecar": 0, "guard": 0, "requests": 0} for name, _ in PATHS}
    windows = []  # [path, start, end]: when each path was in use, for matching memory samples to a path
    for rnd in range(ROUNDS):
        order = PATHS[rnd % len(PATHS):] + PATHS[:rnd % len(PATHS)]
        for name, port in order:
            try:
                before, mine = used_elsewhere(), time.process_time_ns()
                opened = time.time()
                c = connect(port)
                began = time.perf_counter()
                for done in range(count + 1):
                    t = time.perf_counter_ns()
                    ask(c, payload)
                    took = (time.perf_counter_ns() - t) / 1000
                    # The first request on a connection is a warm-up and is not
                    # counted, unless it is so slow that warming up is beside the point.
                    if done > 0 or took > BUDGET * 250000:
                        times[name].append(took)
                    if done >= 1 and time.perf_counter() - began > BUDGET:
                        break
                windows.append([name, opened, time.time()])
                c.close()
                mine = time.process_time_ns() - mine
                time.sleep(0.05)  # let the other side finish what it does after replying
                after, u = used_elsewhere(), used[name]
                u["client"] += mine
                u["requests"] += done + 1
                for k in ("model", "sidecar", "guard"):
                    u[k] = None if u[k] is None or before[k] is None or after[k] is None else u[k] + after[k] - before[k]
            except Exception as e:
                failed[name] += 1
    base = percentile(times["direct"], 0.5) if times["direct"] else 0
    # Processor time per request, microseconds. "total" is client + model + sidecar.
    cpu = {}
    for name, u in used.items():
        if u["requests"]:
            per = {k: None if u[k] is None else u[k] / u["requests"] / 1000 for k in ("client", "model", "sidecar", "guard")}
            per["total"] = None if per["model"] is None or per["sidecar"] is None else per["client"] + per["model"] + per["sidecar"]
            per["requests"] = u["requests"]
            cpu[name] = per
    show = lambda v, sign="": "not measured" if v is None else ("%" + sign + ".0f") % v
    for name, _ in PATHS:
        t = times[name]
        if not t:
            print("  %-20s no result (%d failed rounds)" % (name, failed[name]))
            continue
        p50 = percentile(t, 0.5)
        print("  %-20s p50 %8.0f  p90 %8.0f  p99 %8.0f  (%4d requests)  added to direct at p50: %+8.0f%s"
              % (name, p50, percentile(t, 0.9), percentile(t, 0.99), len(t), p50 - base,
                 "   (%d failed rounds)" % failed[name] if failed[name] else ""))
    for name, _ in PATHS:
        if name in cpu:
            per, direct = cpu[name], cpu.get("direct", {}).get("total")
            extra = None if per["total"] is None or direct is None else per["total"] - direct
            print("  %-20s processor time per request: client %s + model %s + sidecar %s = %s  (added to direct: %s); inside the eBPF program: %s"
                  % (name, show(per["client"]), show(per["model"]), show(per["sidecar"]), show(per["total"]), show(extra, "+"), show(per["guard"])))
    results.append({"case": describe(case), "prompt": size, "reply": reply, "prompt_percent": case[2], "reply_percent": case[3],
                    "p50": {name: percentile(t, 0.5) for name, t in times.items() if t},
                    "p90": {name: percentile(t, 0.9) for name, t in times.items() if t},
                    "p99": {name: percentile(t, 0.99) for name, t in times.items() if t},
                    "started": started, "ended": time.time(), "windows": windows,
                    "requests": {name: len(t) for name, t in times.items()},
                    "cpu": cpu, "checks": checks, "failed": failed})
print("RESULT " + json.dumps(results))
