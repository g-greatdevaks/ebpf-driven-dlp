"""Stand-in for a model server, for repeatable tests and benchmarks.

It answers POST /v1/chat/completions in the OpenAI chat format without running
a model. The last user message may begin with directives that shape the reply:

  reply_bytes=N     the reply text is N bytes long
  reply_secrets=K   K pieces of sensitive data are spread through the reply
  reply_density=P   instead of K pieces: P percent of the reply is sensitive data
  echo=1            the reply text is the user message exactly as it arrived

It listens on every port named in PORTS (default "8080,8081,9000"), so that the
same process can be reached on ports that a kernel guard watches and on one
that nothing watches.
"""
import http.server, json, os, re, threading

WORDS = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor".split()
SECRETS = ["4111 1111 1111 1111", "john.doe@example.com", "123-45-6789", "+81 90 1234 5678",
           "AIzaSyA1234567890abcdefghijklmnopqrstuv"]
DENSE = SECRETS[:3]  # the three kinds the benchmark client counts
CACHE = {}  # replies already built, so that building one does not show up in the timings


def spread(n, secrets):
    """n bytes of words with the given number of secrets spread evenly."""
    words, size, i = [], 0, 0
    step = n // (secrets + 1) if secrets else n + 1
    placed, next_at = 0, step
    while size < n:
        if placed < secrets and size >= next_at:
            w = SECRETS[placed % len(SECRETS)]
            placed += 1
            next_at += step
        else:
            w = WORDS[i % len(WORDS)]
            i += 1
        words.append(w)
        size += len(w) + 1
    return " ".join(words)


def dense(n, percent):
    """n bytes of which about `percent` percent are sensitive data."""
    words, size, secret, i, k = [], 0, 0, 0, 0
    while size < n:
        if secret * 100 < percent * (size + 1):
            w = DENSE[k % len(DENSE)]
            k += 1
            secret += len(w)
        else:
            w = WORDS[i % len(WORDS)]
            i += 1
        words.append(w)
        size += len(w) + 1
    return " ".join(words)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            request = json.loads(body)
            user = [m for m in request.get("messages", []) if m.get("role") == "user"][-1]["content"]
            if not isinstance(user, str):
                user = json.dumps(user)
        except Exception as e:  # not JSON, or no user message: say what arrived
            request, user = {}, "unreadable request: %s" % e
        head = user[:200]
        number = lambda name, default: int(m.group(1)) if (m := re.search(name + r"=(\d+)", head)) else default
        key = None
        if re.search(r"echo=1", head):
            text = user
        else:
            size, secrets, percent = number("reply_bytes", 32), number("reply_secrets", 0), number("reply_density", 0)
            key = (request.get("model", "mock"), len(user) // 4, size, secrets, percent)
            if key in CACHE:
                text = ""
            else:
                text = dense(size, percent) if percent else spread(size, secrets)
        reply = CACHE.get(key) or json.dumps({
            "id": "chatcmpl-mock", "object": "chat.completion", "created": 0,
            "model": request.get("model", "mock"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": len(user) // 4, "completion_tokens": len(text) // 4,
                      "total_tokens": (len(user) + len(text)) // 4},
        }).encode()
        if key is not None:
            CACHE[key] = reply
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, fmt, *args):
        pass


ports = [int(p) for p in os.environ.get("PORTS", "8080,8081,9000").split(",")]
for port in ports[1:]:
    threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever, daemon=True).start()
print("mock model listening on ports", ports, flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", ports[0]), Handler).serve_forever()
