"""A minimal stand-in for a node-local egress gateway to a cloud model.

Pods send it plain HTTP on port 8080 (a port the eBPF guard watches). It
forwards every POST, path and body unchanged, to UPSTREAM over HTTPS, adds
"Authorization: Bearer <token>" with the token read from TOKEN_FILE on every
request, and hands the answer back unchanged. Only the hop between the pod
and this gateway is plain text, and that is the hop the guard inspects.

Environment: PORT (8080), UPSTREAM (https://aiplatform.googleapis.com),
TOKEN_FILE (/secrets/token; no header is added if the file does not exist),
SHOW_BODIES (1: print the first 400 bytes of every request body as it arrived
here, to show what the guard left of it; meant for demonstrations only).
"""
import http.server, os, urllib.error, urllib.request

PORT = int(os.environ.get("PORT", "8080"))
UPSTREAM = os.environ.get("UPSTREAM", "https://aiplatform.googleapis.com").rstrip("/")
TOKEN_FILE = os.environ.get("TOKEN_FILE", "/secrets/token")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if os.environ.get("SHOW_BODIES") == "1":
            print("arrived at the gateway: " + body[:400].decode("utf-8", "replace"), flush=True)
        headers = {"Content-Type": self.headers.get("Content-Type", "application/json")}
        if os.path.exists(TOKEN_FILE):
            headers["Authorization"] = "Bearer " + open(TOKEN_FILE).read().strip()
        try:
            with urllib.request.urlopen(urllib.request.Request(UPSTREAM + self.path, data=body, headers=headers), timeout=120) as r:
                status, kind, answer = r.status, r.headers.get("Content-Type", "application/json"), r.read()
        except urllib.error.HTTPError as e:
            status, kind, answer = e.code, e.headers.get("Content-Type", "application/json"), e.read()
        except Exception as e:
            status, kind, answer = 502, "text/plain", ("gateway could not reach %s: %r" % (UPSTREAM, e)).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, fmt, *args):
        pass


print("gateway listening on port %d, forwarding to %s" % (PORT, UPSTREAM), flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
