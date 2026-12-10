#!/usr/bin/env python3
"""Serves the deck on this machine only and runs the vetted demo commands.

Usage:  python3 slides/serve.py [--port 8765]

What it does
  - Serves the deck on 127.0.0.1: slides/index.local.html if it exists (the
    deck with the event logo, which git ignores), else slides/index.html; and,
    read-only, results/report.html. The address is fixed in the code; there is
    no option for it.
  - Runs a demo command when the deck asks for it by id, and streams the
    command's output back to the deck.

Safety properties (also listed in slides/README.md)
  - A random token is made at start and printed once, inside the URL to open.
    Every request must carry it; without it the answer is 401.
  - The only commands that can run are the entries of commands.json. The
    browser sends an id; it cannot send a command, an argument or a variable.
  - Commands are started from argument lists, never through a shell, in the
    repository root, with a small fixed environment plus the variables of the
    entry, which must be on ENV_ALLOWLIST.
  - One command at a time; each has a time limit; "stop" ends the command and
    everything it started.
  - Requests with a foreign Origin or Host header are refused.
  - Every run is written to slides/runner.log, which git ignores.

Only the Python standard library is used.
"""
import argparse
import hmac
import http.server
import json
import os
import re
import secrets
import select
import shlex
import signal
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
BIND_ADDRESS = "127.0.0.1"          # loopback only; deliberately not configurable
DEFAULT_PORT = 8765
KUBECTL_CONTEXT = "kind-edge-dlp"   # kubectl entries must name this context and may only "get"
ENV_ALLOWLIST = ("MATRIX", "MODELS", "MATRIX_REQUESTS", "SAMPLE_SECONDS", "PROJECT", "LOCATION", "MODEL")
ENV_VALUE = re.compile(r"^[A-Za-z0-9_.:,-]{1,100}$")
INHERITED_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "KUBECONFIG", "DOCKER_HOST", "XDG_RUNTIME_DIR", "CLOUDSDK_CONFIG", "CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_CORE_PROJECT", "CLOUDSDK_PYTHON")
COMMAND_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
ENTRY_KEYS = {"id", "title", "phase", "argv", "env", "timeout_seconds"}
MAX_TIMEOUT = 900                   # seconds
MAX_OUTPUT = 4 << 20                # bytes kept per run for the deck; the log file gets everything
MAX_BODY = 1024                     # bytes of a request body
POLL_SECONDS = 15                   # how long an output request waits for new output
KILL_GRACE = 3                      # seconds between "terminate" and "kill"


# ---------------------------------------------------------------- commands.json

def inside(root, path):
    """The real path of root/path, if it is a file below root; else None."""
    if os.path.isabs(path) or ".." in path.replace("\\", "/").split("/"):
        return None
    real_root = os.path.realpath(root)
    real = os.path.realpath(os.path.join(real_root, path))
    if os.path.commonpath([real_root, real]) != real_root or not os.path.isfile(real):
        return None
    return real


def check_entry(entry, root):
    """Raises ValueError if an entry of commands.json is not acceptable."""
    if not isinstance(entry, dict) or set(entry) - ENTRY_KEYS:
        raise ValueError("an entry may only have the keys %s" % ", ".join(sorted(ENTRY_KEYS)))
    cid = entry.get("id")
    if not isinstance(cid, str) or not COMMAND_ID.match(cid):
        raise ValueError("id must be lower-case letters, digits and '-' (at most 40): %r" % (cid,))
    for key in ("title", "phase"):
        if not isinstance(entry.get(key), str) or not 0 < len(entry[key]) <= 120:
            raise ValueError("%s: %s must be a short text" % (cid, key))
    argv = entry.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and 0 < len(a) <= 300 and "\0" not in a and "\n" not in a for a in argv):
        raise ValueError("%s: argv must be a list of one-line texts" % cid)
    timeout = entry.get("timeout_seconds")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError("%s: timeout_seconds must be a whole number from 1 to %d" % (cid, MAX_TIMEOUT))
    env = entry.get("env", {})
    if not isinstance(env, dict):
        raise ValueError("%s: env must be an object" % cid)
    for name, value in env.items():
        if name not in ENV_ALLOWLIST:
            raise ValueError("%s: variable %s is not on the allowlist (%s)" % (cid, name, ", ".join(ENV_ALLOWLIST)))
        if not isinstance(value, str) or not ENV_VALUE.match(value):
            raise ValueError("%s: value of %s has characters that are not allowed" % (cid, name))
    program = argv[0]
    if program == "kubectl":
        if argv[1:4] != ["--context", KUBECTL_CONTEXT, "get"]:
            raise ValueError("%s: a kubectl entry must start with: kubectl --context %s get" % (cid, KUBECTL_CONTEXT))
    elif program == "python3":
        if len(argv) < 2 or inside(root, argv[1]) is None:
            raise ValueError("%s: python3 must be followed by a script inside the repository" % cid)
    else:
        real = inside(root, program) if program.startswith("./") else None
        if real is None or not os.access(real, os.X_OK):
            raise ValueError("%s: the program must be kubectl, python3 or an executable script inside the repository, written as ./path" % cid)


def load_commands(path, root):
    """Reads commands.json and returns {id: entry}; raises ValueError on anything unexpected."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    entries = data.get("commands") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise ValueError('commands.json must be an object with a non-empty list "commands"')
    commands = {}
    for entry in entries:
        check_entry(entry, root)
        if entry["id"] in commands:
            raise ValueError("id used twice: %s" % entry["id"])
        commands[entry["id"]] = entry
    return commands


def display(entry):
    """The command as a person would type it in the repository root."""
    env = " ".join("%s=%s" % (k, shlex.quote(v)) for k, v in entry.get("env", {}).items())
    return (env + " " if env else "") + shlex.join(entry["argv"])


# ---------------------------------------------------------------- running a command

class Run:
    def __init__(self, number, entry):
        self.number, self.entry = number, entry
        self.state, self.code = "running", None
        self.started, self.ended = time.time(), None
        self.output = bytearray()
        self.dropped = False
        self.changed = threading.Condition()
        self.process = None
        self.wanted = None            # "stopped" or "timeout" once the run is being ended

    def summary(self):
        return {"run": self.number, "id": self.entry["id"], "state": self.state, "code": self.code,
                "elapsed": round((self.ended or time.time()) - self.started, 2)}


class Runner:
    def __init__(self, commands, root, log_path):
        self.commands, self.root, self.log_path = commands, root, log_path
        self.lock = threading.Lock()
        self.runs = {}
        self.current = None
        self.count = 0
        self.log_lock = threading.Lock()

    def log(self, text):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self.log_lock, open(self.log_path, "a", encoding="utf-8", errors="replace") as f:
            for line in text.splitlines() or [""]:
                f.write("%s %s\n" % (stamp, line))

    def start(self, command_id):
        """Starts a command. Returns (run, None) or (None, reason)."""
        entry = self.commands.get(command_id)
        if entry is None:
            return None, "unknown"
        with self.lock:
            if self.current is not None and self.current.state == "running":
                return None, "busy"
            self.count += 1
            run = Run(self.count, entry)
            env = {k: os.environ[k] for k in INHERITED_ENV if k in os.environ}
            env.update(entry.get("env", {}))
            self.log("run %d START id=%s command=%s" % (run.number, entry["id"], display(entry)))
            try:
                run.process = subprocess.Popen(entry["argv"], cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                               shell=False, close_fds=True, start_new_session=True)
            except OSError as e:
                run.state, run.code, run.ended = "failed", None, time.time()
                run.output += ("could not start: %s\n" % e).encode()
                self.log("run %d END state=failed could not start: %s" % (run.number, e))
            self.runs[run.number] = run
            for old in sorted(self.runs)[:-20]:      # keep the last 20 runs in memory
                del self.runs[old]
            self.current = run
        if run.process is not None:
            threading.Thread(target=self.pump, args=(run,), daemon=True).start()
        return run, None

    def end(self, run, reason):
        """Ends a running command and everything in its process group."""
        with run.changed:
            if run.state != "running" or run.wanted:
                return
            run.wanted = reason
        self.signal(run, signal.SIGTERM)
        later = threading.Timer(KILL_GRACE, self.signal, args=(run, signal.SIGKILL))
        later.daemon = True
        later.start()

    @staticmethod
    def signal(run, sig):
        try:
            os.killpg(run.process.pid, sig)   # the command is the leader of its own process group
        except (ProcessLookupError, PermissionError):
            pass

    def pump(self, run):
        """Copies the command's output into the run and the log until the command ends."""
        fd = run.process.stdout.fileno()
        deadline = time.monotonic() + run.entry["timeout_seconds"]
        partial = b""
        exited_at = None
        while True:
            ready, _, _ = select.select([fd], [], [], 0.2)
            chunk = os.read(fd, 65536) if ready else None
            if chunk:
                with run.changed:
                    room = MAX_OUTPUT - len(run.output)
                    if room > 0:
                        run.output += chunk[:room]
                    if len(chunk) > room and not run.dropped:
                        run.dropped = True
                        run.output += b"\n[more output than the deck keeps; the rest is in the runner log]\n"
                    run.changed.notify_all()
                lines = (partial + chunk).split(b"\n")
                partial = lines.pop()
                if lines:
                    self.log("\n".join("run %d | %s" % (run.number, l.decode("utf-8", "replace").rstrip("\r")) for l in lines))
            elif chunk == b"":
                break                                   # everything that held the output has ended
            if run.wanted is None and time.monotonic() > deadline:
                self.end(run, "timeout")
            if run.process.poll() is not None:          # the command itself has ended;
                exited_at = exited_at or time.monotonic()
                if not ready and time.monotonic() - exited_at > 1.0:
                    break                               # something it left behind still holds the output: stop reading
        code = run.process.wait()
        if partial:
            self.log("run %d | %s" % (run.number, partial.decode("utf-8", "replace")))
        with run.changed:
            run.code, run.ended = code, time.time()
            run.state = run.wanted or ("succeeded" if code == 0 else "failed")
            if run.wanted == "timeout":
                run.output += ("\n[stopped: the time limit of %d s was reached]\n" % run.entry["timeout_seconds"]).encode()
            elif run.wanted == "stopped":
                run.output += b"\n[stopped on request]\n"
            run.changed.notify_all()
        self.log("run %d END state=%s exit=%s seconds=%.1f" % (run.number, run.state, code, run.ended - run.started))

    def shutdown(self):
        run = self.current
        if run is not None and run.state == "running":
            self.signal(run, signal.SIGTERM)
            time.sleep(0.5)
            self.signal(run, signal.SIGKILL)


def deck_file():
    """The deck to serve: the local build with the logo if there is one, else the file that is in git."""
    local = os.path.join(HERE, "index.local.html")
    return local if os.path.isfile(local) else os.path.join(HERE, "index.html")


def text_from(output, offset, finished):
    """Output from a byte offset as text, without cutting a character in half."""
    data = bytes(output[offset:])
    if not finished:
        for cut in range(0, min(4, len(data) + 1)):
            try:
                piece = data[:len(data) - cut].decode("utf-8")
                return piece, offset + len(data) - cut
            except UnicodeDecodeError:
                continue
    return data.decode("utf-8", "replace"), offset + len(data)


# ---------------------------------------------------------------- HTTP

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "deck"
    sys_version = ""

    def log_message(self, fmt, *args):   # the default would print request lines, which can hold the token
        pass

    # -- answers
    def send(self, status, body, content_type="application/json", extra=()):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, reason):
        self.close_connection = True      # a refused request may have an unread body; do not reuse the connection
        self.send(status, {"error": reason}, extra=[("Connection", "close")])

    # -- checks that every request must pass
    def allowed(self, query):
        port = self.server.server_address[1]
        hosts = ("127.0.0.1:%d" % port, "localhost:%d" % port)
        if self.headers.get("Host") not in hosts:
            self.refuse(403, "this host name is not served")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in tuple("http://" + h for h in hosts):
            self.refuse(403, "requests from another origin are refused")
            return False
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            # A link that is clicked in another page or application arrives as a navigation from
            # another site. Opening one of the two pages that way is allowed: it still needs the
            # token, and reading a page starts nothing. The run interface stays closed to other sites.
            page_visit = (self.command == "GET" and not self.path.startswith("/api/")
                          and self.headers.get("Sec-Fetch-Mode") == "navigate"
                          and self.headers.get("Sec-Fetch-Dest") == "document")
            if not page_visit:
                self.refuse(403, "requests from another site are refused")
                return False
        given = self.headers.get("X-Deck-Token")
        if given is None and not self.path.startswith("/api/"):
            given = (query.get("token") or [None])[0]     # pages may carry the token in the URL; the API may not
        if given is None or not hmac.compare_digest(given.encode(), self.server.token.encode()):
            self.refuse(401, "token missing or wrong")
            return False
        return True

    def page(self, path, policy):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self.refuse(404, "not found")
            return
        self.send(200, body, "text/html; charset=utf-8", [("Content-Security-Policy", policy)])

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        if not self.allowed(query):
            return
        runner = self.server.runner
        if url.path in ("/", "/index.html"):
            self.page(deck_file(),
                      "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        elif url.path == "/report.html":
            self.page(os.path.join(runner.root, "results", "report.html"),
                      "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        elif url.path == "/api/commands":
            self.send(200, {"commands": [{"id": e["id"], "title": e["title"], "phase": e["phase"], "display": display(e),
                                          "timeout_seconds": e["timeout_seconds"]} for e in runner.commands.values()]})
        elif url.path == "/api/status":
            run = runner.current
            self.send(200, {"run": run.summary() if run else None})
        elif url.path == "/api/output":
            try:
                run = runner.runs[int((query.get("run") or [""])[0])]
                offset = max(0, int((query.get("offset") or ["0"])[0]))
            except (KeyError, ValueError):
                self.refuse(404, "no such run")
                return
            with run.changed:
                run.changed.wait_for(lambda: len(run.output) > offset or run.state != "running", timeout=POLL_SECONDS)
                data, new_offset = text_from(run.output, offset, run.state != "running")
                answer = run.summary()
            answer.update({"data": data, "offset": new_offset})
            self.send(200, answer)
        else:
            self.refuse(404, "not found")

    def do_POST(self):
        url = urllib.parse.urlsplit(self.path)
        if not self.allowed({}):
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY or (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            self.refuse(400, "a small JSON body is expected")
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            self.refuse(400, "a JSON object is expected")
            return
        runner = self.server.runner
        if url.path == "/api/run":
            command_id = body.get("id")
            if set(body) != {"id"} or not isinstance(command_id, str) or not COMMAND_ID.match(command_id):
                self.refuse(400, "send only the id of a command")
                return
            run, reason = runner.start(command_id)
            if reason == "unknown":
                self.refuse(404, "this id is not in commands.json")
            elif reason == "busy":
                self.refuse(409, "another command is running")
            else:
                self.send(200, run.summary())
        elif url.path == "/api/stop":
            run = runner.runs.get(body.get("run")) if isinstance(body.get("run"), int) else None
            if run is None:
                self.refuse(404, "no such run")
                return
            runner.end(run, "stopped")
            self.send(200, run.summary())
        else:
            self.refuse(404, "not found")

    def other(self):
        self.refuse(405, "only GET and POST are served")

    do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = other


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="Serve the deck on 127.0.0.1 and run the demo commands of commands.json.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port on 127.0.0.1 (default %d)" % DEFAULT_PORT)
    parser.add_argument("--commands", default=os.path.join(HERE, "commands.json"), help="the list of commands that may run (default: commands.json next to this file)")
    parser.add_argument("--root", default=os.path.dirname(HERE), help="working directory of the commands (default: the repository root)")
    parser.add_argument("--log", default=os.path.join(HERE, "runner.log"), help="where runs are logged (default: slides/runner.log, ignored by git)")
    args = parser.parse_args()
    root = os.path.realpath(args.root)
    try:
        commands = load_commands(args.commands, root)
    except (OSError, ValueError) as e:
        sys.exit("commands.json refused: %s" % e)
    runner = Runner(commands, root, args.log)
    server = Server((BIND_ADDRESS, args.port), Handler)
    server.runner = runner
    server.token = secrets.token_urlsafe(32)
    print("Open the deck:  http://%s:%d/?token=%s" % (BIND_ADDRESS, args.port, server.token))
    print("Deck file: %s" % os.path.basename(deck_file()))
    print("Commands that can run (%d): %s" % (len(commands), ", ".join(commands)))
    print("Working directory of the commands: %s" % root)
    print("Runs are logged to: %s" % args.log)
    print("Stop with Ctrl-C.", flush=True)
    runner.log("server START port=%d commands=%s" % (args.port, ",".join(commands)))

    def on_terminate(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_terminate)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runner.shutdown()
        server.server_close()
        runner.log("server STOP")


if __name__ == "__main__":
    main()
