"""Reports how much processor time every process in this pod has used so far.

It runs as one more container in a pod whose containers share a process
namespace (shareProcessNamespace: true), so it can see the other containers'
processes. GET anything on port 9900 and it answers with JSON:

  [{"pid": 7, "name": "agentgateway", "args": "...", "ns": 123456789}, ...]

"ns" is the processor time of the whole process, all threads together, in
nanoseconds, read from the process's CPU-time clock. A benchmark reads this
before and after a piece of work and subtracts.
"""
import http.server, json, os, time

PORT = int(os.environ.get("PORT", "9900"))
TICK_NS = 1_000_000_000 // os.sysconf("SC_CLK_TCK")


def cpu_ns(pid):
    try:
        # The kernel's id for "CPU-time clock of process pid": ((~pid) << 3) | 2.
        return time.clock_gettime_ns(((~pid) << 3) | 2)
    except OSError:
        # Fall back to the coarser counters in /proc/PID/stat: user + system ticks.
        fields = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) * TICK_NS


def processes():
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            pid = int(entry)
            name = open("/proc/%d/comm" % pid).read().strip()
            args = open("/proc/%d/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            found.append({"pid": pid, "name": name, "args": args, "ns": cpu_ns(pid)})
        except (OSError, IndexError, ValueError):
            pass  # the process ended while we were reading it
    return found


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        reply = json.dumps(processes()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, fmt, *args):
        pass


print("processor-time reporter listening on port", PORT, flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
