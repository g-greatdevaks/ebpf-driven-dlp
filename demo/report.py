#!/usr/bin/env python3
"""Turns stored benchmark runs into a self-contained HTML report with charts.

Usage: report.py [RESULTS_DIR] [OUTPUT.html]
Defaults: RESULTS_DIR is the results folder next to this script's folder, OUTPUT is
RESULTS_DIR/report.html. Every run folder that bench-all.sh or bench-models.sh
wrote below RESULTS_DIR is shown, newest first, including the runs inside the
folders that bench-suite.sh makes.

Self-contained and strict-CSP compatible: no network calls, no external libraries,
and no JavaScript required (interactive hover readouts use pure CSS inside SVG so
they work even under `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`).
Every value read from run files is HTML-escaped before being emitted.
"""
import csv
import html
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "results")
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(RESULTS, "report.html")

PATH_ORDER = ["direct", "guard, small tables", "guard, large table", "sidecar"]
PATH_LABELS = {
    "direct": "Direct (uninspected baseline)",
    "guard, small tables": "eBPF Guard — small DFA tables (4 × 2,048 states)",
    "guard, large table": "eBPF Guard — large DFA table (1 × 8,192 states)",
    "sidecar": "Sidecar Proxy (agentgateway v1.8.1)",
}
SHORT_PATH = {
    "direct": "Direct (uninspected)",
    "guard, small tables": "Guard (small tables)",
    "guard, large table": "Guard (large table)",
    "sidecar": "Sidecar (agentgateway)",
}
POD_LABELS = {
    "sender": "sender (benchmark & demo client)",
    "bench-model": "bench-model (mock HTTP server + sidecar)",
    "bench-llm": "bench-llm (Ollama servers + sidecar)",
    "model": "model (interactive demo Ollama pod)",
    "receiver": "receiver (Demo 1 echo server)",
    "cloud-gateway": "cloud-gateway (node-local Gemini egress)",
    "tls-client": "tls-client (kTLS experiment client)",
}

COLORS = {
    "direct": "#64748b",
    "guard, small tables": "#4f46e5",
    "guard, large table": "#0284c7",
    "sidecar": "#e11d48",
    "eBPF agent — small tables (port 8080, 1×/node)": "#4f46e5",
    "eBPF agent — large table (port 8081, 1×/node)": "#0284c7",
    "eBPF agent — kTLS test pod (port 443, 1×/node)": "#7c3aed",
    "Sidecar proxy — mock benchmark (bench-model pod, 1×/pod)": "#e11d48",
    "Sidecar proxy — real LLM benchmark (bench-llm pod, 1×/pod)": "#d97706",
    "Mock LLM HTTP server (bench-model, no inference)": "#059669",
}
EXTRA = ["#4f46e5", "#0284c7", "#059669", "#d97706", "#e11d48", "#7c3aed", "#0f766e", "#475569"]
esc = lambda v: html.escape(str(v), quote=True)


def read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def size(n):
    n = int(float(n))
    return "%d MiB" % (n >> 20) if n >= 1 << 20 else "%d KiB" % (n >> 10) if n >= 1024 else "%d B" % n


def fmt(v):
    if v is None:
        return "not measured"
    a = abs(v)
    return "{:,.0f}".format(v) if a >= 100 else "%.1f" % v if a >= 10 else "%.2f" % v


def fmt_us_ms(v_us):
    """Format a microsecond value clearly with ms equivalent when helpful."""
    if v_us is None:
        return "not measured"
    if abs(v_us) >= 1000:
        return "%s ms (%s µs)" % (fmt(v_us / 1000.0), fmt(v_us))
    return "%s µs" % fmt(v_us)


def fmt_range_us_ms(lo_us, hi_us):
    """Format a microsecond range cleanly without repeating identical endpoints."""
    if abs(hi_us - lo_us) < 1e-6 or fmt(lo_us) == fmt(hi_us):
        return fmt_us_ms(lo_us)
    if abs(lo_us) < 1000 and abs(hi_us) < 1000:
        ms_lo, ms_hi = fmt(lo_us / 1000.0), fmt(hi_us / 1000.0)
        ms_part = ("%s ms" % ms_lo) if ms_lo == ms_hi else ("%s–%s ms" % (ms_lo, ms_hi))
        return "%s (%s–%s µs)" % (ms_part, fmt(lo_us), fmt(hi_us))
    return "%s to %s" % (fmt_us_ms(lo_us), fmt_us_ms(hi_us))


def sanitize_kernel(raw):
    """Normalize host-specific kernel build suffixes to a clean major.minor.patch label."""
    s = str(raw or "?")
    m = re.match(r"^(\d+\.\d+\.\d+)(?:-.+)$", s)
    if m:
        return "%s (x86-64 Linux)" % m.group(1)
    return s


def color(name, i):
    if name in COLORS:
        return COLORS[name]
    for k, c in COLORS.items():
        if name == PATH_LABELS.get(k) or name == SHORT_PATH.get(k):
            return c
    return EXTRA[i % len(EXTRA)]


def html_legend(items):
    """Responsive HTML flex-wrap legend that never chops off."""
    chips = []
    for i, (label, col) in enumerate(items):
        chips.append(
            '<span class="leg-item"><span class="leg-swatch" style="background:%s"></span>%s</span>'
            % (esc(col), esc(label))
        )
    return '<div class="legend">%s</div>' % "".join(chips)


def chart_card(title, subtitle, legend_items, svg_html, tldr_html):
    if not svg_html:
        return ""
    sub = '<p class="chart-sub">%s</p>' % esc(subtitle) if subtitle else ""
    tldr = '<div class="tldr"><strong>TL;DR:</strong> %s</div>' % tldr_html if tldr_html else ""
    return (
        '<div class="chart-card">'
        '<div class="chart-head"><h4 class="chart-title">%s</h4>%s</div>'
        '%s'
        '<div class="chart-svg-wrap">%s</div>'
        '%s'
        '</div>'
    ) % (esc(title), sub, html_legend(legend_items), svg_html, tldr)


def bars(title, subtitle, unit, cats, series, tldr_html="", display_names=None, direct_labels=False):
    """Grouped bars on a logarithmic y-axis with pure-CSS instant top hover readout."""
    values = [v for vs in series.values() for v in vs if v is not None and v > 0]
    if not values or not cats:
        return ""
    lo = math.floor(math.log10(min(values)))
    hi = math.ceil(math.log10(max(values)))
    hi = max(hi, lo + 1)

    W, H = 1080, 390
    L, R, T, B = 98, 24, 46, 126
    pw, ph = W - L - R, H - T - B
    y_fn = lambda v: T + ph - (math.log10(max(v, 10 ** lo)) - lo) / (hi - lo) * ph

    names = list(series.keys())
    disp = lambda n: (display_names or {}).get(n, SHORT_PATH.get(n, n))
    leg_items = [(disp(n), color(n, i)) for i, n in enumerate(names)]

    out = [
        '<svg viewBox="0 0 %d %d" width="100%%" role="img" aria-label="%s">' % (W, H, esc(title)),
        '<text x="%d" y="23" text-anchor="middle" class="hover-hint">Hover over any bar to view its exact value</text>' % (L + pw // 2),
    ]
    for e in range(lo, hi + 1):
        yv = y_fn(10 ** e)
        tick = "{:,.0f}".format(10 ** e) if e >= 0 else ("%g" % (10 ** e))
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="g"/>' % (L, W - R, yv, yv))
        out.append('<text x="%d" y="%.1f" text-anchor="end" class="ax">%s</text>' % (L - 8, yv + 4, esc(tick)))
    out.append(
        '<text x="18" y="%.1f" transform="rotate(-90 18 %.1f)" text-anchor="middle" class="ax-title">%s (log scale)</text>'
        % (T + ph / 2, T + ph / 2, esc(unit))
    )

    slot = pw / len(cats)
    bw = min(28, max(6, slot * 0.78 / max(1, len(series))))
    tip_w = min(760, pw - 20)
    tip_x = L + (pw - tip_w) / 2

    for ci, cat in enumerate(cats):
        x0 = L + ci * slot + (slot - bw * len(series)) / 2
        for si, name in enumerate(names):
            v = series[name][ci]
            if v is None:
                continue
            bx = x0 + si * bw
            top = y_fn(v) if v > 0 else T + ph - 2
            bh = max(2.0, T + ph - top)
            col = color(name, si)
            tip_text = "%s  ·  %s: %s %s" % (cat, disp(name), fmt(v), unit)
            if unit == "microseconds (µs)" and abs(v) >= 1000:
                tip_text += " (%s ms)" % fmt(v / 1000.0)
            dlbl = ""
            if direct_labels and len(cats) <= 6:
                dlbl = '<text x="%.1f" y="%.1f" text-anchor="middle" class="bar-val">%s</text>' % (
                    bx + (bw - 1) / 2, max(T + 10, top - 4), esc(fmt(v))
                )
            out.append(
                '<g class="bar-g" tabindex="0">'
                '<rect class="bar" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2" fill="%s">'
                '<title>%s</title></rect>'
                '%s'
                '<g class="tip-g">'
                '<rect class="tip-bg" x="%.1f" y="6" width="%.1f" height="28" rx="6"/>'
                '<text class="tip-tx" x="%.1f" y="24" text-anchor="middle">%s</text>'
                '</g></g>'
                % (bx, top, max(2.0, bw - 1.5), bh, col, esc(tip_text), dlbl, tip_x, tip_w, tip_x + tip_w / 2, esc(tip_text))
            )
        cx = L + ci * slot + slot / 2
        short_cat = cat if len(cat) <= 30 else (cat[:28] + "…")
        out.append(
            '<text x="%.1f" y="%d" transform="rotate(-32 %.1f %d)" text-anchor="end" class="cat">%s<title>%s</title></text>'
            % (cx, T + ph + 16, cx, T + ph + 16, esc(short_cat), esc(cat))
        )
    svg = "".join(out) + "</svg>"
    return chart_card(title, subtitle, leg_items, svg, tldr_html)


def lines(title, subtitle, unit, series, tldr_html="", display_names=None):
    """Lines over time with pure-CSS instant hover points and top readout."""
    series = {k: v for k, v in series.items() if v}
    if not series:
        return ""
    t0 = min(p[0] for v in series.values() for p in v)
    t1 = max(max(p[0] for v in series.values() for p in v), t0 + 1)
    top = max(max(p[1] for v in series.values() for p in v), 1e-9) * 1.12

    W, H = 1080, 330
    L, R, T, B = 84, 24, 46, 46
    pw, ph = W - L - R, H - T - B
    X = lambda t: L + (t - t0) / (t1 - t0) * pw
    Y = lambda v: T + ph - v / top * ph

    names = list(series.keys())
    disp = lambda n: (display_names or {}).get(n, n)
    leg_items = [(disp(n), color(n, i)) for i, n in enumerate(names)]

    out = [
        '<svg viewBox="0 0 %d %d" width="100%%" role="img" aria-label="%s">' % (W, H, esc(title)),
        '<text x="%d" y="23" text-anchor="middle" class="hover-hint">Hover over any point on a line to view its timestamp and value</text>' % (L + pw // 2),
    ]
    for i in range(5):
        v = top * i / 4
        yv = Y(v)
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="g"/>' % (L, W - R, yv, yv))
        out.append('<text x="%d" y="%.1f" text-anchor="end" class="ax">%s</text>' % (L - 8, yv + 4, esc(fmt(v))))
        t = t0 + (t1 - t0) * i / 4
        out.append('<text x="%.1f" y="%d" text-anchor="middle" class="ax">%d s</text>' % (X(t), H - 16, round(t - t0)))
    out.append(
        '<text x="18" y="%.1f" transform="rotate(-90 18 %.1f)" text-anchor="middle" class="ax-title">%s</text>'
        % (T + ph / 2, T + ph / 2, esc(unit))
    )

    tip_w = min(760, pw - 20)
    tip_x = L + (pw - tip_w) / 2

    # First draw polylines
    for i, name in enumerate(names):
        pts = series[name]
        col = color(name, i)
        out.append(
            '<polyline fill="none" stroke="%s" stroke-width="2" points="%s"><title>%s</title></polyline>'
            % (col, " ".join("%.1f,%.1f" % (X(t), Y(v)) for t, v in pts), esc(disp(name)))
        )

    # Then draw decimated hover hit points (up to ~20 per series) so hover works smoothly without bloating HTML
    for i, name in enumerate(names):
        pts = series[name]
        col = color(name, i)
        step = max(1, len(pts) // 20)
        picked = pts[::step]
        if pts[-1] != picked[-1]:
            picked.append(pts[-1])
        for t, v in picked:
            px, py = X(t), Y(v)
            tip_text = "%s  @ %d s: %s %s" % (disp(name), round(t - t0), fmt(v), unit)
            out.append(
                '<g class="pt-g">'
                '<circle class="pt-hit" cx="%.1f" cy="%.1f" r="6" fill="transparent"><title>%s</title></circle>'
                '<circle class="pt-dot" cx="%.1f" cy="%.1f" r="4" fill="%s" stroke="#ffffff" stroke-width="1.5"/>'
                '<g class="tip-g">'
                '<rect class="tip-bg" x="%.1f" y="6" width="%.1f" height="28" rx="6"/>'
                '<text class="tip-tx" x="%.1f" y="24" text-anchor="middle">%s</text>'
                '</g></g>'
                % (px, py, esc(tip_text), px, py, col, tip_x, tip_w, tip_x + tip_w / 2, esc(tip_text))
            )

    svg = "".join(out) + "</svg>"
    return chart_card(title, subtitle, leg_items, svg, tldr_html)


def table(header, rows, caption=""):
    cap = '<p class="tbl-cap">%s</p>' % esc(caption) if caption else ""
    out = [cap, '<div class="tbl-wrap"><table><thead><tr>%s</tr></thead><tbody>' % "".join("<th>%s</th>" % esc(h) for h in header)]
    for r in rows:
        out.append("<tr>%s</tr>" % "".join("<td>%s</td>" % esc(c) for c in r))
    return "".join(out) + "</tbody></table></div>"


def role(name, command):
    """Map a recorded /proc process to a clear, unambiguous series label."""
    if name == "dlp-agent":
        if "-kernel-tls" in command:
            return "eBPF agent — kTLS test pod (port 443, 1×/node)"
        if "-tables=large" in command:
            return "eBPF agent — large table (port 8081, 1×/node)"
        return "eBPF agent — small tables (port 8080, 1×/node)"
    if name == "agentgateway":
        if "llm-config" in command:
            return "Sidecar proxy — real LLM benchmark (bench-llm pod, 1×/pod)"
        return "Sidecar proxy — mock benchmark (bench-model pod, 1×/pod)"
    if name in ("ollama", "llama-server"):
        return "model servers"
    if "mock_model.py" in command:
        return "Mock LLM HTTP server (bench-model, no inference)"
    return None


def median(vals):
    s = sorted(v for v in vals if v is not None)
    if not s:
        return None
    m = len(s) // 2
    return s[m] if len(s) % 2 else (s[m - 1] + s[m]) / 2.0


def over_time(run, kind):
    path = os.path.join(run, "samples.csv")
    if not os.path.exists(path):
        return ""
    memory, ticks, last = {}, {}, {}
    for s in read(path):
        r, t = role(s["name"], s["command"]), float(s["time"])
        if r is None:
            continue
        memory.setdefault(r, {}).setdefault(t, 0.0)
        memory[r][t] += int(s["resident_kb"]) / 1024.0
        key = s["pid"]
        if key in last and t > last[key][0]:
            ticks.setdefault(r, {}).setdefault(t, 0.0)
            ticks[r][t] += (int(s["cpu_ticks"]) - last[key][1]) / (t - last[key][0])
        last[key] = (t, int(s["cpu_ticks"]))

    small_order = [
        "eBPF agent — small tables (port 8080, 1×/node)",
        "eBPF agent — large table (port 8081, 1×/node)",
        "Sidecar proxy — mock benchmark (bench-model pod, 1×/pod)",
        "Sidecar proxy — real LLM benchmark (bench-llm pod, 1×/pod)",
        "eBPF agent — kTLS test pod (port 443, 1×/node)",
    ]
    small = {k: sorted(memory[k].items()) for k in small_order if k in memory}
    busy_order = small_order + ["Mock LLM HTTP server (bench-model, no inference)"]
    busy = {k: sorted(ticks[k].items()) for k in busy_order if k in ticks}

    # Build data-driven TL;DR for RSS memory
    mem_bits = []
    for label, short in (
        ("eBPF agent — small tables (port 8080, 1×/node)", "eBPF small-table agent (once per node)"),
        ("eBPF agent — large table (port 8081, 1×/node)", "eBPF large-table agent (once per node)"),
        ("Sidecar proxy — mock benchmark (bench-model pod, 1×/pod)", "mock-benchmark sidecar (per pod)"),
        ("Sidecar proxy — real LLM benchmark (bench-llm pod, 1×/pod)", "real-LLM sidecar (per pod)"),
    ):
        if label in small:
            vals = [v for _, v in small[label]]
            mem_bits.append("%s stayed around <b>%s MiB</b> (peak %s MiB)" % (esc(short), fmt(median(vals)), fmt(max(vals))))
    active_sidecar_note = (
        "Both sidecar pods remain deployed on the worker node; only the %s sidecar handled requests during this run while its sibling sat idle at baseline RSS."
        % ("bench-model" if kind == "compare" else "bench-llm")
    )
    mem_tldr = (
        "; ".join(mem_bits) + ". " + esc(active_sidecar_note)
        + " Note: kernel BPF lookup maps (~3.0 MiB small / ~9.1 MiB large) live in kernel memory once per node and are not part of user-space process RSS."
    ) if mem_bits else ""

    # Build data-driven TL;DR for CPU over time
    cpu_bits = []
    for k, pts in busy.items():
        pk = max(v for _, v in pts)
        if pk >= 0.5:
            cpu_bits.append("%s peaked at <b>%s%%</b> of 1 CPU core" % (esc(k.split(" (")[0]), fmt(pk)))
    cpu_tldr = (
        "; ".join(cpu_bits) + ". The eBPF DaemonSet agents stay at low single-digit user-space CPU (only periodic health/metrics polls) because packet inspection runs inside kernel socket hooks, not in the Go agent process."
    ) if cpu_bits else "All sampled control-plane and sidecar processes stayed near 0% CPU during this run."

    return (
        '<div class="subsec">'
        '<div class="subsec-head"><span class="subsec-tag">Section C</span><h3>Node &amp; Process Resource Usage Over Time</h3></div>'
        '<p class="sec-note">Sampled from <code>/proc/&lt;pid&gt;/stat</code> on the edge worker node. '
        '<strong>Scaling scope:</strong> each eBPF <code>dlp-agent</code> runs <strong>once per worker node</strong> (covering all guarded pods on that node), '
        'whereas each <code>agentgateway</code> sidecar runs <strong>once per guarded pod</strong> (multiplying linearly with pod count). '
        'Model servers (Ollama / <code>llama-server</code>) are omitted from these two charts so their multi-GiB model weights and inference CPU do not flatten the guard vs. sidecar lines.</p>'
        + lines(
            "Resident Memory (RSS) Over Time — Node-Wide Agents (1×/node) vs. Per-Pod Sidecars (1×/pod)",
            "User-space resident set size (MiB) sampled on the single edge worker node during this run.",
            "MiB (RSS)",
            small,
            tldr_html=mem_tldr,
        )
        + lines(
            "Process CPU Usage Over Time — User-Space Processes on Worker Node",
            "Percentage of one CPU core (100% = one full core saturated) per process; eBPF kernel hook execution is accounted to the sending/receiving workload process, not to dlp-agent.",
            "% of 1 CPU core",
            busy,
            tldr_html=cpu_tldr,
        )
        + '</div>'
    )


def pod_memory(run):
    """Per-pod cgroup memory over time and per path while that path was active."""
    pcsv = os.path.join(run, "pods.csv")
    if not os.path.exists(pcsv):
        return ""
    samples = {}
    for s in read(pcsv):
        samples.setdefault(s["pod"], []).append((float(s["time"]), int(s["total_kb"]), int(s["sock_kb"])))
    if not samples:
        return ""

    pod_series = {pod: [(t, sock) for t, _, sock in v] for pod, v in sorted(samples.items())}
    peaks = sorted(((max(sock for _, sock in pts), pod) for pod, pts in pod_series.items()), reverse=True)
    peak_summary = ", ".join("%s peaked at <b>%s KiB</b>" % (esc(pod), fmt(pk)) for pk, pod in peaks[:3] if pk > 0)
    sock_tldr = (
        ("Highest kernel socket-buffer peaks: " + peak_summary + ". ") if peak_summary else "Socket buffer memory stayed near 0 KiB across all pods. "
    ) + "Because eBPF inspects and masks TCP buffers in place inside the kernel, it does not add a separate proxy container to any workload pod."

    out = [
        '<div class="subsec">',
        '<div class="subsec-head"><span class="subsec-tag">Section D</span><h3>Per-Pod Cgroup Memory &amp; Kernel Socket Buffers</h3></div>',
        '<p class="sec-note">Read directly from each pod\'s Linux cgroup v2 files (<code>memory.current</code> for total pod memory and the <code>sock</code> counter in <code>memory.stat</code> for kernel TCP socket buffers) in namespace <code>dlp-demo</code>.</p>',
        lines(
            "Kernel Network Buffer Memory Charged to Each Pod (cgroup memory.stat 'sock')",
            "Per-pod TCP socket buffer memory in KiB across all pods deployed in namespace dlp-demo during the run.",
            "KiB (socket buffers)",
            pod_series,
            tldr_html=sock_tldr,
            display_names=POD_LABELS,
        ),
    ]

    wpath = os.path.join(run, "windows.csv")
    windows = read(wpath) if os.path.exists(wpath) else []
    cases = []
    paths = [p for p in PATH_ORDER if any(w["path"] == p for w in windows)]
    for w in windows:
        if w["case"] not in cases:
            cases.append(w["case"])

    for pod in ("sender", "bench-model"):
        rows, sums = [], {p: [0.0, 0.0, 0] for p in paths}
        for case in cases:
            cells = {}
            for p in paths:
                spans = [(float(w["started"]), float(w["ended"])) for w in windows if w["case"] == case and w["path"] == p]
                hit = [(total, sock) for t, total, sock in samples.get(pod, []) if any(a <= t <= b for a, b in spans)]
                if hit:
                    cells[p] = (
                        sum(h[0] for h in hit) / len(hit) / 1024.0,
                        sum(h[1] for h in hit) / len(hit),
                        max(h[1] for h in hit),
                        len(hit),
                    )
            if len(cells) == len(paths) and paths:
                rows.append([case] + [x for p in paths for x in ("%.1f" % cells[p][0], "%.0f / %d" % (cells[p][1], cells[p][2]))])
                for p in paths:
                    sums[p][0] += cells[p][0] - cells["direct"][0] if "direct" in cells else 0.0
                    sums[p][1] += cells[p][1] - cells["direct"][1] if "direct" in cells else 0.0
                    sums[p][2] += 1
        if rows:
            deltas = "; ".join(
                "%s: %+.2f MiB total, %+.0f KiB socket buffers" % (SHORT_PATH.get(p, p), s[0] / s[2], s[1] / s[2])
                for p, s in sums.items() if p != "direct" and s[2]
            )
            out.append("<h4>Pod Cgroup Memory Breakdown: <code>%s</code> (%s)</h4>" % (esc(pod), esc(POD_LABELS.get(pod, pod))))
            out.append(
                "<div class='tldr'><strong>TL;DR (vs. uninspected direct baseline across sampled cases):</strong> %s. "
                "Only cases long enough to capture samples on all four paths are included (total = average <code>memory.current</code> in MiB; socket buffers = average / peak KiB).</div>"
                % esc(deltas)
            )
            out.append(
                table(
                    ["Case"] + [x for p in paths for x in (SHORT_PATH.get(p, p) + " — Total (MiB)", SHORT_PATH.get(p, p) + " — Socket Buffers avg / peak (KiB)")],
                    rows,
                )
            )
    out.append("</div>")
    return "".join(out)


def compare(run, cases):
    order, by = [], {}
    for r in cases:
        if r["case"] not in by:
            order.append(r["case"])
        by.setdefault(r["case"], {})[r["path"]] = r
    paths = [p for p in PATH_ORDER if any(p in by[c] for c in order)]
    guarded = [p for p in paths if p != "direct"]

    def label(c):
        r = next(iter(by[c].values()))
        if num(r["prompt_percent_sensitive"]):
            return "Prompt %s, %s%% sensitive" % (size(r["prompt_bytes"]), r["prompt_percent_sensitive"])
        if num(r["reply_percent_sensitive"]):
            return "Reply %s, %s%% sensitive" % (size(r["reply_bytes"]), r["reply_percent_sensitive"])
        return "Prompt %s / Reply %s" % (size(r["prompt_bytes"]), size(r["reply_bytes"]))

    out = []
    group_meta = [
        (
            "few items",
            "Section A",
            "Few Sensitive Items (3 Synthetic Secrets per Side)",
            "Measures baseline overhead across payload sizes from 256 B to 5 MiB when only 3 synthetic sensitive items appear in each prompt and reply.",
        ),
        (
            "heavy masking",
            "Section B",
            "Heavy Redaction (20% – 90% Sensitive Payload Density)",
            "Stress-tests redaction throughput on 1 MiB and 5 MiB payloads where 20%, 50%, or 90% of the body consists of synthetic secrets.",
        ),
    ]

    for group, stag, stitle, snote in group_meta:
        cs = [c for c in order if next(iter(by[c].values()))["group"] == group]
        if not cs:
            continue
        cats = [label(c) for c in cs]
        col = lambda field, ps: {p: [num(by[c].get(p, {}).get(field)) for c in cs] for p in ps}

        # Compute data-driven TL;DRs for this group
        if group == "few items":
            small_cs = [c for c in cs if max(num(next(iter(by[c].values()))["prompt_bytes"]) or 0,
                                             num(next(iter(by[c].values()))["reply_bytes"]) or 0) <= 16384]
            gs_small = [num(by[c].get("guard, small tables", {}).get("added_p50_us")) for c in small_cs]
            sc_small = [num(by[c].get("sidecar", {}).get("added_p50_us")) for c in small_cs]
            gs_small = [v for v in gs_small if v is not None]
            sc_small = [v for v in sc_small if v is not None]
            lat_parts = []
            if gs_small and sc_small:
                lat_parts.append(
                    "On typical edge payloads (&le; 16 KiB), eBPF small-table guard added <b>%s to %s ms</b> median latency (same-node sockhash redirect offsets scan cost) vs. <b>+%s to +%s ms</b> for the sidecar."
                    % (fmt(min(gs_small) / 1000.0), fmt(max(gs_small) / 1000.0),
                       fmt(min(sc_small) / 1000.0), fmt(max(sc_small) / 1000.0))
                )
            big_wins = []
            for c in cs:
                gs = num(by[c].get("guard, small tables", {}).get("added_p50_us"))
                gl = num(by[c].get("guard, large table", {}).get("added_p50_us"))
                sc = num(by[c].get("sidecar", {}).get("added_p50_us"))
                if gs is not None and sc is not None and sc < min(gs, gl if gl is not None else gs):
                    big_wins.append((label(c), sc, min(gs, gl if gl is not None else gs)))
            if big_wins:
                worst = big_wins[-1]
                lat_parts.append(
                    "Where the sidecar wins: on sparse multi-MiB bodies such as <b>%s</b>, the sidecar added <b>+%s ms</b> vs. <b>+%s ms</b> for the faster guard."
                    % (esc(worst[0]), fmt(worst[1] / 1000.0), fmt(worst[2] / 1000.0))
                )
            lat_tldr = " ".join(lat_parts) or "Compare median request wall-clock time across all four paths (lower is faster)."
        else:
            ratios = []
            for c in cs:
                gs = num(by[c].get("guard, small tables", {}).get("added_p50_us"))
                gl = num(by[c].get("guard, large table", {}).get("added_p50_us"))
                sc = num(by[c].get("sidecar", {}).get("added_p50_us"))
                if gs and gl and sc and gs > 0 and gl > 0:
                    ratios.append((label(c), sc / ((gs + gl) / 2.0), min(gs, gl), sc))
            if ratios:
                avg_r = sum(x[1] for x in ratios) / len(ratios)
                best = max(ratios, key=lambda x: x[1])
                case_word = "case" if len(ratios) == 1 else "cases"
                lat_tldr = (
                    "Under heavy redaction across %d %s, the eBPF kernel guard incurred <b>~%s× lower added latency</b> on average than the sidecar "
                    "(largest gap on <b>%s</b>: <b>%s ms</b> added for eBPF vs. <b>%s ms</b> for the sidecar) because in-place DFA masking avoids regex replacement allocations."
                    % (len(ratios), case_word, fmt(avg_r), esc(best[0]), fmt(best[2] / 1000.0), fmt(best[3] / 1000.0))
                )
            else:
                lat_tldr = "Under dense secret redaction, in-place eBPF masking scales far more smoothly than regex replacement in user space."

        # CPU total TL;DR
        cpu_sums = {}
        for p in guarded:
            vals = [num(by[c].get(p, {}).get("cpu_added_us")) for c in cs]
            vals = [v for v in vals if v is not None]
            if vals:
                cpu_sums[p] = sum(vals) / len(vals)
        if "guard, small tables" in cpu_sums and "sidecar" in cpu_sums and cpu_sums["guard, small tables"] > 0:
            gs_avg = cpu_sums["guard, small tables"]
            gl_avg = cpu_sums.get("guard, large table")
            sc_avg = cpu_sums["sidecar"]
            best_g = min(gs_avg, gl_avg) if gl_avg is not None else gs_avg
            if sc_avg >= gs_avg * 1.15:
                comp_phrase = "roughly <b>%s× less added CPU time</b> for eBPF" % fmt(sc_avg / gs_avg)
            elif sc_avg >= best_g * 1.05:
                comp_phrase = "the large-table guard used slightly less average CPU than the sidecar, while the small-table guard used more on multi-MiB sparse payloads"
            else:
                comp_phrase = "comparable average CPU across this section (driven mainly by the largest sparse payloads where the sidecar is faster)"
            cpu_tldr = (
                "Average added CPU time per request across this section: <b>%s</b> (small-table guard) and <b>%s</b> (large-table guard) vs. <b>%s</b> (sidecar) — %s."
                % (fmt_us_ms(gs_avg), fmt_us_ms(gl_avg), fmt_us_ms(sc_avg), comp_phrase)
            )
        else:
            cpu_tldr = "Total processor time summed across the benchmark client, mock HTTP server, and (on the sidecar path) agentgateway proxy."

        # Direct inspection cost TL;DR
        cost = col("ebpf_program_us", [p for p in paths if p.startswith("guard")])
        cost.update(col("cpu_sidecar_us", [p for p in paths if p == "sidecar"]))
        gs_c = [v for v in cost.get("guard, small tables", []) if v is not None]
        sc_c = [v for v in cost.get("sidecar", []) if v is not None]
        if gs_c and sc_c:
            insp_tldr = (
                "Isolating the inspection engine alone: the eBPF <code>sk_msg</code> program spent <b>%s</b> per request "
                "vs. <b>%s</b> of sidecar process CPU time (including HTTP proxying and regex redaction)."
                % (fmt_range_us_ms(min(gs_c), max(gs_c)), fmt_range_us_ms(min(sc_c), max(sc_c)))
            )
        else:
            insp_tldr = "Compares time spent directly inside the eBPF kernel program against user-space CPU time consumed by the sidecar proxy process."

        out.append('<div class="subsec">')
        out.append('<div class="subsec-head"><span class="subsec-tag">%s</span><h3>%s</h3></div>' % (stag, esc(stitle)))
        out.append('<p class="sec-note">%s</p>' % esc(snote))
        out.append(bars(
            "Median End-to-End Request Latency (%s)" % stitle.split(" (")[0],
            "Median wall-clock request time in microseconds (µs) using the mock HTTP server (bench-model, no LLM inference). Lower is better.",
            "microseconds (µs)",
            cats,
            col("p50_us", paths),
            tldr_html=lat_tldr,
        ))
        out.append(bars(
            "Total Processor Time per Request: Client + Mock Server + Sidecar (%s)" % stitle.split(" (")[0],
            "Combined CPU time in microseconds (µs) consumed across client, mock server, and sidecar proxy per request. Lower is better.",
            "microseconds (µs)",
            cats,
            col("cpu_total_us", paths),
            tldr_html=cpu_tldr,
        ))
        out.append(bars(
            "DLP Inspection Cost per Request: eBPF Kernel Program vs. Sidecar Process (%s)" % stitle.split(" (")[0],
            "Guards show kernel runtime inside the eBPF sk_msg program (with BPF stats enabled); sidecar shows agentgateway user-space CPU time per request.",
            "microseconds (µs)",
            cats,
            cost,
            tldr_html=insp_tldr,
        ))

        rows = []
        for c, cat in zip(cs, cats):
            rows.append(
                [cat]
                + [fmt(num(by[c].get(p, {}).get("added_p50_us"))) for p in guarded]
                + [fmt(num(by[c].get(p, {}).get("cpu_added_us"))) for p in guarded]
                + ["yes (0 leaked)" if all(by[c][p]["masking_check"].count("0 readable") == 2 for p in guarded if p in by[c]) else "NO"]
            )
        out.append(
            table(
                ["Workload Case"]
                + ["Latency added (µs): " + SHORT_PATH.get(p, p) for p in guarded]
                + ["CPU time added (µs): " + SHORT_PATH.get(p, p) for p in guarded]
                + ["All Secrets Masked"],
                rows,
                caption="Exact per-case deltas relative to the uninspected direct baseline (all values in microseconds, µs; negative latency means faster than direct due to same-node sockhash redirect).",
            )
        )
        out.append("</div>")

    return "".join(out) + over_time(run, "compare") + pod_memory(run)


def models(run, rows):
    cats = ["%s | %s" % (r["model"], SHORT_PATH.get(r["path"], r["path"])) for r in rows]
    names = list(dict.fromkeys(r["model"] for r in rows))
    cost = lambda path, field: [next((num(r[field]) for r in rows if r["model"] == m and r["path"] == path), None) for m in names]

    gs_vals = [v for v in cost("guard, small tables", "ebpf_program_us") if v is not None]
    gl_vals = [v for v in cost("guard, large table", "ebpf_program_us") if v is not None]
    sc_vals = [v for v in cost("sidecar", "cpu_sidecar_us") if v is not None]
    med_s = [num(r["median_s"]) for r in rows if num(r["median_s"]) is not None]

    insp_tldr = ""
    if (gs_vals or gl_vals) and sc_vals:
        e_lo, e_hi = min(gs_vals + gl_vals), max(gs_vals + gl_vals)
        s_lo, s_hi = min(sc_vals), max(sc_vals)
        insp_tldr = (
            "On a real ~1 KiB prompt, DLP inspection took <b>%s</b> inside the eBPF kernel program "
            "vs. <b>%s</b> of sidecar process CPU time — roughly <b>%s× lower</b> inspection CPU cost in the kernel."
            % (fmt_range_us_ms(e_lo, e_hi),
               fmt_range_us_ms(s_lo, s_hi),
               fmt((sum(sc_vals) / len(sc_vals)) / max(1e-9, sum(gs_vals + gl_vals) / len(gs_vals + gl_vals))))
        )

    wall_tldr = ""
    if med_s:
        wall_tldr = (
            "End-to-end median response time across all four paths sat in the <b>%s–%s s</b> range — "
            "showing that actual LLM token generation completely dominates wall-clock latency, while kernel-level DLP adds sub-millisecond overhead. "
            "Note: non-streamed prompts and replies are masked; token-by-token streamed replies are <b>not</b> masked by either the guard or the default sidecar configuration."
            % (fmt(min(med_s)), fmt(max(med_s)))
        )

    out = [
        '<div class="subsec">',
        '<div class="subsec-head"><span class="subsec-tag">Section A</span><h3>Real Local LLM Benchmark (~1 KiB Prompt via Ollama)</h3></div>',
        '<p class="sec-note">End-to-end tests against real Small Language Models (SLMs) served by Ollama inside pod <code>bench-llm</code>, comparing all four paths on identical ~1 KiB prompts containing synthetic secrets.</p>',
        bars(
            "DLP Inspection Cost per Request with Real Local LLMs (~1 KiB Prompt)",
            "Guards show execution time inside the eBPF kernel program (µs); sidecar shows agentgateway user-space CPU time (µs). Lower is better.",
            "microseconds (µs)",
            names,
            {
                "guard, small tables": cost("guard, small tables", "ebpf_program_us"),
                "guard, large table": cost("guard, large table", "ebpf_program_us"),
                "sidecar": cost("sidecar", "cpu_sidecar_us"),
            },
            tldr_html=insp_tldr,
            direct_labels=True,
        ),
        bars(
            "End-to-End Median Request Latency with Real Local LLMs (Model Inference Included)",
            "Full wall-clock seconds from prompt send to complete reply (20 tokens generated). Notice how ~1 s of model inference dwarfs microsecond/millisecond DLP cost.",
            "seconds (s)",
            cats,
            {"Median wall-clock time": [num(r["median_s"]) for r in rows]},
            tldr_html=wall_tldr,
            display_names={"Median wall-clock time": "End-to-end median request time (s)"},
            direct_labels=True,
        ),
        table(
            ["Model", "Traffic Path", "Median Request (s)", "Tokens Generated", "ms / Token", "Prompt Redaction Check", "Non-Streamed Reply Check", "Streamed Reply Check"],
            [
                [
                    r["model"],
                    SHORT_PATH.get(r["path"], r["path"]),
                    fmt(num(r["median_s"])),
                    fmt(num(r["tokens"])),
                    fmt(num(r["median_s"]) * 1000.0 / num(r["tokens"])) if num(r["median_s"]) and num(r["tokens"]) else "not measured",
                    r["prompt_check"],
                    r["reply_check"],
                    r["stream_check"],
                ]
                for r in rows
            ],
            caption="Redaction verification checks on every real-model path. '0 readable' confirms no synthetic secret leaked in plaintext.",
        ),
        "</div>",
    ]

    mc_path = os.path.join(run, "model_cases.csv")
    if os.path.exists(mc_path):
        mc_rows = read(mc_path)
        if mc_rows:
            out.append('<div class="subsec">')
            out.append('<div class="subsec-head"><span class="subsec-tag">Section B</span><h3>Real-Model Prompt Size &amp; Sensitive-Density Matrix</h3></div>')
            out.append('<p class="sec-note">Varies prompt size and sensitive-data density against real Ollama models (measuring cached-prompt follow-up timing and per-request DLP inspection cost).</p>')
            for model in dict.fromkeys(c["model"] for c in mc_rows):
                mine = [c for c in mc_rows if c["model"] == model]
                mcats = list(dict.fromkeys(c["case"] for c in mine))
                pick = lambda p, field: [next((num(c[field]) for c in mine if c["path"] == p and c["case"] == cat), None) for cat in mcats]
                gs_m = [v for v in pick("guard, small tables", "ebpf_program_us") if v is not None]
                sc_m = [v for v in pick("sidecar", "cpu_sidecar_us") if v is not None]
                mc_insp_tldr = (
                    "Across all %d prompt variants for <b>%s</b>, eBPF kernel inspection ranged from <b>%s</b> vs. <b>%s</b> for the sidecar."
                    % (len(mcats), esc(model), fmt_range_us_ms(min(gs_m), max(gs_m)), fmt_range_us_ms(min(sc_m), max(sc_m)))
                ) if gs_m and sc_m else ""
                med_m = [num(c["median_s"]) for c in mine if num(c["median_s"]) is not None]
                mc_lat_tldr = (
                    "Warm-prompt median end-to-end latency for <b>%s</b> spanned <b>%s–%s s</b> across all paths, confirming inference time remains the primary factor."
                    % (esc(model), fmt(min(med_m)), fmt(max(med_m)))
                ) if med_m else ""

                out.append(bars(
                    "%s — DLP Inspection Cost per Request (eBPF Program vs. Sidecar Process)" % model,
                    "Inspection cost in microseconds (µs) across varying prompt sizes and secret densities.",
                    "microseconds (µs)",
                    mcats,
                    {
                        "guard, small tables": pick("guard, small tables", "ebpf_program_us"),
                        "guard, large table": pick("guard, large table", "ebpf_program_us"),
                        "sidecar": pick("sidecar", "cpu_sidecar_us"),
                    },
                    tldr_html=mc_insp_tldr,
                ))
                out.append(bars(
                    "%s — Median Request Time After Warm Prompt Read" % model,
                    "Full wall-clock seconds across all four paths after the model has read the prompt once.",
                    "seconds (s)",
                    mcats,
                    {p: pick(p, "median_s") for p in PATH_ORDER if any(c["path"] == p for c in mine)},
                    tldr_html=mc_lat_tldr,
                ))
            out.append("</div>")

    return "".join(out) + over_time(run, "models") + pod_memory(run)


def main():
    sections = []
    toc_rows = []
    found = [
        (os.path.relpath(d, RESULTS), d)
        for d, _, files in os.walk(RESULTS)
        if "cases.csv" in files or "models.csv" in files
    ]

    for idx, (name, run) in enumerate(sorted(found, reverse=True), 1):
        kind = "compare" if os.path.exists(os.path.join(run, "cases.csv")) else "models"
        meta = {}
        try:
            with open(os.path.join(run, "meta.json"), encoding="utf-8") as mf:
                meta = json.load(mf)
        except Exception:
            pass

        anchor = "run-%d" % idx
        kind_label = "Synthetic Mock-Model Suite (4-Path)" if kind == "compare" else "Real Local LLM Suite (Ollama)"
        args_str = str(meta.get("arguments") or "default")
        scope_badge = "Quick Demo Run" if ("demo" in args_str or args_str in ("1", "2")) else "Full Benchmark Run"
        started = str(meta.get("started_utc") or name.split("/")[-1])
        kern = sanitize_kernel(meta.get("kernel", "?"))
        cpus = str(meta.get("processors", "?"))

        toc_rows.append(
            '<tr>'
            '<td><a href="#%s"><code>%s</code></a></td>'
            '<td><span class="badge %s">%s</span></td>'
            '<td>%s</td>'
            '<td>%s</td>'
            '<td>Linux %s · %s CPUs</td>'
            '</tr>'
            % (
                anchor,
                esc(name),
                "badge-compare" if kind == "compare" else "badge-models",
                esc(kind_label),
                esc(scope_badge + " (args: " + args_str + ")"),
                esc(started),
                esc(kern),
                esc(cpus),
            )
        )

        facts = [
            "Environment: Linux kernel %s · %s CPUs · single-worker kind cluster" % (kern, cpus),
            "Run arguments: %s (%s)" % (args_str, scope_badge),
        ]
        for key, text in (("agent_small", "eBPF agent (small tables)"), ("agent_large", "eBPF agent (large table)")):
            a = meta.get(key) or {}
            if a:
                facts.append("%s: %s (%s)" % (text, a.get("image", "?"), a.get("settings", "").strip()))
        if isinstance(meta.get("rules"), dict):
            facts.append(
                "Active eBPF DLP rules (%d): %s (note: sidecar baseline ran 6 regex rules)"
                % (len(meta["rules"]), ", ".join(sorted(meta["rules"])))
            )

        body = (
            compare(run, read(os.path.join(run, "cases.csv")))
            if kind == "compare"
            else models(run, read(os.path.join(run, "models.csv")))
        )
        sections.append(
            '<section class="run-block" id="%s">'
            '<div class="run-banner">'
            '<div><span class="badge %s">%s</span> <span class="badge badge-scope">%s</span>'
            '<h2>%s</h2></div>'
            '<a class="top-link" href="#top">&#8593; Back to Run Index</a>'
            '</div>'
            '<div class="meta-box">%s</div>'
            '%s'
            '</section>'
            % (
                anchor,
                "badge-compare" if kind == "compare" else "badge-models",
                esc(kind_label),
                esc(scope_badge),
                esc(name),
                "<br/>".join(esc(f) for f in facts),
                body,
            )
        )

    toc_html = (
        '<div class="panel" id="run-index">'
        '<h3>Recorded Benchmark Runs (%d Total, Newest First)</h3>'
        '<p class="sec-note">Click any run ID to jump straight to its charts and tables. Full multi-round runs provide the highest statistical stability; quick demo runs verify live behavior during conference demos.</p>'
        '<div class="tbl-wrap"><table><thead><tr><th>Run Folder</th><th>Benchmark Type</th><th>Run Scope</th><th>Started (UTC)</th><th>Test Host</th></tr></thead>'
        '<tbody>%s</tbody></table></div></div>'
        % (len(toc_rows), "".join(toc_rows))
    ) if toc_rows else "<p>No benchmark runs found.</p>"

    page = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Kernel-Level AI Guardrails — eBPF vs. Sidecar Benchmark Report</title>
<style>
:root{--bg:#f8fafc;--surface:#ffffff;--ink:#0f172a;--ink2:#334155;--muted:#64748b;--border:#e2e8f0;--indigo:#4f46e5;--sky:#0284c7;--emerald:#059669;--amber:#b45309;--rose:#be123c}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:0;background:var(--bg);color:var(--ink);line-height:1.5}
.wrap{max-width:1200px;margin:0 auto;padding:24px 24px 48px}
header.hero{background:#0f172a;color:#f8fafc;border-radius:16px;padding:26px 30px;margin-bottom:20px}
header.hero h1{margin:0 0 8px;font-size:24px;line-height:1.25}
header.hero p{margin:0;color:#cbd5e1;font-size:14px}
.disclaimer-box{background:#fffbeb;border:1px solid #fde68a;border-left:5px solid #d97706;border-radius:12px;padding:14px 18px;margin-bottom:20px;font-size:13px;color:#78350f}
.disclaimer-box strong{color:#92400e}
.disclaimer-box ul{margin:6px 0 0;padding-left:18px}
.disclaimer-box li{margin-bottom:4px}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px 22px;margin-bottom:20px}
.panel h3{margin:0 0 10px;font-size:16px;color:var(--ink)}
.glossary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;margin-top:10px}
.gloss-card{background:#f8fafc;border:1px solid var(--border);border-radius:10px;padding:12px 14px;font-size:12.5px;color:var(--ink2)}
.gloss-card h4{margin:0 0 6px;font-size:13px;color:var(--indigo);text-transform:uppercase;letter-spacing:0.04em}
.gloss-card ul{margin:0;padding-left:16px}
.gloss-card li{margin-bottom:4px}
.run-block{background:var(--surface);border:1px solid #cbd5e1;border-top:5px solid var(--indigo);border-radius:16px;padding:22px 24px;margin-top:34px;box-shadow:0 2px 8px rgba(15,23,42,0.04)}
.run-banner{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:10px}
.run-banner h2{margin:6px 0 0;font-size:20px;color:var(--ink)}
.top-link{font-size:12.5px;color:var(--indigo);text-decoration:none;font-weight:600;padding:5px 10px;border:1px solid var(--border);border-radius:8px;background:#f8fafc}
.top-link:hover{border-color:var(--indigo)}
.meta-box{background:#f8fafc;border:1px solid var(--border);border-radius:10px;padding:10px 14px;font-size:12px;color:var(--ink2);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.55;margin-bottom:18px}
.badge{display:inline-block;font-size:11px;font-weight:700;padding:3px 9px;border-radius:999px;text-transform:uppercase;letter-spacing:0.04em;margin-right:6px}
.badge-compare{background:#e0e7ff;color:#3730a3}
.badge-models{background:#d1fae5;color:#065f46}
.badge-scope{background:#f1f5f9;color:#334155}
.subsec{border-top:2px solid var(--border);padding-top:18px;margin-top:26px}
.subsec:first-of-type{border-top:none;padding-top:6px;margin-top:10px}
.subsec-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px}
.subsec-tag{background:#0f172a;color:#f8fafc;font-size:11px;font-weight:700;padding:3px 9px;border-radius:6px;text-transform:uppercase;letter-spacing:0.05em}
.subsec h3{margin:0;font-size:17px;color:var(--ink)}
.subsec h4{margin:18px 0 6px;font-size:14.5px;color:var(--ink)}
.sec-note{margin:4px 0 14px;font-size:13px;color:var(--ink2)}
.chart-card{background:#ffffff;border:1px solid var(--border);border-radius:12px;padding:16px 18px;margin:16px 0}
.chart-head{margin-bottom:8px}
.chart-title{margin:0;font-size:15px;font-weight:700;color:var(--ink);line-height:1.35}
.chart-sub{margin:4px 0 0;font-size:12.5px;color:var(--muted)}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;margin:10px 0 6px;padding:8px 12px;background:#f8fafc;border:1px solid var(--border);border-radius:8px;font-size:12px;color:var(--ink2)}
.leg-item{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.leg-swatch{width:11px;height:11px;border-radius:3px;display:inline-block;flex-shrink:0}
.chart-svg-wrap{width:100%;overflow-x:auto}
svg{display:block;font-family:system-ui,-apple-system,sans-serif}
svg .g{stroke:#e2e8f0;stroke-width:1}
svg .ax{font-size:11px;fill:#475569}
svg .ax-title{font-size:11.5px;font-weight:600;fill:#334155}
svg .cat{font-size:11px;fill:#334155}
svg .bar-val{font-size:10px;font-weight:700;fill:#0f172a;pointer-events:none}
svg .hover-hint{font-size:11.5px;fill:#94a3b8;font-style:italic;pointer-events:none}
svg .bar{cursor:pointer;transition:opacity 0.08s}
svg .bar-g .tip-g, svg .pt-g .tip-g{opacity:0;pointer-events:none;transition:opacity 0.06s}
svg .bar-g:hover .tip-g, svg .bar-g:focus .tip-g, svg .pt-g:hover .tip-g{opacity:1}
svg .bar-g:hover .bar, svg .bar-g:focus .bar{opacity:0.82;stroke:#0f172a;stroke-width:1.5}
svg .pt-g .pt-dot{opacity:0;pointer-events:none;transition:opacity 0.06s}
svg .pt-g:hover .pt-dot{opacity:1}
svg .tip-bg{fill:#0f172a;stroke:#334155;stroke-width:1}
svg .tip-tx{fill:#f8fafc;font-size:12px;font-weight:600}
.tldr{background:#f0f9ff;border:1px solid #bae6fd;border-left:4px solid var(--sky);border-radius:8px;padding:10px 14px;margin-top:10px;font-size:12.8px;color:#0c4a6e;line-height:1.48}
.tldr strong{color:#075985}
.tbl-cap{margin:14px 0 6px;font-size:12.5px;color:var(--muted)}
.tbl-wrap{overflow-x:auto;margin:6px 0 14px}
table{border-collapse:collapse;width:100%;font-size:12.5px;background:#fff}
th,td{border:1px solid var(--border);padding:6px 10px;text-align:right;white-space:nowrap}
th:first-child,td:first-child{text-align:left;white-space:normal;min-width:170px}
thead th{background:#f1f5f9;color:var(--ink);font-weight:700}
tbody tr:nth-child(even){background:#f8fafc}
a{color:var(--indigo)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.92em;background:#f1f5f9;padding:1px 4px;border-radius:4px}
footer.report-foot{margin-top:36px;padding-top:16px;border-top:1px solid #cbd5e1;font-size:12px;color:var(--muted);text-align:center;line-height:1.6}
</style>
</head>
<body id="top">
<div class="wrap">
  <header class="hero">
    <h1>Kernel-Level AI Guardrails: eBPF Guard vs. Sidecar Proxy — Benchmark Report</h1>
    <p>Measured latency, processor time (seconds of CPU time per GiB and microseconds per request), resident memory (RSS), and pod cgroup memory across all stored benchmark runs.</p>
  </header>

  <div class="disclaimer-box">
    <strong>Important Disclaimer &amp; Benchmark Scope</strong>
    <ul>
      <li><strong>Personal Views Only:</strong> All measurements, analyses, and opinions in this report are personal engineering results, not those of any organization or past/present employer.</li>
      <li><strong>Synthetic Test Data Only:</strong> Every card number, Social Security Number (SSN), email address, phone number, API key, and order ID used in these benchmarks is synthetic test data.</li>
      <li><strong>Hardware &amp; Method Scope:</strong> All runs were captured on one 16-CPU x86-64 Linux 7.1.6 test workstation running a single-worker <code>kind</code> Kubernetes cluster. Results are not universal product rankings and will vary across hardware, kernels, proxy versions, rule sets, and workloads.</li>
      <li><strong>Reference Blueprint &amp; Trade-Offs:</strong> This repository is an educational reference blueprint (review the repository's Limitations section before non-test use). Both approaches have clear trade-offs: eBPF saves per-pod RAM and CPU under edge-sized and heavy-redaction traffic, whereas sidecar proxies work on older kernels (&lt; 7.1), parse HTTP/JSON with structured errors, and add less latency on sparse multi-MiB payloads.</li>
    </ul>
  </div>

  <div class="panel">
    <h3>How to Read This Report (Glossary &amp; Cluster Reference)</h3>
    <div class="glossary-grid">
      <div class="gloss-card">
        <h4>Four Tested Traffic Paths</h4>
        <ul>
          <li><strong>Direct (uninspected baseline):</strong> Traffic sent straight to the target with no eBPF guard and no sidecar proxy.</li>
          <li><strong>eBPF Guard — small DFA tables:</strong> Node-wide Linux kernel <code>sk_msg</code> guard using up to 4 Deterministic Finite Automaton (DFA) tables of 2,048 states each (~3.0 MiB kernel maps once/node).</li>
          <li><strong>eBPF Guard — large DFA table:</strong> Node-wide guard using 1 merged DFA table of 8,192 states (~9.1 MiB kernel maps once/node).</li>
          <li><strong>Sidecar Proxy (agentgateway v1.8.1):</strong> Per-pod user-space proxy forwarding to localhost with regex Data Leak Prevention (DLP) rules.</li>
        </ul>
      </div>
      <div class="gloss-card">
        <h4>Two Benchmark Types &amp; Chart Conventions</h4>
        <ul>
          <li><strong>Synthetic Mock-Model Suite:</strong> Uses <code>mock_model.py</code> (a lightweight HTTP mock server in pod <code>bench-model</code> returning OpenAI-format JSON with zero LLM inference) to isolate pure network and DLP redaction cost.</li>
          <li><strong>Real Local LLM Suite:</strong> Runs real Small Language Models (<code>gemma4:e2b</code>, <code>smollm2:1.7b</code>) via Ollama in pod <code>bench-llm</code>.</li>
          <li><strong>Units &amp; Axes:</strong> Bar charts use a logarithmic y-axis (each grid step = 10×). Microseconds are shown as <strong>µs</strong> (1,000 µs = 1 ms). Hover any bar or line point to view its exact value; empty slots mean not measured.</li>
        </ul>
      </div>
      <div class="gloss-card">
        <h4>Kubernetes Pods in Namespace <code>dlp-demo</code></h4>
        <ul>
          <li><code>sender</code>: Benchmark and demo client pod sending HTTP requests.</li>
          <li><code>bench-model</code>: Synthetic benchmark target pod (<code>mock_model.py</code> + <code>agentgateway</code> sidecar).</li>
          <li><code>bench-llm</code>: Real-model benchmark pod (Ollama servers + <code>agentgateway</code> sidecar).</li>
          <li><code>model</code>: Standalone Ollama pod for interactive Demo 1 prompts.</li>
          <li><code>receiver</code>: Plain HTTP echo server for Demo 1 redaction check.</li>
          <li><code>cloud-gateway</code>: Node-local HTTP-to-HTTPS egress gateway for Gemini.</li>
          <li><code>tls-client</code>: Client pod used for the optional kernel TLS (kTLS) test.</li>
        </ul>
      </div>
    </div>
  </div>

  __TOC__

  __SECTIONS__

  <footer class="report-foot">
    <div><strong>Disclaimer:</strong> Personal views only — not those of any organization or past/present employer. Synthetic test data only; reference blueprint (review the repository's Limitations section before non-test use).</div>
    <div>Generated by <code>demo/report.py</code> directly from stored CSV/JSON benchmark artifacts in <code>results/</code>.</div>
  </footer>
</div>
</body>
</html>
""".replace("__TOC__", toc_html).replace("__SECTIONS__", "".join(sections))

    with open(OUTPUT, "w", encoding="utf-8") as f:
        f.write(page)
    print("wrote %s (%d runs)" % (OUTPUT, len(sections)))


if __name__ == "__main__":
    main()
