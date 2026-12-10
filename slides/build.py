#!/usr/bin/env python3
"""Builds the 15-slide HTML deck, standalone SVG charts, and speaker-notes export.

Usage:  python3 slides/build.py

Reads   slides/outline.md          metadata, references, and concise speaker notes
        slides/commands.json       allowlisted demo commands for slides/serve.py
        slides/src/theme.css       Light/Dark visual tokens
        slides/src/charts.css      chart and diagram SVG styling
        slides/src/deck.css        layout, wrapped terminal, notes drawer, footer
        slides/src/deck.js         navigation, Quick-Jump, theme toggle, runner client
        slides/src/speakers/       speaker portraits embedded in both decks
        slides/assets/             optional event logo kept out of git (one-summit-logo.svg/.png)
        results/20261206T110741Z-compare and results/20261206T111811Z-models

Writes  slides/index.html              self-contained 15-slide HTML deck
        slides/google-slides-notes.md  15-slide outline and speaker notes
        slides/charts/*.svg            standalone vector charts and diagrams
"""
import base64
import csv
import html
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import serve  # noqa: E402

COMPARE_RUN = "results/20261206T110741Z-compare"
MODELS_RUN = "results/20261206T111811Z-models"
GUARD_SMALL = "guard, small tables"
GUARD_LARGE = "guard, large table"
SIDECAR = "sidecar"
SERIES = (
    (GUARD_SMALL, "s-small"),
    (GUARD_LARGE, "s-large"),
    (SIDECAR, "s-sidecar"),
)
KB = 1024
MB = 1024 * 1024
MINUS = "\u2212"
POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src data:; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
)

LI_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19 3a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h14m-.5 15.5v-5.3a3.26 3.26 0 0 0-3.26-3.26c-.85 0-1.84.52-2.28 1.3v-1.11h-2.79v8.37h2.79v-4.93c0-.77.62-1.4 1.39-1.4a1.4 1.4 0 0 1 1.4 1.4v4.93h2.75M6.88 8.56a1.68 1.68 0 0 0 1.68-1.68c0-.93-.75-1.69-1.68-1.69a1.69 1.69 0 0 0-1.69 1.69c0 .93.76 1.68 1.69 1.68m1.39 9.94v-8.37H5.5v8.37h2.77z"/></svg>'
X_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>'


def esc(v):
    return html.escape(str(v), quote=True)


def read_text(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def clock(seconds):
    return "%d:%02d" % (seconds // 60, seconds % 60)


# ------------------------------------------------------------------ outline.md

def parse_outline(text):
    parts = re.split(r"(?m)^## Slide (\d+): (.+)$", text)
    head = parts[0]
    deck = {
        "title": re.search(r"(?m)^# (.+)$", head).group(1).strip(),
        "placeholders": {},
        "slides": {},
    }
    sections = {}
    for name, body in re.findall(r"(?ms)^## (.+?)\n(.*?)(?=^## |^---|\Z)", head):
        sections[name.strip()] = [l[2:].strip() for l in body.strip().splitlines() if l.startswith("- ")]

    deck["talk"] = sections.get("Talk", [])
    deck["disclaimer"] = sections.get("Disclaimer wording", [])
    deck["method_note"] = (sections.get("Method note") or [""])[0]
    for line in sections.get("References", []):
        tag, rest = line.split(":", 1)
        val, _, about = rest.partition(" | ")
        deck["placeholders"][tag.strip()] = {"value": val.strip(), "about": about.strip()}

    for i in range(1, len(parts), 3):
        n = int(parts[i])
        name = parts[i + 1].strip()
        body = parts[i + 2]
        chunks = re.split(r"(?m)^### (.+)$", body)
        meta = {}
        for line in chunks[0].splitlines():
            if line.startswith("- ") and ":" in line:
                k, v = line[2:].split(":", 1)
                meta[k.strip().lower()] = v.strip()
        secs = {}
        for j in range(1, len(chunks), 2):
            secs[chunks[j].strip()] = [
                l[2:].strip() for l in chunks[j + 1].splitlines() if l.startswith("- ")
            ]
        mm, ss = meta.get("time", "0:00").split(":")
        deck["slides"][n] = {
            "n": n,
            "name": name,
            "kind": meta.get("kind", "core"),
            "seconds": int(mm) * 60 + int(ss),
            "notes": secs.get("Speaker notes", []),
            "sources": secs.get("Sources", []),
        }
    return deck


# ------------------------------------------------------------------ benchmark data

def load_data():
    data = {"cases": {}, "models": {}}
    with open(os.path.join(ROOT, COMPARE_RUN, "cases.csv"), newline="") as f:
        for r in csv.DictReader(f):
            key = (
                int(r["prompt_bytes"]),
                int(r["reply_bytes"]),
                int(float(r["prompt_percent_sensitive"])),
                int(float(r["reply_percent_sensitive"])),
                r["path"],
            )
            data["cases"][key] = r

    with open(os.path.join(ROOT, MODELS_RUN, "models.csv"), newline="") as f:
        for r in csv.DictReader(f):
            data["models"][(r["model"], r["path"])] = r

    with open(os.path.join(ROOT, COMPARE_RUN, "run.txt"), encoding="utf-8") as f:
        cases = json.loads([l for l in f if l.startswith("RESULT ")][-1][7:])
    data["per_gib"] = {}
    for name in (GUARD_SMALL, GUARD_LARGE, SIDECAR):
        rows = []
        for c in cases:
            a = c.get("cpu", {}).get(name, {}).get("total")
            d = c.get("cpu", {}).get("direct", {}).get("total")
            if a is not None and d is not None:
                rows.append((c, a - d))
        seconds = sum(a * c["cpu"][name]["requests"] for c, a in rows) / 1e6
        handled = sum(c["cpu"][name]["requests"] * (c["prompt"] + c["reply"]) for c, a in rows) / (2 ** 30)
        data["per_gib"][name] = seconds / handled

    mem = {}
    with open(os.path.join(ROOT, COMPARE_RUN, "memory"), encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split(" ", 1)
            mem[parts[0]] = parts[1] if len(parts) > 1 else ""
    maps = mem["maps"].split()
    data["memory"] = {
        GUARD_SMALL: (int(mem["agent_kb_small"].split()[1]) / 1024.0, int(maps[0]) / float(2 ** 20)),
        GUARD_LARGE: (int(mem["agent_kb_large"].split()[1]) / 1024.0, int(maps[1]) / float(2 ** 20)),
        SIDECAR: (int(mem["sidecar_kb"].split()[1]) / 1024.0, 0.0),
    }

    ratios = {}
    for size_label, size_bytes in (("1m", MB), ("5m", 5 * MB)):
        per_guard = {}
        for g in (GUARD_SMALL, GUARD_LARGE):
            vals = []
            for p_pct, r_pct in ((20, 0), (50, 0), (90, 0), (0, 20), (0, 50), (0, 90)):
                p_b = size_bytes if p_pct else 256
                r_b = size_bytes if r_pct else 256
                gv = float(data["cases"][(p_b, r_b, p_pct, r_pct, g)]["added_p50_us"])
                sv = float(data["cases"][(p_b, r_b, p_pct, r_pct, SIDECAR)]["added_p50_us"])
                vals.append(sv / gv)
            per_guard[g] = sum(vals) / len(vals)
        ratios[size_label] = sum(per_guard.values()) / len(per_guard)
    data["heavy_mean_ratio"] = ratios
    return data


def added_ms(data, prompt, reply, p_pct, r_pct, path):
    return float(data["cases"][(prompt, reply, p_pct, r_pct, path)]["added_p50_us"]) / 1000.0


# ------------------------------------------------------------------ SVG charts & diagrams

def T(x, y, s, size=24, anchor="start", cls=""):
    return '<text x="%.1f" y="%.1f" font-size="%d" text-anchor="%s"%s>%s</text>' % (
        x, y, size, anchor, (' class="%s"' % cls) if cls else "", esc(s)
    )


def R(x, y, w, h, cls, rx=0, title=None):
    start = '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f"%s class="%s"' % (
        x, y, w, max(h, 0.0), (' rx="%d"' % rx) if rx else "", cls
    )
    return start + (("><title>%s</title></rect>" % esc(title)) if title else "/>")


def wrap_svg(w, h, label, body):
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">%s</svg>' % (
        w, h, w, h, esc(label), "".join(body)
    )


def legend(x, y, size=22):
    out = []
    for name, cls in SERIES:
        out.append(R(x, y - size + 4, size - 4, size - 4, cls, 4) + T(x + size + 4, y, name, size))
        x += size + 4 + len(name) * size * 0.56 + 34
    return "".join(out)


def nice_step(raw):
    mag = 10 ** math.floor(math.log10(raw))
    return next(m * mag for m in (1, 2, 2.5, 5, 10) if raw <= m * mag * (1 + 1e-9))


def cat_labels(cx, y, label, size):
    return "".join(
        T(cx, y + i * (size + 4), line, size, "middle", "muted" if i == 2 else "")
        for i, line in enumerate(label.split("\n"))
    )


def linear_panel(x0, y0, w, h, title, cats, label_size=20, left=92, label_rows=1):
    top = y0 + 56
    bottom = y0 + h - 18 - label_rows * 30
    px, pw, ph = x0 + left, w - left - 8, bottom - top
    totals = [sum(v for v, _ in b["segs"]) for c in cats for b in c["bars"]]
    lo, hi = min(0.0, min(totals)), max(totals)
    step = nice_step((hi - lo) / 6.0)
    lo_t = math.floor(lo / step + 1e-9) * step
    hi_t = math.ceil(hi / step - 1e-9) * step
    if hi_t - hi < 0.11 * (hi_t - lo_t):
        hi_t += step
    Y = lambda v: top + (hi_t - v) / (hi_t - lo_t) * ph
    out = [T(px, y0 + 26, title, 25, cls="bold")]
    t = lo_t
    while t <= hi_t + 1e-9:
        out.append('<line x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f" class="%s"/>' % (
            px, px + pw, Y(t), Y(t), "axis" if abs(t) < 1e-9 else "grid"
        ))
        out.append(T(px - 10, Y(t) + 7, ("%g" % round(t, 6)).replace("-", MINUS), 21, "end", "muted"))
        t += step
    slot = pw / len(cats)
    n = max(len(c["bars"]) for c in cats)
    bw = min(92, slot * 0.82 / n)
    for ci, c in enumerate(cats):
        x = px + ci * slot + (slot - bw * len(c["bars"])) / 2.0
        for b in c["bars"]:
            base, total = 0.0, sum(v for v, _ in b["segs"])
            for v, cls in b["segs"]:
                y1, y2 = Y(base + max(v, 0.0)), Y(base + min(v, 0.0))
                out.append(R(x, y1, bw - 4, y2 - y1, cls, 4, title="%s: %s" % (c["label"].replace("\n", " "), b["label"])))
                base += v
            ly = Y(total) - 9 if total >= 0 else Y(total) + label_size + 4
            out.append(T(x + (bw - 4) / 2.0, ly, b["label"], label_size, "middle", "val"))
            x += bw
        out.append(cat_labels(px + ci * slot + slot / 2.0, bottom + 30, c["label"], 22))
    return "".join(out)


def log_panel(x0, y0, w, h, cats, left=110, label_size=21, groups=None):
    top = y0 + 34
    bottom = y0 + h - 46 - (44 if groups else 0)
    px, pw, ph = x0 + left, w - left - 8, bottom - top
    values = [b["segs"][0][0] for c in cats for b in c["bars"]]
    lo, hi = math.floor(math.log10(min(values))), math.ceil(math.log10(max(values)))
    Y = lambda v: top + (hi - math.log10(v)) / (hi - lo) * ph
    out = []
    for e in range(lo, hi + 1):
        out.append('<line x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f" class="%s"/>' % (
            px, px + pw, Y(10 ** e), Y(10 ** e), "axis" if e == lo else "grid"
        ))
        out.append(T(px - 10, Y(10 ** e) + 7, "{:,.0f}".format(10 ** e), 21, "end", "muted"))
    slot = pw / len(cats)
    n = max(len(c["bars"]) for c in cats)
    bw = min(94, slot * 0.82 / n)
    for ci, c in enumerate(cats):
        x = px + ci * slot + (slot - bw * len(c["bars"])) / 2.0
        for b in c["bars"]:
            v, cls = b["segs"][0]
            out.append(R(x, Y(v), bw - 4, bottom - Y(v), cls, 4, title="%s: %s" % (c["label"], b["label"])))
            out.append(T(x + (bw - 4) / 2.0, Y(v) - 8, b["label"], label_size, "middle", "val"))
            x += bw
        out.append(T(px + ci * slot + slot / 2.0, bottom + 30, c["label"], 22, "middle"))
    for text, first, last in groups or ():
        xa = px + first * slot + 20
        xb = px + (last + 1) * slot - 20
        out.append('<line x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f" class="grid"/>' % (xa, xb, bottom + 44, bottom + 44))
        out.append(T((xa + xb) / 2.0, bottom + 74, text, 24, "middle", "bold"))
    return "".join(out)


def signed(v):
    return ("%+.2f" % v if abs(v) < 10 else "%+.1f" % v).replace("-", MINUS)


def rounded(v):
    return "{:,.0f}".format(v) if v >= 10 else "%.1f" % v


def chart_few_items(data):
    def cat(label, prompt, reply):
        return {
            "label": label,
            "bars": [
                {
                    "segs": [(added_ms(data, prompt, reply, 0, 0, name), cls)],
                    "label": signed(added_ms(data, prompt, reply, 0, 0, name)),
                }
                for name, cls in SERIES
            ],
        }
    W, H = 1720, 500
    left = [cat("256 B", 256, 256), cat("2 KiB", 2 * KB, 256), cat("16 KiB", 16 * KB, 256), cat("128 KiB", 128 * KB, 256)]
    right = [cat("1 MiB prompt", MB, 256), cat("5 MiB prompt", 5 * MB, 256), cat("5 MiB reply", 256, 5 * MB)]
    return wrap_svg(W, H, "Median added latency in milliseconds with few sensitive items", [
        T(0, 26, "Median added latency vs. direct path (ms) \u2014 few secrets (3 items per side)", 23, cls="muted"),
        legend(W - 760, 26),
        linear_panel(0, 44, 950, H - 44, "Prompt up to 128 KiB, reply 256 B", left),
        linear_panel(1000, 44, 720, H - 44, "1 MiB and 5 MiB: stress cases", right),
    ])


def chart_heavy(data):
    W, H = 1720, 500
    cats = []
    for size in (MB, 5 * MB):
        for pct in (20, 50, 90):
            cats.append({
                "label": "%d%% sensitive" % pct,
                "bars": [
                    {
                        "segs": [(added_ms(data, size, 256, pct, 0, name), cls)],
                        "label": rounded(added_ms(data, size, 256, pct, 0, name)),
                    }
                    for name, cls in SERIES
                ],
            })
    return wrap_svg(W, H, "Median added latency in milliseconds under heavy redaction", [
        T(0, 26, "Median added latency (ms, logarithmic axis) \u2014 20%, 50%, 90% sensitive prompts", 23, cls="muted"),
        legend(W - 760, 26),
        log_panel(0, 32, W, H - 32, cats, groups=[("1 MiB prompt", 0, 2), ("5 MiB prompt", 3, 5)]),
    ])


def chart_cpu_memory(data):
    W, H = 1720, 490
    names = (
        (GUARD_SMALL, "Guard\n(small tables)", "s-small", "s-maps", "once / node"),
        (GUARD_LARGE, "Guard\n(large table)", "s-large", "s-maps-large", "once / node"),
        (SIDECAR, "Sidecar\n(agentgateway)", "s-sidecar", None, "once / pod"),
    )
    cpu = [
        {"label": label, "bars": [{"segs": [(data["per_gib"][name], cls)], "label": "%.2f s" % data["per_gib"][name]}]}
        for name, label, cls, _, _ in names
    ]
    mem = []
    for name, label, cls, maps_cls, where in names:
        agent, maps = data["memory"][name]
        segs = [(agent, cls)] + ([(maps, maps_cls)] if maps_cls else [])
        lbl = ("%.1f + %.1f MiB" % (agent, maps)) if maps_cls else ("%.1f MiB" % agent)
        mem.append({"label": label + "\n" + where, "bars": [{"segs": segs, "label": lbl}]})
    return wrap_svg(W, H, "CPU seconds per GiB and resident memory in MiB", [
        linear_panel(0, 0, 800, H, "CPU time added per GiB handled (seconds)", cpu, label_size=24, label_rows=2),
        linear_panel(900, 0, 820, H, "Resident memory in MiB (top: kernel maps)", mem, label_size=24, label_rows=3),
    ])


def chart_models(data):
    W, H = 1400, 460
    cats = []
    for model in ("gemma4:e2b", "smollm2:1.7b"):
        bars = []
        for name, cls in SERIES:
            row = data["models"][(model, name)]
            v = float(row["cpu_sidecar_us"] if name == SIDECAR else row["ebpf_program_us"])
            bars.append({"segs": [(v, cls)], "label": "{:,.0f} \u00b5s".format(v)})
        cats.append({"label": model, "bars": bars})
    return wrap_svg(W, H, "Real-model inspection cost per request in microseconds", [
        T(0, 26, "Inspection cost per request (~1 KiB prompt, microseconds; logarithmic axis)", 23, cls="muted"),
        legend(0, 62),
        log_panel(0, 70, W, H - 70, cats, left=112, label_size=24),
    ])


def diagram_problem_flow(_data):
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 584 478" width="584" height="478" role="img" aria-label="Unguarded egress paths from application pod to local model runtime and cloud fallback">
  <defs>
    <marker id="arr-p" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#4f46e5"/>
    </marker>
  </defs>
  <rect x="2" y="2" width="580" height="474" rx="18" fill="#ffffff" stroke="#e2e8f0" stroke-width="1.6"/>
  <text x="24" y="34" class="mono muted bold" font-size="13">DATA FLOW: UNGUARDED EGRESS PATHS</text>
  <rect x="44" y="64" width="496" height="82" rx="14" fill="#eef2ff" stroke="#4f46e5" stroke-width="2"/>
  <text x="292" y="98" text-anchor="middle" font-size="18" font-weight="800" fill="#1e1b4b">Application Pod (Unmodified)</text>
  <text x="292" y="124" text-anchor="middle" font-size="13.5" fill="#4338ca">Builds prompt from user input &#8594; opens TCP socket</text>
  <rect x="44" y="196" width="496" height="62" rx="12" fill="#fff1f2" stroke="#e11d48" stroke-width="1.8" stroke-dasharray="6,4"/>
  <text x="292" y="223" text-anchor="middle" class="mono" font-size="13.5" font-weight="700" fill="#be123c">SOCKET BOUNDARY (ENFORCEMENT POINT)</text>
  <text x="292" y="244" text-anchor="middle" font-size="12.5" fill="#9f1239">Raw PII must be redacted before leaving the socket</text>
  <line x1="292" y1="146" x2="292" y2="190" stroke="#4f46e5" stroke-width="2.5" marker-end="url(#arr-p)"/>
  <path d="M 190 258 L 190 296 L 154 296 L 154 322" fill="none" stroke="#4f46e5" stroke-width="2.5" marker-end="url(#arr-p)"/>
  <path d="M 394 258 L 394 296 L 430 296 L 430 322" fill="none" stroke="#4f46e5" stroke-width="2.5" marker-end="url(#arr-p)"/>
  <rect x="36" y="330" width="236" height="114" rx="14" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
  <text x="154" y="366" text-anchor="middle" font-size="16" font-weight="800" fill="#0c4a6e">Local Model Runtime</text>
  <text x="154" y="392" text-anchor="middle" font-size="13" fill="#0369a1">Same edge node</text>
  <text x="154" y="416" text-anchor="middle" class="mono muted" font-size="12">e.g. Ollama / Gemma 4</text>
  <rect x="312" y="330" width="236" height="114" rx="14" fill="#ecfdf5" stroke="#059669" stroke-width="1.8"/>
  <text x="430" y="366" text-anchor="middle" font-size="16" font-weight="800" fill="#064e3b">Cloud Fallback</text>
  <text x="430" y="392" text-anchor="middle" font-size="13" fill="#047857">External LLM endpoint</text>
  <text x="430" y="416" text-anchor="middle" class="mono muted" font-size="12">e.g. Gemini</text>
</svg>"""


def diagram_how_it_works(_data):
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1184 344" width="1184" height="344" role="img" aria-label="eBPF socket-layer DLP architecture across sockops, sk_msg, in-place masking, sockhash redirect, and demo control plane">
  <defs>
    <marker id="arr-i" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#4f46e5"/>
    </marker>
    <marker id="arr-g" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#059669"/>
    </marker>
    <marker id="arr-a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#d97706"/>
    </marker>
  </defs>
  <rect x="2" y="2" width="1180" height="340" rx="16" class="d-node"/>
  <text x="24" y="26" class="mono muted bold" font-size="12">ONE EDGE WORKER NODE &#183; LINUX KERNEL 7.1+ (eBPF DATA PLANE &amp; DEMO SETUP)</text>

  <!-- Top Row: User-Space Pods + Transformation Preview -->
  <rect x="24" y="40" width="256" height="72" rx="12" class="d-pod"/>
  <text x="152" y="69" text-anchor="middle" font-size="15.5" font-weight="800">Application Pod</text>
  <text x="152" y="93" text-anchor="middle" font-size="12.5" fill="#059669" font-weight="700">Unmodified &#183; 0 sidecars</text>

  <rect x="302" y="40" width="580" height="72" rx="12" fill="#f8fafc" stroke="#e2e8f0" stroke-width="1.4"/>
  <text x="318" y="60" font-size="10.5" font-weight="800" fill="#64748b">APP SENDS (PLAINTEXT)</text>
  <rect x="318" y="68" width="246" height="30" rx="6" class="d-hot-bg"/>
  <text x="441" y="88" text-anchor="middle" class="mono d-hot" font-size="11.5">card 4111 1111 1111 1111</text>
  <line x1="570" y1="83" x2="608" y2="83" class="d-line" marker-end="url(#arr-i)"/>
  <text x="618" y="60" font-size="10.5" font-weight="800" fill="#64748b">MODEL RECEIVES (MASKED)</text>
  <rect x="618" y="68" width="248" height="30" rx="6" class="d-ok-bg"/>
  <text x="742" y="88" text-anchor="middle" class="mono d-ok" font-size="11.5">card *******************</text>

  <rect x="904" y="40" width="256" height="72" rx="12" class="d-pod"/>
  <text x="1032" y="69" text-anchor="middle" font-size="15.5" font-weight="800">Model Runtime Pod</text>
  <text x="1032" y="93" text-anchor="middle" font-size="12.5" fill="#0284c7" font-weight="700">Ollama (SLM) or Gemini gateway</text>

  <!-- Middle Row: Linux Kernel Band -->
  <rect x="24" y="138" width="1136" height="106" rx="12" class="d-kernel"/>
  <rect x="38" y="150" width="246" height="62" rx="10" class="d-step"/>
  <text x="161" y="175" text-anchor="middle" font-size="13.5" font-weight="800">1. Enrol (sockops)</text>
  <text x="161" y="196" text-anchor="middle" font-size="11.5" fill="#475569">Add guarded-port TCP sockets</text>

  <rect x="322" y="150" width="250" height="62" rx="10" class="d-step"/>
  <text x="447" y="175" text-anchor="middle" font-size="13.5" font-weight="800">2. Scan (sk_msg)</text>
  <text x="447" y="196" text-anchor="middle" font-size="11.5" fill="#475569">Walk bytes via DFA tables</text>

  <rect x="610" y="150" width="248" height="62" rx="10" class="d-step-green"/>
  <text x="734" y="175" text-anchor="middle" font-size="13.5" font-weight="800">3. Mask in Place</text>
  <text x="734" y="196" text-anchor="middle" font-size="11.5" fill="#475569">Overwrite matches with *</text>

  <rect x="896" y="150" width="250" height="62" rx="10" class="d-step-sky"/>
  <text x="1021" y="175" text-anchor="middle" font-size="13.5" font-weight="800">4. Redirect (sockhash)</text>
  <text x="1021" y="196" text-anchor="middle" font-size="11.5" fill="#475569">Deliver to same-node peer</text>

  <text x="38" y="233" class="mono bold" font-size="11.5" fill="#3730a3">LINUX KERNEL &#183; eBPF TCP SOCKET LAYER (MAPS PINNED UNDER /sys/fs/bpf)</text>

  <!-- Crisp Straight Data-Plane Arrows -->
  <line x1="152" y1="112" x2="152" y2="144" class="d-line" marker-end="url(#arr-i)"/>
  <line x1="284" y1="181" x2="314" y2="181" class="d-line" marker-end="url(#arr-i)"/>
  <line x1="572" y1="181" x2="602" y2="181" class="d-line" marker-end="url(#arr-i)"/>
  <line x1="858" y1="181" x2="888" y2="181" class="d-line" marker-end="url(#arr-i)"/>
  <line x1="1032" y1="150" x2="1032" y2="118" class="d-line-green" marker-end="url(#arr-g)"/>

  <!-- Bottom Row: Demo Control Plane -->
  <rect x="24" y="268" width="548" height="58" rx="11" class="d-agent"/>
  <text x="42" y="292" font-size="13.5" font-weight="800" fill="#78350f">Node Agent (Go DaemonSet &#183; 1 per node)</text>
  <text x="42" y="312" font-size="11.8" fill="#92400e">Compiles regex rules &#8594; DFA tables; pins kernel maps across restarts</text>

  <rect x="612" y="268" width="548" height="58" rx="11" class="d-cm"/>
  <text x="630" y="292" font-size="13.5" font-weight="800">Demo Rules Store: Kubernetes ConfigMap (dlp-rules)</text>
  <text x="630" y="312" font-size="11.8" fill="#475569">Edited live via Headlamp UI in the demo; watched via Kubernetes API</text>

  <line x1="612" y1="297" x2="580" y2="297" stroke="#d97706" stroke-width="2.2" marker-end="url(#arr-a)"/>
  <line x1="298" y1="268" x2="298" y2="250" stroke="#d97706" stroke-width="2.2" stroke-dasharray="5,3" marker-end="url(#arr-a)"/>
</svg>"""


def diagram_sidecar_pattern(_data):
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1184 234" width="1184" height="234" role="img" aria-label="Per-pod sidecar proxy architecture duplicating proxy containers and loopback hops across every pod">
  <defs>
    <marker id="arr-sc" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#e11d48"/>
    </marker>
    <marker id="arr-sc-b" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#4f46e5"/>
    </marker>
  </defs>
  <rect x="2" y="2" width="1180" height="230" rx="16" fill="#ffffff" stroke="#e2e8f0" stroke-width="1.6"/>
  <text x="24" y="28" class="mono muted bold" font-size="12.5">EXISTING PATTERN: PER-POD SIDECAR PROXY (REPEATED IN EVERY GUARDED POD)</text>

  <!-- Pod 1 -->
  <rect x="24" y="44" width="548" height="78" rx="13" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="38" y="64" class="mono muted bold" font-size="11.5">WORKLOAD POD 1</text>
  <rect x="38" y="72" width="160" height="38" rx="9" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.6"/>
  <text x="118" y="96" text-anchor="middle" font-size="13.2" font-weight="700" fill="#1e1b4b">App Container 1</text>
  <line x1="198" y1="91" x2="310" y2="91" stroke="#e11d48" stroke-width="2" marker-end="url(#arr-sc)"/>
  <text x="254" y="83" text-anchor="middle" class="mono" font-size="11.5" fill="#be123c">1. loopback</text>
  <rect x="318" y="72" width="238" height="38" rx="9" fill="#fff1f2" stroke="#e11d48" stroke-width="1.8"/>
  <text x="437" y="96" text-anchor="middle" font-size="12.6" font-weight="700" fill="#9f1239">Sidecar Proxy (tens of MiB*)</text>

  <!-- Pod 2 -->
  <rect x="24" y="136" width="548" height="78" rx="13" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="38" y="156" class="mono muted bold" font-size="11.5">WORKLOAD POD 2  (+ N MORE PODS ON THE SAME EDGE NODE)</text>
  <rect x="38" y="164" width="160" height="38" rx="9" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.6"/>
  <text x="118" y="188" text-anchor="middle" font-size="13.2" font-weight="700" fill="#1e1b4b">App Container 2</text>
  <line x1="198" y1="183" x2="310" y2="183" stroke="#e11d48" stroke-width="2" marker-end="url(#arr-sc)"/>
  <text x="254" y="175" text-anchor="middle" class="mono" font-size="11.5" fill="#be123c">1. loopback</text>
  <rect x="318" y="164" width="238" height="38" rx="9" fill="#fff1f2" stroke="#e11d48" stroke-width="1.8"/>
  <text x="437" y="188" text-anchor="middle" font-size="12.6" font-weight="700" fill="#9f1239">Sidecar Proxy (tens of MiB*)</text>

  <!-- Arrows from sidecars to model / cloud -->
  <path d="M 554 91 L 672 91 L 672 114 L 774 114" fill="none" stroke="#4f46e5" stroke-width="2.2" marker-end="url(#arr-sc-b)"/>
  <path d="M 554 183 L 672 183 L 672 146 L 774 146" fill="none" stroke="#4f46e5" stroke-width="2.2" marker-end="url(#arr-sc-b)"/>
  <text x="672" y="76" text-anchor="middle" class="mono" font-size="11" fill="#4338ca">2. separate TCP</text>
  <text x="672" y="206" text-anchor="middle" class="mono" font-size="11" fill="#4338ca">connection</text>

  <!-- Target LLM Box -->
  <rect x="782" y="64" width="374" height="128" rx="14" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
  <text x="969" y="102" text-anchor="middle" font-size="16" font-weight="800" fill="#0c4a6e">Local Model / Cloud Fallback</text>
  <text x="969" y="128" text-anchor="middle" font-size="13" fill="#0369a1">Ollama (Gemma 4 / SmolLM2) or Gemini</text>
  <rect x="814" y="144" width="310" height="32" rx="8" fill="#ffffff" stroke="#bae6fd" stroke-width="1.2"/>
  <text x="969" y="165" text-anchor="middle" class="mono" font-size="11.5" fill="#0369a1">N pods &#8658; N proxy processes &amp; O(N) RAM</text>
</svg>"""


def diagram_sidecarless_arch(_data):
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1184 252" width="1184" height="252" role="img" aria-label="Sidecarless node-level kernel enforcement architecture with zero proxies inside pods">
  <defs>
    <marker id="arr-sl-e" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#059669"/>
    </marker>
    <marker id="arr-sl-a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 0 1 L 9 5 L 0 9 z" fill="#d97706"/>
    </marker>
  </defs>
  <rect x="2" y="2" width="1180" height="248" rx="16" fill="#ffffff" stroke="#e2e8f0" stroke-width="1.6"/>

  <!-- User space band -->
  <rect x="20" y="16" width="1144" height="106" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
  <text x="36" y="36" class="mono muted bold" font-size="11.5">USER SPACE · EDGE WORKER NODE (0 SIDECARS · 0 MiB ADDED TO WORKLOAD PODS)</text>

  <rect x="36" y="48" width="218" height="60" rx="10" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.6"/>
  <text x="145" y="74" text-anchor="middle" font-size="14" font-weight="800" fill="#1e1b4b">App Pod 1</text>
  <text x="145" y="95" text-anchor="middle" font-size="11.5" fill="#4338ca">Unmodified · no proxy</text>

  <rect x="274" y="48" width="218" height="60" rx="10" fill="#eef2ff" stroke="#4f46e5" stroke-width="1.6"/>
  <text x="383" y="74" text-anchor="middle" font-size="14" font-weight="800" fill="#1e1b4b">App Pod 2 ... N</text>
  <text x="383" y="95" text-anchor="middle" font-size="11.5" fill="#4338ca">Unmodified · no proxy</text>

  <rect x="526" y="48" width="278" height="60" rx="10" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.6"/>
  <text x="665" y="74" text-anchor="middle" font-size="14" font-weight="800" fill="#0c4a6e">Local Model / Egress Gateway</text>
  <text x="665" y="95" text-anchor="middle" font-size="11.5" fill="#0369a1">Ollama (Gemma 4) or Gemini gateway</text>

  <rect x="844" y="48" width="304" height="60" rx="10" fill="#fffbeb" stroke="#d97706" stroke-width="1.8"/>
  <text x="996" y="74" text-anchor="middle" font-size="14" font-weight="800" fill="#92400e">Node DaemonSet Agent (1&times; / node)</text>
  <text x="996" y="95" text-anchor="middle" font-size="11.5" fill="#b45309">Watches ConfigMap · compiles DLP rules</text>

  <!-- Shared Linux Kernel band -->
  <rect x="20" y="138" width="1144" height="100" rx="12" fill="#ecfdf5" stroke="#059669" stroke-width="2"/>

  <rect x="36" y="152" width="768" height="52" rx="10" fill="#ffffff" stroke="#059669" stroke-width="1.8"/>
  <text x="420" y="175" text-anchor="middle" font-size="14.5" font-weight="800" fill="#064e3b">In-Path Kernel Socket Guard (Enforces Prompts &amp; Replies)</text>
  <text x="420" y="194" text-anchor="middle" font-size="12" fill="#047857">Inspects &amp; redacts directly on socket send &#8212; zero proxy hop, zero extra user-space copy</text>

  <rect x="844" y="152" width="304" height="52" rx="10" fill="#ffffff" stroke="#d97706" stroke-width="1.8"/>
  <text x="996" y="175" text-anchor="middle" font-size="13.5" font-weight="800" fill="#92400e">Pinned Kernel Rule Maps</text>
  <text x="996" y="194" text-anchor="middle" font-size="11.5" fill="#b45309">Decoupled data plane &#8212; survives restarts</text>

  <text x="36" y="226" class="mono bold" font-size="11.5" fill="#065f46">SHARED LINUX KERNEL · NODE-WIDE ENFORCEMENT PLANE</text>

  <!-- Data path arrows -->
  <line x1="145" y1="108" x2="145" y2="146" stroke="#059669" stroke-width="2.2" marker-end="url(#arr-sl-e)"/>
  <line x1="383" y1="108" x2="383" y2="146" stroke="#059669" stroke-width="2.2" marker-end="url(#arr-sl-e)"/>
  <line x1="665" y1="152" x2="665" y2="114" stroke="#059669" stroke-width="2.2" marker-end="url(#arr-sl-e)"/>

  <!-- Control plane arrow -->
  <line x1="996" y1="108" x2="996" y2="146" stroke="#d97706" stroke-width="2.2" stroke-dasharray="5,4" marker-end="url(#arr-sl-a)"/>
  <line x1="844" y1="178" x2="810" y2="178" stroke="#d97706" stroke-width="2.2" marker-end="url(#arr-sl-a)"/>
</svg>"""


VISUALS = {
    "problem-flow": diagram_problem_flow,
    "sidecar-pattern": diagram_sidecar_pattern,
    "sidecarless-arch": diagram_sidecarless_arch,
    "how-it-works": diagram_how_it_works,
    "few-items": chart_few_items,
    "heavy-masking": chart_heavy,
    "cpu-memory": chart_cpu_memory,
    "real-models": chart_models,
}


# ------------------------------------------------------------------ speaker photos & local logo

def encode_data_uri(path, mime):
    with open(path, "rb") as f:
        return "data:%s;base64,%s" % (mime, base64.b64encode(f.read()).decode("ascii"))


def load_speaker_photos():
    """Speaker portraits included in both slides/index.html and slides/index.local.html."""
    found = {}
    speakers_dir = os.path.join(HERE, "src", "speakers")
    for key, fname, mime in (
        ("ayo", "ayo-salawu.jpg", "image/jpeg"),
        ("anmol", "anmol-sachdeva.jpg", "image/jpeg"),
    ):
        p = os.path.join(speakers_dir, fname)
        if os.path.isfile(p):
            found[key] = encode_data_uri(p, mime)
    return found


def load_local_logo():
    """Linux Foundation event mark kept strictly outside git (slides/assets/)."""
    assets_dir = os.path.join(HERE, "assets")
    for fname, mime in (("one-summit-logo.svg", "image/svg+xml"), ("one-summit-logo.png", "image/png")):
        p = os.path.join(assets_dir, fname)
        if os.path.isfile(p):
            return encode_data_uri(p, mime)
    return None


# ------------------------------------------------------------------ reusable HTML fragments

MESH_HTML = """<div class="mesh-backdrop" aria-hidden="true">
  <svg viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" fill="none">
    <defs>
      <linearGradient id="mesh-g" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="#4f46e5" stop-opacity="0.24"/>
        <stop offset="50%" stop-color="#0284c7" stop-opacity="0.18"/>
        <stop offset="100%" stop-color="#10b981" stop-opacity="0.22"/>
      </linearGradient>
    </defs>
    <g stroke="url(#mesh-g)" stroke-width="1.2">
      <polygon points="0,0 240,130 480,40" fill="#4f46e5" fill-opacity="0.03"/>
      <polygon points="240,130 480,40 720,165" fill="#0284c7" fill-opacity="0.025"/>
      <polygon points="940,55 1210,150 1440,20" fill="#4f46e5" fill-opacity="0.035"/>
      <polygon points="940,55 1210,150 1100,360" fill="#0284c7" fill-opacity="0.03"/>
      <polygon points="1210,150 1440,320 1350,510" fill="#10b981" fill-opacity="0.035"/>
      <polygon points="1050,620 1310,690 1200,900" fill="#10b981" fill-opacity="0.04"/>
      <polygon points="1310,690 1440,900 1200,900" fill="#4f46e5" fill-opacity="0.035"/>
      <polygon points="0,680 215,740 135,900" fill="#4f46e5" fill-opacity="0.03"/>
      <line x1="980" y1="520" x2="1440" y2="820" stroke-dasharray="6,6"/>
    </g>
    <circle cx="240" cy="130" r="4" fill="#6366f1" fill-opacity="0.45"/>
    <circle cx="1210" cy="150" r="5" fill="#0284c7" fill-opacity="0.45"/>
    <circle cx="1100" cy="360" r="4" fill="#10b981" fill-opacity="0.45"/>
    <circle cx="1310" cy="690" r="5" fill="#4f46e5" fill-opacity="0.45"/>
  </svg>
</div>"""

TOKYO_SKYLINE_HTML = """<div class="tokyo-skyline" aria-hidden="true">
  <svg viewBox="0 0 1440 175" preserveAspectRatio="xMidYMax slice" fill="none">
    <!-- Subtle Rising Sun behind Mount Fuji -->
    <circle cx="370" cy="76" r="34" class="sky-sun"/>
    <!-- Horizon baseline -->
    <line x1="0" y1="168" x2="1440" y2="168" class="sky-stroke-3" stroke-width="1.5"/>
    <!-- Distant Mount Fuji with snow cap -->
    <path d="M 190 168 L 328 74 L 354 74 L 492 168" class="sky-stroke-2" stroke-width="1.8" stroke-linejoin="round"/>
    <path d="M 304 91 L 318 99 L 332 90 L 341 98 L 352 90 L 366 99 L 378 91" class="sky-stroke-2" stroke-width="1.4" stroke-linejoin="round"/>
    <!-- Torii Gate (left) -->
    <path d="M 52 104 Q 102 96 152 104" class="sky-stroke" stroke-width="2.2" stroke-linecap="round"/>
    <line x1="62" y1="114" x2="142" y2="114" class="sky-stroke" stroke-width="1.8"/>
    <line x1="76" y1="104" x2="72" y2="168" class="sky-stroke" stroke-width="2.2"/>
    <line x1="128" y1="104" x2="132" y2="168" class="sky-stroke" stroke-width="2.2"/>
    <line x1="102" y1="101" x2="102" y2="114" class="sky-stroke" stroke-width="1.8"/>
    <!-- Five-story Pagoda (Goju-no-to) -->
    <path d="M 548 168 L 548 150 L 538 150 L 552 140 L 552 132 L 542 132 L 555 123 L 555 115 L 546 115 L 558 106 L 558 98 L 550 98 L 566 86 L 582 98 L 574 98 L 574 106 L 586 115 L 577 115 L 577 123 L 590 132 L 580 132 L 580 140 L 594 150 L 584 150 L 584 168" class="sky-stroke" stroke-width="1.6" stroke-linejoin="round"/>
    <line x1="566" y1="86" x2="566" y2="66" class="sky-stroke" stroke-width="1.6"/>
    <!-- Shinjuku / Marunouchi skyline blocks -->
    <path d="M 620 168 L 620 120 L 656 120 L 656 168 M 664 168 L 664 96 L 702 96 L 702 168 M 708 168 L 708 112 L 736 112 L 736 168 M 744 168 L 744 82 L 774 72 L 804 82 L 804 168" class="sky-stroke-3" stroke-width="1.5" stroke-linejoin="round"/>
    <line x1="674" y1="108" x2="692" y2="108" class="sky-stroke-3" stroke-width="1"/>
    <line x1="674" y1="120" x2="692" y2="120" class="sky-stroke-3" stroke-width="1"/>
    <line x1="756" y1="92" x2="792" y2="92" class="sky-stroke-3" stroke-width="1"/>
    <line x1="756" y1="106" x2="792" y2="106" class="sky-stroke-3" stroke-width="1"/>
    <!-- Tokyo Tower -->
    <path d="M 852 168 Q 876 128 886 44 L 892 44 Q 902 128 926 168" class="sky-stroke" stroke-width="1.9" stroke-linejoin="round"/>
    <path d="M 870 168 Q 889 144 908 168" class="sky-stroke" stroke-width="1.6"/>
    <line x1="889" y1="44" x2="889" y2="20" class="sky-stroke" stroke-width="1.8"/>
    <rect x="875" y="106" width="28" height="9" class="sky-stroke" stroke-width="1.6"/>
    <rect x="881" y="64" width="16" height="7" class="sky-stroke" stroke-width="1.5"/>
    <line x1="872" y1="138" x2="906" y2="138" class="sky-stroke" stroke-width="1.2"/>
    <!-- Mid-right skyline & Rainbow Bridge hint -->
    <path d="M 960 168 L 960 116 L 1002 116 L 1002 168 M 1012 168 L 1012 100 L 1048 100 L 1048 168 M 1058 168 L 1058 128 L 1110 128 L 1110 168" class="sky-stroke-3" stroke-width="1.5" stroke-linejoin="round"/>
    <path d="M 1116 154 Q 1162 122 1208 154" class="sky-stroke-2" stroke-width="1.4"/>
    <line x1="1132" y1="134" x2="1132" y2="168" class="sky-stroke-2" stroke-width="1.5"/>
    <line x1="1192" y1="134" x2="1192" y2="168" class="sky-stroke-2" stroke-width="1.5"/>
    <!-- Tokyo Skytree (right) -->
    <path d="M 1244 168 L 1264 58 L 1272 58 L 1292 168" class="sky-stroke-2" stroke-width="1.8" stroke-linejoin="round"/>
    <line x1="1268" y1="58" x2="1268" y2="12" class="sky-stroke-2" stroke-width="1.8"/>
    <rect x="1256" y="76" width="24" height="8" rx="2" class="sky-stroke-2" stroke-width="1.6"/>
    <rect x="1260" y="52" width="16" height="6" rx="2" class="sky-stroke-2" stroke-width="1.5"/>
    <line x1="1253" y1="120" x2="1283" y2="120" class="sky-stroke-2" stroke-width="1.1"/>
    <line x1="1249" y1="144" x2="1287" y2="144" class="sky-stroke-2" stroke-width="1.1"/>
    <!-- Far-right buildings -->
    <path d="M 1318 168 L 1318 118 L 1356 118 L 1356 168 M 1364 168 L 1364 134 L 1408 134 L 1408 168" class="sky-stroke-3" stroke-width="1.4"/>
  </svg>
</div>"""

TERM_HINT = (
    "Runner is not connected. Copy any command to run it in the repo root, "
    "or start the local runner:\n\n    python3 slides/serve.py"
)


def avatar_html(photos, key, monogram, alt, pos_cls, sm=False):
    ring_cls = "avatar-ring sm" if sm else "avatar-ring"
    if key in photos:
        inner = '<img src="%s" alt="%s" class="%s">' % (photos[key], esc(alt), pos_cls)
    else:
        inner = '<span class="avatar-monogram" aria-hidden="true">%s</span>' % esc(monogram)
    return '<div class="%s"><div class="avatar-inner">%s</div></div>' % (ring_cls, inner)


def step_card_html(commands, cmd_id, phase_id, title, token_card=False, btn_label="Run"):
    cmd = commands[cmd_id]
    shown = serve.display(cmd)
    card_cls = "step-card token-card" if token_card else "step-card"
    run_cls = "btn btn-run emerald" if token_card else "btn btn-run primary"
    return (
        '<div class="%s" data-cmd="%s" data-phase="%s" data-title="%s" data-display="%s">'
        '<div class="step-top"><span class="step-title">%s</span>'
        '<span class="step-state" data-state="idle" role="status">idle</span></div>'
        '<code class="step-cmd">%s</code>'
        '<div class="step-actions">'
        '<button type="button" class="%s" disabled title="Start python3 slides/serve.py to run">%s</button>'
        '<button type="button" class="btn btn-stop danger" disabled>Stop</button>'
        '<button type="button" class="btn btn-copy">Copy</button>'
        '</div></div>'
    ) % (
        card_cls, esc(cmd_id), esc(phase_id), esc(title), esc(shown),
        esc(title), esc(shown), run_cls, esc(btn_label)
    )


def manual_step_html(title, body_html):
    return (
        '<div class="step-card">'
        '<div class="step-top"><span class="step-title">%s</span>'
        '<span class="step-state">manual UI</span></div>'
        '<div style="font-size:0.86rem;color:var(--ink-2);line-height:1.45;">%s</div>'
        '</div>'
    ) % (esc(title), body_html)


def report_step_html():
    return (
        '<div class="step-card">'
        '<div class="step-top"><span class="step-title">Open rendered benchmark report</span>'
        '<span class="step-state">browser tab</span></div>'
        '<div class="step-actions">'
        '<a class="btn primary btn-open-report" href="../results/report.html" target="_blank" rel="noopener noreferrer" aria-disabled="true">Open results/report.html</a>'
        '</div></div>'
    )


def terminal_html(slide_num):
    return (
        '<div class="term" id="term-%d">'
        '<div class="term-head">'
        '<span class="term-title">terminal</span>'
        '<div class="term-tools">'
        '<span class="term-state" data-state="idle" role="status">ready</span>'
        '<button type="button" class="term-btn btn-term-theme" title="Toggle terminal Light / Dark contrast (Key: T)">Light</button>'
        '<button type="button" class="term-btn btn-copy-out">Copy</button>'
        '<button type="button" class="term-btn btn-clear">Clear</button>'
        '<button type="button" class="term-btn btn-expand" title="Key: E">Expand</button>'
        '</div></div>'
        '<pre class="term-out" tabindex="0"><span class="hint">%s</span></pre>'
        '</div>'
    ) % (slide_num, esc(TERM_HINT))


# ------------------------------------------------------------------ 15 slides

def build_slides(deck, data, visuals, commands, photos, event_logo):
    meta = deck["slides"]
    ph = deck["placeholders"]
    r1m = data["heavy_mean_ratio"]["1m"]
    r5m = data["heavy_mean_ratio"]["5m"]
    mem_s_a, mem_s_m = data["memory"][GUARD_SMALL]
    mem_l_a, mem_l_m = data["memory"][GUARD_LARGE]
    mem_sc, _ = data["memory"][SIDECAR]
    cpu_s = data["per_gib"][GUARD_SMALL]
    cpu_l = data["per_gib"][GUARD_LARGE]
    cpu_sc = data["per_gib"][SIDECAR]

    def wrap(n, inner_html):
        s = meta[n]
        app = ' data-appendix="1"' if s["kind"] == "appendix" else ""
        return (
            '<section class="slide" id="slide-%d" data-n="%d" data-name="%s" data-seconds="%d"%s aria-label="Slide %d: %s">'
            '%s</section>'
        ) % (n, n, esc(s["name"]), s["seconds"], app, n, esc(s["name"]), inner_html)

    slides = []

    # ---- Slide 1: Cover (no footer; minimal Tokyo skyline line drawing at bottom)
    slides.append(wrap(1, """%s
%s
<div class="slide-inner">
  <div class="cover-wrap">
    <h1 class="hero-title">Kernel-Level AI Guardrails:<br><span class="grad-text">eBPF-Driven Data Leak Prevention</span> for Edge LLMs</h1>
    <div class="cover-meta-card">
      <div class="cover-speakers-line">Ayo Salawu &amp; Anmol Krishan Sachdeva</div>
    </div>
  </div>
</div>""" % (MESH_HTML, TOKYO_SKYLINE_HTML)))

    # ---- Slide 2: Speakers (Sessionize bios, circular photos, LinkedIn & X links)
    slides.append(wrap(2, """<div class="slide-inner">
  <h2 class="slide-title">Speakers</h2>
  <div class="grid-2" style="margin-top:8px;">
    <div class="card top-indigo speaker-card">
      %s
      <h3 class="speaker-name">Ayo Salawu</h3>
      <div class="speaker-title">Senior Software Engineer, Google</div>
      <p class="speaker-bio">Helping enterprises adopt API-first, modern cloud architectures. KubeCon NA 2025 speaker, BFuTr 2026 Speaker, Google Elevate 2025 presenter, and Toronto Collision panelist focusing on Kubernetes platform engineering and AI infrastructure.</p>
      <div class="social-links">
        <a class="social-link li" href="https://www.linkedin.com/in/ayo-salawu-b9b3015/" target="_blank" rel="noopener noreferrer">%s<span>LinkedIn</span></a>
        <a class="social-link x" href="https://x.com/cloudasal" target="_blank" rel="noopener noreferrer">%s<span>@cloudasal</span></a>
      </div>
    </div>
    <div class="card top-sky speaker-card">
      %s
      <h3 class="speaker-name">Anmol Krishan Sachdeva</h3>
      <div class="speaker-title sky">Staff Architect and Delivery Executive, Google</div>
      <p class="speaker-bio">Technologist and speaker at 100+ global conferences, bridging technical deep dives with architectural strategy. Advocate for sustainable innovation, Distinguished Lecturer, Adjunct Professor, and published researcher.</p>
      <div class="social-links">
        <a class="social-link li" href="https://www.linkedin.com/in/greatdevaks" target="_blank" rel="noopener noreferrer">%s<span>LinkedIn</span></a>
        <a class="social-link x" href="https://x.com/greatdevaks" target="_blank" rel="noopener noreferrer">%s<span>@greatdevaks</span></a>
      </div>
    </div>
  </div>
</div>""" % (
        avatar_html(photos, "ayo", "AS", "Ayo Salawu", "pos-ayo"),
        LI_ICON,
        X_ICON,
        avatar_html(photos, "anmol", "AKS", "Anmol Krishan Sachdeva", "pos-anmol"),
        LI_ICON,
        X_ICON,
    )))

    # ---- Slide 3: Session Disclaimer (clean title, no duplicate eyebrow or "Please Note")
    slides.append(wrap(3, """<div class="slide-inner">
  <h2 class="slide-title">Session Disclaimer</h2>
  <div class="card top-amber">
    <div class="disclaimer-stack">
      <div class="disclaimer-item">
        <div class="disclaimer-label">Personal Views</div>
        <p class="disclaimer-text">All views shared today are our personal views, not those of any organization we are associated with or our past/present employers.</p>
      </div>
      <div class="disclaimer-item sky">
        <div class="disclaimer-label">Synthetic Test Data</div>
        <p class="disclaimer-text">Every sensitive information like card number, SSN, email address, phone number, and API key shown is synthetic test data.</p>
      </div>
      <div class="disclaimer-item amber">
        <div class="disclaimer-label">Reference Blueprint</div>
        <p class="disclaimer-text">The <a href="%s" target="_blank" rel="noopener noreferrer" style="color:var(--indigo);text-decoration:underline;text-underline-offset:3px;">repository</a> demonstrated in this session provides a reference blueprint. Review the Limitations slide (Slide 14) and the repository's Limitations section before using it outside a test cluster.</p>
      </div>
    </div>
  </div>
</div>""" % esc(ph["L1"]["value"])))

    # ---- Slide 4: Agenda
    slides.append(wrap(4, """<div class="slide-inner">
  <h2 class="slide-title">Agenda</h2>
  <div class="grid-5" style="margin-top:8px;">
    <div class="card top-rose agenda-card" style="min-height:240px;justify-content:flex-start;">
      <div class="agenda-num" style="color:var(--rose);">01</div>
      <h3 class="agenda-title">Edge LLMs &amp; Problem</h3>
      <p class="agenda-desc">Edge LLMs and sensitive data leaving pods unredacted.</p>
    </div>
    <div class="card top-amber agenda-card" style="min-height:240px;justify-content:flex-start;">
      <div class="agenda-num" style="color:var(--amber);">02</div>
      <h3 class="agenda-title">Sidecar to Sidecarless</h3>
      <p class="agenda-desc">Per-pod sidecar trade-offs, node-level kernel enforcement, and eBPF design.</p>
    </div>
    <div class="card top-indigo agenda-card" style="min-height:240px;justify-content:flex-start;">
      <div class="agenda-num" style="color:var(--indigo);">03</div>
      <h3 class="agenda-title">Live Demos</h3>
      <p class="agenda-desc">Gemma 4 redaction, 4-path benchmark, live DLP rule updates, restarts, and Gemini gateway.</p>
    </div>
    <div class="card top-sky agenda-card" style="min-height:240px;justify-content:flex-start;">
      <div class="agenda-num" style="color:var(--sky);">04</div>
      <h3 class="agenda-title">Results &amp; Summary</h3>
      <p class="agenda-desc">Measured latency, CPU, and memory benchmarks plus sidecar vs. sidecarless summary.</p>
    </div>
    <div class="card top-emerald agenda-card" style="min-height:240px;justify-content:flex-start;">
      <div class="agenda-num" style="color:var(--emerald);">05</div>
      <h3 class="agenda-title">Takeaways &amp; Limits</h3>
      <p class="agenda-desc">Where each approach wins, kernel and transport limits, and Q&amp;A.</p>
    </div>
  </div>
</div>"""))

    # ---- Slide 5: 01 Edge LLM Context (NEW)
    slides.append(wrap(5, """<div class="slide-inner">
  <div><span class="pill rose">01 &#183; Edge LLM Context</span></div>
  <h2 class="slide-title">Characteristics of Edge LLM Workloads</h2>
  <div class="grid-2" style="gap:18px;margin-top:4px;">
    <div class="card top-indigo" style="padding:22px 24px;">
      <div style="font-size:1.06rem;font-weight:800;color:var(--indigo);">Small &amp; Domain-Specific Models</div>
      <p style="font-size:0.94rem;color:var(--ink-2);margin-top:10px;line-height:1.55;">Edge deployments favor compact <strong>Small Language Models (SLMs)</strong> and specialized, <strong>domain-specific models</strong> (such as <code>gemma4:e2b</code> and <code>smollm2:1.7b</code> via Ollama) tuned for focused tasks rather than large generalist cloud models.</p>
    </div>
    <div class="card top-sky" style="padding:22px 24px;">
      <div style="font-size:1.06rem;font-weight:800;color:var(--sky);">Bounded Prompt &amp; Reply Sizes</div>
      <p style="font-size:0.94rem;color:var(--ink-2);margin-top:10px;line-height:1.55;">Context windows are modest &#8212; <code>smollm2:1.7b</code> has an <strong>8K-token</strong> window (~32 KB) and <code>gemma4:e2b</code> has a <strong>128K-token</strong> window (~0.5 MB) at ~4 chars/token. Typical interactive prompts sit in the <strong>1 &#8211; 16 KiB</strong> range.</p>
    </div>
    <div class="card top-amber" style="padding:22px 24px;">
      <div style="font-size:1.06rem;font-weight:800;color:var(--amber);">Constrained Edge Hardware</div>
      <p style="font-size:0.94rem;color:var(--ink-2);margin-top:10px;line-height:1.55;">Edge nodes run on tight <strong>RAM and CPU budgets</strong> shared across model weights, KV cache, and co-located workload pods &#8212; leaving little headroom for heavy per-pod infrastructure.</p>
    </div>
    <div class="card top-emerald" style="padding:22px 24px;">
      <div style="font-size:1.06rem;font-weight:800;color:var(--emerald);">Local-First with Cloud Fallback</div>
      <p style="font-size:0.94rem;color:var(--ink-2);margin-top:10px;line-height:1.55;">Most inference runs locally on the edge node over plain HTTP for low latency and data locality, falling back to a cloud-hosted generalist LLM (e.g. <strong>Gemini</strong>) only when broader reasoning is required.</p>
    </div>
  </div>
</div>"""))

    # ---- Slide 6: 01 Problem Statement (formerly Slide 5)
    slides.append(wrap(6, """<div class="slide-inner">
  <div><span class="pill rose">01 &#183; Problem Statement</span></div>
  <h2 class="slide-title">Sensitive Data Leaves Edge Pods in Unredacted LLM Traffic</h2>
  <div class="grid-2" style="align-items:stretch;">
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="card top-rose" style="flex:1;">
        <div class="mono" style="font-size:0.78rem;font-weight:800;color:var(--rose-ink);text-transform:uppercase;margin-bottom:10px;">Outbound Prompt Payload (Synthetic Data)</div>
        <div class="prompt-box">
          I am John Doe. My card is <span class="pii-hi">4111 1111 1111 1111</span>, my SSN is <span class="pii-hi">123-45-6789</span>, my mail is <span class="pii-hi">john.doe@example.com</span>, my phone is <span class="pii-hi">+81 90 1234 5678</span> and my API key is <span class="pii-hi">AIzaSyA1234567890abcdefghijklmnopqrstuv</span>. Summarise my bill.
        </div>
      </div>
      <div class="grid-3">
        <div class="card" style="padding:14px 16px;">
          <div style="font-size:0.92rem;font-weight:800;color:var(--rose-ink);">Bidirectional Leak</div>
          <div style="font-size:0.84rem;color:var(--ink-2);margin-top:5px;line-height:1.4;">Prompts leak user PII; unguarded replies can echo secrets back.</div>
        </div>
        <div class="card" style="padding:14px 16px;">
          <div style="font-size:0.92rem;font-weight:800;color:var(--indigo);">Limited Edge Resources</div>
          <div style="font-size:0.84rem;color:var(--ink-2);margin-top:5px;line-height:1.4;">Model weights &amp; KV cache compete for tight edge RAM and CPU; DLP must stay lightweight.</div>
        </div>
        <div class="card" style="padding:14px 16px;">
          <div style="font-size:0.92rem;font-weight:800;color:var(--amber);">App-Level DLP Burden</div>
          <div style="font-size:0.84rem;color:var(--ink-2);margin-top:5px;line-height:1.4;">In-app DLP forces teams to add SDKs, edit prompt code, and rebuild every service.</div>
        </div>
      </div>
    </div>
    <div class="svg-wrap">%s</div>
  </div>
</div>""" % visuals["problem-flow"]))

    # ---- Slide 7: 02 Existing Pattern: Sidecar Proxies (NEW)
    slides.append(wrap(7, """<div class="slide-inner">
  <div><span class="pill amber">02 &#183; Existing Pattern</span></div>
  <h2 class="slide-title">Per-Pod Sidecar Proxies &#8212; and Their Edge Trade-Offs</h2>
  <div class="svg-wrap compact">%s</div>
  <div class="grid-3">
    <div class="card top-rose" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--rose-ink);">Per-Pod RAM Multiplication</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">Every MiB taken by a per-pod proxy (typically <strong>tens of MiB</strong> per pod*) multiplies linearly with each pod &#8212; leaving less RAM for model weights &amp; KV cache.</div>
    </div>
    <div class="card top-amber" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--amber);">Extra Network Hop &amp; CPU Overhead</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">Crosses two TCP connections (app &#8594; localhost proxy &#8594; model) with an extra user-space copy &#8212; adding <strong>low-millisecond</strong> latency and higher CPU load under heavy regex redaction*.</div>
    </div>
    <div class="card top-indigo" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--indigo);">Injection &amp; Lifecycle Coupling</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">Depends on admission webhooks (missed pods bypass DLP); upgrading or restarting the sidecar proxy recycles workload pods.</div>
    </div>
  </div>
  <div class="callout-strip" style="padding:10px 16px;">
    <strong>Why teams still use sidecars:</strong> Protocol-aware HTTP/JSON parsing, structured rejection errors, zero application code changes, and independence from host Linux kernel versions.
  </div>
  <div class="method-bar">
    <span>*Orders of magnitude are representative of benchmarks run on a finite pool of machines while preparing this session (exact setup &amp; figures on Slides 12&#8211;13).</span>
  </div>
</div>""" % visuals["sidecar-pattern"]))

    # ---- Slide 8: 02 Sidecarless Approach & Architecture (NEW)
    slides.append(wrap(8, """<div class="slide-inner">
  <div><span class="pill emerald">02 &#183; Sidecarless Approach</span></div>
  <h2 class="slide-title">The Sidecarless Approach: Node-Level Kernel Enforcement</h2>
  <div class="svg-wrap compact">%s</div>
  <div class="grid-3">
    <div class="card top-emerald" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--emerald);">One Guard Per Node (Not Per Pod)</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">A single DaemonSet agent loads enforcement once into the shared host kernel &#8212; <strong>0 sidecars</strong> and <strong>0 MiB added</strong> to workload pods, regardless of pod count.</div>
    </div>
    <div class="card top-indigo" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--indigo);">In-Path Socket Interception</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">Inspects and redacts bytes directly inside the Linux kernel socket layer on send &#8212; eliminating the extra loopback hop and user-space proxy copy.</div>
    </div>
    <div class="card top-amber" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--amber);">Decoupled Control &amp; Data Plane</div>
      <div style="font-size:0.85rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">The agent compiles DLP rules into pinned kernel maps; enforcement stays active in the kernel even while the DaemonSet agent restarts.</div>
    </div>
  </div>
</div>""" % visuals["sidecarless-arch"]))

    # ---- Slide 9: 02 eBPF-Based Approach & Demo Setup (formerly Slide 7)
    slides.append(wrap(9, """<div class="slide-inner">
  <div><span class="pill">02 &#183; eBPF-Based Approach &amp; Demo Setup</span></div>
  <h2 class="slide-title">In-Place Socket Redaction with eBPF &amp; Demo Setup</h2>
  <div class="svg-wrap compact">%s</div>
  <div class="grid-3">
    <div class="card top-indigo" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--indigo);">Why Deterministic Finite Automata (DFA)?</div>
      <div style="font-size:0.84rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">The Linux eBPF verifier forbids backtracking regex engines in the kernel. The agent compiles rules into flat <strong>DFA lookup tables</strong> in user space so <code>sk_msg</code> scans 1 byte per table lookup.</div>
    </div>
    <div class="card top-sky" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--sky);">Two DFA Table Layouts (Small vs. Large)</div>
      <div style="font-size:0.84rem;color:var(--ink-2);margin-top:6px;line-height:1.45;"><strong>Small tables</strong> (up to 4 tables &times; 2,048 DFA states*, ~3 MiB) use less RAM and recompile quickly on edits; <strong>Large table</strong> (1 merged table &times; 8,192 states*, ~9 MiB) does fewer lookups/byte on large bodies.</div>
    </div>
    <div class="card top-amber" style="padding:14px 18px;">
      <div style="font-size:0.94rem;font-weight:800;color:var(--amber);">Demo Control Plane</div>
      <div style="font-size:0.84rem;color:var(--ink-2);margin-top:6px;line-height:1.45;">In this lab demo, a Go DaemonSet watches the <code>dlp-rules</code> ConfigMap (edited live in <strong>Headlamp UI</strong>) and pins BPF maps under <code>/sys/fs/bpf</code> so enforcement survives agent restarts.</div>
    </div>
  </div>
  <div class="method-bar">
    <span>*DFA states are state-machine slots tracking byte-by-byte match progress (idle, in-progress candidate, or accepting match) inside each compiled lookup table.</span>
  </div>
</div>""" % visuals["how-it-works"]))

    # ---- Slide 10: Live Demo 1
    slides.append(wrap(10, """<div class="slide-inner">
  <div><span class="pill">Demo 1</span></div>
  <h2 class="slide-title">Local Redaction, 4-Path Benchmark &amp; Real Model</h2>
  <div class="demo-layout">
    <div class="demo-left">
      <div class="phase-tabs" role="tablist">
        <button type="button" class="phase-tab" data-phase="0" aria-pressed="false">Pre-Flight <span class="phase-dot"></span></button>
        <button type="button" class="phase-tab" data-phase="1" aria-pressed="true">1 &#183; Redaction &amp; Gemma <span class="phase-dot"></span></button>
        <button type="button" class="phase-tab" data-phase="2" aria-pressed="false">2 &#183; 4-Path Benchmark <span class="phase-dot"></span></button>
        <button type="button" class="phase-tab" data-phase="3" aria-pressed="false">3 &#183; Real Model Timing <span class="phase-dot"></span></button>
      </div>
      <div class="phase-pane" data-phase="0">
        <div class="stored-note"><strong>What this verifies:</strong> Confirm the eBPF DaemonSet agents, demo workload pods, and active <code>dlp-rules</code> ConfigMap are healthy before starting.</div>
        %s
        %s
        %s
      </div>
      <div class="phase-pane current" data-phase="1">
        <div class="stored-note"><strong>Expected result:</strong> Every synthetic PII item is overwritten with asterisks in transit; when asked to repeat the card number, Gemma 4 only repeats asterisks because it never sees the real digits.</div>
        %s
        %s
      </div>
      <div class="phase-pane" data-phase="2">
        <div class="stored-note"><strong>Expected result:</strong> Compares direct traffic, both eBPF table layouts, and the sidecar proxy. Up to 16 KiB, the kernel guard adds no measurable latency vs. +1.1&#8211;2.2 ms for the sidecar; under heavy redaction, the guard adds ~%.1f&times; less latency at 1 MiB and ~%.0f&times; less at 5 MiB.</div>
        %s
        %s
        %s
      </div>
      <div class="phase-pane" data-phase="3">
        <div class="stored-note"><strong>Expected result:</strong> On a ~1 KiB prompt, Gemma 4 takes ~1.3 seconds to generate a reply, so total request time looks similar across all four paths. Underneath, DLP inspection takes <strong>0.06&#8211;0.07 ms</strong> (64&#8211;69 &mu;s) inside eBPF versus <strong>2.0 ms</strong> of CPU time in the sidecar proxy.</div>
        %s
      </div>
    </div>
    %s
  </div>
</div>""" % (
        step_card_html(commands, "check-agents", "0", "Check guard agents (dlp-system)"),
        step_card_html(commands, "check-demo-pods", "0", "Check demo pods (dlp-demo)"),
        step_card_html(commands, "show-rules", "0", "Inspect dlp-rules ConfigMap"),
        step_card_html(commands, "send-pii", "1", "Send prompt with 5 synthetic PII items"),
        step_card_html(commands, "ask-model", "1", "Ask Gemma 4 to repeat a card number"),
        r1m, r5m,
        step_card_html(commands, "bench-trend", "2", "Run 4-path benchmark (1 round, ~1 min)"),
        step_card_html(commands, "report", "2", "Regenerate results/report.html charts"),
        report_step_html(),
        step_card_html(commands, "gemma", "3", "Time Gemma 4 across all 4 paths (2 reqs)"),
        terminal_html(10),
    )))

    # ---- Slide 11: Live Demo 2
    slides.append(wrap(11, """<div class="slide-inner">
  <div><span class="pill emerald">Demo 2</span></div>
  <h2 class="slide-title">Live DLP Rule Updates, Zero-Gap Restarts &amp; Cloud Gateway</h2>
  <div class="demo-layout">
    <div class="demo-left">
      <div class="phase-tabs" role="tablist">
        <button type="button" class="phase-tab" data-phase="4" aria-pressed="true">4 &#183; Rule Reload &amp; Restart <span class="phase-dot"></span></button>
        <button type="button" class="phase-tab" data-phase="5" aria-pressed="false">5 &#183; Cloud Fallback (Gemini) <span class="phase-dot"></span></button>
      </div>
      <div class="phase-pane current" data-phase="4">
        <div class="stored-note"><strong>Expected result:</strong> Adding <code>OrderId</code> in Headlamp updates kernel enforcement in 1.4 s (small tables) or 6.5 s (large table) with zero pod restarts; restarting the DaemonSet agent under load leaks <strong>0 of 736</strong> requests across new and open connections.</div>
        %s
        %s
        %s
        %s
      </div>
      <div class="phase-pane" data-phase="5">
        <div class="stored-note"><strong>Before running:</strong> GCP OAuth tokens expire after ~60 minutes. Click <strong>Refresh Token</strong> first, then send a prompt to Gemini through the node-local egress gateway to verify both prompt and reply masking.</div>
        %s
        %s
      </div>
    </div>
    %s
  </div>
</div>""" % (
        step_card_html(commands, "check-rule", "4", "1. Before rule add: send ORD-12345678"),
        manual_step_html(
            "2. Edit ConfigMap live in Headlamp UI",
            "Open Headlamp &#8594; <code>dlp-system</code> &#8594; ConfigMaps &#8594; <code>dlp-rules</code> &#8594; add key <code>OrderId</code> = <code>ORD-[0-9]{8}</code> &#8594; Save (no pod restart)."
        ),
        step_card_html(commands, "check-rule", "4", "3. After rule add: verify ORD-12345678 is masked"),
        step_card_html(commands, "test-restart", "4", "4. Restart DaemonSet agent under load (40 s)"),
        step_card_html(commands, "refresh-cloud-token", "5", "1. Refresh GCP OAuth token & reload cloud-gateway", token_card=True, btn_label="Refresh Token"),
        step_card_html(commands, "ask-cloud", "5", "2. Ask Gemini via node-local egress gateway"),
        terminal_html(11),
    )))

    # ---- Slide 12: 04 Measured Results (formerly Slide 8)
    slides.append(wrap(12, """<div class="slide-inner">
  <div><span class="pill sky">04 &#183; Measured Results</span></div>
  <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;">
    <h2 class="slide-title">Edge Payloads &amp; Heavy Redaction</h2>
    <div class="chart-tabs" role="tablist">
      <button type="button" class="chart-tab active" data-chart="few">Few Secrets (256 B &#8211; 5 MiB)</button>
      <button type="button" class="chart-tab" data-chart="heavy">Heavy Redaction (20&#8211;90%% Sensitive)</button>
    </div>
  </div>
  <div class="chart-panel active" data-chart="few">
    <div class="svg-wrap compact">%s</div>
  </div>
  <div class="chart-panel" data-chart="heavy">
    <div class="svg-wrap compact">%s</div>
  </div>
  <div class="grid-3">
    <div class="card left-indigo" style="padding:14px 16px;">
      <div style="font-size:0.92rem;font-weight:800;color:var(--indigo);">Heavy Redaction Advantage</div>
      <div style="font-size:0.86rem;color:var(--ink-2);margin-top:5px;line-height:1.42;">Guard incurs <strong>~%.1f&times; lower</strong> mean added latency at 1 MiB (6 cases) and <strong>~%.0f&times; lower</strong> at 5 MiB (80&#8211;177 ms vs. 3.6&#8211;8.8 s).</div>
    </div>
    <div class="card left-emerald" style="padding:14px 16px;">
      <div style="font-size:0.92rem;font-weight:800;color:var(--emerald);">Real Models (Gemma 4 &amp; SmolLM2)</div>
      <div style="font-size:0.86rem;color:var(--ink-2);margin-top:5px;line-height:1.42;">On a ~1 KiB prompt, DLP inspection takes <strong>0.06&#8211;0.09 ms</strong> (64&#8211;86 &mu;s) inside eBPF vs. <strong>2.0&#8211;2.2 ms</strong> sidecar CPU &#8212; tiny compared to ~1.3 s (Gemma 4) model inference.</div>
    </div>
    <div class="card left-rose" style="padding:14px 16px;">
      <div style="font-size:0.92rem;font-weight:800;color:var(--rose-ink);">Where Sidecar Wins</div>
      <div style="font-size:0.86rem;color:var(--ink-2);margin-top:5px;line-height:1.42;">At <strong>5 MiB with few items</strong>, sidecar is faster (reply: +18.3 ms vs. +29.9&#8211;32.7 ms). Context: Gemma 4 ~0.5 MB, SmolLM2 ~32 KB.</div>
    </div>
  </div>
  <div class="method-bar">
    <span>%s</span>
  </div>
</div>""" % (visuals["few-items"], visuals["heavy-masking"], r1m, r5m, esc(deck["method_note"]))))

    # ---- Slide 13: 04 Sidecar vs. Sidecarless Summary (formerly Slide 6)
    slides.append(wrap(13, """<div class="slide-inner">
  <div><span class="pill amber">04 &#183; Sidecar vs. Sidecarless</span></div>
  <h2 class="slide-title">Sidecar Proxy vs. Kernel Guard &#8212; Summary</h2>
  <table class="data-table">
    <thead>
      <tr>
        <th style="width:19%%;">Dimension</th>
        <th style="width:40.5%%;color:#fda4af;">Sidecar Proxy (agentgateway v1.8.1)</th>
        <th style="width:40.5%%;color:#6ee7b7;">Sidecarless Kernel Guard (eBPF)</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>Memory Footprint</td>
        <td><strong>%.1f MiB resident per pod</strong> &#8212; multiplies with every model or workload pod on the node.</td>
        <td><strong>%.1f MiB agent + %.1f MiB maps once per node</strong>; <strong>0 MiB added</strong> to workload pods (cgroup measured).</td>
      </tr>
      <tr>
        <td>Network Path &amp; Latency</td>
        <td>Extra TCP/loopback hop &amp; user-space copy: <strong>+1.1 to +2.2 ms</strong> median added (&le; 16 KiB).</td>
        <td>In-kernel scan + same-node sockhash redirect: <strong>&le; 0 ms</strong> median added (&le; 16 KiB, few items).</td>
      </tr>
      <tr>
        <td>CPU Efficiency</td>
        <td><strong>%.1f seconds of CPU time per GiB</strong> across the 36-case suite; rises sharply under heavy redaction.</td>
        <td><strong>%.1f &#8211; %.1f seconds of CPU time per GiB</strong> (~7.2&times; less CPU time/GiB across the same suite).</td>
      </tr>
      <tr>
        <td>Injection &amp; Lifecycle</td>
        <td>Requires pod injection webhooks; missed pods bypass policy; proxy upgrades recycle pods.</td>
        <td>Enforced node-wide by port via <code>sockops</code>; pinned BPF maps survive agent restarts (<strong>0 leaked</strong>).</td>
      </tr>
    </tbody>
  </table>
  <div class="callout-strip">
    <strong>Where Sidecars Still Win:</strong> For multi-MiB payloads with sparse secrets, the sidecar added less latency (<strong>5 MiB reply: +18.3 ms</strong> median vs. <strong>+29.9 &#8211; 32.7 ms</strong> for the guard). Sidecars also run on any Linux kernel and can parse HTTP/JSON or reject requests with structured errors.
  </div>
  <div class="method-bar">
    <span>Benchmark note: Measured medians and run totals across 36 interleaved cases on a 16-CPU x86-64 Linux 7.1.6 test cluster (setup in Appendix B).</span>
  </div>
</div>""" % (mem_sc, mem_s_a, mem_s_m, cpu_sc, cpu_l, cpu_s)))

    # ---- Slide 14: 05 Takeaways & Limitations (formerly Slide 9)
    slides.append(wrap(14, """<div class="slide-inner">
  <div><span class="pill emerald">05 &#183; Takeaways &amp; Limitations</span></div>
  <h2 class="slide-title">Where Each Approach Wins &#8212; and Limitations</h2>
  <div class="grid-2" style="align-items:stretch;">
    <div class="card top-emerald">
      <div style="font-size:1.12rem;font-weight:800;color:var(--emerald-ink);">Where Each Approach Wins</div>
      <ul class="clean-list">
        <li><strong>Kernel Guard (eBPF):</strong> Edge-sized payloads (&le; 128 KiB), heavy redaction (~%.1f&times; faster at 1 MiB, ~%.0f&times; at 5 MiB), and RAM-tight nodes (%.1f + %.1f MiB once per node, 0 MiB in pods).</li>
        <li><strong>Sidecar Proxy:</strong> Multi-MiB payloads with sparse secrets (5 MiB reply: +18.3 ms vs. +30&#8211;33 ms), older kernels (&lt; 7.1), or structured HTTP/JSON error responses.</li>
        <li><strong>Cloud Fallback Models:</strong> Use a <strong>node-local egress gateway</strong> (plain HTTP on node guarded by the same unchanged agent; HTTPS to Gemini).</li>
        <li><strong>Kernel TLS Status:</strong> Direct kTLS masking worked on Linux 7.1.6 only; upstream commit <a href="https://github.com/torvalds/linux/blob/460e6486617c17dd19abe8f3fc67d9a6fa25f8ca/net/tls/tls_main.c#L646-L655" target="_blank" rel="noopener noreferrer" style="color:var(--indigo);text-decoration:underline;text-underline-offset:2px;"><code>460e6486617c</code></a> (<code>net/tls/tls_main.c#L646-L655</code>, 7.2+ &amp; backports) rejects TLS + sockmap.</li>
      </ul>
    </div>
    <div class="card top-amber">
      <div style="font-size:1.12rem;font-weight:800;color:var(--amber-ink);">Limitations (Read Before Non-Test Use)</div>
      <ul class="clean-list">
        <li><strong>Kernel Version &amp; Verifier Budget:</strong> Loads on Linux 7.1.6 &amp; 7.3 (897,636 / 1M insn); rejected on 6.1 (missing kfuncs), 6.12 &amp; 7.0 (1M insn limit).</li>
        <li><strong>Streamed Replies:</strong> Token-by-token streaming is NOT masked by the guard or by the default sidecar configuration.</li>
        <li><strong>Split Secrets:</strong> A secret split across two separate socket sends is only partly masked (the earlier chunk already left).</li>
        <li><strong>Transport, TLS &amp; Privilege:</strong> Plain-text IPv4 TCP sockets only &#8212; does not cover pod-encrypted TLS, UDP/QUIC (HTTP/3), pure IPv6, local IPC/in-process models, or kernel-bypass stacks (DPDK); agent runs privileged (1 guard per TCP port).</li>
        <li><strong>Hardware Scope:</strong> Measured on one x86-64 workstation (<code>kind</code>); ARM and low-power edge boards are untested.</li>
      </ul>
    </div>
  </div>
</div>""" % (r1m, r5m, mem_s_a, mem_s_m)))

    # ---- Slide 15: Closing & Q&A (formerly Slide 12)
    slides.append(wrap(15, """%s
<div class="slide-inner" style="text-align:center;">
  <h2 class="hero-title" style="font-size:clamp(2.0rem,3.0vw,3.0rem);">Thank You &#8212; <span class="grad-text">Questions?</span></h2>
  <div class="grid-2" style="max-width:1060px;width:100%%;margin:2px auto 0;">
    <div class="card top-indigo speaker-card" style="padding:16px 22px;gap:8px;">
      %s
      <h3 class="speaker-name" style="font-size:1.25rem;">Ayo Salawu</h3>
      <div class="speaker-title">Senior Software Engineer, Google</div>
      <div class="social-links">
        <a class="social-link li" href="https://www.linkedin.com/in/ayo-salawu-b9b3015/" target="_blank" rel="noopener noreferrer">%s<span>LinkedIn</span></a>
        <a class="social-link x" href="https://x.com/cloudasal" target="_blank" rel="noopener noreferrer">%s<span>@cloudasal</span></a>
      </div>
    </div>
    <div class="card top-sky speaker-card" style="padding:16px 22px;gap:8px;">
      %s
      <h3 class="speaker-name" style="font-size:1.25rem;">Anmol Krishan Sachdeva</h3>
      <div class="speaker-title sky">Staff Architect and Delivery Executive, Google</div>
      <div class="social-links">
        <a class="social-link li" href="https://www.linkedin.com/in/greatdevaks" target="_blank" rel="noopener noreferrer">%s<span>LinkedIn</span></a>
        <a class="social-link x" href="https://x.com/greatdevaks" target="_blank" rel="noopener noreferrer">%s<span>@greatdevaks</span></a>
      </div>
    </div>
  </div>
  <div class="resource-bar" style="max-width:1060px;width:100%%;margin:0 auto;text-align:left;">
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div>
        <div class="lbl">Reference Blueprint &amp; Benchmarks</div>
        <div class="val"><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></div>
      </div>
    </div>
    <div class="qr-box">%s<span class="qr-cap">Scan for Repo</span></div>
  </div>
</div>""" % (
        MESH_HTML,
        avatar_html(photos, "ayo", "AS", "Ayo Salawu", "pos-ayo", sm=True),
        LI_ICON,
        X_ICON,
        avatar_html(photos, "anmol", "AKS", "Anmol Krishan Sachdeva", "pos-anmol", sm=True),
        LI_ICON,
        X_ICON,
        esc(ph["L1"]["value"]), esc(ph["L1"]["value"]),
        read_text(HERE, "src", "repo-qr.svg"),
    )))

    # ---- Slide 16: Appendix A (formerly Slide 13)
    slides.append(wrap(16, """<div class="slide-inner">
  <div><span class="pill slate">Appendix A</span></div>
  <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;">
    <h2 class="slide-title">Processor Time, Memory &amp; Real-Model Inspection</h2>
    <div class="chart-tabs" role="tablist">
      <button type="button" class="chart-tab active" data-chart="cpumem">CPU / GiB &amp; Memory</button>
      <button type="button" class="chart-tab" data-chart="models">Real Models (&mu;s)</button>
    </div>
  </div>
  <div class="chart-panel active" data-chart="cpumem">
    <div class="svg-wrap compact">%s</div>
  </div>
  <div class="chart-panel" data-chart="models">
    <div class="svg-wrap compact">%s</div>
  </div>
  <div class="card" style="padding:14px 20px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;font-size:0.9rem;color:var(--ink-2);">
    <div><strong>Guard (small tables):</strong> %.1f MiB agent + %.1f MiB maps (once/node)</div>
    <div><strong>Guard (large table):</strong> %.1f MiB agent + %.1f MiB maps (once/node)</div>
    <div><strong>Sidecar:</strong> %.1f MiB resident (once/pod) &#183; Pod cgroup delta: &#8722;0.13 to &#8722;4.27 MiB</div>
  </div>
  <div class="method-bar">
    <span>Benchmark note: CPU totals and cgroup memory from the 36-case suite and real-model runs on the 16-CPU x86-64 Linux 7.1.6 test cluster.</span>
  </div>
</div>""" % (visuals["cpu-memory"], visuals["real-models"], mem_s_a, mem_s_m, mem_l_a, mem_l_m, mem_sc)))

    # ---- Slide 17: Appendix B (Experimental Setup & Pinned Open-Source Stack)
    slides.append(wrap(17, """<div class="slide-inner">
  <div><span class="pill slate">Appendix B</span></div>
  <h2 class="slide-title">Experimental Setup &amp; Pinned Software Stack</h2>
  <div class="grid-2" style="align-items:stretch;">
    <div class="card top-indigo">
      <div style="font-size:1.1rem;font-weight:800;color:var(--ink);">Benchmark Methodology</div>
      <ul class="clean-list">
        <li><strong>Host:</strong> 16-CPU x86-64 Linux workstation, kernel 7.1.6, single-worker <code>kind</code> cluster (label <code>tier=edge</code>).</li>
        <li><strong>Fair Interleaving:</strong> One client sends identical requests across all 4 paths in turn inside every round (3 rounds &times; 36 cases).</li>
        <li><strong>Latency:</strong> Median request latency minus the direct path median within the same run.</li>
        <li><strong>CPU &amp; Memory:</strong> Client + model + sidecar CPU minus direct; cgroup <code>memory.current</code> sampled every 0.5 s.</li>
        <li><strong>Kernel Settings:</strong> <code>net.core.bpf_jit_harden=2</code>; kernel eBPF runtime stats ON (guard numbers include stats cost).</li>
      </ul>
    </div>
    <div class="card top-sky">
      <div style="font-size:1.1rem;font-weight:800;color:var(--ink);">Pinned Open-Source Stack</div>
      <ul class="clean-list">
        <li><strong>eBPF Loader:</strong> <a class="stack-link" href="https://github.com/cilium/ebpf" target="_blank" rel="noopener noreferrer"><code>github.com/cilium/ebpf</code></a> v0.22.0, <a class="stack-link" href="https://go.dev/" target="_blank" rel="noopener noreferrer">Go</a> 1.27, <a class="stack-link" href="https://clang.llvm.org/" target="_blank" rel="noopener noreferrer">clang</a> 19.1.7</li>
        <li><strong>Kubernetes:</strong> <a class="stack-link" href="https://kind.sigs.k8s.io/" target="_blank" rel="noopener noreferrer"><code>kind</code></a> v0.33.0, <a class="stack-link" href="https://kubernetes.io/" target="_blank" rel="noopener noreferrer">Kubernetes</a> v1.37.0, <a class="stack-link" href="https://containerd.io/" target="_blank" rel="noopener noreferrer">containerd</a> 2.3.4</li>
        <li><strong>Sidecar Baseline:</strong> <a class="stack-link" href="https://agentgateway.dev/" target="_blank" rel="noopener noreferrer"><code>agentgateway</code></a> v1.8.1 (6 regex rules vs. guard's 7 rules in benchmark)</li>
        <li><strong>Local LLM Runtime:</strong> <a class="stack-link" href="https://ollama.com/" target="_blank" rel="noopener noreferrer">Ollama</a> 0.40.21 (<a class="stack-link" href="https://ollama.com/library/gemma4" target="_blank" rel="noopener noreferrer"><code>gemma4:e2b</code></a>, <a class="stack-link" href="https://ollama.com/library/smollm2" target="_blank" rel="noopener noreferrer"><code>smollm2:1.7b</code></a>)</li>
        <li><strong>Operations UI &amp; Cloud:</strong> <a class="stack-link" href="https://headlamp.dev/" target="_blank" rel="noopener noreferrer">Headlamp</a> v0.46.0; <a class="stack-link" href="https://ai.google.dev/" target="_blank" rel="noopener noreferrer">Gemini</a> (<code>gemini-3.8-flash</code>) via node-local gateway</li>
      </ul>
    </div>
  </div>
</div>"""))

    return "".join(slides)


def build_notes_templates(deck):
    out = []
    for n in sorted(deck["slides"]):
        s = deck["slides"][n]
        items = "".join("<li>%s</li>" % esc(b) for b in s["notes"])
        out.append('<template id="notes-%d"><ul>%s</ul></template>' % (n, items))
    return "".join(out)


def render_html(deck, data, visuals, commands, photos, event_logo):
    header_logo = (
        '<span class="brand-logo-chip"><img src="%s" alt="ONE Summit Japan"></span>' % event_logo
        if event_logo
        else ""
    )
    return """<!DOCTYPE html>
<!-- Built by slides/build.py from slides/outline.md and slides/src/. Do not edit generated HTML directly. -->
<html lang="en" data-title="%(title)s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="%(policy)s">
<meta name="referrer" content="no-referrer">
<title>%(title)s</title>
<style id="theme">
%(theme)s</style>
<style id="charts">
%(charts)s</style>
<style id="layout">
%(deck_css)s</style>
</head>
<body>
<header class="topbar">
  <div class="brand-meta">
    %(header_logo)s
    <div>
      <div class="brand-date">The Linux Foundation &#183; ONE Summit Japan</div>
      <div class="brand-venue">December 10, 2026 | Thursday &#183; Tokyo, Japan</div>
    </div>
  </div>
  <div class="topbar-center"></div>
  <div class="controls">
    <button type="button" class="icon-btn" id="btn-prev" title="Previous slide (Left arrow)">&#8592;</button>
    <div class="jump-wrap">
      <button type="button" class="jump-btn" id="jump-btn" title="Quick-Jump slide map">
        <span class="cur" id="cur-slide-num">1</span> / <span id="tot-slide-num">17</span> &#9662;
      </button>
      <div class="jump-menu" id="jump-menu">
        <div class="jump-head"><span>Quick Jump</span><span>17 Slides</span></div>
        <input type="text" class="jump-search" id="jump-search" placeholder="Filter by title or number..." autocomplete="off">
        <div class="jump-list" id="jump-list"></div>
      </div>
    </div>
    <button type="button" class="icon-btn" id="btn-next" title="Next slide (Right arrow)">&#8594;</button>
    <button type="button" class="icon-btn" id="btn-theme" title="Toggle Light / Dark theme (Key: D)">Dark</button>
    <button type="button" class="icon-btn" id="btn-notes" title="Toggle Speaker Notes drawer (Key: N)">Notes</button>
    <button type="button" class="icon-btn" id="btn-fs" title="Toggle Fullscreen (Key: F)">Full</button>
  </div>
</header>

<main class="deck-main">
%(slides)s
</main>

<aside class="notes-drawer" aria-label="Speaker notes">
  <div class="notes-head">
    <span class="notes-head-title">Speaker Notes</span>
    <button type="button" class="term-btn" id="btn-notes-close">Close (N)</button>
  </div>
  <div class="notes-meta" id="notes-meta"></div>
  <div class="notes-body" id="notes-body"></div>
  <div class="notes-next" id="notes-next"></div>
</aside>

<div class="help-modal" id="help-modal" role="dialog" aria-label="Keyboard shortcuts">
  <div class="help-box">
    <h3>Keyboard Shortcuts</h3>
    <div class="help-grid">
      <kbd>&#8594; / Space</kbd><span>Next slide</span>
      <kbd>&#8592; / Shift+Space</kbd><span>Previous slide</span>
      <kbd>Home / End</kbd><span>First / last slide</span>
      <kbd>A</kbd><span>Jump to Appendix A</span>
      <kbd>N</kbd><span>Toggle speaker notes drawer</span>
      <kbd>D</kbd><span>Toggle Light / Dark theme</span>
      <kbd>T</kbd><span>Toggle terminal Light / Dark contrast</span>
      <kbd>E</kbd><span>Expand / restore demo terminal</span>
      <kbd>F</kbd><span>Toggle fullscreen</span>
      <kbd>1&#8211;17 + Enter</kbd><span>Jump directly to slide number</span>
      <kbd>? / H</kbd><span>Open this help dialog</span>
    </div>
  </div>
</div>

%(notes_templates)s

<div class="disclaimer-ribbon" id="disclaimer-ribbon">
  Personal views only &#8212; not those of any organization or past/present employer. Synthetic test data only; reference blueprint (review Limitations on Slide 14).
</div>
<footer class="deck-footer">
  <div class="footer-center">
    <strong>Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs</strong>
    <span class="footer-sep">|</span>
    <span>Ayo Salawu &amp; Anmol Krishan Sachdeva</span>
  </div>
  <div class="footer-right">#ONESummit</div>
</footer>

<script>
%(deck_js)s</script>
</body>
</html>
""" % {
        "title": esc(deck["title"]),
        "policy": esc(POLICY),
        "theme": read_text(HERE, "src", "theme.css"),
        "charts": read_text(HERE, "src", "charts.css"),
        "deck_css": read_text(HERE, "src", "deck.css"),
        "slides": build_slides(deck, data, visuals, commands, photos, event_logo),
        "notes_templates": build_notes_templates(deck),
        "header_logo": header_logo,
        "deck_js": read_text(HERE, "src", "deck.js"),
    }


def render_google_slides_notes(deck, commands):
    out = [
        "# %s" % deck["title"],
        "",
        "Speaker notes and slide map matching the 17-slide HTML deck (`slides/index.html`) and Google Slides backup.",
        "Generated by `python3 slides/build.py` from `slides/outline.md`.",
        "",
        "## Session Details",
        "",
    ]
    out.extend("- %s" % line for line in deck["talk"])
    out += ["", "## References", ""]
    for tag, info in deck["placeholders"].items():
        out.append("- **%s** (%s): `%s`" % (tag, info["about"], info["value"]))
    out += ["", "## Slide-by-Slide Speaker Notes", ""]
    for n in sorted(deck["slides"]):
        s = deck["slides"][n]
        out.append("### Slide %d: %s (%s)" % (n, s["name"], s["kind"]))
        out.append("")
        for b in s["notes"]:
            out.append("- %s" % b)
        if s["sources"]:
            out.append("")
            out.append("_Sources: %s_" % "; ".join(s["sources"]))
        out.append("")
    out += ["## Allowlisted Demo Commands (`slides/commands.json`)", ""]
    for cid, cmd in commands.items():
        out.append("- `%s`: `%s` (%s)" % (cid, serve.display(cmd), cmd["title"]))
    out.append("")
    return "\n".join(out)


def write_standalone_charts(visuals):
    charts_dir = os.path.join(HERE, "charts")
    os.makedirs(charts_dir, exist_ok=True)
    charts_css = read_text(HERE, "src", "charts.css")
    style_tag = "<style>\n%s</style>" % charts_css
    for name, markup in visuals.items():
        styled = markup.replace(">", ">" + style_tag, 1)
        with open(os.path.join(charts_dir, name + ".svg"), "w", encoding="utf-8") as f:
            f.write(styled)


def main():
    deck = parse_outline(read_text(HERE, "outline.md"))
    commands = serve.load_commands(os.path.join(HERE, "commands.json"), ROOT)
    data = load_data()
    visuals = {name: fn(data) for name, fn in VISUALS.items()}
    photos = load_speaker_photos()
    event_logo = load_local_logo()

    write_standalone_charts(visuals)

    deck_html = render_html(deck, data, visuals, commands, photos=photos, event_logo=None)
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8") as f:
        f.write(deck_html)

    local_path = os.path.join(HERE, "index.local.html")
    if event_logo:
        local_html = render_html(deck, data, visuals, commands, photos=photos, event_logo=event_logo)
        with open(local_path, "w", encoding="utf-8") as f:
            f.write(local_html)
    elif os.path.isfile(local_path):
        os.remove(local_path)

    notes_md = render_google_slides_notes(deck, commands)
    with open(os.path.join(HERE, "google-slides-notes.md"), "w", encoding="utf-8") as f:
        f.write(notes_md)

    print("Built %d slides -> slides/index.html (%d speaker photos%s), %d SVGs, slides/google-slides-notes.md" % (
        len(deck["slides"]),
        len(photos),
        ", event logo" if event_logo else "",
        len(visuals),
    ))


if __name__ == "__main__":
    main()
