"""Turns one benchmark run into files that are easy to plot.

Usage: store_results.py RUN_DIR compare|models
Reads from RUN_DIR:  run.txt (benchmark output; its last "RESULT " line holds the numbers),
                     samples.raw (from sample-usage.sh, optional)
Writes to RUN_DIR:   cases.csv   one row per case and path        (compare)
                     models.csv  one row per model and path       (models)
                     model_cases.csv one row per model, path and matrix case (models)
                     samples.csv one row per process per interval (memory and processor time over time)
                     pods.csv    one row per pod per interval     (memory charged to the pod, from its cgroup)
                     windows.csv when each path was in use        (compare; for matching samples to a path)
Times in the CSV files are seconds since 1970 (UTC), so the three files can be
laid over each other. Empty cells mean "not measured".
"""
import csv, json, os, sys

run, kind = sys.argv[1], sys.argv[2]
rows = json.loads([l for l in open(os.path.join(run, "run.txt")) if l.startswith("RESULT ")][-1][7:])
name = os.path.basename(os.path.normpath(run))
cell = lambda v: "" if v is None else (round(v, 3) if isinstance(v, float) else v)


def write(file, header, lines):
    with open(os.path.join(run, file), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows([[cell(v) for v in line] for line in lines])
    print("wrote %s (%d rows)" % (os.path.join(run, file), len(lines)))


if kind == "compare":
    out = []
    for c in rows:
        cpu, direct = c.get("cpu", {}), c.get("cpu", {}).get("direct", {}).get("total")
        for path, n in c["requests"].items():
            if path not in c["p50"]:
                continue
            u = cpu.get(path, {})
            check = c["checks"].get(path, [])
            out.append([name, c["case"], "heavy masking" if c["prompt_percent"] or c["reply_percent"] else "few items",
                        c["prompt"], c["reply"], c["prompt_percent"], c["reply_percent"], path, n,
                        c["p50"][path], c.get("p90", {}).get(path), c["p99"][path],
                        c["p50"][path] - c["p50"]["direct"] if "direct" in c["p50"] else None,
                        u.get("client"), u.get("model"), u.get("sidecar"), u.get("total"),
                        None if u.get("total") is None or direct is None else u["total"] - direct, u.get("guard"),
                        "; ".join(check), c.get("started"), c.get("ended")])
    write("cases.csv", ["run", "case", "group", "prompt_bytes", "reply_bytes", "prompt_percent_sensitive", "reply_percent_sensitive",
                        "path", "requests", "p50_us", "p90_us", "p99_us", "added_p50_us",
                        "cpu_client_us", "cpu_model_us", "cpu_sidecar_us", "cpu_total_us", "cpu_added_us", "ebpf_program_us",
                        "masking_check", "started", "ended"], out)
    write("windows.csv", ["run", "case", "path", "started", "ended"],
          [[name, c["case"], w[0], w[1], w[2]] for c in rows for w in c.get("windows", [])])
else:
    keys = ["model", "path", "median_s", "min_s", "max_s", "tokens", "prompt_bytes", "guard_us", "sidecar_us", "load_s",
            "prompt_check", "reply_check", "stream_check", "error", "started", "ended"]
    write("models.csv", ["run"] + [{"guard_us": "ebpf_program_us", "sidecar_us": "cpu_sidecar_us"}.get(k, k) for k in keys],
          [[name] + [r.get(k) for k in keys] for r in rows])
    keys = ["case", "prompt_bytes", "percent", "items", "prompt_tokens", "first_s", "median_s", "tokens", "guard_us", "sidecar_us", "guard_matches", "error"]
    write("model_cases.csv", ["run", "model", "path"] + [{"percent": "prompt_percent_sensitive", "guard_us": "ebpf_program_us", "sidecar_us": "cpu_sidecar_us"}.get(k, k) for k in keys],
          [[name, r["model"], r["path"]] + [c.get(k) for k in keys] for r in rows for c in r.get("matrix", [])])

raw = os.path.join(run, "samples.raw")
if os.path.exists(raw):
    command, out, pods = {}, [], []
    for line in open(raw):
        part = line.rstrip("\n").split(",", 5)
        if part[0] == "proc" and len(part) >= 4:
            command[part[2]] = ",".join(part[3:]).strip()
        elif part[0] == "sample" and len(part) == 6:
            out.append([name, float(part[1]), int(part[2]), part[3], command.get(part[2], ""), int(float(part[4])), int(float(part[5]))])
        elif part[0] == "pod":
            part = line.rstrip("\n").split(",")
            if len(part) == 8:
                pods.append([name, float(part[1]), part[2]] + [int(v) for v in part[3:]])
    write("samples.csv", ["run", "time", "pid", "name", "command", "resident_kb", "cpu_ticks"], out)
    write("pods.csv", ["run", "time", "pod", "total_kb", "sock_kb", "anon_kb", "file_kb", "kernel_kb"], pods)
