#!/usr/bin/env python3
"""Experiment 1: Joern CPG over every subject. Report-only.

For each subject: joern-parse, joern-export --repr all --format neo4jcsv, node and edge
counts by type from the exported CSV, and (the ts and py fixtures only) a data-flow query
from the HTTP request to the exec/subprocess sink. Writes OUT/measurement.json.

Exit status: non-zero only for a tool failure (Joern missing, a parse that fails for a
language Joern supports, a query script that errors). A language Joern has no frontend for
(Rust), and a flow that is not found, are answers and are recorded as such.

  run_joern.py SUBJECTS_DIR OUT_DIR
"""
import csv
import json
import os
import pathlib
import re
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import subjects as S  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
JOERN_LANG = {"ts": "jssrc", "py": "pythonsrc", "go": "gosrc", "rs": None}
JVM = ["-J-Xmx6g", "-J-Xss512m"]
csv.field_size_limit(1 << 30)


def sh(cmd, log, timeout=1800):
    t = time.time()
    with open(log, "w") as f:
        p = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout)
    return p.returncode, round(time.time() - t, 2)


def tail(path, n=15):
    try:
        return pathlib.Path(path).read_text(errors="replace").strip().splitlines()[-n:]
    except OSError:
        return []


def count_csv(export_dir):
    nodes, edges = {}, {}
    for p in sorted(pathlib.Path(export_dir).rglob("*_data.csv")):
        m = re.match(r"(nodes|edges)_(.+)_data\.csv$", p.name)
        if not m:
            continue
        with open(p, newline="", errors="replace") as f:
            n = sum(1 for _ in csv.reader(f))
        (nodes if m.group(1) == "nodes" else edges)[m.group(2)] = n
    return nodes, edges


def du(path):
    total = 0
    for dp, _, fs in os.walk(path):
        total += sum(os.path.getsize(os.path.join(dp, f)) for f in fs)
    return total if os.path.isdir(path) else os.path.getsize(path)


def main(subjects_dir, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    version = subprocess.run(["joern", "--version"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    langs = subprocess.run(["joern-parse", "--list-languages"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    m = {
        "experiment": "joern-cpg",
        "tool": "joern",
        "version": (version.stdout.strip().splitlines() or [os.environ.get("JOERN_VERSION", "?")])[-1],
        "pinned_release": os.environ.get("JOERN_VERSION"),
        "frontends": (langs.stdout + langs.stderr).strip().splitlines()[-30:],
        "question": "does a code property graph answer reachability that CodeQL's database cannot share",
        "codeql_in_82": "found the planted cross-file flow in the ts and py fixtures",
        "runs": [],
    }
    failures = []
    for s in S.SUBJECTS:
        src = pathlib.Path(subjects_dir) / s["name"]
        lang = JOERN_LANG[s["language"]]
        files = S.source_files(src, s["language"])
        run = {"subject": s["name"], "language": s["language"], "kind": s["kind"],
               "repo": s.get("repo"), "sha": s.get("sha"), "files_read": len(files)}
        cpg = out / f"{s['name']}.cpg.bin"
        cmd = ["joern-parse", *JVM, str(src), "--output", str(cpg)]
        if lang:
            cmd[2 + len(JVM):2 + len(JVM)] = ["--language", lang]
        rc, secs = sh(cmd, out / f"{s['name']}.parse.log")
        run["parse"] = {"exit": rc, "seconds": secs, "language_flag": lang}
        if rc != 0 or not cpg.exists():
            run["status"] = "unsupported" if lang is None else "parse_failed"
            run["log_tail"] = tail(out / f"{s['name']}.parse.log")
            if lang is not None:
                failures.append(f"{s['name']}: joern-parse exit {rc}")
            m["runs"].append(run)
            continue
        run["cpg_bytes"] = cpg.stat().st_size
        export = out / f"{s['name']}-neo4jcsv"
        rc, esecs = sh(["joern-export", *JVM, "--repr", "all", "--format", "neo4jcsv",
                        "--out", str(export), str(cpg)], out / f"{s['name']}.export.log")
        run["export"] = {"exit": rc, "seconds": esecs, "format": "neo4jcsv"}
        if rc == 0 and export.exists():
            nodes, edges = count_csv(export)
            run["output_bytes"] = du(export)
            run["nodes_total"], run["edges_total"] = sum(nodes.values()), sum(edges.values())
            run["nodes_by_type"], run["edges_by_type"] = nodes, edges
        else:
            run["log_tail"] = tail(out / f"{s['name']}.export.log")
            failures.append(f"{s['name']}: joern-export exit {rc}")
        run["seconds"] = round(secs + esecs, 2)
        run["status"] = "ok" if rc == 0 else "export_failed"
        if s["kind"] == "fixture" and s["language"] in ("ts", "py"):
            flow_out = out / f"{s['name']}.flow.json"
            rc, fsecs = sh(["joern", *JVM, "--script", str(HERE / "joern" / "flow.sc"),
                            "--param", f"cpgFile={cpg}", "--param", f"lang={lang}",
                            "--param", f"out={flow_out}"], out / f"{s['name']}.flow.log")
            flow = {"exit": rc, "seconds": fsecs}
            if rc == 0 and flow_out.exists():
                variants = json.loads(flow_out.read_text())
                flow["variants"] = variants
                flow["flow_found"] = any(v["flows"] > 0 for v in variants)
            else:
                flow["flow_found"] = None
                flow["log_tail"] = tail(out / f"{s['name']}.flow.log", 25)
                failures.append(f"{s['name']}: flow script exit {rc}")
            run["flow_query"] = flow
        m["runs"].append(run)
        # The CPG is large; the measurement keeps its size, the artifact keeps the CSV only.
        cpg.unlink()
    ok = [r for r in m["runs"] if r.get("status") == "ok"]
    m["answer"] = {
        "subjects_ok": len(ok),
        "flows_found": {r["subject"]: r["flow_query"]["flow_found"] for r in ok if "flow_query" in r},
        "unsupported": [r["subject"] for r in m["runs"] if r.get("status") == "unsupported"],
    }
    m["tool_failures"] = failures
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    summary(m)
    return 1 if failures else 0


def summary(m):
    lines = ["### Joern CPG", "", f"{m['tool']} {m['version']}", "",
             "| subject | status | seconds | files | nodes | edges | flow found |", "|---|---|---|---|---|---|---|"]
    for r in m["runs"]:
        fq = r.get("flow_query", {}).get("flow_found")
        lines.append(f"| {r['subject']} | {r.get('status')} | {r.get('seconds', '')} | {r['files_read']} | "
                     f"{r.get('nodes_total', '')} | {r.get('edges_total', '')} | "
                     f"{'' if fq is None else ('yes' if fq else 'no')} |")
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
