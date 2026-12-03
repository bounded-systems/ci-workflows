#!/usr/bin/env python3
"""Experiment 4: SCIP, every symbol. Report-only.

Runs scip-typescript, scip-python and `rust-analyzer scip` over the three pinned public
subjects (subjects.py: synoptic, ci-workflows, toolpath), then reads each index with
`scip print --json` and counts what a loader would have to write to facto. The indexers
emit every symbol they see (global symbols and document-local ones); "exported only" is a
loader policy, so the measurement splits the two and counts rows both ways.

Rows are the vertices and edges the code-graph loader would write (PIPELINE.md, "Code
structure in facto"): Document and Symbol vertices, `defines` and `references` edges
(Document -> Symbol). Document-local symbols (`local N`) have no meaning outside their
document, so they are counted but never loaded as Symbol vertices.

Writes OUT/measurement.json. Exit status is non-zero only for a tool failure (a missing
indexer, a failed index, an unreadable index); how large the index is, is the answer.

  run_scip.py SUBJECTS_DIR OUT_DIR
"""
import json
import os
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import subjects as S  # noqa: E402

DEFINITION = 0x1  # scip SymbolRole.Definition
PLAN = {  # subject -> (tool, argv builder)
    "synoptic": "scip-typescript",
    "ci-workflows": "scip-python",
    "toolpath": "rust-analyzer",
}
LIMIT_S = 1800


def sh(cmd, log, cwd, timeout=LIMIT_S):
    t = time.time()
    with open(log, "w") as f:
        p = subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout)
    return p.returncode, round(time.time() - t, 2)


def tail(path, n=15):
    try:
        return pathlib.Path(path).read_text(errors="replace").strip().splitlines()[-n:]
    except OSError:
        return []


def version_of(tool):
    cmd = {"scip-typescript": ["scip-typescript", "--version"], "scip-python": ["scip-python", "--version"],
           "rust-analyzer": ["rust-analyzer", "--version"]}[tool]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return None


def is_local(symbol):
    return symbol.startswith("local ")


def count_index(doc):
    """Counts from `scip print --json` output (a dict). Pure, so it is unit-tested."""
    docs = doc.get("documents") or []
    symbols = sum(len(d.get("symbols") or []) for d in docs)
    external = len(doc.get("externalSymbols") or [])
    occ = local_occ = defs = 0
    global_syms, defined, def_edges, ref_edges = set(), set(), set(), set()
    for d in docs:
        path = d.get("relativePath")
        for o in d.get("occurrences") or []:
            occ += 1
            sym = o.get("symbol") or ""
            if not sym:
                continue
            is_def = bool(int(o.get("symbolRoles") or 0) & DEFINITION)
            defs += is_def
            if is_local(sym):
                local_occ += 1
                continue
            global_syms.add(sym)
            if is_def:
                defined.add(sym)
                def_edges.add((path, sym))
            else:
                ref_edges.add((path, sym))
    for s in doc.get("externalSymbols") or []:
        if s.get("symbol") and not is_local(s["symbol"]):
            global_syms.add(s["symbol"])
    rows_all = len(docs) + len(global_syms) + len(def_edges) + len(ref_edges)
    return {
        "documents": len(docs),
        "symbols": symbols,
        "external_symbols": external,
        "occurrences": occ,
        "definition_occurrences": defs,
        "local_occurrences": local_occ,
        "global_symbols": len(global_syms),
        "defined_global_symbols": len(defined),
        "defines_edges": len(def_edges),
        "references_edges": len(ref_edges),
        "rows": rows_all,
    }


def index_command(tool, subject, out):
    if tool == "scip-typescript":
        cmd = ["scip-typescript", "index", "--output", str(out)]
        if not (pathlib.Path(subject) / "tsconfig.json").exists():
            cmd.append("--infer-tsconfig")
        return cmd
    if tool == "scip-python":
        return ["scip-python", "index", ".", "--project-name", pathlib.Path(subject).name,
                "--project-version", "0.0.0", "--output", str(out)]
    return ["rust-analyzer", "scip", ".", "--output", str(out)]


def run_subject(name, tool, subject, out):
    res = {"subject": name, "tool": tool, "version": version_of(tool), "language": next(
        s["language"] for s in S.SUBJECTS if s["name"] == name)}
    failures = []
    # TypeScript types resolve only with dependencies present (resolved, not built).
    if tool == "scip-typescript" and (subject / "package-lock.json").exists():
        rc, secs = sh(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], out / f"{name}.install.log", subject)
        res["dependencies_installed"] = rc == 0
        res["install_seconds"] = secs
    index = out / f"{name}.scip"
    rc, secs = sh(index_command(tool, subject, index), out / f"{name}.index.log", subject)
    res["seconds"] = secs
    res["exit_code"] = rc
    if rc != 0 or not index.exists():
        res["status"] = "tool_failure"
        res["log_tail"] = tail(out / f"{name}.index.log")
        return res, [f"{tool} failed on {name} (exit {rc})"]
    res["index_bytes"] = index.stat().st_size
    js = out / f"{name}.scip.json"
    rc, _ = sh(["scip", "print", "--json", str(index)], js, subject, 600)
    if rc != 0:
        res["status"] = "tool_failure"
        return res, [f"scip print failed on {name}"]
    try:
        res.update(count_index(json.loads(js.read_text())))
    except ValueError as e:
        res["status"] = "tool_failure"
        return res, [f"unreadable index for {name}: {e}"]
    js.unlink()  # the printed JSON is large and derivable from the .scip kept alongside
    res["status"] = "ok"
    res["log_tail"] = tail(out / f"{name}.index.log", 5)
    return res, failures


def main(subjects_dir, out):
    out = pathlib.Path(out).resolve()  # the indexers run with the subject as cwd
    out.mkdir(parents=True, exist_ok=True)
    subjects_dir = pathlib.Path(subjects_dir)
    results, failures = [], []
    for name, tool in PLAN.items():
        r, f = run_subject(name, tool, subjects_dir / name, out)
        results.append(r)
        failures += f
    m = {
        "experiment": "scip-everything",
        "question": "all symbols, not only exported ones: do rows, load and query time stay in budget",
        "promotion_test": "rows, load and query time stay in budget (PIPELINE.md phase 4)",
        "note": "indexers emit every symbol; local symbols are counted and never loaded as vertices",
        "subjects": results,
        "tool_failures": failures,
    }
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    print(json.dumps(m, indent=1))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
