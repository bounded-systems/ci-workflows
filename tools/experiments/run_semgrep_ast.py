#!/usr/bin/env python3
"""Experiments 2 and 2b: Semgrep's generic AST exported to GASTM, and the reverse matcher.

Runs `semgrep show dump-ast --json` (the pinned Semgrep image, the same one code-scan.yml
uses) over up to 5 files per subject, maps each dump with semgrep-ast-to-gastm.py, and
reports the share of nodes that map cleanly and what is lost. Then runs the two GASTM
patterns in tools/experiments/patterns/ over the ts and py trees with gastm-match.py, and
the equivalent Semgrep rules in tools/experiments/semgrep-rules/ over the same fixtures,
so the match counts sit side by side. Python subjects are also checked against the
standard library's own `ast` (functions, calls, returns, ifs).

Report-only. Exits non-zero only when no dump at all could be produced (a tool failure).

  run_semgrep_ast.py SUBJECTS_DIR OUT_DIR
"""
import collections
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import time
import ast as pyast

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import subjects as S  # noqa: E402

IMAGE = os.environ["SEMGREP_IMAGE"]
VERSION = os.environ.get("SEMGREP_VERSION", "?")
SPEC = "https://www.omg.org/spec/ASTM/1.0/PDF"
MAX_FILES = 5
DUMP_EXTS = {"ts": (".ts",), "py": (".py",), "go": (".go",), "rs": (".rs",)}


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mapper = load("semgrep-ast-to-gastm")
matcher = load("gastm-match")


def docker(args, mounts, out_log=None, timeout=1800):
    cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"]
    for host, ctr, mode in mounts:
        cmd += ["-v", f"{host}:{ctr}:{mode}"]
    cmd += ["-w", "/src", IMAGE, *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def pick(root, s):
    files = [f for f in S.source_files(root, s["language"]) if f.endswith(DUMP_EXTS[s["language"]])]
    sized = [(os.path.getsize(root / f), f) for f in files]
    sized = [(n, f) for n, f in sized if n >= 20]
    if s["kind"] == "fixture":
        return sorted(f for _, f in sized)
    sized = [(n, f) for n, f in sized if n <= 40_000]
    return [f for _, f in sorted(sized, key=lambda t: (-t[0], t[1]))[:MAX_FILES]]


def native_python_counts(path):
    t = pyast.parse(pathlib.Path(path).read_text(errors="replace"))
    c = collections.Counter()
    for n in pyast.walk(t):
        if isinstance(n, (pyast.FunctionDef, pyast.AsyncFunctionDef, pyast.Lambda)):
            c["functions"] += 1
        elif isinstance(n, pyast.Call):
            c["calls"] += 1
        elif isinstance(n, pyast.Return):
            c["returns"] += 1
        elif isinstance(n, pyast.If):
            c["ifs"] += 1
    return c


def gastm_counts(tree):
    c = collections.Counter()
    for n, _ in matcher.walk_nodes(tree):
        k = n["kind"]
        if k == "FunctionDefinition":
            c["functions"] += 1
        elif k == "FunctionCallExpression" and not n.get("special"):
            c["calls"] += 1
        elif k == "ReturnStatement":
            c["returns"] += 1
        elif k == "IfStatement":
            c["ifs"] += 1
    return c


def main(subjects_dir, out):
    subjects_dir = pathlib.Path(subjects_dir).resolve()
    out = pathlib.Path(out).resolve()
    (out / "dumps").mkdir(parents=True, exist_ok=True)
    (out / "gastm").mkdir(exist_ok=True)
    ver = docker(["semgrep", "--version"], [])
    m = {"experiment": "semgrep-ast-gastm", "tool": "semgrep", "version": ver.stdout.strip() or VERSION,
         "image": IMAGE, "gastm_spec": SPEC, "dump_format": "json (semgrep show dump-ast --json)",
         "question": "how much of Semgrep's generic AST maps into GASTM element names",
         "runs": [], "tool_failures": []}
    trees = {}  # subject -> {file: tree}
    for s in S.SUBJECTS:
        root = subjects_dir / s["name"]
        files = pick(root, s)
        lang = S.SEMGREP_LANG[s["language"]]
        run = {"subject": s["name"], "language": s["language"], "kind": s["kind"],
               "repo": s.get("repo"), "sha": s.get("sha"), "files_read": len(files)}
        d = out / "dumps" / s["name"]
        d.mkdir(parents=True, exist_ok=True)
        listing = out / "dumps" / f"{s['name']}.files"
        listing.write_text("".join(f"{lang}\t{f}\n" for f in files))
        script = (
            'while IFS="$(printf "\\t")" read -r lang f; do '
            'o="/out/$NAME/$(echo "$f" | tr / _).json"; '
            'semgrep show dump-ast --json "$lang" "$f" > "$o" 2> "$o.err" || echo "$f" >> "/out/$NAME.failed"; '
            'done < "/out/$NAME.files"'
        )
        t = time.time()
        r = docker(["sh", "-c", f"NAME={s['name']}; " + script],
                   [(str(root), "/src", "ro"), (str(out / "dumps"), "/out", "rw")])
        run["seconds"] = round(time.time() - t, 2)
        failed = []
        if (out / "dumps" / f"{s['name']}.failed").exists():
            failed = (out / "dumps" / f"{s['name']}.failed").read_text().split()
        run["files_failed"] = len(failed)
        run["failed_files"] = failed[:10]
        agg = collections.Counter()
        lost = collections.Counter()
        unmapped = collections.Counter()
        dump_bytes = 0
        gast_bytes = 0
        native = collections.Counter()
        gcount = collections.Counter()
        trees[s["name"]] = {}
        for f in files:
            dp = d / (f.replace("/", "_") + ".json")
            if not dp.exists() or dp.stat().st_size == 0 or f in failed:
                continue
            dump_bytes += dp.stat().st_size
            try:
                tree, st = mapper.convert(json.loads(dp.read_text()), lang)
            except Exception as e:  # a mapper bug on one file must not hide the others
                run.setdefault("mapper_errors", []).append(f"{f}: {e!r}")
                continue
            for k in ("nodes", "clean", "partial", "unmapped"):
                agg[k] += st[k]
            lost.update(st["lost"])
            unmapped.update(st["unmapped_constructors"])
            tp = out / "gastm" / s["name"] / (f.replace("/", "_") + ".gastm.json")
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_text(json.dumps(tree))
            gast_bytes += tp.stat().st_size
            trees[s["name"]][f] = tree
            if s["language"] == "py":
                try:
                    native.update(native_python_counts(root / f))
                    gcount.update(gastm_counts(tree))
                except SyntaxError:
                    pass
        run["output_bytes"] = dump_bytes
        run["gastm_bytes"] = gast_bytes
        n = agg["nodes"]
        run["answer"] = {
            "files_mapped": len(trees[s["name"]]),
            "nodes": n, "clean": agg["clean"], "partial": agg["partial"], "unmapped": agg["unmapped"],
            "clean_fraction": round(agg["clean"] / n, 4) if n else None,
            "mapped_fraction": round((agg["clean"] + agg["partial"]) / n, 4) if n else None,
            "unmapped_constructors": dict(unmapped.most_common(15)),
            "lost": dict(lost.most_common()),
        }
        if s["language"] == "py":
            run["answer"]["structure_vs_python_ast"] = {
                k: {"python_ast": native[k], "gastm": gcount[k]} for k in ("functions", "calls", "returns", "ifs")}
        if not trees[s["name"]]:
            run["stderr_tail"] = (r.stderr or "").strip().splitlines()[-10:]
        m["runs"].append(run)
    if not any(r["answer"]["files_mapped"] for r in m["runs"]):
        m["tool_failures"].append("semgrep produced no dump for any subject")

    # -- the reverse direction: one GASTM pattern against ts and py, beside Semgrep rules --
    pats = {p.stem: json.loads(p.read_text()) for p in sorted((HERE / "patterns").glob("*.json"))}
    gastm_counts_by = {}
    for pname, pat in pats.items():
        for sub in ("fixture-ts", "fixture-py"):
            found = []
            for f, tree in trees.get(sub, {}).items():
                found += matcher.find(pat, tree, f"{sub}/{f}")
            gastm_counts_by.setdefault(pname, {})[sub] = {
                "matches": len(found), "where": sorted(x["file"] + " " + json.dumps(x["bindings"]) for x in found)}
    rules = {}
    rule_dir = HERE / "semgrep-rules"
    for rf in sorted(rule_dir.glob("*.yml")):
        r = docker(["semgrep", "scan", "--config", f"/rules/{rf.name}", "--json", "--metrics=off",
                    "--disable-version-check", "--quiet", "fixture-ts", "fixture-py"],
                   [(str(subjects_dir), "/src", "ro"), (str(rule_dir), "/rules", "ro")])
        (out / f"semgrep-rule-{rf.stem}.json").write_text(r.stdout)
        try:
            res = json.loads(r.stdout)
        except ValueError:
            m["tool_failures"].append(f"semgrep rule {rf.name}: {r.stderr.strip()[-300:]}")
            continue
        by = collections.defaultdict(list)
        for x in res.get("results", []):
            sub = "fixture-ts" if "fixture-ts" in x["path"] else "fixture-py"
            by[sub].append(f"{x['path']}:{x['start']['line']}")
        rules[rf.stem] = {sub: {"matches": len(v), "where": sorted(v)} for sub, v in by.items()}
        rules[rf.stem].setdefault("errors", [e.get("message", "")[:200] for e in res.get("errors", [])])
    m["reverse_matcher"] = {
        "gastm_patterns": gastm_counts_by,
        "semgrep_rules": rules,
        "note": "GASTM patterns run over the ts and py fixtures' exported trees; Semgrep rules over the same directories",
    }
    m["answer"] = {
        "clean_fraction_by_subject": {r["subject"]: r["answer"]["clean_fraction"] for r in m["runs"]},
        "mapped_fraction_by_subject": {r["subject"]: r["answer"]["mapped_fraction"] for r in m["runs"]},
    }
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    summary(m)
    return 1 if m["tool_failures"] and not any(r["answer"]["files_mapped"] for r in m["runs"]) else 0


def summary(m):
    L = ["### Semgrep generic AST to GASTM", "", f"semgrep {m['version']}", "",
         "| subject | files | seconds | nodes | clean | partial | unmapped |", "|---|---|---|---|---|---|---|"]
    for r in m["runs"]:
        a = r["answer"]
        L.append(f"| {r['subject']} | {a['files_mapped']}/{r['files_read']} | "
                 f"{r['seconds']} | {a['nodes']} | {a['clean_fraction']} | "
                 f"{round(a['partial'] / a['nodes'], 4) if a['nodes'] else ''} | "
                 f"{round(a['unmapped'] / a['nodes'], 4) if a['nodes'] else ''} |")
    L += ["", "### Reverse matcher: GASTM pattern vs Semgrep rules (fixtures)", ""]
    L.append("```json")
    L.append(json.dumps(m["reverse_matcher"], indent=1))
    L.append("```")
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
