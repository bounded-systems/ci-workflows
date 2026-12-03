#!/usr/bin/env python3
"""Experiment 5: Kythe. Report-only.

Uses the release tarball (pinned by version and sha256 in the workflow; KYTHE_DIR points at
the unpacked tree). The release ships indexers for Go, Java/JVM, C++, protobuf and
textproto: no TypeScript or Python indexer. So the one runnable headless target is Go, and
the subject is the code-database Go fixture. The TypeScript subject is recorded as not
runnable, with the release's own indexer list as the evidence.

Go: `go_extractor` builds a .kzip from the module, `go_indexer` turns
it into a stream of entries, `entrystream` decodes it to JSON lines. Entries are counted
(fact entries and edge entries), nodes are the distinct vnames that carry a
/kythe/node/kind fact, and edges are the edge entries.

Exit status is non-zero only for a tool failure (the Go pipeline broken). The TypeScript
answer is not a failure.

  run_kythe.py SUBJECTS_DIR OUT_DIR       (env: KYTHE_DIR, KYTHE_VERSION)
"""
import base64
import json
import os
import pathlib
import subprocess
import sys
import time

KIND = "/kythe/node/kind"
GO_TOOLCHAIN = "go1.22.12"


def vkey(v):
    v = v or {}
    return (v.get("corpus", ""), v.get("root", ""), v.get("path", ""), v.get("signature", ""), v.get("language", ""))


def count_entries(lines):
    """Counts from `entrystream --write_format=json` lines. Pure, so it is unit-tested."""
    entries = facts = edges = 0
    nodes, kinds, edge_kinds = set(), {}, {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        e = json.loads(line)
        entries += 1
        if e.get("edge_kind"):
            edges += 1
            edge_kinds[e["edge_kind"]] = edge_kinds.get(e["edge_kind"], 0) + 1
        else:
            facts += 1
            if e.get("fact_name") == KIND:
                k = vkey(e.get("source"))
                if k not in nodes:
                    nodes.add(k)
                    try:
                        kind = base64.b64decode(e.get("fact_value") or "").decode()
                    except (ValueError, UnicodeDecodeError):
                        kind = "?"
                    kinds[kind] = kinds.get(kind, 0) + 1
    return {"entries": entries, "fact_entries": facts, "edge_entries": edges, "nodes": len(nodes),
            "edges": edges, "node_kinds": dict(sorted(kinds.items())),
            "edge_kinds": dict(sorted(edge_kinds.items(), key=lambda kv: -kv[1])[:20])}


def sh(cmd, log, cwd=None, env=None, stdout=None, timeout=1200):
    t = time.time()
    with open(log, "w") as f:
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=stdout or f, stderr=f if stdout else subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, timeout=timeout)
    return p.returncode, round(time.time() - t, 2)


def tail(path, n=15):
    try:
        return pathlib.Path(path).read_text(errors="replace").strip().splitlines()[-n:]
    except OSError:
        return []


def run_go(kythe, subject, out):
    res = {"subject": "fixture-go", "tool": "kythe go_indexer"}
    work = out / "go-work"
    work.mkdir(exist_ok=True)
    env = dict(os.environ, KYTHE_CORPUS="bounded-systems/ci-workflows", KYTHE_ROOT_DIRECTORY=str(subject),
               KYTHE_OUTPUT_DIRECTORY=str(work), GOFLAGS="-buildvcs=false", CGO_ENABLED="0")
    t0 = time.time()
    # v0.0.76's runextractor has no golang subcommand (cc and java only): the Go extractor is
    # the go_extractor binary, which reads the KYTHE_* environment. Its help goes in the log.
    ex = str(kythe / "extractors/go_extractor")
    sh([ex, "-help"], out / "go-extract-help.log", cwd=subject, env=env)
    # The extractor takes import paths, not directories: the module path from go.mod, all packages.
    module = next(l.split()[1] for l in (subject / "go.mod").read_text().splitlines() if l.startswith("module "))
    # v0.0.76's go_indexer reads Go export data only up to the Go 1.22 format (the runner's Go
    # writes version 2 and the indexer panics "unsupported version: 2"), so the extraction
    # uses a pinned 1.22 toolchain, fetched by the go command (checksummed by the Go sumdb).
    env["GOTOOLCHAIN"] = GO_TOOLCHAIN
    p = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True, cwd=subject, env=env)
    goroot = p.stdout.strip()
    res["go_toolchain"] = GO_TOOLCHAIN
    rc, s1 = sh([ex, "-output", str(work / "go.kzip"), "-corpus", env["KYTHE_CORPUS"], "-goroot", goroot,
                 "-v", module + "/..."],
                out / "go-extract.log", cwd=subject, env=env)
    kzips = sorted(work.glob("*.kzip"))
    res["extract_seconds"], res["extract_exit_code"], res["kzips"] = s1, rc, [k.name for k in kzips]
    if rc != 0 or not kzips:
        res["status"] = "tool_failure"
        res["log_tail"] = tail(out / "go-extract.log")
        res["work_dir"] = sorted(p.name for p in work.iterdir())
        res["subject_dir"] = sorted(p.name for p in subject.iterdir())
        return res, ["kythe go extraction failed"]
    entries = out / "go.entries"
    with open(entries, "wb") as f:
        rc, s2 = sh([str(kythe / "indexers/go_indexer"), "-continue", *map(str, kzips)], out / "go-index.log", stdout=f)
    res["index_seconds"], res["index_exit_code"] = s2, rc
    if rc != 0 or entries.stat().st_size == 0:
        res["status"] = "tool_failure"
        res["log_tail"] = tail(out / "go-index.log")
        return res, ["kythe go_indexer failed"]
    jl = out / "go.entries.jsonl"
    with open(entries, "rb") as fin, open(jl, "wb") as fout, open(out / "go-decode.log", "w") as ferr:
        p = subprocess.run([str(kythe / "tools/entrystream"), "--write_format=json"], stdin=fin, stdout=fout,
                           stderr=ferr, timeout=600)
    if p.returncode != 0:
        res["status"] = "tool_failure"
        res["log_tail"] = tail(out / "go-decode.log")
        return res, ["kythe entrystream failed"]
    with open(jl) as f:
        res.update(count_entries(f))
    res["seconds"] = round(time.time() - t0, 2)
    res["index_bytes"] = entries.stat().st_size
    res["kzip_bytes"] = sum(k.stat().st_size for k in kzips)
    res["status"] = "ok"
    return res, []


def main(subjects_dir, out):
    t = time.time()
    out = pathlib.Path(out).resolve()  # the extractor runs with the subject as cwd
    out.mkdir(parents=True, exist_ok=True)
    kythe = pathlib.Path(os.environ["KYTHE_DIR"])
    indexers = sorted(p.name for p in (kythe / "indexers").iterdir())
    go, failures = run_go(kythe, pathlib.Path(subjects_dir) / "fixture-go", out)
    ts = {
        "subject": "synoptic", "tool": "kythe", "status": "not_run",
        "reason": "the release ships no TypeScript indexer; Kythe's TypeScript support is a "
                  "Bazel-built extractor and indexer, not part of the release tarball",
        "evidence": {"release_indexers": indexers,
                     "release_extractors": sorted(p.name for p in (kythe / "extractors").iterdir())},
    }
    m = {
        "experiment": "kythe",
        "tool": "kythe",
        "version": os.environ.get("KYTHE_VERSION"),
        "question": "cross-references through compiler extractors",
        "promotion_test": "it resolves references SCIP leaves unresolved",
        "seconds": round(time.time() - t, 2),
        "subjects": [go, ts],
        "tool_failures": failures,
    }
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    print(json.dumps(m, indent=1))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
