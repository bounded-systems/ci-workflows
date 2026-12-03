#!/usr/bin/env python3
"""Assertions over code-database outputs, run inside flake-check derivations.

  check_code_database.py syntax SYNTAX_DIR LANGUAGE MIN_FILES AST_PARSER
  check_code_database.py db     CODE_DATABASE_DIR LANGUAGE MIN_FILES [SCIP_TOOL]
  check_code_database.py scip   SCIP_DIR TOOL
  check_code_database.py sarif  RESULTS.sarif RULE_ID FILE_SUBSTRING...

Each fails (exit 1) with the reason, never passes on empty input: a database with 0
files extracted, or an analysis with 0 results, is exactly the hollow green these
checks exist to refuse.
"""
import json
import os
import sys


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


def load(path):
    with open(path) as fh:
        return json.load(fh)


def check_syntax(d, language, min_files, ast_parser):
    meta = load(os.path.join(d, "syntax-meta.json"))
    if meta["language"] != language:
        fail("language %r != %r" % (meta["language"], language))
    if meta["ast"]["parser"] != ast_parser:
        fail("ast parser %r != %r" % (meta["ast"]["parser"], ast_parser))
    if not meta["ast"]["version"] or not meta["cst"]["version"]:
        fail("parser versions must be recorded: %r" % meta)
    for layer in ("ast", "cst"):
        if meta[layer]["files"] < min_files:
            fail("%s covered %d files, want >= %d" % (layer, meta[layer]["files"], min_files))
        if meta[layer]["failed"]:
            fail("%s failed to parse %d files: %s" % (layer, meta[layer]["failed"],
                 [e for e in load(os.path.join(d, layer, "index.json")) if not e["ok"]]))
    # each ast file is real JSON; each cst file is a non-empty S-expression
    for e in load(os.path.join(d, "ast", "index.json")):
        load(os.path.join(d, "ast", e["file"] + ".json"))
    for e in load(os.path.join(d, "cst", "index.json")):
        with open(os.path.join(d, "cst", e["file"] + ".sexp")) as fh:
            if not fh.read().lstrip().startswith("("):
                fail("cst for %s is not an S-expression" % e["file"])
    print("ok: %s ast=%s %s cst=%s files=%d" % (
        language, meta["ast"]["parser"], meta["ast"]["version"], meta["cst"]["version"],
        meta["ast"]["files"]))


def check_db(d, language, min_files, scip_tool=None):
    meta = load(os.path.join(d, "meta.json"))
    if meta["language"] != language:
        fail("language %r != %r" % (meta["language"], language))
    if meta["files_extracted"] < min_files:
        fail("CodeQL extracted %d files, want >= %d" % (meta["files_extracted"], min_files))
    if not os.path.isfile(os.path.join(d, "codeql-db", "codeql-database.yml")):
        fail("no finalized database")
    for k in ("codeql_version", "source_sha256", "extraction_seconds", "db_bytes", "ast", "cst", "scip"):
        if k not in meta:
            fail("meta.json lacks %s" % k)
    if scip_tool is not None:
        if meta["scip"].get("tool") != scip_tool or not meta["scip"].get("documents"):
            fail("scip layer %r, want tool %s with documents" % (meta["scip"], scip_tool))
        if not os.path.isfile(os.path.join(d, "scip", "index.scip")):
            fail("no scip/index.scip")
    elif meta["scip"].get("tool") is not None:
        fail("unexpected scip layer: %r" % meta["scip"])
    print("ok:", json.dumps(meta, sort_keys=True))


def check_sarif(path, rule, *file_substrings):
    sarif = load(path)
    results = [r for run in sarif["runs"] for r in run.get("results", [])]
    hits = [r for r in results if r.get("ruleId") == rule]
    if not hits:
        fail("no %s result; rules seen: %s" % (rule, sorted({r.get("ruleId") for r in results})))
    # the flow must cross files: every wanted file appears in some result's code flow
    # (or its primary location)
    seen = set()
    for r in hits:
        for loc in r.get("locations", []):
            seen.add(loc["physicalLocation"]["artifactLocation"]["uri"])
        for cf in r.get("codeFlows", []):
            for tf in cf.get("threadFlows", []):
                for step in tf.get("locations", []):
                    seen.add(step["location"]["physicalLocation"]["artifactLocation"]["uri"])
    for want in file_substrings:
        if not any(want in s for s in seen):
            fail("%s flow never touches %s; files in flow: %s" % (rule, want, sorted(seen)))
    print("ok: %s found, flow touches %s" % (rule, sorted(seen)))


def main():
    mode, *a = sys.argv[1:]
    if mode == "syntax":
        check_syntax(a[0], a[1], int(a[2]), a[3])
    elif mode == "db":
        check_db(a[0], a[1], int(a[2]), a[3] if len(a) > 3 else None)
    elif mode == "scip":
        meta = load(os.path.join(a[0], "scip-meta.json"))
        if meta["tool"] != a[1] or not meta["version"] or not meta["documents"] or not meta["occurrences"]:
            fail("scip layer %r, want tool %s with documents and occurrences" % (meta, a[1]))
        if not os.path.isfile(os.path.join(a[0], "scip", "index.scip")):
            fail("no scip/index.scip")
        print("ok:", json.dumps(meta, sort_keys=True))
    elif mode == "sarif":
        check_sarif(a[0], a[1], *a[2:])
    else:
        fail("unknown mode " + mode)


main()
