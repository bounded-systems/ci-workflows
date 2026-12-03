#!/usr/bin/env python3
"""Serialize Python's own AST (stdlib `ast`) to JSON, one file per source file.

usage: py-ast.py SRC_ROOT OUT_DIR REL_PATH...
Writes OUT_DIR/<rel>.json and prints one JSON line per file (index entry).
Stdlib only, so the parser version is the interpreter's version.
"""
import ast
import json
import os
import sys


def walk(node):
    if isinstance(node, ast.AST):
        out = {"_type": type(node).__name__}
        for f in node._fields:
            out[f] = walk(getattr(node, f, None))
        for a in ("lineno", "col_offset", "end_lineno", "end_col_offset"):
            if hasattr(node, a):
                out[a] = getattr(node, a)
        return out
    if isinstance(node, list):
        return [walk(n) for n in node]
    if isinstance(node, (bytes, complex)) or node is Ellipsis:
        return repr(node)
    return node


def main():
    root, outdir, *rels = sys.argv[1:]
    for rel in rels:
        entry = {"file": rel, "parser": "python-ast", "ok": True}
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                tree = ast.parse(fh.read(), filename=rel)
            dest = os.path.join(outdir, rel + ".json")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w") as fh:
                json.dump(walk(tree), fh, sort_keys=True)
        except SyntaxError as e:
            entry.update(ok=False, error=str(e))
        print(json.dumps(entry, sort_keys=True))


main()
