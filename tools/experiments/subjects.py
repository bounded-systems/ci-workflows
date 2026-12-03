#!/usr/bin/env python3
"""The code-structure experiments' subjects: the code-database fixtures plus three public
bounded-systems repos, one per language, each pinned to a commit so a run is repeatable.

  subjects.py prepare DEST      materialise every subject under DEST/<name>
  subjects.py list              print the subject table as JSON

Repos were picked from `gh repo list bounded-systems --visibility public` by primary
language, on 2026-12-03: TypeScript synoptic (34 .ts files), Python ci-workflows (the only
public Python repo), Rust toolpath (160 .rs files).
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
FIXTURES = "test/fixtures/code-database"

SUBJECTS = [
    {"name": "fixture-ts", "language": "ts", "kind": "fixture", "path": f"{FIXTURES}/ts"},
    {"name": "fixture-py", "language": "py", "kind": "fixture", "path": f"{FIXTURES}/py"},
    {"name": "fixture-go", "language": "go", "kind": "fixture", "path": f"{FIXTURES}/go"},
    {"name": "synoptic", "language": "ts", "kind": "repo", "repo": "bounded-systems/synoptic",
     "sha": "b4f07b6d8c32c472377f0d5d6c87c1ca0aa4b46c"},
    {"name": "ci-workflows", "language": "py", "kind": "repo", "repo": "bounded-systems/ci-workflows",
     "sha": "25f064cb8a396831b69279acf54e7200f485242c"},
    {"name": "toolpath", "language": "rs", "kind": "repo", "repo": "bounded-systems/toolpath",
     "sha": "63613eb0c9ceb8cc3cb1fbdbeabd127dc1ee734f"},
]
EXTS = {
    "ts": (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"),
    "py": (".py",),
    "go": (".go",),
    "rs": (".rs",),
}
SEMGREP_LANG = {"ts": "typescript", "py": "python", "go": "go", "rs": "rust"}
SKIP_DIRS = {".git", "node_modules", "target", "vendor", "dist", "build", ".venv"}


def source_files(root, language):
    """Source files of `language` under root, relative paths, sorted."""
    exts = EXTS[language]
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith(exts) and not f.endswith(".d.ts"):
                out.append(os.path.relpath(os.path.join(dirpath, f), root))
    return out


def prepare(dest):
    dest = pathlib.Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for s in SUBJECTS:
        target = dest / s["name"]
        if target.exists():
            continue
        if s["kind"] == "fixture":
            shutil.copytree(ROOT / s["path"], target)
        else:
            target.mkdir()
            run = lambda *a: subprocess.run(["git", "-C", str(target), *a], check=True)
            run("init", "-q")
            run("fetch", "-q", "--depth", "1", f"https://github.com/{s['repo']}", s["sha"])
            run("checkout", "-q", "FETCH_HEAD")
    return dest


if __name__ == "__main__":
    if sys.argv[1:2] == ["prepare"]:
        prepare(sys.argv[2])
    else:
        json.dump(SUBJECTS, sys.stdout, indent=1)
