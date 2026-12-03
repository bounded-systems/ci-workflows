#!/usr/bin/env python3
"""Experiment 6: Glean. Decides, from what Glean publishes, whether it can run headless in
CI with little effort, runs it if so, and records the evidence either way.

What is looked for: GitHub release assets and tags (the repo has none), and an official
container image. The one official image is ghcr.io/facebookincubator/glean/demo (built by
the repo's glean-docker.yml, weekly, and carrying the glean CLI, glean-server and the flow
indexer over a React checkout). It is pinned here by digest. The job pulls it, lists what
it carries (CLI, server, indexers), and runs the smallest real use of the CLI: create a
database from the image's own schema and query its statistics. An indexer that takes SCIP
(glean/lang/scip in the repo) is looked for in the image by name.

Report-only. Exit status is non-zero only when no evidence at all could be gathered.

  run_glean.py OUT_DIR       (env: GLEAN_IMAGE = ghcr.io/facebookincubator/glean/demo@sha256:...)
"""
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.request

REPO = "facebookincubator/Glean"
IMAGE = os.environ.get("GLEAN_IMAGE", "")
SCIP_NAMES = ("glean-scip", "scip-to-glean", "scip_to_glean", "glean-encode-scip")


def get(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "code-structure-experiments", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def sh(cmd, timeout=1800):
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout)
    return p.returncode, round(time.time() - t, 2), (p.stdout + p.stderr)


def lines(text, n=40):
    return text.strip().splitlines()[-n:]


def main(out):
    t0 = time.time()
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ev, failures = {}, []
    try:
        ev["github_releases"] = len(get(f"https://api.github.com/repos/{REPO}/releases"))
        ev["github_tags"] = len(get(f"https://api.github.com/repos/{REPO}/tags"))
    except Exception as e:
        failures.append(f"cannot read the GitHub releases: {e!r}")
    try:
        tok = get("https://ghcr.io/token?scope=repository:facebookincubator/glean/demo:pull")["token"]
        tags = get("https://ghcr.io/v2/facebookincubator/glean/demo/tags/list", {"Authorization": f"Bearer {tok}"})["tags"]
        ev["image_tags"] = {"count": len(tags), "newest": tags[-3:] if tags else []}
    except Exception as e:
        ev["image_tags"] = f"unavailable: {e!r}"
    ran, run = False, {}
    if IMAGE:
        ev["image"] = IMAGE
        rc, secs, log = sh(["docker", "pull", "--quiet", IMAGE], 1800)
        run["pull_seconds"], run["pull_exit_code"] = secs, rc
        if rc != 0:
            failures.append("docker pull failed")
            run["pull_log"] = lines(log, 10)
        else:
            rc, _, size = sh(["docker", "image", "inspect", "--format", "{{.Size}}", IMAGE], 60)
            run["image_bytes"] = int(size.strip()) if rc == 0 and size.strip().isdigit() else None
            probe = ("for d in /glean-demo /glean-demo/bin /glean-demo/schema /usr/local/bin; do echo \"== $d\"; ls $d 2>&1; done; "
                     "command -v glean glean-server flow 2>&1; "
                     "find / -xdev \\( -iname '*scip*' -o -iname '*lsif*' \\) -not -path '/proc/*' 2>/dev/null | head -10")
            rc, secs, log = sh(["docker", "run", "--rm", "--entrypoint", "bash", IMAGE, "-c", probe], 300)
            run["inventory_exit_code"], run["inventory_seconds"], run["inventory"] = rc, secs, lines(log, 80)
            run["scip_indexer_in_image"] = [n for n in SCIP_NAMES if n in log]
            # The smallest real use of the CLI: an empty database on the schema the binary was
            # compiled against, finished, then listed and its statistics read.
            sch = "--schema dir:/glean-demo/schema/source"
            use = (f"mkdir -p /tmp/gdb && glean --db-root /tmp/gdb {sch} create --repo probe/1 --finish </dev/null 2>&1 "
                   f"&& glean --db-root /tmp/gdb {sch} list 2>&1 && glean --db-root /tmp/gdb {sch} stats --db probe/1 2>&1")
            rc, secs, log = sh(["docker", "run", "--rm", "--entrypoint", "bash", IMAGE, "-c", use], 300)
            run["cli_use_exit_code"], run["cli_use_seconds"], run["cli_use"] = rc, secs, lines(log, 20)
            ran = rc == 0
    m = {
        "experiment": "glean",
        "tool": "facebookincubator/Glean",
        "version": "demo image (weekly build), no tagged release",
        "question": "Meta's fact store and Angle queries beside facto",
        "promotion_test": "a query facto cannot express",
        "seconds": round(time.time() - t0, 2),
        "files_read": 0,
        "output_bytes": 0,
        "status": "ran_cli_only" if ran else "not_run",
        "answer": {
            "ran": ran,
            "indexed_a_subject": False,
            "reason": "no release assets or tags; the only official artefact is the demo image (glean CLI, "
                      "glean-server, glean-hyperlink and the flow binary, over a React demo). Its schema includes "
                      "scip and lsif predicates, but no SCIP, TypeScript, Python or Rust indexer binary ships in "
                      "it (see scip_indexer_in_image), so no subject can be indexed without building Glean's "
                      "indexers from source (a Haskell and C++ build) or writing a SCIP-to-facts converter",
            "evidence": ev,
            "run": run,
        },
        "tool_failures": failures,
    }
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    print(json.dumps(m, indent=1))
    return 1 if failures and not ev else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
