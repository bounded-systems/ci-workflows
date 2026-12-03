#!/usr/bin/env python3
"""Experiment 3: Fraunhofer AISEC CPG. Decides, from the release itself, whether a released
CLI or jar can run headless in CI with little effort; records the evidence either way.

At the time of writing (cpg 11.0.6) the GitHub release has no assets, Maven Central has
thin library jars (no distribution archive or fat jar), and the one application,
cpg-neo4j (mainClass de.fraunhofer.aisec.cpg_vis_neo4j.ApplicationKt), persists the graph to
a running Neo4j server and wants -Xmx8g. Running it means a Gradle build from source plus a
Neo4j service: not "reasonable effort", so this job records why and does not run it. If a
future release ships a runnable archive, the check below flips and the job says so.

  run_aisec.py OUT_DIR
"""
import json
import pathlib
import re
import sys
import time
import urllib.request

REPO = "Fraunhofer-AISEC/cpg"
MAVEN = "https://repo1.maven.org/maven2/de/fraunhofer/aisec"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "code-structure-experiments"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def main(out):
    t = time.time()
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ev = {}
    try:
        rel = json.loads(get(f"https://api.github.com/repos/{REPO}/releases/latest"))
        tag = rel["tag_name"]
        ev["release"] = tag
        ev["release_assets"] = [a["name"] for a in rel.get("assets", [])]
    except Exception as e:  # network trouble is a tool failure
        print(f"cannot read the release: {e!r}", file=sys.stderr)
        tag = None
    runnable = False
    if tag:
        ver = tag.lstrip("v")
        for art in ("cpg-neo4j", "cpg-console"):
            try:
                names = re.findall(r'href="([^"/][^"]*)"', get(f"{MAVEN}/{art}/{ver}/"))
                names = [n for n in names if not re.search(r"\.(asc|md5|sha1|sha256|sha512)$", n)]
            except Exception as e:
                names = [f"unavailable: {e!r}"]
            ev[f"maven_{art}"] = names
            runnable = runnable or any(re.search(r"(-all\.jar|\.zip|\.tar)$", n) for n in names)
        try:
            build = get(f"https://raw.githubusercontent.com/{REPO}/{tag}/cpg-neo4j/build.gradle.kts")
            ev["cpg_neo4j_build"] = [l.strip() for l in build.splitlines()
                                     if "mainClass" in l or "applicationDefaultJvmArgs" in l]
        except Exception as e:
            ev["cpg_neo4j_build"] = [f"unavailable: {e!r}"]
        runnable = runnable or bool(ev.get("release_assets"))
    m = {
        "experiment": "aisec-cpg",
        "tool": "Fraunhofer-AISEC/cpg",
        "version": tag,
        "question": "same as Joern, at lower cost: Java/Kotlin library and a Neo4j export",
        "seconds": round(time.time() - t, 2),
        "files_read": 0,
        "output_bytes": 0,
        "status": "runnable_release_found" if runnable else "not_run",
        "answer": {
            "ran": False,
            "reason": ("a release archive or fat jar exists; wire it up" if runnable else
                       "no released CLI or distribution archive: the GitHub release has no assets and Maven Central "
                       "carries thin library jars; the cpg-neo4j application needs a running Neo4j server and "
                       "-Xmx8g, so a run means a Gradle build from source plus a Neo4j service"),
            "evidence": ev,
        },
        "tool_failures": [] if tag else ["could not read the release"],
    }
    (out / "measurement.json").write_text(json.dumps(m, indent=1))
    print(json.dumps(m, indent=1))
    return 0 if tag else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
