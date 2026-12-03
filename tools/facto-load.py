#!/usr/bin/env python3
# facto-load: phase 1 of code-graph (PIPELINE.md, "Code structure in facto").
#
# usage: facto-load.py [-o FILE] <lane-raw dir>...
#
# Turns downloaded `lane-raw-<lane>` artifacts into a facto BulkUpsert body:
#   {"atomic": false, "vertices": [{"id","labels","props"}], "edges": [{"id","label","src_id","dst_id"}]}
# It writes the body to stdout, or to FILE. It never calls facto (CI has no write grant yet): the
# body is loaded by whoever holds the grant. The lane-metrics records come from
# tools/lane-metrics.py (the one place a record is derived); the raw findings are read from the
# same directories.
#
# Vertices and ids (the table in PIPELINE.md):
#   Repo      repo:<owner>/<name>
#   LaneRun   run:<lane>.<tool>:<repo>@<sha>   one per record. The table's id has no tool, but a
#             lane runs several tools per sha (code-scan runs four), so the tool is part of the id.
#   Finding   finding:<tool>:<rule>:<doc>:<line>   <doc> is <repo>:<path>; no blob hash yet,
#             because phase 1 has no Document vertices
#   Package   pkg:<purl>   (a purl already begins "pkg:", so the id is the purl itself)
#   Advisory  adv:<osv or CVE id>
# Edges, with ids `<label>:<src>:<dst>`: found_by (Finding -> LaneRun) and affects
# (Advisory -> Package). `in` (Finding -> Document) waits for Document vertices (phase 2).
# A prop that is null in the record is left out, so "absent" means "the tool did not report it".
#
# Findings come only from tools whose raw output is structured: gitleaks, semgrep, trivy, tflint
# and the org-sweep gitleaks and zizmor reports. zizmor, actionlint and osv-scanner in the
# per-repo lanes leave plain text only, so they contribute LaneRun counts and no Finding yet.
# Advisories and Packages come from the org-sweep osv JSON and from vulnxscan's vulns.csv.
import csv
import glob
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("lane_metrics", os.path.join(HERE, "lane-metrics.py"))
lm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lm)

# osv ecosystem name -> purl type; anything else is lower-cased.
PURL_TYPE = {"PyPI": "pypi", "Go": "golang", "crates.io": "cargo", "RubyGems": "gem", "Packagist": "composer",
             "Maven": "maven", "NuGet": "nuget", "npm": "npm"}


class Body:
    def __init__(self):
        self.vertices, self.edges = {}, {}

    def vertex(self, vid, label, **props):
        v = self.vertices.setdefault(vid, {"id": vid, "labels": [label], "props": {}})
        v["props"].update({k: x for k, x in props.items() if x is not None})
        return vid

    def edge(self, label, src, dst):
        eid = f"{label}:{src}:{dst}"
        self.edges.setdefault(eid, {"id": eid, "label": label, "src_id": src, "dst_id": dst})

    def dump(self):
        return {"atomic": False,
                "vertices": [self.vertices[k] for k in sorted(self.vertices)],
                "edges": [self.edges[k] for k in sorted(self.edges)]}


def repo_vertex(body, slug):
    owner, _, name = slug.partition("/")
    return body.vertex(f"repo:{slug}", "Repo", owner=owner, name=name)


def purl(ecosystem, name, version):
    return f"pkg:{PURL_TYPE.get(ecosystem, (ecosystem or 'generic').lower())}/{name}@{version}"


def load_json(d, rel):
    try:
        with open(os.path.join(d, rel)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def run_vertex(body, rec):
    props = {k: rec[k] for k in ("lane", "tool", "tool_version", "repo", "sha", "stage", "trigger", "queue_s",
                                 "duration_s", "files_read", "bytes_read", "cache", "outcome")}
    props["findings_total"] = rec["findings"]["total"]
    for key in ("targets", "by_severity"):
        val = rec["targets"] if key == "targets" else rec["findings"]["by_severity"]
        props[key] = json.dumps(val, sort_keys=True) if val else None
    return body.vertex(f"run:{rec['lane']}.{rec['tool']}:{rec['repo']}@{rec['sha']}", "LaneRun", **props)


def finding(body, run, tool, rule, repo, path, line, **props):
    doc = f"{repo}:{path}"
    fid = body.vertex(f"finding:{tool}:{rule}:{doc}:{line}", "Finding", tool=tool, rule=rule, repo=repo,
                      path=path, line=line, **props)
    body.edge("found_by", fid, run)


def gitleaks_report(body, run, repo, report):
    name = repo.rsplit("/", 1)[-1]
    for r in report or []:
        path = r.get("File") or ""
        # `gitleaks dir` reports the runner's absolute path to the clone: keep the path in the repo.
        path = path.split(f"/clones/{name}/", 1)[-1] if f"/clones/{name}/" in path else path
        finding(body, run, "gitleaks", r.get("RuleID"), repo, path or None, r.get("StartLine"),
                commit=r.get("Commit") or None)


def per_tool_findings(body, rec, run, d):
    tool, repo = rec["tool"], rec["repo"]
    if tool == "gitleaks" and rec["lane"] == "code-scan":
        gitleaks_report(body, run, repo, load_json(d, "gitleaks.json"))
    elif tool == "semgrep":
        for r in (load_json(d, "semgrep.json") or {}).get("results") or []:
            finding(body, run, "semgrep", r.get("check_id"), repo, r.get("path"), (r.get("start") or {}).get("line"),
                    severity=((r.get("extra") or {}).get("severity") or "").lower() or None)
    elif tool == "trivy":
        for p in sorted(glob.glob(os.path.join(d, "trivy-*.json"))):
            for res in (load_json(d, os.path.basename(p)) or {}).get("Results") or []:
                for m in res.get("Misconfigurations") or []:
                    if m.get("Status", "FAIL") == "FAIL":
                        finding(body, run, "trivy", m.get("ID"), repo, res.get("Target"),
                                (m.get("CauseMetadata") or {}).get("StartLine"),
                                severity=(m.get("Severity") or "").lower() or None)
    elif tool == "tflint":
        for p in sorted(glob.glob(os.path.join(d, "tflint-*.json"))):
            for i in (load_json(d, os.path.basename(p)) or {}).get("issues") or []:
                rng = i.get("range") or {}
                finding(body, run, "tflint", (i.get("rule") or {}).get("name"), repo, rng.get("filename"),
                        (rng.get("start") or {}).get("line"), severity=(i.get("rule") or {}).get("severity"))
    elif tool == "gitleaks":  # org-sweep: one report per repo
        for p in sorted(glob.glob(os.path.join(d, "gitleaks", "*.json"))):
            name = os.path.basename(p)[:-5]
            slug = f"{repo}/{name}"
            repo_vertex(body, slug)
            gitleaks_report(body, run, slug, load_json(d, os.path.join("gitleaks", name + ".json")))
    elif tool == "zizmor" and rec["lane"] == "org-sweep":
        for p in sorted(glob.glob(os.path.join(d, "zizmor", "*.json"))):
            name = os.path.basename(p)[:-5]
            slug = f"{repo}/{name}"
            repo_vertex(body, slug)
            for f in load_json(d, os.path.join("zizmor", name + ".json")) or []:
                loc = (f.get("locations") or [{}])[0]
                local = ((loc.get("symbolic") or {}).get("key") or {}).get("Local") or {}
                path = (local.get("given_path") or local.get("verbatim_path") or "").removeprefix("./") or None
                row = (((loc.get("concrete") or {}).get("location") or {}).get("start_point") or {}).get("row")
                finding(body, run, "zizmor", f.get("ident"), slug, path, None if row is None else row + 1,
                        severity=((f.get("determinations") or {}).get("severity") or "").lower() or None)


def advisories(body, rec, d):
    """Advisory -> Package edges from the org-sweep osv JSON and from vulnxscan's vulns.csv."""
    if rec["tool"] == "osv-scanner" and rec["lane"] == "org-sweep":
        for r in (load_json(d, "osv.json") or {}).get("results") or []:
            for p in r.get("packages") or []:
                pk = p.get("package") or {}
                if not pk.get("name"):
                    continue
                pid = body.vertex(purl(pk.get("ecosystem"), pk["name"], pk.get("version")), "Package",
                                  name=pk["name"], version=pk.get("version"), ecosystem=pk.get("ecosystem"))
                for v in p.get("vulnerabilities") or []:
                    body.edge("affects", body.vertex(f"adv:{v['id']}", "Advisory", summary=v.get("summary")), pid)
    elif rec["tool"] == "vulnxscan":
        try:
            with open(os.path.join(d, "vulns.csv"), newline="") as f:
                rows = list(csv.DictReader(f))
        except OSError:
            rows = []
        for r in rows:
            if (r.get("whitelist") or "").strip().lower() == "true" or not r.get("vuln_id") or not r.get("package"):
                continue
            ver = r.get("version_local") or None  # vulnxscan's column for the derivation's version
            pid = body.vertex(f"pkg:nix/{r['package']}@{ver}", "Package", name=r["package"],
                              version=ver, ecosystem="nix")
            body.edge("affects", body.vertex(f"adv:{r['vuln_id']}", "Advisory", cvss=r.get("severity") or None), pid)


def build(dirs):
    body = Body()
    for d in dirs:
        for rec in lm.records(d):
            if not rec.get("repo") or not rec.get("sha"):
                continue
            if "/" in rec["repo"]:  # org-sweep records name the org, and its findings name their repos
                repo_vertex(body, rec["repo"])
            run = run_vertex(body, rec)
            per_tool_findings(body, rec, run, d)
            advisories(body, rec, d)
    return body.dump()


def main(argv):
    args = argv[1:]
    out = None
    if args[:1] == ["-o"] and len(args) > 1:
        out, args = args[1], args[2:]
    if not args:
        print("usage: facto-load.py [-o FILE] <lane-raw dir>...", file=sys.stderr)
        return 2
    text = json.dumps(build(args), indent=1, sort_keys=True) + "\n"
    if out:
        with open(out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
