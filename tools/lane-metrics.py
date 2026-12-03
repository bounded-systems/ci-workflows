#!/usr/bin/env python3
# lane-metrics: one JSON record per scan tool per run (PIPELINE.md, "Introspection").
#
# usage: lane-metrics.py <lane> <indir> <outdir> <tool>...
#
# A lane's tool steps leave the tool's OWN output in <indir> (<tool>.out / .err / .json /
# .rc / .time / .version; see the workflows). This reads those files and writes
# <outdir>/<lane>.<tool>.json. It never runs a tool, and it counts only what the tool
# reported (the one derived number is a file's size on disk), so a count is the tool's:
#   files_read  what the tool itself says it read (Semgrep paths.scanned, osv "Scanned N
#               file", actionlint "Linting N files", zizmor "completed <input>", Trivy
#               Results). null where the tool reports no list, with the reason beside the
#               parser. 0 is a real value (a lane that read nothing), never "missing".
#   bytes_read  the size on disk of exactly those files, or the tool's own byte count
#               (gitleaks); null when either is unavailable.
# queue_s is always null here: it comes from the Actions API, not from inside the job.
# Environment: GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_EVENT_NAME (set by Actions);
# LANE_RESULT (the lane's triage step outcome, to tell "downgraded" from "finding");
# LANE_REPO and LANE_STAGE override the repo and stage (org-sweep); SCAN_PATH is the
# Semgrep root. A parser that fails costs that tool's counts, not its record; any other
# failure exits non-zero, and the lane's step turns that into a warning (never a result).
import collections
import csv
import glob
import json
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
SEV = ("informational", "low", "medium", "high")


def rd(d, name):
    try:
        with open(os.path.join(d, name), errors="replace") as f:
            return ANSI.sub("", f.read())
    except OSError:
        return None


def jd(d, name):
    text = rd(d, name)
    return None if text is None else json.loads(text)


def size(root, paths):
    try:
        return sum(os.path.getsize(os.path.join(root, p)) for p in paths)
    except OSError:
        return None


def count(items):
    return dict(sorted(collections.Counter(items).items()))


def gitleaks(d):
    # `gitleaks git` walks COMMITS: its own log gives commits and bytes, not a file count,
    # so files_read is null. The JSON report is a bare list of leaks, with no severity.
    log = (rd(d, "gitleaks.out") or "") + (rd(d, "gitleaks.err") or "")
    commits = re.search(r"(\d+) commits scanned", log)
    nbytes = re.search(r"scanned ~(\d+) bytes", log)
    rep = jd(d, "gitleaks.json")
    return {"bytes": int(nbytes[1]) if nbytes else None,
            "targets": {"commits": int(commits[1])} if commits else {},
            "total": len(rep) if isinstance(rep, list) else None}


def semgrep(d):
    j = jd(d, "semgrep.json")
    scanned = (j.get("paths") or {}).get("scanned")
    root = os.environ.get("SCAN_PATH", ".")
    p = {"version": j.get("version"), "total": len(j["results"]),
         "sev": count(r["extra"]["severity"].lower() for r in j["results"])}
    if scanned is not None:
        p.update(files=len(scanned), bytes=size(root, scanned),
                 targets=count(os.path.splitext(s)[1] or "(none)" for s in scanned))
    return p


def actionlint(d):
    # -verbose logs "Linting N files" and one "Linting <path>" per file (the goroutines
    # interleave those lines, so paths are matched, not read line by line). Findings are
    # the "path:line:col: message [kind]" lines; actionlint gives no severity.
    log = (rd(d, "actionlint.err") or "") + "\n" + (rd(d, "actionlint.out") or "")
    n = re.search(r"Linting (\d+) files", log)
    paths = set(re.findall(r"Linting (\S+\.ya?ml)", log))
    found = re.findall(r"^\S.*?:\d+:\d+: .* \[[\w-]+\]\s*$", rd(d, "actionlint.out") or "", re.M)
    files = int(n[1]) if n else None
    return {"files": files, "targets": {"workflows": files} if n else {},
            "bytes": size(".", paths) if n and len(paths) == files else None, "total": len(found)}


def zizmor_inputs(err):
    done = sorted(set(re.findall(r"completed (\S+)", err or "")))
    kind = lambda s: "workflows" if "/workflows/" in s else "dependabot" if "dependabot" in s else "actions"
    return done, count(kind(s) for s in done)


def zizmor_counts(out):
    m = re.search(r"(\d+) informational, (\d+) low, (\d+) medium, (\d+) high", out or "")
    return dict(zip(SEV, map(int, m.groups()))) if m else None


def zizmor(d):
    # zizmor logs "completed <input>" for every workflow, action and dependabot config it
    # audited, and ends its plain report with "N informational, N low, N medium, N high".
    done, targets = zizmor_inputs(rd(d, "zizmor.err"))
    out = rd(d, "zizmor.out")
    sev = zizmor_counts(out) or ({k: 0 for k in SEV} if "No findings" in (out or "") else None)
    return {"files": len(done), "bytes": size(".", done), "targets": targets, "sev": sev,
            "total": sum(sev.values()) if sev else None}


def osv_scanned(log):
    return re.findall(r"^Scanned (.+?) file(?: as [^\n]*?)? and found (\d+) packages?", log, re.M)


def osv(d):
    # osv-scanner says "Scanned <source> file and found N packages" for each source and,
    # when there are findings, "Total N packages affected by M known vulnerabilities (a
    # Critical, b High, c Medium, d Low, e Unknown)". No Total line means none found.
    log = (rd(d, "osv.out") or "") + (rd(d, "osv.err") or "")
    seen = osv_scanned(log)
    t = re.search(r"known vulnerabilit(?:y|ies) \((\d+) Critical, (\d+) High, (\d+) Medium, "
                  r"(\d+) Low, (\d+) Unknown\)", log)
    sev = dict(zip(("critical", "high", "medium", "low", "unknown"), map(int, t.groups()))) if t else None
    return {"files": len(seen), "bytes": size(".", [s for s, _ in seen]),
            "targets": {"sboms": len(seen), "packages": sum(int(n) for _, n in seen)},
            "sev": sev or ({} if "No issues found" in log else None),
            "total": sum(sev.values()) if sev else 0 if "No issues found" in log else None}


def tsv_rcs(d, key):
    rows = [l.split("\t") for l in (rd(d, "rc.tsv") or "").splitlines() if l]
    return [r[-1] for r in rows if r[0] == key]


def trivy(d):
    # Trivy's report lists its targets in Results; files_read is that count.
    docs = [jd(d, os.path.basename(p)) for p in sorted(glob.glob(os.path.join(d, "trivy-*.json")))]
    miscs = [m for doc in docs for r in doc.get("Results") or []
             for m in r.get("Misconfigurations") or [] if m.get("Status", "FAIL") == "FAIL"]
    n = sum(len(doc.get("Results") or []) for doc in docs)
    return {"files": n, "targets": {"modules": len(docs), "results": n}, "total": len(miscs),
            "sev": count(m["Severity"].lower() for m in miscs),
            "version": ((docs[0].get("Trivy") or {}).get("Version") if docs else None)}


def tflint(d):
    # TFLint's JSON lists issues, not the files it parsed, so files_read is null.
    docs = [jd(d, os.path.basename(p)) for p in sorted(glob.glob(os.path.join(d, "tflint-*.json")))]
    issues = [i for doc in docs for i in doc.get("issues") or []]
    return {"targets": {"modules": len(docs)}, "total": len(issues),
            "sev": count(i["rule"]["severity"].lower() for i in issues)}


def cvss_band(score):
    # vulnxscan's severity column is the CVSS base score; banded by the CVSS v3 ranges.
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "unknown"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "unknown"


def vulnxscan(d):
    # vulnxscan scans a derivation closure and reports no file list: files_read is null.
    # The SBOM sbomnix wrote just before names its own version and the derivation count.
    sbom = jd(d, "sbom.cdx.json") or {}
    tools = (sbom.get("metadata") or {}).get("tools") or []
    tools = tools.get("components", []) if isinstance(tools, dict) else tools
    ver = next((t.get("version") for t in tools if t.get("name") == "sbomnix"), None)
    with open(os.path.join(d, "vulns.csv"), newline="") as f:
        rd_ = csv.DictReader(f)
        rows = [r for r in rd_ if (r.get("whitelist") or "").strip().lower() != "true"]
        has_sev = "severity" in (rd_.fieldnames or [])
    return {"version": ver, "targets": {"derivations": len(sbom.get("components") or [])},
            "total": len(rows), "sev": count(cvss_band(r.get("severity")) for r in rows) if has_sev else None}


# org-sweep: one osv run over every clone; gitleaks and zizmor once per repo (rc.tsv rows).
def osv_sweep(d):
    seen = osv_scanned(rd(d, "osv.err") or "")
    j = jd(d, "osv.json") or {}
    # The JSON labels vulnerabilities with CVSS scores, not severities: sev is null.
    return {"files": len(seen), "bytes": size(".", [s for s, _ in seen]),
            "targets": {"repos": len(os.listdir(os.path.join(d, "clones"))), "sources": len(seen),
                        "packages": sum(int(n) for _, n in seen)},
            "total": sum(len(p.get("vulnerabilities") or []) for r in j.get("results") or []
                         for p in r.get("packages") or [])}


def gitleaks_sweep(d):
    # `gitleaks dir` logs bytes scanned per repo, no file count: files_read is null.
    names = [os.path.basename(p)[:-5] for p in sorted(glob.glob(os.path.join(d, "gitleaks", "*.json")))]
    logs = [rd(os.path.join(d, "gitleaks"), n + ".err") or "" for n in names]
    nb = [re.search(r"scanned ~(\d+) bytes", l) for l in logs]
    reps = [jd(os.path.join(d, "gitleaks"), n + ".json") for n in names]
    return {"targets": {"repos": len(names)}, "bytes": sum(int(m[1]) for m in nb if m) if all(nb) else None,
            "total": sum(len(r) for r in reps)}


def zizmor_sweep(d):
    names = [os.path.basename(p)[:-5] for p in sorted(glob.glob(os.path.join(d, "zizmor", "*.json")))]
    zd = os.path.join(d, "zizmor")
    files = nbytes = 0
    targets, sev = collections.Counter(), collections.Counter()
    for n in names:
        done, t = zizmor_inputs(rd(zd, n + ".err"))
        files += len(done)
        targets.update(t)
        b = size(os.path.join(d, "clones", n), done)
        nbytes = None if b is None or nbytes is None else nbytes + b
        try:  # rc 3 (no inputs) leaves an empty report: nothing audited, nothing found
            sev.update(f["determinations"]["severity"].lower() for f in jd(zd, n + ".json") or [])
        except ValueError:
            pass
    return {"files": files, "bytes": nbytes, "targets": dict(targets) | {"repos": len(names)},
            "sev": dict(sev), "total": sum(sev.values())}


# tool -> (parser, record tool, rc.tsv key, clean exit codes, finding exit codes)
TOOLS = {
    "gitleaks": (gitleaks, "gitleaks", None, {"0"}, {"2"}),
    "semgrep": (semgrep, "semgrep", None, {"0"}, {"1"}),
    "zizmor": (zizmor, "zizmor", None, {"0"}, {"11", "12", "13", "14"}),
    "actionlint": (actionlint, "actionlint", None, {"0"}, {"1"}),
    "osv": (osv, "osv-scanner", None, {"0"}, {"1"}),
    "trivy": (trivy, "trivy", "trivy", {"0"}, set()),
    "tflint": (tflint, "tflint", "tflint", {"0"}, {"2"}),
    "vulnxscan": (vulnxscan, "vulnxscan", None, {"0"}, set()),
    "osv-sweep": (osv_sweep, "osv-scanner", "osv", {"0"}, {"1"}),
    "gitleaks-sweep": (gitleaks_sweep, "gitleaks", "gitleaks", {"0"}, {"2"}),
    "zizmor-sweep": (zizmor_sweep, "zizmor", "zizmor", {"0", "3"}, {"11", "12", "13", "14"}),
}


def rcs_of(d, name, key):
    if key is not None:
        return tsv_rcs(d, key)
    text = (rd(d, name + ".rc") or "").strip()
    return [text] if text else []


def seconds(d, name):
    try:
        nums = [int(x) for x in rd(d, name + ".time").split()]
        return nums[1] - nums[0] if len(nums) == 2 else nums[0]
    except (AttributeError, ValueError, IndexError):
        return None


def outcome(rcs, clean, finding, p, lane_result):
    if rcs == ["na"]:
        return "n/a"
    if not rcs or any(r not in clean | finding for r in rcs):
        return "tool-failure"
    if any(r in finding for r in rcs) or (p.get("total") or 0) > 0:
        return "downgraded" if lane_result == "success" else "finding"
    return "clean"


def record(lane, d, name):
    parser, tool, key, clean, finding = TOOLS[name]
    rcs = rcs_of(d, name, key)
    na = rcs == ["na"]
    try:
        p = {} if na else parser(d)
    except Exception as e:  # a parse failure costs the counts, never the record
        print(f"::warning::lane-metrics: {name}: {type(e).__name__}: {e}", file=sys.stderr)
        p = {}
    ver = (rd(d, name + ".version") or "").strip() or None
    done = outcome(rcs, clean, finding, p, os.environ.get("LANE_RESULT"))
    if done == "tool-failure":
        p = {}  # a tool that did not finish measured nothing: null, not a partial count
    return {
        "lane": lane, "tool": tool, "tool_version": p.get("version") or ver,
        "repo": os.environ.get("LANE_REPO") or os.environ.get("GITHUB_REPOSITORY"),
        "sha": os.environ.get("GITHUB_SHA"),
        "stage": os.environ.get("LANE_STAGE") or {
            "pull_request": "pr", "pull_request_target": "pr", "merge_group": "pr",
            "push": "merge", "schedule": "scheduled"}.get(os.environ.get("GITHUB_EVENT_NAME", "")),
        "trigger": os.environ.get("GITHUB_EVENT_NAME"),
        "queue_s": None,
        "duration_s": seconds(d, name),
        "files_read": 0 if na else p.get("files"),
        "bytes_read": 0 if na else p.get("bytes"),
        "targets": p.get("targets") or {},
        "findings": {"total": 0 if na else p.get("total"), "by_severity": p.get("sev")},
        "cache": None,
        "outcome": done,
    }


def main(argv):
    if len(argv) < 5:
        print("usage: lane-metrics.py <lane> <indir> <outdir> <tool>...", file=sys.stderr)
        return 2
    lane, indir, outdir, tools = argv[1], argv[2], argv[3], argv[4:]
    os.makedirs(outdir, exist_ok=True)
    for name in tools:
        rec = record(lane, indir, name)
        with open(os.path.join(outdir, f"{lane}.{rec['tool']}.json"), "w") as f:
            json.dump(rec, f, indent=2)
            f.write("\n")
        print(f"lane-metrics: {lane}/{rec['tool']}: {rec['outcome']}, files_read={rec['files_read']}, "
              f"findings={rec['findings']['total']}, duration_s={rec['duration_s']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
