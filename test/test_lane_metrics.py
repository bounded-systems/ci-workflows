#!/usr/bin/env python3
# The lane-metrics record (PIPELINE.md, "Introspection"): tools/lane-metrics.py, the only place a
# record is derived, and the stamp + upload steps in each scan lane that feed it.
#
# Properties pinned:
#   - every outcome (clean, finding, downgraded, n/a, tool-failure) produces a record, and
#     every record carries exactly the spec's fields;
#   - a run that read 0 files is recorded as 0, never as missing; a number the tool does not
#     report is null (and only that), and a tool that did not finish nulls its counts;
#   - counts come from the tool's own output (stored raw fixtures are real lane-raw artifacts);
#   - no workflow derives anything: a lane's stamp step is shell, there is no python in it, and
#     it uploads `lane-raw-<lane>`;
#   - stamping never changes a lane's result: the steps run `if: always()`, exit 0 under
#     `bash -e` even when they cannot write, and the tool steps still exit 0 and keep the same
#     exit codes they did before.
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
TOOL = ROOT / "tools" / "lane-metrics.py"
UPLOAD_SHA = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
FIELDS = {"lane", "tool", "tool_version", "repo", "sha", "stage", "trigger", "queue_s", "duration_s",
          "files_read", "bytes_read", "targets", "findings", "cache", "outcome"}

spec = importlib.util.spec_from_file_location("lane_metrics", TOOL)
lm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lm)

# Real output, trimmed. gitleaks logs with ANSI colour.
GITLEAKS_ERR = ("\x1b[90m11:26PM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1m81 commits scanned.\x1b[0m\n"
                "\x1b[90m11:26PM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~679976 bytes (679.98 KB) in 69.8ms\x1b[0m\n")
ZIZMOR_ERR = (" INFO zizmor: v1.33.1\n INFO audit: zizmor: completed ./.github/dependabot.yml\n"
              " INFO audit: zizmor: completed ./.github/workflows/a.yml\n"
              " INFO audit: zizmor: completed ./.github/workflows/b.yml\n")
ZIZMOR_OUT = ("error[template-injection]: code injection via template expansion\n\n"
              "7 findings (3 suppressed, 2 unsafe fixes): 0 informational, 0 low, 1 medium, 3 high\n")
ACTIONLINT_ERR = ("verbose: Collected 2 YAML files\nverbose: Linting 2 files\n"
                  "verbose: Linting .github/workflows/a.yml\nverbose: Linting .github/workflows/b.yml\n")
ACTIONLINT_OUT = ('.github/workflows/a.yml:5:9: unexpected key "foo" for "workflow" section. '
                  'expected one of "name", "on" [syntax-check]\n  |\n5 |         foo: 1\n  |         ^~~\n')
OSV_FINDING = ("Scanned /w/sbom/syft.cdx.json file and found 2 packages\n"
               "Scanned /w/sbom/caller-x.cdx.json file and found 5 packages\n\n"
               "Total 1 package affected by 4 known vulnerabilities (0 Critical, 2 High, 2 Medium, 0 Low, 0 Unknown) "
               "from 1 ecosystem.\n")
OSV_CLEAN = "Scanned /w/sbom/syft.cdx.json file and found 1 package\n\nNo issues found\n"
SEMGREP = {"version": "1.188.0", "errors": [],
           "results": [{"extra": {"severity": "ERROR"}}, {"extra": {"severity": "WARNING"}},
                       {"extra": {"severity": "ERROR"}}],
           "paths": {"scanned": ["a.py", "b.py", "web/c.js"], "skipped": []}}


def write(d, files):
    d = pathlib.Path(d)
    d.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body if isinstance(body, str) else json.dumps(body))


def make_record(tool, files, lane_result=None, env=None, root=None):
    """Write `files` (plus a stamp built the way the lanes' shell builds it) and derive the record."""
    env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "abc", "GITHUB_EVENT_NAME": "pull_request", **(env or {})}
    times = (files.get(tool + ".time") or "").split()
    ev = env["GITHUB_EVENT_NAME"]
    stamp = {"lane": "lane", "tool": tool, "tool_version": (files.get(tool + ".version") or "").strip() or None,
             "rc": (files.get(tool + ".rc") or "").strip() or None,
             "started_at": int(times[0]) if len(times) == 2 else None,
             "ended_at": int(times[1]) if len(times) == 2 else None,
             "repo": env.get("LANE_REPO", env["GITHUB_REPOSITORY"]), "sha": env["GITHUB_SHA"],
             "stage": env.get("LANE_STAGE") or {"pull_request": "pr", "push": "merge",
                                                 "schedule": "scheduled"}.get(ev),
             "trigger": ev, "lane_result": lane_result}
    with tempfile.TemporaryDirectory() as td:
        write(td, files)
        return lm.record(td, stamp)


class Shape(unittest.TestCase):
    def test_every_outcome_has_exactly_the_spec_fields(self):
        cases = {
            "clean": make_record("gitleaks", {"gitleaks.rc": "0", "gitleaks.json": "[]"}),
            "finding": make_record("gitleaks", {"gitleaks.rc": "2", "gitleaks.json": [{"RuleID": "k"}]},
                                   "failure"),
            "downgraded": make_record("gitleaks", {"gitleaks.rc": "2", "gitleaks.json": [{"RuleID": "k"}]},
                                      "success"),
            "n/a": make_record("actionlint", {"actionlint.rc": "na"}),
            "tool-failure": make_record("gitleaks", {"gitleaks.rc": "1"}),
        }
        for want, rec in cases.items():
            self.assertEqual(set(rec), FIELDS, want)
            self.assertEqual(rec["outcome"], want)
            self.assertEqual(set(rec["findings"]), {"total", "by_severity"})
            self.assertIsNone(rec["queue_s"], "queue_s comes later, from the Actions API")
            self.assertEqual((rec["repo"], rec["sha"], rec["stage"], rec["trigger"]),
                             ("o/r", "abc", "pr", "pull_request"))
            json.dumps(rec)

    def test_missing_rc_means_the_step_never_ran(self):
        rec = make_record("gitleaks", {"gitleaks.json": "[]"})
        self.assertEqual(rec["outcome"], "tool-failure")

    def test_tool_failure_nulls_the_counts(self):
        rec = make_record("zizmor", {"zizmor.rc": "1", "zizmor.err": ZIZMOR_ERR, "zizmor.out": ZIZMOR_OUT})
        self.assertEqual(rec["outcome"], "tool-failure")
        self.assertIsNone(rec["files_read"])
        self.assertIsNone(rec["findings"]["total"])
        self.assertEqual(rec["targets"], {})

    def test_stage_from_event(self):
        for ev, stage in (("pull_request", "pr"), ("push", "merge"), ("schedule", "scheduled"),
                          ("workflow_dispatch", None)):
            rec = make_record("gitleaks", {"gitleaks.rc": "0"}, env={"GITHUB_EVENT_NAME": ev})
            self.assertEqual((rec["stage"], rec["trigger"]), (stage, ev))
        rec = make_record("gitleaks", {"gitleaks.rc": "0"}, env={"LANE_STAGE": "scheduled", "LANE_REPO": "org"})
        self.assertEqual((rec["stage"], rec["repo"]), ("scheduled", "org"))

    def test_duration_from_timestamps(self):
        self.assertEqual(make_record("gitleaks", {"gitleaks.rc": "0", "gitleaks.time": "100 107\n"})["duration_s"], 7)
        self.assertIsNone(make_record("gitleaks", {"gitleaks.rc": "0"})["duration_s"])

    def test_version_from_the_pin_file_or_the_tool(self):
        self.assertEqual(make_record("gitleaks", {"gitleaks.rc": "0", "gitleaks.version": "8.30.1\n"})["tool_version"],
                         "8.30.1")
        rec = make_record("semgrep", {"semgrep.rc": "0", "semgrep.json": SEMGREP, "semgrep.version": "x"})
        self.assertEqual(rec["tool_version"], "1.188.0")


class ZeroIsNotMissing(unittest.TestCase):
    def test_zero_files_read_is_recorded_as_zero(self):
        empty = dict(SEMGREP, results=[], paths={"scanned": [], "skipped": []})
        rec = make_record("semgrep", {"semgrep.rc": "0", "semgrep.json": empty})
        self.assertEqual((rec["files_read"], rec["bytes_read"], rec["outcome"]), (0, None, "clean"))
        self.assertEqual(rec["findings"], {"total": 0, "by_severity": {}})
        rec = make_record("osv", {"osv.rc": "0", "osv.out": "No package sources found, --help for usage\n"})
        self.assertEqual((rec["files_read"], rec["outcome"]), (0, "clean"))
        self.assertEqual(rec["targets"], {"sboms": 0, "packages": 0})
        rec = make_record("zizmor", {"zizmor.rc": "0", "zizmor.out": "No findings to report. Good job!\n",
                                     "zizmor.err": " INFO zizmor: v1\n"})
        self.assertEqual((rec["files_read"], rec["findings"]["total"]), (0, 0))

    def test_not_applicable_reads_zero(self):
        for tool in ("actionlint", "zizmor"):
            rec = make_record(tool, {tool + ".rc": "na"})
            self.assertEqual((rec["outcome"], rec["files_read"], rec["bytes_read"], rec["findings"]["total"]),
                             ("n/a", 0, 0, 0), tool)

    def test_null_only_where_the_tool_reports_no_list(self):
        self.assertIsNone(make_record("gitleaks", {"gitleaks.rc": "0", "gitleaks.json": "[]"})["files_read"])
        self.assertIsNone(make_record("tflint", {"tflint.rc": "0", "tflint-1.json": {"issues": [], "errors": []},
                                                 "rc.tsv": "tflint\t1\t.\t0\n"}, )["files_read"])
        self.assertIsNone(make_record("vulnxscan", {"vulnxscan.rc": "0", "vulns.csv": "vuln_id,severity,whitelist\n"})
                          ["files_read"])
        # ...and a tool that does report it, reports it even at zero findings.
        self.assertEqual(make_record("actionlint", {"actionlint.rc": "0", "actionlint.err": ACTIONLINT_ERR})
                         ["files_read"], 2)


class Parsers(unittest.TestCase):
    def test_gitleaks(self):
        rec = make_record("gitleaks", {"gitleaks.rc": "2", "gitleaks.err": GITLEAKS_ERR,
                                       "gitleaks.json": [{"RuleID": "a"}, {"RuleID": "b"}]})
        self.assertEqual((rec["bytes_read"], rec["targets"], rec["findings"]),
                         (679976, {"commits": 81}, {"total": 2, "by_severity": None}))

    def test_semgrep(self):
        rec = make_record("semgrep", {"semgrep.rc": "1", "semgrep.json": SEMGREP})
        self.assertEqual((rec["files_read"], rec["bytes_read"], rec["outcome"]), (3, None, "finding"))
        self.assertEqual(rec["targets"], {".js": 1, ".py": 2})
        self.assertEqual(rec["findings"], {"total": 3, "by_severity": {"error": 2, "warning": 1}})

    def test_zizmor(self):
        rec = make_record("zizmor", {"zizmor.rc": "14", "zizmor.out": ZIZMOR_OUT, "zizmor.err": ZIZMOR_ERR})
        self.assertEqual((rec["files_read"], rec["bytes_read"]), (3, None))
        self.assertEqual(rec["targets"], {"dependabot": 1, "workflows": 2})
        self.assertEqual(rec["findings"], {"total": 4, "by_severity": {"informational": 0, "low": 0, "medium": 1, "high": 3}})

    def test_actionlint(self):
        rec = make_record("actionlint", {"actionlint.rc": "1", "actionlint.err": ACTIONLINT_ERR,
                                         "actionlint.out": ACTIONLINT_OUT})
        self.assertEqual((rec["files_read"], rec["bytes_read"], rec["targets"]), (2, None, {"workflows": 2}))
        self.assertEqual(rec["findings"], {"total": 1, "by_severity": None})

    def test_osv(self):
        rec = make_record("osv", {"osv.rc": "1", "osv.out": OSV_FINDING})
        self.assertEqual((rec["files_read"], rec["targets"]), (2, {"sboms": 2, "packages": 7}))
        self.assertEqual(rec["findings"], {"total": 4, "by_severity": {
            "critical": 0, "high": 2, "medium": 2, "low": 0, "unknown": 0}})
        rec = make_record("osv", {"osv.rc": "0", "osv.out": OSV_CLEAN})
        self.assertEqual((rec["files_read"], rec["findings"]["total"], rec["outcome"]), (1, 0, "clean"))

    def test_trivy_and_tflint_across_modules(self):
        trivy = {"Trivy": {"Version": "0.76.2"}, "Results": [
            {"Target": ".", "Misconfigurations": [{"Status": "PASS", "Severity": "LOW"}]},
            {"Target": "main.tf", "Misconfigurations": [{"Severity": "HIGH"}, {"Severity": "LOW", "Status": "FAIL"}]}]}
        tflint = {"issues": [{"rule": {"severity": "warning"}}], "errors": []}
        files = {"rc.tsv": "trivy\t1\ta\t0\ntflint\t1\ta\t2\ntrivy\t2\tb\t0\ntflint\t2\tb\t0\n",
                 "trivy-1.json": trivy, "trivy-2.json": {"Results": []},
                 "tflint-1.json": tflint, "tflint-2.json": {"issues": [], "errors": []}}
        rec = make_record("trivy", files, "success")
        self.assertEqual((rec["files_read"], rec["outcome"], rec["tool_version"]), (2, "downgraded", "0.76.2"))
        self.assertEqual(rec["findings"], {"total": 2, "by_severity": {"high": 1, "low": 1}})
        self.assertEqual(rec["targets"], {"modules": 2, "results": 2})
        rec = make_record("tflint", files, "failure")
        self.assertEqual((rec["outcome"], rec["findings"]["total"], rec["targets"]), ("finding", 1, {"modules": 2}))
        files["rc.tsv"] += "trivy\t3\tc\t1\n"
        self.assertEqual(make_record("trivy", files)["outcome"], "tool-failure")

    def test_vulnxscan(self):
        sbom = {"metadata": {"tools": {"components": [{"name": "sbomnix", "version": "1.10.0"}]}},
                "components": [{}, {}, {}]}
        csv = "vuln_id,severity,whitelist\nCVE-1,9.8,False\nCVE-2,,False\nCVE-3,5.0,True\n"
        rec = make_record("vulnxscan", {"vulnxscan.rc": "0", "sbom.cdx.json": sbom, "vulns.csv": csv}, "success")
        self.assertEqual((rec["tool_version"], rec["outcome"], rec["targets"]), ("1.10.0", "downgraded", {"derivations": 3}))
        self.assertEqual(rec["findings"], {"total": 2, "by_severity": {"critical": 1, "unknown": 1}})
        clean = make_record("vulnxscan", {"vulnxscan.rc": "0", "sbom.cdx.json": sbom,
                                          "vulns.csv": "vuln_id,severity,whitelist\n"})
        self.assertEqual((clean["outcome"], clean["findings"]["total"]), ("clean", 0))

    def test_org_sweep(self):
        files = {"repos.tsv": "a\t0\t1\nb\t0\t1\nc\t1\t0\n",
                 "osv.err": "Scanned /w/clones/a/package-lock.json file and found 3 packages\n",
                 "osv.json": {"results": [{"packages": [{"vulnerabilities": [{}, {}]}]}]},
                 "rc.tsv": "osv\tall\t1\ngitleaks\ta\t2\ngitleaks\tb\t0\nzizmor\ta\t14\nzizmor\tb\t3\n",
                 "gitleaks/a.json": [{"RuleID": "k"}], "gitleaks/b.json": [],
                 "gitleaks/a.err": GITLEAKS_ERR, "gitleaks/b.err": GITLEAKS_ERR,
                 "zizmor/a.json": [{"determinations": {"severity": "High"}}], "zizmor/b.json": "",
                 "zizmor/a.err": ZIZMOR_ERR, "zizmor/b.err": " INFO zizmor: v1\n"}
        osv, gl, zz = (make_record(t, files) for t in ("osv-sweep", "gitleaks-sweep", "zizmor-sweep"))
        self.assertEqual((osv["files_read"], osv["bytes_read"], osv["findings"]["total"], osv["outcome"]),
                         (1, None, 2, "finding"))
        self.assertEqual(osv["targets"], {"repos": 2, "sources": 1, "packages": 3})
        self.assertEqual((gl["files_read"], gl["bytes_read"], gl["findings"]["total"], gl["targets"]),
                         (None, 2 * 679976, 1, {"repos": 2}))
        self.assertEqual((zz["files_read"], zz["findings"], zz["outcome"]),
                         (3, {"total": 1, "by_severity": {"high": 1}}, "finding"))


class RawDirectories(unittest.TestCase):
    """records() over a whole lane-raw directory, the way a downloaded artifact looks."""

    def test_one_record_per_stamp_and_all_through_the_cli(self):
        with tempfile.TemporaryDirectory() as td:
            write(td, {"gitleaks.json": "[]", "gitleaks.err": GITLEAKS_ERR, "gitleaks.stamp.json": {
                "lane": "code-scan", "tool": "gitleaks", "tool_version": "8.30.1", "rc": "0", "started_at": 10,
                "ended_at": 12, "repo": "o/r", "sha": "abc", "stage": "pr", "trigger": "pull_request",
                "lane_result": "success"}})
            (pathlib.Path(td) / "notes.txt").write_text("ignored")
            recs = lm.records(td)
            self.assertEqual([(r["lane"], r["tool"], r["duration_s"], r["outcome"]) for r in recs],
                             [("code-scan", "gitleaks", 2, "clean")])
            out = subprocess.run([sys.executable, str(TOOL), td], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual([json.loads(l) for l in out.stdout.splitlines()], recs)

    def test_stored_real_artifacts(self):
        # test/fixtures/lane-raw/<lane>/ are trimmed lane-raw artifacts from real runs.
        base = ROOT / "test" / "fixtures" / "lane-raw"
        for d in sorted(base.iterdir()):
            recs = lm.records(str(d))
            self.assertTrue(recs, d.name)
            for rec in recs:
                self.assertEqual(set(rec), FIELDS, d.name)
                self.assertEqual(rec["lane"], d.name)
                self.assertNotEqual(rec["outcome"], "tool-failure", f"{d.name}/{rec['tool']}")
                self.assertIsNotNone(rec["duration_s"])


def step_block(workflow, name):
    lines = (WORKFLOWS / workflow).read_text().split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith(f"      - name: {name}"))
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("      - ")), len(lines))
    return lines[start:end]


def step_names(workflow):
    return [l.split("name: ", 1)[1] for l in (WORKFLOWS / workflow).read_text().split("\n")
            if l.startswith("      - name: ")]


def run_of(block):
    at = next(i for i, l in enumerate(block) if l.strip() == "run: |")
    base = len(block[at]) - len(block[at].lstrip()) + 2
    return "\n".join(l[base:] if len(l) > base else "" for l in block[at + 1:]) + "\n"


# lane -> (workflow, step to follow, tools, raw dir)
LANES = {
    "code-scan": ("code-scan.yml", "Triage results", "gitleaks semgrep zizmor actionlint", "lane-raw"),
    "sbom-scan": ("sbom-scan.yml", "Scan SBOM(s) for known vulnerabilities", "osv", "lane-raw"),
    "iac-scan": ("iac-scan.yml", "Triage results", "trivy tflint", "iac-scan"),
    "nix-scan": ("nix-scan.yml", "Triage results", "vulnxscan", "nix-scan"),
    "org-sweep": ("org-sweep.yml", "Triage results", "osv-sweep gitleaks-sweep zizmor-sweep", "org-sweep"),
}
STAMP_STEP, UPLOAD_STEP = "Stamp lane-raw", "Upload lane-raw"
STAMP_FIELDS = {"lane", "tool", "tool_version", "rc", "started_at", "ended_at", "repo", "sha", "stage", "trigger",
                "lane_result"}


def run_bash_e(script, env, cwd=None, path_prefix=None):
    with tempfile.TemporaryDirectory() as td:
        step = pathlib.Path(td) / "step.sh"
        step.write_text(script)
        # Hand the steps this interpreter as `python3`: a nix build sandbox has none on PATH.
        py = pathlib.Path(sys.executable).parent
        path = f"{py}:{os.environ.get('PATH', '/usr/bin:/bin')}"
        if path_prefix:
            path = f"{path_prefix}:{path}"
        return subprocess.run(["bash", "-e", str(step)], capture_output=True, text=True, cwd=cwd,
                              env={"PATH": path, **env})


def step_env_of(block):
    """The `env:` mapping of a step, with ${{ }} expressions resolved to a stand-in value."""
    out, on = {}, False
    for l in block:
        if l.strip() == "env:":
            on = True
        elif on and l.startswith("          ") and ":" in l:
            k, v = l.strip().split(":", 1)
            out[k] = v.strip()
        elif on:
            break
    return out


class LaneWorkflows(unittest.TestCase):
    def test_each_lane_stamps_and_uploads_raw_without_deriving_or_gating(self):
        for lane, (wf, after, tools, _) in LANES.items():
            names = step_names(wf)
            self.assertEqual(names[-2:], [STAMP_STEP, UPLOAD_STEP], f"{lane}: raw steps come last")
            self.assertLess(names.index(after), names.index(STAMP_STEP), lane)
            for step in (STAMP_STEP, UPLOAD_STEP):
                block = "\n".join(step_block(wf, step))
                self.assertIn("if: ${{ always() }}", block, f"{lane}: {step} must run after a failure")
                if lane == "org-sweep":  # its posture test forbids the key; the stamp step itself exits 0
                    self.assertNotIn("continue-on-error", block)
                else:
                    self.assertIn("continue-on-error: true", block, f"{lane}: {step} must not decide the job")
            up = "\n".join(step_block(wf, UPLOAD_STEP))
            self.assertIn(UPLOAD_SHA, up)
            self.assertIn(f"name: lane-raw-{lane}", up)
            env = step_env_of(step_block(wf, STAMP_STEP))
            self.assertEqual((env["LANE"], env["TOOLS"]), (lane, tools))
            # Nothing is derived in a workflow: no python, no script, no tool re-run.
            text = (WORKFLOWS / wf).read_text()
            self.assertNotIn("lane-metrics.py", "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#")))
            self.assertNotIn("python3", "\n".join(step_block(wf, STAMP_STEP)))

    def test_stamp_step_writes_a_stamp_per_tool(self):
        for lane, (wf, _, tools, raw) in LANES.items():
            with tempfile.TemporaryDirectory() as td:
                rawdir = pathlib.Path(td) / raw
                write(rawdir, {f"{t}.rc": "2\n" for t in tools.split()} |
                      {f"{t}.time": "100 107\n" for t in tools.split()} | {f"{tools.split()[0]}.version": "9.9\n"})
                env = {k: v.replace("${{ runner.temp }}", td).replace("${{ env.ORG }}", "org")
                       for k, v in step_env_of(step_block(wf, STAMP_STEP)).items()}
                env = {k: ("success" if v.startswith("${{") else v) for k, v in env.items()}
                env.update({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_SHA": "abc", "GITHUB_REPOSITORY": "o/r"})
                proc = run_bash_e(run_of(step_block(wf, STAMP_STEP)), env, cwd=td)
                self.assertEqual(proc.returncode, 0, f"{lane}: {proc.stderr}")
                for t in tools.split():
                    st = json.loads((rawdir / f"{t}.stamp.json").read_text())
                    self.assertEqual(set(st), STAMP_FIELDS, lane)
                    self.assertEqual((st["lane"], st["tool"], st["rc"], st["started_at"], st["ended_at"]),
                                     (lane, t, "2", 100, 107), lane)
                    self.assertEqual(st["trigger"], "pull_request")
                    self.assertEqual(st["stage"], "scheduled" if lane == "org-sweep" else "pr")
                    self.assertEqual(st["repo"], "org" if lane == "org-sweep" else "o/r")
                first = json.loads((rawdir / f"{tools.split()[0]}.stamp.json").read_text())
                self.assertEqual(first["tool_version"], "9.9")

    def test_a_failing_stamp_step_does_not_fail_the_lane(self):
        for lane, (wf, _, tools, raw) in LANES.items():
            with tempfile.TemporaryDirectory() as td:
                env = {k: v.replace("${{ runner.temp }}", td + "/missing-dir") for k, v in
                       step_env_of(step_block(wf, STAMP_STEP)).items()}
                env = {k: ("" if v.startswith("${{") else v) for k, v in env.items()}
                env.update({"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": "abc", "GITHUB_REPOSITORY": "o/r"})
                proc = run_bash_e(run_of(step_block(wf, STAMP_STEP)), env, cwd=td)
                self.assertEqual(proc.returncode, 0, f"{lane}: must exit 0\n{proc.stderr}")
                self.assertIn("::warning::lane-raw", proc.stdout, lane)

    def test_tool_steps_still_record_their_exit_codes_and_exit_zero(self):
        # name, workflow, stub tool, stub script, expected rc, raw files that must exist
        cases = [
            ("Scan git history for secrets (gitleaks)", "code-scan.yml", "gitleaks",
             'while [ $# -gt 0 ]; do [ "$1" = --report-path ] && echo "[{}]" > "$2"; shift; done\n'
             'echo "INF 3 commits scanned." >&2; exit 2\n', "2", "gitleaks"),
            ("Audit GitHub Actions workflows (zizmor)", "code-scan.yml", "zizmor",
             'echo "1 findings: 0 informational, 0 low, 0 medium, 1 high"; '
             'echo " INFO audit: zizmor: completed ./.github/workflows/a.yml" >&2; exit 14\n', "14", "zizmor"),
            ("Lint GitHub Actions workflows (actionlint)", "code-scan.yml", "actionlint",
             'echo "verbose: Linting 1 files" >&2; echo "a.yml:1:1: x [syntax-check]"; exit 1\n', "1", "actionlint"),
            ("Scan code for insecure patterns (Semgrep OSS)", "code-scan.yml", "docker", "exit 1\n", "1", "semgrep"),
        ]
        for name, wf, tool, stub, rc, raw_tool in cases:
            with tempfile.TemporaryDirectory() as td:
                bin_ = pathlib.Path(td) / "bin"
                bin_.mkdir()
                (bin_ / tool).write_text("#!/bin/sh\n" + stub)
                (bin_ / tool).chmod(0o755)
                out = pathlib.Path(td) / "gh-output"
                out.write_text("")
                env = {"RUNNER_TEMP": td, "GITHUB_OUTPUT": str(out), "SCAN_PATH": ".",
                       "SEMGREP_IMAGE": "img", "PWD": td}
                proc = run_bash_e(run_of(step_block(wf, name)), env, cwd=td, path_prefix=str(bin_))
                self.assertEqual(proc.returncode, 0, f"{name}: {proc.stderr}")
                self.assertIn(f"rc={rc}", out.read_text(), name)
                raw = pathlib.Path(td) / "lane-raw"
                self.assertEqual((raw / f"{raw_tool}.rc").read_text().strip(), rc, name)
                start, end = (raw / f"{raw_tool}.time").read_text().split()
                self.assertLessEqual(int(start), int(end))

    def test_zizmor_and_actionlint_not_applicable_is_recorded_as_na(self):
        for name, wf, tool, empty_find in (
                ("Audit GitHub Actions workflows (zizmor)", "code-scan.yml", "zizmor", "3"),
                ("Lint GitHub Actions workflows (actionlint)", "code-scan.yml", "actionlint", "3")):
            with tempfile.TemporaryDirectory() as td:
                bin_ = pathlib.Path(td) / "bin"
                bin_.mkdir()
                (bin_ / tool).write_text(f"#!/bin/sh\nexit {empty_find}\n")
                (bin_ / tool).chmod(0o755)
                out = pathlib.Path(td) / "gh-output"
                out.write_text("")
                proc = run_bash_e(run_of(step_block(wf, name)), {"RUNNER_TEMP": td, "GITHUB_OUTPUT": str(out)},
                                  cwd=td, path_prefix=str(bin_))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((pathlib.Path(td) / "lane-raw" / f"{tool}.rc").read_text().strip(), "na")


if __name__ == "__main__":
    unittest.main()
