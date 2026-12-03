#!/usr/bin/env python3
# Triage step of org-sweep.yml, extracted from the workflow and run under `bash -e` the way
# GitHub runs steps (see test_scan_posture.py for why -e matters).
#
# Properties pinned: the sweep is report-only (findings from any tool, in any number of
# repos, never fail it) while a tool exit that is neither clean nor findings, a missing or
# unparseable report, a public repo that could not be cloned, and zero repos scanned all
# fail hard. A private repo that cannot be read is reported, not fatal.
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATH = os.pathsep.join([os.path.dirname(sys.executable), os.environ.get("PATH", "/usr/bin:/bin")])
WORKFLOW = ROOT / ".github" / "workflows" / "org-sweep.yml"


def extract_step(name):
    """Pull a named step's run: block out of the workflow without needing PyYAML."""
    lines = WORKFLOW.read_text().split("\n")
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(f"- name: {name}"))
    run_at = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    base = len(lines[run_at]) - len(lines[run_at].lstrip()) + 2
    body = []
    for l in lines[run_at + 1:]:
        if l.strip() and (len(l) - len(l.lstrip())) < base:
            break
        body.append(l[base:] if len(l) > base else "")
    return "\n".join(body) + "\n"


def osv_report(out, counts):
    results = []
    for repo, n in counts.items():
        results.append({"source": {"path": f"{out}/clones/{repo}/package-lock.json"},
                        "packages": [{"vulnerabilities": [{"id": f"GHSA-{i}"} for i in range(n)]}]})
    return json.dumps({"results": results})


ZIZMOR_ONE = json.dumps([{"ident": "template-injection"}])
GITLEAKS_ONE = json.dumps([{"RuleID": "generic-api-key"}])


class OrgSweepPosture(unittest.TestCase):
    SCRIPT = extract_step("Triage results")

    def run_step(self, repos=(("a", "false", "1"),), osv_rc="0", osv=None, osv_counts=None, gl=("0", "[]"),
                 zz=("0", "[]"), overrides=None, drop=(), repos_file=True):
        """gl/zz: (rc, report) applied to every cloned repo; overrides[(tool, repo)] = (rc, report)."""
        overrides = overrides or {}
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "out"
            for sub in ("clones", "gitleaks", "zizmor"):
                (out / sub).mkdir(parents=True)
            if repos_file:
                (out / "repos.tsv").write_text("".join("\t".join(r) + "\n" for r in repos))
            rows = [f"osv\tall\t{osv_rc}"]
            if osv is None:
                osv = osv_report(out, osv_counts or {})
            if "osv" not in drop:
                (out / "osv.json").write_text(osv)
            for name, _, cloned in repos:
                if cloned != "1":
                    continue
                for tool, default in (("gitleaks", gl), ("zizmor", zz)):
                    rc, report = overrides.get((tool, name), default)
                    rows.append(f"{tool}\t{name}\t{rc}")
                    if report is not None and (tool, name) not in drop:
                        (out / tool / f"{name}.json").write_text(report)
            if "rc" not in drop:
                (out / "rc.tsv").write_text("\n".join(rows) + "\n")
            summary = pathlib.Path(td) / "summary.md"
            step = pathlib.Path(td) / "step.sh"
            step.write_text(self.SCRIPT)
            p = subprocess.run(["bash", "-e", str(step)], capture_output=True, text=True,
                               env={"PATH": PATH, "OUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)})
            p.summary = summary.read_text() if summary.exists() else ""
            p.reports = sorted(f.name for f in out.glob("*-sweep.json"))
            return p

    def test_clean_passes_and_writes_one_json_per_tool(self):
        p = self.run_step()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.reports, ["gitleaks-sweep.json", "osv-sweep.json", "zizmor-sweep.json"])
        self.assertIn("total (1 repos)", p.summary)

    def test_findings_in_every_tool_pass_and_are_counted(self):
        p = self.run_step(osv_rc="1", osv_counts={"a": 3}, gl=("2", GITLEAKS_ONE),
                          zz=("12", ZIZMOR_ONE))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("| a | 3 | 1 | 1 |", p.summary)

    def test_zizmor_exit_3_no_workflows_is_clean(self):
        self.assertEqual(self.run_step(zz=("3", None)).returncode, 0)

    def test_unreadable_private_repo_is_reported_not_fatal(self):
        p = self.run_step(repos=(("a", "false", "1"), ("secret", "true", "0")))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("secret", p.summary)

    def test_public_clone_failure_fails(self):
        p = self.run_step(repos=(("a", "false", "1"), ("pub", "false", "0")))
        self.assertEqual(p.returncode, 1)

    def test_zero_repos_scanned_fails(self):
        self.assertEqual(self.run_step(repos=(("secret", "true", "0"),)).returncode, 1)
        self.assertEqual(self.run_step(repos=()).returncode, 1)
        self.assertEqual(self.run_step(repos_file=False).returncode, 1)

    def test_osv_tool_failure_fails(self):
        for rc in ("", "2", "127", "128"):
            self.assertEqual(self.run_step(osv_rc=rc).returncode, 1, f"rc={rc!r}")

    def test_gitleaks_tool_failure_fails(self):
        for rc in ("", "1", "126", "127"):
            self.assertEqual(self.run_step(gl=(rc, "[]")).returncode, 1, f"rc={rc!r}")

    def test_zizmor_tool_failure_fails(self):
        for rc in ("", "1", "2", "127"):
            self.assertEqual(self.run_step(zz=(rc, "[]")).returncode, 1, f"rc={rc!r}")

    def test_failure_in_one_repo_is_not_hidden_by_others(self):
        p = self.run_step(repos=(("a", "false", "1"), ("b", "false", "1")),
                          overrides={("zizmor", "b"): ("1", "[]")})
        self.assertEqual(p.returncode, 1)

    def test_missing_or_unparseable_reports_fail(self):
        self.assertEqual(self.run_step(drop=("osv",)).returncode, 1)
        self.assertEqual(self.run_step(osv="{not json").returncode, 1)
        self.assertEqual(self.run_step(gl=("0", None)).returncode, 1)
        self.assertEqual(self.run_step(zz=("0", None)).returncode, 1)
        self.assertEqual(self.run_step(gl=("0", "{not json")).returncode, 1)
        self.assertEqual(self.run_step(zz=("0", json.dumps({"hello": 1}))).returncode, 1)

    def test_missing_rc_file_fails(self):
        self.assertEqual(self.run_step(drop=("rc",)).returncode, 1)

    def test_workflow_is_report_only_posture(self):
        text = WORKFLOW.read_text()
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("continue-on-error", text)


if __name__ == "__main__":
    unittest.main()
