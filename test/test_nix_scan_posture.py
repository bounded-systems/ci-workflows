#!/usr/bin/env python3
# Triage step of nix-scan.yml, extracted from the workflow and run under `bash -e` the way
# GitHub runs steps (see test_scan_posture.py for why -e matters).
#
# vulnxscan exits 0 even when it finds vulnerabilities, so the findings come from its CSV
# report. Properties pinned here: report-only downgrades FINDINGS and nothing else; a
# non-zero vulnxscan exit, a missing report or an unparseable one fails hard; an expired or
# malformed grace date fails hard; whitelisted rows do not count.
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

# The triage step runs python3; inside `nix flake check` the builder's PATH has none, so
# hand the step the directory of the interpreter running this test (as the iac test does).
STEP_PATH = os.pathsep.join([os.path.dirname(sys.executable), os.environ.get("PATH", "/usr/bin:/bin")])

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "nix-scan.yml"

CLEAN = "vuln_id,package,severity,whitelist\n"
ONE = CLEAN + "CVE-2099-0001,zlib,9.8,False\n"
ONLY_WHITELISTED = CLEAN + "CVE-2099-0002,zlib,9.8,True\n"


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


class NixScanPosture(unittest.TestCase):
    SCRIPT = extract_step("Triage results")

    def run_step(self, rc="0", csv=ONE, report_only="false", grace=""):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            report = td / "vulns.csv"
            if csv is not None:
                report.write_text(csv)
            step = td / "step.sh"
            step.write_text(self.SCRIPT)
            return subprocess.run(
                ["bash", "-e", str(step)], capture_output=True, text=True,
                env={"PATH": STEP_PATH, "VULNX_RC": rc,
                     "REPORT": str(report), "REPORT_ONLY": report_only, "GRACE_EXPIRES": grace},
            )

    def test_clean_report_passes(self):
        self.assertEqual(self.run_step(csv=CLEAN).returncode, 0)

    def test_whitelisted_rows_do_not_count(self):
        self.assertEqual(self.run_step(csv=ONLY_WHITELISTED).returncode, 0)

    def test_finding_hard_fails_by_default(self):
        self.assertEqual(self.run_step().returncode, 1)

    def test_report_only_without_expiry_passes_and_warns(self):
        p = self.run_step(report_only="true")
        self.assertEqual(p.returncode, 0)
        self.assertIn("NO EXPIRY", p.stdout)

    def test_report_only_with_future_expiry_passes(self):
        self.assertEqual(self.run_step(report_only="true", grace="2999-01-01").returncode, 0)

    def test_expired_grace_fails(self):
        self.assertEqual(self.run_step(report_only="true", grace="2000-01-01").returncode, 1)

    def test_malformed_grace_fails_closed(self):
        self.assertEqual(self.run_step(report_only="true", grace="soon").returncode, 1)

    def test_tool_failure_fails_even_under_grace(self):
        for rc in ("1", "2", "127", ""):
            p = self.run_step(rc=rc, csv=CLEAN, report_only="true", grace="2999-01-01")
            self.assertEqual(p.returncode, 1, f"rc={rc!r}")

    def test_missing_report_fails_even_under_grace(self):
        self.assertEqual(self.run_step(csv=None, report_only="true", grace="2999-01-01").returncode, 1)

    def test_unparseable_report_fails_even_under_grace(self):
        p = self.run_step(csv='a,b\n"unterminated\n', report_only="true", grace="2999-01-01")
        self.assertEqual(p.returncode, 1)


if __name__ == "__main__":
    unittest.main()
