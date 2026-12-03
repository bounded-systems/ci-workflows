#!/usr/bin/env python3
# Exit-code triage for sbom-scan.yml and code-scan.yml (gitleaks, semgrep, zizmor), extracted from the workflows and
# run under `bash -e` exactly as GitHub runs steps (see test_scan_posture.py for why -e
# matters). Same property as osv-scan: report-only downgrades FINDINGS and nothing else;
# a tool failure, an expired grace or a malformed grace date fails hard.
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"


def extract_step(workflow, name):
    """Pull a named step's run: block out of a workflow without needing PyYAML."""
    lines = (WORKFLOWS / workflow).read_text().split("\n")
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(f"- name: {name}"))
    run_at = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    base = len(lines[run_at]) - len(lines[run_at].lstrip()) + 2
    body = []
    for l in lines[run_at + 1:]:
        if l.strip() and (len(l) - len(l.lstrip())) < base:
            break
        body.append(l[base:] if len(l) > base else "")
    return "\n".join(body) + "\n"


def run_script(script, env, path_prefix=None):
    with tempfile.TemporaryDirectory() as td:
        step = pathlib.Path(td) / "step.sh"
        step.write_text(script)
        path = os.environ.get("PATH", "/usr/bin:/bin")
        if path_prefix:
            path = f"{path_prefix}:{path}"
        return subprocess.run(["bash", "-e", str(step)], capture_output=True, text=True,
                              env={"PATH": path, **env})


class GraceMixin:
    def assert_grace(self, run, label):
        """Shared grace matrix: `run(report_only, grace_expires, finding)` -> proc."""
        self.assertEqual(run("false", "", True).returncode, 1, f"{label}: hard-fail default")
        self.assertEqual(run("true", "", True).returncode, 0, f"{label}: unbounded grace")
        self.assertIn("NO EXPIRY", run("true", "", True).stdout)
        self.assertEqual(run("true", "2999-01-01", True).returncode, 0, f"{label}: future grace")
        self.assertEqual(run("true", "2000-01-01", True).returncode, 1, f"{label}: expired grace")
        self.assertEqual(run("true", "soon", True).returncode, 1, f"{label}: malformed fails closed")
        self.assertEqual(run("false", "", False).returncode, 0, f"{label}: clean passes")


class SbomScanPosture(GraceMixin, unittest.TestCase):
    SCRIPT = extract_step("sbom-scan.yml", "Scan SBOM(s) for known vulnerabilities")

    def run_step(self, scanner_exit, report_only="false", grace="", targets="--lockfile=x.cdx.json"):
        with tempfile.TemporaryDirectory() as td:
            stub = pathlib.Path(td) / "osv-scanner"
            stub.write_text(f"#!/bin/sh\nexit {scanner_exit}\n")
            stub.chmod(0o755)
            return run_script(self.SCRIPT, {"REPORT_ONLY": report_only, "GRACE_EXPIRES": grace,
                                            "TARGETS": targets}, td)

    def test_grace_matrix(self):
        self.assert_grace(lambda ro, g, found: self.run_step(1 if found else 0, ro, g), "sbom")

    def test_tool_failure_always_fails(self):
        for rc in (2, 127, 128):
            self.assertNotEqual(self.run_step(rc, "true", "2999-01-01").returncode, 0)

    def test_empty_targets_refused(self):
        self.assertEqual(self.run_step(0, targets="").returncode, 1)


class CodeScanPosture(GraceMixin, unittest.TestCase):
    SCRIPT = extract_step("code-scan.yml", "Triage results")

    def run_step(self, gitleaks, semgrep, report_only="false", grace="", zizmor="0"):
        return run_script(self.SCRIPT, {"GITLEAKS_RC": gitleaks, "SEMGREP_RC": semgrep,
                                        "ZIZMOR_RC": zizmor,
                                        "REPORT_ONLY": report_only, "GRACE_EXPIRES": grace})

    def test_grace_matrix_each_tool(self):
        self.assert_grace(lambda ro, g, f: self.run_step("2" if f else "0", "0", ro, g), "gitleaks")
        self.assert_grace(lambda ro, g, f: self.run_step("0", "1" if f else "0", ro, g), "semgrep")
        # zizmor reports findings as 11-14 (highest severity); every one is a finding.
        for code in ("11", "12", "13", "14"):
            self.assert_grace(lambda ro, g, f: self.run_step("0", "0", ro, g, code if f else "0"),
                              f"zizmor {code}")

    def test_tool_failure_always_fails(self):
        # gitleaks 1 is its tool-error code (leaks are 2 via --exit-code 2); semgrep 2+ is fatal.
        for gl, sg in (("1", "0"), ("126", "0"), ("", "0"), ("0", "2"), ("0", "7"), ("0", "")):
            p = self.run_step(gl, sg, "true", "2999-01-01")
            self.assertEqual(p.returncode, 1, f"gitleaks={gl!r} semgrep={sg!r}")

    def test_zizmor_tool_failure_always_fails(self):
        # 1 audit error, 2 usage, 3 no inputs, 10 (retired), 15+ and empty are not findings.
        for zz in ("1", "2", "3", "10", "15", "126", "127", ""):
            p = self.run_step("0", "0", "true", "2999-01-01", zz)
            self.assertEqual(p.returncode, 1, f"zizmor={zz!r}")

    def test_finding_in_one_tool_is_not_hidden_by_the_other_being_clean(self):
        self.assertEqual(self.run_step("2", "0").returncode, 1)
        self.assertEqual(self.run_step("0", "1").returncode, 1)
        self.assertEqual(self.run_step("0", "0", zizmor="12").returncode, 1)
        self.assertEqual(self.run_step("2", "1", "true", "2999-01-01", "13").returncode, 0)


if __name__ == "__main__":
    unittest.main()
