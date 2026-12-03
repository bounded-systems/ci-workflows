#!/usr/bin/env python3
# Exit-code triage for sbom-scan.yml and code-scan.yml (gitleaks, semgrep, zizmor, actionlint), extracted from the workflows and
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


def run_script(script, env, path_prefix=None, cwd=None):
    with tempfile.TemporaryDirectory() as td:
        step = pathlib.Path(td) / "step.sh"
        step.write_text(script)
        path = os.environ.get("PATH", "/usr/bin:/bin")
        if path_prefix:
            path = f"{path_prefix}:{path}"
        return subprocess.run(["bash", "-e", str(step)], capture_output=True, text=True,
                              env={"PATH": path, **env}, cwd=cwd)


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

    def run_step(self, gitleaks, semgrep, report_only="false", grace="", zizmor="0", actionlint="0"):
        return run_script(self.SCRIPT, {"GITLEAKS_RC": gitleaks, "SEMGREP_RC": semgrep,
                                        "ZIZMOR_RC": zizmor, "ACTIONLINT_RC": actionlint,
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

    def test_actionlint_finding_is_downgradable_by_grace(self):
        # actionlint reports findings as exit 1 only.
        self.assert_grace(lambda ro, g, f: self.run_step("0", "0", ro, g, "0", "1" if f else "0"),
                          "actionlint")

    def test_actionlint_tool_failure_always_fails(self):
        # 2 bad arguments, 3 fatal (e.g. no workflows), 126/127 not runnable, empty = step did not run.
        for al in ("2", "3", "4", "126", "127", ""):
            p = self.run_step("0", "0", "true", "2999-01-01", "0", al)
            self.assertEqual(p.returncode, 1, f"actionlint={al!r}")

    def test_not_applicable_passes_but_never_hides_a_finding(self):
        # "na" (no inputs, decided by the capture step) is not a failure in any mode.
        self.assertEqual(self.run_step("0", "0", zizmor="na", actionlint="na").returncode, 0)
        self.assertIn("not applicable", self.run_step("0", "0", zizmor="na", actionlint="na").stdout)
        self.assertEqual(self.run_step("2", "0", zizmor="na", actionlint="na").returncode, 1)

    def test_finding_in_one_tool_is_not_hidden_by_the_other_being_clean(self):
        self.assertEqual(self.run_step("2", "0").returncode, 1)
        self.assertEqual(self.run_step("0", "1").returncode, 1)
        self.assertEqual(self.run_step("0", "0", zizmor="12").returncode, 1)
        self.assertEqual(self.run_step("0", "0", actionlint="1").returncode, 1)
        self.assertEqual(self.run_step("2", "1", "true", "2999-01-01", "13").returncode, 0)


class ActionlintStep(unittest.TestCase):
    """The actionlint capture and install steps in code-scan.yml."""
    CAPTURE = extract_step("code-scan.yml", "Lint GitHub Actions workflows")
    INSTALL = extract_step("code-scan.yml", "Install actionlint")

    def capture(self, exit_code, files=(".github/workflows/ci.yml",)):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as repo:
            td = pathlib.Path(td)
            for f in files:
                (pathlib.Path(repo) / f).parent.mkdir(parents=True, exist_ok=True)
                (pathlib.Path(repo) / f).write_text("on: push\n")
            args = td / "args"
            stub = td / "actionlint"
            stub.write_text(f'#!/bin/sh\necho "$@" > {args}\nexit {exit_code}\n')
            stub.chmod(0o755)
            out = td / "out"
            p = run_script(self.CAPTURE, {"GITHUB_OUTPUT": str(out)}, str(td), cwd=repo)
            return p, out.read_text(), args.read_text()

    def test_capture_records_the_code_and_never_fails_the_step(self):
        # Under bash -e, a non-zero actionlint must not abort the step: triage decides.
        for rc in (0, 1, 2, 3):
            p, out, _ = self.capture(rc)
            self.assertEqual(p.returncode, 0, f"rc={rc}")
            self.assertEqual(out.strip(), f"rc={rc}")

    def test_no_workflow_files_is_not_applicable_but_a_fatal_with_workflows_is_not(self):
        self.assertEqual(self.capture(3, files=())[1].strip(), "rc=na")
        self.assertEqual(self.capture(3, files=("README.md",))[1].strip(), "rc=na")
        self.assertEqual(self.capture(3)[1].strip(), "rc=3")

    def test_capture_disables_runner_dependent_linters(self):
        _, _, args = self.capture(0)
        self.assertIn("-shellcheck=", args.split())
        self.assertIn("-pyflakes=", args.split())

    def test_install_is_version_and_sha256_pinned(self):
        text = (WORKFLOWS / "code-scan.yml").read_text()  # the pins live in the step's env:
        self.assertRegex(text, r"ACTIONLINT_VERSION: v\d+\.\d+\.\d+")
        self.assertRegex(text, r"ACTIONLINT_SHA256: [0-9a-f]{64}\b")
        self.assertIn("sha256sum -c -", self.INSTALL)
        self.assertLess(self.INSTALL.index("sha256sum -c -"), self.INSTALL.index("tar -xzf"))


class ZizmorStep(unittest.TestCase):
    """zizmor's capture: exit 3 (no inputs) is N/A only when the repo has nothing it reads."""
    CAPTURE = extract_step("code-scan.yml", "Audit GitHub Actions workflows (zizmor)")

    def capture(self, exit_code, files):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as repo:
            for f in files:
                (pathlib.Path(repo) / f).parent.mkdir(parents=True, exist_ok=True)
                (pathlib.Path(repo) / f).write_text("x: 1\n")
            stub = pathlib.Path(td) / "zizmor"
            stub.write_text(f"#!/bin/sh\nexit {exit_code}\n")
            stub.chmod(0o755)
            out = pathlib.Path(td) / "out"
            p = run_script(self.CAPTURE, {"GITHUB_OUTPUT": str(out)}, td, cwd=repo)
            self.assertEqual(p.returncode, 0)
            return out.read_text().strip()

    def test_no_inputs_is_not_applicable(self):
        self.assertEqual(self.capture(3, ()), "rc=na")
        self.assertEqual(self.capture(3, ("src/main.rs",)), "rc=na")

    def test_exit_3_with_inputs_stays_a_failure(self):
        for f in (".github/workflows/ci.yml", "sub/action.yml", ".github/dependabot.yml"):
            self.assertEqual(self.capture(3, (f,)), "rc=3", f)

    def test_other_codes_pass_through(self):
        self.assertEqual(self.capture(12, ()), "rc=12")


if __name__ == "__main__":
    unittest.main()
