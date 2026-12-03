#!/usr/bin/env python3
# The "Resolve flake output" step of nix-scan.yml, and how baseline.yml drives it.
#
# The baseline's flake-output is "auto" (empty): scan .#packages.x86_64-linux.default if the
# flake has it, and skip with a notice if it has none. Only "the flake does not provide this
# attribute" may skip. An output a caller NAMED must exist, and any other evaluation error
# (syntax error, throw, failed import) still fails the lane. The step is run here under
# `bash -e` against real fixture flakes, so the distinction rests on Nix's own error text.
# The nix-needing tests skip where there is no `nix` (inside `nix flake check`'s builder).
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
NIX_SCAN = WORKFLOWS / "nix-scan.yml"
BASELINE = WORKFLOWS / "baseline.yml"
FIXTURES = ROOT / "test" / "fixtures" / "nix-scan-missing"
DEFAULT = ".#packages.x86_64-linux.default"
NIX = shutil.which("nix")


def extract_step(path, name):
    """Pull a named step's run: block out of a workflow without needing PyYAML."""
    lines = path.read_text().split("\n")
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(f"- name: {name}"))
    run_at = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    base = len(lines[run_at]) - len(lines[run_at].lstrip()) + 2
    body = []
    for l in lines[run_at + 1:]:
        if l.strip() and (len(l) - len(l.lstrip())) < base:
            break
        body.append(l[base:] if len(l) > base else "")
    return "\n".join(body) + "\n"


@unittest.skipUnless(NIX, "needs nix to evaluate the fixture flakes")
class ResolveStep(unittest.TestCase):
    SCRIPT = extract_step(NIX_SCAN, "Resolve flake output")

    def run_step(self, fixture, output=DEFAULT, skip_if_missing="false"):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            flake = td / "flake"
            # Not a git checkout, so `.` is a plain path flake, whatever repo holds the fixtures.
            shutil.copytree(FIXTURES / fixture, flake)
            gh_out = td / "github_output"
            gh_out.write_text("")
            temp = td / "runner"
            temp.mkdir()
            step = td / "step.sh"
            step.write_text(self.SCRIPT)
            env = dict(os.environ, FLAKE_OUTPUT=output, SKIP_IF_MISSING=skip_if_missing,
                       GITHUB_OUTPUT=str(gh_out), RUNNER_TEMP=str(temp))
            p = subprocess.run(["bash", "-e", str(step)], cwd=flake, capture_output=True,
                               text=True, env=env)
            p.outputs = gh_out.read_text()
            p.raw = {f.name: f.read_text().strip() for f in (temp / "nix-scan").glob("*")} \
                if (temp / "nix-scan").is_dir() else {}
            return p

    # (a) no default package, auto mode: skipped, with a notice, success
    def test_auto_mode_skips_a_flake_without_the_default(self):
        for fixture in ("nodefault",):
            p = self.run_step(fixture, skip_if_missing="true")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("skip=true", p.outputs)
            self.assertIn("::notice::", p.stdout)
            self.assertIn(DEFAULT, p.stdout)
            self.assertIn("flake-output", p.stdout)  # says how to set one
            self.assertEqual(p.raw.get("vulnxscan.rc"), "na")  # lane-metrics: n/a, not a scan

    # (b) the same flake, an output named on purpose: never skipped
    def test_explicit_missing_output_does_not_skip(self):
        p = self.run_step("nodefault", skip_if_missing="false")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("skip=false", p.outputs)
        self.assertNotIn("skip=true", p.outputs)

    # (c) evaluation errors are broken, not missing: never skipped, even in auto mode
    def test_broken_evaluation_never_skips(self):
        for fixture in ("syntax-error", "throws"):
            p = self.run_step(fixture, skip_if_missing="true")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("skip=false", p.outputs, fixture)
            self.assertNotIn("skip=true", p.outputs, fixture)
            self.assertNotIn("::notice::", p.stdout, fixture)

    # (d) the default is there: scanned as before, nothing built
    def test_present_default_is_not_skipped(self):
        p = self.run_step("hasdefault", skip_if_missing="true")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("skip=false", p.outputs)

    # The scan step's own evaluation, verbatim, is what makes (b) and (c) fail hard.
    def scan_eval(self, fixture, output=DEFAULT):
        with tempfile.TemporaryDirectory() as td:
            flake = pathlib.Path(td) / "flake"
            shutil.copytree(FIXTURES / fixture, flake)
            return subprocess.run(["nix", "eval", "--raw", f"{output}.drvPath"], cwd=flake,
                                  capture_output=True, text=True)

    def test_nix_error_text_tells_missing_from_broken(self):
        missing = self.scan_eval("nodefault")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("does not provide attribute", missing.stderr)
        for fixture in ("syntax-error", "throws"):
            broken = self.scan_eval(fixture)
            self.assertNotEqual(broken.returncode, 0, fixture)
            self.assertNotIn("does not provide attribute", broken.stderr, fixture)
        ok = self.scan_eval("hasdefault")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(ok.stdout.endswith(".drv"), ok.stdout)


class Wiring(unittest.TestCase):
    """Static: how the workflows hand the mode to the step."""

    def test_baseline_default_is_auto_and_only_auto_may_skip(self):
        text = BASELINE.read_text()
        block = text[text.index("      flake-output:"):text.index("      grace-expires:")]
        self.assertIn('default: ""', block)
        self.assertNotIn('default: ".#packages', block)
        call = text[text.index("  nix-scan:"):]
        self.assertIn("skip-if-missing: ${{ inputs.flake-output == '' }}", call)
        self.assertIn(f"inputs.flake-output || '{DEFAULT}'", call)

    def test_nix_scan_skip_input_defaults_to_false(self):
        text = NIX_SCAN.read_text()
        block = text[text.index("      skip-if-missing:"):text.index("      report-only:")]
        self.assertIn("type: boolean", block)
        self.assertIn("default: false", block)

    def test_skip_gates_the_scan_and_triage_steps(self):
        text = NIX_SCAN.read_text()
        for name in ("Evaluate and scan the build-time closure", "Triage results"):
            i = text.index(f"- name: {name}")
            head = text[i:text.index("run:", i)]
            self.assertIn("steps.resolve.outputs.skip != 'true'", head, name)


if __name__ == "__main__":
    unittest.main()
