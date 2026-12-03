#!/usr/bin/env python3
# Triage step of iac-scan.yml, extracted from the workflow and run under `bash -e` the way
# GitHub runs steps (see test_scan_posture.py for why -e matters). Also runs the "Resolve
# targets" step against synthesized repos (git needed, offline: init/add only).
#
# Properties pinned: report-only downgrades FINDINGS (Trivy misconfigurations, TFLint
# issues) and nothing else; a tool exit that is neither clean nor findings, a missing or
# unparseable report, a scan that did not finish, an empty target list, and an expired or
# malformed grace date all fail hard.
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The steps under test call python3; make sure the interpreter running this test is on PATH.
PATH = os.pathsep.join([os.path.dirname(sys.executable), os.environ.get("PATH", "/usr/bin:/bin")])
WORKFLOW = ROOT / ".github" / "workflows" / "iac-scan.yml"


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


TRIVY_CLEAN = json.dumps({"SchemaVersion": 2, "Results": [{"Target": "main.tf", "Class": "config"}]})
TRIVY_NO_RESULTS = json.dumps({"SchemaVersion": 2})
TRIVY_ONE = json.dumps({"SchemaVersion": 2, "Results": [{"Misconfigurations": [
    {"ID": "AWS-0107", "Status": "FAIL"}, {"ID": "AWS-0001", "Status": "PASS"}]}]})
TRIVY_ONLY_PASS = json.dumps({"SchemaVersion": 2, "Results": [{"Misconfigurations": [
    {"ID": "AWS-0001", "Status": "PASS"}]}]})
TFLINT_CLEAN = json.dumps({"issues": [], "errors": []})
TFLINT_ONE = json.dumps({"issues": [{"rule": {"name": "terraform_unused_declarations"}}], "errors": []})
TFLINT_ERRORS = json.dumps({"issues": [], "errors": [{"message": "boom"}]})


class IacScanPosture(unittest.TestCase):
    SCRIPT = extract_step("Triage results")

    def run_step(self, targets="infra\n", trivy=(("0", TRIVY_CLEAN),), tflint=(("0", TFLINT_CLEAN),),
                 report_only="false", grace="", rows=True, skip=()):
        """trivy/tflint: one (rc, report-or-None) per target, in target order."""
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            if targets is not None:
                (td / "targets.txt").write_text(targets)
            if rows:
                lines = []
                for tool, results in (("trivy", trivy), ("tflint", tflint)):
                    for n, (rc, report) in enumerate(results, 1):
                        if (tool, n) in skip:
                            continue
                        lines.append(f"{tool}\t{n}\tdir{n}\t{rc}")
                        if report is not None:
                            (td / f"{tool}-{n}.json").write_text(report)
                (td / "rc.tsv").write_text("\n".join(lines) + "\n")
            step = td / "step.sh"
            step.write_text(self.SCRIPT)
            return subprocess.run(
                ["bash", "-e", str(step)], capture_output=True, text=True,
                env={"PATH": PATH, "OUT": str(td),
                     "REPORT_ONLY": report_only, "GRACE_EXPIRES": grace},
            )

    def test_clean_passes(self):
        self.assertEqual(self.run_step().returncode, 0)

    def test_trivy_without_results_key_is_clean(self):
        self.assertEqual(self.run_step(trivy=(("0", TRIVY_NO_RESULTS),)).returncode, 0)

    def test_passing_checks_do_not_count(self):
        self.assertEqual(self.run_step(trivy=(("0", TRIVY_ONLY_PASS),)).returncode, 0)

    def test_trivy_finding_hard_fails_by_default(self):
        self.assertEqual(self.run_step(trivy=(("0", TRIVY_ONE),)).returncode, 1)

    def test_tflint_finding_hard_fails_by_default(self):
        self.assertEqual(self.run_step(tflint=(("2", TFLINT_ONE),)).returncode, 1)

    def test_tflint_exit_2_without_listed_issue_is_still_a_finding(self):
        self.assertEqual(self.run_step(tflint=(("2", TFLINT_CLEAN),)).returncode, 1)

    def test_finding_in_second_target_is_not_hidden(self):
        p = self.run_step(targets="a\nb\n", trivy=(("0", TRIVY_CLEAN), ("0", TRIVY_ONE)),
                          tflint=(("0", TFLINT_CLEAN), ("0", TFLINT_CLEAN)))
        self.assertEqual(p.returncode, 1)

    def test_report_only_without_expiry_passes_and_warns(self):
        p = self.run_step(trivy=(("0", TRIVY_ONE),), report_only="true")
        self.assertEqual(p.returncode, 0)
        self.assertIn("NO EXPIRY", p.stdout)

    def test_report_only_with_future_expiry_passes(self):
        p = self.run_step(trivy=(("0", TRIVY_ONE),), tflint=(("2", TFLINT_ONE),),
                          report_only="true", grace="2999-01-01")
        self.assertEqual(p.returncode, 0)

    def test_expired_grace_fails(self):
        p = self.run_step(trivy=(("0", TRIVY_ONE),), report_only="true", grace="2000-01-01")
        self.assertEqual(p.returncode, 1)

    def test_malformed_grace_fails_closed(self):
        p = self.run_step(trivy=(("0", TRIVY_ONE),), report_only="true", grace="soon")
        self.assertEqual(p.returncode, 1)

    def test_clean_scan_ignores_grace_state(self):
        self.assertEqual(self.run_step(report_only="true", grace="soon").returncode, 0)

    GRACE = dict(report_only="true", grace="2999-01-01")

    def test_trivy_tool_failure_fails_even_under_grace(self):
        for rc in ("1", "2", "127", ""):
            p = self.run_step(trivy=((rc, TRIVY_CLEAN),), **self.GRACE)
            self.assertEqual(p.returncode, 1, f"rc={rc!r}")

    def test_tflint_error_exit_fails_even_under_grace(self):
        for rc in ("1", "3", "127", ""):
            p = self.run_step(tflint=((rc, TFLINT_CLEAN),), **self.GRACE)
            self.assertEqual(p.returncode, 1, f"rc={rc!r}")

    def test_tool_failure_is_not_masked_by_a_finding_under_grace(self):
        p = self.run_step(trivy=(("1", None),), tflint=(("2", TFLINT_ONE),), **self.GRACE)
        self.assertEqual(p.returncode, 1)

    def test_tflint_reported_errors_fail_even_under_grace(self):
        self.assertEqual(self.run_step(tflint=(("2", TFLINT_ERRORS),), **self.GRACE).returncode, 1)

    def test_missing_report_fails_even_under_grace(self):
        self.assertEqual(self.run_step(trivy=(("0", None),), **self.GRACE).returncode, 1)
        self.assertEqual(self.run_step(tflint=(("0", None),), **self.GRACE).returncode, 1)

    def test_unparseable_or_foreign_report_fails_even_under_grace(self):
        for bad in ("{not json", "[]", json.dumps({"hello": 1})):
            self.assertEqual(self.run_step(trivy=(("0", bad),), **self.GRACE).returncode, 1, bad)
            self.assertEqual(self.run_step(tflint=(("0", bad),), **self.GRACE).returncode, 1, bad)

    def test_unfinished_scan_fails_even_under_grace(self):
        self.assertEqual(self.run_step(skip={("tflint", 1)}, **self.GRACE).returncode, 1)
        self.assertEqual(self.run_step(targets="a\nb\n", **self.GRACE).returncode, 1)
        self.assertEqual(self.run_step(rows=False, **self.GRACE).returncode, 1)

    def test_empty_or_missing_target_list_fails_even_under_grace(self):
        self.assertEqual(self.run_step(targets="", **self.GRACE).returncode, 1)
        self.assertEqual(self.run_step(targets=None, **self.GRACE).returncode, 1)


class IacScanTargets(unittest.TestCase):
    SCRIPT = extract_step("Resolve targets")

    def resolve(self, files, paths=""):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo, tmp = td / "repo", td / "tmp"
            repo.mkdir()
            tmp.mkdir()
            for f in files:
                (repo / f).parent.mkdir(parents=True, exist_ok=True)
                (repo / f).write_text("# x\n")
            git = {"PATH": PATH, "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_SYSTEM": os.devnull}
            subprocess.run(["git", "init", "-q"], cwd=repo, env=git, check=True)
            subprocess.run(["git", "add", "-A"], cwd=repo, env=git, check=True)
            step = td / "step.sh"
            step.write_text(self.SCRIPT)
            p = subprocess.run(["bash", "-e", str(step)], cwd=repo, capture_output=True, text=True,
                               env={**git, "RUNNER_TEMP": str(tmp), "PATHS": paths})
            listed = (tmp / "iac-scan" / "targets.txt")
            return p, (listed.read_text().split() if listed.exists() else None)

    def test_discovers_directories_with_tf_files(self):
        p, t = self.resolve(["a/main.tf", "a/b/x.tf", "c/readme.md", "root.tf", "d/x.tf.json"])
        self.assertEqual((p.returncode, t), (0, [".", "a", "a/b"]))

    def test_discovery_with_no_tf_files_fails(self):
        p, _ = self.resolve(["readme.md"])
        self.assertEqual(p.returncode, 1)

    def test_explicit_paths_are_normalized(self):
        p, t = self.resolve(["a/x.tf", "b/c/x.tf"], paths="./a/ \n b/c")
        self.assertEqual((p.returncode, t), (0, ["a", "b/c"]))

    def test_explicit_path_without_tf_fails(self):
        p, _ = self.resolve(["a/x.tf", "c/readme.md"], paths="a c")
        self.assertEqual(p.returncode, 1)

    def test_glob_words_in_paths_are_not_expanded(self):
        p, _ = self.resolve(["a/x.tf", "b/x.tf"], paths="*")
        self.assertEqual(p.returncode, 1)

    def test_path_escaping_the_repo_fails(self):
        for bad in ("..", "../x", "a/../..", "/etc"):
            p, _ = self.resolve(["a/x.tf"], paths=bad)
            self.assertEqual(p.returncode, 1, bad)


if __name__ == "__main__":
    unittest.main()
