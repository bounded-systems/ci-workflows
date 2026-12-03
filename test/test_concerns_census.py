#!/usr/bin/env python3
# Unit tests for the --concerns census in tools/caller-pins.py: classification over
# synthetic workflow texts. No network, no git. The properties worth pinning: a
# repo with NO workflows is all-MISSING (the repo the pin census cannot see), a
# conflicting tool alone does not satisfy a concern, CodeQL is a known duplicate
# rather than an error, and comments never count as use.
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("caller_pins", ROOT / "tools" / "caller-pins.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

CONCERNS = cp.parse_concerns((ROOT / "concerns.yml").read_text())
LANE = "bounded-systems/ci-workflows/.github/workflows/"


def wf(**files):
    return {f".github/workflows/{k}.yml": v for k, v in files.items()}


def kinds(findings, kind):
    return [f for f in findings if f["kind"] == kind]


def missing(findings):
    return {f["concern"] for f in kinds(findings, "MISSING")}


FULL = wf(
    deps=f"jobs:\n  a:\n    uses: {LANE}sbom-scan.yml@" + "a" * 40 + "\n",
    nix=f"jobs:\n  a:\n    uses: {LANE}nix-scan.yml@" + "a" * 40 + "\n",
    code=f"jobs:\n  a:\n    uses: {LANE}code-scan.yml@" + "a" * 40 + "\n",
    iac=f"jobs:\n  a:\n    uses: {LANE}iac-scan.yml@" + "a" * 40 + "\n",
    lint="jobs:\n  a:\n    steps:\n      - run: actionlint\n",
)


class TestConcernsFile(unittest.TestCase):
    def test_real_file_parses_and_every_tool_has_a_detector_entry(self):
        self.assertGreater(len(CONCERNS), 8)

    def test_every_concern_has_at_most_one_owner_and_pr_ones_have_one(self):
        for c in CONCERNS:
            # An active pr concern is judged, so it needs its one owner. A planned pr
            # concern may name its owner already (licenses) or only a plan.
            if c["stage"] == "pr" and c["status"] == "active":
                self.assertTrue(c.get("owner"), c["concern"])
            elif c["stage"] != "pr":
                self.assertFalse(c.get("owner"), c["concern"])

    def test_every_concern_names_a_known_domain(self):
        for c in CONCERNS:
            self.assertIn(c.get("domain"), cp.DOMAINS, c["concern"])

    def test_every_domain_is_used(self):
        self.assertEqual({c["domain"] for c in CONCERNS}, set(cp.DOMAINS))

    def test_unknown_tool_id_is_refused(self):
        with self.assertRaises(ValueError):
            cp.parse_concerns("concerns:\n  - concern: x\n    owner: nope\n    stage: pr\n")

    def test_bad_stage_is_refused(self):
        with self.assertRaises(ValueError):
            cp.parse_concerns("concerns:\n  - concern: x\n    stage: later\n")
        # The pre-2026-12-02 catch-all is gone: a post-merge concern now names its stage.
        with self.assertRaises(ValueError):
            cp.parse_concerns("concerns:\n  - concern: x\n    stage: post-merge\n")

    def test_every_stage_has_a_concern(self):
        self.assertEqual({c["stage"] for c in CONCERNS}, set(cp.STAGES))

    def test_unjudged_concerns_say_what_is_planned(self):
        for c in CONCERNS:
            if c["status"] == "planned" and not c.get("owner"):
                self.assertTrue(c.get("plan"), c["concern"])


class TestPipelineSpec(unittest.TestCase):
    """PIPELINE.md is the prose and concerns.yml the data: they must name the same
    concerns and stages, so neither can drift into describing a different pipeline."""

    SPEC = (pathlib.Path(__file__).resolve().parent.parent / "PIPELINE.md").read_text()

    def test_every_concern_is_in_the_spec(self):
        for c in CONCERNS:
            self.assertIn(f"`{c['concern']}`", self.SPEC, c["concern"])

    def test_every_stage_is_a_section_in_order(self):
        heads = re.findall(r"^### \d+\. (\S+):", self.SPEC, re.M)
        self.assertEqual(tuple(heads), cp.STAGES)

    def test_spec_names_no_undeclared_concern(self):
        declared = {c["concern"] for c in CONCERNS}
        listed = set()
        for line in re.findall(r"^Concerns: (.*)$", self.SPEC, re.M):
            listed |= set(re.findall(r"`([a-z0-9-]+)`", line))
        for row in re.findall(r"^\| `[^|]+` \|[^|]+\| (.*) \|$", self.SPEC, re.M):
            listed |= set(re.findall(r"`([a-z0-9-]+)`", row))
        self.assertEqual(listed - declared, set())
        self.assertEqual(declared - listed, set(), "concerns missing from a Concerns:/lane row")


class TestClassify(unittest.TestCase):
    def test_fully_covered_repo_is_clean(self):
        self.assertEqual(cp.classify_concerns(FULL, CONCERNS), [])

    def test_repo_with_no_workflows_is_missing_every_judged_concern(self):
        got = missing(cp.classify_concerns({}, CONCERNS))
        self.assertEqual(got, {"dependency-vulnerabilities", "nix-inputs", "committed-secrets",
                               "code-bug-patterns", "workflow-security", "workflow-syntax",
                               "iac-misconfiguration"})

    def test_planned_and_post_merge_concerns_are_never_judged(self):
        got = missing(cp.classify_concerns({}, CONCERNS))
        self.assertNotIn("licenses", got)
        self.assertNotIn("tofu-plan", got)
        self.assertNotIn("dast", got)

    def test_conflicting_tool_alone_is_missing_and_names_what_covers_it(self):
        w = wf(deps=f"jobs:\n  a:\n    uses: {LANE}osv-scan.yml@" + "b" * 40 + "\n")
        m = [f for f in kinds(cp.classify_concerns(w, CONCERNS), "MISSING")
             if f["concern"] == "dependency-vulnerabilities"]
        self.assertEqual(m[0]["covered_by"], ["osv-scan.yml"])

    def test_owner_plus_conflict_is_duplicate(self):
        w = dict(FULL, **wf(old=f"uses: {LANE}osv-scan.yml@" + "b" * 40 + "\n"))
        d = kinds(cp.classify_concerns(w, CONCERNS), "DUPLICATE")
        self.assertEqual(d[0]["concern"], "dependency-vulnerabilities")
        self.assertEqual(set(d[0]["tools"]), {"sbom-scan.yml", "osv-scan.yml"})
        self.assertFalse(d[0]["known"])

    def test_two_conflicting_tools_without_owner_is_missing_and_duplicate(self):
        w = wf(a="uses: actions/dependency-review-action@v4\n",
               b="run: osv-scanner scan .\n")
        f = cp.classify_concerns(w, CONCERNS)
        self.assertIn("dependency-vulnerabilities", missing(f))
        self.assertEqual(len(kinds(f, "DUPLICATE")), 1)

    def test_codeql_is_a_known_duplicate_not_an_error(self):
        w = dict(FULL, **wf(codeql="uses: github/codeql-action/analyze@abc\n"))
        d = kinds(cp.classify_concerns(w, CONCERNS), "DUPLICATE")
        self.assertEqual(d[0]["concern"], "code-bug-patterns")
        self.assertTrue(d[0]["known"])

    def test_trufflehog_beside_code_scan_is_an_unknown_duplicate(self):
        w = dict(FULL, **wf(t="uses: trufflesecurity/trufflehog@main\n"))
        d = [f for f in kinds(cp.classify_concerns(w, CONCERNS), "DUPLICATE")
             if f["concern"] == "committed-secrets"]
        self.assertFalse(d[0]["known"])

    def test_comments_do_not_count_as_use(self):
        w = dict(FULL, **wf(note="# we retired trufflehog and github/codeql-action\nname: x\n"))
        self.assertEqual(kinds(cp.classify_concerns(w, CONCERNS), "DUPLICATE"), [])

    def test_inline_gitleaks_satisfies_secrets(self):
        w = wf(a="steps:\n  - run: gitleaks git .\n")
        self.assertNotIn("committed-secrets", missing(cp.classify_concerns(w, CONCERNS)))

    def test_code_scan_lane_covers_secrets_bugs_and_workflow_security(self):
        got = missing(cp.classify_concerns(wf(c=f"uses: {LANE}code-scan.yml@x\n"), CONCERNS))
        self.assertFalse(got & {"committed-secrets", "code-bug-patterns", "workflow-security"})

    def test_code_scan_lane_covers_workflow_syntax(self):
        got = missing(cp.classify_concerns(wf(c=f"uses: {LANE}code-scan.yml@x\n"), CONCERNS))
        self.assertNotIn("workflow-syntax", got)
        self.assertIn("workflow-syntax", missing(cp.classify_concerns(wf(a="name: x\n"), CONCERNS)))


class TestBuildInPr(unittest.TestCase):
    def test_nix_build_on_pull_request_is_flagged(self):
        w = wf(ci="on:\n  pull_request:\njobs:\n  b:\n    steps:\n      - run: nix build .#x\n")
        self.assertEqual(cp.builds_in_pr(w)[0][1], "nix build")

    def test_inline_trigger_list_is_a_pr_trigger(self):
        w = wf(ci="on: [push, pull_request]\njobs:\n  b:\n    steps:\n      - run: docker build .\n")
        self.assertEqual(len(cp.builds_in_pr(w)), 1)

    def test_build_on_push_only_is_not_flagged(self):
        w = wf(ci="on:\n  push:\njobs:\n  b:\n    steps:\n      - run: cargo build\n")
        self.assertEqual(cp.builds_in_pr(w), [])

    def test_pr_workflow_without_a_build_is_not_flagged(self):
        w = wf(ci="on:\n  pull_request:\njobs:\n  b:\n    steps:\n      - run: nix flake check\n")
        self.assertEqual(cp.builds_in_pr(w), [])

    def test_commented_build_is_not_flagged(self):
        w = wf(ci="on:\n  pull_request:\njobs:\n  b:\n    steps:\n      # run: cargo build\n      - run: ls\n")
        self.assertEqual(cp.builds_in_pr(w), [])

    def test_finding_is_labelled_heuristic(self):
        w = wf(ci="on:\n  pull_request:\njobs:\n  b:\n    steps:\n      - run: cargo build\n")
        b = kinds(cp.classify_concerns(w, CONCERNS), "BUILD-IN-PR")
        self.assertTrue(b[0]["heuristic"])
        self.assertIn("[heuristic]", "\n".join(cp.format_findings("r", b)))


class TestPersonalBaseline(unittest.TestCase):
    """baseline.yml is the composition for repos outside the org ruleset. A caller of it
    must count as covering every concern its lanes own, and the file itself must keep
    its promises: lanes by local path, report-only, a timeout on every job it runs."""

    TEXT = (ROOT / ".github" / "workflows" / "baseline.yml").read_text()
    CALLER = f"on: pull_request\njobs:\n  b:\n    uses: {LANE}baseline.yml@" + "a" * 40 + "\n"

    def test_a_baseline_caller_covers_every_lane_concern(self):
        got = missing(cp.classify_concerns(wf(baseline=self.CALLER), CONCERNS))
        self.assertEqual(got, set())

    def test_lanes_are_called_by_local_path_and_report_only(self):
        body = cp.strip_comments(self.TEXT)
        for lane in ("sbom-scan", "code-scan", "iac-scan", "nix-scan"):
            self.assertIn(f"uses: ./.github/workflows/{lane}.yml\n", body, lane)
        self.assertNotIn("bounded-systems/ci-workflows", body)
        self.assertEqual(body.count("report-only: true"), 4)

    def test_every_job_that_runs_steps_has_a_timeout(self):
        # A `uses:` job cannot carry timeout-minutes; the lane's own job does.
        self.assertIn("timeout-minutes", self.TEXT)
        for lane in ("sbom-scan", "code-scan", "iac-scan", "nix-scan"):
            lane_text = (ROOT / ".github" / "workflows" / f"{lane}.yml").read_text()
            self.assertRegex(lane_text, r"(?m)^    timeout-minutes: \d+$", lane)


class TestFormatAndExemption(unittest.TestCase):
    def test_exempt_list_names_the_three_org_repos(self):
        self.assertEqual(cp.EXEMPT_REPOS, {"ci-workflows", ".github", ".github-private"})

    def test_extra_repo_ref_keeps_its_own_owner(self):
        self.assertEqual(cp._repo_ref("bdelanghe/chitin", "bounded-systems"), ("bdelanghe", "chitin"))
        self.assertEqual(cp._repo_ref("brand", "bounded-systems"), ("bounded-systems", "brand"))

    def test_report_lines(self):
        out = "\n".join(cp.format_findings("o/r", cp.classify_concerns({}, CONCERNS)))
        self.assertIn("MISSING dependency-vulnerabilities (owner sbom-scan.yml)", out)


# The shape of bounded-systems/.github required-baseline.yml, trimmed.
BASELINE = f"""\
# comment mentioning gitleaks and iac-scan must not count
name: required-baseline
on:
  pull_request:
jobs:
  discover:
    runs-on: ubuntu-latest
    steps:
      - run: git ls-files -- '*.tf'
  sbom-scan:
    needs: discover
    if: github.event.repository.private != true
    uses: {LANE}sbom-scan.yml@{'a' * 40} # main
  code-scan:
    needs: discover
    uses: {LANE}code-scan.yml@{'a' * 40} # main
  iac-scan:
    needs: discover
    if: needs.discover.outputs.has-tf == 'true'
    uses: {LANE}iac-scan.yml@{'a' * 40} # main
"""

DETAIL = {
    "id": 1, "name": "required-baseline", "target": "branch", "enforcement": "active",
    "conditions": {"ref_name": {"exclude": [], "include": ["~DEFAULT_BRANCH"]},
                   "repository_name": {"exclude": [], "include": ["~ALL"]}},
    "rules": [{"type": "workflows", "parameters": {"workflows": [
        {"repository_id": 7, "path": ".github/workflows/required-baseline.yml", "ref": "refs/heads/main"}]}},
        {"type": "required_status_checks", "parameters": {}}],
}
RS = cp.ruleset_model(DETAIL, lambda w: BASELINE)
ORG = "bounded-systems"
TF = ["main.tf", ".github/workflows/a.yml"]


def covered(name="r", private=False, paths=TF, owner=ORG, rulesets=None):
    return cp.ruleset_covered([RS] if rulesets is None else rulesets, ORG, owner, name, private, paths)


def rows_by_concern(rows):
    return {r["concern"]: r for r in rows}


class TestRulesetCoverage(unittest.TestCase):
    def test_baseline_jobs_are_parsed_with_their_conditions(self):
        t = RS["tools"]
        self.assertEqual(t["sbom-scan.yml"], {"public_only": True, "needs_tf": False})
        self.assertEqual(t["iac-scan.yml"], {"public_only": False, "needs_tf": True})
        self.assertEqual(t["gitleaks"], {"public_only": False, "needs_tf": False})
        self.assertEqual({"semgrep", "zizmor", "actionlint"} - set(t), set())

    def test_public_repo_with_tf_gets_every_lane(self):
        c = covered()
        self.assertTrue({"sbom-scan.yml", "iac-scan.yml", "gitleaks", "semgrep", "zizmor"} <= set(c))
        self.assertEqual(set(c.values()), {"required-baseline"})

    def test_private_repo_skips_sbom_scan_only(self):
        c = covered(private=True)
        self.assertNotIn("sbom-scan.yml", c)
        self.assertIn("gitleaks", c)

    def test_iac_scan_needs_tf_files(self):
        self.assertNotIn("iac-scan.yml", covered(paths=["README.md"]))
        self.assertNotIn("iac-scan.yml", covered(paths=[]))
        self.assertIn("iac-scan.yml", covered(paths=None))

    def test_repos_outside_the_org_get_nothing(self):
        self.assertEqual(covered(owner="bdelanghe"), {})

    def test_name_exclusions_and_unsupported_conditions(self):
        d = dict(DETAIL, conditions={"ref_name": DETAIL["conditions"]["ref_name"],
                                     "repository_name": {"include": ["~ALL"], "exclude": ["skip-*"]}})
        rs = cp.ruleset_model(d, lambda w: BASELINE)
        self.assertEqual(covered(name="skip-me", rulesets=[rs]), {})
        self.assertNotEqual(covered(name="keep", rulesets=[rs]), {})
        d = dict(DETAIL, conditions=dict(DETAIL["conditions"], repository_property={"include": []}))
        rs = cp.ruleset_model(d, lambda w: BASELINE)
        self.assertEqual(rs["unsupported"], ["repository_property"])
        self.assertEqual(covered(rulesets=[rs]), {})

    def test_disabled_or_non_workflow_rulesets_supply_nothing(self):
        self.assertIsNone(cp.ruleset_model(dict(DETAIL, enforcement="disabled"), lambda w: BASELINE))
        self.assertIsNone(cp.ruleset_model(dict(DETAIL, rules=[DETAIL["rules"][1]]), lambda w: BASELINE))

    def test_ruleset_tools_count_as_present_and_say_where_from(self):
        rows = rows_by_concern(cp.evaluate_concerns(wf(a="name: x\n"), CONCERNS, TF + ["flake.nix", "go.mod"],
                                                    covered()))
        self.assertEqual((rows["committed-secrets"]["state"], rows["committed-secrets"]["via"]),
                         ("present", "org-ruleset"))
        self.assertEqual(rows["committed-secrets"]["ruleset"], "required-baseline")
        self.assertEqual(rows["dependency-vulnerabilities"]["via"], "org-ruleset")
        self.assertEqual(rows["iac-misconfiguration"]["state"], "present")
        self.assertEqual(rows["nix-inputs"]["state"], "missing")  # nix-scan is not in the baseline

    def test_repo_owned_beats_ruleset_and_is_not_a_duplicate(self):
        w = wf(c=f"uses: {LANE}code-scan.yml@x\n")
        rows = rows_by_concern(cp.evaluate_concerns(w, CONCERNS, TF, covered()))
        self.assertEqual(rows["committed-secrets"]["via"], "repo")
        self.assertFalse(rows["committed-secrets"]["duplicate"])

    def test_a_conflicting_repo_tool_beside_the_ruleset_owner_is_a_duplicate(self):
        w = wf(t="uses: trufflesecurity/trufflehog@main\n")
        rows = rows_by_concern(cp.evaluate_concerns(w, CONCERNS, TF, covered()))
        r = rows["committed-secrets"]
        self.assertEqual((r["state"], r["via"]), ("duplicate", "org-ruleset"))
        self.assertEqual(set(r["tools"]), {"gitleaks", "trufflehog"})

    def test_private_repo_with_manifest_is_missing_dependency_scan(self):
        rows = rows_by_concern(cp.evaluate_concerns({}, CONCERNS, ["go.mod"], covered(private=True, paths=["go.mod"])))
        self.assertEqual(rows["dependency-vulnerabilities"]["state"], "missing")
        self.assertEqual(rows["committed-secrets"]["state"], "present")


class TestApplicability(unittest.TestCase):
    def states(self, paths, **kw):
        return {c: r["state"] for c, r in rows_by_concern(cp.evaluate_concerns({}, CONCERNS, paths, **kw)).items()}

    def test_bare_repo_is_not_applicable_where_inputs_are_absent(self):
        s = self.states(["README.md"])
        for c in ("iac-misconfiguration", "nix-inputs", "dependency-vulnerabilities",
                  "workflow-security", "workflow-syntax"):
            self.assertEqual(s[c], "n/a", c)
        self.assertEqual(s["committed-secrets"], "missing")
        self.assertEqual(s["code-bug-patterns"], "missing")

    def test_each_input_makes_its_concern_apply(self):
        self.assertEqual(self.states(["infra/main.tf"])["iac-misconfiguration"], "missing")
        self.assertEqual(self.states(["flake.nix"])["nix-inputs"], "missing")
        for f in ("package-lock.json", "svc/Cargo.lock", "requirements-dev.txt", "go.mod"):
            self.assertEqual(self.states([f])["dependency-vulnerabilities"], "missing", f)
        s = self.states([".github/workflows/ci.yml"])
        self.assertEqual((s["workflow-security"], s["workflow-syntax"]), ("missing", "missing"))

    def test_workflow_lookalikes_do_not_count(self):
        self.assertEqual(self.states([".github/workflows/README.md", "docs/.github/x.yml"])["workflow-syntax"], "n/a")

    def test_unknown_tree_applies_everything(self):
        self.assertNotIn("n/a", self.states(None).values())

    def test_not_applicable_is_not_a_finding(self):
        f = cp.classify_concerns({}, CONCERNS, ["README.md"])
        self.assertEqual(missing(f), {"committed-secrets", "code-bug-patterns"})


class TestJsonl(unittest.TestCase):
    def build(self, workflows, paths, cov):
        rows = cp.evaluate_concerns(workflows, CONCERNS, paths, cov)
        return cp.jsonl_rows("o/r", rows, cp.findings_from_rows(rows, workflows), "2026-12-03T00:00:00Z")

    def test_one_row_per_judged_concern_with_the_documented_fields(self):
        out = self.build({}, ["README.md"], {})
        judged = [c["concern"] for c in CONCERNS if c["stage"] == "pr" and c["status"] != "planned" and c.get("owner")]
        self.assertEqual([r["concern"] for r in out], judged)
        for r in out:
            self.assertEqual(set(r) & {"repo", "concern", "stage", "state", "via", "tools", "checked_at"},
                             {"repo", "concern", "stage", "state", "via", "tools", "checked_at"})
            self.assertIn(r["state"], {"present", "missing", "duplicate", "n/a"})
            self.assertEqual(r["stage"], "pr")
            self.assertEqual(r["checked_at"], "2026-12-03T00:00:00Z")

    def test_via_and_tools_for_repo_and_ruleset(self):
        w = wf(n=f"uses: {LANE}nix-scan.yml@x\n")
        out = {r["concern"]: r for r in self.build(w, ["flake.nix", "a.yml"], {"gitleaks": "required-baseline"})}
        self.assertEqual((out["nix-inputs"]["via"], out["nix-inputs"]["tools"]), ("repo", ["nix-scan.yml"]))
        self.assertEqual((out["committed-secrets"]["via"], out["committed-secrets"]["ruleset"]),
                         ("org-ruleset", "required-baseline"))
        self.assertIsNone(out["code-bug-patterns"]["via"])

    def test_every_line_is_json_and_build_in_pr_rows_are_included(self):
        w = wf(ci="on:\n  pull_request:\njobs:\n  b:\n    steps:\n      - run: cargo build\n")
        out = self.build(w, [], {})
        b = [r for r in out if r["state"] == "build-in-pr"]
        self.assertEqual(len(b), 1)
        self.assertEqual((b[0]["concern"], b[0]["tools"], b[0]["heuristic"]), ("build-in-pr", ["cargo build"], True))
        for r in out:
            self.assertEqual(json.loads(json.dumps(r, sort_keys=True)), r)


class TestTokenAndCli(unittest.TestCase):
    def run_main(self, argv, env):
        old = dict(os.environ)
        os.environ.clear()
        os.environ.update(env)
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = cp.main(argv)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return code, out.getvalue()

    def test_concerns_without_a_token_fails_clearly(self):
        code, out = self.run_main(["--concerns"], {})
        self.assertEqual(code, 1)
        self.assertIn("needs a token in GH_TOKEN or GITHUB_TOKEN", out)

    def test_the_session_sentinel_is_not_a_token(self):
        code, out = self.run_main(["--concerns"], {"GH_TOKEN": "proxy-injected"})
        self.assertEqual(code, 1)
        self.assertIn("needs a token", out)

    def test_pin_census_listing_the_org_without_a_token_fails_clearly(self):
        code, out = self.run_main([], {})
        self.assertEqual(code, 1)
        self.assertIn("GH_TOKEN", out)

    def test_json_takes_an_optional_path(self):
        # `--json` bare is the old stdout flag; with a value it is the JSONL path.
        code, out = self.run_main(["--concerns", "--json", "/nonexistent/x.jsonl"], {})
        self.assertEqual(code, 1)  # reached the token check, so the argument parsed


class TestWorkflowFile(unittest.TestCase):
    TEXT = (ROOT / ".github" / "workflows" / "caller-pins.yml").read_text()

    def test_both_census_steps_are_handed_the_workflow_token(self):
        self.assertEqual(self.TEXT.count("GH_TOKEN: ${{ github.token }}"), 2)

    def test_the_jsonl_is_uploaded_as_concerns_census_on_schedule(self):
        self.assertIn("--json concerns.jsonl", self.TEXT)
        self.assertIn("name: concerns-census", self.TEXT)
        self.assertIn("github.event_name == 'schedule'", self.TEXT)


if __name__ == "__main__":
    unittest.main()
