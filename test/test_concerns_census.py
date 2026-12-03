#!/usr/bin/env python3
# Unit tests for the --concerns census in tools/caller-pins.py: classification over
# synthetic workflow texts. No network, no git. The properties worth pinning: a
# repo with NO workflows is all-MISSING (the repo the pin census cannot see), a
# conflicting tool alone does not satisfy a concern, CodeQL is a known duplicate
# rather than an error, and comments never count as use.
import importlib.util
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


class TestFormatAndExemption(unittest.TestCase):
    def test_exempt_list_names_the_three_org_repos(self):
        self.assertEqual(cp.EXEMPT_REPOS, {"ci-workflows", ".github", ".github-private"})

    def test_extra_repo_ref_keeps_its_own_owner(self):
        self.assertEqual(cp._repo_ref("bdelanghe/chitin", "bounded-systems"), ("bdelanghe", "chitin"))
        self.assertEqual(cp._repo_ref("brand", "bounded-systems"), ("bounded-systems", "brand"))

    def test_report_lines(self):
        out = "\n".join(cp.format_findings("o/r", cp.classify_concerns({}, CONCERNS)))
        self.assertIn("MISSING dependency-vulnerabilities (owner sbom-scan.yml)", out)


if __name__ == "__main__":
    unittest.main()
