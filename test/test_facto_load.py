#!/usr/bin/env python3
# tools/facto-load.py: phase 1 of code-graph (PIPELINE.md, "Code structure in facto").
#
# Properties pinned, over stored lane-raw fixtures (trimmed real artifacts from CI runs, in
# test/fixtures/lane-raw/<lane>/):
#   - the output is a facto BulkUpsert body: {"atomic": false, "vertices": [...], "edges": [...]}
#     with {"id","labels","props"} vertices and {"id","label","src_id","dst_id"} edges;
#   - ids follow the PIPELINE.md table, and every edge id is `<label>:<src>:<dst>`;
#   - no edge dangles, ids are unique, and the output is deterministic;
#   - a LaneRun exists per lane-metrics record, each Finding is `found_by` its LaneRun, each
#     Advisory `affects` a Package, and a null in the record is an absent prop, not a value;
#   - it only writes to stdout or a file: it never opens a network connection.
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOADER = ROOT / "tools" / "facto-load.py"
FIXTURES = ROOT / "test" / "fixtures" / "lane-raw"
LANES = ["code-scan", "iac-scan", "nix-scan", "org-sweep", "sbom-scan"]


def load(*dirs):
    out = subprocess.run([sys.executable, str(LOADER), *map(str, dirs)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout), out.stdout


class Loader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dirs = [FIXTURES / l for l in LANES]
        cls.body, cls.text = load(*cls.dirs)
        cls.v = {v["id"]: v for v in cls.body["vertices"]}
        cls.e = {e["id"]: e for e in cls.body["edges"]}

    def by_label(self, label):
        return [v for v in self.body["vertices"] if label in v["labels"]]

    def test_the_fixtures_cover_every_lane(self):
        self.assertEqual(sorted(p.name for p in FIXTURES.iterdir()), LANES)

    def test_bulk_upsert_shape(self):
        self.assertEqual(set(self.body), {"atomic", "vertices", "edges"})
        self.assertIs(self.body["atomic"], False)
        for v in self.body["vertices"]:
            self.assertEqual(set(v), {"id", "labels", "props"})
            self.assertTrue(v["labels"] and all(isinstance(l, str) for l in v["labels"]))
        for e in self.body["edges"]:
            self.assertEqual(set(e), {"id", "label", "src_id", "dst_id"})
            self.assertEqual(e["id"], f"{e['label']}:{e['src_id']}:{e['dst_id']}")

    def test_ids_are_unique_and_no_edge_dangles(self):
        self.assertEqual(len(self.v), len(self.body["vertices"]))
        self.assertEqual(len(self.e), len(self.body["edges"]))
        for e in self.body["edges"]:
            self.assertIn(e["src_id"], self.v, e["id"])
            self.assertIn(e["dst_id"], self.v, e["id"])

    def test_only_phase_1_vertex_kinds(self):
        kinds = {l for v in self.body["vertices"] for l in v["labels"]}
        self.assertEqual(kinds, {"Repo", "LaneRun", "Finding", "Package", "Advisory"})

    def test_id_schemes(self):
        for v in self.by_label("Repo"):
            self.assertRegex(v["id"], r"^repo:[^/:]+/[^/:]+$")
        for v in self.by_label("LaneRun"):
            self.assertRegex(v["id"], r"^run:[a-z-]+\.[a-z-]+:[^@]+@[0-9a-f]{40}$")
        for v in self.by_label("Finding"):
            self.assertRegex(v["id"], r"^finding:[a-z]+:[^:]+:.+:.+:\d+$|^finding:[a-z]+:[^:]+:.+:None$")
            self.assertEqual(v["id"].split(":")[1], v["props"]["tool"])
        for v in self.by_label("Package"):
            self.assertRegex(v["id"], r"^pkg:[a-z]+/.+@")
        for v in self.by_label("Advisory"):
            self.assertRegex(v["id"], r"^adv:[A-Za-z]+-")

    def test_one_lane_run_per_record_and_a_null_is_absent(self):
        runs = {v["props"]["lane"] + "." + v["props"]["tool"]: v for v in self.by_label("LaneRun")}
        self.assertEqual(set(runs), {
            "code-scan.gitleaks", "code-scan.semgrep", "code-scan.zizmor", "code-scan.actionlint",
            "iac-scan.trivy", "iac-scan.tflint", "nix-scan.vulnxscan", "sbom-scan.osv-scanner",
            "org-sweep.osv-scanner", "org-sweep.gitleaks", "org-sweep.zizmor"})
        gl = runs["code-scan.gitleaks"]["props"]
        self.assertNotIn("files_read", gl, "gitleaks reports no file count: absent, not 0")
        self.assertIn("bytes_read", gl)
        for key in ("queue_s", "cache"):
            self.assertTrue(all(key not in r["props"] for r in runs.values()), key)
        self.assertEqual(runs["code-scan.semgrep"]["props"]["outcome"], "downgraded")
        self.assertEqual(runs["org-sweep.gitleaks"]["props"]["outcome"], "finding")
        self.assertNotIn("tool-failure", {r["props"]["outcome"] for r in runs.values()})

    def test_org_sweep_names_the_org_not_a_repo_vertex(self):
        run = next(v for v in self.by_label("LaneRun") if v["props"]["lane"] == "org-sweep")
        self.assertNotIn(f"repo:{run['props']['repo']}", self.v)
        self.assertIn("repo:bounded-systems/desk", self.v)

    def test_every_finding_is_found_by_a_lane_run(self):
        findings = self.by_label("Finding")
        self.assertTrue(findings)
        for f in findings:
            outs = [e for e in self.body["edges"] if e["label"] == "found_by" and e["src_id"] == f["id"]]
            self.assertEqual(len(outs), 1, f["id"])
            self.assertIn("LaneRun", self.v[outs[0]["dst_id"]]["labels"])
        tools = {f["props"]["tool"] for f in findings}
        self.assertTrue({"gitleaks", "semgrep", "trivy", "tflint", "zizmor"} <= tools, tools)

    def test_finding_paths_are_relative_to_their_repo(self):
        for f in self.by_label("Finding"):
            path = f["props"].get("path") or ""
            self.assertNotIn("/clones/", path, f["id"])
            self.assertFalse(path.startswith("/"), f["id"])
        self.assertIn("finding:gitleaks:generic-api-key:bounded-systems/desk:test/login.test.mjs:41", self.v)

    def test_every_advisory_affects_a_package(self):
        advisories = self.by_label("Advisory")
        self.assertTrue(advisories)
        for a in advisories:
            outs = [e for e in self.body["edges"] if e["label"] == "affects" and e["src_id"] == a["id"]]
            self.assertTrue(outs, a["id"])
            for e in outs:
                self.assertIn("Package", self.v[e["dst_id"]]["labels"])
        self.assertTrue(any(v["id"].startswith("pkg:nix/") for v in self.by_label("Package")))

    def test_deterministic_and_order_independent(self):
        again, text = load(*reversed(self.dirs))
        self.assertEqual(text, self.text)
        self.assertEqual(again, self.body)

    def test_writes_to_a_file_and_only_there(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "body.json"
            out = subprocess.run([sys.executable, str(LOADER), "-o", str(dest), *map(str, self.dirs)],
                                 capture_output=True, text=True)
            self.assertEqual((out.returncode, out.stdout), (0, ""))
            self.assertEqual(json.loads(dest.read_text()), self.body)

    def test_never_talks_to_facto(self):
        src = LOADER.read_text()
        for word in ("urllib", "http.client", "socket", "requests", "subprocess"):
            self.assertNotIn(f"import {word}", src)

    def test_empty_or_unstamped_directory_is_an_empty_body(self):
        with tempfile.TemporaryDirectory() as td:
            body, _ = load(td)
        self.assertEqual(body, {"atomic": False, "vertices": [], "edges": []})

    def test_usage_without_arguments(self):
        out = subprocess.run([sys.executable, str(LOADER)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)


if __name__ == "__main__":
    unittest.main()
