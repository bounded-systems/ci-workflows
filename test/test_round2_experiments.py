#!/usr/bin/env python3
# Tests for the pure parsers in tools/experiments/run_scip.py (counts from `scip print --json`)
# and tools/experiments/run_kythe.py (counts from `entrystream --write_format=json`).
import base64
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXP = ROOT / "tools" / "experiments"
sys.path.insert(0, str(EXP))


def load(name):
    spec = importlib.util.spec_from_file_location(name, EXP / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


scip = load("run_scip")
kythe = load("run_kythe")

GLOBAL_F = "scip-typescript npm pkg 1.0.0 src/`a.ts`/f()."
GLOBAL_G = "scip-typescript npm pkg 1.0.0 src/`b.ts`/g()."
EXT = "scip-typescript npm lib 2.0.0 `x`/h()."


class ScipCounts(unittest.TestCase):
    DOC = {
        "documents": [
            {"relativePath": "a.ts", "symbols": [{"symbol": GLOBAL_F}, {"symbol": "local 1"}],
             "occurrences": [{"symbol": GLOBAL_F, "symbolRoles": 1}, {"symbol": "local 1", "symbolRoles": 1},
                             {"symbol": "local 1"}, {"symbol": GLOBAL_G}, {"symbol": GLOBAL_G}]},
            {"relativePath": "b.ts", "symbols": [{"symbol": GLOBAL_G}],
             "occurrences": [{"symbol": GLOBAL_G, "symbolRoles": 1}, {"symbol": GLOBAL_F}, {"symbol": ""}]},
        ],
        "externalSymbols": [{"symbol": EXT}],
    }

    def test_counts(self):
        c = scip.count_index(self.DOC)
        self.assertEqual((c["documents"], c["symbols"], c["external_symbols"]), (2, 3, 1))
        self.assertEqual((c["occurrences"], c["definition_occurrences"], c["local_occurrences"]), (8, 3, 2))

    def test_rows_load_globals_once_and_drop_locals(self):
        c = scip.count_index(self.DOC)
        self.assertEqual(c["global_symbols"], 3)  # f, g, and the external h; no local
        self.assertEqual(c["defined_global_symbols"], 2)
        self.assertEqual(c["defines_edges"], 2)  # (a.ts, f), (b.ts, g)
        self.assertEqual(c["references_edges"], 2)  # (a.ts, g) twice collapses; (b.ts, f)
        self.assertEqual(c["rows"], 2 + 3 + 2 + 2)

    def test_empty_index(self):
        c = scip.count_index({})
        self.assertEqual((c["documents"], c["rows"]), (0, 0))

    def test_every_subject_has_an_indexer_and_the_indexers_cover_three_languages(self):
        sys.path.insert(0, str(EXP))
        import subjects
        names = {s["name"]: s["language"] for s in subjects.SUBJECTS}
        self.assertEqual({names[n] for n in scip.PLAN}, {"ts", "py", "rs"})
        for n, tool in scip.PLAN.items():
            self.assertTrue(scip.index_command(tool, "/nonexistent", "x.scip"))


def b64(s):
    return base64.b64encode(s.encode()).decode()


def v(sig, path="main.go"):
    return {"corpus": "c", "path": path, "signature": sig, "language": "go"}


class KytheCounts(unittest.TestCase):
    LINES = [
        {"source": v("a"), "fact_name": "/kythe/node/kind", "fact_value": b64("function")},
        {"source": v("a"), "fact_name": "/kythe/loc/start", "fact_value": b64("1")},
        {"source": v("b"), "fact_name": "/kythe/node/kind", "fact_value": b64("anchor")},
        {"source": v("b"), "edge_kind": "/kythe/edge/ref", "target": v("a"), "fact_name": "/"},
        {"source": v("b"), "edge_kind": "/kythe/edge/ref/call", "target": v("a"), "fact_name": "/"},
        {"source": v("a"), "fact_name": "/kythe/node/kind", "fact_value": b64("function")},  # repeated vname
    ]

    def test_counts(self):
        c = kythe.count_entries([json.dumps(x) for x in self.LINES] + [""])
        self.assertEqual((c["entries"], c["fact_entries"], c["edge_entries"]), (6, 4, 2))
        self.assertEqual((c["nodes"], c["edges"]), (2, 2))
        self.assertEqual(c["node_kinds"], {"anchor": 1, "function": 1})
        self.assertEqual(c["edge_kinds"], {"/kythe/edge/ref": 1, "/kythe/edge/ref/call": 1})

    def test_no_entries(self):
        self.assertEqual(kythe.count_entries([])["nodes"], 0)


class WorkflowShape(unittest.TestCase):
    TEXT = (ROOT / ".github" / "workflows" / "code-structure-experiments.yml").read_text()

    def test_one_job_and_artifact_per_experiment(self):
        for job, art in (("scip-everything", "experiment-scip-everything"), ("kythe", "experiment-kythe"),
                         ("glean", "experiment-glean")):
            self.assertIn(f"\n  {job}:\n", self.TEXT)
            self.assertIn(f"name: {art}", self.TEXT)

    def test_no_srcml_job_and_no_temporary_trigger(self):
        self.assertNotIn("\n  srcml:", self.TEXT)
        self.assertNotIn("TEMPORARY", self.TEXT)

    def test_downloads_are_pinned_by_sha256_and_images_by_digest(self):
        self.assertIn("KYTHE_SHA256: eea430f7563db805c99e4d1a427ca60d7aef01cec7669986529cfe2c26296356", self.TEXT)
        self.assertRegex(self.TEXT, r"GLEAN_IMAGE: \S+@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
