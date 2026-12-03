#!/usr/bin/env python3
# Tests for tools/experiments/semgrep-ast-to-gastm.py (Semgrep generic AST -> GASTM-shaped
# JSON) and tools/experiments/gastm-match.py (a pattern written as a GASTM fragment).
# The two dumps are real `semgrep show dump-ast --json` output (Semgrep 1.188.0) for
# the code-database fixtures' shell.py and shell.ts.
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXP = ROOT / "tools" / "experiments"
FIX = ROOT / "test" / "fixtures" / "gastm"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), EXP / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mapper = load("semgrep-ast-to-gastm")
matcher = load("gastm-match")


def dump(name):
    return json.loads((FIX / name).read_text())


def kinds(tree):
    return {n["kind"] for n, _ in matcher.walk_nodes(tree)}


def pattern(name):
    return json.loads((EXP / "patterns" / name).read_text())


class MappingTest(unittest.TestCase):
    def test_python_dump_maps_to_gastm_elements(self):
        tree, stats = mapper.convert(dump("py-shell.dump.json"), "python")
        self.assertEqual(tree["kind"], "CompilationUnit")
        self.assertTrue({"FunctionDefinition", "FormalParameterDefinition", "ReturnStatement",
                         "FunctionCallExpression", "QualifiedIdentifierReference",
                         "IdentifierReference", "BooleanLiteral", "IncludeUnit"} <= kinds(tree))
        self.assertEqual(stats["unmapped"], 0)
        # ArgKwd (`shell=True`) maps to an ActualParameterExpression but is partial
        self.assertEqual(stats["by_semgrep_constructor"]["ArgKwd"], {"partial": 1})
        self.assertEqual(stats["nodes"], stats["clean"] + stats["partial"] + stats["unmapped"])

    def test_typescript_dump_maps_and_reports_loss(self):
        tree, stats = mapper.convert(dump("ts-shell.dump.json"), "typescript")
        fn = next(n for n, _ in matcher.walk_nodes(tree) if n["kind"] == "FunctionDefinition")
        self.assertEqual(fn["name"], "runShell")
        self.assertEqual(fn["formalParameters"][0]["name"], "command")
        self.assertIn("type annotation (ptype)", stats["lost"])
        self.assertIn("source positions (tokens print as '()')", stats["lost"])

    def test_unknown_constructors_are_counted_unmapped(self):
        d = {"Pr": [{"ExprStmt": [{"Await": ["()", {"N": {"Id": [["f", "()"], {}]}}]}, "()"]},
                    {"Assert": ["()", [], "()"]}]}
        tree, stats = mapper.convert(d, "python")
        self.assertEqual(stats["unmapped_constructors"], {"Await": 1, "Assert": 1})
        self.assertEqual({"UnmappedExpression", "UnmappedStatement"} & kinds(tree),
                         {"UnmappedExpression", "UnmappedStatement"})
        self.assertEqual(stats["clean_fraction"], round(stats["clean"] / stats["nodes"], 4))


class MatcherTest(unittest.TestCase):
    def trees(self):
        py, _ = mapper.convert(dump("py-shell.dump.json"), "python")
        ts, _ = mapper.convert(dump("ts-shell.dump.json"), "typescript")
        return py, ts

    def test_one_exec_pattern_matches_both_languages(self):
        pat = pattern("exec-call-nonliteral.json")
        for tree in self.trees():
            self.assertEqual(len(matcher.find(pat, tree)), 1)

    def test_literal_argument_is_not_matched(self):
        tree = json.loads((FIX / "literal-and-unrelated.gastm.json").read_text())
        self.assertEqual(matcher.find(pattern("exec-call-nonliteral.json"), tree), [])

    def test_param_passthrough_binds_the_parameter(self):
        pat = pattern("param-passthrough.json")
        for tree in self.trees():
            found = matcher.find(pat, tree)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["bindings"]["$P"], "command")

    def test_param_passthrough_requires_the_same_variable(self):
        tree = json.loads((FIX / "literal-and-unrelated.gastm.json").read_text())
        self.assertEqual(matcher.find(pattern("param-passthrough.json"), tree), [])

    def test_operator_argument_is_not_a_direct_pass(self):
        # `run_shell("make " + target)`: Semgrep prints `+` as Call(Special(Op Plus)); it must
        # become a BinaryExpression, so `target` is not a direct argument of run_shell.
        for lang, name in (("python", "py-jobs.dump.json"), ("typescript", "ts-jobs.dump.json")):
            tree, stats = mapper.convert(dump(name), lang)
            self.assertIn("BinaryExpression", kinds(tree))
            self.assertNotIn("Special", stats["unmapped_constructors"])
            self.assertEqual(matcher.find(pattern("param-passthrough.json"), tree), [])

    def test_list_ellipsis_matches_any_run(self):
        m = matcher.match(["a", "...", "d"], ["a", "b", "c", "d"], {})
        self.assertEqual(len(list(m)), 1)
        self.assertEqual(len(list(matcher.match(["a", "...", "d"], ["a", "b"], {}))), 0)

    def test_kind_alternatives_negation_and_glob(self):
        self.assertTrue(matcher.kind_ok("StringLiteral|IntegerLiteral", "IntegerLiteral"))
        self.assertTrue(matcher.kind_ok("*Literal", "BooleanLiteral"))
        self.assertTrue(matcher.kind_ok("!*Literal", "IdentifierReference"))
        self.assertFalse(matcher.kind_ok("!*Literal", "StringLiteral"))


if __name__ == "__main__":
    unittest.main()
