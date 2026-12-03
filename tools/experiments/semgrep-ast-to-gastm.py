#!/usr/bin/env python3
"""Map Semgrep's generic AST (`semgrep show dump-ast --json`) into a GASTM-shaped tree.

GASTM is the Generic Abstract Syntax Tree Metamodel of OMG's ASTM 1.0
(https://www.omg.org/spec/ASTM/1.0/PDF, formal/2011-01-05; class list in clause 1.3 and
the property specifications in clause 8.2.1). The element names below are that
specification's: CompilationUnit, FunctionDefinition, VariableDefinition,
FormalParameterDefinition, the Statement kinds (ExpressionStatement, BlockStatement,
IfStatement, ReturnStatement, ...) and the Expression kinds (FunctionCallExpression,
IdentifierReference, QualifiedIdentifierReference, the Literal kinds, ...). Property names
follow the spec where it names one (calledFunction, actualParams, formalParameters, body,
initialValue, identifierName); the rest are `children`.

Every Semgrep node that this script looks at is counted as one of:
  clean     a GASTM element with the same meaning
  partial   the nearest GASTM element, but something is lost or approximated
  unmapped  no GASTM element; emitted as UnmappedStatement/UnmappedExpression/... with
            the Semgrep constructor name, children kept

It also counts what is dropped from the nodes it keeps (`lost`): name resolution, inferred
types, constant propagation, type annotations, entity attributes. The dump carries no
source positions at all (every token prints as "()"), so those are lost for every file.

Usage: semgrep-ast-to-gastm.py LANGUAGE DUMP.json [OUT.json]
Prints a JSON stats object to stdout; writes the tree to OUT.json when given.
"""
import collections
import json
import sys

TOK = "()"

LITERALS = {
    "Bool": ("BooleanLiteral", "clean"),
    "Int": ("IntegerLiteral", "clean"),
    "Float": ("RealLiteral", "clean"),
    "Char": ("CharLiteral", "clean"),
    "String": ("StringLiteral", "clean"),
    "Regexp": ("StringLiteral", "partial"),
    "Atom": ("StringLiteral", "partial"),
}
EXPRS = {
    "L", "N", "Special", "IdSpecial", "DeRef", "Call", "DotAccess", "Assign", "AssignOp", "ArrayAccess",
    "Container", "Conditional", "Cast", "New", "Lambda", "Await", "Yield", "Ellipsis",
    "DeepEllipsis", "Comprehension", "Record", "Constructor", "Xml", "Seq", "SliceAccess",
    "Alias", "LetPattern", "TypedMetavar", "ParenExpr", "OtherExpr", "StmtExpr",
    "RawExpr", "Ref", "DotAccessEllipsis", "Spread", "Resolved",
}
STMTS = {
    "ExprStmt", "Block", "If", "While", "DoWhile", "For", "Switch", "Return", "Continue",
    "Break", "Label", "Goto", "Try", "Throw", "DefStmt", "DirectiveStmt", "Assert",
    "OtherStmt", "OtherStmtWithStmt", "WithStmt", "DisjStmt", "ParenStmt",
}
STMT_KIND = {
    "ExprStmt": ("ExpressionStatement", "clean"),
    "Block": ("BlockStatement", "clean"),
    "If": ("IfStatement", "clean"),
    "While": ("WhileStatement", "clean"),
    "DoWhile": ("DoWhileStatement", "clean"),
    "For": ("ForStatement", "partial"),  # for-each and for-in have no GASTM element
    "Switch": ("SwitchStatement", "partial"),
    "Return": ("ReturnStatement", "clean"),
    "Continue": ("ContinueStatement", "clean"),
    "Break": ("BreakStatement", "clean"),
    "Label": ("LabeledStatement", "clean"),
    "Goto": ("JumpStatement", "clean"),
    "Try": ("TryStatement", "partial"),  # finally/else clauses have no GASTM element
    "Throw": ("ThrowStatement", "clean"),
}
EXPR_KIND = {
    "DotAccess": ("QualifiedIdentifierReference", "clean"),
    "Assign": ("BinaryExpression", "clean"),
    "AssignOp": ("BinaryExpression", "clean"),
    "ArrayAccess": ("ArrayAccess", "clean"),
    "Conditional": ("ConditionalExpression", "clean"),
    "Cast": ("CastExpression", "clean"),
    "New": ("NewExpression", "clean"),
    "Lambda": ("FunctionDefinition", "partial"),  # anonymous
}
# Fields never walked: they hold types, resolution info and attributes, not syntax.
SKIP_KEYS = {
    "pinfo", "ptype", "frettype", "vtype", "attrs", "tparams", "t", "t_attrs", "d_attrs",
    "id_info_id", "id_flags", "id_resolved_alternative", "id_resolved", "id_type",
    "id_svalue",
}


def variant(j):
    """A single-key dict with a capitalised key is an ATD variant: (name, payload)."""
    if isinstance(j, dict) and len(j) == 1:
        (k, v), = j.items()
        if k[:1].isupper():
            return k, v
    return None


def unbracket(v):
    """Semgrep brackets are (open, items, close); some versions print them stripped."""
    if isinstance(v, list) and len(v) == 3 and v[0] == TOK and v[2] == TOK and isinstance(v[1], list):
        return v[1]
    return v


def name_of(j):
    """['name', '()'] -> 'name'."""
    if isinstance(j, list) and j and isinstance(j[0], str) and j[0] != TOK:
        return j[0]
    return None


class Mapper:
    def __init__(self):
        self.status = collections.Counter()  # clean / partial / unmapped
        self.by_kind = collections.defaultdict(collections.Counter)  # semgrep ctor -> status
        self.lost = collections.Counter()
        self.unmapped = collections.Counter()  # semgrep ctor -> count

    def count(self, ctor, status):
        self.status[status] += 1
        self.by_kind[ctor][status] += 1
        if status == "unmapped":
            self.unmapped[ctor] += 1

    # -- helpers ---------------------------------------------------------------------
    def info_lost(self, info):
        if not isinstance(info, dict):
            return
        if (info.get("id_resolved") or {}).get("ref@"):
            self.lost["name resolution (id_resolved)"] += 1
        if (info.get("id_type") or {}).get("ref@"):
            self.lost["inferred type (id_type)"] += 1
        if (info.get("id_svalue") or {}).get("ref@") not in (None, "Unknown"):
            self.lost["constant propagation (id_svalue)"] += 1

    def kids(self, v, exprs, stmts):
        """Collect the nearest expression and statement nodes below `v`, in order."""
        if isinstance(v, list):
            for x in v:
                self.kids(x, exprs, stmts)
        elif isinstance(v, dict):
            var = variant(v)
            if var and var[0] in EXPRS:
                exprs.append(self.expr(v))
            elif var and var[0] in STMTS:
                stmts.append(self.stmt(v))
            else:
                for k, x in v.items():
                    if k not in SKIP_KEYS:
                        self.kids(x, exprs, stmts)

    def children(self, v):
        exprs, stmts = [], []
        self.kids(v, exprs, stmts)
        return exprs, stmts

    def name_ref(self, n):
        """A Semgrep `name` -> IdentifierReference / QualifiedIdentifierReference."""
        var = variant(n)
        if var and var[0] == "Id":
            self.count("Id", "clean")
            self.info_lost(var[1][1] if len(var[1]) > 1 else None)
            return {"kind": "IdentifierReference", "name": name_of(var[1][0])}
        if var and var[0] == "IdQualified":
            self.count("IdQualified", "clean")
            rec = var[1] if isinstance(var[1], dict) else {}
            last = rec.get("name_last")
            last_name = name_of(last[0]) if isinstance(last, list) and last else None
            self.lost["qualifier structure (name_middle/name_top)"] += 1
            return {"kind": "QualifiedIdentifierReference", "qualifier": None,
                    "member": {"kind": "IdentifierReference", "name": last_name}}
        return {"kind": "UnmappedExpression", "semgrep": "name", "children": []}

    def param(self, p):
        var = variant(p)
        if var and var[0] == "Param":
            rec = var[1]
            self.count("Param", "clean")
            self.info_lost(rec.get("pinfo"))
            if rec.get("ptype"):
                self.lost["type annotation (ptype)"] += 1
            if rec.get("pattrs"):
                self.lost["parameter attributes (pattrs)"] += 1
            pn = rec.get("pname")
            pn = pn.get("some") if isinstance(pn, dict) else pn
            node = {"kind": "FormalParameterDefinition", "name": name_of(pn)}
            if rec.get("pdefault"):
                d = rec["pdefault"].get("some", rec["pdefault"])
                node["initialValue"] = self.expr(d) if variant(d) else None
            return node
        ctor = var[0] if var else "?"
        status = "partial" if ctor == "ParamRest" else "unmapped"
        self.count(ctor, status)
        if ctor == "ParamRest":
            rec = var[1]
            pn = rec[1].get("pname") if isinstance(rec, list) and len(rec) > 1 and isinstance(rec[1], dict) else None
            pn = pn.get("some") if isinstance(pn, dict) else pn
            return {"kind": "FormalParameterDefinition", "name": name_of(pn), "variadic": True}
        return {"kind": "UnmappedParameter", "semgrep": ctor}

    def args(self, a):
        out = []
        for x in unbracket(a) or []:
            var = variant(x)
            ctor = var[0] if var else "?"
            if ctor == "Arg":
                self.count("Arg", "clean")
                out.append({"kind": "ActualParameterExpression", "expression": self.expr(var[1])})
            elif ctor == "ArgKwd":
                self.count("ArgKwd", "partial")  # keyword kept as a property, no GASTM slot
                kw, e = var[1][0], var[1][1]
                out.append({"kind": "ActualParameterExpression", "keyword": name_of(kw),
                            "expression": self.expr(e)})
                self.lost["keyword argument as a distinct kind"] += 1
            else:
                self.count(ctor, "unmapped")
                out.append({"kind": "UnmappedParameter", "semgrep": ctor})
        return out

    # -- expressions -----------------------------------------------------------------
    def expr(self, j):
        var = variant(j)
        if not var:
            return {"kind": "UnmappedExpression", "semgrep": "?", "children": []}
        ctor, v = var
        if ctor == "L":
            lv = variant(v)
            lc = lv[0] if lv else "?"
            kind, st = LITERALS.get(lc, (None, "unmapped"))
            self.count("L." + lc, st)
            if kind is None:
                return {"kind": "UnmappedExpression", "semgrep": "L." + lc, "children": []}
            return {"kind": kind, "value": self.literal_text(lv[1]) if lv else None}
        if ctor == "N":
            return self.name_ref(v)
        if ctor in ("Ref", "DeRef"):
            self.count(ctor, "clean")  # GASTM UnaryOperator AddressOf / Deref
            ex, _ = self.children(v)
            return {"kind": "UnaryExpression", "operator": "AddressOf" if ctor == "Ref" else "Deref",
                    "operand": ex[0] if ex else None}
        if ctor in ("Constructor", "Record"):
            self.count(ctor, "partial")  # struct literal / object literal: field names stay in children
            ex, _ = self.children(v)
            return {"kind": "AggregateExpression", "aggregate": ctor, "children": ex}
        if ctor in ("Special", "IdSpecial"):
            self.count(ctor, "partial")
            sp = variant(v[0]) if isinstance(v, list) and v else None
            return {"kind": "IdentifierReference", "name": (sp[0] if sp else v[0]), "special": True}
        if ctor == "Call":
            return self.call(v)
        if ctor == "DotAccess":
            obj, _, fld = v[0], v[1], v[2]
            fv = variant(fld)
            if fv and fv[0] == "FN":
                self.count(ctor, "clean")
                member = self.name_ref(fv[1])
            else:
                self.count(ctor, "partial")  # computed member
                member = self.expr(fld) if variant(fld) else {"kind": "UnmappedExpression", "semgrep": "field", "children": []}
            return {"kind": "QualifiedIdentifierReference", "qualifier": self.expr(obj), "member": member}
        if ctor in ("Assign", "AssignOp"):
            self.count(ctor, "clean")
            ex, st = self.children(v)
            return {"kind": "BinaryExpression", "operator": "=" if ctor == "Assign" else "op=",
                    "left": ex[0] if ex else None, "right": ex[1] if len(ex) > 1 else None}
        if ctor == "Container":
            kindname = v[0] if isinstance(v, list) and v and isinstance(v[0], str) else (variant(v[0])[0] if isinstance(v, list) and v and variant(v[0]) else "?")
            ex, _ = self.children(v)
            if kindname in ("List", "Array", "Set"):
                self.count(ctor, "clean")
                return {"kind": "CollectionExpression", "collection": kindname, "children": ex}
            self.count(ctor, "partial")
            return {"kind": "AggregateExpression", "collection": kindname, "children": ex}
        if ctor in EXPR_KIND:
            kind, st = EXPR_KIND[ctor]
            self.count(ctor, st)
            if ctor == "Lambda":
                rec = v if isinstance(v, dict) else {}
                node = self.funcdef_body(rec)
                node["kind"] = "FunctionDefinition"
                node["name"] = None
                return node
            ex, _ = self.children(v)
            node = {"kind": kind, "children": ex}
            if ctor == "ArrayAccess" and len(ex) == 2:
                node = {"kind": kind, "array": ex[0], "index": ex[1]}
            if ctor == "Conditional" and len(ex) == 3:
                node = {"kind": kind, "condition": ex[0], "then": ex[1], "else": ex[2]}
            return node
        self.count(ctor, "unmapped")
        ex, st = self.children(v)
        return {"kind": "UnmappedExpression", "semgrep": ctor, "children": ex + st}

    def literal_text(self, v):
        found = []

        def walk(x):
            if isinstance(x, list):
                if len(x) == 2 and isinstance(x[0], str) and x[1] == TOK:
                    found.append(x[0])
                else:
                    for y in x:
                        walk(y)
            elif isinstance(x, dict):
                for y in x.values():
                    walk(y)
        walk(v)
        found = [f for f in found if f not in ('"', "'", "`", '"""')]
        return "".join(found) if found else None

    def call(self, v):
        callee, args = v[0], v[1]
        cv = variant(callee)
        if cv and cv[0] in ("Special", "IdSpecial"):
            sp = variant(cv[1][0]) if isinstance(cv[1], list) and cv[1] else None
            sname = sp[0] if sp else (cv[1][0] if isinstance(cv[1], list) and cv[1] else "?")
            argv = self.args(args)
            if sname == "Op":
                op = sp[1] if sp else None
                self.count("Call(Op)", "clean")
                exprs = [a.get("expression") for a in argv]
                if len(exprs) == 1:
                    return {"kind": "UnaryExpression", "operator": op, "operand": exprs[0]}
                if len(exprs) == 2:
                    return {"kind": "BinaryExpression", "operator": op, "left": exprs[0], "right": exprs[1]}
                return {"kind": "FunctionCallExpression", "calledFunction": {"kind": "IdentifierReference", "name": str(op)}, "actualParams": argv}
            if sname == "New":
                self.count("Call(New)", "clean")
                return {"kind": "NewExpression", "actualParams": argv[1:] if argv else []}
            self.count("Call(" + str(sname) + ")", "partial")  # special form kept as a call
            return {"kind": "FunctionCallExpression", "special": sname,
                    "calledFunction": {"kind": "IdentifierReference", "name": str(sname)},
                    "actualParams": argv}
        self.count("Call", "clean")
        return {"kind": "FunctionCallExpression", "calledFunction": self.expr(callee),
                "actualParams": self.args(args)}

    # -- statements and definitions --------------------------------------------------
    def funcdef_body(self, rec):
        params = [self.param(p) for p in unbracket(rec.get("fparams")) or []]
        if rec.get("frettype"):
            self.lost["return type (frettype)"] += 1
        body = []
        fb = variant(rec.get("fbody")) if isinstance(rec.get("fbody"), dict) else None
        if fb and fb[0] == "FBStmt":
            s = self.stmt(fb[1])
            body = s["body"] if s.get("kind") == "BlockStatement" else [s]
        elif fb and fb[0] == "FBExpr":
            self.count("FBExpr", "partial")  # implicit return becomes an expression statement
            body = [{"kind": "ExpressionStatement", "expression": self.expr(fb[1])}]
        return {"kind": "FunctionDefinition", "formalParameters": params, "body": body}

    def entity_name(self, ent):
        if isinstance(ent, dict):
            if ent.get("attrs"):
                self.lost["entity attributes (attrs)"] += 1
            if ent.get("tparams"):
                self.lost["type parameters (tparams)"] += 1
            nv = variant(ent.get("name"))
            if nv and nv[0] == "EN":
                ref = self.name_ref(nv[1])
                return ref.get("name") if ref["kind"] == "IdentifierReference" else ref["member"].get("name")
        return None

    def stmt(self, j):
        var = variant(j)
        if not var:
            return {"kind": "UnmappedStatement", "semgrep": "?", "children": []}
        ctor, v = var
        if ctor == "DefStmt":
            return self.defstmt(v)
        if ctor == "DirectiveStmt":
            return self.directive(v)
        if ctor in STMT_KIND:
            kind, st = STMT_KIND[ctor]
            ex, ss = self.children(v)
            node = {"kind": kind}
            if ctor == "ExprStmt":
                node["expression"] = ex[0] if ex else None
            elif ctor == "Block":
                node["body"] = ss
            elif ctor == "If":
                node.update(condition=ex[0] if ex else None, then=ss[0] if ss else None,
                            **{"else": ss[1] if len(ss) > 1 else None})
            elif ctor in ("While", "DoWhile"):
                node.update(condition=ex[0] if ex else None, body=ss[0] if ss else None)
            elif ctor == "Return":
                node["value"] = ex[0] if ex else None
            else:
                node["children"] = ex + ss
            if ctor == "For":
                hv = variant(v[1]) if isinstance(v, list) and len(v) > 1 else None
                st = "clean" if hv and hv[0] == "ForClassic" else "partial"
            self.count(ctor, st)
            return node
        self.count(ctor, "unmapped")
        ex, ss = self.children(v)
        return {"kind": "UnmappedStatement", "semgrep": ctor, "children": ex + ss}

    def defstmt(self, v):
        ent, dfn = v[0], v[1]
        name = self.entity_name(ent)
        dv = variant(dfn)
        dctor = dv[0] if dv else "?"
        if dctor == "FuncDef":
            self.count("FuncDef", "clean")
            node = self.funcdef_body(dv[1])
            node["name"] = name
            return node
        if dctor in ("VarDef", "VariableDef"):
            self.count("VarDef", "clean")
            rec = dv[1]
            if rec.get("vtype"):
                self.lost["type annotation (vtype)"] += 1
            init = rec.get("vinit")
            init = init.get("some") if isinstance(init, dict) else init
            return {"kind": "VariableDefinition", "name": name,
                    "initialValue": self.expr(init) if variant(init) else None}
        if dctor == "ClassDef":
            self.count("ClassDef", "partial")  # inheritance, mixins, class params dropped
            rec = dv[1]
            for k in ("cextends", "cimplements", "cmixins", "cparams"):
                if rec.get(k):
                    self.lost["class " + k] += 1
            ex, ss = self.children(rec.get("cbody"))
            return {"kind": "AggregateTypeDefinition", "aggregate": "ClassType", "name": name,
                    "children": ex + ss}
        if dctor == "TypeDef":
            self.count("TypeDef", "partial")
            return {"kind": "NamedTypeDefinition", "name": name}
        if dctor == "ModuleDef":
            self.count("ModuleDef", "partial")
            ex, ss = self.children(dv[1])
            return {"kind": "NamespaceDefinition", "name": name, "children": ex + ss}
        self.count(dctor, "unmapped")
        ex, ss = self.children(dv[1] if dv else None)
        return {"kind": "UnmappedStatement", "semgrep": dctor, "name": name, "children": ex + ss}

    def directive(self, v):
        d = v.get("d") if isinstance(v, dict) else None
        dv = variant(d)
        dctor = dv[0] if dv else "?"
        if v.get("d_attrs"):
            self.lost["directive attributes (d_attrs)"] += 1
        if dctor in ("ImportAs", "ImportFrom", "ImportAll", "Import"):
            self.count(dctor, "partial")  # GASTM has IncludeUnit, which has no alias or member list
            names = []

            def walk(x):
                if isinstance(x, list):
                    if len(x) == 2 and isinstance(x[0], str) and x[1] == TOK and x[0] not in names:
                        names.append(x[0])
                    else:
                        for y in x:
                            walk(y)
                elif isinstance(x, dict):
                    for k, y in x.items():
                        if k not in SKIP_KEYS:
                            walk(y)
            walk(dv[1])
            return {"kind": "IncludeUnit", "imported": names[:1], "names": names, "form": dctor}
        if dctor == "Package":
            self.count("Package", "partial")
            return {"kind": "NamespaceDefinition", "name": ".".join(self.literal_names(dv[1]))}
        self.count(dctor, "unmapped")
        return {"kind": "UnmappedStatement", "semgrep": dctor, "children": []}

    def literal_names(self, v):
        out = []

        def walk(x):
            if isinstance(x, list):
                if len(x) == 2 and isinstance(x[0], str) and x[1] == TOK:
                    out.append(x[0])
                else:
                    for y in x:
                        walk(y)
        walk(v)
        return out


def convert(dump, language):
    m = Mapper()
    top = variant(dump)
    stmts = []
    if top and top[0] == "Pr":
        stmts = [m.stmt(s) for s in top[1]]
    elif top and top[0] == "Pa":  # a pattern, not a file
        stmts = []
    m.lost["source positions (tokens print as '()')"] += 1
    tree = {"kind": "CompilationUnit", "language": language, "body": stmts}
    total = sum(m.status.values())
    stats = {
        "nodes": total,
        "clean": m.status["clean"],
        "partial": m.status["partial"],
        "unmapped": m.status["unmapped"],
        "clean_fraction": round(m.status["clean"] / total, 4) if total else None,
        "mapped_fraction": round((m.status["clean"] + m.status["partial"]) / total, 4) if total else None,
        "by_semgrep_constructor": {k: dict(v) for k, v in sorted(m.by_kind.items())},
        "unmapped_constructors": dict(m.unmapped.most_common()),
        "lost": dict(m.lost.most_common()),
    }
    return tree, stats


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[2]) as f:
        dump = json.load(f)
    tree, stats = convert(dump, argv[1])
    if len(argv) > 3:
        with open(argv[3], "w") as f:
            json.dump(tree, f, indent=1)
    json.dump(stats, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
