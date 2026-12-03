#!/usr/bin/env python3
"""Match a pattern written as a GASTM fragment against GASTM-shaped trees.

The trees are what semgrep-ast-to-gastm.py writes. A pattern is the same JSON shape with
a few extras, so one pattern runs over every language that was exported:

  {"kind": "FunctionCallExpression", ...}   an object matches a node when `kind` matches
                                            and every other key in the pattern matches
                                            the same key in the node (extra node keys
                                            are ignored)
  "kind" values                             "A", "A|B" (either), "!A" (not A), "*Literal"
                                            (glob)
  "$X"                                      a metavariable: binds whatever is there (a
                                            name string or a whole node); a second use
                                            of $X must match an equal value
  "re:^(exec|run)$"                         a string slot matches this regular expression
  [..., "...", ...]                         in a list, "..." matches any run of items,
                                            including none; lists without it must match
                                            item for item
  {"$contains": P}                          matches a node or list when P matches that
                                            value or anything below it
  {"$not": P}                               matches when P does not
  "_"                                       anything

Usage: gastm-match.py PATTERN.json TREE.json [TREE.json ...]
Prints one JSON object: {"matches": [{"file", "kind", "bindings", "path"}], "count": N}.
"""
import fnmatch
import json
import re
import sys


def canon(x):
    return json.dumps(x, sort_keys=True)


def kind_ok(pat, node_kind):
    if pat.startswith("$") or pat == "_":
        return True
    ok = False
    for alt in pat.split("|"):
        neg = alt.startswith("!")
        alt = alt[1:] if neg else alt
        hit = fnmatch.fnmatchcase(node_kind or "", alt)
        if neg:
            return not hit
        ok = ok or hit
    return ok


def match(pat, val, binds):
    """Yield every set of bindings under which `pat` matches `val`."""
    if isinstance(pat, str):
        if pat == "_":
            yield binds
        elif pat.startswith("$"):
            if pat in binds:
                if canon(binds[pat]) == canon(val):
                    yield binds
            else:
                yield {**binds, pat: val}
        elif pat.startswith("re:"):
            if isinstance(val, str) and re.search(pat[3:], val):
                yield binds
        elif pat == val:
            yield binds
        return
    if isinstance(pat, dict):
        if "$contains" in pat:
            for sub in descendants(val):
                yield from match(pat["$contains"], sub, binds)
            return
        if "$not" in pat:
            if not any(True for _ in match(pat["$not"], val, binds)):
                yield binds
            return
        if not isinstance(val, dict):
            return
        yield from match_object(list(pat.items()), val, binds)
        return
    if isinstance(pat, list):
        if isinstance(val, list):
            yield from match_list(pat, val, binds)
        return
    if pat == val:
        yield binds


def match_object(items, node, binds):
    if not items:
        yield binds
        return
    (key, p), rest = items[0], items[1:]
    if key == "kind":
        if kind_ok(p, node.get("kind", "")):
            if p.startswith("$"):
                binds = {**binds, p: node.get("kind")} if p not in binds else binds
            yield from match_object(rest, node, binds)
        return
    if key not in node:
        return
    for b in match(p, node[key], binds):
        yield from match_object(rest, node, b)


def match_list(pats, vals, binds):
    if not pats:
        if not vals:
            yield binds
        return
    head, rest = pats[0], pats[1:]
    if head == "...":
        for i in range(len(vals) + 1):
            yield from match_list(rest, vals[i:], binds)
        return
    if not vals:
        return
    for b in match(head, vals[0], binds):
        yield from match_list(rest, vals[1:], b)


def descendants(val):
    """The value itself, then everything below it."""
    yield val
    if isinstance(val, dict):
        for v in val.values():
            yield from descendants(v)
    elif isinstance(val, list):
        for v in val:
            yield from descendants(v)


def walk_nodes(tree, path=()):
    """Every dict that has a `kind`, with the path of kinds leading to it."""
    if isinstance(tree, dict):
        if "kind" in tree:
            yield tree, path + (tree["kind"],)
            path = path + (tree["kind"],)
        for v in tree.values():
            yield from walk_nodes(v, path)
    elif isinstance(tree, list):
        for v in tree:
            yield from walk_nodes(v, path)


def find(pattern, tree, label=""):
    out = []
    for node, path in walk_nodes(tree):
        for b in match(pattern, node, {}):
            out.append({"file": label, "kind": node["kind"], "path": "/".join(path[-4:]),
                        "bindings": {k: (v if isinstance(v, str) else v.get("name") or v.get("kind"))
                                     for k, v in b.items() if isinstance(v, (str, dict))}})
            break
    return out


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1]) as f:
        pattern = json.load(f)
    matches = []
    for path in argv[2:]:
        with open(path) as f:
            matches += find(pattern, json.load(f), path)
    json.dump({"count": len(matches), "matches": matches}, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
