#!/usr/bin/env node
// Serialize the TypeScript compiler's own AST to JSON, one file per source file.
// The TypeScript parser also parses plain JavaScript (and JSX/TSX by extension).
//
// usage: ts-ast.js TYPESCRIPT_MODULE_DIR SRC_ROOT OUT_DIR REL_PATH...
// Writes OUT_DIR/<rel>.json and prints one JSON line per file (index entry).
// Nodes are {kind, pos, end, line, text?, children[]}; `kind` is the SyntaxKind name.
// Not ESTree-shaped: the compiler API is what nixpkgs carries, and consumers that
// need ESTree can convert; none is assumed yet.
"use strict";
const fs = require("fs");
const path = require("path");
const [tsDir, root, outDir, ...rels] = process.argv.slice(2);
const ts = require(tsDir);

for (const rel of rels) {
  const entry = { file: rel, parser: "typescript-compiler-api", ok: true };
  const text = fs.readFileSync(path.join(root, rel), "utf8");
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, /*setParentNodes*/ true);
  const conv = (n) => {
    const o = {
      kind: ts.SyntaxKind[n.kind],
      pos: n.pos,
      end: n.end,
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
    };
    if (n.getChildCount(sf) === 0) o.text = n.getText(sf);
    const kids = n.getChildren(sf).map(conv);
    if (kids.length) o.children = kids;
    return o;
  };
  const diags = sf.parseDiagnostics || [];
  if (diags.length) {
    entry.ok = false;
    entry.error = ts.flattenDiagnosticMessageText(diags[0].messageText, "\n");
  }
  const dest = path.join(outDir, rel + ".json");
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, JSON.stringify(conv(sf)));
  console.log(JSON.stringify(entry));
}
