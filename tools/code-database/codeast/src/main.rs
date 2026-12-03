//! Native ASTs as JSON, one file per source file.
//!
//! usage: codeast rust|nix SRC_ROOT OUT_DIR REL_PATH...
//!
//! Writes OUT_DIR/<rel>.json and prints one JSON line per file (index entry):
//! {"file", "parser", "ok"}. Exit status is 0 even when a file does not
//! parse: the failure is the entry's `ok: false`, and the check refuses it.
//!
//! rust: the `syn` crate's tree, serialized by `syn-serde` (the `syn::File` as JSON).
//! nix:  the `rnix` (rnix-parser) concrete syntax tree, walked here into
//!       {kind, start, end, text?, children[]}. rnix keeps every token, so this is
//!       lossless; the typed `rnix::ast` view is not applied.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use serde_json::{json, Value};

fn rust_ast(text: &str) -> Result<String, String> {
    let file = syn::parse_file(text).map_err(|e| e.to_string())?;
    Ok(syn_serde::json::to_string_pretty(&file))
}

fn nix_node(node: &rnix::SyntaxNode) -> Value {
    let mut kids: Vec<Value> = Vec::new();
    for el in node.children_with_tokens() {
        match el {
            rnix::NodeOrToken::Node(n) => kids.push(nix_node(&n)),
            rnix::NodeOrToken::Token(t) => {
                let r = t.text_range();
                kids.push(json!({
                    "kind": format!("{:?}", t.kind()),
                    "start": u32::from(r.start()),
                    "end": u32::from(r.end()),
                    "text": t.text(),
                }));
            }
        }
    }
    let r = node.text_range();
    json!({
        "kind": format!("{:?}", node.kind()),
        "start": u32::from(r.start()),
        "end": u32::from(r.end()),
        "children": kids,
    })
}

fn nix_ast(text: &str) -> Result<String, String> {
    let parse = rnix::Root::parse(text);
    if let Some(e) = parse.errors().first() {
        return Err(e.to_string());
    }
    serde_json::to_string(&nix_node(&parse.syntax())).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: codeast rust|nix SRC_ROOT OUT_DIR REL_PATH...");
        return ExitCode::from(2);
    }
    let (lang, root, out) = (args[1].as_str(), &args[2], &args[3]);
    let (parser, parse): (&str, fn(&str) -> Result<String, String>) = match lang {
        "rust" => ("syn", rust_ast),
        "nix" => ("rnix-parser", nix_ast),
        _ => {
            eprintln!("codeast: unknown language {lang}");
            return ExitCode::from(2);
        }
    };
    for rel in &args[4..] {
        let mut entry = json!({"file": rel, "parser": parser, "ok": true});
        let result = fs::read_to_string(Path::new(root).join(rel))
            .map_err(|e| e.to_string())
            .and_then(|t| parse(&t));
        match result {
            Ok(js) => {
                let dest = Path::new(out).join(format!("{rel}.json"));
                if let Some(dir) = dest.parent() {
                    fs::create_dir_all(dir).expect("create output dir");
                }
                fs::write(&dest, js).expect("write ast");
            }
            Err(e) => {
                entry["ok"] = json!(false);
                entry["error"] = json!(e);
            }
        }
        println!("{entry}");
    }
    ExitCode::SUCCESS
}
