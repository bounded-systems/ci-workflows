# code-database (concerns.yml `code-database`, PIPELINE.md stage 3 "merge"): the build
# also emits the code's structure as derivation outputs keyed on the source.
#
#   codeqlDb      the expensive one: a finalized CodeQL database, extracted INSIDE the
#                 derivation (the Nix sandbox hides the build from any outside tracer)
#   syntaxTrees   cheap, no CodeQL: `ast` (the language's own parser, JSON) and `cst`
#                 (tree-sitter, the uniform cross-language layer, S-expressions)
#   codeDatabase  joins the two and writes meta.json (the lane-metrics feed)
#   codeqlPack    a query pack as a FIXED-OUTPUT derivation (the only network access)
#   codeqlAnalyze runs `codeql database analyze` over a cached db, writes SARIF
#
# Three derivations, not one, so each input busts only what it can change: a new query
# pack reruns analysis and nothing else, a new CodeQL rebuilds the db but not the ASTs,
# a source change rebuilds all three.
#
# LICENCE: the CodeQL CLI is unfree (github/codeql-cli-binaries LICENSE.md). Its terms
# permit database creation during CI only for open-source codebases hosted on
# GitHub.com, unless the user holds a GitHub Advanced Security licence. See the PR.
{ pkgs }:
let
  inherit (pkgs) lib stdenv;

  # nixpkgs' codeql is the upstream zip, unpatched: its extractors and tracer are ELF
  # binaries whose interpreter is /lib64/ld-linux-*, which does not exist inside the Nix
  # build sandbox. Patch them to the store's glibc on Linux.
  codeql =
    if stdenv.isLinux then
      pkgs.codeql.overrideAttrs (old: {
        nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.autoPatchelfHook ];
        buildInputs = (old.buildInputs or [ ]) ++ [
          stdenv.cc.cc.lib
          pkgs.zlib
        ];
        autoPatchelfIgnoreMissingDeps = true;
      })
    else
      pkgs.codeql;

  dylib = if stdenv.isDarwin then "dylib" else "so";
  tsg = pkgs.tree-sitter-grammars;

  toolsDir = ../tools/code-database;

  goast = pkgs.buildGoModule {
    pname = "goast";
    version = "0.1.0";
    src = toolsDir + "/goast";
    vendorHash = null;
    # A syntax reader: no cgo, no network.
    env.CGO_ENABLED = "0";
  };

  # One entry per CodeQL language. `ast`: the language's own parser where one exists,
  # run by `cmd` (it gets SRC OUT and the relative file paths). `cst`: tree-sitter
  # grammars (a directory of grammar source plus the compiled libs nixpkgs builds).
  languages = {
    javascript-typescript = {
      dbDir = "javascript";
      exts = [ "js" "jsx" "mjs" "cjs" "ts" "tsx" "mts" "cts" ];
      ast = {
        name = "typescript-compiler-api";
        version = pkgs.typescript.version;
        inputs = [ pkgs.nodejs ];
        cmd = ''node ${toolsDir}/ts-ast.js ${pkgs.typescript}/lib/node_modules/typescript'';
      };
      grammars = [
        { dir = "tree-sitter-javascript"; src = tsg.tree-sitter-javascript.src; libs.javascript = tsg.tree-sitter-javascript; }
        {
          dir = "tree-sitter-typescript";
          src = tsg.tree-sitter-typescript.src;
          libs = { typescript = tsg.tree-sitter-typescript; tsx = tsg.tree-sitter-tsx; };
        }
      ];
    };
    python = {
      dbDir = "python";
      exts = [ "py" ];
      ast = {
        name = "python-ast";
        version = pkgs.python3.version;
        inputs = [ pkgs.python3 ];
        cmd = "python3 -I ${toolsDir}/py-ast.py";
      };
      grammars = [
        { dir = "tree-sitter-python"; src = tsg.tree-sitter-python.src; libs.python = tsg.tree-sitter-python; }
      ];
    };
    go = {
      dbDir = "go";
      exts = [ "go" ];
      ast = {
        name = "go/ast";
        version = pkgs.go.version;
        inputs = [ ];
        cmd = "${goast}/bin/goast";
      };
      grammars = [
        { dir = "tree-sitter-go"; src = tsg.tree-sitter-go.src; libs.go = tsg.tree-sitter-go; }
      ];
      # scip: a SCIP indexer, where nixpkgs has one. Only scip-go is packaged
      # (scip-typescript and scip-python are not in nixpkgs, and are not vendored here).
      scip = {
        name = "scip-go";
        version = pkgs.scip-go.version;
        inputs = [ pkgs.scip-go pkgs.go ];
        cmd = "scip-go -o \"$out/scip/index.scip\"";
      };
    };
  };

  langOf =
    language:
    languages.${language} or (throw "code-database: unsupported language '${language}' (have: ${lib.concatStringsSep ", " (lib.attrNames languages)})");

  findExprs = exts: lib.concatStringsSep " -o " (map (e: "-name '*.${e}'") exts);

  # The files both the AST and the CST read: by extension, never under dependency or VCS dirs.
  listFiles = lang: ''
    mkdir -p "$TMPDIR/work"
    ( cd "$SRC" && find . \( -name node_modules -o -name .git -o -name vendor \) -prune -o \
        -type f \( ${findExprs lang.exts} \) -print | cut -c3- | LC_ALL=C sort ) > "$TMPDIR/work/files.txt"
  '';

  sourceHash = ''
    SRC_SHA=$( cd "$SRC" && find . -type f -not -path './.git/*' | LC_ALL=C sort | xargs -d '\n' sha256sum | sha256sum | cut -d' ' -f1 )
  '';

  # ---------------------------------------------------------------------------------
  codeqlDb =
    {
      src,
      language,
      buildCommand ? null,
      name ? "codeql-db",
      # tools the build command needs on PATH (go, a C compiler, a JDK...)
      buildInputs ? [ ],
    }:
    let
      lang = langOf language;
    in
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [
        codeql
        pkgs.jq
        pkgs.unzip
        pkgs.which # the python extractor's autobuild.sh calls `which python3`
        pkgs.nodejs
        pkgs.python3
      ] ++ buildInputs;
      passthru = { inherit language; };
      # no network: CodeQL must find everything in the closure
      buildCommand = ''
        export HOME="$TMPDIR/home"; mkdir -p "$HOME"
        export _JAVA_OPTIONS="-Djava.io.tmpdir=$TMPDIR"
        export GOCACHE="$TMPDIR/gocache" GOPATH="$TMPDIR/gopath" GOFLAGS="-buildvcs=false" GOTOOLCHAIN=local
        SRC=${src}
        ${sourceHash}
        # CodeQL wants a writable source root; the copy is also what the db records.
        cp -r --no-preserve=mode,ownership "$SRC" "$TMPDIR/source"
        cd "$TMPDIR/source"

        mkdir -p "$out"
        start=$(date +%s.%N)
        codeql database create "$out/codeql-db" \
          --language=${language} --source-root=. --threads=2 \
          ${if buildCommand == null then "--build-mode=none" else "--command=${lib.escapeShellArg buildCommand}"}
        end=$(date +%s.%N)

        files=$( jq '[.languages[]? | (.files // []) | length] | add // 0' "$out/codeql-db/baseline-info.json" )
        loc=$( jq '[.languages[]? | .linesOfCode // 0] | add // 0' "$out/codeql-db/baseline-info.json" )
        jq -n \
          --arg language ${language} \
          --arg codeql_version "$(codeql version --format=terse)" \
          --arg build_mode ${if buildCommand == null then "none" else "traced"} \
          --arg source_sha256 "$SRC_SHA" \
          --argjson files_extracted "$files" --argjson lines_of_code "$loc" \
          --argjson extraction_seconds "$(python3 -c "print(round($end - $start, 2))")" \
          --argjson db_bytes "$(du -sb "$out/codeql-db" | cut -f1)" \
          '{language:$language, codeql_version:$codeql_version, build_mode:$build_mode, source_sha256:$source_sha256,
            files_extracted:$files_extracted, lines_of_code:$lines_of_code, extraction_seconds:$extraction_seconds, db_bytes:$db_bytes}' > "$out/db-meta.json"
        cat "$out/db-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  syntaxTrees =
    { src, language, name ? "syntax-trees" }:
    let
      lang = langOf language;
      grammarSetup = lib.concatMapStrings (g: ''
        ln -s ${g.src} "$TMPDIR/ts/grammars/${g.dir}"
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (n: p: ''ln -s ${p}/parser "$TMPDIR/ts/lib/${n}.${dylib}"'') g.libs)}
      '') lang.grammars;
    in
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [ pkgs.tree-sitter pkgs.jq pkgs.findutils ] ++ lang.ast.inputs;
      buildCommand = ''
        SRC=${src}
        ${sourceHash}
        ${listFiles lang}
        mkdir -p "$out/ast" "$out/cst"

        # ast: the language's own parser
        ${lang.ast.cmd} "$SRC" "$out/ast" $(cat "$TMPDIR/work/files.txt") > "$TMPDIR/work/ast-index.jsonl"
        jq -s '.' "$TMPDIR/work/ast-index.jsonl" > "$out/ast/index.json"

        # cst: tree-sitter with the nixpkgs-built grammars. The CLI finds a grammar by
        # file type from the grammar's source dir and loads the compiled library from
        # TREE_SITTER_LIBDIR; the libs are nixpkgs' (same source, so it does not recompile).
        mkdir -p "$TMPDIR/ts/grammars" "$TMPDIR/ts/lib" "$TMPDIR/ts/home"
        ${grammarSetup}
        echo '{"parser-directories":["'"$TMPDIR/ts/grammars"'"]}' > "$TMPDIR/ts/config.json"
        export HOME="$TMPDIR/ts/home" TREE_SITTER_LIBDIR="$TMPDIR/ts/lib"
        : > "$TMPDIR/work/cst-index.jsonl"
        while IFS= read -r rel; do
          mkdir -p "$out/cst/$(dirname "$rel")"
          if tree-sitter parse --config-path "$TMPDIR/ts/config.json" "$SRC/$rel" > "$out/cst/$rel.sexp" 2> "$TMPDIR/work/err"; then ok=true; else ok=false; fi
          jq -nc --arg f "$rel" --argjson ok $ok '{file:$f, parser:"tree-sitter", ok:$ok}' >> "$TMPDIR/work/cst-index.jsonl"
        done < "$TMPDIR/work/files.txt"
        jq -s '.' "$TMPDIR/work/cst-index.jsonl" > "$out/cst/index.json"

        jq -n \
          --arg language ${language} --arg source_sha256 "$SRC_SHA" \
          --arg ast_parser ${lib.escapeShellArg lang.ast.name} --arg ast_parser_version ${lib.escapeShellArg lang.ast.version} \
          --arg cst_parser tree-sitter --arg cst_parser_version "$(tree-sitter --version | awk '{print $2}')" \
          --slurpfile ast "$out/ast/index.json" --slurpfile cst "$out/cst/index.json" \
          '{language:$language, source_sha256:$source_sha256,
            ast:{parser:$ast_parser, version:$ast_parser_version, files:($ast[0]|length), failed:($ast[0]|map(select(.ok|not))|length)},
            cst:{parser:$cst_parser, version:$cst_parser_version, files:($cst[0]|length), failed:($cst[0]|map(select(.ok|not))|length)}}' \
          > "$out/syntax-meta.json"
        cat "$out/syntax-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  # scip: symbol-level index (definitions, references) from the language's SCIP indexer.
  # null where nixpkgs has none.
  scipIndex =
    { src, language, name ? "scip-index" }:
    let
      lang = langOf language;
    in
    if !(lang ? scip) then null else
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [ pkgs.scip pkgs.jq ] ++ lang.scip.inputs;
      buildCommand = ''
        export HOME="$TMPDIR/home"; mkdir -p "$HOME"
        export GOCACHE="$TMPDIR/gocache" GOPATH="$TMPDIR/gopath" GOFLAGS="-buildvcs=false" GOTOOLCHAIN=local
        cp -r --no-preserve=mode,ownership ${src} "$TMPDIR/source"
        cd "$TMPDIR/source"
        mkdir -p "$out/scip"
        ${lang.scip.cmd}
        scip print --json "$out/scip/index.scip" > "$TMPDIR/scip.json"
        jq '{tool:.metadata.toolInfo.name, version:.metadata.toolInfo.version, documents:(.documents|length),
             occurrences:([.documents[].occurrences|length]|add)}' "$TMPDIR/scip.json" > "$out/scip-meta.json"
        cat "$out/scip-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  codeDatabase =
    args@{ src, language, buildCommand ? null, ... }:
    let
      db = codeqlDb args;
      syntax = syntaxTrees { inherit src language; };
      scip = scipIndex { inherit src language; };
    in
    stdenv.mkDerivation {
      name = "code-database-${language}";
      nativeBuildInputs = [ pkgs.jq ];
      passthru = { inherit language db syntax scip; };
      buildCommand = ''
        mkdir -p "$out"
        ln -s ${db}/codeql-db "$out/codeql-db"
        ln -s ${syntax}/ast "$out/ast"
        ln -s ${syntax}/cst "$out/cst"
        # meta.json: the lane-metrics feed (PIPELINE.md "Introspection"). `ast.parser` and
        # `ast.version` say which parser produced `ast`.
        ${lib.optionalString (scip != null) ''ln -s ${scip}/scip "$out/scip"''}
        jq -s '.[0] + {ast: .[1].ast, cst: .[1].cst, scip: .[2]}' ${db}/db-meta.json ${syntax}/syntax-meta.json \
          ${if scip != null then "${scip}/scip-meta.json" else pkgs.writeText "no-scip.json" (builtins.toJSON { tool = null; reason = "no SCIP indexer for this language in nixpkgs"; })} > "$out/meta.json"
        ln -s meta.json "$out/metrics.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  # A query pack set as a fixed-output derivation: `codeql pack download` runs here, with
  # network, and nowhere else. `hash` is the hash of the downloaded package cache, so a
  # pack bump is a hash change here and a re-run of codeqlAnalyze, not of codeqlDb.
  codeqlPack =
    {
      name,
      packs, # e.g. [ "codeql/javascript-queries@1.5.3" ]
      hash,
    }:
    stdenv.mkDerivation {
      name = "codeql-packs-${name}";
      nativeBuildInputs = [ codeql pkgs.cacert ];
      outputHashMode = "recursive";
      outputHashAlgo = "sha256";
      outputHash = hash;
      SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      buildCommand = ''
        export HOME="$TMPDIR/home"; mkdir -p "$HOME"
        export _JAVA_OPTIONS="-Djava.io.tmpdir=$TMPDIR"
        mkdir -p "$out/packages"
        codeql pack download --dir="$out/packages" ${lib.escapeShellArgs packs}
      '';
    };

  codeqlAnalyze =
    {
      db, # a codeqlDb or codeDatabase derivation
      queries, # [ "codeql/javascript-queries:Security/CWE-078/CommandInjection.ql" ]
      packs, # a codeqlPack derivation
      name ? "codeql-analysis",
    }:
    let
      # a codeDatabase carries its codeqlDb as `.db`
      dbDir = "${db.db or db}";
    in
    stdenv.mkDerivation {
      name = "${name}-${db.language or "db"}";
      nativeBuildInputs = [ codeql pkgs.jq pkgs.nodejs pkgs.python3 ];
      buildCommand = ''
        export HOME="$TMPDIR/home"; mkdir -p "$HOME"
        export _JAVA_OPTIONS="-Djava.io.tmpdir=$TMPDIR"
        # analyze writes into the db (results/, caches) and into the pack cache: use copies.
        cp -r --no-preserve=mode,ownership ${dbDir}/codeql-db "$TMPDIR/db"
        mkdir -p "$TMPDIR/cc"
        cp -r --no-preserve=mode,ownership ${packs}/packages "$TMPDIR/cc/packages"
        mkdir -p "$out"
        start=$(date +%s)
        codeql database analyze "$TMPDIR/db" ${lib.escapeShellArgs queries} \
          --common-caches="$TMPDIR/cc" --threads=2 --ram=3000 \
          --format=sarif-latest --output="$out/results.sarif"
        end=$(date +%s)
        jq -n --argjson secs "$((end - start))" \
          --slurpfile s "$out/results.sarif" \
          '{analysis_seconds:$secs, results:([$s[0].runs[].results[]?] | length),
            rules:([$s[0].runs[].results[]?.ruleId] | unique)}' > "$out/summary.json"
        cat "$out/summary.json"
      '';
    };
in
{
  inherit codeql codeqlDb syntaxTrees scipIndex codeDatabase codeqlPack codeqlAnalyze languages;
}
