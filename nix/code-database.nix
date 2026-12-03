# code-database (concerns.yml `code-database`, PIPELINE.md stage 3 "merge"): the build
# also emits the code's structure as derivation outputs keyed on the source.
#
#   codeqlDb      the expensive one: a finalized CodeQL database, extracted INSIDE the
#                 derivation (the Nix sandbox hides the build from any outside tracer)
#   astTrees      cheap, no CodeQL: `ast`, the language's own parser, JSON
#   cstTrees      cheap: `cst`, tree-sitter, the uniform cross-language layer, S-expressions
#   syntaxTrees   joins those two (the source-only layers)
#   scipIndex     `scip`, the symbol layer, from the language's SCIP indexer
#   codeDatabase  joins every layer and writes meta.json (the lane-metrics feed): per layer
#                 the tool, version, files covered and seconds taken
#   codeqlPack    a query pack as a FIXED-OUTPUT derivation (the only network access)
#   codeqlAnalyze runs `codeql database analyze` over a cached db, writes SARIF
#
# Each layer is its own derivation, so each input busts only what it can change: a new
# query pack reruns analysis and nothing else, a new CodeQL rebuilds the db but not the
# trees or the SCIP index, a new indexer rebuilds `scip` only, a source change rebuilds all.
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

  # codeast: syn (Rust) and rnix-parser (Nix) ASTs as JSON. The crate versions recorded in
  # meta.json come from the committed Cargo.lock, so they cannot drift from what is built.
  codeast = pkgs.rustPlatform.buildRustPackage {
    pname = "codeast";
    version = "0.1.0";
    src = toolsDir + "/codeast";
    cargoLock.lockFile = toolsDir + "/codeast/Cargo.lock";
  };
  cargoLock = builtins.fromTOML (builtins.readFile (toolsDir + "/codeast/Cargo.lock"));
  crateVersion = n: (lib.findFirst (p: p.name == n) (throw "codeast Cargo.lock has no ${n}") cargoLock.package).version;

  # tree-sitter 0.25 does not match .nix files to the tree-sitter-nix grammar by its own
  # tree-sitter.json ("No language found"; the file is not accepted by the loader), so the
  # grammar source is used with a minimal tree-sitter.json in its place.
  nixGrammarSrc = pkgs.runCommand "tree-sitter-nix-grammar-src" { } ''
    cp -r --no-preserve=mode ${tsg.tree-sitter-nix.src} "$out"
    cat > "$out/tree-sitter.json" <<'JSON'
    {"grammars":[{"name":"nix","scope":"source.nix","file-types":["nix"]}],"metadata":{"version":"0.3.0"}}
    JSON
  '';

  scip-typescript = pkgs.callPackage ./pkgs/scip-typescript { };
  scip-python = pkgs.callPackage ./pkgs/scip-python { };
  # scip-python asks the interpreter's pip about installed packages
  python3-pip = pkgs.python3.withPackages (p: [ p.pip ]);

  # One entry per language (CodeQL's name where CodeQL has one). `ast`: the language's own parser where one exists,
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
      scip = {
        name = "scip-typescript";
        version = scip-typescript.version;
        inputs = [ scip-typescript pkgs.nodejs_22 ];
        cmd = "scip-typescript index --output \"$out/scip/index.scip\"";
      };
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
      scip = {
        name = "scip-python";
        version = scip-python.version;
        inputs = [ scip-python python3-pip pkgs.nodejs_22 ];
        cmd = "scip-python index . --project-name code-database --project-version 0.0.0 --output \"$out/scip/index.scip\"";
      };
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
      # scip: a SCIP indexer. `name` is what the index must report as its tool;
      # `version` is the package version, recorded in meta.json.
      scip = {
        name = "scip-go";
        version = pkgs.scip-go.version;
        inputs = [ pkgs.scip-go pkgs.go ];
        cmd = "scip-go -o \"$out/scip/index.scip\"";
      };
    };
    rust = {
      exts = [ "rs" ];
      prune = [ "target" ];
      ast = {
        name = "syn";
        version = "${crateVersion "syn"} (syn-serde ${crateVersion "syn-serde"})";
        inputs = [ ];
        cmd = "${codeast}/bin/codeast rust";
      };
      grammars = [
        { dir = "tree-sitter-rust"; src = tsg.tree-sitter-rust.src; libs.rust = tsg.tree-sitter-rust; }
      ];
      scip = {
        name = "rust-analyzer";
        version = pkgs.rust-analyzer.version;
        inputs = [ pkgs.rust-analyzer pkgs.cargo pkgs.rustc ];
        env = ''export RUST_SRC_PATH=${pkgs.rustPlatform.rustLibSrc} CARGO_HOME="$TMPDIR/cargo" CARGO_NET_OFFLINE=true'';
        cmd = "rust-analyzer scip . --output \"$out/scip/index.scip\"";
      };
      # CodeQL's Rust support (public preview in 2.21.1) takes build-mode none only.
      codeqlInputs = [ pkgs.cargo pkgs.rustc ];
      codeqlEnv = ''export RUST_SRC_PATH=${pkgs.rustPlatform.rustLibSrc} CARGO_HOME="$TMPDIR/cargo" CARGO_NET_OFFLINE=true'';
    };
    # Nix: no CodeQL extractor and no SCIP indexer; the syntax layers only.
    nix = {
      codeql = false;
      exts = [ "nix" ];
      ast = {
        name = "rnix-parser";
        version = crateVersion "rnix";
        inputs = [ ];
        cmd = "${codeast}/bin/codeast nix";
      };
      grammars = [
        { dir = "tree-sitter-nix"; src = nixGrammarSrc; libs.nix = tsg.tree-sitter-nix; }
      ];
    };
  };

  langOf =
    language:
    languages.${language} or (throw "code-database: unsupported language '${language}' (have: ${lib.concatStringsSep ", " (lib.attrNames languages)})");

  findExprs = exts: lib.concatStringsSep " -o " (map (e: "-name '*.${e}'") exts);

  # The files both the AST and the CST read: by extension, never under dependency or VCS dirs.
  listFiles = lang: ''
    mkdir -p "$TMPDIR/work"
    ( cd "$SRC" && find . \( ${lib.concatMapStringsSep " -o " (d: "-name ${d}") ([ "node_modules" ".git" "vendor" ] ++ (lang.prune or [ ]))} \) -prune -o \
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
      ] ++ (lang.codeqlInputs or [ ]) ++ buildInputs;
      passthru = { inherit language; };
      # no network: CodeQL must find everything in the closure
      buildCommand = ''
        export HOME="$TMPDIR/home"; mkdir -p "$HOME"
        ${lang.codeqlEnv or ""}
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
          --arg version "$(codeql version --format=terse)" \
          --arg build_mode ${if buildCommand == null then "none" else "traced"} \
          --arg source_sha256 "$SRC_SHA" \
          --argjson files "$files" --argjson lines_of_code "$loc" \
          --argjson seconds "$(awk -v a="$start" -v b="$end" 'BEGIN{printf "%.2f", b-a}')" \
          --argjson db_bytes "$(du -sb "$out/codeql-db" | cut -f1)" \
          '{layer:"codeql", tool:"codeql", version:$version, language:$language, build_mode:$build_mode,
            source_sha256:$source_sha256, files:$files, lines_of_code:$lines_of_code, seconds:$seconds, db_bytes:$db_bytes}' > "$out/db-meta.json"
        cat "$out/db-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  # Each layer is its own derivation, so a change to one tool rebuilds that layer only.
  # Every layer writes layer-meta.json: {layer, tool, version, files, failed, seconds}.
  # `seconds` is wall time in this build, a cost measure and not a benchmark.
  secondsOf = ''secs() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.2f", b-a}'; }'';

  astTrees =
    { src, language, name ? "ast-tree" }:
    let
      lang = langOf language;
    in
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [ pkgs.jq pkgs.findutils ] ++ lang.ast.inputs;
      buildCommand = ''
        SRC=${src}
        ${secondsOf}
        ${listFiles lang}
        mkdir -p "$out/ast"

        # the language's own parser
        t0=$(date +%s.%N)
        ${lang.ast.cmd} "$SRC" "$out/ast" $(cat "$TMPDIR/work/files.txt") > "$TMPDIR/work/ast-index.jsonl"
        t1=$(date +%s.%N)
        jq -s '.' "$TMPDIR/work/ast-index.jsonl" > "$out/ast/index.json"

        jq -n \
          --arg tool ${lib.escapeShellArg lang.ast.name} --arg version ${lib.escapeShellArg lang.ast.version} \
          --argjson seconds "$(secs "$t0" "$t1")" --slurpfile idx "$out/ast/index.json" \
          '{layer:"ast", tool:$tool, version:$version, files:($idx[0]|length), failed:($idx[0]|map(select(.ok|not))|length), seconds:$seconds}' \
          > "$out/layer-meta.json"
        cat "$out/layer-meta.json"
      '';
    };

  cstTrees =
    { src, language, name ? "cst-tree" }:
    let
      lang = langOf language;
      grammarSetup = lib.concatMapStrings (g: ''
        ln -s ${g.src} "$TMPDIR/ts/grammars/${g.dir}"
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (n: p: ''ln -s ${p}/parser "$TMPDIR/ts/lib/${n}.${dylib}"'') g.libs)}
      '') lang.grammars;
    in
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [ pkgs.tree-sitter pkgs.jq pkgs.findutils ];
      buildCommand = ''
        SRC=${src}
        ${secondsOf}
        ${listFiles lang}
        mkdir -p "$out/cst"

        # tree-sitter with the nixpkgs-built grammars. The CLI finds a grammar by
        # file type from the grammar's source dir and loads the compiled library from
        # TREE_SITTER_LIBDIR; the libs are nixpkgs' (same source, so it does not recompile).
        mkdir -p "$TMPDIR/ts/grammars" "$TMPDIR/ts/lib" "$TMPDIR/ts/home"
        ${grammarSetup}
        echo '{"parser-directories":["'"$TMPDIR/ts/grammars"'"]}' > "$TMPDIR/ts/config.json"
        export HOME="$TMPDIR/ts/home" TREE_SITTER_LIBDIR="$TMPDIR/ts/lib"
        : > "$TMPDIR/work/cst-index.jsonl"
        t0=$(date +%s.%N)
        while IFS= read -r rel; do
          mkdir -p "$out/cst/$(dirname "$rel")"
          if tree-sitter parse --config-path "$TMPDIR/ts/config.json" "$SRC/$rel" > "$out/cst/$rel.sexp" 2> "$TMPDIR/work/err"; then ok=true; else ok=false; echo "tree-sitter failed on $rel:" >&2; cat "$TMPDIR/work/err" >&2; fi
          jq -nc --arg f "$rel" --argjson ok $ok '{file:$f, parser:"tree-sitter", ok:$ok}' >> "$TMPDIR/work/cst-index.jsonl"
        done < "$TMPDIR/work/files.txt"
        t1=$(date +%s.%N)
        jq -s '.' "$TMPDIR/work/cst-index.jsonl" > "$out/cst/index.json"

        jq -n \
          --arg tool tree-sitter --arg version "$(tree-sitter --version | awk '{print $2}')" \
          --arg grammars ${lib.escapeShellArg (lib.concatMapStringsSep "," (g: g.dir) lang.grammars)} \
          --argjson seconds "$(secs "$t0" "$t1")" --slurpfile idx "$out/cst/index.json" \
          '{layer:"cst", tool:$tool, version:$version, grammars:($grammars|split(",")), files:($idx[0]|length), failed:($idx[0]|map(select(.ok|not))|length), seconds:$seconds}' \
          > "$out/layer-meta.json"
        cat "$out/layer-meta.json"
      '';
    };

  # ast and cst joined: the two source-only layers, no CodeQL.
  syntaxTrees =
    { src, language, name ? "syntax-trees" }:
    let
      ast = astTrees { inherit src language; };
      cst = cstTrees { inherit src language; };
    in
    stdenv.mkDerivation {
      name = "${name}-${language}";
      nativeBuildInputs = [ pkgs.jq pkgs.findutils ];
      passthru = { inherit language ast cst; };
      buildCommand = ''
        SRC=${src}
        ${sourceHash}
        mkdir -p "$out"
        ln -s ${ast}/ast "$out/ast"
        ln -s ${cst}/cst "$out/cst"
        jq -n --arg language ${language} --arg source_sha256 "$SRC_SHA" \
          --slurpfile ast ${ast}/layer-meta.json --slurpfile cst ${cst}/layer-meta.json \
          '{language:$language, source_sha256:$source_sha256, ast:$ast[0], cst:$cst[0]}' > "$out/syntax-meta.json"
        cat "$out/syntax-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  # scip: symbol-level index (definitions, references) from the language's SCIP indexer.
  # null where the language has no SCIP indexer (Nix).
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
        ${lang.scip.env or ""}
        ${secondsOf}
        cp -r --no-preserve=mode,ownership ${src} "$TMPDIR/source"
        cd "$TMPDIR/source"
        mkdir -p "$out/scip"
        t0=$(date +%s.%N)
        ${lang.scip.cmd}
        t1=$(date +%s.%N)
        scip print --json "$out/scip/index.scip" > "$TMPDIR/scip.json"
        # tool: what the index says it was made by (the check compares it with the indexer
        # asked for); version: the package version built here.
        jq --arg version ${lib.escapeShellArg lang.scip.version} --argjson seconds "$(secs "$t0" "$t1")" \
          '{layer:"scip", tool:.metadata.toolInfo.name, version:$version, reported_version:.metadata.toolInfo.version,
            files:((.documents // [])|length), documents:((.documents // [])|length),
            occurrences:([(.documents // [])[].occurrences // []|length]|add // 0), seconds:$seconds}' \
          "$TMPDIR/scip.json" > "$out/scip-meta.json"
        cat "$out/scip-meta.json"
      '';
    };

  # ---------------------------------------------------------------------------------
  codeDatabase =
    args@{ src, language, buildCommand ? null, ... }:
    let
      lang = langOf language;
      db = if lang.codeql or true then codeqlDb args else null;
      syntax = syntaxTrees { inherit src language; };
      scip = scipIndex { inherit src language; };
      none = reason: pkgs.writeText "no-layer.json" (builtins.toJSON { tool = null; inherit reason; });
      dbMeta = if db != null then "${db}/db-meta.json" else none "no CodeQL extractor for this language";
      scipMeta = if scip != null then "${scip}/scip-meta.json" else none "no SCIP indexer for this language";
    in
    stdenv.mkDerivation {
      name = "code-database-${language}";
      nativeBuildInputs = [ pkgs.jq pkgs.findutils ];
      passthru = { inherit language db syntax scip; };
      buildCommand = ''
        SRC=${src}
        ${sourceHash}
        mkdir -p "$out"
        ${lib.optionalString (db != null) ''ln -s ${db}/codeql-db "$out/codeql-db"''}
        ln -s ${syntax}/ast "$out/ast"
        ln -s ${syntax}/cst "$out/cst"
        ${lib.optionalString (scip != null) ''ln -s ${scip}/scip "$out/scip"''}
        # meta.json: the lane-metrics feed (PIPELINE.md "Introspection"). One entry per
        # layer: the tool and version that made it, the files it covered and the seconds
        # it took. A layer a language does not have is {tool: null, reason}.
        jq -n --arg language ${language} --arg source_sha256 "$SRC_SHA" \
          --slurpfile codeql ${dbMeta} --slurpfile scip ${scipMeta} --slurpfile syn ${syntax}/syntax-meta.json \
          '{language:$language, source_sha256:$source_sha256,
            layers:{codeql:$codeql[0], ast:$syn[0].ast, cst:$syn[0].cst, scip:$scip[0]}}' > "$out/meta.json"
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
  inherit codeql codeqlDb astTrees cstTrees syntaxTrees scipIndex codeDatabase codeqlPack codeqlAnalyze languages;
}
