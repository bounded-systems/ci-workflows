{
  # Local reproducibility face of the CI test suite (ci-workflows#1).
  #
  # `nix flake check` runs EXACTLY the scripts self-test runs — one test suite, two
  # runners. CI itself never installs Nix: the lane's leanness (nothing to install
  # beyond one digest-pinned binary) is a feature, and every test here is stdlib-only
  # Python precisely so both runners agree byte-for-byte. Determinism is enforced by
  # the golden tests, not by the environment; the flake just pins a Python to run
  # them with.
  #
  # THAT PARITY IS THE POINT, SO IT IS LOAD-BEARING: a test that runs in only one
  # runner is a test whose local result cannot be trusted, which is worse than not
  # having it locally at all. When self-test gains a script, add it here in the same
  # change. `test/` should have no file that neither runner executes.
  #
  # flake.lock: generate once with `nix flake lock` on a machine with Nix — the
  # session that authored this had none. Until it is committed, the nixpkgs input
  # below floats within the release branch; the goldens are what hold either way.
  description = "bounded-systems/ci-workflows — converter tests, locally reproducible";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.05";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});

      # code-database (nix/code-database.nix). CodeQL is unfree, so this nixpkgs allows
      # that ONE package and nothing else; the rest of the flake keeps legacyPackages.
      cdb = system:
        import ./nix/code-database.nix {
          pkgs = import nixpkgs {
            inherit system;
            config.allowUnfreePredicate = p: builtins.elem (nixpkgs.lib.getName p) [ "codeql" ];
          };
        };

      # Query packs, pinned as fixed-output derivations, versions matching CodeQL CLI
      # 2.21.1 (the github/codeql tag codeql-cli/v2.21.1). The hash is of the downloaded
      # package cache; bumping a pack is a version and hash change here.
      packsFor = system:
        let c = cdb system; in {
          javascript = c.codeqlPack {
            name = "javascript";
            packs = [ "codeql/javascript-queries@1.5.3" ];
            hash = "sha256-daKXk7C/1Ygb9ZFHNbJ9DDObCIS7dFFKy6xZZniTsAI=";
          };
          python = c.codeqlPack {
            name = "python";
            packs = [ "codeql/python-queries@1.4.7" ];
            hash = "sha256-qLIJem81BZ8nnszpX5bTl+WDoptEhxVa2DGCYKJ8aE4=";
          };
        };

      fixtures = self + "/test/fixtures/code-database";
      codeDatabaseChecks = system:
        let
          c = cdb system;
          pkgs = nixpkgs.legacyPackages.${system};
          check = name: deps: script:
            pkgs.runCommand name { nativeBuildInputs = [ pkgs.python3 ]; } ''
              ${script}
              touch $out
            '';
          chk = "${pkgs.python3}/bin/python3 ${self}/test/check_code_database.py";
          syntax = language: src: min: parser:
            let s = c.syntaxTrees { inherit src language; };
            in check "code-database-syntax-${language}" [ s ] "${chk} syntax ${s} ${language} ${toString min} ${parser}";
          linux = nixpkgs.legacyPackages.${system}.stdenv.isLinux;
          packs = packsFor system;
          # codeql: "codeql" or "none" (no extractor for the language, Nix)
          db = language: src: min: scipTool: codeql: extra:
            let d = c.codeDatabase ({ inherit src language; } // extra);
            in { inherit d; check = check "code-database-db-${language}" [ d ] "${chk} db ${d} ${language} ${toString min} ${scipTool} ${codeql}"; };
          scip = language: src: tool:
            let s = c.scipIndex { inherit src language; };
            in check "code-database-scip-${language}" [ s ] "${chk} scip ${s} ${tool}";
          tsDb = db "javascript-typescript" (fixtures + "/ts") 4 "scip-typescript" "codeql" { };
          pyDb = db "python" (fixtures + "/py") 3 "scip-python" "codeql" { };
          goDb = db "go" (fixtures + "/go") 2 "scip-go" "codeql" { buildCommand = "go build ./..."; buildInputs = [ pkgs.go ]; };
          rsDb = db "rust" (fixtures + "/rs") 3 "rust-analyzer" "codeql" { };
          nixDb = db "nix" (fixtures + "/nix") 2 "none" "none" { };
          analyze = d: pack: queries: rule: files:
            let a = c.codeqlAnalyze { db = d; packs = pack; inherit queries; };
            in check "code-database-analyze-${d.language}" [ a ] "${chk} sarif ${a}/results.sarif ${rule} ${files}";
        in
        # tree-sitter + native parsers need no CodeQL: they run on every system.
        {
          code-database-syntax-ts = syntax "javascript-typescript" (fixtures + "/ts") 4 "typescript-compiler-api";
          code-database-syntax-py = syntax "python" (fixtures + "/py") 4 "python-ast";
          code-database-syntax-go = syntax "go" (fixtures + "/go") 2 "go/ast";
          code-database-syntax-rs = syntax "rust" (fixtures + "/rs") 3 "syn";
          code-database-syntax-nix = syntax "nix" (fixtures + "/nix") 2 "rnix-parser";
          # scip: scip-go and rust-analyzer are nixpkgs'; scip-typescript and scip-python
          # are packaged here (nix/pkgs).
          code-database-scip-go = scip "go" (fixtures + "/go") "scip-go";
          code-database-scip-ts = scip "javascript-typescript" (fixtures + "/ts") "scip-typescript";
          code-database-scip-py = scip "python" (fixtures + "/py") "scip-python";
          code-database-scip-rs = scip "rust" (fixtures + "/rs") "rust-analyzer";
          # Nix has no CodeQL and no SCIP: the join still builds, with those layers null.
          code-database-db-nix = nixDb.check;
        }
        # The CodeQL half is Linux-only: its tracer and extractors are Linux-first and the
        # Linux CI runner is the proof.
        // nixpkgs.lib.optionalAttrs linux {
          code-database-db-ts = tsDb.check;
          code-database-db-py = pyDb.check;
          code-database-db-go = goDb.check;
          code-database-db-rs = rsDb.check;
          code-database-analyze-ts = analyze tsDb.d packs.javascript
            [ "codeql/javascript-queries:Security/CWE-078/CommandInjection.ql" ]
            "js/command-line-injection" "server.ts shell.ts";
          code-database-analyze-py = analyze pyDb.d packs.python
            [ "codeql/python-queries:Security/CWE-078/CommandInjection.ql" ]
            "py/command-line-injection" "app.py shell.py";
        };
    in
    {
      # lib.<system>.{codeDatabase, codeqlAnalyze, codeqlPack, codeqlDb, syntaxTrees}:
      # per system because the derivations they build are.
      lib = nixpkgs.lib.genAttrs systems (s:
        let c = cdb s; in {
          inherit (c) codeDatabase codeqlAnalyze codeqlPack codeqlDb syntaxTrees;
          packs = packsFor s;
        });

      checks = nixpkgs.lib.mapAttrs (s: base: base // codeDatabaseChecks s) (forAll (pkgs: {
        # Mirrors self-test's `converter` job, step for step. git on PATH for the
        # posture suite only: its Discovery tests run the workflow's `git ls-files`
        # target discovery against synthesized repos (offline — init/add only), the
        # same shape as env-record borrowing nodejs below.
        converter = pkgs.runCommand "converter-tests" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/test_converter.py
          ${pkgs.python3}/bin/python3 test/check_embed_sync.py
          PATH=${pkgs.gitMinimal}/bin:$PATH ${pkgs.python3}/bin/python3 test/test_scan_posture.py
          ${pkgs.python3}/bin/python3 test/test_lane_posture.py
          ${pkgs.python3}/bin/python3 test/test_nix_scan_posture.py
          ${pkgs.python3}/bin/python3 test/test_nix_scan_missing_output.py
          touch $out
        '';

        # Mirrors self-test's iac-scan posture step. Its own derivation (not a line in
        # `converter`) so it is not gated behind earlier scripts in that chain. git for
        # the target-discovery tests (offline: init/add only); the test hands its own
        # interpreter's directory to the step, since the triage step runs python3.
        iac-scan-posture = pkgs.runCommand "iac-scan-posture" { } ''
          cd ${self}
          PATH=${pkgs.gitMinimal}/bin:$PATH ${pkgs.python3}/bin/python3 test/test_iac_scan_posture.py
          touch $out
        '';

        # Mirrors self-test's org-sweep posture step. Its own derivation, like iac-scan's.
        # The triage step runs python3, which the test hands to the step from its own interpreter.
        org-sweep-posture = pkgs.runCommand "org-sweep-posture" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/test_org_sweep_posture.py
          touch $out
        '';

        # Mirrors self-test's lane-metrics and facto-loader steps: the record shape and parsers over
        # stored lane-raw fixtures, that the stamp steps derive nothing and never decide a lane's
        # result, and the facto BulkUpsert body built from the same fixtures.
        lane-metrics = pkgs.runCommand "lane-metrics" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/test_lane_metrics.py
          ${pkgs.python3}/bin/python3 test/test_facto_load.py
          touch $out
        '';

        # Mirrors self-test's `env-check-digest` job. Separate derivation because it
        # guards a different lane: a red here means env-check-drift would misfire on
        # every ADOPTING repo (their correctly-vendored copies measured against a stale
        # constant), not that the scan lane is broken.
        env-check-digest = pkgs.runCommand "env-check-digest" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/check_env_check_digest.py
          touch $out
        '';

        # Mirrors self-test's `env-record` job — a third lane again: a red here means
        # env-record would misjudge every adopting repo's checked-in record.
        #
        # THE ONE DERIVATION THAT IS NOT PYTHON-ONLY, deliberately. The lane under test
        # runs the caller's vendored cloud-env-check.mjs to recompute a digest, so a
        # test that stubbed node would be checking a reimplementation of the thing that
        # matters instead of the thing itself — the same mistake test_scan_posture.py
        # documents about failing to reproduce `bash -e`. What is load-bearing above is
        # the PARITY rule, not the language: this runs in both runners, which is what
        # makes a local result trustworthy.
        env-record = pkgs.runCommand "env-record" { } ''
          cd ${self}
          PATH=${pkgs.nodejs}/bin:$PATH ${pkgs.python3}/bin/python3 test/test_env_record.py
          touch $out
        '';

        # Mirrors the SHAPE half of self-test's `template-pins` job. The other half of
        # that job — resolving each SHA with `git cat-file -e` — deliberately has no
        # entry here and cannot have one: this derivation is a store path with no .git
        # and no network, so resolution is impossible by construction, not merely
        # unimplemented.
        #
        # That is the one sanctioned exception to the parity rule above, and it is
        # recorded rather than silent. The rule's purpose — no test whose local result
        # is untrustworthy — is intact: everything runnable offline runs in both
        # runners, and the CI-only half is a strictly additional check, never a
        # substitute for one that runs here.
        template-pins = pkgs.runCommand "template-pins" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/check_template_pins.py
          touch $out
        '';

        # The same split as template-pins, one lane over. The caller-pin
        # reconciler's extraction and classification are pure and run here; the
        # census needs the network and the org, so it runs only in
        # caller-pins.yml. The offline half carries the load-bearing rule — a
        # stale pin is a VALID commit, so "resolves" and "current" are different
        # questions, and "cannot tell" must never be reported as "behind".
        caller-pins = pkgs.runCommand "caller-pins" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/test_caller_pins.py
          touch $out
        '';

        # The concerns census's classification (MISSING / DUPLICATE / BUILD-IN-PR)
        # over synthetic workflow text. Pure and offline, like caller-pins above.
        concerns-census = pkgs.runCommand "concerns-census" { } ''
          cd ${self}
          ${pkgs.python3}/bin/python3 test/test_concerns_census.py
          touch $out
        '';
      }));

      devShells = forAll (pkgs: {
        default = pkgs.mkShell { packages = [ pkgs.python3 ]; };
      });
    };
}
