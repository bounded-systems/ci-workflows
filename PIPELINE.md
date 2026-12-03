# The pipeline

This is the one place that says which checks run where, for every repo in
bounded-systems (and, as they adopt, bdelanghe). It was decided with Bobby on
2026-12-02. Security came first, but the same machinery serves every concern: a
pinned tool, a stage, one owner, and findings recorded as facts. Licensing, quality,
accessibility, performance, reliability and cost run through it the same way.

## Where this is kept

- **Here, in code.** This file is the spec. [`concerns.yml`](concerns.yml) is the
  same spec as data: each concern with its stage, domain and one owner. A test keeps
  the two naming the same concerns and stages. Changes are reviewed PRs.
- **The census.** `tools/caller-pins.py --concerns` (scheduled in `caller-pins.yml`)
  measures how far each repo is from the spec.
- **facto, graph `research`.** facto holds the reasoning, the findings and the work:
  - the hub note is `research:note:security-pipeline-hub-2026-12-02`;
  - `concept:*` vertices hold world and in-house examples;
  - `todo:security:*` vertices hold the open work.

## Rules

1. **One line through the pipeline.** A change meets the stages below in order. Each
   stage gates the next. Nothing skips ahead, and nothing runs out of order.
2. **One owner per concern.** Every concern has exactly one lane or tool that answers
   for it, at one stage. A second tool on the same concern is a duplicate to retire,
   not extra safety. The census reports duplicates.
3. **PR CI is static analysis only.** No build, no deploy, and no network beyond
   fetching pinned tools and advisory data. Anything that needs a build waits for
   `merge`.
4. **Tools are pinned binaries, not actions.** Each lane installs a release binary
   pinned by version and sha256 and checked against upstream checksums or
   attestations. The only `uses:` are first-party `actions/*` pinned by full SHA. No
   third-party actions, no vendor accounts, no installed Apps.
5. **Fail closed.** Only findings can be downgraded, by `report-only` with a dated
   `grace-expires`. A tool failure, an empty target list, or an expired or malformed
   grace date fails hard. A lane that could not run is never green.
6. **Findings go to facto.** Every lane's results become graph facts (see "ASPM").
   The CI log is not the record.
7. **No Dependabot, no Renovate.** Updates come from edit tools run by the fleet, and
   cake opens and merges the PRs (see "Dependency updates").
8. **Dependencies come through the mirror.** A package version is checked once, when
   it is admitted, and builds resolve only from the mirror (see `intake`).
9. **The pipeline and its decisions are measured.** Each lane has a time budget, and
   every run records its duration, files read, findings and cache hit. Every decision
   about the pipeline records the metric it should move and gets reviewed against it
   (see "Introspection").
10. **Lockfiles are written by CI.** A person or agent edits the manifest. The intake
    lane resolves it against the mirror, writes the lockfile, commits it signed and
    attests it. A lockfile without that attestation is a finding (see "Lockfiles").
11. **Generated outputs are derivations, not commits.** SBOMs, parsed lockfiles,
    scan reports and dependency trees are outputs of a derivation keyed on their
    inputs. They live in the cache and facto, never in the repo. The lockfile is the
    one generated file that is committed, because it is an input (a pin), not a
    report.
12. **No installs during development.** A dev shell gets dependencies prebuilt from
    the cache, built from the same lockfile CI uses. Nobody runs `npm install`,
    `cargo fetch` or `deno install` locally (see "Development without installs").

## Stages

| # | Stage | Trigger | Gate | Runs |
|---|---|---|---|---|
| 0 | `intake` | a new dependency version is requested | admits it to the mirror | scan, cooldown, provenance |
| 1 | `push` | `git push` from a fleet machine | blocks the push | secrets only |
| 2 | `pr` | pull request (org ruleset `required-baseline`) | required check | static lanes |
| 3 | `merge` | push to `main` | blocks release, not merge | re-check, build, artifact scans |
| 4 | `staging` | release deployed to staging | blocks promotion | running-app tests |
| 5 | `live` | after staging promotion | alerts | live-account posture |
| 6 | `runtime` | continuously, in production | alerts | heartbeats, logs, audit |
| 7 | `scheduled` | cron | alerts | org sweep, outside view, ASPM, pipeline metrics |

### 0. intake: the mirror

A dependency is checked when it is admitted, not on every build that uses it. The
mirror (the local crate mirror, the Nix binary cache, an npm registry proxy) admits a
version only when all of these hold:

- it is pinned to an exact version and hash;
- it passes osv and the OpenSSF malicious-package feed;
- its release is older than the cooldown;
- its provenance checks out where the registry publishes it.

Builds and lockfiles resolve only from the mirror, so a lockfile entry that points
anywhere else is a finding (`lockfile-integrity`). The mirror is also the build
cache: a package is fetched from upstream once and reused by every repo and runner.

Intake also writes lockfiles. When a manifest changes, the intake lane resolves it
against the mirror, commits the lockfile as the CI identity (signed) and attests it
with `actions/attest-build-provenance`. The attestation subject is the lockfile's
blob hash.

Concerns: `dependency-admission`, `lockfile-provenance`.

### 1. push: the gateway

Secrets are the one concern worth stopping before a push. Once they reach a remote
they must be rotated, whatever happens next. `hooksmith` runs pinned gitleaks, the
same version as `code-scan`, over only the commits being pushed (hooksmith#157). It
is installed as a global `core.hooksPath` shim on every fleet machine. It is a
backstop: `--no-verify`, the web UI and unconfigured machines bypass it, so the
owner of `committed-secrets` stays `code-scan` at `pr`. GitHub push protection
covers public repos as well.

The gateway is only as good as the paths that go through it. Fleet tools that push
with hooks disabled (`hook-bypass`) have to call it themselves. Commits are signed
where they are made (`commit-signing`), so an unsigned commit is refused at the
push instead of found at merge.

Concerns: `secrets-at-push`, `hook-bypass`, `commit-signing`.

### 2. pr: static analysis

Run by `bounded-systems/.github` `required-baseline.yml`, which org ruleset
21805316 injects into every repo's PRs. Since 2026-12-03 (.github#423) it calls the
lanes in this repo:

| Lane | Tools | Concerns |
|---|---|---|
| `sbom-scan.yml` | Syft SBOM, then osv-scanner | `dependency-vulnerabilities`, `licenses` |
| `code-scan.yml` | gitleaks, Semgrep `p/default`, zizmor (offline), actionlint | `committed-secrets`, `code-bug-patterns`, `workflow-security`, `workflow-syntax` |
| `iac-scan.yml` | Trivy config, TFLint | `iac-misconfiguration` (only when the repo has `*.tf`) |
| `nix-scan.yml` | `nix eval` to the .drv, sbomnix + vulnxscan `--buildtime` | `nix-inputs` (asserts nothing was built) |
| `actionlint` | actionlint (repo-standard) | `workflow-syntax` |

Org-wide grace: `report-only` until 2027-03-01, one constant in `required-baseline`.
After that date, findings fail PRs. The baseline does not yet call `nix-scan` for
repos with a `flake.nix`.

The static scans still to add are each a planned concern in `concerns.yml`, with
its intended tool:

- reachability: govulncheck, osv call analysis;
- lockfile integrity: lockfile-lint, cargo-deny sources;
- dependency policy: cargo-deny bans;
- shellcheck;
- hadolint;
- statix + deadnix;
- per-language lint and type checks;
- static accessibility linting.

Concerns: `vulnerable-code-reachability`, `lockfile-integrity`, `dependency-policy`, `shell-scripts`, `container-files`, `nix-lint`, `lint-and-types`, `static-accessibility`, `syntax-trees`.

Being retired as duplicates:

- `osv-scan.yml` and `templates/deps.yml`, both deprecated, with 64 callers to
  remove once the org sweep owns the weekly rescan;
- the baseline's old inline OSV and `dependency-review` jobs, already removed;
- `repo-standard.yml`'s own OSV and `dependency-review` jobs;
- CodeQL default setup at `pr`, approved by Bobby on 2026-12-02 now that Semgrep
  runs on every PR. Done 2026-12-03: the source was org code-security configuration
  17 ("GitHub recommended"); every repo moved to configuration 306652, which is the
  same with CodeQL default setup off. CodeQL is not dropped: its deeper,
  cross-function analysis comes back weekly as `code-dataflow` at `scheduled`.

### 3. merge: safe to build, then build

On a push to `main`, the merge stage:

1. reruns the static lanes on the merge sha if the PR's results are stale;
2. builds;
3. scans what the build produced;
4. attests the build's provenance.

It never deploys and never merges anything. A red `main` blocks the next release, not
the merge.

The build-time closure is already scanned at `pr`; the runtime closure needs the
build. `tofu-plan` is plan only, reviewed, and never applied here. Fuzzing is
time-boxed, parsers first. Benchmarks compare against the previous `main`.

Merge also builds each repo's dependency closure from its lockfile and pushes it to
the binary cache. Dev shells use that closure (`dev-environment`).

The build is also when the code's structure is cheapest to capture
(`code-database`). The compiler already parses everything, so a CodeQL database is
extracted during that build (CodeQL reads source as the compiler sees it; it
cannot analyze a finished binary). In a Nix build the extraction runs inside the
build derivation itself, because the sandbox hides the compiler from anything
outside it. The build emits four layers, each a derivation output keyed on the
source:

| Output | What it is | Made by |
|---|---|---|
| **codeql-db** | data flow and control flow | CodeQL, wrapping the compiler |
| **ast** | the language's own tree, accurate | the native parser: `syn` (Rust, through `syn-serde`), Python `ast`, `go/ast` + `go/types`, the TypeScript compiler or oxc (ESTree), `rnix-parser` (Nix); tree-sitter only where none exists |
| **cst** | one uniform tree across languages | tree-sitter, typed by each grammar's `node-types.json` |
| **scip** | symbols: definitions, references, implementations | scip-typescript, scip-python, scip-go, `rust-analyzer scip` |

`metrics.json` beside them records which parser and version made each layer, the
files read and the time taken. The weekly `code-dataflow` queries, Semgrep and facto
read these outputs instead of parsing again, and a new query pack reruns over every
cached database without a rebuild. Only `scip`, the findings and the metrics are
loaded into facto (`code-graph`, below); the trees stay in the binary cache and are
read on demand.

SCIP is the default cross-language layer because it is a published schema with
maintained indexers. The other forms are not ruled out: each is an experiment (see
"Code structure: what needs a build, and how often").

A deploy is not part of merge. It is a separate dispatched run that mints a
short-lived token only after a passkey ceremony (`deploy-authorization`).

Concerns: `build`, `runtime-closure`, `image`, `build-provenance`, `tofu-plan`, `fuzzing`, `benchmarks`, `dev-environment`, `code-database`, `code-graph`, `deploy-authorization`.

### 4. staging: the running app

These run after a release deploys to staging, and a finding blocks promotion:

- DAST (ZAP baseline, nuclei);
- API testing (schemathesis against the published OpenAPI);
- accessibility on the rendered pages (axe, plus the accessibility tree Allie
  reads);
- a smoke load with latency budgets.

Concerns: `dast`, `api-security`, `a11y-runtime`, `load`.

### 5. live: real accounts

After promotion, posture checks run against the real accounts: Cloudflare, the GitHub
org's settings and rulesets, and Neon. They are read-only and raise alerts. Rulesets
are deployed as code, so any drift between the declared and live settings is a
finding.

Secrets are part of the live accounts. Each one is minted by an agent from
1Password, never printed, and carries an owner and a rotation date. A deploy that
names a secret its environment lacks is caught before it runs (`secret-provisioning`).

Concerns: `cloud-posture`, `saas-posture`, `secret-provisioning`.

### 6. runtime: production, observed while it runs

The 2026-12-02 Tatami outage was days of failing background passes. They were
visible in the Worker logs, and nobody was told. Runtime is where that is caught:

- **Heartbeats.** A service pings the deadman Worker after each healthy pass, and
  silence alerts. Tatami was first (infra#1040).
- **Production logs.** Worker and host logs go into the OTel collector, which alerts
  on the error rate and on new error signatures.
- **Audit logs.** The GitHub org audit log, the Cloudflare audit log and broker grant
  use are watched for unexpected actors and permission changes.
- **Runtime threats.** Process and file events are watched on the hosts that run
  agents.

Concerns: `liveness`, `production-logs`, `audit-logs`, `runtime-threats`.

### 7. scheduled: outside view and over everything

- **Org sweep.** osv-scanner, gitleaks and zizmor run weekly over every org repo,
  including idle repos no PR touches. A ruleset workflow runs only on PRs, so this
  is the only thing that rescans those. `org-sweep.yml` (ci-workflows#66) runs
  Tuesdays; its first run (2026-12-03) scanned 91 repos in about 1m43s.
- **Code dataflow.** CodeQL's interprocedural taint tracking (user input reaching a
  query, a shell or a path across functions and files) finds what Semgrep's
  single-file patterns miss. It is too slow for `pr` (minutes, and a build for
  compiled languages), so it runs weekly and its findings go to facto.
- **Attack surface (EASM).** What the internet sees: DNS, hosts, open services and
  certificates (subfinder, httpx, nuclei).
- **Repo posture.** OpenSSF Scorecard over every repo.
- **Freshness.** The updater proposes dependency bumps, and cake lands them.
- **Links, pipeline performance, CI cost, flaky tests.** See below.
- **ASPM.** See below.

Concerns: `org-sweep`, `decision-review`, `code-dataflow`, `attack-surface`, `repo-posture`, `dependency-freshness`, `broken-links`, `pipeline-performance`, `ci-cost`, `flaky-tests`, `findings-posture`.

### Personal repos

User-owned repos cannot have an org ruleset or a merge queue, so the stages adapt:

- **`pr`** is a caller the repo opts into: `.github/workflows/baseline.yml` on
  `pull_request`, with `concurrency: {group: baseline-<pr number>,
  cancel-in-progress: true}`, that `uses:` this repo's `baseline.yml` at one SHA.
  `baseline.yml` calls the lanes by local path, so that one pin pins them all. It is
  report-only and never a required check. It runs `sbom-scan` (public repos only),
  `code-scan`, `iac-scan` (when the repo has `*.tf`) and `nix-scan` (when the PR touches
  `*.nix` or `flake.lock`).
- **`merge`** is post-merge: with no queue, nothing runs before the merge sha exists,
  so the merge stage runs on `push` to `main` and reports only. It cannot block.
- **Existing PR test jobs stay where they are.** The baseline is added beside them, not
  in place of them.

## ASPM: the layer over everything

Application security posture management collects every scanner's findings into one
deduplicated inventory per application. It ranks them by exposure and tracks each
finding to its fix.

- **Commercial examples:** ArmorCode, Apiiro, Cycode, OX Security, Legit Security,
  Jit, Aikido, Snyk AppRisk, Wiz Code, Phoenix Security, Kondukto.
- **Open-source examples:** OWASP DefectDojo (finding import and deduplication from
  about 200 tools), OWASP Dependency-Track (SBOM-centred, continuous re-evaluation
  of stored SBOMs against new advisories), SecObserve, Faraday.

Ours is facto. Lanes write SARIF/JSON and SBOMs as artifacts, and a puller loads
them as facts keyed by repo, package (purl) and advisory. Once the facts are there:

- "what is exposed right now" is a query;
- a new advisory re-evaluates the stored SBOMs, the way Dependency-Track does, with
  no rescan;
- the census itself is one more finding source.

### Code structure in facto (`code-graph`)

Phase 1 (`Repo`, `LaneRun`, `Finding`, `Package`, `Advisory`) is built as
`tools/facto-load.py`, which writes a bulk-upsert body and never calls facto; the
other rows and the load itself are planned. The ids below are what the loader emits.
facto holds one graph (`todo:facto:one-graph`), so code
facts join the people, meetings, trips and decisions already there.

**What is loaded, and what is not.** Whole trees are millions of nodes and change on
every commit, so they stay in the binary cache under their hash. facto gets:

| Vertex | Id | Comes from |
|---|---|---|
| **Repo** | `repo:<owner>/<name>` | the org listing |
| **Commit** | `commit:<repo>@<sha>` | the merge run; `main` only |
| **Document** | `doc:<repo>:<path>@<blob>` | `scip` documents |
| **Symbol** | `sym:<scip symbol string>` | `scip`; exported symbols first |
| **Package** | the purl itself, which already begins `pkg:` (`pkg:npm/left-pad@1.3.0`; nix packages are `pkg:nix/<name>@<version>`) | phase 1: the org-sweep osv JSON and vulnxscan's `vulns.csv`; later the SBOM, shared with ASPM |
| **Advisory** | `adv:<osv or CVE id>` | the same two sources; later osv-scanner in every lane |
| **Finding** | `finding:<tool>:<rule>:<doc>:<line>`, where `<doc>` is `<repo>:<path>` in phase 1 and the Document id once Documents exist; `<line>` is the text `None` when the tool reports none | phase 1: the raw output of gitleaks, semgrep, trivy, tflint and zizmor (org-sweep); later SARIF from every lane |
| **LaneRun** | `run:<lane>.<tool>:<repo>@<sha>`, one per lane-metrics record | the lane-metrics record |
| **CodeIndex** | `index:<repo>@<sha>:<language>` | the store path and hash of each layer, plus `metrics.json` |

Why the loader departs from the first draft of the table:
- `LaneRun` carries the tool because a lane runs several tools on one sha (code-scan
  runs four), so `<lane>:<repo>@<sha>` would merge them. An org-sweep record names the
  org, not a repo, in `<repo>`, so its run has no `Repo` vertex; its findings name their
  repos.
- `Finding` has no blob sha in `<doc>` because phase 1 has no Document vertices. When
  phase 2 adds them, `<doc>` becomes the Document id and the Finding ids change with it;
  that re-keys them once.
- `Package` drops the second `pkg:` because a purl already starts with it. The osv
  ecosystem maps to the purl type (`PyPI` is `pypi`, `Go` is `golang`); a nix package
  from vulnxscan is `pkg:nix/<name>@<version>`.
- A prop the tool did not report is left out of the vertex, so absent means unreported.

Edges follow the org rule `<label>:<src>:<dst>`. Phase 1 emits only `found_by`
(Finding→LaneRun) and `affects` (Advisory→Package); a `Finding` carries its `repo` and
`path` as props, with no edge to `Repo`. The full set, as planned: `contains` (Commit→Document),
`defines` and `references` (Document→Symbol), `implements` (Symbol→Symbol),
`provided_by` (Symbol→Package, from the SCIP package field), `affects`
(Advisory→Package), `in` (Finding→Document), `at` (Finding→Symbol, when a finding's
range falls in a definition), `found_by` (Finding→LaneRun), `indexes`
(CodeIndex→Commit).

**How it is loaded.** One loader job runs at merge, after the build, as the CI
identity with a write grant scoped to that graph. It reads the derivation outputs
and lane artifacts, and bulk-upserts them. Upserts are keyed by blob hash, so an
unchanged file writes nothing. A `Commit` that is no longer `main`'s head keeps its
edges for history, and reads take the head. Apps never query facto directly; they
read projections built from it.

**What it answers.** Each is one query:
- Reachability: an `Advisory` affects a `Package` that provides a `Symbol` our
  `Document`s reference. That ranks a dependency finding by whether we call the
  vulnerable code (`vulnerable-code-reachability`) across repos, not only inside one.
- Blast radius: every repo that references a symbol before it changes.
- Duplication: the same symbol defined in several repos (shared-dependency
  candidates).
- Findings by symbol: which functions carry the most findings, and from which tools.
- Introspection: `LaneRun` gives files read, time and findings per run for
  `decision-review`.

**Phases.**
1. `Finding`, `LaneRun`, `Package` and `Advisory` from the existing lane artifacts
   (needs the lane-metrics emission, the loader and its write grant).
2. `scip` for the TypeScript, Python and Go repos on `main`, exported symbols only;
   `defines`, `references` and `provided_by`.
3. Reachability and blast-radius queries as projections; then Rust through
   rust-analyzer.
4. Measure: rows per repo, load time and query time. Widen to every symbol only if
   those budgets hold.

## Performance and cache efficiency

Every lane has a time budget, because a slow lane gets skipped or disabled. Measured
on 2026-12-03:

| Lane | Duration | Main cost |
|---|---|---|
| `sbom-scan` | 7–8 s | |
| `code-scan` | 22–33 s | Semgrep, 16–24 s |
| `iac-scan` | 17 s | checkout |
| `nix-scan` | 185 s | `nix eval` plus vulnxscan, 176 s |
| baseline `discover` | 12 s | runner hardening |

`nix-scan` is the outlier and the first candidate for the cache below. Cache
efficiency is measured as hits over runs per lane. It goes into facto with the
durations (`pipeline-performance`), and spend goes alongside the Claude spend
lattice (`ci-cost`).

## Introspection: measuring the pipeline and its decisions

The pipeline makes decisions: which tool owns a concern, at which stage, what to
retire. Each one is a bet on time, coverage or signal, so each is measured like any
other output (rule 9).

### Per run: the lane-metrics record

Every lane run writes one JSON record (uploaded as `lane-metrics` and loaded into
facto):

| Field | Meaning |
|---|---|
| `lane`, `tool`, `tool_version` | what ran |
| `repo`, `sha`, `stage`, `trigger` | where, and why it ran |
| `queue_s`, `duration_s` | waiting for a runner, then running |
| `files_read`, `bytes_read` | what the tool actually opened (from its own report: Semgrep `paths.scanned`, osv's scanned lockfiles, actionlint and zizmor inputs, Trivy targets) |
| `targets` | the inputs by kind: lockfiles, workflows, `*.tf`, Nix derivations |
| `findings` | by severity, and new or already known (deduplicated against facto) |
| `cache` | hit or miss, and the derivation key |
| `outcome` | `clean`, `finding`, `downgraded` (grace), `n/a`, or `tool-failure` |

`files_read` is the honesty check on scope. A lane that reads 0 files and passes has
proved nothing, and that is how the empty-SBOM and no-workflow cases were missed. A
lane whose `files_read` grows while its findings don't is a cost to look at.

### Per concern: coverage

For each concern, the census gives: repos where the owner ran; repos where it
doesn't apply; repos missing it; and duplicates. The concern's coverage is
present / (present + missing). The weekly census records it, so coverage over time is
a query.

### Per decision: did it pay off

Each decision is a facto `Decision`. It records:
- what changed;
- the metric it should move;
- the baseline when it was made;
- a review date.

`decision-review` compares that metric now with the baseline. It flags a decision
that didn't pay off, and one that was never reviewed. Derived metrics it uses:
- time to signal: PR opened to first lane result;
- cost per finding: lane minutes ÷ new findings;
- noise rate: findings dismissed or ignored ÷ findings;
- time to fix: finding opened to finding gone;
- files read per finding.

Decisions recorded with baselines on 2026-12-03:

| Decision | Metric | Baseline |
|---|---|---|
| Semgrep owns code-bug-patterns; CodeQL off at `pr` | code-scan duration; code-bug-patterns findings | 22–33 s; CodeQL default setup was on 91 repos |
| actionlint in code-scan (#70) | workflow-syntax coverage | 1 of 91 applicable repos |
| Org sweep weekly (#66) | rescan reach and duration | 91 repos in 1m43s; 584 osv, 34 gitleaks, 627 zizmor |
| Retire repo-level osv callers | dependency-vulnerabilities duplicates | 49 |
| Dependabot alerts off | duplicate owners on dependency-vulnerabilities | 2 (sbom-scan, Dependabot) → 1 |
| Required-baseline lanes on every PR (.github#423) | dependency-vulnerabilities coverage | 5 repos missing (private) |
| No builds at `pr` | build-in-pr count | 16 (heuristic) |
| Lockfiles written by CI | manifests without a lockfile | 14 |

## Code structure: what needs a build, and how often

Most code structure needs no build. What a tool needs decides the earliest stage it
can run at, and its cost decides how often. Expensive tools are welcome: they run
sometimes, not on every change (Bobby, 2026-12-03).

**What each tool needs:**
- **Source only.** Parsing reads files and nothing else, so it is static analysis
  and may run at `pr` on the changed files. This covers tree-sitter, the native
  parsers (syn, Python `ast`, `go/ast`, oxc), Semgrep's generic AST
  (`semgrep --dump-ast`), and Joern's and Fraunhofer AISEC's CPG frontends, which
  are built to read code that has not been compiled.
- **Resolved dependencies, no compile.** Type information needs the dependencies
  present, but not built: `go/types`, the TypeScript type checker, and the SCIP
  indexers (rust-analyzer also runs build scripts and proc macros). These run at
  `pr` only when the lockfile's dependency closure is already in the binary cache
  (`dev-environment`); otherwise at `merge`.
- **No build for most languages.** CodeQL's `build-mode: none` covers JavaScript and
  TypeScript, Python, Ruby, Java, C# and Rust.
- **Build.** CodeQL for Go (and C/C++ at full accuracy) traces the compiler, so it
  runs inside the build derivation at `merge`. Kythe's extractors hook the compiler
  in the same way. Most Glean indexers read a build or a compilation database.

**How often:**

| Cadence | What | Why |
|---|---|---|
| **every PR, changed files** | tree-sitter `cst`, native `ast` | seconds; source only (`syntax-trees`) |
| **every merge** | `scip`, CodeQL extraction where a build happens anyway | needs dependencies or the build |
| **weekly** | CodeQL queries over the cached databases (`code-dataflow`) | minutes per repo |
| **monthly, or on demand** | experiments below; full-symbol `scip`; Joern CPG | expensive; measured before promoted |

**Experiments.** Each one gets a facto `Decision` with the metric it should move,
and a dispatch-only workflow that runs it over three sample repos (TypeScript,
Python, Rust) and writes lane-metrics records:

| Experiment | Question | Promoted when |
|---|---|---|
| **Joern CPG** | does a code property graph loaded into facto answer reachability questions CodeQL's database cannot share | it finds a flow, or answers a cross-repo query, that CodeQL or SCIP misses |
| **Fraunhofer AISEC CPG** | same question; Java/Kotlin library and a Neo4j export | as above, at lower cost than Joern |
| **Semgrep generic AST to GASTM** | Semgrep's generic AST (open source, in semgrep-core) already is a generic AST for ~30 languages; export it into an OMG GASTM-shaped schema | the export keeps enough to rebuild a native tree's structure for 3 languages |
| **Patterns over GASTM** | the opposite: Semgrep-style patterns (metavariables, `...`) matched against the GASTM trees; a second matcher is acceptable (Bobby, 2026-12-03) | one pattern matches the same construct in several languages where Semgrep needs a rule per language |
| **SCIP everything** | all symbols, not only exported ones | rows, load and query time stay in budget. **Result (run 47044483435, 2026-12-03):** the three indexers emit every symbol by default, and the three subjects come to 45,037 loadable rows (synoptic 6,466 in 1.6 s and 1.0 MB; ci-workflows 3,058 in 3.4 s and 0.6 MB; toolpath 35,513 in 94 s and 13.3 MB, of which 45,784 of 145,725 occurrences are document-local and never loaded); the test is not met yet, because no budget is written down and load and query time cannot be measured until the loader has a write grant. |
| **Kythe** | cross-references through compiler extractors | it resolves references SCIP leaves unresolved. **Result (run 47044483435):** release v0.0.76 has no TypeScript indexer, so only the Go fixture ran (go_extractor then go_indexer, 11.5 s, 273 entries, 72 nodes, 91 edges, 27 KB, and only on a pinned Go 1.22 toolchain, because its indexer panics on newer export data); the test is not met, because SCIP was not run on the same fixture to compare. |
| **Glean** | Meta's fact store and Angle queries beside facto | a query facto cannot express. **Result (run 47044483435):** no release or tag exists, and the only official image (`ghcr.io/facebookincubator/glean/demo`, 607 MB, last built 2024-06-10) runs its CLI (an empty database in 1.8 s) but ships no SCIP, TypeScript, Python or Rust indexer, so no subject was indexed and the test is not met. |
| **srcML** | XML trees for C, C++, C#, Java | a repo in those languages appears. **Result:** not applicable, because none of the 95 public bounded-systems repos (`gh repo list bounded-systems --visibility public`, 2026-12-03) has C, C++, C# or Java among its 25 detected languages (mostly TypeScript, JavaScript, Shell, Rust, Nix and Python); no job was added. |

## Caching: scans as derivations

This is planned, not built. Each scan becomes a Nix derivation whose inputs are
exactly what can change its answer:

- a `lib.fileset` of the files the tool reads (lockfiles for osv, `*.tf` for iac,
  and so on);
- the pinned tool;
- the pinned rules, as a fixed-output derivation (for example a Semgrep ruleset
  snapshot);
- the advisory database snapshot, also a fixed-output derivation, refreshed on a
  schedule.

Each input sets its own hash, so the cache busts exactly when that input changes.
An unchanged repo with an unchanged advisory snapshot is a cache hit, and a new
advisory snapshot rescans everything, which is correct. To fit, tools must run fully
offline (osv-scanner `--offline-vulnerabilities`, zizmor `--offline`). The outputs
are reports that feed facto.

The same rule covers every generated report, not only scans (rule 11). An SBOM, a
parsed lockfile or a dependency tree is a derivation output: built once per input
hash, read from the cache after that, and loaded into facto. Committing it would
create a second copy that can drift from its inputs and has no provenance. Copies
already committed to repos are listed by the census and removed.

## Lockfiles

A lockfile is the pin that every later stage trusts, so its origin has to be known.

- **Every manifest that declares dependencies has a lockfile.** On 2026-12-03, 14
  manifests had none:
  - 9 JS/Deno manifests with dependencies: hooksmith `js/`, site `contract/`,
    site-mcp, conformance-kit `gates/semantic/`, verify, bounded-tools-mcp,
    synoptic, verbspec-mcp, verb-router;
  - 5 flakes with no `flake.lock`: lima-devshell, brand, front-desk-scheduler,
    verb-claude-md, yubikey. An unlocked flake re-resolves its inputs on every
    evaluation.
- **CI writes lockfiles** (rule 10, at `intake`). It never trusts a lockfile resolved
  on a laptop.
- **PR checks them** (`lockfile-integrity`):
  - a lockfile must exist;
  - every entry must resolve from the mirror;
  - the lockfile's blob must carry the intake attestation.

  A hand-edited lockfile fails. The check is static: it reads the lockfile and
  queries the attestation API.

## Development without installs

The lockfile already names every dependency by hash, so the dependencies can be built
as fixed-output derivations:

- `importNpmLock` or `fetchNpmDeps` for npm;
- `crane`'s vendored deps for Cargo;
- a cached `DENO_DIR` for Deno.

`merge` builds them and pushes them to the binary cache. A dev shell (`nix develop`,
or direnv's `use flake`) then gets `node_modules`, the vendored crates and the Deno
cache by downloading from that cache. Nothing installs, every machine gets the same
bytes CI tested, and a new worktree is ready as soon as the download finishes. The
shell's closure hit rate is part of `pipeline-performance`.

## Dependency updates

There is no Dependabot or Renovate App. Edit tools propose the change, and cake opens
and merges the PR through the normal pipeline:

- `nix flake update`;
- `npm-check-updates --cooldown`;
- `cargo update`;
- `pinact` for action SHAs;
- `tofu init -upgrade`.

The cooldown applies everywhere. Many fixes, zod across 23 repos for example, are
stale lockfiles under ranges that already allow the fixed version. That is the
updater's job, not a code change.

## Shared dependencies

- **In-process helpers** become packages, versioned and scanned once.
- **Network-facing stacks** (hono, the MCP SDK) become one service, the MCP host.
- **The toolchain** is one shared Nix input.

## Known gaps

- **JSR has no vulnerability feed.** It is not an OSV ecosystem and has no purl type
  (purl-spec#457, open since 2025-04-10), so third-party JSR packages are unscanned.
  Any upstream filing needs Bobby's OK.
- **Repos outside the org** (bdelanghe/chitin, home, darwin; empathic/facto) are not
  reached by the org ruleset. They adopt through their own authors, and through cake
  for `wip/bdelanghe` repos.
- **Private repos skip `sbom-scan`** in the baseline. That is a spend decision; see
  the `if:` on it in `required-baseline.yml`.
