# The security pipeline

This is the one place that says what checks run where, for every repo in
bounded-systems (and, as they adopt, bdelanghe). It was decided with Bobby on
2026-12-02. [`concerns.yml`](concerns.yml) is the same thing as data: each concern,
its stage and its one owner. `tools/caller-pins.py --concerns` reports how far each
repo is from it. A test keeps this file and `concerns.yml` naming the same concerns.

## Rules

1. **One line through the pipeline.** A change meets the stages below in order. Each
   stage gates the next. Nothing skips ahead, and nothing runs out of order.
2. **One owner per concern.** Every concern has exactly one lane or tool that answers
   for it, at one stage. A second tool on the same concern is a duplicate to retire,
   not extra safety. The census reports duplicates.
3. **PR CI is static analysis only.** No build, no deploy, no network beyond fetching
   pinned tools and advisory data. Anything that needs a build waits for `merge`.
4. **Tools are pinned binaries, not actions.** Each lane installs a release binary
   pinned by version and sha256 and checked against upstream checksums or
   attestations. The only `uses:` are first-party `actions/*` pinned by full SHA. No
   third-party actions, no vendor accounts, no installed Apps.
5. **Fail closed.** Only findings can be downgraded, by `report-only` with a dated
   `grace-expires`. A tool failure, an empty target list, or an expired or malformed
   grace date fails hard. A lane that could not run is never green.
6. **Findings go to facto.** Every lane's results become graph facts (the ASPM layer
   below). The CI log is not the record.
7. **No Dependabot, no Renovate.** Updates come from edit tools run by the fleet, and
   cake opens and merges the PRs (see "Dependency updates").

## Stages

| # | Stage | Trigger | Gate | Runs |
|---|---|---|---|---|
| 1 | `push` | `git push` from a fleet machine | blocks the push | secrets only |
| 2 | `pr` | pull request (org ruleset `required-baseline`) | required check | static lanes |
| 3 | `merge` | push to `main` | blocks release, not merge | re-check, build, artifact scans |
| 4 | `staging` | release deployed to staging | blocks promotion | running-app tests |
| 5 | `live` | after staging promotion | alerts | live-account posture |
| 6 | `scheduled` | cron | alerts | org sweep, outside view, ASPM |

### 1. push: the gateway

Secrets are the one concern worth stopping before a push, because once they reach a
remote they must be rotated, whatever happens next. `hooksmith` runs pinned gitleaks
(the same version as `code-scan`) over only the commits being pushed (hooksmith#157).
It is installed as a global `core.hooksPath` shim on every fleet machine. It is a
backstop: `--no-verify`, the web UI, and unconfigured machines bypass it, so the
owner of `committed-secrets` stays `code-scan` at `pr`. GitHub push protection
covers public repos too.

Concerns: `secrets-at-push`.

### 2. pr: static analysis

Run by `bounded-systems/.github` `required-baseline.yml`, which org ruleset
21805316 injects into every repo's PRs. It calls the lanes in this repo:

| Lane | Tools | Concerns |
|---|---|---|
| `sbom-scan.yml` | Syft SBOM, then osv-scanner | `dependency-vulnerabilities`, `licenses` |
| `code-scan.yml` | gitleaks, Semgrep `p/default`, zizmor (offline) | `committed-secrets`, `code-bug-patterns`, `workflow-security` |
| `iac-scan.yml` | Trivy config, TFLint | `iac-misconfiguration` (only when the repo has `*.tf`) |
| `nix-scan.yml` | `nix eval` to the .drv, sbomnix + vulnxscan `--buildtime` | `nix-inputs` (asserts nothing was built) |
| `actionlint` | actionlint (repo-standard) | `workflow-syntax` |

Org-wide grace: `report-only` until 2027-03-01, one constant in `required-baseline`.
After that, findings fail PRs.

Retiring as duplicates: `osv-scan.yml` and `templates/deps.yml` (deprecated, 64
callers to remove), the baseline's inline OSV and `dependency-review` jobs, and
CodeQL. CodeQL goes (org code-security configuration 256966) once Semgrep runs
everywhere through the baseline. Bobby approved this on 2026-12-02.

### 3. merge: safe to build, then build

On a push to `main`: rerun the static lanes on the merge sha if the PR's results are
stale, then build, then scan what the build produced. It never deploys and never
merges anything. A red `main` blocks the next release. It does not block merging.

The build-time closure is already scanned at `pr`; the runtime closure needs the
build. `tofu-plan` is plan only, reviewed, never applied here. Fuzzing is
time-boxed, parsers first.

Concerns: `build`, `runtime-closure`, `image`, `tofu-plan`, `fuzzing`.

### 4. staging: the running app

After a release deploys to staging: DAST (ZAP baseline, nuclei) and API testing
(schemathesis against the published OpenAPI). A finding blocks promotion.

Concerns: `dast`, `api-security`.

### 5. live: real accounts

After promotion: posture checks against the real accounts (Cloudflare, the GitHub
org's settings and rulesets, Neon). These are read-only and raise alerts. Rulesets
are deployed as code, so drift between the declared and live settings is a finding.

Concerns: `cloud-posture`, `saas-posture`.

### 6. scheduled: outside view and over everything

- **Org sweep.** Weekly osv-scanner, gitleaks and zizmor over every repo in the org,
  including idle ones no PR will touch. A ruleset workflow runs only on PRs, so this
  is the only thing that rescans them. The first manual run on 2026-12-02 took about
  5 s for osv over 98 repos and found 35 repos with findings (zod 4.4.3 in 23).
- **Attack surface (EASM).** What the internet sees: DNS, hosts, open services,
  certificates (subfinder, httpx, nuclei).
- **ASPM.** facto is the layer over everything. Every lane's findings become facts
  keyed by repo, package and advisory. That gives one deduplicated view and the
  answer to "what is exposed right now", which is a query, not a dashboard.

Concerns: `org-sweep`, `attack-surface`, `findings-posture`.

## Caching: scans as derivations

Planned, not built. Each scan becomes a Nix derivation whose inputs are exactly what
can change its answer:

- a `lib.fileset` of the files the tool reads (lockfiles for osv, `*.tf` for iac, and
  so on);
- the pinned tool;
- the pinned rules, as a fixed-output derivation (for example a Semgrep ruleset
  snapshot);
- the advisory database snapshot, as a fixed-output derivation, refreshed on a
  schedule.

Each input sets its own hash, so the cache busts exactly when the input it covers
changes. An unchanged repo with an unchanged advisory snapshot is a cache hit. A new
advisory snapshot rescans everything, which is correct. Tools must run fully offline
to fit (osv-scanner `--offline-vulnerabilities`, zizmor `--offline`). Outputs are
reports that feed facto.

## Dependency updates

There is no Dependabot or Renovate App. Edit tools propose the change, and cake opens
and merges the PR through the normal pipeline:

- `nix flake update` for Nix inputs;
- `npm-check-updates --cooldown` for npm and JSR-via-npm;
- `cargo update` for Rust;
- `pinact` for action SHAs;
- `tofu init -upgrade` for Terraform providers.

The cooldown applies everywhere: a release must be some days old before it is
adopted. Several fixes, such as zod across 23 repos, are stale lockfiles under ranges
that already allow the fixed version. That is the updater's job, not a code change.

## Shared dependencies

- **In-process helpers** become packages, versioned and scanned once.
- **Network-facing stacks** (hono, the MCP SDK) become one service, the MCP host, so
  a fix ships once instead of in every repo.
- **The toolchain** is one shared Nix input.

## Known gaps

- **JSR has no vulnerability feed.** It is not an OSV ecosystem and has no purl type
  (purl-spec#457, open since 2025-04-10). Third-party JSR packages are unscanned. Any
  upstream filing needs Bobby's OK.
- **Repos outside the org** (bdelanghe/chitin, home, darwin; empathic/facto) are not
  reached by the org ruleset. They adopt through their own authors, and through cake
  for wip/bdelanghe repos.
- **Private repos** skip `sbom-scan` in the baseline. That is a spend decision; see
  the `if:` on it in `required-baseline.yml`.

## Where things are tracked

- The facto graph `research` holds the reasoning and the work. The hub note is
  `research:note:security-pipeline-hub-2026-12-02`. Concept vertices
  (`concept:sast` and others) carry world and in-house examples. Todos are
  `todo:security:*`.
- The census is `caller-pins.yml` and `tools/caller-pins.py --concerns`.
