#!/usr/bin/env python3
# Which adopting repos are running a STALE copy of the shared osv-scan lane?
#
# WHY THIS EXISTS
# ---------------
# `uses: .../osv-scan.yml@<sha>` resolves the reusable workflow AT THAT COMMIT,
# including the scanner version and digest pinned inside it. So a caller's pin
# decides which scanner that repo actually runs. A caller left behind therefore
# does not just have a cosmetically old file — it is scanning with old rules, and
# every improvement to the lane (converter fixes, digest corrections, the
# `grace-expires` safety rails) reaches it only when someone re-pins it by hand.
#
# Nothing detected that. templates/ has no drift lane against its callers, which
# is how the two 2026-07-30 adopters sat four commits back unnoticed
# (ci-workflows#10), and then how the polarity INVERTED: #10 re-pinned those two,
# the fan-out landed ~44 repos on what was current that day, the template moved
# on, and the two repaired repos became the only current ones. A one-time re-pin
# fixes a day; only a standing check fixes the class.
#
# WHY `git cat-file -e` IS NOT ENOUGH — the lesson that shaped this file.
# ----------------------------------------------------------------------
# self-test already resolves template pins against real commits. That catches a
# FABRICATED sha (`@REPLACE_WITH_MERGE_SHA`, a hand-typed 40-hex). It is
# structurally blind to the failure that actually happened, twice, in both
# directions: a stale-but-VALID pin. `62990dd` is a real commit and resolves
# perfectly; it is simply old.
#
# What distinguishes staleness is ANCESTRY, not existence:
#
#     git merge-base --is-ancestor <caller-pin> <template-pin>
#
# true exactly when the caller is behind. That is the check here, and it is why
# this cannot live inside templates/ — it has to compare a caller against the
# template, which means reading other repositories.
#
# SCOPE, STATED RATHER THAN IMPLIED
# ---------------------------------
# This reports. It does not re-pin. Opening a PR per laggard needs
# contents:write + pull_requests:write across the org, which in this org means a
# NEW pinned entry in the broker's GH_APPS map (the `bounded-systems-front-desk`
# App is already installed on all repos; `front-desk-pin` is the existing
# precedent at exactly those permissions). That is a wrangler.jsonc change
# through the reviewer-gated broker-deploy lane, so it is deliberately a separate
# step from landing the measurement.
#
# Unauthenticated by default, which means PUBLIC repos only. Private repos
# (`infra`, `trellis-private`) are invisible here and are reported as such rather
# than silently omitted — an unauthenticated census that quietly skipped them
# would be its own hollow green. Pass a token to include them.
#
# No third-party imports: runner Pythons do not guarantee `requests`, the same
# constraint that already shapes deno-lock-cdx.py and check_template_pins.py.
import argparse
import datetime
import fnmatch
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
# Caller files are read from raw.githubusercontent, NOT the API's contents
# endpoint, and that is a correctness fix rather than a preference.
#
# Unauthenticated api.github.com allows 60 requests/hour. The census makes one
# call per repo — ~90 for this org — so the first run (30860781598) sailed past
# the limit and took 23 consecutive HTTP 403s, silently truncating the census to
# whichever repos happened to be alphabetically early. Authenticating would fix
# the limit and break the census a different way: `github.token` is scoped to
# THIS repo, so it cannot read another repo's contents at all.
#
# raw.githubusercontent serves public files from a CDN, is not metered against
# that 60/hour budget, and needs no credential. The org listing stays on the API
# because it has no raw equivalent — but that is one or two calls, not ninety.
RAW = "https://raw.githubusercontent.com"
CALLER_PATH = ".github/workflows/deps.yml"

# `uses: bounded-systems/ci-workflows/.github/workflows/osv-scan.yml@<40hex>`.
# Raw text, not YAML: see the module note above.
OSV_PIN = re.compile(
    r"uses:\s*bounded-systems/ci-workflows/\.github/workflows/osv-scan\.yml@([0-9a-f]{40})"
)


def extract_pin(text):
    """The osv-scan pin in a caller file, or None if it does not call the lane.

    Returns the FIRST match. A file with two different pins is malformed rather
    than ambiguous, and `pin_count` exists so callers can say so.
    """
    if text is None:
        return None
    m = OSV_PIN.search(text)
    return m.group(1) if m else None


def pin_count(text):
    """How many osv-scan pins the file carries. Anything but 1 is worth saying."""
    return 0 if text is None else len(OSV_PIN.findall(text))


def is_ancestor(older, newer, cwd=None):
    """True when `older` is an ancestor of `newer` in the local checkout.

    Returns None when the question cannot be answered here — either sha unknown
    to this clone (shallow checkout, or a pin from a fork). None is NOT False:
    conflating "behind" with "cannot tell" is how a census reports confidence it
    does not have.
    """
    for sha in (older, newer):
        if subprocess.run(
            ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=cwd,
            capture_output=True,
        ).returncode != 0:
            return None
    return subprocess.run(
        ["git", "merge-base", "--is-ancestor", older, newer],
        cwd=cwd,
        capture_output=True,
    ).returncode == 0


def classify(caller_sha, template_sha, ancestor):
    """current | behind | ahead-or-diverged | unknown"""
    if caller_sha == template_sha:
        return "current"
    if ancestor is None:
        return "unknown"
    return "behind" if ancestor else "ahead-or-diverged"


def _get(url, token, accept="application/vnd.github+json"):
    req = urllib.request.Request(url, headers={
        "Accept": accept,
        "User-Agent": "bounded-systems-caller-pins",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers or {})


def list_org_repos(org, token=None):
    """Every non-archived repo the caller can see, following Link pagination."""
    repos, url = [], f"{API}/orgs/{org}/repos?per_page=100&type=all"
    while url:
        status, body, headers = _get(url, token)
        if status != 200:
            raise SystemExit(f"listing {org} repos failed: HTTP {status} {body[:200]!r}")
        for r in json.loads(body):
            if not r.get("archived"):
                repos.append({"name": r["name"], "private": r.get("private", False)})
        url = None
        for part in headers.get("Link", "").split(","):
            if 'rel="next"' in part:
                url = part[part.find("<") + 1:part.find(">")]
    return sorted(repos, key=lambda r: r["name"])


# A cloud session's GH_TOKEN is the literal string `proxy-injected` — a sentinel,
# not a credential. The real one is injected at the egress proxy for GitHub hosts,
# so the variable is set and non-empty and cannot be presented to anything.
# Forwarding it as `Authorization: Bearer proxy-injected` makes raw 404 EVERY
# file, which reads exactly like "no repo has a caller". Caught here only because
# the empty-census guard refuses to report success on zero rows.
SENTINEL_TOKEN = "proxy-injected"


def real_token(env=None):
    """The ambient token, or None if it is absent or the session sentinel."""
    env = os.environ if env is None else env
    tok = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or ""
    return None if (not tok or tok == SENTINEL_TOKEN) else tok


def caller_url(org, repo):
    """Where a caller file is read from. `HEAD` resolves to the default branch."""
    return f"{RAW}/{org}/{repo}/HEAD/{CALLER_PATH}"


def fetch_caller(org, repo, token=None):
    """The caller file's text, or None if the repo does not have one.

    A 404 means "not a caller" and is normal. Anything else RAISES — a
    rate-limited 403 quietly read as "no caller" would shrink the census while
    still reporting success, which is the exact hollow-green shape this file
    exists to close. Run 30860781598 is the evidence: 23 repos 403'd and the
    summary line still printed a confident-looking `callers: 43`.
    """
    status, body, _ = _get(caller_url(org, repo), token, accept="*/*")
    if status == 404:
        return None
    if status != 200:
        raise RuntimeError(f"{org}/{repo}: HTTP {status} reading {CALLER_PATH}")
    return body.decode("utf-8", "replace")


def template_pin(root):
    text = (root / "templates" / "deps.yml").read_text()
    sha = extract_pin(text)
    if not sha:
        raise SystemExit("templates/deps.yml carries no osv-scan pin — refusing to compare against nothing")
    return sha


# ---------------------------------------------------------------------------
# CONCERNS CENSUS (--concerns)
#
# The pin census above only ever sees repos that adopted the osv-scan lane: it
# fetches deps.yml and reads a 404 as "not a caller", so a repo that never
# adopted ANY lane is invisible. This mode starts from every repo instead, lists
# its .github/workflows/*, and asks the policy question per concern (declared in
# concerns.yml): does exactly one owning lane/tool cover it? Report-only.
#
# Detection is regex over workflow TEXT (comments stripped), like the pin
# extraction above: `uses:` lines and obvious inline tool invocations. It is a
# heuristic. It cannot see repo settings (Dependabot alerts) or a tool run from a
# script outside .github/workflows, and says so rather than guessing.
# ---------------------------------------------------------------------------
CONCERNS_FILE = "concerns.yml"
# The pipeline's stages, in order (PIPELINE.md). Only `pr` is judged by the census:
# the others are not visible from a repo's workflow files.
STAGES = ("intake", "push", "pr", "merge", "staging", "live", "runtime", "scheduled")
DOMAINS = ("security", "supply-chain", "licensing", "quality", "accessibility",
           "performance", "reliability", "cost")
# Never audited: this repo defines the lanes, the other two are org config.
EXEMPT_REPOS = frozenset({"ci-workflows", ".github", ".github-private"})

# Tool id -> regex over comment-stripped workflow text. None = not detectable
# from workflow files (reported as such, never silently counted as absent).
# The three code-scan tools also match a call to the code-scan.yml lane, which
# runs all of them. A call to baseline.yml (the composition for repos outside the org
# ruleset, PIPELINE.md "Personal repos") counts for every lane it calls.
TOOL_PATTERNS = {
    "sbom-scan.yml": r"workflows/(?:sbom-scan|baseline)\.yml",
    "osv-scan.yml": r"workflows/osv-scan\.yml",
    "osv-scanner-inline": r"osv-scanner",
    "dependency-review-action": r"actions/dependency-review-action",
    "dependabot-alerts": None,
    "nix-scan.yml": r"workflows/(?:nix-scan|baseline)\.yml",
    "iac-scan.yml": r"workflows/(?:iac-scan|baseline)\.yml",
    "gitleaks": r"workflows/(?:code-scan|baseline)\.yml|\bgitleaks\b",
    "trufflehog": r"trufflehog",
    "semgrep": r"workflows/(?:code-scan|baseline)\.yml|\bsemgrep\b",
    "codeql": r"github/codeql-action",
    "zizmor": r"workflows/(?:code-scan|baseline)\.yml|\bzizmor\b",
    "actionlint": r"workflows/(?:code-scan|baseline)\.yml|\bactionlint\b",
}

# HEURISTIC: obvious build invocations. A step gated by `if: push` still matches.
BUILD_PATTERNS = [
    r"\bnix build\b", r"\bnix-build\b", r"\bdocker (?:buildx )?build\b",
    r"docker/build-push-action", r"\bcargo build\b", r"\bgo build\b",
    r"\bnpm run build\b", r"\bgradle(?:w)? build\b", r"\bmvn (?:-\S+ )*package\b",
]
# `on: pull_request`, `on: [push, pull_request]`, or a `pull_request:` key.
PR_TRIGGER = re.compile(r"^\s*(?:on:.*\bpull_request(?:_target)?\b|pull_request(?:_target)?\s*:)", re.M)


def strip_comments(text):
    """Drop YAML comments (whole-line and trailing) so prose cannot match a tool."""
    out = []
    for line in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line)
        if line.strip():
            out.append(line)
    return "\n".join(out)


def parse_concerns(text):
    """Parse concerns.yml, a deliberately tiny YAML subset: a `concerns:` list of
    flat maps whose values are scalars or inline `[a, b]` lists. No pyyaml on
    runners, so this is the whole grammar and anything else raises."""
    entries, cur = [], None
    for n, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not line.strip() or line.strip() == "concerns:":
            continue
        m = re.match(r"^(\s*)(- )?([a-z-]+):\s*(.*)$", line)
        if not m:
            raise ValueError(f"{CONCERNS_FILE}:{n}: cannot parse {raw!r}")
        _, dash, key, val = m.groups()
        if dash:
            cur = {}
            entries.append(cur)
        if cur is None:
            raise ValueError(f"{CONCERNS_FILE}:{n}: key before first entry")
        val = val.strip()
        if val.startswith("["):
            if not val.endswith("]"):
                raise ValueError(f"{CONCERNS_FILE}:{n}: list must be inline")
            cur[key] = [v.strip().strip("\"'") for v in val[1:-1].split(",") if v.strip()]
        else:
            cur[key] = val.strip("\"'")
    for e in entries:
        if not e.get("concern") or e.get("stage") not in STAGES:
            raise ValueError(f"{CONCERNS_FILE}: entry needs concern and stage {'|'.join(STAGES)}: {e}")
        e.setdefault("status", "active")
        e.setdefault("conflicts", [])
        e.setdefault("known-duplicate", [])
        for t in ([e["owner"]] if e.get("owner") else []) + e["conflicts"]:
            if t not in TOOL_PATTERNS:
                raise ValueError(f"{CONCERNS_FILE}: {e['concern']}: unknown tool id {t!r}")
    return entries


def detect_tools(workflows):
    """Tool ids used anywhere in `workflows` ({path: text})."""
    found = set()
    for text in workflows.values():
        body = strip_comments(text)
        for tool, pat in TOOL_PATTERNS.items():
            if pat and re.search(pat, body):
                found.add(tool)
    return found


def builds_in_pr(workflows):
    """HEURISTIC: [(path, matched-command)] for pull_request-triggered workflows
    that run an obvious build. Reusable-only (workflow_call) files are skipped:
    their trigger is the caller's, which is scanned on its own."""
    hits = []
    for path, text in sorted(workflows.items()):
        body = strip_comments(text)
        if not PR_TRIGGER.search(body):
            continue
        for pat in BUILD_PATTERNS:
            m = re.search(pat, body)
            if m:
                hits.append((path, m.group(0)))
                break
    return hits


# --- Applicability: a concern only applies where the repo has its inputs --------
# Decided from the repo's file paths (one git-tree call per repo, no clone). A
# concern not listed here applies everywhere (secrets and code patterns need only
# source). `paths=None` means "could not list the tree": every concern applies,
# because "cannot tell" must never be reported as "not applicable".
MANIFESTS = frozenset({
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lock", "bun.lockb", "deno.lock", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum",
    "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock", "setup.py",
    "Gemfile", "Gemfile.lock", "composer.json", "composer.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "gradle.lockfile", "mix.exs", "mix.lock", "pubspec.yaml", "pubspec.lock",
    "packages.lock.json", "Package.resolved", "Package.swift", "conan.lock", "pdm.lock",
})


def _base(path):
    return path.rsplit("/", 1)[-1]


def has_workflows(paths):
    return any(p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")) for p in paths)


def has_tf(paths):
    return any(p.endswith(".tf") for p in paths)


def has_manifest(paths):
    return any(_base(p) in MANIFESTS or re.fullmatch(r"requirements.*\.txt", _base(p)) for p in paths)


APPLIES = {
    "iac-misconfiguration": has_tf,
    "nix-inputs": lambda ps: any(_base(p) == "flake.nix" for p in ps),
    "dependency-vulnerabilities": has_manifest,
    "workflow-security": has_workflows,
    "workflow-syntax": has_workflows,
}


def applicable(concern, paths):
    return paths is None or APPLIES.get(concern, lambda _ps: True)(paths)


# --- The org ruleset's injected workflows ---------------------------------------
# An org ruleset `workflows` rule runs a workflow on every targeted repo's PRs, so
# a repo's own files do not show it. Reading the ruleset and the workflow it names
# gives the tools it supplies, and the conditions it puts on each job.
def parse_baseline_jobs(text):
    """{tool: {public_only, needs_tf}} for the tools a required workflow's jobs
    call. Only the two conditions the baseline uses are evaluated: a private-repo
    skip (`github.event.repository.private != true`) and `has-tf`. A tool called
    from several jobs gets the weakest conditions. Any other `if:` is read as
    unconditional, which can overstate coverage."""
    body = strip_comments(text)
    m = re.search(r"^jobs:\s*$", body, re.M)
    if not m:
        return {}
    chunks = re.split(r"^  ([A-Za-z0-9_-]+):\s*$", body[m.end():], flags=re.M)
    out = {}
    for job in chunks[2::2]:
        cond = re.search(r"^    if:\s*(.+)$", job, re.M)
        cond = cond.group(1) if cond else ""
        info = {"public_only": bool(re.search(r"private\s*(?:!=\s*true|==\s*false)", cond)),
                "needs_tf": "has-tf" in cond}
        for tool, pat in TOOL_PATTERNS.items():
            if pat and re.search(pat, job):
                prev = out.get(tool)
                out[tool] = info if prev is None else {
                    "public_only": prev["public_only"] and info["public_only"],
                    "needs_tf": prev["needs_tf"] and info["needs_tf"]}
    return out


def ruleset_model(detail, read_workflow):
    """One org ruleset as {name, include, exclude, tools, unsupported}, or None if
    it injects no workflows into default-branch PRs (or is not enforced).
    `read_workflow(w)` returns the text of a `workflows` rule entry."""
    if detail.get("enforcement") != "active" or detail.get("target") != "branch":
        return None
    cond = detail.get("conditions") or {}
    if not {"~DEFAULT_BRANCH", "~ALL"} & set((cond.get("ref_name") or {}).get("include", [])):
        return None
    entries = [w for r in detail.get("rules", []) if r.get("type") == "workflows"
               for w in r["parameters"]["workflows"]]
    if not entries:
        return None
    tools = {}
    for w in entries:
        tools.update(parse_baseline_jobs(read_workflow(w)))
    names = cond.get("repository_name") or {}
    return {"name": detail["name"], "include": names.get("include", ["~ALL"]),
            "exclude": names.get("exclude", []), "tools": tools,
            "unsupported": sorted(set(cond) - {"ref_name", "repository_name"})}


def ruleset_covered(rulesets, org, owner, name, private, paths):
    """{tool: ruleset-name} this repo's PRs get from the org rulesets. Only org
    repos are targeted. A ruleset with conditions beyond ref/repo name that this
    cannot evaluate is not counted (the census under-claims rather than over)."""
    out = {}
    if owner != org:
        return out
    for rs in rulesets:
        if rs["unsupported"]:
            continue
        if not any(p == "~ALL" or fnmatch.fnmatchcase(name, p) for p in rs["include"]):
            continue
        if any(fnmatch.fnmatchcase(name, p) for p in rs["exclude"]):
            continue
        for tool, c in rs["tools"].items():
            if c["public_only"] and private:
                continue
            if c["needs_tf"] and paths is not None and not has_tf(paths):
                continue
            out.setdefault(tool, rs["name"])
    return out


def evaluate_concerns(workflows, concerns, paths=None, covered=None):
    """One row per judged concern for one repo:
    {concern, stage, owner, state: present|missing|duplicate|n/a, via: repo|org-ruleset|None,
     tools, duplicate, known, [covered_by], [ruleset]}.

    Only `pr`-stage, non-planned, owned concerns are judged. `covered` is
    {tool: ruleset-name} from the org ruleset; a tool the repo's own files also use
    is reported as repo-owned. missing: the owner is not used (a conflicting tool
    alone does not satisfy it; it is named in `covered_by`). duplicate: two or more
    tools cover the concern (`duplicate` is also set when the owner is missing)."""
    used = detect_tools(workflows)
    covered = covered or {}
    rows = []
    for c in concerns:
        if c["stage"] != "pr" or c["status"] == "planned" or not c.get("owner"):
            continue
        row = {"concern": c["concern"], "stage": c["stage"], "owner": c["owner"],
               "via": None, "tools": [], "duplicate": False, "known": False}
        if not applicable(c["concern"], paths):
            rows.append(dict(row, state="n/a"))
            continue
        via = {t: "repo" if t in used else "org-ruleset"
               for t in [c["owner"]] + c["conflicts"] if t in used or t in covered}
        present = list(via)
        extra = [t for t in present if t != c["owner"]]
        row.update(tools=present, duplicate=len(present) >= 2,
                   known=all(t in c["known-duplicate"] for t in extra) and c["owner"] in present)
        if c["owner"] not in via:
            row.update(state="missing", covered_by=present)
        else:
            row.update(state="duplicate" if len(present) >= 2 else "present", via=via[c["owner"]])
            if row["via"] == "org-ruleset":
                row["ruleset"] = covered[c["owner"]]
        rows.append(row)
    return rows


def findings_from_rows(rows, workflows):
    """[{kind: MISSING|DUPLICATE|BUILD-IN-PR, ...}] derived from `evaluate_concerns` rows."""
    out = []
    for r in rows:
        if r["state"] == "missing":
            out.append({"kind": "MISSING", "concern": r["concern"], "owner": r["owner"],
                        "covered_by": r["covered_by"]})
        if r["duplicate"]:
            out.append({"kind": "DUPLICATE", "concern": r["concern"], "tools": r["tools"],
                        "known": r["known"]})
    for path, cmd in builds_in_pr(workflows):
        out.append({"kind": "BUILD-IN-PR", "path": path, "command": cmd, "heuristic": True})
    return out


def classify_concerns(workflows, concerns, paths=None, covered=None):
    """Findings for one repo; see `evaluate_concerns` for the rules."""
    return findings_from_rows(evaluate_concerns(workflows, concerns, paths, covered), workflows)


def jsonl_rows(repo, rows, findings, checked_at):
    """One JSON-able dict per (repo, concern), plus one per BUILD-IN-PR finding."""
    out = [{"repo": repo, "concern": r["concern"], "stage": r["stage"], "state": r["state"],
            "via": r["via"], "tools": r["tools"], "checked_at": checked_at,
            **({"ruleset": r["ruleset"]} if "ruleset" in r else {}),
            **({"duplicate": True} if r["duplicate"] and r["state"] == "missing" else {})}
           for r in rows]
    out += [{"repo": repo, "concern": "build-in-pr", "stage": "pr", "state": "build-in-pr",
             "via": "repo", "tools": [f["command"]], "path": f["path"], "heuristic": True,
             "checked_at": checked_at} for f in findings if f["kind"] == "BUILD-IN-PR"]
    return out


def _repo_ref(entry, default_org):
    return tuple(entry.split("/", 1)) if "/" in entry else (default_org, entry)


def fetch_repo(owner, repo, token):
    """(state, {path: text} of .github/workflows/*.y(a)ml, all file paths, private).
    state is None if the repo is unreadable (no such repo or no access: GitHub
    answers both with 404), "archived", or "ok". An absent workflows dir on a
    readable repo is {}. paths is None when the tree was truncated. Non-404
    errors RAISE."""
    status, body, _ = _get(f"{API}/repos/{owner}/{repo}", token)
    if status == 404:
        return None, {}, [], False
    if status != 200:
        raise RuntimeError(f"{owner}/{repo}: HTTP {status} reading repo metadata")
    meta = json.loads(body)
    if meta.get("archived"):
        return "archived", {}, [], meta.get("private", False)
    # One recursive tree call yields every path: the workflow list and the
    # applicability inputs (*.tf, flake.nix, lockfiles) with no clone. 404/409 is an
    # empty repo. A truncated tree cannot be trusted for "absent", so paths is None.
    status, body, _ = _get(f"{API}/repos/{owner}/{repo}/git/trees/HEAD?recursive=1", token)
    if status in (404, 409):
        return "ok", {}, [], meta.get("private", False)
    if status != 200:
        raise RuntimeError(f"{owner}/{repo}: HTTP {status} reading the git tree")
    tree = json.loads(body)
    paths = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
    if tree.get("truncated"):
        status, body, _ = _get(f"{API}/repos/{owner}/{repo}/contents/.github/workflows", token)
        if status not in (200, 404):
            raise RuntimeError(f"{owner}/{repo}: HTTP {status} listing .github/workflows")
        wf_paths = [f["path"] for f in (json.loads(body) if status == 200 else []) if f.get("type") == "file"]
        paths = None
    else:
        wf_paths = [p for p in paths if re.fullmatch(r"\.github/workflows/[^/]+", p)]
    files = {}
    for p in wf_paths:
        if not p.endswith((".yml", ".yaml")):
            continue
        # raw.githubusercontent is not metered against the API budget (see RAW above).
        st, b, _ = _get(f"{RAW}/{owner}/{repo}/HEAD/{p}", token, accept="*/*")
        if st != 200:
            raise RuntimeError(f"{owner}/{repo}: HTTP {st} reading {p}")
        files[p] = b.decode("utf-8", "replace")
    return "ok", files, paths, meta.get("private", False)


def fetch_rulesets(org, token):
    """Org rulesets that inject workflows, as `ruleset_model` dicts, or None when
    the token cannot read org rulesets (403/404). Other errors RAISE."""
    status, body, _ = _get(f"{API}/orgs/{org}/rulesets?per_page=100", token)
    if status in (403, 404):
        return None
    if status != 200:
        raise RuntimeError(f"{org}: HTTP {status} listing rulesets")

    def read_workflow(w):
        st, b, _ = _get(f"{API}/repositories/{w['repository_id']}", token)
        if st != 200:
            raise RuntimeError(f"HTTP {st} resolving repository id {w['repository_id']}")
        full = json.loads(b)["full_name"]
        ref = w.get("ref") or "HEAD"
        st, b, _ = _get(f"{API}/repos/{full}/contents/{w['path']}?ref={ref}", token,
                        accept="application/vnd.github.raw+json")
        if st != 200:
            raise RuntimeError(f"{full}: HTTP {st} reading required workflow {w['path']}@{ref}")
        return b.decode("utf-8", "replace")

    models = []
    for summary in json.loads(body):
        if summary.get("enforcement") != "active":
            continue
        st, b, _ = _get(f"{API}/orgs/{org}/rulesets/{summary['id']}", token)
        if st != 200:
            raise RuntimeError(f"{org}: HTTP {st} reading ruleset {summary['id']}")
        m = ruleset_model(json.loads(b), read_workflow)
        if m:
            models.append(m)
    return models


def format_findings(name, findings):
    lines = [name]
    for f in findings:
        if f["kind"] == "MISSING":
            note = f" (covered only by {', '.join(f['covered_by'])})" if f["covered_by"] else ""
            lines.append(f"  MISSING {f['concern']} (owner {f['owner']}){note}")
        elif f["kind"] == "DUPLICATE":
            note = " [known duplicate, pending decision]" if f["known"] else ""
            lines.append(f"  DUPLICATE {f['concern']} ({', '.join(f['tools'])}){note}")
        else:
            lines.append(f"  BUILD-IN-PR [heuristic] {f['path']}: `{f['command']}`")
    return lines


def concerns_main(args, root, token):
    concerns = parse_concerns((root / CONCERNS_FILE).read_text())
    if not token:
        print("::error::--concerns needs a token in GH_TOKEN or GITHUB_TOKEN (the literal "
              "`proxy-injected` sentinel does not count): it reads each repo's git tree through "
              "the API, 60 requests/hour unauthenticated, far fewer than the org needs")
        return 1
    rulesets = fetch_rulesets(args.org, token)
    if rulesets is None:
        print(f"::warning::the token cannot read {args.org} rulesets (needs org administration "
              "read): required-baseline coverage is NOT counted, so ruleset-supplied tools show as MISSING")
        rulesets = []
    for rs in rulesets:
        if rs["unsupported"]:
            print(f"::warning::ruleset {rs['name']} has conditions this census cannot evaluate "
                  f"({', '.join(rs['unsupported'])}); not counted")
    if args.repos:
        listing = [{"ref": _repo_ref(n.strip(), args.org), "private": False}
                   for n in args.repos.split(",") if n.strip()]
    else:
        listing = [{"ref": (args.org, r["name"]), "private": r["private"]}
                   for r in list_org_repos(args.org, token)]
    listing += [{"ref": _repo_ref(n.strip(), args.org), "private": False}
                for n in (args.extra_repos or "").split(",") if n.strip()]

    examined, exempt, unreadable, errors, report = [], [], [], [], {}
    all_rows, out_rows = {}, []
    checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for r in listing:
        owner, name = r["ref"]
        full = f"{owner}/{name}"
        if name in EXEMPT_REPOS:
            exempt.append(full)
            continue
        try:
            state, files, paths, private = fetch_repo(owner, name, token)
        except RuntimeError as e:
            errors.append(str(e))
            continue
        if state is None:
            unreadable.append(full)
        elif state == "archived":
            exempt.append(full)
        else:
            examined.append(full)
            covered = ruleset_covered(rulesets, args.org, owner, name, private, paths)
            rows = evaluate_concerns(files, concerns, paths, covered)
            report[full] = findings_from_rows(rows, files)
            all_rows[full] = rows
            out_rows += jsonl_rows(full, rows, report[full], checked_at)

    kinds = lambda k: sum(1 for fs in report.values() for f in fs if f["kind"] == k)
    states = lambda s, via=None: sum(1 for rs in all_rows.values() for r in rs
                                     if r["state"] == s and (via is None or r["via"] == via))
    summary = {
        "examined": len(examined), "exempt": len(exempt), "unreadable": len(unreadable),
        "missing": kinds("MISSING"), "duplicate": kinds("DUPLICATE"),
        "build_in_pr_heuristic": kinds("BUILD-IN-PR"),
        "not_applicable": states("n/a"),
        "present": sum(1 for rs in all_rows.values() for r in rs if r["via"]),
        "present_via_ruleset": sum(1 for rs in all_rows.values() for r in rs if r["via"] == "org-ruleset"),
        "rulesets": [rs["name"] for rs in rulesets],
        "repos_clean": sum(1 for fs in report.values() if not fs), "errors": len(errors),
    }
    if args.json and args.json != "-":
        with open(args.json, "w") as fh:
            fh.writelines(json.dumps(r, sort_keys=True) + "\n" for r in out_rows)
    if args.json == "-":
        print(json.dumps({"summary": summary, "repos": report, "unreadable": unreadable,
                          "exempt": exempt, "errors": errors}, indent=1))
    else:
        for full in sorted(report):
            if report[full]:
                print("\n".join(format_findings(full, report[full])))
        for u in unreadable:
            print(f"unreadable {u} (no such repo, or the token cannot read it)")
        for e in errors:
            print(f"::warning::{e}")
        print(f"exempt: {', '.join(sorted(exempt)) or 'none'}")
        print("note: dependabot-alerts is a repo setting and cannot be detected from workflow files; "
              "BUILD-IN-PR is a text heuristic")
        print()
    print("FDS-CONCERNS-RESULT " + json.dumps(summary, separators=(",", ":")))

    if not examined:
        print("::error::examined ZERO repos — refusing to report success on an empty census")
        return 1
    if errors:
        return 1
    if summary["missing"] and args.fail_on_missing:
        print(f"::error::{summary['missing']} MISSING concern(s) across the fleet")
        return 1
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Report adopting repos whose osv-scan pin lags the template.")
    ap.add_argument("--org", default="bounded-systems")
    # A cloud session cannot enumerate the org — `GET /orgs/{org}/repos` is 403 at
    # the egress proxy ("sessions are bound to their configured repositories"),
    # which is why the census belongs in a workflow. `--repos` makes the tool
    # usable from a session anyway, for spot-checking a handful by name.
    ap.add_argument("--repos", help="comma-separated repo names; skips org enumeration")
    ap.add_argument("--repo-root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--json", nargs="?", const="-", metavar="PATH",
                    help="bare: emit the full report as JSON on stdout. With --concerns and a PATH: "
                         "write one JSON object per (repo, concern) line to PATH (the readable "
                         "report stays on stdout)")
    ap.add_argument("--fail-on-lag", action="store_true", help="exit 1 if any caller is behind")
    ap.add_argument("--concerns", action="store_true",
                    help="concerns census: per repo, report MISSING/DUPLICATE security concerns "
                         "(concerns.yml) and BUILD-IN-PR; examines repos with no osv-scan caller too")
    ap.add_argument("--extra-repos", help="comma-separated owner/name repos appended to the census "
                                          "(non-org repos, when the token can read them)")
    ap.add_argument("--fail-on-missing", action="store_true",
                    help="with --concerns: exit 1 if any concern has no owner")
    args = ap.parse_args(argv)

    import pathlib
    root = pathlib.Path(args.repo_root)
    token = real_token()
    if args.concerns:
        return concerns_main(args, root, token)
    tpl = template_pin(root)
    if not args.repos and not token:
        # Run 47023890550: the org listing 403'd on the runner's shared IP (60/hour
        # unauthenticated) and the step died with a bare HTTP 403. Say what is missing.
        print("::error::listing the org needs a token in GH_TOKEN or GITHUB_TOKEN (the unauthenticated "
              "API limit of 60 requests/hour is shared per runner IP and was already spent). "
              "Set `env: GH_TOKEN: ${{ github.token }}` on the step, or pass --repos.")
        return 1

    if args.repos:
        listing = [{"name": n.strip(), "private": False} for n in args.repos.split(",") if n.strip()]
    else:
        listing = list_org_repos(args.org, token)

    rows, errors, unreadable_private = [], [], 0
    for r in listing:
        # A private repo is not on raw without a credential. Skipping it and
        # COUNTING it is the honest move: attempting it would 404 and be
        # indistinguishable from "has no caller", quietly shrinking the census.
        if r["private"] and not token:
            unreadable_private += 1
            continue
        try:
            text = fetch_caller(args.org, r["name"], token)
        except RuntimeError as e:
            errors.append(str(e))
            continue
        if text is None:
            continue
        sha = extract_pin(text)
        if sha is None:
            errors.append(f"{r['name']}: has {CALLER_PATH} but no osv-scan pin")
            continue
        n = pin_count(text)
        rows.append({
            "repo": r["name"],
            "pin": sha,
            "state": classify(sha, tpl, is_ancestor(sha, tpl, cwd=root)),
            **({"pins_found": n} if n != 1 else {}),
        })
    summary_note = f"{unreadable_private} private repo(s) were not examined" if unreadable_private else None

    behind = [r for r in rows if r["state"] == "behind"]
    summary = {
        "template": tpl,
        "callers": len(rows),
        "current": sum(1 for r in rows if r["state"] == "current"),
        "behind": len(behind),
        "unknown": sum(1 for r in rows if r["state"] == "unknown"),
        "ahead_or_diverged": sum(1 for r in rows if r["state"] == "ahead-or-diverged"),
        "authenticated": bool(token),
        "unexamined_private": unreadable_private,
        "errors": len(errors),
    }

    if args.json:
        print(json.dumps({"summary": summary, "rows": rows, "errors": errors}, indent=1))
    else:
        width = max((len(r["repo"]) for r in rows), default=4)
        for r in sorted(rows, key=lambda r: (r["state"] != "behind", r["repo"])):
            mark = {"current": "✓", "behind": "✗", "unknown": "?", "ahead-or-diverged": "!"}[r["state"]]
            print(f"{mark} {r['repo']:<{width}}  {r['pin'][:7]}  {r['state']}")
        for e in errors:
            print(f"::warning::{e}")
        if summary_note:
            print(f"::notice::unauthenticated — {summary_note}")
        print()
    # One machine-readable line, the same idiom as FDS-CLAIM-RESULT / FDS-PARITY-RESULT:
    # greppable out of a job log without parsing the table.
    print("FDS-PINS-RESULT " + json.dumps(summary, separators=(",", ":")))

    # Refuse to report success on an empty census — the hollow-green shape
    # check_template_pins.py already guards against one lane over.
    if not rows:
        print("::error::found ZERO callers — refusing to report success on an empty census")
        return 1
    if errors:
        return 1
    if behind and args.fail_on_lag:
        names = ", ".join(r["repo"] for r in behind)
        print(f"::error::{len(behind)} caller(s) lag the template ({tpl[:7]}): {names}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
