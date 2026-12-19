#!/usr/bin/env python3
# Tests the scan step's exit-code triage, extracted from osv-scan.yml and run the way
# GitHub actually runs it.
#
# WHY `bash -e` MATTERS ENOUGH TO HAVE ITS OWN TEST FILE:
# GitHub invokes run steps as `bash -e {0}` — errexit comes in on the COMMAND LINE, not
# from anything in the script. The first version of the triage relied on `set -uo
# pipefail` and assumed errexit was off; the shell therefore exited the instant
# osv-scanner returned 1, and `report-only` silently did nothing. A local test that ran
# plain `bash script.sh` passed anyway, because it never reproduced the -e.
#
# So every case here runs through `bash -e`, deliberately. If someone reintroduces the
# bug by dropping `set +e`, the report-only cases fail here instead of on 80 repos.
#
# The property that must hold in every mode: report-only downgrades VULNERABILITY
# findings (exit 1) and nothing else. A tool/network failure (any other non-zero) fails
# hard even under grace — a lane that cannot run must never report green.
import base64
import datetime
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "osv-scan.yml"
sys.path.insert(0, str(ROOT / "tools"))
SIGPROBE = __import__("nix-sigprobe-export")

# How the runner starts every run step: the job's `defaults.run.shell`, with the script path for {0}.
# Long options first: bash takes --long options only before single-letter ones, and `-p --noprofile` exits 2 on "--: invalid option"
# without running the script. test_bash_env_runs_nothing proves the body runs under this exact line.
JOB_SHELL = "/bin/bash --noprofile --norc -p -eu -o pipefail {0}"
# Each step's first three lines (the job comment says why). Line 1 names that step's allowlist; lines 2-3 are the same everywhere.
PRELUDE_RE = re.compile(r"\A          keep=' (?:[A-Z_]+ )*'   # [^\n]*\n")
PRELUDE_TAIL = ('          for v in $(compgen -e); do case "$keep" in *" $v "*) ;; *) unset -v "$v" ;; esac; done\n'
                "          export PATH=/usr/bin:/bin LC_ALL=C\n")
FIXED_PATH = "export PATH=/usr/bin:/bin LC_ALL=C"


def _clean_path():
    # The tools the steps run, found on this machine's PATH now, before any test plants a decoy. The nix sandbox has no /usr/bin,
    # so the tests point the prelude's fixed PATH here; everything else about the prelude runs as written.
    dirs = [os.path.dirname(sys.executable)]
    for t in ("bash", "git", "base64", "find", "sort", "grep", "dirname", "date", "cat", "sh"):
        w = shutil.which(t)
        if w and os.path.dirname(w) not in dirs:
            dirs.append(os.path.dirname(w))
    return ":".join(dirs)


CLEAN_PATH = _clean_path()


def as_github(body):
    """A step's text as it runs here: only the prelude's fixed PATH changes, to this machine's tool directories."""
    assert body.count(FIXED_PATH) == 1, "every run step sets its fixed PATH exactly once, in the prelude"
    return body.replace(FIXED_PATH, f"export PATH={CLEAN_PATH} LC_ALL=C")


def github_argv(script):
    """The job's shell line, as the runner runs it, with this machine's bash for /bin/bash (the nix sandbox has none)."""
    argv = JOB_SHELL.split()
    return [shutil.which("bash") or "/bin/bash", *argv[1:-1], str(script)]


def extract_step(name):
    """Pull a named step's run: block out of the workflow without needing PyYAML."""
    lines = WORKFLOW.read_text().split("\n")
    start = next(
        i for i, l in enumerate(lines)
        if l.strip().startswith(f"- name: {name}")
    )
    run_at = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    base = len(lines[run_at]) - len(lines[run_at].lstrip()) + 2
    body = []
    for l in lines[run_at + 1:]:
        if l.strip() and (len(l) - len(l.lstrip())) < base:
            break
        body.append(l[base:] if len(l) > base else "")
    return "\n".join(body) + "\n"


# The scan step runs the scanner by absolute path, chosen by a GitHub expression on runner.environment (see osv-scan.yml). That
# expression is the one call; these tests swap it for the path of their stub, so the triage runs exactly as written.
STORE = "/nix/store/69jfy7z8hdbbdxnrzllx9qlx6yky3c78-osv-scanner-2.7.0"
CALL = ("\"${{ runner.environment == 'github-hosted' && '/usr/local/bin/osv-scanner' || '"
        + STORE + "/bin/osv-scanner' }}\"")


def extract_scan_step(scanner):
    body = extract_step("Scan dependencies for known vulnerabilities")
    assert body.count(CALL) == 1, "the scan step must call the scanner exactly once, by the runner-kind expression"
    return body.replace(CALL, '"%s"' % scanner)


def extract_realise_step():
    return extract_step("Realise osv-scanner 2.7.0 from nixpkgs (self-hosted)")


def extract_discovery_step():
    return extract_step("Discover scan targets")


class ScanPosture(unittest.TestCase):
    def run_step(self, scanner_exit, report_only, grace_expires="",
                 targets="--lockfile=stub.lock"):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            stub = td / "osv-scanner"
            stub.write_text(f'#!/bin/sh\necho "stub scanner"\nexit {scanner_exit}\n')
            stub.chmod(0o755)
            script = td / "step.sh"
            script.write_text(as_github(extract_scan_step(stub)))
            return subprocess.run(
                # The job's shell exactly as GitHub runs it (-e among its flags). This is the point of the test.
                github_argv(script),
                capture_output=True, text=True,
                env={
                    # The stub dir comes FIRST so it shadows any real osv-scanner;
                    # the ambient PATH after it is what lets bash/git resolve in
                    # both runners (the nix sandbox has no /usr/bin).
                    "PATH": f"{td}:" + os.environ.get("PATH", "/usr/bin:/bin"),
                    "REPORT_ONLY": report_only,
                    "GRACE_EXPIRES": grace_expires,
                    "TARGETS": targets,
                },
            )

    def test_clean_passes_in_both_modes(self):
        for ro in ("false", "true"):
            with self.subTest(report_only=ro):
                self.assertEqual(self.run_step(0, ro).returncode, 0)

    def test_vulns_fail_hard_by_default(self):
        r = self.run_step(1, "false")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("::warning::", r.stdout)

    def test_vulns_downgraded_under_grace(self):
        r = self.run_step(1, "true")
        self.assertEqual(r.returncode, 0, f"grace did not apply under bash -e: {r.stdout}")
        self.assertIn("::warning::", r.stdout)

    def test_tool_failure_fails_hard_even_under_grace(self):
        # The security-critical case: grace must never mask a scanner that could not run.
        for ro in ("false", "true"):
            for code in (2, 127):
                with self.subTest(report_only=ro, scanner_exit=code):
                    r = self.run_step(code, ro)
                    self.assertEqual(r.returncode, code)
                    self.assertIn("::error::", r.stdout)

    def test_step_actually_clears_errexit(self):
        # Guards the fix directly, so the intent survives a future refactor of the body.
        self.assertRegex(extract_scan_step("/x"), r"(?m)^\s*set \+e\s*$")

    def test_empty_target_list_fails_loudly(self):
        # The step is gated on discovery's count != 0, so an empty TARGETS means the
        # gate itself broke. That must be a red, never a scan of nothing — even with
        # a scanner that would have exited 0.
        r = self.run_step(0, "false", targets="")
        self.assertEqual(r.returncode, 1)
        self.assertIn("::error::", r.stdout)
        self.assertNotIn("stub scanner", r.stdout)


    def test_a_wrong_pinned_path_fails_and_never_falls_back_to_path(self):
        # The pinned path is missing (a wrong pin, or a runner without it): the step must fail hard in every mode, and an
        # osv-scanner on PATH must never run in its place.
        for ro in ("false", "true"):
            with self.subTest(report_only=ro), tempfile.TemporaryDirectory() as td:
                td = pathlib.Path(td)
                decoy = td / "osv-scanner"
                decoy.write_text('#!/bin/sh\necho "decoy on PATH"\nexit 0\n')
                decoy.chmod(0o755)
                script = td / "step.sh"
                script.write_text(as_github(extract_scan_step(td / "missing" / "bin" / "osv-scanner")))
                r = subprocess.run(github_argv(script), capture_output=True, text=True,
                                   env={"PATH": f"{td}:" + os.environ.get("PATH", "/usr/bin:/bin"), "REPORT_ONLY": ro,
                                        "GRACE_EXPIRES": "", "TARGETS": "--lockfile=stub.lock"})
                self.assertEqual(r.returncode, 127, r.stdout + r.stderr)
                self.assertIn("::error::", r.stdout)
                self.assertNotIn("decoy on PATH", r.stdout)


class Pins(unittest.TestCase):
    def test_the_store_path_appears_only_where_it_is_used_and_agrees(self):
        text = WORKFLOW.read_text()
        code = [l for l in text.split("\n") if not l.strip().startswith("#")]
        uses = [l for l in code if "osv-scanner-" in l and "/nix/store/" in l]
        self.assertEqual(len(uses), 2, uses)                       # the realise step's P= and the scan call
        self.assertTrue(all(STORE in l for l in uses), uses)
        others = [l for l in code if "/nix/store/" in l and l not in uses]
        self.assertEqual([l.strip() for l in others], ["PROBE=" + SIGPROBE.store_path()], others)
        self.assertIn("P=" + STORE, extract_realise_step())

    def test_every_scanner_call_is_an_absolute_path(self):
        for name in ("Install osv-scanner v2.4.0 (digest-pinned)", "Realise osv-scanner 2.7.0 from nixpkgs (self-hosted)",
                     "Scan dependencies for known vulnerabilities"):
            for l in extract_step(name).split("\n"):
                t = l.strip()
                if t.startswith("#") or "osv-scanner" not in t or "releases/download" in t:
                    continue
                for w in t.replace('"', " ").split():
                    if w.endswith("osv-scanner") and not w.startswith("/") and not w.startswith("$P/") and "/" in w:
                        self.fail(f"relative scanner path in {name}: {t}")
                    self.assertNotEqual(w, "osv-scanner", f"bare osv-scanner (PATH lookup) in {name}: {t}")

    def test_the_two_install_steps_are_exclusive_by_runner_kind(self):
        text = WORKFLOW.read_text()
        self.assertIn("      - name: Install osv-scanner v2.4.0 (digest-pinned)\n        if: runner.environment == 'github-hosted'\n", text)
        self.assertIn("      - name: Realise osv-scanner 2.7.0 from nixpkgs (self-hosted)\n        if: runner.environment != 'github-hosted'\n", text)


class Realise(unittest.TestCase):
    """The self-hosted step's own checks, run for real under the job's shell. `nix` and `nix-store` are fakes that answer as a
    daemon would: store info's trusted, the probe's validity and import, and the realise. The store path is a directory this test
    controls. The checks themselves are the workflow's text. The real daemon answers on bd-ci-eval, in this lane's first
    self-hosted run; these tests show the step reads those answers right and fails closed on every other one."""

    def run_realise(self, trusted="false", info=None, probe_valid=False, import_result="refuse", writable=False, env_extra=None,
                    path_first=None):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            nixbin = td / "nixbin"; nixbin.mkdir()
            info = info if info is not None else '{"trusted":%s,"url":"daemon","version":"2.35.6"}' % trusted
            (td / "info").write_text(info)
            (nixbin / "nix").write_text(
                '#!/bin/sh\n[ "$*" = "--extra-experimental-features nix-command --store daemon store info --json" ] || exit 9\n'
                'cat "%s"\n' % (td / "info"))
            valid = td / "probe-valid"
            if probe_valid:
                valid.touch()
            (nixbin / "nix-store").write_text("""#!/bin/sh
[ "$1 $2" = "--store daemon" ] || exit 9
case "$3" in
  --check-validity) [ "$4" = "%(probe)s" ] || exit 9; [ -e "%(valid)s" ] ;;
  --import) cat > "%(td)s/imported"
    case "%(imp)s" in
      accept) touch "%(valid)s"; echo "%(probe)s" ;;
      refuse) echo "error: cannot add path '%(probe)s' because it lacks a signature by a trusted key" >&2; exit 1 ;;
      *) echo "error: cannot connect to socket" >&2; exit 1 ;;
    esac ;;
  --realise) echo "$4" ;;
  *) exit 9 ;;
esac
""" % {"probe": SIGPROBE.store_path(), "valid": valid, "td": td, "imp": import_result})
            store = td / "store"; pth = store / "osv"; (pth / "bin").mkdir(parents=True)
            scanner = pth / "bin" / "osv-scanner"
            scanner.write_text('#!/bin/sh\necho "scanner ran $*"\n')
            for f in (nixbin / "nix", nixbin / "nix-store", scanner):
                f.chmod(0o755)
            if not writable:
                for d in (scanner, pth / "bin", pth, store):
                    d.chmod(0o555)
            body = extract_realise_step()
            assert body.count("P=" + STORE) == 1 and body.count("NIX=/nix/var/nix/profiles/default/bin") == 1
            body = body.replace("P=" + STORE, f"P={pth}").replace("NIX=/nix/var/nix/profiles/default/bin", f"NIX={nixbin}")
            body = body.replace("for f in /nix/store ", f"for f in {store} ")
            script = td / "step.sh"; script.write_text(as_github(body))
            env = {"PATH": (f"{path_first}:" if path_first else "") + os.environ.get("PATH", "/usr/bin:/bin")}
            env.update(env_extra or {})
            try:
                r = subprocess.run(github_argv(script), capture_output=True, text=True, env=env)
                imported = (td / "imported").read_bytes() if (td / "imported").exists() else None
                return r, imported
            finally:
                for d in (store, pth, pth / "bin"):
                    d.chmod(0o755)

    def assert_refused(self, r, *needles):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::error::", r.stdout)
        self.assertNotIn("scanner ran", r.stdout)
        for n in needles:
            self.assertIn(n, r.stdout)

    @unittest.skipIf(os.geteuid() == 0, "root can write a 0555 directory")
    def test_an_untrusted_connection_and_a_refused_probe_run_the_scanner(self):
        for t in ("false", "0"):
            with self.subTest(trusted=t):
                r, imported = self.run_realise(trusted=t)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("refused the unsigned probe", r.stdout)
                self.assertIn("scanner ran --version", r.stdout)
                self.assertEqual(imported, SIGPROBE.export(), "the step must import exactly the generator's unsigned export")

    def test_a_daemon_that_trusts_this_connection_refuses(self):
        for t in ("true", "1"):
            with self.subTest(trusted=t):
                self.assert_refused(self.run_realise(trusted=t)[0], "trusts this job's connection")

    def test_store_info_without_a_trusted_answer_refuses(self):
        for info in ('{"url":"daemon"}', '{"trusted":null}', '{"trusted":"false"}', "not json", ""):
            with self.subTest(info=info):
                self.assert_refused(self.run_realise(info=info)[0])

    def test_a_daemon_that_takes_the_unsigned_probe_refuses_and_names_the_stray_path(self):
        r, _ = self.run_realise(import_result="accept")
        self.assert_refused(r, "imported the unsigned probe", SIGPROBE.store_path(), "until root deletes it")

    def test_a_probe_already_in_the_store_refuses_and_names_it(self):
        r, imported = self.run_realise(probe_valid=True)
        self.assert_refused(r, "already in the store", SIGPROBE.store_path())
        self.assertIsNone(imported, "with the probe already valid, the step must not import again")

    def test_an_import_that_fails_for_another_reason_refuses(self):
        self.assert_refused(self.run_realise(import_result="broken")[0], "not for a missing signature")

    def test_no_client_config_and_no_id_decide_anything(self):
        # The old checks read `nix config show` (the client's view) and `id` (found through PATH). Neither is left: a lying or
        # failing `id` first on PATH, and NIX_CONFIG claiming a strict daemon, change nothing.
        body = extract_realise_step()
        self.assertNotIn("config show", body)
        self.assertIsNone(re.search(r"(?m)(^|[\s$(])id\s", body), "the realise step must not run id")
        with tempfile.TemporaryDirectory() as dd:
            for mode, text in (("lies", "#!/bin/sh\ntouch %s/ran; echo root\n"), ("fails", "#!/bin/sh\ntouch %s/ran; exit 1\n")):
                with self.subTest(id=mode):
                    (pathlib.Path(dd) / "id").write_text(text % dd); (pathlib.Path(dd) / "id").chmod(0o755)
                    r, _ = self.run_realise(trusted="true", path_first=dd,
                                            env_extra={"NIX_CONFIG": "require-sigs = true\ntrusted-users = root"})
                    self.assert_refused(r, "trusts this job's connection")
                    self.assertFalse((pathlib.Path(dd) / "ran").exists(), "a decoy id ran")

    @unittest.skipIf(os.geteuid() == 0, "root can write anything")
    def test_a_path_this_user_can_write_refuses(self):
        self.assert_refused(self.run_realise(writable=True)[0], "writable by")


class SigProbe(unittest.TestCase):
    def test_the_workflow_carries_the_generators_probe(self):
        body = extract_realise_step()
        self.assertIn("PROBE=%s\n" % SIGPROBE.store_path(), body)
        self.assertIn("OSV_SIGPROBE=%s\n" % base64.b64encode(SIGPROBE.export()).decode(), body)

    def test_the_probe_is_unsigned_and_input_addressed(self):
        e = SIGPROBE.export()
        # The stream ends: no references, empty deriver, no signature (0), end of stream (0).
        self.assertTrue(e.endswith(b"\0" * 8 * 4), "the export must carry no references, deriver or signature")
        self.assertRegex(SIGPROBE.store_path(), r"^/nix/store/[0-9a-df-np-sv-z]{32}-osv-require-sigs-probe$")


class Discovery(unittest.TestCase):
    """The discovery step is the fix for the hooksmith#108 class (.github#103): git,
    not the scanner's directory walk, decides what gets scanned.

    Each case runs the step's run: block against a synthesized git repo. The one that
    matters most is the gitignored-but-tracked lockfile — the exact shape that shipped
    sixteen advisories behind a green check for months, because osv-scanner's walk
    applies .gitignore patterns without git's tracked-file exemption.
    """

    def run_discovery(self, setup, extra_env={}, git_init=True, teardown=None):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            repo.mkdir()
            out = td / "github_output"
            out.touch()
            # HOME is pointed away from the real one so a developer's global git
            # config (core.excludesFile especially) cannot leak into the fixture.
            env = dict(os.environ, HOME=str(td), GITHUB_OUTPUT=str(out))

            def git(*args):
                subprocess.run(["git", *args], cwd=repo, check=True,
                               capture_output=True, env=env)

            if git_init:
                git("init", "-q")
            setup(repo, git)
            script = td / "step.sh"
            script.write_text(as_github(extract_discovery_step()))
            try:
                r = subprocess.run(github_argv(script), cwd=repo, capture_output=True, text=True, env=dict(env, **extra_env))
            finally:
                if teardown:
                    teardown(repo)
            return r, out.read_text()

    def test_gitignored_tracked_lockfile_is_still_discovered(self):
        # THE regression test. Tracked + listed in .gitignore is what blinded the
        # recursive walk; git ls-files must surface it anyway.
        def setup(repo, git):
            (repo / "Cargo.lock").write_text("")
            git("add", "-f", "Cargo.lock")
            (repo / ".gitignore").write_text("Cargo.lock\n")
            git("add", ".gitignore")

        r, out = self.run_discovery(setup)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("count=1", out)
        self.assertIn("--lockfile=Cargo.lock", out)

    def assert_failed(self, r, out):
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("count=", out, "a failed discovery must write no outputs")

    def test_no_targets_fails(self):
        # Zero targets is a failure, never a pass: nothing scannable, a wrong scan-path and a failed enumeration must never
        # look like a clean scan. No caller of the lane has zero targets today.
        r, out = self.run_discovery(lambda repo, git: None)
        self.assert_failed(r, out)
        self.assertIn("::error::", r.stdout)
        self.assertIn("nothing to scan", r.stdout)

    def test_git_failing_fails_the_step(self):
        # Not a git repository: git ls-files exits non-zero, even with a converted SBOM present to scan.
        r, out = self.run_discovery(lambda repo, git: (repo / "deno-lock.cdx.json").write_text("{}"), git_init=False)
        self.assert_failed(r, out)

    @unittest.skipIf(os.geteuid() == 0, "root can read a 0000 directory")
    def test_find_failing_fails_the_step(self):
        # An unreadable directory makes find exit 1. A tracked lockfile is there, so the failure is the only thing to see.
        def setup(repo, git):
            (repo / "go.mod").write_text(""); git("add", "go.mod")
            (repo / "locked").mkdir(); (repo / "locked").chmod(0)
        r, out = self.run_discovery(setup, teardown=lambda repo: (repo / "locked").chmod(0o755))
        self.assert_failed(r, out)

    def test_untracked_lockfile_is_not_a_target(self):
        # Git is the authority in both directions: a lockfile on disk but not
        # tracked is not scanned, rather than depending on walk order and ignores.
        def setup(repo, git):
            (repo / "package-lock.json").write_text("{}")

        r, out = self.run_discovery(setup)
        self.assert_failed(r, out)

    def test_converted_sbom_joins_the_target_list(self):
        # deno-lock.cdx.json is written by the convert step and is untracked by
        # construction — it must be targeted anyway (via find, not ls-files).
        def setup(repo, git):
            (repo / "deno-lock.cdx.json").write_text("{}")

        r, out = self.run_discovery(setup)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("count=1", out)
        self.assertIn("--lockfile=./deno-lock.cdx.json", out)

    def test_tracked_lockfiles_enumerate_across_ecosystems_and_depths(self):
        def setup(repo, git):
            (repo / "go.mod").write_text("")
            (repo / "sub").mkdir()
            (repo / "sub" / "bun.lock").write_text("")
            git("add", "go.mod", "sub/bun.lock")

        r, out = self.run_discovery(setup)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("count=2", out)
        self.assertIn("--lockfile=go.mod", out)
        self.assertIn("--lockfile=sub/bun.lock", out)

    def test_basename_match_is_exact_not_substring(self):
        # `not-a-go.mod` or `go.mod.bak` must not sneak in: a file the scanner
        # cannot parse would red the run, so the match anchors on path boundaries.
        def setup(repo, git):
            (repo / "not-a-go.mod").write_text("")
            (repo / "go.mod.bak").write_text("")
            git("add", "not-a-go.mod", "go.mod.bak")

        r, out = self.run_discovery(setup)
        self.assert_failed(r, out)


RUN_STEPS = ("Install osv-scanner v2.4.0 (digest-pinned)", "Realise osv-scanner 2.7.0 from nixpkgs (self-hosted)",
             "Convert deno.lock npm subsets to scannable SBOMs", "Discover scan targets",
             "Scan dependencies for known vulnerabilities")


class CleanShell(unittest.TestCase):
    """Every run step starts in the job's clean shell and keeps only the names it lists. Each case plants a hostile environment
    for real and runs a step through the job's shell line: the planted thing must have no effect."""

    def test_the_job_shell_and_every_steps_prelude(self):
        text = WORKFLOW.read_text()
        self.assertIn("    defaults:\n      run:\n        shell: %s\n" % JOB_SHELL, text)
        self.assertNotIn("\n        shell:", text.replace("    defaults:\n      run:\n        shell:", ""),
                         "no step may choose its own shell")
        self.assertEqual(text.count("        run: |\n"), len(RUN_STEPS), "a run step this test does not know")
        for name in RUN_STEPS:
            with self.subTest(step=name):
                body = extract_step(name)
                m = PRELUDE_RE.match(body)
                self.assertIsNotNone(m, "the step must open with its keep= line")
                self.assertTrue(body[m.end():].startswith(PRELUDE_TAIL), "lines 2-3 must be the shared prelude, verbatim")

    def discover(self, extra_env, path_first=None, git_init=True):
        # One tracked go.mod: a clean run finds exactly it.
        def setup(repo, git):
            (repo / "go.mod").write_text(""); git("add", "go.mod")
        env = dict(extra_env)
        if path_first:
            env["PATH"] = f"{path_first}:" + os.environ.get("PATH", "/usr/bin:/bin")
        return Discovery.run_discovery(Discovery(), setup, extra_env=env, git_init=git_init)

    def assert_clean(self, r, out):
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("count=1", out)
        self.assertIn("--lockfile=go.mod", out)
        self.assertNotIn("Cargo.lock", out)

    def test_bash_env_runs_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            marker = pathlib.Path(td) / "ran"
            env_file = pathlib.Path(td) / "env.sh"
            env_file.write_text(f"touch {marker}\nexit 0\n")
            for var in ("BASH_ENV", "ENV"):
                with self.subTest(var=var):
                    # The step's own body ran (a clean discovery's output), and the startup file did not: a shell line bash refuses
                    # to start (a usage error exits non-zero too) cannot pass this.
                    r, out = self.discover({var: str(env_file)})
                    self.assert_clean(r, out)
                    self.assertFalse(marker.exists(), f"{var} was read")
                    # and a step that must fail (not a git repository) still fails: `exit 0` in a startup file cannot skip it
                    r, out = self.discover({var: str(env_file)}, git_init=False)
                    self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                    self.assertNotIn("invalid option", r.stdout + r.stderr)
                    self.assertFalse(marker.exists(), f"{var} was read")

    def test_an_exported_function_shadows_no_builtin_or_tool(self):
        with tempfile.TemporaryDirectory() as td:
            marker = pathlib.Path(td) / "ran"
            fn = "() { touch %s; echo Cargo.lock; }" % marker
            env = {"BASH_FUNC_%s%%%%" % n: fn for n in ("compgen", "unset", "export", "git", "printf", "echo", "find")}
            r, out = self.discover(env)
            self.assert_clean(r, out)
            self.assertFalse(marker.exists(), "an exported function ran")

    def test_shellopts_xtrace_with_a_secret_bearing_ps4_leaks_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            secret = pathlib.Path(td) / "secret"
            secret.write_text("s3cr3t-token-value\n")
            r, out = self.discover({"SHELLOPTS": "xtrace", "BASHOPTS": "extdebug", "PS4": "+$(cat %s) " % secret})
            self.assert_clean(r, out)
            self.assertNotIn("s3cr3t", r.stdout + r.stderr + out)

    def test_a_decoy_first_on_path_never_runs(self):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td) / "decoys"; d.mkdir()
            marker = pathlib.Path(td) / "ran"
            for tool in ("git", "grep", "find", "sort", "date", "python3", "base64", "cat"):
                (d / tool).write_text(f"#!/bin/sh\ntouch {marker}\necho Cargo.lock\n")
                (d / tool).chmod(0o755)
            r, out = self.discover({}, path_first=d)
            self.assert_clean(r, out)
            self.assertFalse(marker.exists(), "a decoy on PATH ran")

    def test_the_scanner_sees_only_the_allowlist(self):
        # The scan step's children get the names it keeps, its fixed PATH and what bash itself sets; nothing planted.
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            dump = td / "env"
            stub = td / "osv-scanner"
            stub.write_text(f"#!/bin/sh\nenv > {dump}\nexit 0\n"); stub.chmod(0o755)
            script = td / "step.sh"; script.write_text(as_github(extract_scan_step(stub)))
            # A name nobody has heard of yet, made up at test time: the allowlist must not need to know it to drop it.
            unknown = "NEW_%s" % os.urandom(6).hex().upper()
            planted = {"LD_PRELOAD": "/nonexistent/evil.so", "NIX_CONFIG": "x", "NIX_REMOTE": "x", "PS4": "x", "IFS": "x",
                       "GITHUB_ENV": "x", "OSV_EVIL": "x", unknown: "x"}
            r = subprocess.run(github_argv(script), capture_output=True, text=True,
                               env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "REPORT_ONLY": "false", "GRACE_EXPIRES": "",
                                    "TARGETS": "--lockfile=x.lock", "HOME": str(td), **planted})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            names = {l.split("=", 1)[0] for l in dump.read_text().splitlines() if "=" in l and not l.startswith(" ")}
            allowed = {"REPORT_ONLY", "GRACE_EXPIRES", "TARGETS", "HOME", "PATH", "LC_ALL", "PWD", "SHLVL", "_", "OLDPWD"}
            self.assertLessEqual(names, allowed, names - allowed)
            self.assertNotIn(unknown, dump.read_text())
            self.assertIn(f"PATH={CLEAN_PATH}\n", dump.read_text())


class Convert(unittest.TestCase):
    def test_git_failing_fails_the_step(self):
        # The convert step's enumeration used to end in `|| true`, so a failing git converted nothing and passed.
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            script = td / "step.sh"; script.write_text(as_github(extract_step("Convert deno.lock npm subsets to scannable SBOMs")))
            r = subprocess.run(github_argv(script), cwd=td, capture_output=True, text=True,
                               env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(td)})
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_no_deno_lock_is_a_quiet_pass(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(td)}
            subprocess.run(["git", "init", "-q"], cwd=td, check=True, env=env)
            script = td / "step.sh"; script.write_text(as_github(extract_step("Convert deno.lock npm subsets to scannable SBOMs")))
            r = subprocess.run(github_argv(script), cwd=td, capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class GraceExpiry(unittest.TestCase):
    """Adoption grace must be able to END.

    Unbounded grace is the `required-baseline.yml` failure shape (infra#135): a control
    that reads green while gating nothing. It masked a CVSS 8.8 on `site` for exactly
    that reason, which is why the expiry fails CLOSED in every ambiguous case.

    Dates are computed relative to today rather than hardcoded — a fixed date would turn
    these into tests that silently invert once it passes, which is the same class of rot
    they exist to prevent.
    """

    run_step = ScanPosture.run_step

    @staticmethod
    def _offset(days):
        return (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
        ).strftime("%Y-%m-%d")

    def test_future_expiry_still_grants_grace(self):
        r = self.run_step(1, "true", self._offset(30))
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("::warning::", r.stdout)
        self.assertIn(self._offset(30), r.stdout)

    def test_expiry_today_still_grants_grace(self):
        # Boundary: grace lasts THROUGH its final day, so an expiry set for today is a
        # warning and not yet a failure. Off-by-one here would fail repos a day early.
        r = self.run_step(1, "true", self._offset(0))
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("::warning::", r.stdout)

    def test_past_expiry_fails_hard(self):
        r = self.run_step(1, "true", self._offset(-1))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("::error::", r.stdout)
        self.assertIn("EXPIRED", r.stdout)

    def test_absent_expiry_warns_that_grace_is_unbounded(self):
        # Still exit 0 — adoption must never be blocked by the absence of a date — but
        # the run says so every time rather than looking like ordinary grace.
        r = self.run_step(1, "true", "")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("NO EXPIRY", r.stdout)

    def test_malformed_expiry_fails_closed(self):
        # A typo must not be the most permissive setting available.
        for bad in ("soon", "2026-13-01x", "31-10-2026", "2026/10/31", "2026-1-1"):
            with self.subTest(grace_expires=bad):
                r = self.run_step(1, "true", bad)
                self.assertEqual(r.returncode, 1, f"{bad!r} granted grace: {r.stdout}")
                self.assertIn("::error::", r.stdout)

    def test_expiry_never_rescues_a_broken_scanner(self):
        # The security-critical interaction: a tool/network failure fails hard even with
        # grace live and unexpired. Grace downgrades findings, never a lane that could
        # not run.
        for code in (2, 127):
            with self.subTest(scanner_exit=code):
                r = self.run_step(code, "true", self._offset(30))
                self.assertEqual(r.returncode, code)
                self.assertIn("::error::", r.stdout)

    def test_expiry_is_inert_without_report_only(self):
        # Hard-fail posture ignores the date entirely — a stale grace-expires left behind
        # on a cleaned-up repo must not change behaviour in either direction.
        self.assertEqual(self.run_step(1, "false", self._offset(-1)).returncode, 1)
        self.assertEqual(self.run_step(0, "false", self._offset(-1)).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
