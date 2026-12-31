"""End-to-end tests for gate.py and the recorded results.

Run from the repository root:  python -m unittest discover -s tests -v
Needs bandit==1.9.4; no network, Semgrep or CodeQL installation required.
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
           PATH=os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", ""))
SECRET = 'SECRET_KEY = "hunter2hunter2"\n'


class TempDirTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.app = os.path.join(self.tmp, "app")
        os.mkdir(self.app)

    def write(self, name, content):
        path = os.path.join(self.app, name)
        with open(path, "wb") as fh:
            fh.write(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def gate(self, *args, expect, env=ENV, cwd=None):
        """Run the gate, check exit status, return (blocking findings, process)."""
        report = os.path.join(self.tmp, "report.json")
        if os.path.exists(report):
            os.remove(report)
        p = subprocess.run([sys.executable, os.path.join(ROOT, "gate.py"), *args, "--json", report],
                           capture_output=True, text=True, env=env, cwd=cwd or self.tmp)
        self.assertEqual(p.returncode, expect, p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        if expect == 2:
            self.assertIn("gate: ERROR", p.stderr)
            return None, p
        with open(report) as fh:
            return json.load(fh)["blocking"], p


class GateDecision(TempDirTest):
    def test_clean_code_passes(self):
        self.write("a.py", "def f():\n    return 1\n")
        self.assertEqual(self.gate("app", expect=0)[0], [])

    def test_hardcoded_secret_blocks(self):
        self.write("a.py", SECRET)
        blocking, _ = self.gate("app", expect=1)
        self.assertEqual({f["rule"] for f in blocking}, {"FT11-hardcoded-credential", "B105"})

    def test_allow_list_accepts_only_listed_findings(self):
        self.write("a.py", SECRET)
        allow = os.path.join(self.tmp, "allow")
        with open(allow, "w") as fh:
            fh.write("# reviewed\napp/a.py:1:FT11-hardcoded-credential\n")
        blocking, _ = self.gate("app", "--allow", allow, expect=1)
        self.assertEqual([f["rule"] for f in blocking], ["B105"])
        with open(allow, "a") as fh:
            fh.write("app/a.py:1:B105\n")
        self.gate("app", "--allow", allow, expect=0)

    def test_balance_race_augmented_assignment_blocks(self):
        self.write("a.py", "def debit(a, x):\n    a.balance -= x\n")
        blocking, _ = self.gate("app", expect=1)
        self.assertEqual([f["rule"] for f in blocking], ["FT03-balance-race"])

    @unittest.expectedFailure  # known FT03 gap; rule pack v2 is frozen, needs a new version
    def test_balance_race_plain_assignment_blocks(self):
        self.write("a.py", "def debit(a, x):\n    a.balance = a.balance - x\n")
        self.gate("app", expect=1)


class UnscannableFiles(TempDirTest):
    def assert_unscannable(self, path="app", name="a.py"):
        blocking, _ = self.gate(path, expect=1)
        bad = [f for f in blocking if f["rule"] == "unscannable-file"]
        self.assertEqual([os.path.basename(f["file"]) for f in bad], [name])  # exactly once
        return blocking

    def test_syntax_error_blocks(self):
        self.write("a.py", SECRET + "def broken(:\n")
        self.assertEqual(self.assert_unscannable()[0]["line"], 2)

    def test_syntax_error_does_not_hide_other_files(self):
        self.write("a.py", "def broken(:\n")
        self.write("b.py", SECRET)
        self.assertIn("FT11-hardcoded-credential", {f["rule"] for f in self.assert_unscannable()})

    def test_single_file_argument(self):
        self.write("a.py", "def broken(:\n")
        self.assert_unscannable("app/a.py")

    def test_current_directory_argument(self):
        self.write("a.py", "def broken(:\n")
        self.assert_unscannable(".")

    def test_null_byte_blocks(self):
        self.write("a.py", b"x = 1\x00\n")
        self.assert_unscannable()

    def test_undeclared_non_utf8_blocks(self):  # Python itself rejects such a file
        self.write("a.py", b"# caf\xe9\nx = 1\n")
        self.assert_unscannable()

    def test_unknown_encoding_blocks(self):
        self.write("a.py", "# -*- coding: no-such-codec -*-\nx = 1\n")
        self.assert_unscannable()

    def test_dangling_symlink_blocks(self):
        os.symlink("missing.py", os.path.join(self.app, "a.py"))
        self.assert_unscannable()

    def test_deeply_nested_code_blocks_or_scans_without_crashing(self):
        self.write("a.py", "x = " + "-" * 50000 + "1\n")
        self.assert_unscannable()

    def test_reviewer_can_allow_unscannable_file(self):
        self.write("a.py", "def broken(:\n")
        allow = os.path.join(self.tmp, "allow")
        with open(allow, "w") as fh:
            fh.write("app/a.py:1:unscannable-file\n")
        self.gate("app", "--allow", allow, expect=0)


class Encodings(TempDirTest):
    LATIN = b"# -*- coding: latin-1 -*-\n# caf\xe9\n"

    def test_declared_latin1_clean_passes(self):
        self.write("a.py", self.LATIN + b"x = 1\n")
        self.gate("app", expect=0)

    def test_declared_latin1_is_really_scanned(self):
        self.write("a.py", self.LATIN + SECRET.encode())
        blocking, _ = self.gate("app", expect=1)
        self.assertIn("FT11-hardcoded-credential", {f["rule"] for f in blocking})

    def test_utf8_bom_is_really_scanned(self):
        self.write("a.py", b"\xef\xbb\xbf" + SECRET.encode())
        blocking, _ = self.gate("app", expect=1)
        self.assertEqual({f["rule"] for f in blocking}, {"FT11-hardcoded-credential", "B105"})

    def test_utf8_source_under_c_locale(self):
        self.write("a.py", "# café ₦\nx = 1\n")
        self.gate("app", expect=0, env=dict(ENV, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0"))


class GateCannotRun(TempDirTest):
    def setUp(self):
        super().setUp()
        self.write("a.py", "x = 1\n")

    def fake_bandit(self, script):
        d = os.path.join(self.tmp, "bin")
        os.mkdir(d)
        if script:
            with open(os.path.join(d, "bandit"), "w") as fh:
                fh.write("#!/bin/sh\n" + script)
            os.chmod(os.path.join(d, "bandit"), 0o755)
        return dict(ENV, PATH=d)

    def test_missing_path(self):
        _, p = self.gate("nope", expect=2)
        self.assertIn("path does not exist: nope", p.stderr)

    def test_bandit_not_installed(self):
        _, p = self.gate("app", expect=2, env=self.fake_bandit(None))
        self.assertIn("bandit is not installed", p.stderr)

    def test_bandit_without_output(self):
        self.gate("app", expect=2, env=self.fake_bandit("echo boom >&2; exit 2\n"))

    def test_bandit_error_on_file_the_rules_accept(self):
        out = '{"errors": [{"filename": "app/a.py", "reason": "boom"}], "results": []}'
        blocking, _ = self.gate("app", expect=1, env=self.fake_bandit(f"echo '{out}'\n"))
        self.assertEqual([f["rule"] for f in blocking], ["unscannable-file"])

    def test_missing_or_malformed_reports(self):
        bad = os.path.join(self.tmp, "bad.json")
        for content in ("", "[]", "not json"):
            with open(bad, "w") as fh:
                fh.write(content)
            for opt in ("--semgrep", "--codeql"):
                with self.subTest(opt=opt, content=content):
                    self.gate("app", opt, bad, expect=2)
        self.gate("app", "--semgrep", "nope.json", expect=2)
        self.gate("app", "--codeql", "nope.sarif", expect=2)


class Benchmark(TempDirTest):
    def test_full_gate_on_benchmark(self):
        blocking, _ = self.gate("bench", "--semgrep", "raw_repro/semgrep_bench.json",
                                "--codeql", "cq/codeql_bench.sarif", expect=1, cwd=ROOT)
        blocked = {os.path.basename(f["file"]) for f in blocking}
        self.assertEqual(sum(f.endswith("_v.py") for f in blocked), 20)
        # Known over-blocking (strict scoring in the paper): 11 remediated files still have findings.
        self.assertEqual(sum(f.endswith("_f.py") for f in blocked), 11)
        self.assertNotIn("unscannable-file", {f["rule"] for f in blocking})

    def test_frozen_hashes(self):
        checked = 0
        for name in ("FROZEN_RULES.sha256", "FROZEN_RULES_V2.sha256"):
            with open(os.path.join(ROOT, name)) as fh:
                for digest, target in re.findall(r"^([0-9a-f]{64})\s+(\S+)$", fh.read(), re.M):
                    with open(os.path.join(ROOT, target), "rb") as t:
                        self.assertEqual(hashlib.sha256(t.read()).hexdigest(), digest, target)
                    checked += 1
        self.assertEqual(checked, 3)

    def test_recorded_results_reproduce(self):
        work = os.path.join(self.tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("ext", ".git", "__pycache__", "db_*"))
        for script, result in (("make_benchmark.py", "manifest.json"), ("evaluate.py", "results_bench.json"),
                               ("vampi_eval.py", "results_vampi.json"), ("evaluate_rev.py", "results_rev.json")):
            with self.subTest(script=script):
                os.remove(os.path.join(work, result))
                p = subprocess.run([sys.executable, script], cwd=work, env=dict(ENV, PYTHONUTF8="1"),
                                   capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                with open(os.path.join(work, result), "rb") as new, open(os.path.join(ROOT, result), "rb") as old:
                    self.assertEqual(new.read(), old.read())


if __name__ == "__main__":
    unittest.main()
