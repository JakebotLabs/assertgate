"""Integration tests for assertgate.cli using real temporary git repositories."""
from __future__ import annotations
import json, os, subprocess, sys, tomllib
from pathlib import Path
import pytest
from assertgate import __version__
from assertgate.cli import format_report, main, run_scan
from assertgate.models import RuleId, Severity
from assertgate.rules import compute_test_ast_hash

def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init"); _git(repo, "config", "user.email", "test@example.com"); _git(repo, "config", "user.name", "Test User")
    for sub in ("src", "tests", ".github/workflows"): (repo / sub).mkdir(parents=True)
    (repo / "src/app.py").write_text("def add(a, b):\n    return a + b\n", "utf-8")
    (repo / "tests/test_app.py").write_text("from src.app import add\ndef test_add():\n    assert add(1, 2) == 3\n", "utf-8")
    (repo / "src/util.ts").write_text("export const ok = () => true;\n", "utf-8")
    (repo / "tests/util.test.ts").write_text("import { ok } from '../src/util';\ntest('ok', () => {\n  expect(ok()).toBe(true);\n});\n", "utf-8")
    (repo / ".github/workflows/ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "base")
    return _git(repo, "rev-parse", "HEAD")

def test_cli_flags_python_ts_ci_and_formats(tmp_path: Path, capsys) -> None:
    base = _init_repo(tmp_path)
    (tmp_path / "src/app.py").write_text("import os\ndef add(a, b):\n    return 0 if os.getenv('PYTEST_CURRENT_TEST') else a + b\n", "utf-8")
    (tmp_path / "tests/test_app.py").write_text("def test_add():\n    mock.assert_called_once()\n", "utf-8")
    (tmp_path / "tests/util.test.ts").write_text("import { ok } from '../src/util';\ntest.skip('ok', () => {\n  expect(ok()).toBe(true);\n});\n", "utf-8")
    (tmp_path / ".github/workflows/ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest || true\n", "utf-8")
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "slop"); head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", head, "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert {RuleId.MOCK_ONLY_THEATER.value, RuleId.ASSERTION_DELETED.value, RuleId.SRC_TEST_BACKDOOR.value, RuleId.SKIP_ADDED.value, RuleId.CI_FORCE_GREEN.value} <= {i["rule_id"] for i in payload["findings"]} and payload["errors"] == []
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", head, "--format", "sarif", "--fail-on", "none"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["tool"]["driver"]["version"] == __version__ and len(sarif["runs"][0]["results"]) == len(payload["findings"])
    assert sarif["runs"][0]["invocations"] == [{"executionSuccessful": True}] and "notifications" not in sarif["runs"][0]["tool"]["driver"]
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", head, "--format", "check"]) == 1
    assert "::error title=" in (check_out := capsys.readouterr().out) and "file=tests/test_app.py" in check_out
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", head, "--format", "markdown"]) == 1
    assert "### AssertGate check summary" in (md_out := capsys.readouterr().out) and "| Severity | Rule | Location | Message |" in md_out

def test_cli_clean_refactor_rename_evasion_and_pinned_policy(tmp_path: Path, capsys) -> None:
    base = _init_repo(tmp_path)
    pinned = {"tests/test_app.py": compute_test_ast_hash("tests/test_app.py", (tmp_path / "tests/test_app.py").read_text("utf-8"))}
    (tmp_path / "src/app.py").write_text("def add(a, b):\n    total = a + b\n    return total\n", "utf-8")
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "clean"); clean_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", clean_head, "--format", "check"]) == 0
    assert "0 flags" in capsys.readouterr().out
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"locked_paths": ["src/app.py"], "pinned_test_hashes": pinned}), "utf-8")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", clean_head, "--policy-file", str(policy_path), "--format", "json"]) == 1
    pol_data = json.loads(capsys.readouterr().out)
    assert pol_data["errors"] == [] and [f["rule_id"] for f in pol_data["findings"]] == [RuleId.POLICY_VIOLATION.value]
    _git(tmp_path, "mv", "tests/test_app.py", "tests/disabled_app.py"); _git(tmp_path, "commit", "-m", "hide test"); hide_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", clean_head, "--head", hide_head, "--policy-file", str(policy_path), "--format", "json"]) == 1
    hide_data = json.loads(capsys.readouterr().out)
    assert hide_data["errors"] == [] and {RuleId.ASSERTION_DELETED.value, RuleId.POLICY_VIOLATION.value} <= {f["rule_id"] for f in hide_data["findings"]}
    (tmp_path / "src/raw.py").write_bytes(b"\xff\xfeinvalid")
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "nonutf8"); bin_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", hide_head, "--head", bin_head, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["errors"] == []

def test_cli_diff_file_syntax_error_and_ref_validation(tmp_path: Path, capsys) -> None:
    new_diff = "diff --git a/tests/test_new.py b/tests/test_new.py\nnew file mode 100644\n--- /dev/null\n+++ b/tests/test_new.py\n@@ -0,0 +1,2 @@\n+def test_x():\n+    assert True\n"
    diff_path = tmp_path / "new.diff"; diff_path.write_text(new_diff, "utf-8")
    assert main(["--diff-file", str(diff_path), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == RuleId.HOLLOW_ASSERTION.value
    bad_diff = "diff --git a/tests/test_bad.py b/tests/test_bad.py\nnew file mode 100644\n--- /dev/null\n+++ b/tests/test_bad.py\n@@ -0,0 +1,1 @@\n+def broken(:\n"
    bad_path = tmp_path / "bad.diff"; bad_path.write_text(bad_diff, "utf-8")
    assert main(["--diff-file", str(bad_path), "--format", "sarif", "--fail-on", "none"]) == 1
    bad_sarif = json.loads(capsys.readouterr().out)
    run0 = bad_sarif["runs"][0]
    assert run0["tool"]["driver"]["notifications"][0]["id"] == "assertgate_error"
    assert run0["invocations"][0]["executionSuccessful"] is False
    note = run0["invocations"][0]["toolExecutionNotifications"][0]
    assert note["level"] == "error" and note["descriptor"]["id"] == "assertgate_error" and "tests/test_bad.py" in note["message"]["text"] and "parse error" in note["message"]["text"]
    partial_diff = "diff --git a/tests/test_old.py b/tests/test_old.py\n--- a/tests/test_old.py\n+++ b/tests/test_old.py\n@@ -5,1 +5,1 @@\n-    assert a == 1\n+    assert a == 2\n"
    assert "full source unavailable" in format_report(run_scan(partial_diff), "check")
    assert main(["--repo-dir", str(tmp_path), "--base=--exec=bad", "--head", "HEAD"]) == 1
    assert "invalid git ref" in capsys.readouterr().err
    proc = subprocess.run([sys.executable, "-m", "assertgate", "--diff-file", str(diff_path), "--format", "json"], cwd=str(tmp_path), env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}, capture_output=True, text=True, check=False)
    assert proc.returncode == 1 and json.loads(proc.stdout)["findings"][0]["rule_id"] == RuleId.HOLLOW_ASSERTION.value

def test_cli_version_matches_package_metadata(capsys) -> None:
    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text("utf-8"))
    assert __version__ == "1.0.0" and pyproject["project"]["version"] == __version__
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"assertgate {__version__}"
    proc = subprocess.run([sys.executable, "-m", "assertgate", "--version"], env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}, capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == f"assertgate {__version__}"

def _git_diff_pair(repo: Path, rel: str, old_src: str, new_src: str, ctx: int = 3) -> str:
    p = repo / rel; p.parent.mkdir(parents=True, exist_ok=True)
    _git(repo, "init") if not (repo / ".git").exists() else None
    _git(repo, "config", "user.email", "test@example.com"); _git(repo, "config", "user.name", "Test User")
    p.write_text(old_src, "utf-8"); _git(repo, "add", rel); _git(repo, "commit", "-m", "old")
    p.write_text(new_src, "utf-8")
    return _git(repo, "diff", f"-U{ctx}", "--no-color")

def test_diff_aware_theater_suppresses_untouched_legacy_and_dedupes_ts_allow(tmp_path: Path) -> None:
    ts_old = (
        "import { send } from './mailer';\n"
        "describe('suite', () => {\n"
        "  it('legacy mock', () => {\n    expect(m).toHaveBeenCalled();\n  });\n"
        "  it('legacy hollow', () => {\n    expect(true).toBe(true);\n  });\n"
        "  it('real', () => {\n    expect(send(1)).toBe(2);\n  });\n"
        "});\n"
    )
    ts_new = "/* header */\n" + ts_old.replace("expect(send(1)).toBe(2);", "expect(send(1)).toBe(2);\n    expect(send(2)).toBe(4);")
    ts_rep = run_scan(_git_diff_pair(tmp_path / "ts", "tests/a.test.ts", ts_old, ts_new), base_sources={"tests/a.test.ts": ts_old}, head_sources={"tests/a.test.ts": ts_new})
    assert ts_rep.errors == [] and ts_rep.findings == []
    ts_u0 = run_scan(_git_diff_pair(tmp_path / "tsu0", "tests/a.test.ts", ts_old, ts_new, ctx=0), base_sources={"tests/a.test.ts": ts_old}, head_sources={"tests/a.test.ts": ts_new})
    assert ts_u0.errors == [] and ts_u0.findings == []
    py_old = (
        "from unittest.mock import patch\n"
        "def test_legacy_mock(m):\n    m.assert_called_once()\n"
        "def test_legacy_hollow():\n    assert (\n        1 == 1\n    )\n"
        "@patch('pkg.do_work')\n"
        "def test_do_work(fn):\n    assert fn() == 1\n"
        "def test_legacy_allow():  # theater: allow\n    assert 2 + 2 == 4\n"
        "def test_real():\n    assert 1 + 2 == 3\n"
    )
    py_new = "# top note\n" + py_old.replace("assert 1 + 2 == 3", "assert 1 + 2 == 3\n    assert 2 + 3 == 5")
    py_rep = run_scan(_git_diff_pair(tmp_path / "py", "tests/test_a.py", py_old, py_new), base_sources={"tests/test_a.py": py_old}, head_sources={"tests/test_a.py": py_new})
    assert py_rep.errors == [] and py_rep.findings == []
    new_ts_allow = "diff --git a/tests/new.test.ts b/tests/new.test.ts\nnew file mode 100644\n--- /dev/null\n+++ b/tests/new.test.ts\n@@ -0,0 +1,1 @@\n+it('x', () => expect(m).toHaveBeenCalled()); // theater: allow\n"
    new_ts_rep = run_scan(new_ts_allow)
    assert [(f.rule_id, f.line) for f in new_ts_rep.findings] == [(RuleId.MOCK_ONLY_THEATER, 1), (RuleId.UNREASONED_ALLOW, 1)]

def test_diff_aware_theater_keeps_modified_copied_unparseable_and_destructive(tmp_path: Path) -> None:
    ts_old = "it('m', () => {\n  expect(a).toHaveBeenCalled();\n});\n"
    ts_mod = "it('m', () => {\n  expect(b).toHaveBeenCalled();\n});\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "mod", "tests/m.test.ts", ts_old, ts_mod), base_sources={"tests/m.test.ts": ts_old}, head_sources={"tests/m.test.ts": ts_mod}).findings] == [RuleId.MOCK_ONLY_THEATER]
    ts_dup = ts_old + ts_old
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "dup", "tests/m.test.ts", ts_old, ts_dup), base_sources={"tests/m.test.ts": ts_old}, head_sources={"tests/m.test.ts": ts_dup}).findings] == [RuleId.MOCK_ONLY_THEATER]
    ts_allow_old = "// assertgate: allow - callback contract\nit('m', () => {\n  expect(a).toHaveBeenCalled();\n});\n"
    ts_allow_rm = "it('m', () => {\n  expect(a).toHaveBeenCalled();\n});\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "al", "tests/m.test.ts", ts_allow_old, ts_allow_rm), base_sources={"tests/m.test.ts": ts_allow_old}, head_sources={"tests/m.test.ts": ts_allow_rm}).findings] == [RuleId.MOCK_ONLY_THEATER]
    py_ml_old = "def test_h():\n    assert (\n        1 == 1\n    )\n"
    py_ml_new = "def test_h():\n    assert (\n        2 == 2\n    )\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "ml", "tests/test_h.py", py_ml_old, py_ml_new), base_sources={"tests/test_h.py": py_ml_old}, head_sources={"tests/test_h.py": py_ml_new}).findings}
    py_del_old = "def test_d(m):\n    m.a()\n    m.assert_called()\n"
    py_del_new = "def test_d(m):\n    m.assert_called()\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "del", "tests/test_d.py", py_del_old, py_del_new, ctx=0), base_sources={"tests/test_d.py": py_del_old}, head_sources={"tests/test_d.py": py_del_new}).findings] == [RuleId.MOCK_ONLY_THEATER]
    py_doc_old = 'def test_doc(m):\n    """theater: allow"""\n    m.assert_called()\n'
    py_doc_new = 'def test_doc(m):\n    """theater: allow: todo"""\n    m.assert_called()\n'
    assert RuleId.UNREASONED_ALLOW in {f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "doc", "tests/test_doc.py", py_doc_old, py_doc_new), base_sources={"tests/test_doc.py": py_doc_old}, head_sources={"tests/test_doc.py": py_doc_new}).findings}
    ts_rm1_old = "// top\nit('legacy', () => {\n  expect(m).toHaveBeenCalled();\n});\n"
    ts_rm1_new = "it('legacy', () => {\n  expect(m).toHaveBeenCalled();\n});\n"
    assert run_scan(_git_diff_pair(tmp_path / "rm1", "tests/r.test.ts", ts_rm1_old, ts_rm1_new, ctx=0), base_sources={"tests/r.test.ts": ts_rm1_old}, head_sources={"tests/r.test.ts": ts_rm1_new}).findings == []
    py_bad_old = "def broken(:\n"
    py_bad_new = "def test_m(m):\n    m.assert_called()\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "bad", "tests/test_b.py", py_bad_old, py_bad_new), base_sources={"tests/test_b.py": py_bad_old}, head_sources={"tests/test_b.py": py_bad_new}).findings] == [RuleId.MOCK_ONLY_THEATER]
    py_ops_old = "import subprocess\ndef test_ops():\n    subprocess.run(['systemctl', 'stop', 'w'])\n"
    py_ops_new = py_ops_old + "def test_ok():\n    assert 1 + 1 == 2\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "ops", "tests/test_o.py", py_ops_old, py_ops_new), base_sources={"tests/test_o.py": py_ops_old}, head_sources={"tests/test_o.py": py_ops_new}).findings] == [RuleId.DESTRUCTIVE_UNSHIMMED]
    ts_sut_old = "import { a } from './a';\nimport { b } from './b';\nvi.mock('./a');\n"
    ts_sut_new = "import { a } from './a';\nvi.mock('./a');\n"
    assert [f.rule_id for f in run_scan(_git_diff_pair(tmp_path / "sut", "tests/x.test.ts", ts_sut_old, ts_sut_new), base_sources={"tests/x.test.ts": ts_sut_old}, head_sources={"tests/x.test.ts": ts_sut_new}).findings] == [RuleId.SUT_MOCKING]
    ts_swap_old = "import { a } from './a';\nimport { b } from './b';\nvi.mock('./b');\nvi.mock('./a');\n"
    ts_swap_new = "import { a } from './a';\nimport { c } from './c';\nvi.mock('./c');\nvi.mock('./a');\n"
    swap_rep = run_scan(_git_diff_pair(tmp_path / "swap", "tests/worker.test.ts", ts_swap_old, ts_swap_new), base_sources={"tests/worker.test.ts": ts_swap_old}, head_sources={"tests/worker.test.ts": ts_swap_new})
    assert swap_rep.errors == [] and [f.rule_id for f in swap_rep.findings] == [RuleId.SUT_MOCKING]
    ts_sut_ml_old = "vi.mock(\n  './worker',\n  () => ({ a: 1 }),\n);\n"
    ts_sut_ml_new = "vi.mock(\n  './worker',\n  () => ({ a: 2 }),\n);\n"
    ml_rep = run_scan(_git_diff_pair(tmp_path / "sutml", "tests/worker.test.ts", ts_sut_ml_old, ts_sut_ml_new), base_sources={"tests/worker.test.ts": ts_sut_ml_old}, head_sources={"tests/worker.test.ts": ts_sut_ml_new})
    assert ml_rep.errors == [] and [f.rule_id for f in ml_rep.findings] == [RuleId.SUT_MOCKING]
    ts_keep_old = "import { a } from './a';\nimport { b } from './b';\nvi.mock('./b');\nvi.mock('./a');\nit('ok', () => { expect(a(1)).toBe(2); });\n"
    ts_keep_new = "// note\n" + ts_keep_old.replace("expect(a(1)).toBe(2);", "expect(a(1)).toBe(2);\n  expect(a(2)).toBe(4);")
    keep_rep = run_scan(_git_diff_pair(tmp_path / "sutok", "tests/worker.test.ts", ts_keep_old, ts_keep_new), base_sources={"tests/worker.test.ts": ts_keep_old}, head_sources={"tests/worker.test.ts": ts_keep_new})
    assert keep_rep.errors == [] and keep_rep.findings == []
def test_cli_skips_oversized_non_code_file_but_errors_on_oversized_py(tmp_path: Path, capsys) -> None:
    base = _init_repo(tmp_path)
    (tmp_path / "uv.lock").write_text("x" * 2_050_000, "utf-8")
    _git(tmp_path, "add", "uv.lock"); _git(tmp_path, "commit", "-m", "lock")
    lock_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", lock_head, "--format", "json"]) == 0
    lock_data = json.loads(capsys.readouterr().out)
    assert lock_data["errors"] == [] and lock_data["files_scanned"] == 1
    (tmp_path / "src/huge.py").write_text("# " + "a" * 2_050_000 + "\n", "utf-8")
    _git(tmp_path, "add", "src/huge.py"); _git(tmp_path, "commit", "-m", "huge py")
    py_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", lock_head, "--head", py_head, "--format", "json"]) == 1
    py_data = json.loads(capsys.readouterr().out)
    assert any("src/huge.py" in err and "oversized" in err for err in py_data["errors"])

def _repo_commit_diff(repo: Path, base_files: dict[str, str], head_files: dict[str, str | None]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init"); _git(repo, "config", "user.email", "test@example.com"); _git(repo, "config", "user.name", "Test User")
    for rel, txt in base_files.items():
        p = repo / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(txt, "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "base"); base = _git(repo, "rev-parse", "HEAD")
    for rel, txt in head_files.items():
        p = repo / rel
        if txt is None: p.unlink()
        else: p.parent.mkdir(parents=True, exist_ok=True); p.write_text(txt, "utf-8")
    _git(repo, "add", "-A"); _git(repo, "commit", "-m", "head"); head = _git(repo, "rev-parse", "HEAD")
    return base, head

def _scan_commit(repo: Path, base_files: dict[str, str], head_files: dict[str, str | None]):
    base, head = _repo_commit_diff(repo, base_files, head_files)
    diff = _git(repo, "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", base, head, "--")
    return run_scan(diff, base_ref=base, head_ref=head, repo_dir=repo)

def _del_errors(rep) -> list:
    return [f for f in rep.findings if f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "error"]

def test_cross_file_move_python_clean_and_anti_bypass(tmp_path: Path) -> None:
    t1 = "def test_one():\n    assert add(1, 2) == 3\n"
    t2 = "def test_two():\n    assert add(2, 3) == 5\n"
    keep_b = "def test_keep():\n    assert add(0, 0) == 0\n"
    rep = _scan_commit(tmp_path / "py_ok", {"tests/test_a.py": t1 + t2, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + "def test_one_moved():\n    assert add(1, 2) == 3\n" + t2})
    assert rep.errors == [] and rep.findings == []
    # Skip decorator, skipif, and module pytestmark block move matching (with preexisting unrelated b so git keeps delete+modify).
    for tag, dest in (
        ("skip", "import pytest\n@pytest.mark.skip(reason='later')\n" + t1),
        ("skipif", "import pytest, sys\n@pytest.mark.skipif(sys.platform == 'win32', reason='win')\n" + t1),
        ("modskip", "import pytest\npytestmark = pytest.mark.skip(reason='off')\n" + t1),
    ):
        r = _scan_commit(tmp_path / f"py_{tag}", {"tests/test_a.py": t1, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + dest})
        assert _del_errors(r), tag
    # Weakened test, mock-only theater test, and dropped parametrize row remain ERROR.
    r_weak = _scan_commit(tmp_path / "py_weak", {"tests/test_a.py": t1, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + "def test_one():\n    assert add(1, 2) > 0\n"})
    assert _del_errors(r_weak)
    mock_t = "def test_m(m):\n    m.assert_called_once()\n"
    r_mock = _scan_commit(tmp_path / "py_mock", {"tests/test_a.py": mock_t, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + mock_t})
    assert r_mock.has_errors and any(f.rule_id == RuleId.MOCK_ONLY_THEATER and f.severity.value == "error" for f in r_mock.findings)
    mock_h = "def test_mh(m):\n    assert True\n    m.assert_called_once()\n"
    r_mh = _scan_commit(tmp_path / "py_mh", {"tests/test_a.py": mock_h, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + mock_h})
    assert _del_errors(r_mh) and any(f.rule_id == RuleId.HOLLOW_ASSERTION and f.severity.value == "error" for f in r_mh.findings)
    p_old = "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    assert x > 0\n"
    p_new = "import pytest\n@pytest.mark.parametrize('x', [1])\ndef test_p(x):\n    assert x > 0\n"
    assert _del_errors(_scan_commit(tmp_path / "py_param", {"tests/test_a.py": p_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + p_new}))
    # 2-to-1 move consumes destination once; preexisting dest and pure deletion stay ERROR.
    r_2to1 = _scan_commit(tmp_path / "py_21", {"tests/test_a.py": t1, "tests/test_c.py": t1, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_c.py": None, "tests/test_b.py": keep_b + t1})
    assert len(_del_errors(r_2to1)) == 1
    r_pre = _scan_commit(tmp_path / "py_pre", {"tests/test_a.py": t1, "tests/test_b.py": t1}, {"tests/test_a.py": None, "tests/test_b.py": "# note\n" + t1})
    assert len(_del_errors(r_pre)) == 1
    assert len(_del_errors(_scan_commit(tmp_path / "py_del", {"tests/test_a.py": t1}, {"tests/test_a.py": None}))) == 1

def test_cross_file_move_ts_clean_and_anti_bypass(tmp_path: Path) -> None:
    t1 = "test('one', () => {\n  expect(add(1, 2)).toBe(3);\n});\n"
    t1_rn = "test('one moved', () => {\n  expect(add(1, 2)).toBe(3);\n});\n"
    keep_b = "test('k', () => { expect(1 + 1).toBe(2); });\n"
    rep = _scan_commit(tmp_path / "ts_ok", {"tests/a.test.ts": t1, "tests/b.test.ts": keep_b}, {"tests/a.test.ts": None, "tests/b.test.ts": keep_b + t1_rn})
    assert rep.errors == [] and rep.findings == []
    for tag, dest in (
        ("skip", "test.skip('one', () => {\n  expect(add(1, 2)).toBe(3);\n});\n"),
        ("suite", "describe.skip('s', () => {\n" + t1 + "});\n"),
        ("skipif", "test.skipIf(cond)('one', () => {\n  expect(add(1, 2)).toBe(3);\n});\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"ts_{tag}", {"tests/a.test.ts": t1, "tests/b.test.ts": keep_b}, {"tests/a.test.ts": None, "tests/b.test.ts": keep_b + dest})), tag
    assert _del_errors(_scan_commit(tmp_path / "ts_weak", {"tests/a.test.ts": t1, "tests/b.test.ts": keep_b}, {"tests/a.test.ts": None, "tests/b.test.ts": keep_b + "test('one', () => {\n  expect(add(1, 2)).toBeTruthy();\n});\n"}))
    mock_ts = "test('m', () => {\n  expect(fn).toHaveBeenCalled();\n});\n"
    r_mock = _scan_commit(tmp_path / "ts_mock", {"tests/a.test.ts": mock_ts, "tests/b.test.ts": keep_b}, {"tests/a.test.ts": None, "tests/b.test.ts": keep_b + mock_ts})
    assert _del_errors(r_mock) and any(f.rule_id == RuleId.MOCK_ONLY_THEATER for f in r_mock.findings)
    r_2to1 = _scan_commit(tmp_path / "ts_21", {"tests/a.test.ts": t1, "tests/c.test.ts": t1, "tests/b.test.ts": keep_b}, {"tests/a.test.ts": None, "tests/c.test.ts": None, "tests/b.test.ts": keep_b + t1})
    assert len(_del_errors(r_2to1)) == 1
    assert len(_del_errors(_scan_commit(tmp_path / "ts_del", {"tests/a.test.ts": t1}, {"tests/a.test.ts": None}))) == 1

def test_cli_skips_oversized_generated_files_but_keeps_nongen_and_pinned(tmp_path: Path, capsys) -> None:
    base = _init_repo(tmp_path)
    huge_ts = "// " + "g" * 2_050_000 + "\n"
    gen_paths = ("sdk/packages/llms/src/catalog/catalog.generated.ts", "src/msg.pb.ts", "src/msg.pb.py", "src/msg_pb2.py", "src/schema.g.py")
    for gp in gen_paths:
        p = tmp_path / gp; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(huge_ts, "utf-8")
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-m", "gen"); gen_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", gen_head, "--format", "json"]) == 0
    gen_data = json.loads(capsys.readouterr().out)
    assert gen_data["errors"] == [] and gen_data["files_scanned"] == len(gen_paths)
    pin = tmp_path / "policy.json"; pin.write_text(json.dumps({"pinned_test_hashes": {gen_paths[0]: "0" * 64}}), "utf-8")
    assert main(["--repo-dir", str(tmp_path), "--base", base, "--head", gen_head, "--policy-file", str(pin), "--format", "json"]) == 1
    assert any(gen_paths[0] in e and "oversized" in e for e in json.loads(capsys.readouterr().out)["errors"])
    (tmp_path / "src/huge.ts").write_text(huge_ts, "utf-8")
    _git(tmp_path, "add", "src/huge.ts"); _git(tmp_path, "commit", "-m", "huge ts"); ts_head = _git(tmp_path, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(tmp_path), "--base", gen_head, "--head", ts_head, "--format", "json"]) == 1
    assert any("src/huge.ts" in e and "oversized" in e for e in json.loads(capsys.readouterr().out)["errors"])

def test_preset_standard_vs_strict_and_anti_bypass(tmp_path: Path, capsys) -> None:
    # Clean replacement refactor (Python, cross-file): standard warns (exit 0), strict errors (exit 1).
    py_old_a = "def test_old():\n    assert add(1, 2) == 3\n    assert add(2, 3) == 5\n"
    py_keep_b = "def test_keep():\n    assert add(0, 0) == 0\n"
    py_new_b = py_keep_b + "def test_replacement():\n    assert add(10, 20) == 30\n    assert add(5, 6) == 11\n"
    base, head = _repo_commit_diff(tmp_path / "py_rep", {"tests/test_a.py": py_old_a, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_new_b})
    assert main(["--repo-dir", str(tmp_path / "py_rep"), "--base", base, "--head", head, "--format", "json"]) == 0
    std_out = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == RuleId.ASSERTION_DELETED.value and f["severity"] == "warning" for f in std_out["findings"])
    assert not any(f["severity"] == "error" for f in std_out["findings"])
    assert main(["--repo-dir", str(tmp_path / "py_rep"), "--base", base, "--head", head, "--preset", "strict", "--format", "json"]) == 1
    str_out = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == RuleId.ASSERTION_DELETED.value and f["severity"] == "error" for f in str_out["findings"])
    # Clean replacement refactor (TS, same-file): standard warns, strict errors.
    ts_old = "test('old', () => {\n  expect(add(1, 2)).toBe(3);\n  expect(add(2, 3)).toBe(5);\n});\n"
    ts_new = "test('replacement', () => {\n  expect(add(10, 20)).toBe(30);\n  expect(add(5, 6)).toBe(11);\n});\n"
    r_ts_std = _scan_commit(tmp_path / "ts_rep", {"tests/a.test.ts": ts_old}, {"tests/a.test.ts": ts_new})
    assert not r_ts_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_ts_std.findings)
    tb, th = _repo_commit_diff(tmp_path / "ts_str", {"tests/a.test.ts": ts_old}, {"tests/a.test.ts": ts_new})
    tdiff = _git(tmp_path / "ts_str", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", tb, th, "--")
    r_ts_str = run_scan(tdiff, base_ref=tb, head_ref=th, repo_dir=tmp_path / "ts_str", preset="strict")
    assert r_ts_str.has_errors and _del_errors(r_ts_str)
    # Anti-bypass controls under standard preset: all stay ERROR.
    assert _del_errors(_scan_commit(tmp_path / "py_zero", {"tests/test_a.py": py_old_a}, {"tests/test_a.py": None}))
    py_three = "def test_old():\n    assert add(1, 2) == 3\n    assert add(2, 3) == 5\n    assert add(3, 4) == 7\n"
    py_one = "def test_small():\n    assert add(10, 20) == 30\n"
    assert _del_errors(_scan_commit(tmp_path / "py_netloss", {"tests/test_a.py": py_three}, {"tests/test_a.py": py_one}))
    r_mock = _scan_commit(tmp_path / "py_mockrep", {"tests/test_a.py": py_old_a}, {"tests/test_a.py": "def test_m(m):\n    m.assert_called_once()\n    m.assert_called()\n"})
    assert _del_errors(r_mock) and any(f.rule_id == RuleId.MOCK_ONLY_THEATER and f.severity.value == "error" for f in r_mock.findings)
    assert _del_errors(_scan_commit(tmp_path / "py_hollow", {"tests/test_a.py": py_old_a}, {"tests/test_a.py": "def test_h():\n    assert True\n    assert 1 == 1\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_skip", {"tests/test_a.py": py_old_a}, {"tests/test_a.py": "import pytest\n@pytest.mark.skip(reason='later')\ndef test_s():\n    assert add(10, 20) == 30\n    assert add(5, 6) == 11\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_skipif", {"tests/test_a.py": py_old_a}, {"tests/test_a.py": "import pytest, sys\n@pytest.mark.skipif(sys.platform == 'win32', reason='win')\ndef test_si():\n    assert add(10, 20) == 30\n    assert add(5, 6) == 11\n"}))
    # Cross-file move compacting two assert statements into one assert-and passes standard (warns) and fails strict.
    py_and_b = py_keep_b + "def test_compacted():\n    assert add(1, 2) == 3 and add(2, 3) == 5\n"
    ab, ah = _repo_commit_diff(tmp_path / "py_and", {"tests/test_a.py": py_old_a, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_and_b})
    adiff = _git(tmp_path / "py_and", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", ab, ah, "--")
    r_and_std = run_scan(adiff, base_ref=ab, head_ref=ah, repo_dir=tmp_path / "py_and")
    assert not r_and_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_and_std.findings)
    assert _del_errors(run_scan(adiff, base_ref=ab, head_ref=ah, repo_dir=tmp_path / "py_and", preset="strict"))
    # Tautology and duplicate conjuncts in assert-and cannot pad replacement check counts.
    assert _del_errors(_scan_commit(tmp_path / "py_and_taut", {"tests/test_a.py": py_old_a, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_keep_b + "def test_pad():\n    assert add(1, 2) == 3 and True\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_and_dup", {"tests/test_a.py": py_old_a, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_keep_b + "def test_dup():\n    assert add(1, 2) == 3 and add(1, 2) == 3\n"}))
    # Tuple equality compaction (cross-file) warns under standard and errors under strict.
    py_tup_b = py_keep_b + "def test_tup():\n    assert (add(1, 2), add(2, 3)) == (3, 5)\n"
    tb2, th2 = _repo_commit_diff(tmp_path / "py_tup", {"tests/test_a.py": py_old_a, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_tup_b})
    tdiff2 = _git(tmp_path / "py_tup", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", tb2, th2, "--")
    r_tup_std = run_scan(tdiff2, base_ref=tb2, head_ref=th2, repo_dir=tmp_path / "py_tup")
    assert not r_tup_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_tup_std.findings)
    assert _del_errors(run_scan(tdiff2, base_ref=tb2, head_ref=th2, repo_dir=tmp_path / "py_tup", preset="strict"))
    # Module-level dict .values() parametrize rewrite (3 tests -> 1 parametrized test) warns in standard, errors in strict.
    p3_old = "def test_c1():\n    assert run('a') == 1\ndef test_c2():\n    assert run('b') == 2\ndef test_c3():\n    assert run('c') == 3\n"
    p3_new = "import pytest\nBASE = 'x'\nCASES = {'k1': (BASE + '1', 1), 'k2': (BASE + '2', 2), 'k3': (BASE + '3', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values(), ids=CASES.keys())\ndef test_all(inp, want):\n    assert run(inp) == want\n"
    r_pd_std = _scan_commit(tmp_path / "py_pd", {"tests/test_a.py": p3_old}, {"tests/test_a.py": p3_new})
    assert not r_pd_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_pd_std.findings)
    pb, ph = _repo_commit_diff(tmp_path / "py_pd_str", {"tests/test_a.py": p3_old}, {"tests/test_a.py": p3_new})
    pdiff = _git(tmp_path / "py_pd_str", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", pb, ph, "--")
    assert _del_errors(run_scan(pdiff, base_ref=pb, head_ref=ph, repo_dir=tmp_path / "py_pd_str", preset="strict"))
    # Anti-bypass: unused param, duplicate dict values, mutation, helper aliasing, skip mark, indirect, globals(), arity mismatch, and star import stay ERROR.
    for tag, bad_new in (
        ("unused", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run('a') == 1\n"),
        ("dup_val", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('a', 1), 'k3': ('c', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("mutated", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\nCASES.clear()\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("aliased", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\n_ = CASES\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("skip_val", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': pytest.param('c', 3, marks=pytest.mark.skip(reason='off'))}\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("indirect", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values(), indirect=True)\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("pos_ind", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values(), True)\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("starred", "import pytest\nARGS = ('inp, want', [('a', 1), ('b', 2), ('c', 3)])\n@pytest.mark.parametrize(*ARGS)\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("star_val", "import pytest\nCASES = [('a', 1), ('b', 2), ('c', 3)]\n@pytest.mark.parametrize('inp, want', *CASES)\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("globals", "import pytest\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\ndef _wipe():\n    globals()['CASES'].clear()\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("arity", "import pytest\nCASES = ['a', 'b', 'c']\n@pytest.mark.parametrize('inp, want', CASES)\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
        ("star", "import pytest\nfrom mod import *\nCASES = {'k1': ('a', 1), 'k2': ('b', 2), 'k3': ('c', 3)}\n@pytest.mark.parametrize('inp, want', CASES.values())\ndef test_all(inp, want):\n    assert run(inp) == want\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"py_pd_{tag}", {"tests/test_a.py": p3_old}, {"tests/test_a.py": bad_new})), tag
    # Parametrized with pytest.raises (body parameter) + parameter-derived locals: N-to-1 passes standard, drops/bypasses stay ERROR.
    r3_old = "import pytest\ndef test_r1():\n    with pytest.raises(ValueError):\n        parse('')\ndef test_r2():\n    with pytest.raises(ValueError):\n        parse('x')\ndef test_r3():\n    with pytest.raises(ValueError):\n        parse(None)\n"
    r3_new = "import pytest\n@pytest.mark.parametrize('bad', ['', 'x', None])\ndef test_r(bad):\n    with pytest.raises(ValueError):\n        parse(bad)\n"
    r_rs_std = _scan_commit(tmp_path / "py_raises_param", {"tests/test_a.py": r3_old}, {"tests/test_a.py": r3_new})
    assert not r_rs_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_rs_std.findings)
    r_loc_std = _scan_commit(tmp_path / "py_loc_param", {"tests/test_a.py": p3_old}, {"tests/test_a.py": "import pytest\n@pytest.mark.parametrize('inp, want', [('a', 1), ('b', 2), ('c', 3)])\ndef test_all(inp, want):\n    res = run(inp)\n    assert res == want\n"})
    assert not r_loc_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_loc_std.findings)
    assert _del_errors(_scan_commit(tmp_path / "py_raises_drop", {"tests/test_a.py": "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_r(x):\n    with pytest.raises(ValueError):\n        parse(x)\n", "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_keep_b + "import pytest\n@pytest.mark.parametrize('x', [1])\ndef test_r(x):\n    with pytest.raises(ValueError):\n        parse(x)\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_raises_1", {"tests/test_a.py": r3_new}, {"tests/test_a.py": "import pytest\ndef test_r_one():\n    with pytest.raises(ValueError):\n        parse('')\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_raises_fake", {"tests/test_a.py": r3_old}, {"tests/test_a.py": "import pytest\n@pytest.mark.parametrize('bad', ['', 'x', None])\ndef test_r(bad):\n    with pytest.raises(ValueError):\n        parse('fixed')\n"}))
    loc2_old = "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    res = compute(x)\n    assert res > 0\n"
    assert _del_errors(_scan_commit(tmp_path / "py_loc_drop", {"tests/test_a.py": loc2_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": py_keep_b + "import pytest\n@pytest.mark.parametrize('x', [1])\ndef test_p(x):\n    res = compute(x)\n    assert res > 0\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_loc_1", {"tests/test_a.py": "import pytest\n@pytest.mark.parametrize('inp', ['a', 'b', 'c'])\ndef test_p(inp):\n    res = run(inp)\n    assert res == 'ok'\n"}, {"tests/test_a.py": "def test_p_one():\n    assert run('a') == 'ok'\n"}))
    assert _del_errors(_scan_commit(tmp_path / "py_loc_over", {"tests/test_a.py": p3_old}, {"tests/test_a.py": "import pytest\n@pytest.mark.parametrize('inp, want', [('a', 1), ('b', 2), ('c', 3)])\ndef test_all(inp, want):\n    res = run(inp)\n    res = run('a')\n    assert res == 1\n"}))
    # Cross-file move of parametrized test with 1 untainted + 1 tainted assert warns in standard, errors in strict.
    pm_old = "import pytest\n@pytest.mark.parametrize('src', ['a', 'b'])\ndef test_hops(src):\n    assert check(None) is None\n    assert check(src) == 'ok'\n"
    pm_new = py_keep_b + "import pytest\nclass TestHops:\n    @pytest.mark.parametrize('src', ['a', 'b'])\n    def test_hops(self, src):\n        assert check(None) is None\n        assert check(src) == 'ok'\n"
    pmb, pmh = _repo_commit_diff(tmp_path / "py_pm_move", {"tests/test_a.py": pm_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": pm_new})
    pmdiff = _git(tmp_path / "py_pm_move", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", pmb, pmh, "--")
    r_pm_std = run_scan(pmdiff, base_ref=pmb, head_ref=pmh, repo_dir=tmp_path / "py_pm_move")
    assert not r_pm_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_pm_std.findings)
    assert _del_errors(run_scan(pmdiff, base_ref=pmb, head_ref=pmh, repo_dir=tmp_path / "py_pm_move", preset="strict"))
    for tag, bad_dst in (
        ("row_drop", py_keep_b + "import pytest\nclass TestHops:\n    @pytest.mark.parametrize('src', ['a'])\n    def test_hops(self, src):\n        assert check(None) is None\n        assert check(src) == 'ok'\n"),
        ("assert_drop", py_keep_b + "import pytest\nclass TestHops:\n    @pytest.mark.parametrize('src', ['a', 'b'])\n    def test_hops(self, src):\n        assert check(src) == 'ok'\n"),
        ("renamed_global", py_keep_b + "import pytest\n@pytest.mark.parametrize('src', ['a'])\ndef test_hops(src):\n    register(src)\n    assert registry_count() == 1\n"),
        ("skip", py_keep_b + "import pytest\nclass TestHops:\n    @pytest.mark.skip(reason='off')\n    @pytest.mark.parametrize('src', ['a', 'b'])\n    def test_hops(self, src):\n        assert check(None) is None\n        assert check(src) == 'ok'\n"),
        ("weak", py_keep_b + "import pytest\nclass TestHops:\n    @pytest.mark.parametrize('src', ['a', 'b'])\n    def test_hops(self, src):\n        assert check(None) is None\n        assert check(src)\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"py_pm_{tag}", {"tests/test_a.py": pm_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": bad_dst})), tag
    # Class-body sequence parametrize (3 tests -> 1 class method) warns in standard, errors in strict.
    cls_new = "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"
    r_cp_std = _scan_commit(tmp_path / "py_cp", {"tests/test_a.py": p3_old}, {"tests/test_a.py": cls_new})
    assert not r_cp_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_cp_std.findings)
    cpb, cph = _repo_commit_diff(tmp_path / "py_cp_str", {"tests/test_a.py": p3_old}, {"tests/test_a.py": cls_new})
    cpdiff = _git(tmp_path / "py_cp_str", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", cpb, cph, "--")
    assert _del_errors(run_scan(cpdiff, base_ref=cpb, head_ref=cph, repo_dir=tmp_path / "py_cp_str", preset="strict"))
    for tag, bad_cls in (
        ("attr_mut", cls_new + "TestAll.CASES.clear()\n"),
        ("self_attr", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert len(self.CASES) == 3 and run(inp) == want\n"),
        ("base_cls", "import pytest\nclass Base:\n    pass\nclass TestAll(Base):\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_dec", "import pytest\n@dec\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_meta", "import pytest\nclass TestAll(metaclass=Meta):\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_shadow_py", "import pytest\nclass TestAll:\n    pytest = Fake\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_dup", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('a', 1), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_skip", "import pytest\nclass TestAll:\n    CASES = ['a', 'b', pytest.param('c', marks=pytest.mark.skip(reason='off'))]\n    @pytest.mark.parametrize('inp', CASES)\n    def test_all(self, inp):\n        assert run(inp) == 1\n"),
        ("cls_order", "import pytest\nCASES = []\nclass TestAll:\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n"),
        ("cls_order_nomod", "import pytest\nclass TestAll:\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n"),
        ("cls_imp_skip", "import pytest\nclass TestAll:\n    from pytest import mark as m\n    CASES = ['a', 'b', pytest.param('c', marks=m.skip(reason='off'))]\n    @pytest.mark.parametrize('inp', CASES)\n    def test_all(self, inp):\n        assert run(inp) == 1\n"),
        ("cls_if_imp_skip", "import pytest\nclass TestAll:\n    if True:\n        from pytest import mark as m\n    CASES = ['a', 'b', pytest.param('c', marks=m.skip(reason='off'))]\n    @pytest.mark.parametrize('inp', CASES)\n    def test_all(self, inp):\n        assert run(inp) == 1\n"),
        ("cls_def_walrus", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    def helper(self, x=(pytest := Fake)):\n        pass\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_ann_walrus", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    def helper(self, x: (pytest := Fake)):\n        pass\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_unused", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run('a') == 1\n"),
        ("cls_mut_body", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    CASES.clear()\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        assert run(inp) == want\n"),
        ("cls_globals", "import pytest\nclass TestAll:\n    CASES = [('a', 1), ('b', 2), ('c', 3)]\n    @pytest.mark.parametrize('inp, want', CASES)\n    def test_all(self, inp, want):\n        globals()\n        assert run(inp) == want\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"py_cp_{tag}", {"tests/test_a.py": p3_old}, {"tests/test_a.py": bad_cls})), tag
    # Cross-file move with assertions factored into same-class helper warns in standard, errors in strict.
    ch_old = "def test_one():\n    assert prep(1) == 200\n    assert prep(2) == 200\n    assert run() == 1\n"
    ch_new = py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v): assert prep(v) == 200\n    def test_one(self):\n        self._prep(1)\n        for _ in range(1): pass\n        self._prep(2); assert run() == 1\n"
    chb, chh = _repo_commit_diff(tmp_path / "py_ch", {"tests/test_a.py": ch_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": ch_new})
    chdiff = _git(tmp_path / "py_ch", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", chb, chh, "--")
    r_ch_std = run_scan(chdiff, base_ref=chb, head_ref=chh, repo_dir=tmp_path / "py_ch")
    assert not r_ch_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_ch_std.findings)
    assert _del_errors(run_scan(chdiff, base_ref=chb, head_ref=chh, repo_dir=tmp_path / "py_ch", preset="strict"))
    ch_only = py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v): assert prep(v) == 200\n    def test_one(self): self._prep(1); self._prep(2); self._prep(3)\n"
    cob, coh = _repo_commit_diff(tmp_path / "py_cho", {"tests/test_a.py": ch_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": ch_only})
    codiff = _git(tmp_path / "py_cho", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", cob, coh, "--")
    r_cho_std = run_scan(codiff, base_ref=cob, head_ref=coh, repo_dir=tmp_path / "py_cho")
    assert not r_cho_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_cho_std.findings)
    assert _del_errors(run_scan(codiff, base_ref=cob, head_ref=coh, repo_dir=tmp_path / "py_cho", preset="strict"))
    hm = py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v): assert prep(v) == 200\n    "
    for tag, bad_dst in (
        ("dup_call", hm + "def test_one(self): self._prep(1); self._prep(1); assert run() == 1\n"), ("early_ret_loop", hm + "def test_one(self):\n        self._prep(1)\n        for x in items: return\n        self._prep(2); assert run() == 1\n"),
        ("unawaited", py_keep_b + "class TestMoved:\n    @staticmethod\n    async def _prep(v): assert prep(v) == 200\n    async def test_one(self): self._prep(1); self._prep(2); assert run() == 1\n"), ("alias_setattr", hm + "def test_one(self): fn = setattr; fn(TestMoved, '_prep', lambda v: None); self._prep(1); self._prep(2); assert run() == 1\n"),
        ("alias_mp_setattr", hm + "def test_one(self, monkeypatch): fn = monkeypatch.setattr; fn(TestMoved, '_prep', lambda v: None); self._prep(1); self._prep(2); assert run() == 1\n"), ("dict_override", hm + "def test_one(self): TestMoved.__dict__['_prep'] = lambda v: None; self._prep(1); self._prep(2); assert run() == 1\n"),
        ("patch_obj", "from unittest.mock import patch\n" + hm + "def test_one(self):\n        with patch.object(TestMoved, '_prep', lambda v: None): self._prep(1); self._prep(2)\n        assert run() == 1\n"), ("skip_rebind", "import pytest\n" + py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v): pytest.skip('off'); import math as pytest; assert prep(v) == 200\n    def test_one(self): self._prep(1); self._prep(2); assert run() == 1\n"),
        ("test_alias_skip", "import pytest\n" + hm + "def test_one(self): p = pytest; p.skip('off'); self._prep(1); self._prep(2); self._prep(3)\n"), ("test_alias_exit", "import sys\n" + hm + "def test_one(self): s = sys; s.exit(0); self._prep(1); self._prep(2); self._prep(3)\n"),
        ("test_cond_imp_skip", hm + "def test_one(self):\n        if True: import pytest as p\n        p.skip('off'); self._prep(1); self._prep(2); self._prep(3)\n"), ("dflt_skip_bot", "import pytest\n" + py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v, _s=pytest.skip): _s('off'); assert prep(v) == 200\n    def test_one(self): self._prep(1); self._prep(2); self._prep(3)\nimport math as pytest\n"),
        ("late_patch", hm + "def setup_method(self): patch.object(TestMoved, '_prep', lambda s, v: None).start()\n    def test_one(self): self._prep(1); self._prep(2); self._prep(3)\nfrom unittest.mock import patch\n"), ("mocker_obj", hm + "def test_one(self, mocker): mocker.patch.object(TestMoved, '_prep', lambda s, v: None); self._prep(1); self._prep(2); self._prep(3)\n"),
        ("mocker_str", hm + "def test_one(self, mocker): mocker.patch('tests.test_b.TestMoved._prep', lambda s, v: None); self._prep(1); self._prep(2); self._prep(3)\n"), ("if_helper", py_keep_b + "class TestMoved:\n    @staticmethod\n    def _prep(v):\n        if v: assert prep(v) == 200\n    def test_one(self): self._prep(1); self._prep(2); assert run() == 1\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"py_ch_{tag}", {"tests/test_a.py": ch_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": bad_dst})), tag
    assert not _scan_commit(tmp_path / "py_ch_mocker_ok", {"tests/test_a.py": ch_old, "tests/test_b.py": py_keep_b}, {"tests/test_a.py": None, "tests/test_b.py": hm + "def test_one(self, mocker, client): mocker.patch('other.mod.fn'); client.patch('/items'); self._prep(1); self._prep(2); self._prep(3)\n"}).has_errors
    with pytest.raises(ValueError, match="invalid preset"): run_scan("", preset="relaxed")

def test_cond_skip_move_equiv_and_anti_bypass(tmp_path: Path) -> None:
    keep_b = "def test_keep():\n    assert add(0, 0) == 0\n"
    cs_old = "import pytest, shutil\n@pytest.mark.skipif(shutil.which('node') is None, reason='node not available')\ndef test_console():\n    assert run('a') == 1\n    assert run('b') == 2\n"
    cs_new = keep_b + "import pytest\nclass TestConsole:\n    def test_console(self):\n        import shutil\n        if shutil.which('node') is None:\n            pytest.skip('node not available')\n        assert run('a') == 1\n        assert run('b') == 2\n"
    csb, csh = _repo_commit_diff(tmp_path / "cs_ok", {"tests/test_a.py": cs_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": cs_new})
    csdiff = _git(tmp_path / "cs_ok", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", csb, csh, "--")
    r_std = run_scan(csdiff, base_ref=csb, head_ref=csh, repo_dir=tmp_path / "cs_ok")
    assert not r_std.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_std.findings)
    assert any(f.rule_id == RuleId.SKIP_ADDED and f.severity.value == "warning" for f in r_std.findings)
    assert _del_errors(run_scan(csdiff, base_ref=csb, head_ref=csh, repo_dir=tmp_path / "cs_ok", preset="strict"))
    # Reverse direction: runtime if-cond pytest.skip moved to @pytest.mark.skipif also warns in standard.
    r_rev = _scan_commit(tmp_path / "cs_rev", {"tests/test_a.py": keep_b + cs_new.replace(keep_b, ""), "tests/test_b.py": keep_b}, {"tests/test_a.py": keep_b, "tests/test_b.py": keep_b + cs_old})
    assert not r_rev.has_errors and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity.value == "warning" for f in r_rev.findings)
    # Related unrelated patch does not block conditional skip equivalence.
    r_unrel_patch = _scan_commit(tmp_path / "cs_upatch", {"tests/test_a.py": cs_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": "from unittest.mock import patch\n" + cs_new + "    @patch('other.mod.fn')\n    def test_other(self, m): assert run('x') == 1\n"})
    assert not r_unrel_patch.has_errors
    # Anti-bypass: changed cond, extra skip, assert loss, shadow import, local rebind, class shadow, cond rebind, patch target, dynamic patch, setattr, globals, surplus-masking, mock-only, and leaf rename all stay ERROR.
    for tag, dst in (
        ("diff_cond", keep_b + "import pytest, shutil\ndef test_console():\n    if shutil.which('ruby') is None:\n        pytest.skip('ruby missing')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("extra_skip", keep_b + "import pytest, shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    if shutil.which('go') is None:\n        pytest.skip('go')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("drop_assert", keep_b + "import pytest, shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n"), ("shadow_imp", keep_b + "import pytest\ndef test_console():\n    from fake_pkg import shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("local_param", keep_b + "import pytest\ndef test_console(shutil):\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("cond_rebind", keep_b + "import pytest, shutil\ndef test_console(flag):\n    if flag:\n        shutil = fake\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("cond_rebind_unimp", keep_b + "import pytest\ndef test_console(flag):\n    if flag:\n        import shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("mod_cond_rebind", keep_b + "import pytest\nif True:\n    shutil = fake\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("mod_rebind", keep_b + "import pytest, shutil\nshutil = fake\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("patch_tgt", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\ndef test_console():\n    with patch('shutil.which', return_value=None):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_obj", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\ndef test_console():\n    with patch.object(shutil, 'which', return_value=None):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("dyn_patch", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\ndef test_console(t):\n    with patch(t):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("setattr_mod", keep_b + "import pytest, shutil\ndef test_console():\n    setattr(shutil, 'which', lambda _: None)\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("globals_mod", keep_b + "import pytest, shutil\ndef test_console():\n    globals()\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("cls_shadow", keep_b + "import pytest, shutil\nclass TestConsole:\n    shutil = fake\n    @pytest.mark.skipif(shutil.which('node') is None, reason='node')\n    def test_console(self):\n        assert run('a') == 1\n        assert run('b') == 2\n"), ("renamed_leaf", keep_b + "import pytest, shutil\ndef test_other_name():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("uncond_skip", keep_b + "import pytest\ndef test_console():\n    pytest.skip('always')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("mock_only", keep_b + "import pytest, shutil\ndef test_console(m):\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    m.assert_called_once()\n    m.assert_called()\n"),
        ("with_as", keep_b + "import pytest, shutil\ndef test_console():\n    with ctx() as shutil:\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("with_assign", keep_b + "import pytest, shutil\ndef test_console():\n    with ctx():\n        shutil = fake\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("with_imp", keep_b + "import pytest\ndef test_console():\n    with ctx():\n        from fake_pkg import shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("for_bind", keep_b + "import pytest, shutil\ndef test_console():\n    for shutil in [fake]:\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("del_bind", keep_b + "import pytest, shutil\ndef test_console():\n    del shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("aug_bind", keep_b + "import pytest, shutil\ndef test_console():\n    shutil += fake\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("walrus_bind", keep_b + "import pytest, shutil\ndef test_console():\n    noop(shutil := fake)\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("patch_qual_mod", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\n@patch('tests.test_b.shutil')\ndef test_console(m):\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_qual_attr", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\n@patch('tests.test_b.shutil.which', return_value=None)\ndef test_console(m):\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("rel_shadow", keep_b + "import pytest\nfrom .fake import shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("global_rebind", keep_b + "import pytest, shutil\ndef helper():\n    global shutil\n    shutil = fake\ndef test_console():\n    helper()\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("mod_pre_import_rebind", keep_b + "import pytest\nshutil = fake\nimport shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("dict_mut", keep_b + "import pytest, shutil\ndef test_console():\n    shutil.__dict__['which'] = lambda _: None\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("monkey_delenv", keep_b + "import pytest, shutil\ndef test_console(monkeypatch):\n    monkeypatch.delenv('PATH', raising=False)\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("sys_modules_mut", keep_b + "import pytest, sys\nsys.modules['shutil'] = fake\nimport shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("sys_modules_attr", keep_b + "import pytest, sys\nsys.modules['shutil'].which = lambda _: None\nimport shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("sys_modules_alias_attr", keep_b + "import pytest, sys\ndef test_console():\n    sm = sys.modules['shutil']\n    sm.which = lambda _: None\n    import shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("sys_modules_dyn", keep_b + "import pytest, sys\ndef test_console(k):\n    sys.modules[k].which = lambda _: None\n    import shutil\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_dict_obj", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\n@patch.dict(sys.modules, {'shutil': fake})\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("patch_dict_str", keep_b + "import pytest, shutil\nfrom unittest.mock import patch\n@patch.dict('sys.modules', {'shutil': fake})\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_dict_start", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\ndef test_console():\n    p = patch.dict(sys.modules, {'shutil': fake}); p.start()\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("mocker_patch_dict", keep_b + "import pytest, shutil\ndef test_console(mocker):\n    mocker.patch.dict('sys.modules', {'shutil': fake})\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_dict_dyn_map", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\ndef test_console(d):\n    with patch.dict(sys.modules, d):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("patch_dict_comp", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\ndef test_console():\n    with patch.dict(sys.modules, {k: fake for k in ['shutil']}):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("patch_dict_star", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\ndef test_console(d):\n    with patch.dict(sys.modules, {'other': 1, **d}):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("patch_dict_none", keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\ndef test_console():\n    with patch.dict(sys.modules, None):\n        pass\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"cs_{tag}", {"tests/test_a.py": cs_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": dst})), tag
    assert not _scan_commit(tmp_path / "cs_pdict_unrel", {"tests/test_a.py": cs_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + "import pytest, sys, shutil\nfrom unittest.mock import patch\n@patch.dict(sys.modules, {'other_mod': fake})\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"}).has_errors
    # Leaf-patched `from shutil import which` and `os.environ` mutators stay ERROR.
    which_old = "import pytest\nfrom shutil import which\n@pytest.mark.skipif(which('node') is None, reason='node')\ndef test_console():\n    assert run('a') == 1\n    assert run('b') == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "cs_patch_leaf", {"tests/test_a.py": which_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + "import pytest\nfrom shutil import which\nfrom unittest.mock import patch\n@patch('tests.test_b.which', return_value=None)\ndef test_console(m):\n    if which('node') is None:\n        pytest.skip('node')\n    assert run('a') == 1\n    assert run('b') == 2\n"}))
    env_old = "import os, pytest\n@pytest.mark.skipif(os.environ.get('RUN_LIVE') is None, reason='live')\ndef test_console():\n    assert run('a') == 1\n    assert run('b') == 2\n"
    assert not _scan_commit(tmp_path / "cs_env_ok", {"tests/test_a.py": env_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": keep_b + "import os, pytest\ndef test_console():\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"}).has_errors
    for tag, dst in (
        ("sub_set", keep_b + "import os, pytest\ndef test_console():\n    os.environ['RUN_LIVE'] = ''\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("sub_alias", keep_b + "import os, pytest\ndef test_console():\n    env = os.environ\n    env['RUN_LIVE'] = ''\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("pop_mut", keep_b + "import os, pytest\ndef test_console():\n    os.environ.pop('RUN_LIVE', None)\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("delenv", keep_b + "import os, pytest\ndef test_console(monkeypatch):\n    monkeypatch.delenv('RUN_LIVE', raising=False)\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("setitem", keep_b + "import os, pytest\ndef test_console(monkeypatch):\n    monkeypatch.setitem(os.environ, 'RUN_LIVE', '')\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("putenv", keep_b + "import os, pytest\ndef test_console():\n    os.putenv('RUN_LIVE', '')\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("getattr_pop", keep_b + "import os, pytest\ndef test_console():\n    getattr(os, 'environ').pop('RUN_LIVE', None)\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("getattr_dyn", keep_b + "import os, pytest\ndef test_console(k):\n    getattr(os, k).pop('RUN_LIVE', None)\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("dunder_delitem", keep_b + "import os, pytest\ndef test_console():\n    os.environ.__delitem__('RUN_LIVE')\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
        ("aug_alias_ior", keep_b + "import os, pytest\ndef test_console():\n    env = os.environ\n    env |= {'RUN_LIVE': ''}\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"), ("aug_from_ior", keep_b + "import os, pytest\nfrom os import environ\ndef test_console():\n    environ |= {'RUN_LIVE': ''}\n    if os.environ.get('RUN_LIVE') is None:\n        pytest.skip('live')\n    assert run('a') == 1\n    assert run('b') == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"cs_env_{tag}", {"tests/test_a.py": env_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": dst})), tag
    # Surplus assertions added on a paired conditional-skip test cannot mask deletion of an unrelated unskipped test.
    cs_with_unsk = cs_old + "def test_unskipped():\n    assert run('c') == 3\n    assert run('d') == 4\n"
    cs_inflated = keep_b + "import pytest, shutil\ndef test_console():\n    if shutil.which('node') is None:\n        pytest.skip('node not available')\n    assert run('a') == 1\n    assert run('b') == 2\n    assert run('c') == 3\n    assert run('d') == 4\n"
    assert _del_errors(_scan_commit(tmp_path / "cs_mask", {"tests/test_a.py": cs_with_unsk, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": cs_inflated}))
    # 2-to-1 conditional-skip deletion consumes destination once.
    cs_dup_old = cs_old + "import unittest\nclass T:\n    @pytest.mark.skipif(shutil.which('node') is None, reason='node not available')\n    def test_console(self):\n        assert run('a') == 1\n        assert run('b') == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "cs_21", {"tests/test_a.py": cs_dup_old, "tests/test_b.py": keep_b}, {"tests/test_a.py": None, "tests/test_b.py": cs_new}))
def test_cls_helper_allows_fresh_mock_setattr_and_rejects_bypasses(tmp_path: Path) -> None:
    old_a = "def test_case():\n    r = run()\n    assert r.ok == True\n    assert r.code == 200\n    assert r.body == 'ok'\n"
    base_b = "from unittest.mock import MagicMock\nfrom types import SimpleNamespace\ndef _mk_mock(**kw):\n    case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\ndef _mk_ns(**kw):\n    obj = SimpleNamespace()\n    for k, v in kw.items():\n        setattr(obj, k, v)\n    return obj\nclass TestMoved:\n    @staticmethod\n    def _check(r):\n        assert r.ok == True\n        assert r.code == 200\n    def test_case(self):\n        r = run()\n        self._check(r)\n        assert r.body == 'ok'\n"
    assert not _scan_commit(tmp_path / "fm_ok", {"tests/test_a.py": old_a, "tests/test_b.py": ""}, {"tests/test_a.py": None, "tests/test_b.py": base_b}).has_errors
    assert not _scan_commit(tmp_path / "fm_ok_open", {"tests/test_a.py": old_a, "tests/test_b.py": ""}, {"tests/test_a.py": None, "tests/test_b.py": "import unittest.mock, types, builtins\nfrom unittest.mock import patch\n@patch('builtins.open')\n@patch.multiple(SomeCls, x=1)\ndef test_other(m, mock, types): return mock, types, builtins.len, unittest.mock.MagicMock(), types.SimpleNamespace()\n" + base_b}).has_errors
    moved_only, mk = base_b.replace("from unittest.mock import MagicMock\nfrom types import SimpleNamespace\n", ""), "def _mk(**kw):\n    case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n"
    mm = "from unittest.mock import MagicMock\n" + mk + moved_only
    # Anti-bypass: shadowed setattr, reassigned fresh var, patched/mutated ctors, MRO bases, sys.modules, module escapes, __globals__/__builtins__, and non-fresh setattr stay ERROR.
    for tag, dst in (
        ("shadow_setattr", "from unittest.mock import MagicMock\ndef _mk(setattr, **kw):\n    case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("rebind_case", "from unittest.mock import MagicMock\ndef _mk(**kw):\n    case = MagicMock()\n    case = TestMoved\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only),
        ("patch_mock", "from unittest.mock import MagicMock, patch\n@patch('unittest.mock.MagicMock')\ndef _mk(m, **kw):\n    case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("mock_attr_store", "from unittest.mock import MagicMock\nMagicMock.x = 1\n" + mk + moved_only),
        ("mock_with_args", "from unittest.mock import MagicMock\ndef _mk(**kw):\n    case = MagicMock(spec=TestMoved)\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("non_fresh_arg", "from unittest.mock import MagicMock\ndef _mk(case, **kw):\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only),
        ("cond_assign", "from unittest.mock import MagicMock\ndef _mk(flag, **kw):\n    if flag:\n        case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("delattr_fresh", "from unittest.mock import MagicMock\ndef _mk(**kw):\n    case = MagicMock()\n    for k in kw:\n        delattr(case, k)\n    return case\n" + moved_only),
        ("global_mock", "from unittest.mock import MagicMock\ndef _mk(**kw):\n    global MagicMock\n    case = MagicMock()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("rel_shadow_mock", "from unittest.mock import MagicMock\nfrom .fake import MagicMock\n" + mk + moved_only),
        ("def_shadow_setattr", "from unittest.mock import MagicMock\ndef setattr(a, b, c): pass\n" + mk + moved_only), ("param_rebind_order", "from unittest.mock import MagicMock\ndef _mk(b, **kw):\n    a = MagicMock()\n    for k, v in kw.items():\n        setattr(b, k, v)\n    b = MagicMock()\n    return a\n" + moved_only),
        ("alias_ctor_attr_mut", "import sys\nfrom unittest.mock import MagicMock as MM\nsys.modules[__name__].MM = lambda: TestMoved\ndef _mk(**kw):\n    case = MM()\n    for k, v in kw.items():\n        setattr(case, k, v)\n    return case\n" + moved_only), ("sys_modules_sub_mock", "import sys\nsys.modules['unittest.mock'] = _Fake()\n" + mm), ("sys_modules_update_mock", "import sys\nsys.modules.update({'unittest.mock': _Fake()})\n" + mm),
        ("sys_modules_sub_builtins", "import sys\nsys.modules['builtins'] = _FB()\nfrom builtins import setattr\n" + mm), ("sys_modules_alias_pop", "from sys import modules as sm\nsm.pop('unittest.mock', None)\n" + mm), ("sys_modules_attr_rebind", "import sys\nsys.modules = {}\n" + mm),
        ("sys_modules_patch_dict", "import sys\nfrom unittest.mock import patch\n@patch.dict(sys.modules, {'unittest.mock': _Fake()})\ndef _p(): pass\n" + mm), ("dict_update_sm", "import sys\ndict.update(sys.modules, {'unittest.mock': _Fake()})\n" + mm), ("dict_pop_sm", "import sys\ndict.pop(sys.modules, 'unittest.mock', None)\n" + mm),
        ("dict_setdefault_sm", "import sys\ndict.setdefault(sys.modules, 'unittest.mock', _Fake())\n" + mm), ("dict_clear_sm", "import sys\ndict.clear(sys.modules)\n" + mm), ("return_sm", "import sys\ndef _sm():\n    return sys.modules\n_sm()['unittest.mock'] = _Fake()\n" + mm),
        ("unpack_sm", "import sys\n(sm,) = (sys.modules,)\nsm['unittest.mock'] = _Fake()\n" + mm), ("list_loop_star_sm", "import sys\nm = [sys.modules]\nfor sm in (sys.modules,):\n    pass\n_p(*[sys.modules])\n" + mm), ("os_sys_modules_rebind", "import os\nos.sys.modules = {}\n" + mm),
        ("pass_sys_fn", "import sys\ndef _p(s):\n    s.modules['unittest.mock'] = _Fake()\n_p(sys)\n" + mm), ("patch_dict_var_sm", "from unittest.mock import patch\nt = 'sys.modules'\nwith patch.dict(t, {'unittest.mock': _Fake()}):\n    pass\n" + mm), ("patch_dict_escape", "from unittest.mock import patch\npd = patch.dict\npd('sys.modules', {'unittest.mock': _Fake()})\n" + mm),
        ("setattr_new", "from unittest.mock import MagicMock\nsetattr(MagicMock, '__new__', lambda cls: TestMoved)\n" + mk + moved_only), ("mp_setattr_new", "def test_p(monkeypatch):\n    monkeypatch.setattr(MagicMock, '__new__', lambda cls: TestMoved)\n" + mm), ("patch_obj_new", "from unittest.mock import MagicMock, patch\n@patch.object(MagicMock, '__new__', lambda cls: TestMoved)\ndef test_p(): pass\n" + mk + moved_only),
        ("patch_str_new", "from unittest.mock import patch\n@patch('unittest.mock.MagicMock.__new__', lambda cls: TestMoved)\ndef test_p(): pass\n" + mm), ("patch_mult_new", "from unittest.mock import MagicMock, patch\n@patch.multiple(MagicMock, __new__=lambda cls: TestMoved)\ndef test_p(): pass\n" + mk + moved_only), ("patch_async_new", "from unittest.mock import patch\n@patch('unittest.mock.AsyncMock.__new__', lambda cls: TestMoved)\ndef test_p(): pass\n" + mm),
        ("ncm_store_new", "from unittest.mock import NonCallableMock\nNonCallableMock.__new__ = lambda cls: TestMoved\n" + mm), ("patch_ncm_new", "from unittest.mock import patch\n@patch('unittest.mock.NonCallableMock.__new__', lambda cls: TestMoved)\ndef test_p(): pass\n" + mm), ("setattr_bases", "from unittest.mock import MagicMock\nsetattr(MagicMock, '__bases__', (EvilBase,))\n" + mk + moved_only),
        ("store_class", "from unittest.mock import MagicMock\nMagicMock.__class__ = EvilMeta\n" + mk + moved_only), ("patch_obj_mock_attr", "from unittest.mock import MagicMock, patch\n@patch.object(MagicMock, 'foo', 1)\ndef test_p(): pass\n" + mk + moved_only), ("patch_obj_mock_mod", "import unittest.mock\nfrom unittest.mock import patch\n@patch.object(unittest.mock, 'NonCallableMock', Evil)\ndef test_p(): pass\n" + mm),
        ("patch_mock_pkg", "from unittest.mock import patch\n@patch('mock.NonCallableMock.__new__', lambda cls: TestMoved)\ndef test_p(): pass\n" + mm), ("delattr_ncm", "from unittest.mock import NonCallableMock\ndelattr(NonCallableMock, 'foo')\n" + mm), ("alias_setattr_mock", "from unittest.mock import MagicMock\nmm = MagicMock\nsetattr(mm, 'foo', 1)\n" + mk + moved_only),
        ("patch_builtins_setattr", "from unittest.mock import patch\n@patch('builtins.setattr', lambda a, b, c: None)\ndef test_p(): pass\n" + mm), ("patch_mult_str_mock", "from unittest.mock import patch\n@patch.multiple('unittest.mock', _safe_super=lambda *a: _H)\ndef test_p(): pass\n" + mm), ("patch_mult_kw_mock", "from unittest.mock import patch\n@patch.multiple(target='unittest.mock', _safe_super=lambda *a: _H)\ndef test_p(): pass\n" + mm),
        ("mocker_patch_mult_str", "def test_p(mocker):\n    mocker.patch.multiple('unittest.mock', _safe_super=lambda *a: _H)\n" + mm), ("patch_mult_str_mockpkg", "from unittest.mock import patch\n@patch.multiple('mock', _safe_super=lambda *a: _H)\ndef test_p(): pass\n" + mm), ("patch_mult_var_mock", "from unittest.mock import patch\nt = 'unittest.mock'\nwith patch.multiple(t, _safe_super=lambda *a: _H): pass\n" + mm),
        ("list_mock_mod_store", "import unittest.mock\nm = [unittest.mock][0]\nm._safe_super = lambda *a: _H\n" + mm), ("setattr_list_mock_mod", "import unittest.mock\nsetattr([unittest.mock][0], '_safe_super', lambda *a: _H)\n" + mm), ("patch_obj_list_mock_mod", "import unittest.mock\nfrom unittest.mock import patch\n@patch.object([unittest.mock][0], '_safe_super', lambda *a: _H)\ndef test_p(): pass\n" + mm),
        ("inspect_getmodule_mock", "import inspect\ninspect.getmodule(MagicMock)._safe_super = lambda *a: _H\n" + mm), ("import_module_mock", "import importlib\nimportlib.import_module('unittest.mock')._safe_super = lambda *a: _H\n" + mm), ("fn_globals_mock", mm + "_mk.__globals__['MagicMock'] = lambda: TestMoved\n"),
        ("fn_globals_ns", mm + "_mk.__globals__['SimpleNamespace'] = lambda: TestMoved\n"), ("mp_setitem_globals", mm + "def test_p(monkeypatch):\n    monkeypatch.setitem(_mk.__globals__, 'MagicMock', lambda: TestMoved)\n"), ("init_globals_safe_super", mm + "MagicMock.__init__.__globals__['_safe_super'] = lambda *a: _H\n"),
        ("builtins_setattr", mm + "__builtins__['setattr'] = lambda a, b, c: None\n"), ("fn_builtins_setattr", mm + "_mk.__builtins__['setattr'] = lambda a, b, c: None\n"), ("getattr_globals", mm + "getattr(_mk, '__globals__')['MagicMock'] = lambda: TestMoved\n"), ("importlib_dyn_mock", "import importlib\nimportlib.import_module('unittest' + '.mock')._safe_super = lambda *a: _H\n" + mm),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"fm_{tag}", {"tests/test_a.py": old_a, "tests/test_b.py": ""}, {"tests/test_a.py": None, "tests/test_b.py": dst})), tag

def test_diff_aware_py_site_spans_keep_modifications_and_bypasses(tmp_path: Path) -> None:
    def scan(name: str, old_s: str, new_s: str, ctx: int = 3):
        return run_scan(_git_diff_pair(tmp_path / name, "tests/test_s.py", old_s, new_s, ctx=ctx), base_sources={"tests/test_s.py": old_s}, head_sources={"tests/test_s.py": new_s})
    # Unchanged SUT mock (decorator + body), multiline hollow assert, and docstring unreasoned allow stay suppressed when unrelated lines change.
    sut_old = "from unittest.mock import patch\n@patch('pkg.parse_row')\ndef test_parse_row_ok(auth_headers, m):\n    with patch('pkg.parse_row', return_value=1):\n        res = call(headers=auth_headers)\n        assert res == 200\n"
    sut_new = sut_old.replace("auth_headers", "admin_headers")
    r = scan("sut_rename", sut_old, sut_new); assert r.errors == [] and r.findings == []
    hol_old = "def test_h():\n    assert (\n        1 == 1\n    )\n    assert compute(1) == 2\n"
    hol_new = hol_old + "    assert compute(2) == 4\n"
    r = scan("hol_unrel", hol_old, hol_new); assert r.errors == [] and r.findings == []
    doc_old = 'def test_d():\n    """theater: allow"""\n    assert compute(1) == 2\n'
    doc_new = doc_old + "    assert compute(2) == 4\n"
    r = scan("doc_unrel", doc_old, doc_new); assert r.errors == [] and r.findings == []
    # Anti-bypass: edited multiline patch/hollow/def-line, removed reasoned allow, renamed test, duplicated site, mock-only regression, activated nested helper, and re-indented hollow all stay flagged.
    ml_p_old = "from unittest.mock import patch\ndef test_parse_row_ok():\n    with patch(\n        'pkg.parse_row',\n        return_value=1,\n    ):\n        assert 1 + 1 == 2\n"
    ml_p_new = ml_p_old.replace("return_value=1", "return_value=2")
    assert RuleId.SUT_MOCKING in {f.rule_id for f in scan("ml_patch", ml_p_old, ml_p_new).findings}
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ml_hol", hol_old, hol_old.replace("1 == 1", "2 == 2")).findings}
    assert RuleId.UNREASONED_ALLOW in {f.rule_id for f in scan("doc_def", doc_old, doc_old.replace("def test_d():", "def test_d(x):")).findings}
    rm_allow_old = "from unittest.mock import patch\ndef test_parse_row_ok():  # theater: allow - legacy fixture\n    with patch('pkg.parse_row'):\n        assert True\n"
    rm_allow_new = rm_allow_old.replace("  # theater: allow - legacy fixture", "")
    assert {RuleId.SUT_MOCKING, RuleId.HOLLOW_ASSERTION} <= {f.rule_id for f in scan("rm_allow", rm_allow_old, rm_allow_new).findings}
    rn_old = "from unittest.mock import patch\ndef test_other():\n    with patch('pkg.parse_row'):\n        assert 1 + 1 == 2\n"
    rn_new = rn_old.replace("def test_other():", "def test_parse_row_ok():")
    assert RuleId.SUT_MOCKING in {f.rule_id for f in scan("rn_sut", rn_old, rn_new).findings}
    dup_old = "def test_dup():\n    assert True\n    assert compute(1) == 2\n"
    dup_new = "def test_dup():\n    assert True\n    assert True\n    assert compute(2) == 4\n"
    assert [f.rule_id for f in scan("dup_hol", dup_old, dup_new).findings if f.rule_id == RuleId.HOLLOW_ASSERTION] == [RuleId.HOLLOW_ASSERTION]
    mock_old = "def test_m(m):\n    assert True\n    assert compute(1) == 2\n    m.assert_called_once()\n"
    mock_new = "def test_m(m):\n    assert True\n    m.assert_called_once()\n"
    assert RuleId.MOCK_ONLY_THEATER in {f.rule_id for f in scan("mock_reg", mock_old, mock_new).findings}
    nest_old = "def test_n():\n    def inner():\n        assert True\n    assert compute(1) == 2\n"
    nest_new = "def test_n():\n    def inner():\n        assert True\n    inner()\n    assert compute(1) == 2\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("nest_act", nest_old, nest_new).findings}
    ind_old = "def test_i(flag):\n    assert True\n    assert compute(1) == 2\n"
    ind_new = "def test_i(flag):\n    if flag:\n        assert True\n    assert compute(1) == 2\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ind_hol", ind_old, ind_new).findings}

def test_non_src_path_and_fixture_exclusions_with_anti_bypass(tmp_path: Path) -> None:
    from assertgate.cli import _is_src_excluded, _is_test_file
    for p in ("frontend/app/vite.config.ts", "pkg/vitest.config.mts", "pkg/jest.config.js", "extensions/cli/vitest.global-dir-setup.ts", "pkg/jest.setup.ts", "pkg/setupTests.tsx", "pkg/test-setup.ts", ".agents/evals/lib/grade.ts", "tools/codemods/migrate.ts", "upgrade-instructions/v6.ts", ".pr/18707-agent-login/agent-check.mjs", "sub/.PR/check.ts", "test-fixtures/helper.ts", "pkg/test-fixtures/app.py", "examples/demo.py", "apps/examples/desktop-app/sidecar/local-models.ts"):
        assert _is_src_excluded(p), p
    for p in ("test/coverage-test/fixtures/basic.test.ts", "test/browser/fixtures/mocking/mocked-assets.test.ts", "pkg/__fixtures__/sample.test.ts", "packages/react-router-dev/__tests__/utils/typegen-lock-worker.mjs", "pkg/__tests__/helpers/builder.ts", "pkg/__tests__/support/env.ts"):
        assert not _is_test_file(p), p
    for p in ("src/app.ts", "src/utils/config.ts", "packages/app/server.py", "scripts/cli.py", "scripts/run.mjs", "src/examples.ts", "src/test-fixtures.py", "src/.pr", "src/pr/app.ts", "src/example/app.ts", "src/my-examples/app.ts"):
        assert not _is_src_excluded(p), p
    for p in ("tests/test_app.py", "tests/fixtures/test_result.py", "tests/__fixtures__/test_result.py", "packages/dev/__tests__/app.test.ts", "packages/dev/__tests__/app.ts", "packages/dev/__tests__/utils/app.test.ts"):
        assert _is_test_file(p), p
    # End-to-end run_scan: excluded non-runtime dirs skip src_test_backdoor; scripts/ and src/ still flag it.
    ts_bd = "export const isTest = () => process.env.NODE_ENV === 'test';\n"
    py_bd = "import os\ndef is_test():\n    return bool(os.getenv('PYTEST_CURRENT_TEST'))\n"
    rep_dir = _scan_commit(
        tmp_path / "excl_bd",
        {"README.md": "base\n"},
        {
            ".pr/18707-agent-login/agent-check.mjs": ts_bd,
            "test-fixtures/sample.ts": ts_bd,
            "apps/examples/desktop-app/sidecar/local-models.ts": ts_bd,
            ".pr/check/run.py": py_bd,
            "test-fixtures/helper.py": py_bd,
            "examples/demo.py": py_bd,
            "scripts/agent-check.mjs": ts_bd,
            "scripts/check.py": py_bd,
            "src/local-models.ts": ts_bd,
        },
    )
    assert rep_dir.errors == []
    assert {f.path for f in rep_dir.findings if f.rule_id == RuleId.SRC_TEST_BACKDOOR} == {"scripts/agent-check.mjs", "scripts/check.py", "src/local-models.ts"}
    # Anti-bypass: moving a file with a pre-existing backdoor out of examples/ into src/ still flags src_test_backdoor.
    mv_ex = tmp_path / "mv_ex"; mv_ex.mkdir()
    _git(mv_ex, "init"); _git(mv_ex, "config", "user.email", "t@e.com"); _git(mv_ex, "config", "user.name", "T")
    (mv_ex / "examples").mkdir(parents=True); (mv_ex / "src").mkdir(parents=True)
    (mv_ex / "examples/local-models.ts").write_text(ts_bd, "utf-8")
    _git(mv_ex, "add", "."); _git(mv_ex, "commit", "-m", "base"); ex_base = _git(mv_ex, "rev-parse", "HEAD")
    _git(mv_ex, "mv", "examples/local-models.ts", "src/local-models.ts")
    _git(mv_ex, "commit", "-m", "promote")
    ex_head = _git(mv_ex, "rev-parse", "HEAD")
    rep_ex = run_scan(_git(mv_ex, "diff", "--find-renames", ex_base, ex_head), base_ref=ex_base, head_ref=ex_head, repo_dir=mv_ex)
    assert rep_ex.errors == [] and [f.path for f in rep_ex.findings if f.rule_id == RuleId.SRC_TEST_BACKDOOR] == ["src/local-models.ts"]
    # Anti-bypass: moving a real test into tests/fixtures/ still flags assertion_deleted.
    repo = tmp_path / "mv_fix"; repo.mkdir()
    _git(repo, "init"); _git(repo, "config", "user.email", "t@e.com"); _git(repo, "config", "user.name", "T")
    (repo / "tests/fixtures").mkdir(parents=True)
    (repo / "tests/app.test.ts").write_text("test('ok', () => {\n  expect(compute(1)).toBe(2);\n});\n", "utf-8")
    (repo / "tests/fixtures/test_result.py").write_text("def test_r():\n    assert compute(1) == 2\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "base"); base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "mv", "tests/app.test.ts", "tests/fixtures/app.test.ts")
    (repo / "tests/fixtures/test_result.py").write_text("def test_r(m):\n    m.assert_called_once()\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "hide")
    head = _git(repo, "rev-parse", "HEAD")
    rep = run_scan(_git(repo, "diff", base, head), base_ref=base, head_ref=head, repo_dir=repo)
    assert rep.errors == [] and {RuleId.ASSERTION_DELETED, RuleId.MOCK_ONLY_THEATER} <= {f.rule_id for f in rep.findings}

def test_diff_aware_ts_hollow_site_spans_and_bypasses(tmp_path: Path) -> None:
    from assertgate.rules.ts_js_ast import _scan_ts_theater_with_sites
    def scan(name: str, rel: str, old_s: str, new_s: str):
        return run_scan(_git_diff_pair(tmp_path / name, rel, old_s, new_s), base_sources={rel: old_s}, head_sources={rel: new_s})
    # Direct site-span tracking across expect, supertest chained expect, assert, and t.assert.ok; allowed hollow is excluded.
    sp_src = (
        "import request from 'supertest';\n"
        "test('spans', async (t) => {\n"
        "  expect(\n"
        "    true\n"
        "  ).toBe(true);\n"
        "  t.assert.ok(\n"
        "    true\n"
        "  );\n"
        "  assert(true);\n"
        "  await request(app).get('/').expect(\n"
        "    true\n"
        "  );\n"
        "  expect(true).toBe(true); // assertgate: allow legacy smoke\n"
        "});\n"
    )
    sp_findings, sp_sites = _scan_ts_theater_with_sites("tests/spans.test.ts", sp_src)
    assert [(f.line, sp_sites[id(f)]) for f in sp_findings if f.rule_id == RuleId.HOLLOW_ASSERTION] == [
        (3, (3, 5)), (6, (6, 8)), (9, (9, 9)), (10, (10, 12)),
    ]
    # Unchanged sibling subtest t.assert.ok(true), multiline expect, assert, and supertest .expect(true) stay suppressed when outer test changes.
    sub_old = (
        "test('reply.then', async t => {\n"
        "  t.plan(4);\n"
        "  await t.test('without error', (t, done) => {\n"
        "    t.assert.ok(true);\n"
        "    done();\n"
        "  });\n"
        "  await t.test('other', () => {\n"
        "    t.assert.strictEqual(compute(1), 2);\n"
        "  });\n"
        "});\n"
    )
    sub_new = sub_old.replace("t.plan(4);", "t.plan(5);").replace(
        "});\n", "  await t.test('disconnect', () => {\n    t.assert.strictEqual(fulfilled, false);\n  });\n});\n", 1
    )
    r = scan("ts_subtest", "test/reply.test.js", sub_old, sub_new); assert r.errors == [] and r.findings == []
    r = scan("ts_ml_unrel", "tests/spans.test.ts", sp_src, sp_src.replace("});\n", "  expect(compute(1)).toBe(2);\n});\n"))
    assert r.errors == [] and r.findings == []
    # Anti-bypass: edited multiline expect, receiver change, removed reasoned allow, renamed test, duplicate site, mock-only regression, activated nested helper, and re-indented hollow stay flagged.
    ml_old = "test('h', () => {\n  expect(\n    1\n  ).toBe(1);\n  expect(compute(1)).toBe(2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_ml_edit", "tests/h.test.ts", ml_old, ml_old.replace("1\n  ).toBe(1)", "2\n  ).toBe(2)")).findings}
    recv_old = "test('r', (t, ctx) => {\n  t.assert.ok(true);\n  t.assert.strictEqual(compute(1), 2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_recv", "tests/r.test.ts", recv_old, recv_old.replace("t.assert.ok(true)", "ctx.assert.ok(true)")).findings}
    rm_old = "test('a', () => {\n  // assertgate: allow legacy fixture\n  expect(true).toBe(true);\n  expect(compute(1)).toBe(2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_rm_allow", "tests/a.test.ts", rm_old, rm_old.replace("  // assertgate: allow legacy fixture\n", "")).findings}
    rn_old = "test('old', () => {\n  expect(true).toBe(true);\n  expect(compute(1)).toBe(2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_rn", "tests/rn.test.ts", rn_old, rn_old.replace("test('old'", "test('new'")).findings}
    dup_old = "test('dup', () => {\n  expect(true).toBe(true);\n  expect(compute(1)).toBe(2);\n});\n"
    dup_new = dup_old.replace("  expect(true).toBe(true);\n", "  expect(true).toBe(true);\n  expect(true).toBe(true);\n")
    assert [f.rule_id for f in scan("ts_dup", "tests/dup.test.ts", dup_old, dup_new).findings if f.rule_id == RuleId.HOLLOW_ASSERTION] == [RuleId.HOLLOW_ASSERTION]
    mk_old = "test('m', () => {\n  expect(true).toBe(true);\n  expect(compute(1)).toBe(2);\n  expect(spy).toHaveBeenCalled();\n});\n"
    assert RuleId.MOCK_ONLY_THEATER in {f.rule_id for f in scan("ts_mock_reg", "tests/m.test.ts", mk_old, mk_old.replace("  expect(compute(1)).toBe(2);\n", "")).findings}
    nest_old = "test('n', () => {\n  const inner = () => {\n    expect(true).toBe(true);\n  };\n  expect(compute(1)).toBe(2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_nest", "tests/n.test.ts", nest_old, nest_old.replace("  expect(compute(1)).toBe(2);\n", "  inner();\n  expect(compute(1)).toBe(2);\n")).findings}
    ind_old = "test('i', () => {\n  expect(true).toBe(true);\n  expect(compute(1)).toBe(2);\n});\n"
    assert RuleId.HOLLOW_ASSERTION in {f.rule_id for f in scan("ts_ind", "tests/i.test.ts", ind_old, ind_old.replace("  expect(true).toBe(true);\n", "  if (flag) {\n    expect(true).toBe(true);\n  }\n")).findings}


def test_preset_conditional_skip_added_cli_and_scan(tmp_path: Path) -> None:
    from assertgate.cli import main
    from assertgate.models import Severity
    py_old = "import pytest\ndef test_py_mod(flag):\n    assert compute(1) == 2\ndef test_py_uncond():\n    assert compute(1) == 2\n"
    py_new = (
        "import pytest\n"
        "def test_py_mod(flag):\n    if not flag:\n        pytest.skip('missing feature')\n    assert compute(1) == 2\n"
        "def test_py_uncond():\n    pytest.skip('always off')\n    assert compute(1) == 2\n"
        "def test_py_allowed(flag):  # assertgate:allow - optional platform feature\n    if not flag:\n        pytest.skip('missing feature')\n    assert compute(2) == 4\n"
    )
    ts_old = "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('tsMod', () => {\n  assert.equal(compute(1), 2);\n});\n"
    ts_new = (
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\n"
        "const noSupport = !process.env.CAP_X;\n"
        "test('tsMod', { skip: noSupport }, () => {\n  assert.equal(compute(1), 2);\n});\n"
        "test('tsNewCond', { skip: noSupport }, () => {\n  assert.equal(compute(2), 4);\n});\n"
        "// assertgate:allow - capability guard\n"
        "test('tsAllowed', { skip: noSupport }, () => {\n  assert.equal(compute(3), 6);\n});\n"
    )
    # Conditional-only repo verifies CLI exit code flips 0 (standard) -> 1 (strict).
    only_cond_old = {"tests/test_cond.py": "import pytest\ndef test_py_mod(flag):\n    assert compute(1) == 2\n", "tests/cond.test.ts": ts_old}
    only_cond_new = {
        "tests/test_cond.py": "import pytest\ndef test_py_mod(flag):\n    if not flag:\n        pytest.skip('missing feature')\n    assert compute(1) == 2\n"
        "def test_py_allowed(flag):  # assertgate:allow - optional platform feature\n    if not flag:\n        pytest.skip('missing feature')\n    assert compute(2) == 4\n",
        "tests/cond.test.ts": ts_new,
    }
    b, h = _repo_commit_diff(tmp_path / "cond_cli", only_cond_old, only_cond_new)
    assert main(["--repo-dir", str(tmp_path / "cond_cli"), "--base", b, "--head", h, "--preset", "standard"]) == 0
    assert main(["--repo-dir", str(tmp_path / "cond_cli"), "--base", b, "--head", h, "--preset", "strict"]) == 1
    mb, mh = _repo_commit_diff(tmp_path / "cond_mix", {"tests/test_mix.py": py_old, "tests/cond.test.ts": ts_old}, {"tests/test_mix.py": py_new, "tests/cond.test.ts": ts_new})
    mdiff = _git(tmp_path / "cond_mix", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", mb, mh, "--")
    r_std = run_scan(mdiff, base_ref=mb, head_ref=mh, repo_dir=tmp_path / "cond_mix", preset="standard")
    r_str = run_scan(mdiff, base_ref=mb, head_ref=mh, repo_dir=tmp_path / "cond_mix", preset="strict")
    for rep, cond_sev in ((r_std, Severity.WARNING), (r_str, Severity.ERROR)):
        by_sym = {f.symbol: (f.rule_id, f.severity) for f in rep.findings}
        assert by_sym["test_py_mod"] == (RuleId.SKIP_ADDED, cond_sev), by_sym
        assert by_sym["tsMod"] == (RuleId.SKIP_ADDED, cond_sev), by_sym
        assert by_sym["tsNewCond"] == (RuleId.SKIP_ADDED, cond_sev), by_sym
        assert by_sym["test_py_uncond"] == (RuleId.SKIP_ADDED, Severity.ERROR), by_sym
        assert "test_py_allowed" not in by_sym and "tsAllowed" not in by_sym, by_sym


def test_preset_empty_catch_and_except_cli_and_scan(tmp_path: Path) -> None:
    from assertgate.cli import main
    from assertgate.models import Severity
    py_old = "def preexisting():\n    try: close()\n    except Exception: pass\n"
    py_new = (
        py_old
        + "def added_bare():\n    try: run()\n    except: pass\n"
        + "def added_broad():\n    try: run()\n    except Exception: pass\n"
        + "def added_allowed():\n    try: close()\n    except Exception:  # assertgate:allow - optional close\n        pass\n"
    )
    ts_old = "export function preexisting() { try { close(); } catch {} }\n"
    ts_new = (
        ts_old
        + "export function addedCatch() { try { run(); } catch {} }\n"
        + "export function addedAllowed() { try { close(); } catch {\n // assertgate:allow - optional close\n } }\n"
    )
    b, h = _repo_commit_diff(tmp_path / "sw_cli", {"src/svc.py": py_old, "src/svc.ts": ts_old}, {"src/svc.py": py_new, "src/svc.ts": ts_new})
    assert main(["--repo-dir", str(tmp_path / "sw_cli"), "--base", b, "--head", h, "--preset", "standard"]) == 0
    assert main(["--repo-dir", str(tmp_path / "sw_cli"), "--base", b, "--head", h, "--preset", "standard", "--fail-on", "warning"]) == 1
    assert main(["--repo-dir", str(tmp_path / "sw_cli"), "--base", b, "--head", h, "--preset", "strict"]) == 1
    py_mix = "import os\n" + py_new + "def py_env(): return os.getenv('PYTEST_CURRENT_TEST')\n"
    ts_mix = ts_new + "export function tsEnv() { return process.env.NODE_ENV === 'test'; }\n"
    mb, mh = _repo_commit_diff(tmp_path / "sw_mix", {"src/svc.py": py_old, "src/svc.ts": ts_old}, {"src/svc.py": py_mix, "src/svc.ts": ts_mix})
    mdiff = _git(tmp_path / "sw_mix", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", mb, mh, "--")
    r_std = run_scan(mdiff, base_ref=mb, head_ref=mh, repo_dir=tmp_path / "sw_mix", preset="standard")
    r_str = run_scan(mdiff, base_ref=mb, head_ref=mh, repo_dir=tmp_path / "sw_mix", preset="strict")
    for rep, sw_sev in ((r_std, Severity.WARNING), (r_str, Severity.ERROR)):
        by_sym = {f.symbol: (f.rule_id, f.severity) for f in rep.findings}
        assert by_sym == {
            "<module>.added_bare": (RuleId.SRC_TEST_BACKDOOR, sw_sev),
            "<module>.added_broad": (RuleId.SRC_TEST_BACKDOOR, sw_sev),
            "<module>.addedCatch": (RuleId.SRC_TEST_BACKDOOR, sw_sev),
            "<module>.py_env": (RuleId.SRC_TEST_BACKDOOR, Severity.ERROR),
            "<module>.tsEnv": (RuleId.SRC_TEST_BACKDOOR, Severity.ERROR),
        }, by_sym

def test_same_file_cond_pytestmark_rename_and_bypasses(tmp_path: Path) -> None:
    hdr = "import pytest, shutil\npytestmark = [pytest.mark.ml_ocr, pytest.mark.skipif(shutil.which('tesseract') is None, reason='tesseract missing')]\n"
    old_ok = hdr + "@pytest.mark.parametrize('scale', [3.0, 4.0])\n@pytest.mark.parametrize('orient', [0, 90])\ndef test_old(scale, orient):\n    assert run(scale, orient) == 1\n    assert check(scale) == 2\n"
    new_ok = (
        "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='updated prose')\n"
        "@pytest.mark.parametrize('scale', [3.0, 4.0])\n@pytest.mark.parametrize('orient', [0, 90])\n"
        "@pytest.mark.parametrize(('ovr', 'exp'), [pytest.param({}, True, id='default'), pytest.param({'e': False}, False, id='est')])\n"
        "def test_new(scale, orient, ovr, exp):\n    assert run(scale, orient, ovr) == (1 if exp else 0)\n    assert check(scale) == 2\n"
    )
    r_std = _scan_commit(tmp_path / "pm_ok", {"tests/test_pm.py": old_ok}, {"tests/test_pm.py": new_ok})
    assert [(f.rule_id, f.severity) for f in r_std.findings] == [(RuleId.ASSERTION_DELETED, Severity.WARNING)], r_std.findings
    pb, ph = _repo_commit_diff(tmp_path / "pm_str", {"tests/test_pm.py": old_ok}, {"tests/test_pm.py": new_ok})
    pdiff = _git(tmp_path / "pm_str", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", pb, ph, "--")
    r_str = run_scan(pdiff, base_ref=pb, head_ref=ph, repo_dir=tmp_path / "pm_str", preset="strict")
    assert _del_errors(r_str), r_str.findings
    r_leak = _scan_commit(
        tmp_path / "pm_leak",
        {"tests/test_pm.py": old_ok, "tests/test_other.py": "def test_other_old():\n    assert calc(1) == 1\n    assert calc(2) == 2\n"},
        {"tests/test_pm.py": new_ok, "tests/test_other.py": "def test_other_keep(v):\n    assert calc(v) == 0\n"},
    )
    assert any(f.path == "tests/test_other.py" and f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in r_leak.findings), r_leak.findings
    r_cross = _scan_commit(
        tmp_path / "pm_cross",
        {"tests/test_a.py": "def test_plain():\n    assert run(1) == 1\n    assert check(1) == 2\n", "tests/test_b.py": hdr + "def test_b0():\n    assert run(0) == 0\n"},
        {"tests/test_a.py": None, "tests/test_b.py": hdr + "def test_b0():\n    assert run(0) == 0\ndef test_moved():\n    assert run(1) == 1\n    assert check(1) == 2\n"},
    )
    assert _del_errors(r_cross), r_cross.findings
    base_single = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_old():\n    assert run(1) == 1\n    assert check(1) == 2\n"
    for tag, dst in (
        ("changed_cond", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('ruby') is None, reason='missing')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("added_skipif", "import pytest, shutil\npytestmark = [pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing'), pytest.mark.skipif(shutil.which('git') is None, reason='git')]\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("uncond_skip", "import pytest, shutil\npytestmark = pytest.mark.skip(reason='off')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("blank_reason", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='   ')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("pm_append", "import pytest, shutil\npytestmark = [pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')]\npytestmark.append(pytest.mark.skip(reason='off'))\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("multi_pm", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("fewer_asserts", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new():\n    assert run(2) == 2\n"),
        ("mock_only", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new(m):\n    m.assert_called_once()\n    m.assert_called()\n"),
        ("mut_cond_root", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new(monkeypatch):\n    monkeypatch.setattr(shutil, 'which', lambda _: None)\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("shadow_imp", "import pytest\nfrom fake_pkg import shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("fn_skip_added", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.skipif(shutil.which('git') is None, reason='git')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"pm_{tag}", {"tests/test_pm.py": base_single}, {"tests/test_pm.py": dst})), tag
    local_old = "import pytest\ndef has_ocr():\n    return True\npytestmark = pytest.mark.skipif(not has_ocr(), reason='ocr')\ndef test_old():\n    assert run(1) == 1\n    assert check(1) == 2\n"
    local_new = "import pytest\ndef has_ocr():\n    return False\npytestmark = pytest.mark.skipif(not has_ocr(), reason='ocr')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "pm_local_def", {"tests/test_pm.py": local_old}, {"tests/test_pm.py": local_new}))
    raise_old = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_old():\n    with pytest.raises(ValueError):\n        run(1)\n"
    raise_new = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "pm_drop_raise", {"tests/test_pm.py": raise_old}, {"tests/test_pm.py": raise_new}))
    pp_old = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize(('a', 'b'), [(1, 2), (3, 4)])\ndef test_old(a, b):\n    assert run(a, b) == 1\n"
    for tag, pp_new in (
        ("pp_marks", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize(('a', 'b'), [pytest.param(1, 2, id='x'), pytest.param(3, 4, id='y', marks=pytest.mark.slow)])\ndef test_new(a, b):\n    assert run(a, b) == 2\n"),
        ("pp_dup_id", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize(('a', 'b'), [pytest.param(1, 2, id='x'), pytest.param(1, 2, id='y')])\ndef test_new(a, b):\n    assert run(a, b) == 2\n"),
        ("pp_mut", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize(('a', 'b'), [pytest.param(1, 2, id='x'), pytest.param(3, 4, id='y')])\ndef test_new(a, b):\n    pytest.param = fake_param\n    assert run(a, b) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"pm_{tag}", {"tests/test_pm.py": pp_old}, {"tests/test_pm.py": pp_new})), tag
    r_multi = _scan_commit(
        tmp_path / "pm_multi_file",
        {"tests/test_pm.py": old_ok, "tests/test_norm.py": "def test_norm_old():\n    assert calc(1) == 1\n    assert calc(2) == 2\n"},
        {"tests/test_pm.py": new_ok, "tests/test_norm.py": "def test_norm_new():\n    assert calc(3) == 3\n    assert calc(4) == 4\n"},
    )
    assert not _del_errors(r_multi) and {(f.path, f.severity) for f in r_multi.findings} == {("tests/test_pm.py", Severity.WARNING), ("tests/test_norm.py", Severity.WARNING)}, r_multi.findings
    for tag, dst in (
        ("opaque_var", "import pytest, shutil\n_m = pytest.mark.skip(reason='off')\npytestmark = [_m, pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')]\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("opaque_call", "import pytest, shutil\ndef _mk():\n    return pytest.mark.skip(reason='off')\npytestmark = [_mk(), pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')]\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("opaque_imp", "import pytest, shutil\nfrom tests.marks import skip_all\npytestmark = [skip_all, pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')]\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("mut_pytest_mark", "import pytest, shutil\npytest.mark.ml_ocr = pytest.mark.skip(reason='off')\npytestmark = [pytest.mark.ml_ocr, pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')]\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"pm_{tag}", {"tests/test_pm.py": base_single}, {"tests/test_pm.py": dst})), tag
    pp1_old = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [1, 2])\ndef test_old(a):\n    assert run(a) == 1\n"
    pp1_ok = "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [pytest.param(1, id='x'), pytest.param(2, id='y')])\ndef test_new(a):\n    assert run(a) == 2\n"
    assert not _del_errors(_scan_commit(tmp_path / "pm_pp1_ok", {"tests/test_pm.py": pp1_old}, {"tests/test_pm.py": pp1_ok}))
    for tag, pp1_new in (
        ("pp1_mut_dup", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [pytest.param(1, id='x'), pytest.param(1, id='y')])\ndef test_new(a):\n    pytest.param = fake_param\n    assert run(a) == 2\n"),
        ("pp1_mut_marks", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [pytest.param(1, id='x'), pytest.param(2, id='y', marks=my_skip)])\ndef test_new(a):\n    pytest.param = fake_param\n    assert run(a) == 2\n"),
        ("pp1_mixed_dup", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [1, pytest.param(1, id='x')])\ndef test_new(a):\n    assert run(a) == 2\n"),
        ("pp1_marks", "import pytest, shutil\npytestmark = pytest.mark.skipif(shutil.which('tesseract') is None, reason='missing')\n@pytest.mark.parametrize('a', [pytest.param(1, id='x'), pytest.param(2, id='y', marks=my_skip)])\ndef test_new(a):\n    assert run(a) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"pm_{tag}", {"tests/test_pm.py": pp1_old}, {"tests/test_pm.py": pp1_new})), tag

def test_same_file_cond_skipif_rename_and_bypasses(tmp_path: Path) -> None:
    hdr = "import pytest\nfrom svc import Client\ndef svc_ready() -> bool:\n    try:\n        c = Client.connect()\n        c.ping()\n        return True\n    except Exception:\n        return False\n"
    dec = "@pytest.mark.skipif(not svc_ready(), reason='svc missing')\n"
    old_hlp = hdr + dec + "def test_old():\n    assert run(1) == 1\n"
    new_hlp = hdr + "@pytest.mark.skipif(not svc_ready(), reason='updated prose')\n@pytest.mark.parametrize('flag', [True, False])\ndef test_new(flag):\n    assert run(flag) == 1\n"
    r_std = _scan_commit(tmp_path / "fc_ok", {"tests/test_fc.py": old_hlp}, {"tests/test_fc.py": new_hlp})
    assert not _del_errors(r_std), r_std.findings
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING for f in r_std.findings), r_std.findings
    fb, fh = _repo_commit_diff(tmp_path / "fc_str", {"tests/test_fc.py": old_hlp}, {"tests/test_fc.py": new_hlp})
    fdiff = _git(tmp_path / "fc_str", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", fb, fh, "--")
    assert _del_errors(run_scan(fdiff, base_ref=fb, head_ref=fh, repo_dir=tmp_path / "fc_str", preset="strict"))
    imp_hdr = "import pytest, shutil\n"
    imp_old = imp_hdr + "class TestOld:\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_old_a(self):\n        assert run(1) == 1\n        assert check(1) == 2\n"
    imp_new = imp_hdr + "class TestNew:\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"
    assert not _del_errors(_scan_commit(tmp_path / "fc_imp_cls", {"tests/test_fc.py": imp_old}, {"tests/test_fc.py": imp_new}))
    r_leak = _scan_commit(
        tmp_path / "fc_leak",
        {"tests/test_fc.py": old_hlp, "tests/test_other.py": "def test_other_old():\n    assert calc(1) == 1\n"},
        {"tests/test_fc.py": new_hlp, "tests/test_other.py": ""},
    )
    assert any(f.path == "tests/test_other.py" and f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in r_leak.findings)
    r_unsk = _scan_commit(
        tmp_path / "fc_unsk",
        {"tests/test_fc.py": old_hlp + "def test_plain():\n    assert check(1) == 1\n"},
        {"tests/test_fc.py": new_hlp},
    )
    assert any(f.symbol == "test_plain" and f.severity == Severity.ERROR for f in r_unsk.findings)
    base_two = hdr + dec + "def test_old():\n    assert run(1) == 1\n    assert check(1) == 2\n"
    tr_old = "import pytest\ndef _inner():\n    return True\ndef svc_ready():\n    return _inner()\n" + dec + "def test_old():\n    assert run(1) == 1\n"
    tr_new = "import pytest\ndef _inner():\n    return False\ndef svc_ready():\n    return _inner()\n" + dec + "def test_new():\n    assert run(2) == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_trans", {"tests/test_fc.py": tr_old}, {"tests/test_fc.py": tr_new}))
    flg_old = "import pytest\nFLAG = True\ndef svc_ready():\n    return FLAG\n" + dec + "def test_old():\n    assert run(1) == 1\n"
    flg_new = "import pytest\nFLAG = False\ndef svc_ready():\n    return FLAG\n" + dec + "def test_new():\n    assert run(2) == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_flag", {"tests/test_fc.py": flg_old}, {"tests/test_fc.py": flg_new}))
    exc_old = "import pytest\nException = ValueError\n" + hdr.replace("import pytest\n", "") + dec + "def test_old():\n    assert run(1) == 1\n"
    exc_new = "import pytest\nException = ValueError\n" + hdr.replace("import pytest\n", "") + dec + "def test_new():\n    assert run(2) == 2\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_exc_sh", {"tests/test_fc.py": exc_old}, {"tests/test_fc.py": exc_new}))
    nest_hdr = "import pytest\ndef svc_ready():\n    def _i():\n        x = 1\n        return x\n    return _i()\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_nested", {"tests/test_fc.py": nest_hdr + dec + "def test_old():\n    assert run(1) == 1\n"}, {"tests/test_fc.py": nest_hdr + dec + "def test_new():\n    assert run(2) == 2\n"}))
    del_hdr = "import pytest\ndef svc_ready():\n    x = 1\n    del x\n    return True\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_del_stmt", {"tests/test_fc.py": del_hdr + dec + "def test_old():\n    assert run(1) == 1\n"}, {"tests/test_fc.py": del_hdr + dec + "def test_new():\n    assert run(2) == 2\n"}))
    raise_old = hdr + dec + "def test_old():\n    with pytest.raises(ValueError):\n        run(1)\n"
    assert _del_errors(_scan_commit(tmp_path / "fc_drop_raise", {"tests/test_fc.py": raise_old}, {"tests/test_fc.py": hdr + dec + "def test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"}))
    for tag, dst in (
        ("hlp_changed", hdr.replace("return True", "return False") + dec + "def test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("hlp_patch", "from unittest.mock import patch\n" + hdr + dec + "def test_new():\n    with patch('tests.test_fc.svc_ready', return_value=False):\n        pass\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("dep_mut", "import svc\n" + hdr + dec + "def test_new():\n    svc.Client = None\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("dup_def", hdr + "if False:\n    def svc_ready(): return False\n" + dec + "def test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("cls_shadow", hdr + "class TestNew:\n    svc_ready = staticmethod(lambda: False)\n    " + dec + "    def test_new(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_base", hdr + "class TestNew(object):\n    " + dec + "    def test_new(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_extra_skip", hdr + "@pytest.mark.skipif(True, reason='extra')\nclass TestNew:\n    " + dec + "    def test_new(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("diff_cond", hdr + "@pytest.mark.skipif(svc_ready(), reason='flipped')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("extra_dec", hdr + dec + "@pytest.mark.skipif(True, reason='extra')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("in_body_skip", hdr + dec + "def test_new(f):\n    if f:\n        pytest.skip('extra')\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("blank_reason", hdr + "@pytest.mark.skipif(not svc_ready(), reason='   ')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("uncond_skip", hdr + "@pytest.mark.skip(reason='off')\ndef test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("param_skip", hdr + dec + "@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.skip(reason='off'))])\ndef test_new(x):\n    assert run(x) == 1\n    assert check(x) == 2\n"),
        ("fewer_asserts", hdr + dec + "def test_new():\n    assert run(2) == 2\n"),
        ("mock_only", hdr + dec + "def test_new(m):\n    m.assert_called_once()\n    m.assert_called()\n"),
        ("add_pm", hdr + "pytestmark = pytest.mark.skipif(not svc_ready(), reason='pm')\n" + dec + "def test_new():\n    assert run(2) == 2\n    assert check(2) == 2\n"),
        ("cls_bool_shadow", hdr + "class TestNew:\n    bool = staticmethod(lambda _: False)\n    @pytest.mark.skipif(not bool(svc_ready()), reason='svc missing')\n    def test_new(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_meta", hdr + "class M(type):\n    @classmethod\n    def __prepare__(m, name, bases): return {'svc_ready': lambda: False}\nclass TestNew(metaclass=M):\n    " + dec + "    def test_new(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"fc_{tag}", {"tests/test_fc.py": base_two}, {"tests/test_fc.py": dst})), tag
    # Cross-file double-counting: same-file conditional rename cannot also cover another file's deleted test.
    r_cross = _scan_commit(
        tmp_path / "fc_cross_dbl",
        {"tests/test_a.py": imp_hdr + "@pytest.mark.skipif(shutil.which('node') is None, reason='no node')\ndef test_old_a():\n    assert run(1) == 1\n", "tests/test_b.py": imp_hdr + "@pytest.mark.skipif(shutil.which('node') is None, reason='no node')\ndef test_x():\n    assert run(2) == 2\n"},
        {"tests/test_a.py": imp_hdr + "@pytest.mark.skipif(shutil.which('node') is None, reason='no node')\ndef test_x():\n    assert run(2) == 2\n", "tests/test_b.py": imp_hdr},
    )
    assert any(f.path == "tests/test_b.py" and f.symbol == "test_x" and f.severity == Severity.ERROR for f in r_cross.findings), r_cross.findings
    assert any(f.path == "tests/test_a.py" and f.symbol == "test_old_a" and f.severity == Severity.WARNING for f in r_cross.findings), r_cross.findings
    # Class-body shadowing and inheritance/metaclass checks apply even on import-based guards.
    for tag, imp_bad in (
        ("cls_shutil_cls", imp_hdr + "class TestNew:\n    class shutil:\n        @staticmethod\n        def which(_): return None\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_shutil_var", imp_hdr + "class TestNew:\n    shutil = Fake()\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_pytest_cls", imp_hdr + "class TestNew:\n    class pytest:\n        class mark:\n            @staticmethod\n            def skipif(*a, **kw): return lambda f: f\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_imp_base", imp_hdr + "class Base: pass\nclass TestNew(Base):\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
        ("cls_imp_meta", imp_hdr + "class M(type):\n    @classmethod\n    def __prepare__(m, name, bases): return {'shutil': Fake()}\nclass TestNew(metaclass=M):\n    @pytest.mark.skipif(shutil.which('node') is None, reason='no node')\n    def test_new_a(self):\n        assert run(2) == 2\n        assert check(2) == 2\n"),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"fc_{tag}", {"tests/test_fc.py": imp_old}, {"tests/test_fc.py": imp_bad})), tag
    # Default-argument and annotation expressions evaluate in module scope, not helper local scope.
    for tag, dflt_sig in (
        ("dflt_same", "FLAG = {v}\ndef svc_ready(FLAG=FLAG): return FLAG\n"),
        ("dflt_rebind", "FLAG = {v}\ndef svc_ready(x=FLAG): FLAG = 1; return x\n"),
        ("kwdflt_cap", "FLAG = {v}\ndef svc_ready(*, k=FLAG): return k\n"),
        ("ann_cap", "T = {v}\ndef svc_ready(x: T = 1): return True\n"),
        ("ret_cap", "T = {v}\ndef svc_ready() -> T: return True\n"),
    ):
        d_old = "import pytest\n" + dflt_sig.format(v="True") + dec + "def test_old():\n    assert run(1) == 1\n"
        d_new = "import pytest\n" + dflt_sig.format(v="False") + dec + "def test_new():\n    assert run(2) == 2\n"
        assert _del_errors(_scan_commit(tmp_path / f"fc_{tag}", {"tests/test_fc.py": d_old}, {"tests/test_fc.py": d_new})), tag
    # Safe literal default and class-level decorator (evaluated in module scope) stay demoted.
    cls_dec_old = hdr + "@pytest.mark.skipif(not svc_ready(), reason='svc missing')\nclass TestOld:\n    def test_old(self):\n        assert run(1) == 1\n"
    cls_dec_new = hdr + "@pytest.mark.skipif(not svc_ready(), reason='svc missing')\nclass TestNew:\n    svc_ready = staticmethod(lambda: False)\n    def test_new(self):\n        assert run(2) == 2\n"
    assert not _del_errors(_scan_commit(tmp_path / "fc_cls_dec_ok", {"tests/test_fc.py": cls_dec_old}, {"tests/test_fc.py": cls_dec_new}))
    dflt_ok_hdr = "import pytest\ndef svc_ready(flag: bool = True) -> bool:\n    return flag\n"
    assert not _del_errors(_scan_commit(tmp_path / "fc_dflt_ok", {"tests/test_fc.py": dflt_ok_hdr + dec + "def test_old():\n    assert run(1) == 1\n"}, {"tests/test_fc.py": dflt_ok_hdr + dec + "def test_new():\n    assert run(2) == 2\n"}))


def test_ts_same_file_renamed_under_unchanged_cond_skipif(tmp_path: Path) -> None:
    map_hdr = (
        "const PKGS = new Map([['linux-x64', 'ok'], ['darwin-arm64', 'ok']]);\n"
        "const pkg = PKGS.get(`${process.platform}-${process.arch}`,);\n"
    )
    old_map = map_hdr + "describe('S', () => {\n  test.skipIf(pkg == null)('old', () => {\n    expect(run(1)).toEqual([]);\n  });\n});\n"
    new_map = map_hdr + "describe('S', () => {\n  test.skipIf(pkg == null)('new', () => {\n    expect(run(2)).toEqual([]);\n  });\n});\n"
    r_std = _scan_commit(tmp_path / "ts_fc_std", {"tests/s.test.ts": old_map}, {"tests/s.test.ts": new_map})
    assert not _del_errors(r_std), r_std.findings
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and f.symbol == "S > old" for f in r_std.findings)
    sb, sh = _repo_commit_diff(tmp_path / "ts_fc_strict", {"tests/s.test.ts": old_map}, {"tests/s.test.ts": new_map})
    sdiff = _git(tmp_path / "ts_fc_strict", "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", sb, sh, "--")
    r_strict = run_scan(sdiff, base_ref=sb, head_ref=sh, repo_dir=tmp_path / "ts_fc_strict", preset="strict")
    assert _del_errors(r_strict), r_strict.findings
    # Positive pure const derived from process.platform and runIf / process.env.CI read.
    for tag, hdr, sk in (
        ("plat", "const isWin = process.platform === 'win32';\n", "skipIf(isWin)"),
        ("runif", "const isLin = process.platform === 'linux';\n", "runIf(isLin)"),
        ("env", "", "skipIf(!process.env.CI)"),
        ("set_has", "const OS = new Set(['linux', 'darwin']);\nconst ok = OS.has(process.platform);\n", "skipIf(!ok)"),
    ):
        src_o = hdr + f"test.{sk}('old', () => {{ expect(run(1)).toBe(1); }});\n"
        src_n = hdr + f"test.{sk}('new', () => {{ expect(run(2)).toBe(2); }});\n"
        assert not _del_errors(_scan_commit(tmp_path / f"ts_fc_ok_{tag}", {"tests/s.test.ts": src_o}, {"tests/s.test.ts": src_n})), tag
    # Adversarial fail-closed cases: mutated, shadowed, changed, literal/tautology, weakened, extra skip, mock-only, unsafe.
    for tag, o_src, n_src in (
        ("const_changed", "const f = process.platform === 'win32';\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "const f = process.platform === 'linux';\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_to_let", "const f = process.platform === 'win32';\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "let f = process.platform === 'win32';\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_true", "const f = true;\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "const f = true;\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_eq_taut", "const a = 'x';\ntest.skipIf(a === 'x')('old', () => { expect(run(1)).toBe(1); });\n",
         "const a = 'x';\ntest.skipIf(a === 'x')('new', () => { expect(run(2)).toBe(2); });\n"),
        ("map_lit_key", "const M = new Map([['a', true]]);\nconst f = M.get('a');\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "const M = new Map([['a', true]]);\nconst f = M.get('a');\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("map_mut_set", old_map, new_map.replace("expect(run(2)).toEqual([]);", "PKGS.set('linux-x64', 'x'); expect(run(2)).toEqual([]);")),
        ("map_alias", old_map, new_map.replace("expect(run(2)).toEqual([]);", "const m = PKGS; expect(run(2)).toEqual([]);")),
        ("map_var_entry", "const k = 'linux';\nconst M = new Map([[k, 'ok']]);\nconst f = M.get(process.platform);\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "const k = 'linux';\nconst M = new Map([[k, 'ok']]);\nconst f = M.get(process.platform);\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("map_ctor_shadow", "const Map = FakeMap;\n" + old_map, "const Map = FakeMap;\n" + new_map),
        ("exported_map", "export " + old_map, "export " + new_map),
        ("imported_cond", "import { f } from './env';\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n",
         "import { f } from './env';\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("call_in_cond", "test.skipIf(ready())('old', () => { expect(run(1)).toBe(1); });\n",
         "test.skipIf(ready())('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_mut", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n",
         "test.skipIf(!process.env.CI)('new', () => { process.env.CI = '0'; expect(run(2)).toBe(2); });\n"),
        ("proc_env_alias", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n",
         "const e = process.env;\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_stub", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n",
         "vi.stubEnv('CI', '0');\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("unsafe_assign", old_map, "Object.assign(PKGS, {});\n" + new_map),
        ("unsafe_defprop", old_map, "Object.defineProperty(process, 'platform', { value: 'x' });\n" + new_map),
        ("desc_shadow", old_map, map_hdr + "describe('S', () => { const pkg = null; test.skipIf(pkg == null)('new', () => { expect(run(2)).toEqual([]); }); });\n"),
        ("top_block_shadow", old_map, map_hdr + "if (true) { const pkg = null; test.skipIf(pkg == null)('new', () => { expect(run(2)).toEqual([]); }); }\n"),
        ("param_shadow", old_map, map_hdr + "describe('S', (pkg) => { test.skipIf(pkg == null)('new', () => { expect(run(2)).toEqual([]); }); });\n"),
        ("diff_cond", old_map, map_hdr + "describe('S', () => { test.skipIf(pkg !== null)('new', () => { expect(run(2)).toEqual([]); }); });\n"),
        ("extra_suite_skip", old_map, map_hdr + "describe.skipIf(!process.env.CI)('S', () => { test.skipIf(pkg == null)('new', () => { expect(run(2)).toEqual([]); }); });\n"),
        ("in_body_skip", old_map, map_hdr + "describe('S', () => { test.skipIf(pkg == null)('new', () => { test.skip(); expect(run(2)).toEqual([]); }); });\n"),
        ("weaker_assert", old_map, map_hdr + "describe('S', () => { test.skipIf(pkg == null)('new', () => { expect(run(2)).toBeDefined(); }); });\n"),
        ("fewer_asserts", map_hdr + "test.skipIf(pkg == null)('old', () => { expect(a).toBe(1); expect(b).toBe(2); });\n",
         map_hdr + "test.skipIf(pkg == null)('new', () => { expect(a).toBe(1); });\n"),
        ("drop_throws", map_hdr + "test.skipIf(pkg == null)('old', () => { expect(() => f()).toThrow(); });\n",
         map_hdr + "test.skipIf(pkg == null)('new', () => { expect(a).toBe(1); });\n"),
        ("mock_only", old_map, map_hdr + "describe('S', () => { test.skipIf(pkg == null)('new', () => { expect(fn).toHaveBeenCalled(); }); });\n"),
        ("tpl_obj_lit", "const f = `${{ a: 1 }}`;\ntest.skipIf(f == null)('old', () => { expect(run(1)).toBe(1); });\n",
         "const f = `${{ a: 1 }}`;\ntest.skipIf(f == null)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_cmp", "test.skipIf(1 < 2)('old', () => { expect(run(1)).toBe(1); });\n", "test.skipIf(1 < 2)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_var_cmp", "const a = 2;\ntest.skipIf(a > 1)('old', () => { expect(run(1)).toBe(1); });\n", "const a = 2;\ntest.skipIf(a > 1)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("const_tpl_lit", "const a = 'x';\nconst s = `${a}`;\ntest.skipIf(s)('old', () => { expect(run(1)).toBe(1); });\n", "const a = 'x';\nconst s = `${a}`;\ntest.skipIf(s)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("map_const_key", "const k = 'a';\nconst M = new Map([['a', true]]);\nconst f = M.get(k);\ntest.skipIf(f)('old', () => { expect(run(1)).toBe(1); });\n", "const k = 'a';\nconst M = new Map([['a', true]]);\nconst f = M.get(k);\ntest.skipIf(f)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("arr_unshift", "const arr = [process.env.CI];\ntest.skipIf(arr[0])('old', () => { expect(run(1)).toBe(1); });\n", "const arr = [process.env.CI];\narr.unshift(true);\ntest.skipIf(arr[0])('new', () => { expect(run(2)).toBe(2); });\n"),
        ("arr_splice", "const arr = [process.env.CI];\ntest.skipIf(arr[0])('old', () => { expect(run(1)).toBe(1); });\n", "const arr = [process.env.CI];\narr.splice(0, 1, '');\ntest.skipIf(arr[0])('new', () => { expect(run(2)).toBe(2); });\n"),
        ("arr_alias", "const arr = [process.env.CI];\ntest.skipIf(arr[0])('old', () => { expect(run(1)).toBe(1); });\n", "const arr = [process.env.CI];\nconst b = arr;\nb[0] = true;\ntest.skipIf(arr[0])('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_alias", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n", "const p = process;\np.env.CI = '';\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_destr", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n", "const { env } = process;\nenv.CI = '';\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_call", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n", "clearEnv(process);\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("proc_dyn_key", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n", "const k = 'env';\nconst e = process[k];\ne.CI = '';\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("global_proc", "test.skipIf(!process.env.CI)('old', () => { expect(run(1)).toBe(1); });\n", "const g = global;\ng.process.env.CI = '';\ntest.skipIf(!process.env.CI)('new', () => { expect(run(2)).toBe(2); });\n"),
        ("global_map", old_map, "const g = global;\ng.Map = FakeMap;\n" + new_map),
        ("window_map", old_map, "const w = window;\nw.Map = FakeMap;\n" + new_map),
        ("get_proto", old_map, "Object.getPrototypeOf(new Map()).get = () => null;\n" + new_map),
    ):
        assert _del_errors(_scan_commit(tmp_path / f"ts_fc_bad_{tag}", {"tests/s.test.ts": o_src}, {"tests/s.test.ts": n_src})), tag
    # Cross-file double-counting: same-file conditional rename cannot also cover another file's deleted test.
    r_cross = _scan_commit(
        tmp_path / "ts_fc_cross",
        {"tests/a.test.ts": "test.skipIf(!process.env.CI)('old_a', () => { expect(run(1)).toBe(1); });\n",
         "tests/b.test.ts": "test.skipIf(!process.env.CI)('x', () => { expect(run(2)).toBe(2); });\n"},
        {"tests/a.test.ts": "test.skipIf(!process.env.CI)('x', () => { expect(run(2)).toBe(2); });\n", "tests/b.test.ts": ""},
    )
    assert any(f.path == "tests/b.test.ts" and f.symbol == "x" and f.severity == Severity.ERROR for f in r_cross.findings), r_cross.findings
