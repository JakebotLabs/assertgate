"""Integration tests for assertgate.cli using real temporary git repositories."""
from __future__ import annotations
import json, os, subprocess, sys, tomllib
from pathlib import Path
import pytest
from assertgate import __version__
from assertgate.cli import format_report, main, run_scan
from assertgate.models import RuleId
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
