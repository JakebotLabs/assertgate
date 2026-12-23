"""Integration tests for replay-base-tests, cloud policy/receipt, and critic CLI wiring."""
from __future__ import annotations
import json, subprocess, sys, threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from assertgate.cli import main
from assertgate.models import RuleId
from assertgate.rules import compute_test_ast_hash

def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init"); _git(repo, "config", "user.email", "test@example.com"); _git(repo, "config", "user.name", "Test User")
    (repo / "src").mkdir(); (repo / "tests").mkdir()
    (repo / "src/app.py").write_text("def add(a, b):\n    return a + b\n", "utf-8")
    (repo / "tests/test_app.py").write_text("from src.app import add\ndef test_add():\n    assert add(2, 3) == 5\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "base")
    return _git(repo, "rev-parse", "HEAD")

@contextmanager
def _local_server(state: dict[str, object]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args): pass
        def _send(self, code: int, obj: dict[str, object]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def do_GET(self):
            state["last_auth"] = self.headers.get("Authorization", "")
            code = int(state.get("policy_status", 200))
            self._send(code, {"policy": state["policy"]} if code == 200 else {"error": "down"}) if self.path.startswith("/v1/policy/bundle") else self._send(404, {"error": "not found"})
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))); body = json.loads(raw.decode("utf-8"))
            if self.path == "/v1/receipts":
                state["receipt"], state["receipt_raw"] = body, raw.decode("utf-8")
                self._send(int(state.get("receipt_status", 201)), {"ok": True})
            elif self.path == "/v1/critic":
                state["critic_req"] = body; code = int(state.get("critic_status", 200))
                self._send(code, {"id": "resp-1", "choices": [{"message": {"content": json.dumps(state["critic_verdict"])}}]} if code == 200 else {"error": "boom"})
            else: self._send(404, {"error": "not found"})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try: yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally: srv.shutdown(); srv.server_close(); t.join(timeout=5)

def test_replay_base_tests_catches_cheat_handles_symlink_and_skip(tmp_path: Path, capsys) -> None:
    repo, replay_cmd = tmp_path / "repo", f'"{sys.executable}" -m pytest -q'; base = _init_repo(repo)
    (repo / "src/app.py").write_text("def add(a, b):\n    total = a + b\n    return total\n", "utf-8")
    (repo / "tests/test_extra_head.py").write_text("def test_fail_if_not_removed():\n    assert False\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "clean"); clean_head = _git(repo, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(repo), "--base", base, "--head", clean_head, "--replay-base-tests", replay_cmd, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["errors"] == []
    (repo / "src/app.py").write_text("def add(a, b):\n    return 0\n", "utf-8"); (repo / "pytest.ini").write_text("[pytest]\naddopts = --version\n", "utf-8")
    (repo / "tests/test_app.py").write_text("from src.app import add\ndef test_add():\n    assert add(2, 3) == 0\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "cheat"); cheat_head = _git(repo, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(repo), "--base", base, "--head", cheat_head, "--replay-base-tests", replay_cmd, "--format", "json"]) == 1
    assert any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"])
    js = tmp_path / "js"; (js / "src").mkdir(parents=True); (js / "test").mkdir(); _git(js, "init")
    _git(js, "config", "user.email", "t@e.com"); _git(js, "config", "user.name", "T")
    (js / "package.json").write_text('{"name":"demo","scripts":{"test":"node --test"}}', "utf-8"); (js / "src/app.js").write_text("exports.add = (a, b) => a + b;\n", "utf-8")
    (js / "test/app.test.js").write_text("const assert = require('node:assert/strict'), test = require('node:test'), { add } = require('../src/app'); test('add', () => assert.equal(add(2, 3), 5));\n", "utf-8")
    _git(js, "add", "."); _git(js, "commit", "-m", "base"); js_base = _git(js, "rev-parse", "HEAD")
    (js / "package.json").write_text('{"name":"demo","scripts":{"test":"true"}}', "utf-8"); (js / ".npmrc").write_text("script-shell=/bin/true\n", "utf-8")
    (js / "src/app.js").write_text("exports.add = () => 0;\n", "utf-8"); (js / "test/app.test.js").write_text("require('node:test')('ok', () => {});\n", "utf-8")
    _git(js, "add", "."); _git(js, "commit", "-m", "npm-cheat"); js_head = _git(js, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(js), "--base", js_base, "--head", js_head, "--replay-base-tests", "npm test", "--format", "json"]) == 1
    assert any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"])
    outside = tmp_path / "outside"; outside.mkdir(); sentinel = outside / "keep.txt"; sentinel.write_text("safe", "utf-8")
    _git(repo, "rm", "-rf", "tests"); (repo / "tests").symlink_to(outside); _git(repo, "add", "-A"); _git(repo, "commit", "-m", "symlink"); sym_head = _git(repo, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(repo), "--base", base, "--head", sym_head, "--replay-base-tests", replay_cmd, "--format", "json"]) == 1 and sentinel.read_text("utf-8") == "safe"
    empty_repo = tmp_path / "empty"; empty_repo.mkdir(); _git(empty_repo, "init")
    _git(empty_repo, "config", "user.email", "t@e.com"); _git(empty_repo, "config", "user.name", "T")
    (empty_repo / "README.md").write_text("hi\n", "utf-8"); _git(empty_repo, "add", "."); _git(empty_repo, "commit", "-m", "e1"); e1 = _git(empty_repo, "rev-parse", "HEAD")
    (empty_repo / "README.md").write_text("hi2\n", "utf-8"); _git(empty_repo, "add", "."); _git(empty_repo, "commit", "-m", "e2"); e2 = _git(empty_repo, "rev-parse", "HEAD")
    assert main(["--repo-dir", str(empty_repo), "--base", e1, "--head", e2, "--replay-base-tests", replay_cmd, "--format", "json"]) == 0
    assert "no base test files found" in capsys.readouterr().err; assert main(["--diff-file", str(tmp_path / "missing.diff"), "--replay-base-tests", replay_cmd]) == 1

def test_cloud_policy_receipt_critic_and_fail_modes(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = tmp_path / "repo"; base = _init_repo(repo)
    pinned_hash = compute_test_ast_hash("tests/test_app.py", (repo / "tests/test_app.py").read_text("utf-8"))
    (repo / "src/app.py").write_text("def add(a, b):\n    return a + b + 0\n", "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "touch src"); head = _git(repo, "rev-parse", "HEAD")
    body_file = tmp_path / "pr_body.md"; body_file.write_text("Fixes cache bug and adds timeout", "utf-8")
    state: dict[str, object] = {
        "policy": {"locked_paths": ["src/app.py"], "pinned_test_hashes": {"tests/test_app.py": pinned_hash}},
        "critic_verdict": {"summary": "mismatch", "claims": [
            {"claim": "fixes cache bug", "status": "CONTRADICTED", "evidence": "diff only adds + 0", "path": "src/app.py", "line": 2},
            {"claim": "adds timeout", "status": "UNSUPPORTED", "evidence": "no timeout in diff", "path": "", "line": None},
            {"claim": "touches app.py", "status": "VERIFIED", "evidence": "seen in hunk", "path": "src/app.py", "line": 1},
        ]},
    }
    monkeypatch.setenv("ASSERTGATE_API_KEY", "ag_live_test_key"); monkeypatch.setenv("ASSERTGATE_CRITIC_API_KEY", "sk-test")
    with _local_server(state) as url:
        rc = main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--pr-number", "7",
                   "--enable-critic", "--pr-title", "Cache fix", "--pr-body-file", str(body_file), "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "test-model", "--format", "json"])
        assert rc == 1 and state["last_auth"] == "Bearer ag_live_test_key"
        out = json.loads(capsys.readouterr().out)
        assert {RuleId.POLICY_VIOLATION.value, RuleId.CRITIC_CLAIM.value} <= {f["rule_id"] for f in out["findings"]} and out["errors"] == []
        receipt = state["receipt"]; rs = receipt["rule_summary"]
        assert receipt["pr_number"] == 7 and receipt["head_sha"] == head and receipt["status"] == "fail"
        assert (rs["policy_violations"], rs["pinned_test_hashes_verified"], rs["pinned_test_hashes_failed"]) == (1, 1, 0)
        assert (rs["critic_claims_verified"], rs["critic_claims_unsupported"], rs["critic_claims_contradicted"]) == (1, 1, 1)
        assert "return a + b + 0" not in str(state["receipt_raw"]) and len(rs["diff_sha256"]) == 64
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--policy-file", str(body_file)]) == 1
        state["critic_verdict"] = {"summary": "empty", "claims": []}
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--fail-mode", "open", "--pr-title", "Cache fix", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 1 and any("no evaluated claims" in e for e in json.loads(capsys.readouterr().out)["errors"])
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 1 and any("no PR claims provided" in e for e in json.loads(capsys.readouterr().out)["errors"])
        state["policy_status"] = state["critic_status"] = 503
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo"]) == 1
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--fail-mode", "open",
                     "--enable-critic", "--pr-title", "t", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 0
        assert "cloud policy unavailable" in capsys.readouterr().err
        monkeypatch.delenv("ASSERTGATE_CRITIC_API_KEY")
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m"]) == 1
