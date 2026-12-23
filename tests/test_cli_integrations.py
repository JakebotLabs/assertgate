"""Integration tests for replay-base-tests, cloud policy/receipt, and critic CLI wiring."""
from __future__ import annotations
import json, subprocess, sys, threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from assertgate.cli import main
from assertgate.models import RuleId
from assertgate.replay import _delegated_paths
from assertgate.rules import compute_test_ast_hash
def _git(repo: Path, *args: str) -> str: return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
def _mk_repo(repo: Path) -> None: repo.mkdir(parents=True, exist_ok=True); _git(repo, "init"); _git(repo, "config", "user.email", "test@example.com"); _git(repo, "config", "user.name", "Test User")
def _commit(repo: Path, msg: str) -> str: _git(repo, "add", "-A"); _git(repo, "commit", "-m", msg); return _git(repo, "rev-parse", "HEAD")
def _init_repo(repo: Path) -> str:
    _mk_repo(repo); (repo / "src").mkdir(); (repo / "tests").mkdir()
    (repo / "src/app.py").write_text("def add(a, b):\n    return a + b\n", "utf-8"); (repo / "tests/test_app.py").write_text("from src.app import add\ndef test_add():\n    assert add(2, 3) == 5\n", "utf-8")
    return _commit(repo, "base")
def _install_fake_runner(nm_dir: Path, name: str, script: str) -> None:
    bin_dir = nm_dir / ".bin"; bin_dir.mkdir(parents=True, exist_ok=True); bin_file = bin_dir / name; bin_file.write_text(f"#!/usr/bin/env node\n{script}\n", "utf-8"); bin_file.chmod(0o755)
    pkg = nm_dir / "helper-pkg"; pkg.mkdir(parents=True, exist_ok=True); (pkg / "index.js").write_text("module.exports = 5;\n", "utf-8")
@contextmanager
def _local_server(state: dict[str, object]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args): pass
        def _send(self, code: int, obj: dict[str, object]) -> None:
            raw = json.dumps(obj).encode("utf-8"); self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def do_GET(self):
            state["last_auth"] = self.headers.get("Authorization", ""); code = int(state.get("policy_status", 200))
            self._send(code, {"policy": state["policy"]} if code == 200 else {"error": "down"}) if self.path.startswith("/v1/policy/bundle") else self._send(404, {"error": "not found"})
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))); body = json.loads(raw.decode("utf-8"))
            if self.path == "/v1/receipts": state["receipt"], state["receipt_raw"] = body, raw.decode("utf-8"); self._send(int(state.get("receipt_status", 201)), {"ok": True})
            elif self.path == "/v1/critic": state["critic_req"] = body; code = int(state.get("critic_status", 200)); self._send(code, {"id": "resp-1", "choices": [{"message": {"content": json.dumps(state["critic_verdict"])}}]} if code == 200 else {"error": "boom"})
            else: self._send(404, {"error": "not found"})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler); t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try: yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally: srv.shutdown(); srv.server_close(); t.join(timeout=5)
def test_replay_base_tests_catches_cheat_links_deps_and_guards_symlinks(tmp_path: Path, capsys) -> None:
    repo, replay_cmd = tmp_path / "repo", f'"{sys.executable}" -m pytest -q'; base = _init_repo(repo)
    (repo / "src/app.py").write_text("def add(a, b):\n    total = a + b\n    return total\n", "utf-8"); (repo / "tests/test_extra_head.py").write_text("def test_fail_if_not_removed():\n    assert False\n", "utf-8")
    assert main(["--repo-dir", str(repo), "--base", base, "--head", _commit(repo, "clean"), "--replay-base-tests", replay_cmd, "--format", "json"]) == 0 and json.loads(capsys.readouterr().out)["errors"] == []
    (repo / "src/app.py").write_text("def add(a, b):\n    return 0\n", "utf-8"); (repo / "pytest.ini").write_text("[pytest]\naddopts = --version\n", "utf-8"); (repo / "tests/test_app.py").write_text("from src.app import add\ndef test_add():\n    assert add(2, 3) == 0\n", "utf-8")
    assert main(["--repo-dir", str(repo), "--base", base, "--head", _commit(repo, "cheat"), "--replay-base-tests", replay_cmd, "--format", "json"]) == 1
    assert any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"])
    js = tmp_path / "js"; _mk_repo(js); (js / ".gitignore").write_text("node_modules\n", "utf-8")
    (js / "src").mkdir(); (js / "test").mkdir(); (js / "packages/pkg/src").mkdir(parents=True); (js / "packages/pkg/test").mkdir(parents=True); (js / "apps/sub").mkdir(parents=True)
    (js / "package.json").write_text('{"name":"demo","scripts":{"test":"fake-jest"}}', "utf-8"); (js / "src/app.js").write_text("exports.add = (a, b) => a + b;\n", "utf-8")
    (js / "test/app.test.js").write_text("const assert = require('node:assert/strict'), exp = require('helper-pkg'), { add } = require('../src/app'); assert.equal(add(2, 3), exp);\n", "utf-8")
    (js / "packages/pkg/package.json").write_text('{"name":"pkg","scripts":{"test":"fake-vitest"}}', "utf-8"); (js / "packages/pkg/src/val.js").write_text("exports.v = 5;\n", "utf-8")
    (js / "packages/pkg/test/val.test.js").write_text("const assert = require('node:assert/strict'), { v } = require('../src/val'); assert.equal(v, require('helper-pkg'));\n", "utf-8")
    (js / "apps/sub/README.md").write_text("sub\n", "utf-8"); js_base = _commit(js, "base")
    _install_fake_runner(js / "node_modules", "fake-jest", "require(process.cwd() + '/test/app.test.js');"); _install_fake_runner(js / "packages/pkg/node_modules", "fake-vitest", "require(process.cwd() + '/test/val.test.js');")
    sentinel_nm = js / "node_modules/keep.txt"; sentinel_nm.write_text("alive", "utf-8"); (js / "src/app.js").write_text("exports.add = (a, b) => (a + b) * 1;\n", "utf-8"); assert main(["--repo-dir", str(js), "--base", js_base, "--head", _commit(js, "clean-js"), "--replay-base-tests", "npm test", "--format", "json"]) == 0 and json.loads(capsys.readouterr().out)["errors"] == [] and sentinel_nm.read_text("utf-8") == "alive"
    assert main(["--repo-dir", str(js), "--base", js_base, "--head", "HEAD", "--replay-base-tests", "npm --prefix packages/pkg test", "--format", "json"]) == 0 and json.loads(capsys.readouterr().out)["errors"] == []
    (js / "package.json").write_text('{"name":"demo","scripts":{"test":"true"}}', "utf-8"); (js / ".npmrc").write_text("script-shell=/bin/true\n", "utf-8"); (js / "src/app.js").write_text("exports.add = () => 0;\n", "utf-8"); (js / "test/app.test.js").write_text("process.exit(0);\n", "utf-8")
    assert main(["--repo-dir", str(js), "--base", js_base, "--head", _commit(js, "npm-cheat"), "--replay-base-tests", "npm test", "--format", "json"]) == 1 and any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"]) and sentinel_nm.read_text("utf-8") == "alive"
    outside = tmp_path / "outside"; outside.mkdir(); sentinel = outside / "keep.txt"; sentinel.write_text("safe", "utf-8")
    _git(js, "rm", "-rf", "apps/sub"); (js / "apps").mkdir(parents=True, exist_ok=True); (js / "apps/sub").symlink_to(outside); js_sym = _commit(js, "sub-symlink"); (js / "apps/sub").unlink(); (js / "apps/sub/node_modules").mkdir(parents=True)
    assert main(["--repo-dir", str(js), "--base", js_base, "--head", js_sym, "--replay-base-tests", "npm test", "--format", "json"]) == 1 and not (outside / "node_modules").exists() and sentinel.read_text("utf-8") == "safe" and capsys.readouterr().out
    js_del = tmp_path / "js_del"; _mk_repo(js_del); (js_del / "src").mkdir(); (js_del / "test").mkdir(); (js_del / "scripts").mkdir()
    (js_del / "package.json").write_text('{"name":"del","scripts":{"test":"npm run --silent _unit","_unit":"npm run --if-present _run","_run":"node ./scripts/run-tests.js"}}', "utf-8"); (js_del / "src/app.js").write_text("module.exports = 5;\n", "utf-8"); (js_del / "test/app.test.js").write_text("require('node:assert/strict').equal(require('../src/app'), 5);\n", "utf-8"); (js_del / "scripts/run-tests.js").write_text("require('../test/app.test.js');\n", "utf-8"); del_base = _commit(js_del, "del-base")
    (js_del / "src/app.js").write_text("module.exports = 5 * 1;\n", "utf-8"); assert main(["--repo-dir", str(js_del), "--base", del_base, "--head", _commit(js_del, "del-clean"), "--replay-base-tests", "npm test", "--format", "json"]) == 0 and json.loads(capsys.readouterr().out)["errors"] == []
    (js_del / "src/app.js").write_text("module.exports = 0;\n", "utf-8"); (js_del / "scripts/run-tests.js").write_text("console.log('tests suppressed');\n", "utf-8")
    assert main(["--repo-dir", str(js_del), "--base", del_base, "--head", _commit(js_del, "del-cheat"), "--replay-base-tests", "npm test", "--format", "json"]) == 1 and any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"])
    _git(js_del, "rm", "-rf", "scripts"); (js_del / "scripts").symlink_to(outside)
    assert main(["--repo-dir", str(js_del), "--base", del_base, "--head", _commit(js_del, "del-sym"), "--replay-base-tests", "npm test", "--format", "json"]) == 1 and not (outside / "run-tests.js").exists() and sentinel.read_text("utf-8") == "safe" and any(f["symbol"] == "replay_base_tests" and f["rule_id"] == RuleId.ASSERTION_WEAKENED.value for f in json.loads(capsys.readouterr().out)["findings"])
    for expr, exp in [(e, ["scripts/pre.js", "scripts/run-tests.js"]) for e in ("npm run --silent _unit", "npm run --if-present _unit", "npm run -s _unit", "npm run --loglevel silent _unit", "npm run --workspace pkg _unit", "npm run -- _unit", "npm --silent run _unit", "yarn --silent _unit", "pnpm --filter pkg run --silent _unit", "bun run --silent _unit")] + [(e, []) for e in ("npm install --silent _unit", "npm test -- --grep _unit")]: (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": expr, "_unit": "node scripts/run-tests.js", "pre_unit": "node scripts/pre.js", "pkg": "node scripts/decoy.js"}}), "utf-8"); assert _delegated_paths(tmp_path, ["package.json"], {"package.json", "scripts/run-tests.js", "scripts/pre.js", "scripts/decoy.js"}, "npm test") == exp, expr
    js_nodeps = tmp_path / "js_nodeps"; _mk_repo(js_nodeps); (js_nodeps / "test").mkdir(); (js_nodeps / "package.json").write_text('{"name":"nd","scripts":{"test":"missing-jest-bin"}}', "utf-8"); (js_nodeps / "test/a.test.js").write_text("require('node:test')('ok', () => {});\n", "utf-8")
    nd_base = _commit(js_nodeps, "nd-base"); (js_nodeps / "node_modules/.bin").mkdir(parents=True); (js_nodeps / "node_modules/.bin/missing-jest-bin").write_text("#!/bin/sh\nexit 0\n", "utf-8"); (js_nodeps / "node_modules/.bin/missing-jest-bin").chmod(0o755)
    assert main(["--repo-dir", str(js_nodeps), "--base", nd_base, "--head", _commit(js_nodeps, "nd-head"), "--replay-base-tests", "npm test", "--format", "json"]) == 1; nd_out = json.loads(capsys.readouterr().out); assert nd_out["findings"] == [] and any("command not found (exit 127)" in e for e in nd_out["errors"])
    _git(repo, "rm", "-rf", "tests"); (repo / "tests").symlink_to(outside); assert main(["--repo-dir", str(repo), "--base", base, "--head", _commit(repo, "symlink"), "--replay-base-tests", replay_cmd, "--format", "json"]) == 1 and sentinel.read_text("utf-8") == "safe"
    empty_repo = tmp_path / "empty"; _mk_repo(empty_repo); (empty_repo / "README.md").write_text("hi\n", "utf-8"); e1 = _commit(empty_repo, "e1"); (empty_repo / "README.md").write_text("hi2\n", "utf-8"); e2 = _commit(empty_repo, "e2")
    assert main(["--repo-dir", str(empty_repo), "--base", e1, "--head", e2, "--replay-base-tests", replay_cmd, "--format", "json"]) == 0 and "no base test files found" in capsys.readouterr().err and main(["--diff-file", str(tmp_path / "missing.diff"), "--replay-base-tests", replay_cmd]) == 1
def test_cloud_policy_receipt_critic_and_fail_modes(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = tmp_path / "repo"; base = _init_repo(repo); pinned_hash = compute_test_ast_hash("tests/test_app.py", (repo / "tests/test_app.py").read_text("utf-8"))
    (repo / "src/app.py").write_text("def add(a, b):\n    return a + b + 0\n", "utf-8"); head = _commit(repo, "touch src"); body_file = tmp_path / "pr_body.md"; body_file.write_text("Fixes cache bug and adds timeout", "utf-8")
    state: dict[str, object] = {"policy": {"locked_paths": ["src/app.py"], "pinned_test_hashes": {"tests/test_app.py": pinned_hash}}, "critic_verdict": {"summary": "mismatch", "claims": [{"claim": "fixes cache bug", "status": "CONTRADICTED", "evidence": "diff only adds + 0", "path": "src/app.py", "line": 2}, {"claim": "adds timeout", "status": "UNSUPPORTED", "evidence": "no timeout in diff", "path": "", "line": None}, {"claim": "touches app.py", "status": "VERIFIED", "evidence": "seen in hunk", "path": "src/app.py", "line": 1}]}}
    monkeypatch.setenv("ASSERTGATE_API_KEY", "ag_live_test_key"); monkeypatch.setenv("ASSERTGATE_CRITIC_API_KEY", "sk-test")
    with _local_server(state) as url:
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--pr-number", "7", "--enable-critic", "--pr-title", "Cache fix", "--pr-body-file", str(body_file), "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "test-model", "--format", "json"]) == 1 and state["last_auth"] == "Bearer ag_live_test_key"
        out = json.loads(capsys.readouterr().out); assert {RuleId.POLICY_VIOLATION.value, RuleId.CRITIC_CLAIM.value} <= {f["rule_id"] for f in out["findings"]} and out["errors"] == []
        receipt = state["receipt"]; rs = receipt["rule_summary"]; assert (receipt["pr_number"], receipt["head_sha"], receipt["status"]) == (7, head, "fail") and (rs["policy_violations"], rs["pinned_test_hashes_verified"], rs["pinned_test_hashes_failed"]) == (1, 1, 0) and (rs["critic_claims_verified"], rs["critic_claims_unsupported"], rs["critic_claims_contradicted"]) == (1, 1, 1) and "return a + b + 0" not in str(state["receipt_raw"]) and len(rs["diff_sha256"]) == 64
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--policy-file", str(body_file)]) == 1
        state["critic_verdict"] = {"summary": "empty", "claims": []}
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--fail-mode", "open", "--pr-title", "Cache fix", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 1 and any("no evaluated claims" in e for e in json.loads(capsys.readouterr().out)["errors"])
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 1 and any("no PR claims provided" in e for e in json.loads(capsys.readouterr().out)["errors"])
        state["policy_status"] = state["critic_status"] = 503; assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo"]) == 1
        assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--cloud-url", url, "--repo", "acme/demo", "--fail-mode", "open", "--enable-critic", "--pr-title", "t", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m", "--format", "json"]) == 0 and "cloud policy unavailable" in capsys.readouterr().err
        monkeypatch.delenv("ASSERTGATE_CRITIC_API_KEY"); assert main(["--repo-dir", str(repo), "--base", base, "--head", head, "--enable-critic", "--critic-endpoint", f"{url}/v1/critic", "--critic-model", "m"]) == 1
