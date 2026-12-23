"""Integration tests for the composite GitHub Action defined in action.yml."""
from __future__ import annotations
import json, os, shutil, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from assertgate.cli import _is_ci_workflow
from assertgate.rules import scan_ci_force_green

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = REPO_ROOT / "action.yml"
VALID_COLORS = frozenset({"white", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"})

def _extract_scan_run_script() -> str:
    lines = ACTION_YML.read_text("utf-8").splitlines()
    idx = next(i for i, ln in enumerate(lines) if ln.strip() == "id: scan")
    run_idx = next(i for i in range(idx, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run_idx]) - len(lines[run_idx].lstrip())
    body: list[str] = []
    for ln in lines[run_idx + 1 :]:
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent: break
        body.append(ln[indent + 2 :] if len(ln) > indent + 2 else "")
    return "\n".join(body)

def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}).strip()

def _make_repo(tmp_path: Path, test_head: str) -> tuple[Path, str, str]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True); (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", "utf-8")
    (repo / "tests" / "test_calc.py").write_text("from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n", "utf-8")
    _git(repo, "init", "-b", "main"); _git(repo, "add", "."); _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "tests" / "test_calc.py").write_text(test_head, "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "head")
    return repo, base, _git(repo, "rev-parse", "HEAD")

def _run_action_step(tmp_path: Path, extra_env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], dict[str, str], str]:
    bin_dir = tmp_path / "bin"; bin_dir.mkdir(parents=True, exist_ok=True)
    py_link = bin_dir / "python"
    if not py_link.exists(): py_link.symlink_to(sys.executable)
    gh_out, gh_sum = tmp_path / "github_output", tmp_path / "step_summary.md"
    gh_out.unlink(missing_ok=True); gh_sum.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "EVENT_", "ASSERTGATE_"))}
    env.update({"PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}", "PYTHONPATH": str(REPO_ROOT / "src"), "GITHUB_OUTPUT": str(gh_out), "GITHUB_STEP_SUMMARY": str(gh_sum), **extra_env})
    proc = subprocess.run([shutil.which("bash") or "bash", "-eo", "pipefail", "-c", _extract_scan_run_script()], capture_output=True, text=True, env=env, timeout=30)
    outputs: dict[str, str] = {}
    if gh_out.exists():
        raw_lines, i = gh_out.read_text("utf-8").splitlines(), 0
        while i < len(raw_lines):
            if "<<" in raw_lines[i]:
                key, delim = raw_lines[i].split("<<", 1); buf, i = [], i + 1
                while i < len(raw_lines) and raw_lines[i] != delim: buf.append(raw_lines[i]); i += 1
                outputs[key] = "\n".join(buf)
            elif "=" in raw_lines[i]:
                key, val = raw_lines[i].split("=", 1); outputs[key] = val
            i += 1
    return proc, outputs, gh_sum.read_text("utf-8") if gh_sum.exists() else ""

def test_action_metadata_and_self_scan() -> None:
    src = ACTION_YML.read_text("utf-8")
    assert _is_ci_workflow("action.yml")
    assert scan_ci_force_green("action.yml", "", src) == []
    assert "using: \"composite\"" in src and "branding:" in src
    color_line = next(ln.strip() for ln in src.splitlines() if ln.strip().startswith("color:"))
    assert color_line.split(":", 1)[1].strip().strip("\"'") in VALID_COLORS
    for out_name in ("status:", "findings_count:", "summary_markdown:"): assert out_name in src
    assert "${{ inputs." not in _extract_scan_run_script()

def test_action_clean_flagged_warn_and_errors(tmp_path: Path) -> None:
    clean_repo, c_base, c_head = _make_repo(tmp_path / "clean", "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n\ndef test_add_even() -> None:\n    assert add(2, 2) == 4\n")
    proc, outs, md = _run_action_step(tmp_path / "run_clean", {"INPUT_REPO_DIR": str(clean_repo), "EVENT_BASE_SHA": c_base, "EVENT_HEAD_SHA": c_head})
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0" and "Files scanned:" in md
    assert "0 flags" in proc.stdout

    mock_src = "from unittest.mock import MagicMock\n\ndef test_only_mock() -> None:\n    m = MagicMock()\n    m.run()\n    m.run.assert_called_once()\n"
    bad_repo, b_base, b_head = _make_repo(tmp_path / "bad", mock_src)
    proc, outs, md = _run_action_step(tmp_path / "run_sarif", {"INPUT_REPO_DIR": str(bad_repo), "EVENT_BASE_SHA": b_base, "EVENT_HEAD_SHA": b_head, "INPUT_FORMAT": "sarif"})
    assert proc.returncode == 1 and outs["status"] == "fail" and int(outs["findings_count"]) >= 1
    sarif = json.loads(proc.stdout)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"] and "mock_only_theater" in md

    proc, outs, _ = _run_action_step(tmp_path / "run_warn", {"INPUT_REPO_DIR": str(bad_repo), "INPUT_BASE": b_base, "INPUT_HEAD": b_head, "INPUT_FAIL_ON": "none"})
    assert proc.returncode == 0 and outs["status"] == "warn" and int(outs["findings_count"]) >= 1

    proc, outs, md = _run_action_step(tmp_path / "run_badfmt", {"INPUT_REPO_DIR": str(clean_repo), "EVENT_BASE_SHA": c_base, "EVENT_HEAD_SHA": c_head, "INPUT_FORMAT": "xml"})
    assert proc.returncode == 1 and outs["status"] == "fail" and outs["findings_count"] == "0" and "invalid format input" in md

    proc, outs, md = _run_action_step(tmp_path / "run_conflict", {"INPUT_REPO_DIR": str(clean_repo), "EVENT_BASE_SHA": c_base, "EVENT_HEAD_SHA": c_head, "INPUT_POLICY_FILE": "p.json", "INPUT_CLOUD_URL": "https://example.invalid"})
    assert proc.returncode == 1 and outs["status"] == "fail" and outs["findings_count"] == "0" and "Scan failed before producing a report" in md

def test_action_single_critic_call_and_dash_title(tmp_path: Path) -> None:
    repo, base, head = _make_repo(tmp_path / "critic", "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n\ndef test_add_more() -> None:\n    assert add(3, 4) == 7\n")
    hits: list[str] = []
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            hits.append(self.path); body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
            assert "-fix: handle negative totals" in body
            payload = json.dumps({"choices": [{"message": {"content": json.dumps({"claims": [{"claim": "updates test_calc", "status": "VERIFIED", "path": "tests/test_calc.py", "line": 4, "evidence": "add(3, 4) == 7"}]})}}]}).encode("utf-8")
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(payload))); self.end_headers(); self.wfile.write(payload)
        def log_message(self, *_args: object) -> None: return
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler); th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
    try:
        proc, outs, _ = _run_action_step(tmp_path / "run_critic", {"INPUT_REPO_DIR": str(repo), "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head, "INPUT_ENABLE_CRITIC": "true", "INPUT_PR_TITLE": "-fix: handle negative totals", "INPUT_CRITIC_ENDPOINT": f"http://127.0.0.1:{srv.server_port}/v1/chat/completions", "INPUT_CRITIC_MODEL": "test-model", "ASSERTGATE_CRITIC_API_KEY": "sk-test"})
    finally: srv.shutdown(); srv.server_close(); th.join(timeout=5)
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0" and len(hits) == 1
