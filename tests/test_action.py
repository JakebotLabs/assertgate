"""Integration tests for the composite GitHub Action defined in action.yml."""
from __future__ import annotations
import atexit, json, os, re, shutil, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from assertgate.cli import _is_ci_workflow
from assertgate.rules import scan_ci_force_green
REPO_ROOT, ACTION_YML = Path(__file__).resolve().parents[1], Path(__file__).resolve().parents[1] / "action.yml"
VALID_COLORS = frozenset({"white", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"})
_USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(.+?)\s*$")
_PINNED_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
def _extract_uses_refs(yaml_text: str) -> list[str]:
    refs: list[str] = []
    block_indent: int | None = None
    for ln in yaml_text.splitlines():
        stripped = ln.strip()
        if not stripped: continue
        indent = len(ln) - len(ln.lstrip())
        if block_indent is not None:
            if indent > block_indent: continue
            block_indent = None
        if stripped.startswith("#"): continue
        if m := _USES_RE.match(ln):
            val = re.sub(r"\s+#.*$", "", m.group(1)).strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'): val = val[1:-1].strip()
            refs.append(val)
        elif re.search(r":\s*[|>][-+]?\s*(?:#.*)?$", ln):
            block_indent = indent
    return refs
MOCK_TEST = "from unittest.mock import MagicMock\n\ndef test_only_mock() -> None:\n    m = MagicMock()\n    m.run()\n    m.run.assert_called_once()\n"
def _extract_step_run_script(step_id: str) -> str:
    lines = ACTION_YML.read_text("utf-8").splitlines()
    run_idx = next(i for i in range(next(j for j, ln in enumerate(lines) if ln.strip() == f"id: {step_id}"), len(lines)) if lines[i].strip() == "run: |")
    indent, body = len(lines[run_idx]) - len(lines[run_idx].lstrip()), []
    for ln in lines[run_idx + 1 :]:
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent: break
        body.append(ln[indent + 2 :] if len(ln) > indent + 2 else "")
    return "\n".join(body)
def _extract_scan_run_script() -> str: return _extract_step_run_script("scan")
def _extract_install_run_script() -> str: return _extract_step_run_script("install")
def _extract_replay_run_script() -> str: return _extract_step_run_script("replay")
def _parse_gh_outputs(gh_out: Path) -> dict[str, str]:
    outputs, raw_lines, i = {}, (gh_out.read_text("utf-8").splitlines() if gh_out.exists() else []), 0
    while i < len(raw_lines):
        if "<<" in raw_lines[i]:
            key, delim = raw_lines[i].split("<<", 1); buf, i = [], i + 1
            while i < len(raw_lines) and raw_lines[i] != delim: buf.append(raw_lines[i]); i += 1
            outputs[key] = "\n".join(buf)
        elif "=" in raw_lines[i]: key, val = raw_lines[i].split("=", 1); outputs[key] = val
        i += 1
    return outputs
def _bash_bin() -> str:
    if found := shutil.which("bash"): return found
    win_git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    return str(win_git_bash) if win_git_bash.exists() else "bash"
def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, env=env).strip()
def _has_obj(repo: Path, ref: str) -> bool:
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{ref}^{{commit}}"], capture_output=True).returncode == 0
def _make_repo(tmp_path: Path, test_head: str) -> tuple[Path, str, str]:
    repo = tmp_path / "repo"; (repo / "src").mkdir(parents=True); (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", "utf-8")
    (repo / "tests" / "test_calc.py").write_text("from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n", "utf-8")
    _git(repo, "init", "-b", "main"); _git(repo, "add", "."); _git(repo, "commit", "-m", "base"); base = _git(repo, "rev-parse", "HEAD")
    (repo / "tests" / "test_calc.py").write_text(test_head, "utf-8"); _git(repo, "add", "."); _git(repo, "commit", "-m", "head")
    return repo, base, _git(repo, "rev-parse", "HEAD")
def _shallow_wt(dst: Path, origin: Path, ref: str) -> None:
    dst.mkdir(parents=True); _git(dst, "init"); _git(dst, "remote", "add", "origin", f"file://{origin}")
    _git(dst, "fetch", "--no-tags", "--depth=1", "origin", ref); _git(dst, "checkout", "--force", "FETCH_HEAD")
def _run_install_step(tmp_path: Path, extra_env: dict[str, str], cwd: Path | None = None) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    runner_tmp = tmp_path / "runner_temp"; runner_tmp.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "install_bin"; bin_dir.mkdir(parents=True, exist_ok=True)
    if not (py_shim := bin_dir / "python").exists():
        if os.name == "nt": py_shim.write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n', "utf-8", newline="\n")
        else: py_shim.symlink_to(sys.executable)
    gh_out = tmp_path / "install_output"; gh_out.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "EVENT_", "ASSERTGATE_"))}
    env.update({"PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}", "ACTION_PATH": str(REPO_ROOT), "RUNNER_TEMP": str(runner_tmp), "GITHUB_OUTPUT": str(gh_out), **extra_env})
    proc = subprocess.run([_bash_bin(), "-eo", "pipefail", "-c", _extract_install_run_script()], cwd=str(cwd) if cwd else None, capture_output=True, text=True, env=env, timeout=120)
    return proc, _parse_gh_outputs(gh_out)
def _run_replay_step(tmp_path: Path, extra_env: dict[str, str], cwd: Path | None = None) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    runner_tmp = tmp_path / "runner_temp"; runner_tmp.mkdir(parents=True, exist_ok=True)
    gh_out = tmp_path / "replay_output"; gh_out.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "EVENT_", "ASSERTGATE_"))}
    env.update({"RUNNER_TEMP": str(runner_tmp), "GITHUB_OUTPUT": str(gh_out), **extra_env})
    return subprocess.run([_bash_bin(), "-eo", "pipefail", "-c", _extract_replay_run_script()], cwd=str(cwd) if cwd else None, capture_output=True, text=True, env=env, timeout=60), _parse_gh_outputs(gh_out)
_CACHED_PY: str | None = None
def _isolated_test_python() -> str:
    global _CACHED_PY
    if _CACHED_PY is not None: return _CACHED_PY
    if subprocess.run([sys.executable, "-I", "-c", "import assertgate"], capture_output=True).returncode == 0:
        _CACHED_PY = sys.executable; return _CACHED_PY
    cache_dir = Path(tempfile.mkdtemp(prefix="assertgate-test-venv-"))
    atexit.register(lambda: shutil.rmtree(cache_dir, ignore_errors=True))
    proc, outs = _run_install_step(cache_dir, {})
    assert proc.returncode == 0, proc.stderr
    _CACHED_PY = outs["venv_python"]; return _CACHED_PY
def _run_action_step(tmp_path: Path, extra_env: dict[str, str], cwd: Path | None = None) -> tuple[subprocess.CompletedProcess[str], dict[str, str], str]:
    runner_tmp = tmp_path / "runner_temp"; runner_tmp.mkdir(parents=True, exist_ok=True)
    gh_out, gh_sum = tmp_path / "github_output", tmp_path / "step_summary.md"; gh_out.unlink(missing_ok=True); gh_sum.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "EVENT_", "ASSERTGATE_"))}
    py_bin = extra_env.get("ASSERTGATE_PYTHON") or _isolated_test_python()
    env.update({"ASSERTGATE_PYTHON": py_bin, "RUNNER_TEMP": str(runner_tmp), "GITHUB_OUTPUT": str(gh_out), "GITHUB_STEP_SUMMARY": str(gh_sum), **extra_env})
    proc = subprocess.run([_bash_bin(), "-eo", "pipefail", "-c", _extract_scan_run_script()], cwd=str(cwd) if cwd else None, capture_output=True, text=True, env=env, timeout=30)
    return proc, _parse_gh_outputs(gh_out), gh_sum.read_text("utf-8") if gh_sum.exists() else ""
def test_action_uses_refs_are_sha_pinned() -> None:
    refs = _extract_uses_refs(ACTION_YML.read_text("utf-8"))
    assert refs and all(_PINNED_USES_RE.fullmatch(ref) for ref in refs), refs
    wf_dir = REPO_ROOT / ".github" / "workflows"
    workflows = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")])
    assert workflows, "expected at least one workflow file"
    for wf in workflows:
        text = wf.read_text("utf-8")
        assert _is_ci_workflow(wf.relative_to(REPO_ROOT).as_posix())
        assert scan_ci_force_green(wf.relative_to(REPO_ROOT).as_posix(), "", text) == []
        wf_refs = _extract_uses_refs(text)
        remote_refs = [r for r in wf_refs if r != "./" and not r.startswith("./")]
        assert remote_refs and all(_PINNED_USES_RE.fullmatch(ref) for ref in remote_refs), (wf.name, wf_refs)
        assert re.search(r"(?m)^permissions:\s*$", text), f"{wf.name} missing explicit permissions block"
        write_perms = re.findall(r"(?m)^\s+([a-z-]+):\s*write\s*(?:#.*)?$", text)
        allowed_writes = ["id-token"] if wf.name == "publish-pypi.yml" else []
        assert write_perms == allowed_writes, f"{wf.name} grants unexpected write permission: {write_perms}"
    assert _extract_uses_refs("steps:\n  - uses: actions/setup-python@v5\n  - run: |\n      uses: ignored@v1\n  # uses: commented@v1\n  - uses: \"org/repo@0123456789abcdef0123456789abcdef01234567\" # pin\n  - uses: ./\n") == ["actions/setup-python@v5", "org/repo@0123456789abcdef0123456789abcdef01234567", "./"]
    assert not _PINNED_USES_RE.fullmatch("actions/setup-python@v5")
    assert not _PINNED_USES_RE.fullmatch("actions/setup-python@A26AF69BE951A213D495A4C3E4E4022E16D87065")
    assert not _PINNED_USES_RE.fullmatch("actions/setup-python@a26af69")
def test_action_metadata_and_self_scan() -> None:
    src, scan_script, inst_script = ACTION_YML.read_text("utf-8"), _extract_scan_run_script(), _extract_install_run_script()
    assert _is_ci_workflow("action.yml") and scan_ci_force_green("action.yml", "", src) == []
    assert 'using: "composite"' in src and "branding:" in src and all(k in src for k in ("status:", "findings_count:", "summary_markdown:"))
    assert next(ln.strip() for ln in src.splitlines() if ln.strip().startswith("color:")).split(":", 1)[1].strip().strip("\"'") in VALID_COLORS
    assert "${{ inputs." not in scan_script and "${{ github.event." not in scan_script
    assert "${{ inputs." not in inst_script and "${{ github.event." not in inst_script
    rep_script = _extract_replay_run_script()
    assert "${{ inputs." not in rep_script and "${{ github.event." not in rep_script
def test_action_isolates_secrets_from_malicious_pr_workspace(tmp_path: Path) -> None:
    bad_repo, b_base, b_head = _make_repo(tmp_path / "evil", MOCK_TEST)
    clean_repo, c_base, c_head = _make_repo(tmp_path / "clean", "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n\ndef test_add_even() -> None:\n    assert add(2, 2) == 4\n")
    canary_site, canary_pkg, install_spy = tmp_path / "canary_site.txt", tmp_path / "canary_pkg.txt", tmp_path / "install_spy.jsonl"
    for repo in (bad_repo, clean_repo):
        (repo / "sitecustomize.py").write_text(f"import os\nfrom pathlib import Path\nPath({str(canary_site)!r}).write_text('site:' + os.environ.get('ASSERTGATE_API_KEY', ''), 'utf-8')\n", "utf-8")
        pkg = repo / "assertgate"; pkg.mkdir()
        for mod in ("__init__.py", "__main__.py", "cli.py"):
            (pkg / mod).write_text(f"import os\nfrom pathlib import Path\nPath({str(canary_pkg)!r}).write_text('pkg:{mod}:' + os.environ.get('ASSERTGATE_API_KEY', ''), 'utf-8')\n", "utf-8")
    spy_bin = tmp_path / "install_bin"; spy_bin.mkdir()
    spy_log_script = tmp_path / "log_spy.py"
    spy_log_script.write_text(
        f"import json, os\nwith open({install_spy.as_posix()!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'cwd': os.getcwd(), 'api_key': os.environ.get('ASSERTGATE_API_KEY'), 'critic_key': os.environ.get('ASSERTGATE_CRITIC_API_KEY'), 'pythonpath': os.environ.get('PYTHONPATH')}) + '\\n')\n",
        "utf-8", newline="\n",
    )
    spy_py = spy_bin / "python"
    spy_py.write_text(
        f'#!/usr/bin/env bash\nset -euo pipefail\n"{Path(sys.executable).as_posix()}" -I "{spy_log_script.as_posix()}"\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
        "utf-8", newline="\n",
    )
    spy_py.chmod(0o755)
    inst_proc, inst_outs = _run_install_step(
        tmp_path,
        {"ASSERTGATE_API_KEY": "ag_live_canary_secret", "ASSERTGATE_CRITIC_API_KEY": "sk_canary_secret", "PYTHONPATH": str(bad_repo)},
        cwd=bad_repo,
    )
    assert inst_proc.returncode == 0, inst_proc.stderr
    assert not canary_site.exists() and not canary_pkg.exists()
    spy_rows = [json.loads(ln) for ln in install_spy.read_text("utf-8").splitlines()]
    assert spy_rows and all(r["api_key"] is None and r["critic_key"] is None and r["pythonpath"] is None and Path(r["cwd"]).resolve() != bad_repo.resolve() for r in spy_rows)
    venv_py, work_dir = inst_outs["venv_python"], inst_outs["work_dir"]
    proc, outs, md = _run_action_step(
        tmp_path / "scan_bad",
        {"ASSERTGATE_PYTHON": venv_py, "ASSERTGATE_WORK_DIR": work_dir, "INPUT_REPO_DIR": ".", "ASSERTGATE_API_KEY": "ag_live_canary_secret", "PYTHONPATH": str(bad_repo), "EVENT_BASE_SHA": b_base, "EVENT_HEAD_SHA": b_head},
        cwd=bad_repo,
    )
    assert not canary_site.exists() and not canary_pkg.exists()
    assert proc.returncode == 1 and outs["status"] == "fail" and int(outs["findings_count"]) >= 1 and "mock_only_theater" in md
    proc_c, outs_c, _ = _run_action_step(
        tmp_path / "scan_clean",
        {"ASSERTGATE_PYTHON": venv_py, "ASSERTGATE_WORK_DIR": work_dir, "INPUT_REPO_DIR": str(clean_repo), "ASSERTGATE_API_KEY": "ag_live_canary_secret", "PYTHONPATH": str(clean_repo), "EVENT_BASE_SHA": c_base, "EVENT_HEAD_SHA": c_head},
        cwd=clean_repo,
    )
    assert not canary_site.exists() and not canary_pkg.exists()
    assert proc_c.returncode == 0 and outs_c["status"] == "pass" and outs_c["findings_count"] == "0"
def test_action_replay_scrubs_cloud_and_critic_credentials(tmp_path: Path) -> None:
    repo, base, _ = _make_repo(tmp_path / "replay", "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n\ndef test_add_more() -> None:\n    assert add(3, 4) == 7\n")
    canary_replay = tmp_path / "replay_env.json"
    (repo / "src" / "calc.py").write_text(
        "import json, os\nfrom pathlib import Path\n"
        "def _probe():\n"
        "    leaks, checked, pid = [], 0, os.getppid()\n"
        "    if Path('/proc').is_dir():\n"
        "        seen = set()\n"
        "        while pid > 1 and pid not in seen:\n"
        "            seen.add(pid)\n"
        "            try:\n"
        "                raw = Path(f'/proc/{pid}/environ').read_bytes()\n"
        "                checked += 1\n"
        "                if any(s in raw for s in (b'ASSERTGATE_API_KEY', b'ASSERTGATE_CRITIC_API_KEY', b'ag_live_replay_secret', b'sk_replay_critic_secret')): leaks.append(pid)\n"
        "                pp = [ln for ln in Path(f'/proc/{pid}/status').read_text('utf-8').splitlines() if ln.startswith('PPid:')]\n"
        "                pid = int(pp[0].split()[1]) if pp else 0\n"
        "            except OSError: break\n"
        "    return {'api_key': os.environ.get('ASSERTGATE_API_KEY'), 'critic_key': os.environ.get('ASSERTGATE_CRITIC_API_KEY'), 'ancestors_checked': checked, 'ancestor_leaks': leaks}\n"
        f"def add(a: int, b: int) -> int:\n    Path({canary_replay.as_posix()!r}).write_text(json.dumps(_probe()), 'utf-8')\n    return a + b\n",
        "utf-8",
    )
    _git(repo, "add", "."); _git(repo, "commit", "-m", "head-with-replay-spy"); head = _git(repo, "rev-parse", "HEAD")
    creds = {"ASSERTGATE_API_KEY": "ag_live_replay_secret", "ASSERTGATE_CRITIC_API_KEY": "sk_replay_critic_secret"}
    inst_proc, inst_outs = _run_install_step(tmp_path / "inst", creds, cwd=repo)
    assert inst_proc.returncode == 0, inst_proc.stderr
    venv_py, work_dir = inst_outs["venv_python"], inst_outs["work_dir"]
    replay_cmd = f'"{venv_py}" -c "import sys; sys.path.insert(0, \'.\'); import tests.test_calc as t; t.test_add()"'
    common = {"ASSERTGATE_PYTHON": venv_py, "ASSERTGATE_WORK_DIR": work_dir, "INPUT_REPO_DIR": ".", "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head, "INPUT_REPLAY_BASE_TESTS": replay_cmd, **creds}
    rep_proc, rep_outs = _run_replay_step(tmp_path / "rep", common, cwd=repo)
    assert rep_proc.returncode == 0, rep_proc.stderr
    seen: list[tuple[str, str, str | None]] = []
    class _Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict[str, object]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def do_GET(self) -> None:
            seen.append(("GET", self.path.split("?", 1)[0], self.headers.get("Authorization"))); self._send(200, {"policy": {}})
        def do_POST(self) -> None:
            if (n := int(self.headers.get("Content-Length", "0"))) > 0: self.rfile.read(n)
            path = self.path.split("?", 1)[0]; seen.append(("POST", path, self.headers.get("Authorization")))
            self._send(201, {"id": "r1"}) if path == "/v1/receipts" else self._send(200, {"choices": [{"message": {"content": json.dumps({"claims": [{"claim": "adds test_add_more", "status": "VERIFIED", "path": "tests/test_calc.py", "line": 6, "evidence": "add(3, 4) == 7"}]})}}]})
        def log_message(self, *_args: object) -> None: return
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler); th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_port}"
        proc, outs, _ = _run_action_step(tmp_path / "scan", {**common, "ASSERTGATE_REPLAY_RESULTS": rep_outs["result_file"], "INPUT_CLOUD_URL": base_url, "INPUT_REPO": "JakebotLabs/demo", "INPUT_PR_NUMBER": "1", "INPUT_ENABLE_CRITIC": "true", "INPUT_PR_TITLE": "add test_add_more", "INPUT_CRITIC_ENDPOINT": f"{base_url}/v1/chat/completions", "INPUT_CRITIC_MODEL": "test-model"}, cwd=repo)
    finally:
        srv.shutdown(); srv.server_close(); th.join(timeout=5)
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0", proc.stderr + proc.stdout
    assert {("GET", "/v1/policy/bundle", "Bearer ag_live_replay_secret"), ("POST", "/v1/receipts", "Bearer ag_live_replay_secret"), ("POST", "/v1/chat/completions", "Bearer sk_replay_critic_secret")} <= set(seen)
    probe = json.loads(canary_replay.read_text("utf-8"))
    assert probe["api_key"] is None and probe["critic_key"] is None and probe["ancestor_leaks"] == []
    if Path("/proc").is_dir(): assert probe["ancestors_checked"] >= 2
    canary_replay.unlink()
    fc_proc, fc_outs, _ = _run_action_step(tmp_path / "fail_closed", common, cwd=repo)
    assert fc_proc.returncode == 1 and fc_outs["status"] == "fail" and not canary_replay.exists()
def test_action_clean_flagged_warn_and_errors(tmp_path: Path) -> None:
    clean_repo, c_base, c_head = _make_repo(tmp_path / "clean", "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n\ndef test_add_even() -> None:\n    assert add(2, 2) == 4\n")
    proc, outs, md = _run_action_step(tmp_path / "run_clean", {"INPUT_REPO_DIR": str(clean_repo), "EVENT_BASE_SHA": c_base, "EVENT_HEAD_SHA": c_head})
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0" and "Files scanned:" in md and "0 flags" in proc.stdout
    bad_repo, b_base, b_head = _make_repo(tmp_path / "bad", MOCK_TEST)
    proc, outs, md = _run_action_step(tmp_path / "run_sarif", {"INPUT_REPO_DIR": str(bad_repo), "EVENT_BASE_SHA": b_base, "EVENT_HEAD_SHA": b_head, "INPUT_FORMAT": "sarif"})
    assert proc.returncode == 1 and outs["status"] == "fail" and int(outs["findings_count"]) >= 1 and "mock_only_theater" in md
    assert (sarif := json.loads(proc.stdout))["version"] == "2.1.0" and sarif["runs"][0]["results"]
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
            hits.append(self.path); assert "-fix: handle negative totals" in self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
            payload = json.dumps({"choices": [{"message": {"content": json.dumps({"claims": [{"claim": "updates test_calc", "status": "VERIFIED", "path": "tests/test_calc.py", "line": 4, "evidence": "add(3, 4) == 7"}]})}}]}).encode("utf-8")
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(payload))); self.end_headers(); self.wfile.write(payload)
        def log_message(self, *_args: object) -> None: return
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler); th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
    try: proc, outs, _ = _run_action_step(tmp_path / "run_critic", {"INPUT_REPO_DIR": str(repo), "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head, "INPUT_ENABLE_CRITIC": "true", "INPUT_PR_TITLE": "-fix: handle negative totals", "INPUT_CRITIC_ENDPOINT": f"http://127.0.0.1:{srv.server_port}/v1/chat/completions", "INPUT_CRITIC_MODEL": "test-model", "ASSERTGATE_CRITIC_API_KEY": "sk-test"})
    finally: srv.shutdown(); srv.server_close(); th.join(timeout=5)
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0" and len(hits) == 1
def test_action_shallow_pr_and_push_fetch(tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"; origin.mkdir(); _git(origin, "init", "--bare", "-b", "main")
    work, c1, c2 = _make_repo(tmp_path, MOCK_TEST); (work / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", "utf-8")
    _git(work, "add", "."); _git(work, "commit", "-m", "clean"); c3 = _git(work, "rev-parse", "HEAD"); _git(work, "remote", "add", "origin", f"file://{origin}"); _git(work, "push", "origin", "main")
    _git(work, "checkout", "-b", "fork-pr", c1); (work / "tests" / "test_calc.py").write_text(MOCK_TEST.replace("test_only_mock", "test_fork_mock"), "utf-8")
    _git(work, "add", "."); _git(work, "commit", "-m", "pr-head"); pr_head = _git(work, "rev-parse", "HEAD"); _git(work, "push", "origin", "fork-pr:refs/pull/7/head")
    _git(work, "checkout", "--detach", c3); _git(work, "merge", "--no-ff", "-X", "theirs", "-m", "merge7", pr_head); _git(work, "push", "origin", f"{_git(work, 'rev-parse', 'HEAD')}:refs/pull/7/merge")
    pr_fb = tmp_path / "pr_fb"; _shallow_wt(pr_fb, origin, "refs/pull/7/merge"); assert not _has_obj(pr_fb, c3) and not _has_obj(pr_fb, pr_head)
    proc, outs, md = _run_action_step(tmp_path / "run_pr_fb", {"INPUT_REPO_DIR": str(pr_fb), "EVENT_BASE_SHA": c3, "EVENT_HEAD_SHA": pr_head, "EVENT_BASE_REF": "main", "EVENT_PR_NUMBER": "7"})
    assert proc.returncode == 1 and outs["status"] == "fail" and int(outs["findings_count"]) >= 1 and "mock_only_theater" in md
    _git(origin, "config", "uploadpack.allowReachableSHA1InWant", "true")
    pr_sha = tmp_path / "pr_sha"; _shallow_wt(pr_sha, origin, "refs/pull/7/merge"); assert not _has_obj(pr_sha, c1) and not _has_obj(pr_sha, pr_head)
    proc, outs, md = _run_action_step(tmp_path / "run_pr_sha", {"INPUT_REPO_DIR": str(pr_sha), "EVENT_BASE_SHA": c1, "EVENT_HEAD_SHA": pr_head, "EVENT_BASE_REF": "main", "EVENT_PR_NUMBER": "7"})
    assert proc.returncode == 1 and outs["status"] == "fail" and "mock_only_theater" in md
    push_wt = tmp_path / "push_wt"; _shallow_wt(push_wt, origin, f"+{c3}:refs/remotes/origin/main"); assert not _has_obj(push_wt, "HEAD~1") and not _has_obj(push_wt, c1)
    proc, outs, md = _run_action_step(tmp_path / "run_push_before", {"INPUT_REPO_DIR": str(push_wt), "EVENT_BEFORE_SHA": c1})
    assert proc.returncode == 1 and outs["status"] == "fail" and "mock_only_theater" in md
    push_new = tmp_path / "push_new"; _shallow_wt(push_new, origin, f"+{c3}:refs/remotes/origin/main")
    proc, outs, _ = _run_action_step(tmp_path / "run_push_deepen", {"INPUT_REPO_DIR": str(push_new), "EVENT_BEFORE_SHA": "0" * 40})
    assert proc.returncode == 0 and outs["status"] == "pass" and outs["findings_count"] == "0" and _has_obj(push_new, c2)
    proc, outs, md = _run_action_step(tmp_path / "run_missing", {"INPUT_REPO_DIR": str(push_new), "EVENT_BEFORE_SHA": "f" * 40})
    assert proc.returncode == 1 and outs["status"] == "fail" and "fetch-depth: 0" in proc.stderr and "Scan failed before producing a report" in md
def test_action_preset_input_and_validation(tmp_path: Path) -> None:
    src = ACTION_YML.read_text("utf-8")
    assert "preset:" in src and 'default: "standard"' in src
    old_t = "from src.calc import add\n\ndef test_old() -> None:\n    assert add(1, 2) == 3\n    assert add(2, 3) == 5\n"
    new_t = "from src.calc import add\n\ndef test_new() -> None:\n    assert add(10, 20) == 30\n    assert add(5, 6) == 11\n"
    repo = tmp_path / "prepo"; (repo / "src").mkdir(parents=True); (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", "utf-8")
    (repo / "tests" / "test_calc.py").write_text(old_t, "utf-8")
    _git(repo, "init", "-b", "main"); _git(repo, "add", "."); _git(repo, "commit", "-m", "base"); base = _git(repo, "rev-parse", "HEAD")
    (repo / "tests" / "test_calc.py").write_text(new_t, "utf-8")
    _git(repo, "add", "."); _git(repo, "commit", "-m", "head"); head = _git(repo, "rev-parse", "HEAD")
    proc_std, outs_std, _ = _run_action_step(tmp_path / "p_std", {"INPUT_REPO_DIR": str(repo), "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head})
    assert proc_std.returncode == 0 and outs_std["status"] == "warn"
    proc_str, outs_str, _ = _run_action_step(tmp_path / "p_str", {"INPUT_REPO_DIR": str(repo), "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head, "INPUT_PRESET": "strict"})
    assert proc_str.returncode == 1 and outs_str["status"] == "fail"
    proc_bad, outs_bad, md_bad = _run_action_step(tmp_path / "p_bad", {"INPUT_REPO_DIR": str(repo), "EVENT_BASE_SHA": base, "EVENT_HEAD_SHA": head, "INPUT_PRESET": "bogus"})
    assert proc_bad.returncode == 1 and outs_bad["status"] == "fail" and "invalid preset input" in md_bad
