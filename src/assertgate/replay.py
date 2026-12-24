"""Runner-local replay of unmodified base-branch tests against PR head src/."""
from __future__ import annotations
import json, math, os, posixpath, re, shlex, shutil, subprocess, tempfile
from collections.abc import Callable
from pathlib import Path
from assertgate.models import Finding, RuleId, Severity
DEFAULT_REPLAY_TIMEOUT, _BAD_REF_RE, _TEST_SCOPE_DIRS = 120.0, re.compile(r"[\s:\x00-\x1f\x7f]"), frozenset({"tests", "test", "__tests__", "__fixtures__", "fixtures", "__mocks__"})
_SCRUBBED_ENV_KEYS = frozenset({"ASSERTGATE_API_KEY", "ASSERTGATE_CRITIC_API_KEY"})
def _replay_env(*, is_git: bool = False) -> dict[str, str]:
    env = {
        k: v for k, v in os.environ.items()
        if k not in _SCRUBBED_ENV_KEYS and not (k.startswith("ASSERTGATE_") and (k.endswith("_KEY") or k.endswith("_TOKEN")))
    }
    if is_git: env["GIT_TERMINAL_PROMPT"] = "0"
    return env
_DEP_DIRS, _SKIP_WALK_DIRS, _PROD_DIRS, _FIXTURE_DIRS = frozenset({"node_modules", ".venv", "venv"}), frozenset({".git", "__pycache__", ".pytest_cache", ".tox"}), frozenset({"src", "lib", "app", "pkg"}), frozenset({"__fixtures__", "fixtures", "__mocks__"})
_SCRIPT_EXTS, _JS_EXTS = frozenset({".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".py", ".sh", ".bash"}), (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
_RUNNER_CONFIG_RE = re.compile(r"^(?:package\.json|\.npmrc|\.yarnrc(?:\.ya?ml)?|pnpm-workspace\.yaml|pyproject\.toml|\.?pytest\.ini|setup\.cfg|tox\.ini|noxfile\.py|makefile|gnumakefile|justfile|deno\.jsonc?|bunfig\.toml|tsconfig(?:\.[^/]+)?\.json|babel\.config\.[^/]+|\.babelrc(?:\.[^/]+)?|(?:jest|vitest|vite|ava|playwright|cypress|karma|rollup|esbuild|tsup|webpack)\.config\.[^/]+|vitest\.workspace\.[^/]+|(?:jest|vitest)\.setup\.[^/]+|karma\.conf\.[^/]+|\.mocharc(?:\.[^/]+)?|\.taprc(?:\.[^/]+)?|setuptests?\.[cm]?[jt]sx?)$", re.I)
_CONFIG_SCAN_RE, _TOK_RE, _CD_RE = re.compile(r"^(?:package\.json|makefile|gnumakefile|justfile|tox\.ini|noxfile\.py|deno\.jsonc?|pyproject\.toml)$", re.I), re.compile(r"[^\s'\"`;|&()=<>]+"), re.compile(r"^\s*cd\s+(?:'([^']+)'|\"([^\"]+)\"|([^\s;&|]+))\s*$")
_PM_RE, _RUN_SUBS, _PM_SKIP_SUBS, _PM_VAL_OPTS = re.compile(r"^(?:npm|yarn|pnpm|bun)(?:\.cmd)?$", re.I), frozenset({"run", "run-script", "rum", "urn"}), frozenset({"test", "t", "tst", "exec", "dlx", "x", "install", "i", "ci", "add", "remove", "rm", "uninstall", "un", "audit", "pack", "publish", "version", "config", "ls", "list", "info", "view", "cache", "login", "whoami", "help", "init", "fund", "dedupe", "prune", "rebuild", "update", "outdated", "link"}), frozenset({"-w", "--workspace", "-C", "--prefix", "--cwd", "--dir", "-F", "--filter", "--filter-prod", "--loglevel", "--reporter", "--script-shell", "--userconfig", "--globalconfig", "--cache", "--cache-folder", "--modules-folder", "--registry", "--scope", "-L", "--location", "--shell", "--env-file", "--node-options", "--fetch-timeout", "--fetch-retries", "--network-timeout", "--mutex", "--workspace-concurrency", "--elide-lines", "--maxsockets", "--config", "-c", "--call", "-m", "--message"})
def _check_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or _BAD_REF_RE.search(ref): raise ValueError(f"invalid git ref: {ref!r}")
    return ref
def _check_rel_path(path: str) -> str:
    if not (norm := path.replace("\\", "/")) or norm.startswith("/") or "\x00" in norm or ".." in norm.split("/"): raise ValueError(f"unsafe repo path: {path!r}")
    return norm
def _in_test_scope(path: str, is_test_file_fn: Callable[[str], bool]) -> bool:
    return bool(set((parts := path.lower().split("/"))[:-1]) & _TEST_SCOPE_DIRS) or parts[-1] == "conftest.py" or is_test_file_fn(path)
def _in_replay_scope(path: str, is_test_file_fn: Callable[[str], bool]) -> bool:
    return _in_test_scope(path, is_test_file_fn) or bool(_RUNNER_CONFIG_RE.fullmatch(path.lower().rsplit("/", 1)[-1]))
def _list_tree(repo_dir: Path, ref: str) -> list[str]:
    if (proc := subprocess.run(["git", "-C", str(repo_dir), "ls-tree", "-r", "-z", "--name-only", _check_ref(ref)], capture_output=True, check=False, timeout=30, env=_replay_env(is_git=True))).returncode != 0: raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or f"git ls-tree exit {proc.returncode}")
    return [_check_rel_path(raw.decode("utf-8", "surrogateescape")) for raw in proc.stdout.split(b"\x00") if raw]
def _walk_parent(wt_root: Path, rel_path: str, *, drop_non_dir: bool) -> Path | None:
    cur, parts = wt_root, rel_path.split("/")
    for part in parts[:-1]:
        if (cur := cur / part).is_symlink() or (drop_non_dir and cur.exists() and not cur.is_dir()): cur.unlink(); return None
        if not cur.exists() or not cur.is_dir(): return None
    return cur / parts[-1]
def _remove_rel(wt_root: Path, rel_path: str) -> None:
    if (t := _walk_parent(wt_root, rel_path, drop_non_dir=False)) is not None: t.unlink() if (t.is_symlink() or t.is_file()) else (shutil.rmtree(t) if t.is_dir() else None)
def _prepare_target(wt_root: Path, rel_path: str) -> None:
    if (t := _walk_parent(wt_root, rel_path, drop_non_dir=True)) is not None and t.is_dir() and not t.is_symlink(): shutil.rmtree(t)
def _checkout_paths(wt_dir: Path, ref: str, paths: list[str]) -> None:
    if paths and (proc := subprocess.run(["git", "-C", str(wt_dir), "checkout", ref, "--pathspec-from-file=-", "--pathspec-file-nul"], input="\0".join(paths).encode("utf-8"), capture_output=True, check=False, timeout=60, env=_replay_env(is_git=True))).returncode != 0: raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or f"checkout base tests exit {proc.returncode}")
def _extract_cmd_paths(text: str, cfg_dir: str, base_set: set[str], found: set[str]) -> None:
    for line in text.splitlines():
        cur = cfg_dir
        for seg in re.split(r"&&|\|\||;", line):
            if m := _CD_RE.fullmatch(seg):
                if not (raw := (m[1] or m[2] or m[3]).replace("\\", "/")).startswith(("/", "$")): cur = "" if (nxt := posixpath.normpath(f"{cur}/{raw}" if cur else raw)) == "." else (cur if nxt == ".." or nxt.startswith("../") else nxt)
                continue
            for tok in (t.lstrip("@") for t in _TOK_RE.findall(seg)):
                if not tok or tok.startswith(("/", "-", "$")) or ":" in tok or tok in (".", "..") or (rel := posixpath.normpath(tok.replace("\\", "/"))) == "." or (set(rel.split("/")[:-1]) & _PROD_DIRS): continue
                if (full := posixpath.normpath(f"{cur}/{rel}" if cur else rel)) not in (".", "..") and not full.startswith("../") and (hit := next((c for c in (full, *(f"{full}{e}" for e in _JS_EXTS)) if c in base_set and not (set(c.split("/")) & _DEP_DIRS) and ("/" in rel or posixpath.splitext(c)[1].lower() in _SCRIPT_EXTS)), None)): found.add(hit)
def _extract_scripts(text: str, known: set[str]) -> set[str]:
    out: set[str] = set()
    for seg in re.split(r"&&|\|\||[;\n|]", text):
        try: toks = shlex.split(seg, posix=True)
        except ValueError: toks = [t.strip("'\"") for t in re.findall(r"'[^']*'|\"[^\"]*\"|[^\s]+", seg)]
        for i, tok in enumerate(toks):
            if not _PM_RE.fullmatch(pm := posixpath.basename(tok.lstrip("($`@").replace("\\", "/")).lower()): continue
            j, saw_run, after_dd = i + 1, False, False
            while j < len(toks):
                t = toks[j].rstrip(")`")
                if not after_dd and t == "--": after_dd, j = True, j + 1
                elif not after_dd and t.startswith("-"): j += 2 if ("=" not in t and t in _PM_VAL_OPTS) else 1
                elif not saw_run and not after_dd and t in _RUN_SUBS: saw_run, j = True, j + 1
                elif not saw_run and not after_dd and (t.lower() in _PM_SKIP_SUBS or (pm.startswith("npm") and t not in ("start", "stop", "restart"))): break
                elif t in known: out.update((t, f"pre{t}", f"post{t}")); break
                else: j += 1
            break
    return out
def _delegated_paths(wt_dir: Path, base_restore: list[str], base_set: set[str], cmd: str) -> list[str]:
    found, restore_set, pkgs, extras, wanted = set(), set(base_restore), [], [cmd], {"pretest", "test", "posttest", *re.findall(r"[\w:.-]+", cmd)}
    _extract_cmd_paths(cmd, "", base_set, found)
    for rel in base_restore:
        parts = rel.split("/"); name, cfg_dir, path = parts[-1].lower(), posixpath.dirname(rel), wt_dir / rel
        if (set(parts) & (_DEP_DIRS | _FIXTURE_DIRS)) or not _CONFIG_SCAN_RE.fullmatch(name) or path.is_symlink() or not path.is_file(): continue
        raw = path.read_text("utf-8", errors="ignore")
        if name != "package.json": _extract_cmd_paths(raw, cfg_dir, base_set, found); extras.append(raw.replace("\\\n", " ")); continue
        try: data = json.loads(raw)
        except ValueError: continue
        if isinstance(data, dict) and isinstance(sc := data.get("scripts"), dict): pkgs.append((cfg_dir, sc))
    known, seen = {k for _, sc in pkgs for k in sc}, set()
    for txt in extras: wanted.update(_extract_scripts(txt, known))
    while new := [(cd, k, v) for cd, sc in pkgs for k in list(wanted) if (cd, k) not in seen and isinstance(v := sc.get(k), str)]:
        for cd, k, v in new: seen.add((cd, k)); _extract_cmd_paths(v, cd, base_set, found); wanted.update(_extract_scripts(v, known))
    return sorted(found - restore_set)
def _dep_roots(paths: list[str]) -> set[str]: return {"/".join(parts[:i + 1]) for p in paths for parts in (p.split("/"),) if (i := next((j for j, s in enumerate(parts) if s in _DEP_DIRS), -1)) >= 0}
def _link_dep_dirs(repo_dir: Path, wt_dir: Path, skip_rels: set[str]) -> list[Path]:
    root, linked = repo_dir.resolve(), []
    for cur_root, dirnames, _ in os.walk(root, topdown=True, followlinks=False):
        rel_base, keep = Path(cur_root).relative_to(root), []
        for name in dirnames:
            if name in _SKIP_WALK_DIRS: continue
            if name not in _DEP_DIRS: keep.append(name); continue
            if "/".join(parts := (*rel_base.parts, name)) in skip_rels or not (src := Path(cur_root) / name).is_dir(): continue
            dst = wt_dir
            for part in parts[:-1]:
                if (dst := dst / part).is_symlink() or not dst.is_dir(): break
            else:
                if not (t := dst / parts[-1]).exists() and not t.is_symlink(): t.symlink_to(src.resolve(), target_is_directory=True); linked.append(t)
        dirnames[:] = keep
    return linked
def replay_base_tests(repo_dir: Path, base_ref: str, head_ref: str, cmd: str, *, is_test_file_fn: Callable[[str], bool], timeout: float = DEFAULT_REPLAY_TIMEOUT) -> tuple[list[Finding], list[str], str | None]:
    """Run base_ref tests and runner configs untouched inside a detached head_ref worktree."""
    try:
        clean_base, clean_head = _check_ref(base_ref), _check_ref(head_ref)
        if not isinstance(cmd, str) or not cmd.strip() or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0: raise ValueError("invalid replay command or timeout")
        base_tree = _list_tree(repo_dir, clean_base); head_tree = _list_tree(repo_dir, clean_head) if any(_in_test_scope(p, is_test_file_fn) for p in base_tree) else None
        if head_tree is None: return [], [], "no base test files found"
        base_restore, head_remove, head_only_deps = [p for p in base_tree if _in_replay_scope(p, is_test_file_fn)], [p for p in head_tree if _in_replay_scope(p, is_test_file_fn)], sorted(_dep_roots(head_tree) - _dep_roots(base_tree))
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc: return [], [f"replay-base-tests failed: {exc}"], None
    with tempfile.TemporaryDirectory(prefix="assertgate-replay-") as tmp:
        wt_dir, wt_added, linked = Path(tmp) / "wt", False, []
        try:
            if (add := subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(wt_dir), clean_head], capture_output=True, check=False, timeout=60, env=_replay_env(is_git=True))).returncode != 0: raise RuntimeError(add.stderr.decode("utf-8", "replace").strip() or f"worktree add exit {add.returncode}")
            wt_added = True
            for rel in (*head_remove, *head_only_deps): _remove_rel(wt_dir, rel)
            for rel in base_restore: _prepare_target(wt_dir, rel)
            _checkout_paths(wt_dir, clean_base, base_restore)
            if delegated := _delegated_paths(wt_dir, base_restore, set(base_tree), cmd):
                for r in delegated: _remove_rel(wt_dir, r); _prepare_target(wt_dir, r)
                _checkout_paths(wt_dir, clean_base, delegated)
            linked = _link_dep_dirs(repo_dir, wt_dir, set(head_only_deps)); proc = subprocess.run(cmd, cwd=wt_dir, shell=True, capture_output=True, text=True, timeout=timeout, check=False, env=_replay_env())
            if proc.returncode == 0: return [], [], None
            lines = [ln.strip() for ln in f"{proc.stderr}\n{proc.stdout}".splitlines() if ln.strip()]; suffix = f": {lines[-1][:240]}" if lines else ""
            if proc.returncode == 127: return [], [f"replay-base-tests failed: command not found (exit 127){suffix}"], None
            return [Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, "<pr>", 0, f"base-branch tests failed against PR head (exit {proc.returncode}){suffix}", "replay_base_tests")], [], None
        except subprocess.TimeoutExpired: return [], [f"replay-base-tests timed out after {timeout}s"], None
        except (OSError, RuntimeError, ValueError) as exc: return [], [f"replay-base-tests failed: {exc}"], None
        finally:
            for link in reversed(linked): link.is_symlink() and link.unlink()
            if wt_added: subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt_dir)], capture_output=True, check=False, timeout=30, env=_replay_env(is_git=True))
def _ensure_ref_scrubbed(repo: str, ref: str, fallback: str = "") -> None:
    if not ref or ref.startswith("-") or re.search(r"[\s:\x00-\x1f\x7f]", ref): return
    g = lambda *c: subprocess.run(["git", "-C", repo, *c], capture_output=True, text=True, timeout=60, env=_replay_env(is_git=True))
    has = lambda: g("cat-file", "-e", f"{ref}^{{commit}}").returncode == 0
    if has(): return
    if m := re.fullmatch(r"HEAD(?:~([1-9]\d*)|(\^+))", ref):
        if g("rev-parse", "--is-shallow-repository").stdout.strip() != "true": return
        d, hp = (int(m[1]) if m[1] else len(m[2])), g("rev-parse", "HEAD")
        cur = hp.stdout.strip() if hp.returncode == 0 else ""
        g("fetch", "--no-tags", f"--deepen={d}", "--", "origin", *([cur] if cur else []))
        if not has() and cur: g("fetch", "--no-tags", f"--deepen={d}", "origin")
        return
    for target in ([f"refs/heads/{ref[7:]}:refs/remotes/origin/{ref[7:]}"] if ref.startswith("origin/") else [ref, *([fallback] if fallback else [])]):
        if not target.startswith("-") and not re.search(r"[\s\x00-\x1f\x7f]", target):
            g("fetch", "--no-tags", "--depth=1", "--", "origin", target)
            if has(): return
def run_replay_from_env(out_path: Path) -> int:
    """Run replay-base-tests from action env vars with scrubbed subprocess env and write JSON results."""
    env, get = os.environ, lambda k: (os.environ.get(k) or "").strip()
    ws = env.get("CALLER_WORKSPACE") or os.getcwd()
    abs_p = lambda raw: raw if (not raw or os.path.isabs(raw)) else os.path.abspath(os.path.join(ws, raw))
    cmd, diff_file, repo_dir = env.get("INPUT_REPLAY_BASE_TESTS") or "", abs_p(get("INPUT_DIFF_FILE")), abs_p(env.get("INPUT_REPO_DIR") or ".")
    ev_b, ev_h, ev_br, ev_pr = get("EVENT_BASE_SHA"), get("EVENT_HEAD_SHA"), get("EVENT_BASE_REF"), get("EVENT_PR_NUMBER")
    ev_bef = "" if (b := get("EVENT_BEFORE_SHA")) == "0" * 40 else b
    base, head = get("INPUT_BASE") or ("" if diff_file else (ev_b or ev_bef or "HEAD~1")), get("INPUT_HEAD") or ("" if diff_file else (ev_h or "HEAD"))
    if not cmd: payload: dict[str, object] = {"findings": [], "errors": [], "note": None}
    elif not (base and head): payload = {"findings": [], "errors": ["--replay-base-tests requires --base and --head"], "note": None}
    else:
        from assertgate.cli import _is_test_file
        _ensure_ref_scrubbed(repo_dir, base, f"refs/heads/{ev_br}" if ev_br and base == ev_b else "")
        _ensure_ref_scrubbed(repo_dir, head, f"refs/pull/{ev_pr}/head" if ev_pr.isdigit() and head == ev_h else "")
        findings, errors, note = replay_base_tests(Path(repo_dir), base, head, cmd, is_test_file_fn=_is_test_file)
        payload = {"findings": [f.to_dict() for f in findings], "errors": errors, "note": note}
    out_path.write_text(json.dumps(payload), "utf-8"); return 0
if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True, type=Path)
    raise SystemExit(run_replay_from_env(ap.parse_args().out))
