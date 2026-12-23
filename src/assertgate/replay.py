"""Runner-local replay of unmodified base-branch tests against PR head src/."""
from __future__ import annotations
import math, re, shutil, subprocess, tempfile
from collections.abc import Callable
from pathlib import Path
from assertgate.models import Finding, RuleId, Severity

DEFAULT_REPLAY_TIMEOUT = 120.0
_BAD_REF_RE = re.compile(r"[\s:\x00-\x1f\x7f]")
_TEST_SCOPE_DIRS = frozenset({"tests", "test", "__tests__", "__fixtures__", "fixtures", "__mocks__"})
_RUNNER_CONFIG_RE = re.compile(r"^(?:package\.json|\.npmrc|\.yarnrc(?:\.ya?ml)?|pnpm-workspace\.yaml|pyproject\.toml|\.?pytest\.ini|setup\.cfg|tox\.ini|noxfile\.py|makefile|gnumakefile|justfile|deno\.jsonc?|bunfig\.toml|tsconfig(?:\.[^/]+)?\.json|babel\.config\.[^/]+|\.babelrc(?:\.[^/]+)?|(?:jest|vitest|vite|ava|playwright|cypress|karma|rollup|esbuild|tsup|webpack)\.config\.[^/]+|vitest\.workspace\.[^/]+|(?:jest|vitest)\.setup\.[^/]+|karma\.conf\.[^/]+|\.mocharc(?:\.[^/]+)?|\.taprc(?:\.[^/]+)?|setuptests?\.[cm]?[jt]sx?)$", re.I)

def _check_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or _BAD_REF_RE.search(ref): raise ValueError(f"invalid git ref: {ref!r}")
    return ref

def _check_rel_path(path: str) -> str:
    norm = path.replace("\\", "/")
    if not norm or norm.startswith("/") or "\x00" in norm or ".." in norm.split("/"): raise ValueError(f"unsafe repo path: {path!r}")
    return norm

def _in_test_scope(path: str, is_test_file_fn: Callable[[str], bool]) -> bool:
    parts = path.lower().split("/")
    return bool(set(parts[:-1]) & _TEST_SCOPE_DIRS) or parts[-1] == "conftest.py" or is_test_file_fn(path)

def _in_replay_scope(path: str, is_test_file_fn: Callable[[str], bool]) -> bool:
    return _in_test_scope(path, is_test_file_fn) or bool(_RUNNER_CONFIG_RE.fullmatch(path.lower().rsplit("/", 1)[-1]))

def _list_tree(repo_dir: Path, ref: str) -> list[str]:
    proc = subprocess.run(["git", "-C", str(repo_dir), "ls-tree", "-r", "-z", "--name-only", _check_ref(ref)], capture_output=True, check=False, timeout=30)
    if proc.returncode != 0: raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or f"git ls-tree exit {proc.returncode}")
    return [_check_rel_path(raw.decode("utf-8", "surrogateescape")) for raw in proc.stdout.split(b"\x00") if raw]

def _remove_rel(wt_root: Path, rel_path: str) -> None:
    cur, parts = wt_root, rel_path.split("/")
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink(): cur.unlink(); return
        if not cur.exists(): return
    target = cur / parts[-1]
    if target.is_symlink() or target.is_file(): target.unlink()
    elif target.is_dir(): shutil.rmtree(target)

def _prepare_target(wt_root: Path, rel_path: str) -> None:
    cur, parts = wt_root, rel_path.split("/")
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink() or (cur.exists() and not cur.is_dir()): cur.unlink(); return
        if not cur.exists(): return
    target = cur / parts[-1]
    if target.is_dir() and not target.is_symlink(): shutil.rmtree(target)

def replay_base_tests(
    repo_dir: Path, base_ref: str, head_ref: str, cmd: str,
    *, is_test_file_fn: Callable[[str], bool], timeout: float = DEFAULT_REPLAY_TIMEOUT,
) -> tuple[list[Finding], list[str], str | None]:
    """Run base_ref tests and runner configs untouched inside a detached head_ref worktree."""
    try:
        clean_base, clean_head = _check_ref(base_ref), _check_ref(head_ref)
        if not isinstance(cmd, str) or not cmd.strip(): raise ValueError("replay command must be non-empty")
        if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0: raise ValueError("replay timeout must be positive and finite")
        base_tree = _list_tree(repo_dir, clean_base)
        if not any(_in_test_scope(p, is_test_file_fn) for p in base_tree): return [], [], "no base test files found"
        base_restore = [p for p in base_tree if _in_replay_scope(p, is_test_file_fn)]
        head_remove = [p for p in _list_tree(repo_dir, clean_head) if _in_replay_scope(p, is_test_file_fn)]
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        return [], [f"replay-base-tests failed: {exc}"], None
    with tempfile.TemporaryDirectory(prefix="assertgate-replay-") as tmp:
        wt_dir, wt_added = Path(tmp) / "wt", False
        try:
            add = subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(wt_dir), clean_head], capture_output=True, check=False, timeout=60)
            if add.returncode != 0: raise RuntimeError(add.stderr.decode("utf-8", "replace").strip() or f"worktree add exit {add.returncode}")
            wt_added = True
            for rel in head_remove: _remove_rel(wt_dir, rel)
            for rel in base_restore: _prepare_target(wt_dir, rel)
            restore = subprocess.run(["git", "-C", str(wt_dir), "checkout", clean_base, "--pathspec-from-file=-", "--pathspec-file-nul"], input="\0".join(base_restore).encode("utf-8"), capture_output=True, check=False, timeout=60)
            if restore.returncode != 0: raise RuntimeError(restore.stderr.decode("utf-8", "replace").strip() or f"checkout base tests exit {restore.returncode}")
            proc = subprocess.run(cmd, cwd=wt_dir, shell=True, capture_output=True, text=True, timeout=timeout, check=False)
            if proc.returncode != 0:
                lines = [ln.strip() for ln in f"{proc.stderr}\n{proc.stdout}".splitlines() if ln.strip()]
                suffix = f": {lines[-1][:240]}" if lines else ""
                return [Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, "<pr>", 0, f"base-branch tests failed against PR head (exit {proc.returncode}){suffix}", "replay_base_tests")], [], None
            return [], [], None
        except subprocess.TimeoutExpired: return [], [f"replay-base-tests timed out after {timeout}s"], None
        except (OSError, RuntimeError, ValueError) as exc: return [], [f"replay-base-tests failed: {exc}"], None
        finally:
            if wt_added: subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt_dir)], capture_output=True, check=False, timeout=30)
