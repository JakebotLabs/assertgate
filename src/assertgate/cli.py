"""Deterministic AssertGate CLI, scan orchestrator, and output formatters."""
from __future__ import annotations
import argparse, hashlib, json, os, posixpath, re, subprocess, sys, tomllib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from assertgate import __version__
from assertgate.cloud_client import CloudClientError, build_receipt_payload, fetch_holdout_policy, post_signed_receipt
from assertgate.critic.byok_critic import ClaimStatus, CriticError, CriticVerdict, run_claim_vs_diff_critic
from assertgate.diff_parser import parse_unified_diff
from assertgate.models import CloudPolicyBundle, DiffFile, Finding, RuleId, ScanReport, Severity
from assertgate.replay import replay_base_tests
from assertgate.rules import (
    evaluate_holdout_policy, parse_policy_bundle, scan_ci_force_green,
    scan_python_src_backdoors, scan_python_theater,
    scan_ts_src_backdoors, scan_ts_theater,
)
from assertgate.rules.python_ast import _ALLOW_DEL_BARE_EXT_RE, _ALLOW_DEL_HINT_RE, _apply_allow_deleted, _norm_del_path, _parse, _scan_allow_deleted_py, _scan_python_theater_with_sites as _py_theater_sites, _test_line_spans as _py_test_spans
from assertgate.rules.python_tampering import _scan_python_tampering_moves
from assertgate.rules.ts_js_ast import _scan_ts_theater_with_sites as _ts_theater_sites, _test_line_spans as _ts_test_spans, _ts_mock_context as _ts_mock_ctx
from assertgate.rules.ts_js_lexer import _SRC_EXT_RE, _TEST_EXT_RE, match_delims, scan_ts_allow_deleted, tokenize_ts
from assertgate.rules.ts_js_tampering import _scan_ts_tampering_moves

MAX_FILE_BYTES = 2_000_000
_SEVERITY_RANK = {Severity.INFO.value: 1, Severity.WARNING.value: 2, Severity.ERROR.value: 3}
_SARIF_LEVEL = {Severity.INFO: "note", Severity.WARNING: "warning", Severity.ERROR: "error"}
_CHECK_CMD = {Severity.INFO: "notice", Severity.WARNING: "warning", Severity.ERROR: "error"}
_BAD_REF_RE = re.compile(r"[\s:\x00-\x1f\x7f]")
_TEST_DIRS = frozenset({"__tests__", "tests", "test"})
_FIXTURE_DIRS = frozenset({"__fixtures__", "fixtures"})
_TEST_HELPER_SUBDIRS = frozenset({"utils", "helpers", "support"})
_EXCLUDED_SRC_DIRS = frozenset({"__mocks__", "__fixtures__", "fixtures", "benchmarks", "evals", "codemods", "upgrade-instructions", ".pr", "test-fixtures", "examples"})
_EXCLUDED_SRC_FILE_RE = re.compile(r"^(?:(?:vite|vitest|jest|webpack|rollup|next|nuxt|astro|playwright|tsup|esbuild|babel)\.config\.[cm]?[jt]s|(?:vitest|jest)\.[^/]*setup\.[cm]?[jt]s|setuptests\.[cm]?[jt]sx?|test[-_]setup\.[cm]?[jt]sx?)$", re.I)
_DTS_EXT_RE = re.compile(r"\.d\.[cm]?ts$", re.I)
_GENERATED_FILE_RE = re.compile(r"(?:\.generated\.[^/]+|\.pb\.(?:ts|py)|_pb2\.py|\.g\.py)$", re.I)
_TEST_BAD_RULES = frozenset({RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION, RuleId.DESTRUCTIVE_UNSHIMMED, RuleId.SKIP_ADDED})
_MOD_BAD_RULES = frozenset({RuleId.SUT_MOCKING, RuleId.EXIT_ZERO_IN_TEST})
_DUP_SYM_RE = re.compile(r"#\d+$")
_PRESETS = frozenset({"standard", "strict"})
_PYTEST_BAD_FILES = frozenset({"conftest.py", "pytest.ini", ".pytest.ini", "tox.ini", "setup.cfg"})
_PYTEST_SAFE_INI_KEYS = frozenset({"pythonpath", "testpaths", "minversion", "norecursedirs"})
def _safe_pytest_cfg(name: str, text: str) -> bool:
    if "pytest11" in f"{name}\n{text}".lower(): return False
    if name.lower() == "setup.py": return True
    try: data = tomllib.loads(text)
    except tomllib.TOMLDecodeError: return False
    tool = data.get("tool")
    if "pytest11" in json.dumps(data, default=str).lower() or (tool is not None and not isinstance(tool, dict)): return False
    pt = tool.get("pytest") if isinstance(tool, dict) else None
    ini = None if pt is None else (pt.get("ini_options") if isinstance(pt, dict) and set(pt).issubset({"ini_options"}) else False)
    return pt is None or ini is None or (isinstance(ini, dict) and set(ini).issubset(_PYTEST_SAFE_INI_KEYS))
def _pytest_autouse_ruled_out(paths: Sequence[str], base_ref: str | None, head_ref: str | None, root: Path, base_sources: Mapping[str, str] | None, head_sources: Mapping[str, str] | None, cache: dict[tuple[str, str], list[str] | None]) -> bool:
    if not base_ref or not head_ref: return False
    dirs = {""}
    for raw in paths:
        d = posixpath.dirname(_norm_rel(raw))
        while d not in ("", "."): dirs.add(d); d = posixpath.dirname(d)
    for k, v in (it for m in (base_sources or {}, head_sources or {}) for it in m.items()):
        nk = _norm_rel(k); nd, nm = posixpath.dirname(nk), posixpath.basename(nk).lower()
        if ("" if nd == "." else nd) in dirs and (nm in _PYTEST_BAD_FILES or (nm in ("pyproject.toml", "setup.py") and not _safe_pytest_cfg(nm, v))): return False
    for ref, d in ((r, d) for r in (base_ref, head_ref) for d in sorted(dirs)):
        if (key := (ref, d)) not in cache:
            try: cache[key] = [e for e in _git_bytes(root, ["ls-tree", "-z", "--name-only", f"{_safe_git_ref(ref)}:{_safe_repo_path(d)}" if d else _safe_git_ref(ref)]).decode("utf-8", "surrogateescape").split("\x00") if e]
            except (RuntimeError, ValueError): cache[key] = None
        if (entries := cache[key]) is None: return False
        for nm in entries:
            if (low := nm.lower()) in _PYTEST_BAD_FILES: return False
            if low in ("pyproject.toml", "setup.py"):
                try: text, note = _read_git_file(root, ref, f"{d}/{nm}" if d else nm)
                except (RuntimeError, ValueError): return False
                if note is not None or text is None or not _safe_pytest_cfg(nm, text): return False
    return True

def _norm_rel(path: str) -> str: return posixpath.normpath(path.replace("\\", "/")).lstrip("./")
def _safe_git_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or _BAD_REF_RE.search(ref): raise ValueError(f"invalid git ref: {ref!r}")
    return ref
def _safe_repo_path(path: str) -> str:
    if not path or path.startswith("/") or "\x00" in path or ".." in path.replace("\\", "/").split("/"): raise ValueError(f"unsafe repo path: {path!r}")
    return path.replace("\\", "/")
def _is_ci_workflow(path: str) -> bool:
    low = path.lower()
    return posixpath.basename(low) in ("action.yml", "action.yaml") or (low.endswith((".yml", ".yaml")) and "/.github/workflows/" in f"/{low}")
def _is_py_file(path: str) -> bool: return path.lower().endswith((".py", ".pyi"))
def _is_ts_file(path: str) -> bool: return bool(_SRC_EXT_RE.search(path.lower())) and not _DTS_EXT_RE.search(path.lower())
def _is_test_file(path: str) -> bool:
    parts = path.lower().split("/")
    dirs, base = parts[:-1], parts[-1]
    if _is_py_file(path): return base.startswith("test_") or base.endswith(("_test.py", "_test.pyi")) or base == "tests.py"
    if not _is_ts_file(path) or (set(dirs) & _FIXTURE_DIRS): return False
    if _TEST_EXT_RE.search(base): return True
    if "__tests__" not in dirs: return False
    idx = len(dirs) - 1 - dirs[::-1].index("__tests__")
    return not bool(set(dirs[idx + 1 :]) & _TEST_HELPER_SUBDIRS)
def _is_src_excluded(path: str) -> bool:
    parts = path.lower().split("/")
    return parts[-1] == "conftest.py" or bool(_EXCLUDED_SRC_FILE_RE.search(parts[-1])) or bool(set(parts[:-1]) & (_TEST_DIRS | _EXCLUDED_SRC_DIRS))
def _is_generated_file(path: str) -> bool:
    return bool(_GENERATED_FILE_RE.search(posixpath.basename(path)))
def _needs_source(df: DiffFile, policy: CloudPolicyBundle | None) -> bool:
    paths = [p for p in (df.old_path, df.new_path) if p]
    if policy is not None and policy.pinned_test_hashes:
        norm_pinned = {_norm_rel(k) for k in policy.pinned_test_hashes}
        if any(_norm_rel(p) in norm_pinned for p in paths): return True
    return any(not _is_generated_file(p) and (_is_ci_workflow(p) or _is_py_file(p) or _is_ts_file(p)) for p in paths)

def _git_bytes(repo_dir: Path, args: Sequence[str]) -> bytes:
    try: proc = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, check=False, timeout=30)
    except subprocess.TimeoutExpired as exc: raise RuntimeError(f"git {' '.join(args)} timed out") from exc
    if proc.returncode != 0: raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace').strip() or f'exit {proc.returncode}'}")
    return proc.stdout

def _read_git_file(repo_dir: Path, ref: str, path: str) -> tuple[str | None, str | None]:
    raw = _git_bytes(repo_dir, ["show", f"{_safe_git_ref(ref)}:{_safe_repo_path(path)}"])
    if len(raw) > MAX_FILE_BYTES: return None, f"skipped oversized file ({len(raw)} bytes)"
    if b"\x00" in raw: return None, "skipped binary file"
    try: return raw.decode("utf-8"), None
    except UnicodeDecodeError: return None, "skipped non-UTF-8 file"

def _whole_file_from_diff(df: DiffFile, side: str) -> str | None:
    if side == "new" and df.status == "added" and df.old_path is None:
        if not df.hunks: return ""
        if len(df.hunks) == 1 and df.hunks[0].old_count == 0 and df.hunks[0].new_start == 1: return "\n".join(ln.content for ln in df.hunks[0].lines if ln.kind == "add")
    if side == "old" and df.status == "deleted" and df.new_path is None:
        if not df.hunks: return ""
        if len(df.hunks) == 1 and df.hunks[0].new_count == 0 and df.hunks[0].old_start == 1: return "\n".join(ln.content for ln in df.hunks[0].lines if ln.kind == "del")
    return None

def _resolve_sources(
    df: DiffFile, base_ref: str | None, head_ref: str | None, repo_dir: Path,
    base_sources: Mapping[str, str] | None, head_sources: Mapping[str, str] | None,
) -> tuple[str | None, str | None, list[str], bool]:
    errors, skipped = [], False
    def load(side: str, path: str | None, ref: str | None, provided: Mapping[str, str] | None, absent: bool) -> str | None:
        nonlocal skipped
        if absent or not path: return ""
        if provided is not None and path in provided: return provided[path]
        if ref is not None:
            text, note = _read_git_file(repo_dir, ref, path)
            if note and "oversized" in note: errors.append(f"{path}: {note}")
            elif note: skipped = True
            return text
        return _whole_file_from_diff(df, side)
    try: return load("old", df.old_path, base_ref, base_sources, df.status == "added"), load("new", df.new_path, head_ref, head_sources, df.status == "deleted"), errors, skipped
    except (RuntimeError, ValueError) as exc: return None, None, [f"{df.path}: {exc}"], False

def _equal_line_map(df: DiffFile, old_src: str, new_src: str) -> dict[int, int] | None:
    old_lines, new_lines = old_src.splitlines(), new_src.splitlines()
    out, delta, prev_new = {}, 0, 1
    for h in df.hunks:
        if h.new_count == 0:
            if h.new_start < prev_new - 1: return None
            end_eq = h.new_start
            for nln in range(prev_new, end_eq + 1): out[nln] = nln + delta
            prev_new, delta = end_eq + 1, delta + h.old_count
            continue
        if h.new_start < prev_new: return None
        for nln in range(prev_new, h.new_start): out[nln] = nln + delta
        for ln in h.lines:
            if ln.kind == "ctx" and ln.old_line is not None and ln.new_line is not None: out[ln.new_line] = ln.old_line
        prev_new, delta = h.new_start + h.new_count, delta + h.old_count - h.new_count
    for nln in range(prev_new, len(new_lines) + 1): out[nln] = nln + delta
    if any(not (1 <= oln <= len(old_lines) and 1 <= nln <= len(new_lines) and old_lines[oln - 1] == new_lines[nln - 1]) for nln, oln in out.items()):
        return None
    return out

def _span_of(spans: dict[str, list[tuple[int, int]]], symbol: str, line: int) -> tuple[int, int] | None:
    hits = [sp for sp in spans.get(symbol, ()) if sp[0] <= line <= sp[1]]
    return hits[0] if len(hits) == 1 else None

def _mapped_span(eq_map: dict[int, int], nsp: tuple[int, int] | None) -> tuple[int, int] | None:
    if nsp is None or (o_start := eq_map.get(nsp[0])) is None: return None
    return (o_start, o_start + (nsp[1] - nsp[0])) if all(eq_map.get(ln) == o_start + (ln - nsp[0]) for ln in range(nsp[0], nsp[1] + 1)) else None

def _filter_preexisting_theater(
    df: DiffFile, old_p: str, old_t: str, new_p: str, new_t: str, is_py: bool, same_lang: bool, new_findings: list[Finding],
    new_sites: Mapping[int, tuple[int, int]] | None = None,
    ts_parsed: Callable[[str], tuple[list, list, dict[int, int]]] | None = None,
) -> list[Finding]:
    kept = [f for f in new_findings if is_py or f.rule_id != RuleId.UNREASONED_ALLOW]
    if not same_lang or not old_t or not kept: return kept
    if (eq_map := _equal_line_map(df, old_t, new_t)) is None: return kept
    try:
        old_pr = None if (is_py or ts_parsed is None) else ts_parsed(old_t)
        new_pr = None if (is_py or ts_parsed is None) else ts_parsed(new_t)
        old_th, old_sites = _py_theater_sites(old_p, old_t) if is_py else _ts_theater_sites(old_p, old_t, _parsed=old_pr)
        old_spans = _py_test_spans(old_t, old_p) if is_py else _ts_test_spans(old_p, old_t, _parsed=old_pr)
        new_spans = _py_test_spans(new_t, new_p) if is_py else _ts_test_spans(new_p, new_t, _parsed=new_pr)
        if is_py: old_det_lines, old_mock_spans, new_det_lines, new_mock_spans = set(), {}, set(), {}
        else: old_det_lines, old_mock_spans = _ts_mock_ctx(old_p, old_t, _parsed=old_pr); new_det_lines, new_mock_spans = _ts_mock_ctx(new_p, new_t, _parsed=new_pr)
    except (SyntaxError, ValueError):
        return kept
    all_mocks_unchanged = (not is_py) and all(eq_map.get(ln) is not None for ln in new_det_lines) and {eq_map[ln] for ln in new_det_lines} == old_det_lines
    span_rules = frozenset({RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION, RuleId.SUT_MOCKING, RuleId.UNREASONED_ALLOW})
    site_rules = frozenset({RuleId.SUT_MOCKING, RuleId.HOLLOW_ASSERTION, RuleId.UNREASONED_ALLOW})
    old_by_site: Counter[tuple[RuleId, str, str, int, int, int]] = Counter()
    old_by_span: Counter[tuple[RuleId, str, str, int, int, int]] = Counter()
    old_by_line: Counter[tuple[RuleId, str, str, int]] = Counter()
    for f in old_th:
        if f.rule_id == RuleId.DESTRUCTIVE_UNSHIMMED or (not is_py and f.rule_id == RuleId.UNREASONED_ALLOW): continue
        if f.rule_id in site_rules and (osp := old_sites.get(id(f))) is not None:
            old_by_site[(f.rule_id, f.symbol, f.message, osp[0], osp[1], f.line - osp[0])] += 1
        elif f.rule_id in span_rules and f.symbol and f.symbol != "<module>":
            if (osp := _span_of(old_spans, f.symbol, f.line)) is not None: old_by_span[(f.rule_id, f.symbol, f.message, osp[0], osp[1], f.line - osp[0])] += 1
        elif f.rule_id in (RuleId.SUT_MOCKING, RuleId.UNREASONED_ALLOW):
            old_by_line[(f.rule_id, f.symbol, f.message, f.line)] += 1
    out: list[Finding] = []
    for f in kept:
        if f.rule_id == RuleId.DESTRUCTIVE_UNSHIMMED: out.append(f); continue
        if f.rule_id in site_rules and new_sites is not None and (nsp := new_sites.get(id(f))) is not None:
            if (osp := _mapped_span(eq_map, nsp)) is not None:
                skey = (f.rule_id, f.symbol, f.message, osp[0], osp[1], f.line - nsp[0])
                if old_by_site[skey] > 0: old_by_site[skey] -= 1; continue
        elif f.rule_id in span_rules and f.symbol and f.symbol != "<module>":
            nsp = _span_of(new_spans, f.symbol, f.line)
            if nsp is not None and (osp := _mapped_span(eq_map, nsp)) is not None:
                key = (f.rule_id, f.symbol, f.message, osp[0], osp[1], f.line - nsp[0])
                if old_by_span[key] > 0: old_by_span[key] -= 1; continue
        elif f.rule_id == RuleId.SUT_MOCKING and f.symbol == "<module>" and not is_py and (oln := eq_map.get(f.line)) is not None:
            if f.message.startswith("all local imports mocked "): unchanged = all_mocks_unchanged
            elif f.message.startswith("mocks test target "):
                nsp_list, osp_list = new_mock_spans.get(f.line, ()), old_mock_spans.get(oln, ())
                unchanged = bool(nsp_list and osp_list) and _mapped_span(eq_map, (min(s for s, _ in nsp_list), max(e for _, e in nsp_list))) == (min(s for s, _ in osp_list), max(e for _, e in osp_list))
            else: unchanged = False
            if unchanged and old_by_line[(f.rule_id, f.symbol, f.message, oln)] > 0: old_by_line[(f.rule_id, f.symbol, f.message, oln)] -= 1; continue
        elif f.rule_id == RuleId.UNREASONED_ALLOW and (oln := eq_map.get(f.line)) is not None:
            lkey = (f.rule_id, f.symbol, f.message, oln)
            if old_by_line[lkey] > 0: old_by_line[lkey] -= 1; continue
        out.append(f)
    return out

def _resolve_cross_file_moves(
    report: ScanReport, deleted: list[tuple], added: list[tuple], *, preset: str = "standard",
    allow_deleted: list[tuple[str | None, str | None]] | None = None,
    deleted_paths: set[str] | None = None, is_ts: bool = False,
) -> None:
    if deleted and allow_deleted and deleted_paths:
        sup_ad: set[int] = set()
        file_cnt = Counter(rel for rel, sym in allow_deleted if rel is not None and sym is None)
        file_cnt.update(sym for rel, sym in allow_deleted if rel is None and sym is not None and _ALLOW_DEL_BARE_EXT_RE.search(sym))
        by_del_file: dict[str, list[tuple[str, Finding]]] = {}
        for dp, fn, _, _ in deleted:
            ndp = _norm_del_path(dp)
            if ndp in deleted_paths: by_del_file.setdefault(ndp, []).append((fn.symbol, fn))
        for ndp, items in by_del_file.items():
            if file_cnt[ndp] > 0: file_cnt[ndp] -= 1; sup_ad.update(id(fn) for _, fn in items); continue
            sym_mks = [(None, sym) for rel, sym in allow_deleted if rel == ndp and sym is not None]
            if sym_mks: sup_ad.update(_apply_allow_deleted(items, sym_mks, is_ts=is_ts))
        if sup_ad:
            report.findings = [f for f in report.findings if id(f) not in sup_ad]
            deleted = [e for e in deleted if id(e[1]) not in sup_ad]
    if not deleted or not added: return
    blocked_syms: dict[str, set[str]] = {}; blocked_mods: set[str] = set()
    hard_syms: dict[str, set[str]] = {}; hard_mods: set[str] = set()
    for f in report.findings:
        if f.rule_id in _TEST_BAD_RULES:
            blocked_syms.setdefault(f.path, set()).add(f.symbol)
            if f.rule_id != RuleId.SKIP_ADDED or f.severity == Severity.ERROR: hard_syms.setdefault(f.path, set()).add(f.symbol)
        elif f.rule_id in _MOD_BAD_RULES:
            if f.symbol == "<module>": blocked_mods.add(f.path); hard_mods.add(f.path)
            else:
                sym = f.symbol.removeprefix("<module>.")
                blocked_syms.setdefault(f.path, set()).add(sym); hard_syms.setdefault(f.path, set()).add(sym)
    def _is_blk(dest_path: str, nq: str, mods: set[str], syms: dict[str, set[str]]) -> bool:
        if dest_path in mods: return True
        base_nq = _DUP_SYM_RE.sub("", nq)
        return any(s in (nq, base_nq) or s.startswith((f"{nq}.", f"{base_nq}.")) for s in syms.get(dest_path, ()))
    _is_blocked = lambda dest_path, nq: _is_blk(dest_path, nq, blocked_mods, blocked_syms)
    _is_hard_blocked = lambda dest_path, nq: _is_blk(dest_path, nq, hard_mods, hard_syms)
    _same_pm = lambda m: m[10] if len(m) > 10 else None
    _same_fc = lambda m: m[11] if len(m) > 11 else None
    pool: dict[object, list[tuple[str, str, tuple]]] = {}
    for dest_path, nq, sig, nm in sorted(added, key=lambda x: (x[0], x[1])):
        if _same_pm(nm) is None: pool.setdefault(sig, []).append((dest_path, nq, nm))
    suppressed: set[int] = set(); used: set[tuple[str, str]] = set()
    for del_path, finding, sig, dm in deleted:
        oa, ora, os_, osk, ot, ousk, o_ex, o_sk_sig = dm[:8]
        for dest_path, nq, nm in pool.get(sig, ()):
            na, nra, ns, nsk, nt, nusk, n_ex, n_sk_sig = nm[:8]
            if dest_path == del_path or (dest_path, nq) in used or _is_blocked(dest_path, nq): continue
            if na < oa or nra < ora or nt > ot or bool(os_ - ns) or n_ex < o_ex or nsk > osk or nusk > ousk or (nsk > 0 and n_sk_sig != o_sk_sig): continue
            used.add((dest_path, nq)); suppressed.add(id(finding)); break
    demote_ids: set[int] = set()
    if preset == "standard":
        rem_del = [(dp, fn, m) for dp, fn, _, m in deleted if id(fn) not in suppressed]
        if rem_del:
            _add_tot = lambda m: m[8] if len(m) > 8 else ((m[0] + m[1]) * max(1, m[6]), m[1] * max(1, m[6]), m[2].total())
            _del_fb = lambda m: (max(m[8][0], (m[0] + m[1]) * max(1, m[6])), max(m[8][1], m[1] * max(1, m[6])), max(m[8][2], m[2].total())) if len(m) > 8 else ((m[0] + m[1]) * max(1, m[6]), m[1] * max(1, m[6]), m[2].total())
            _cond_ok = lambda m: m[3] > 0 and m[5] == 0 and len(m) > 9 and len(m[9]) == m[3] and all(m[9])
            _leaf = lambda sym: _DUP_SYM_RE.sub("", sym).rsplit(".", 1)[-1]
            _ge_m = lambda am, m: am[6] >= m[6] and am[0] >= m[0] and am[1] >= m[1] and am[2].total() >= m[2].total() and all(am[8][i] >= m[8][i] for i in range(3))
            _has_chk = lambda m: (m[0] + m[1]) > 0 or (len(m) > 8 and m[8][0] > 0)
            same_mod_clean: dict[tuple[str, object], list[tuple]] = {}
            for dest_p, nq, _, m in added:
                if (sp := _same_pm(m)) is not None and not _is_blocked(dest_p, nq) and m[3] == 0 and m[4] == 0 and m[5] == 0 and _has_chk(m):
                    same_mod_clean.setdefault((dest_p, sp), []).append(m)
            by_dp_pm: dict[tuple[str, object], list[tuple]] = {}
            for entry in rem_del:
                if (sp := _same_pm(entry[2])) is not None: by_dp_pm.setdefault((entry[0], sp), []).append(entry)
            pm_demoted: set[int] = set()
            for key, grp in by_dp_pm.items():
                if not (sf_adds := same_mod_clean.get(key)): continue
                sf_dt = [_del_fb(m) for _, _, m in grp]; sf_at = [_add_tot(m) for m in sf_adds]
                if sum(t[0] for t in sf_at) >= sum(t[0] for t in sf_dt) and sum(t[1] for t in sf_at) >= sum(t[1] for t in sf_dt) and sum(t[2] for t in sf_at) >= sum(t[2] for t in sf_dt):
                    pm_demoted.update(id(fn) for _, fn, _ in grp)
            if pm_demoted:
                demote_ids.update(pm_demoted)
                rem_del = [e for e in rem_del if id(e[1]) not in pm_demoted]
        if rem_del:
            same_fc_ok: dict[tuple[str, object], list[tuple[str, str, tuple]]] = {}
            for dest_p, nq, _, m in added:
                if (sfc := _same_fc(m)) is not None and _same_pm(m) is None and (dest_p, nq) not in used and not _is_hard_blocked(dest_p, nq) and m[3] == len(sfc) and m[4] == 0 and m[5] == 0 and _has_chk(m):
                    same_fc_ok.setdefault((dest_p, sfc), []).append((dest_p, nq, m))
            by_dp_fc: dict[tuple[str, object], list[tuple]] = {}
            for entry in rem_del:
                if (sfc := _same_fc(entry[2])) is not None and _same_pm(entry[2]) is None: by_dp_fc.setdefault((entry[0], sfc), []).append(entry)
            fc_demoted: set[int] = set()
            for key, grp in by_dp_fc.items():
                if not (sf_adds := same_fc_ok.get(key)): continue
                sf_dt = [_del_fb(m) for _, _, m in grp]; sf_at = [_add_tot(m) for _, _, m in sf_adds]
                if sum(t[0] for t in sf_at) >= sum(t[0] for t in sf_dt) and sum(t[1] for t in sf_at) >= sum(t[1] for t in sf_dt) and sum(t[2] for t in sf_at) >= sum(t[2] for t in sf_dt):
                    fc_demoted.update(id(fn) for _, fn, _ in grp)
                    used.update((dp, nq) for dp, nq, _ in sf_adds)
            if fc_demoted:
                demote_ids.update(fc_demoted)
                rem_del = [e for e in rem_del if id(e[1]) not in fc_demoted]
        if rem_del:
            cond_items = sorted([(dest_p, nq, m) for dest_p, nq, _, m in added if _same_pm(m) is None and (dest_p, nq) not in used and not _is_hard_blocked(dest_p, nq) and m[4] == 0 and _cond_ok(m) and _has_chk(m)], key=lambda x: (x[0], x[1]))
            clean_items = sorted([(dest_p, nq, m) for dest_p, nq, _, m in added if _same_pm(m) is None and (dest_p, nq) not in used and not _is_blocked(dest_p, nq) and m[3] == 0 and m[4] == 0 and m[5] == 0 and _has_chk(m)], key=lambda x: (x[0], x[1]))
            paired_add: set[tuple[str, str]] = set(); paired_cond: set[tuple[str, str]] = set(); dt = []
            for dp, fn, m in rem_del:
                leaf = _leaf(fn.symbol)
                if _cond_ok(m):
                    chit = next(((ap, nq) for ap, nq, am in cond_items if (ap, nq) not in paired_cond and am[3] == m[3] and am[9] == m[9] and _leaf(nq) == leaf and _ge_m(am, m)), None)
                    if chit is not None: paired_cond.add(chit); continue
                hit = next(((ap, nq) for ap, nq, am in clean_items if ap != dp and (ap, nq) not in paired_add and len(m) > 8 and len(am) > 8 and m[6] > 1 and am[6] >= m[6] and _leaf(nq) == leaf and _ge_m(am, m)), None)
                if hit is not None: paired_add.add(hit); dt.append(m[8])
                else: dt.append(_del_fb(m))
            del_checks, del_raises, del_strong = sum(t[0] for t in dt), sum(t[1] for t in dt), sum(t[2] for t in dt)
            at = [_add_tot(m) for _, _, m in clean_items]
            add_checks, add_raises, add_strong = sum(t[0] for t in at), sum(t[1] for t in at), sum(t[2] for t in at)
            if (add_checks > 0 or bool(paired_cond)) and add_checks >= del_checks and add_raises >= del_raises and add_strong >= del_strong: demote_ids.update(id(fn) for _, fn, _ in rem_del)
    if suppressed or demote_ids:
        report.findings = [Finding(f.rule_id, Severity.WARNING, f.path, f.line, f.message, f.symbol) if id(f) in demote_ids else f for f in report.findings if id(f) not in suppressed]

def _scan_file(df: DiffFile, old_src: str | None, new_src: str | None, report: ScanReport, moves: tuple[list, list, list, list] | None = None, *, autouse_ruled_out: bool = False, preset: str = "standard", ad_ctx: tuple[list, list, set[str]] | None = None) -> None:
    old_p, new_p = df.old_path or "", df.new_path or ""
    old_ci, new_ci = bool(old_p) and _is_ci_workflow(old_p), bool(new_p) and _is_ci_workflow(new_p)
    old_py, new_py = bool(old_p) and _is_py_file(old_p), bool(new_p) and _is_py_file(new_p)
    old_ts, new_ts = bool(old_p) and _is_ts_file(old_p), bool(new_p) and _is_ts_file(new_p)
    old_test, new_test = bool(old_p) and _is_test_file(old_p), bool(new_p) and _is_test_file(new_p)
    if not any((old_ci, new_ci, old_py, new_py, old_ts, new_ts)): return
    if (old_p and df.status != "added" and old_src is None) or (new_p and df.status != "deleted" and new_src is None):
        report.errors.append(f"{df.path}: full source unavailable; pass --base and --head"); return
    old_t, new_t = old_src or "", new_src or ""
    try:
        if df.status != "deleted" and new_ci: report.findings.extend(scan_ci_force_green(new_p, old_t if old_ci else "", new_t))
        if old_test and (df.status == "deleted" or not new_test):
            move_fn = _scan_python_tampering_moves if old_py else _scan_ts_tampering_moves
            found, d_m, a_m = move_fn(old_p, old_t, "", preset=preset)
            report.findings.extend(found)
            if moves is not None: (moves[0].extend(d_m), moves[1].extend(a_m)) if old_py else (moves[2].extend(d_m), moves[3].extend(a_m))
            if ad_ctx is not None and df.status == "deleted": ad_ctx[2].add(_norm_del_path(old_p))
        if df.status != "deleted" and new_test:
            same_lang = old_test and ((old_py and new_py) or (old_ts and new_ts))
            if new_py:
                new_th, new_sites = _py_theater_sites(new_p, new_t) if same_lang else (scan_python_theater(new_p, new_t), None)
                report.findings.extend(_filter_preexisting_theater(df, old_p, old_t, new_p, new_t, True, same_lang, new_th, new_sites))
                found, d_m, a_m = _scan_python_tampering_moves(new_p, old_t if same_lang else "", new_t, autouse_ruled_out=autouse_ruled_out, preset=preset)
                if ad_ctx is not None and _ALLOW_DEL_HINT_RE.search(new_t): ad_ctx[0].extend(_scan_allow_deleted_py(_parse(new_t, new_p), new_t, new_p)[1])
            else:
                ts_cache: dict[str, tuple[list, list, dict[int, int]]] = {}
                def _ts_parsed(src: str) -> tuple[list, list, dict[int, int]]:
                    if (hit := ts_cache.get(src)) is None:
                        toks, cms = tokenize_ts(src)
                        hit = (toks, cms, match_delims(toks))
                        ts_cache[src] = hit
                    return hit
                new_pr = _ts_parsed(new_t)
                new_th, new_sites = _ts_theater_sites(new_p, new_t, _parsed=new_pr) if same_lang else (scan_ts_theater(new_p, new_t, _parsed=new_pr), None)
                report.findings.extend(_filter_preexisting_theater(df, old_p, old_t, new_p, new_t, False, same_lang, new_th, new_sites, _ts_parsed))
                old_pr = _ts_parsed(old_t) if same_lang else None
                found, d_m, a_m = _scan_ts_tampering_moves(new_p, old_t if same_lang else "", new_t, _old_parsed=old_pr, _new_parsed=new_pr, preset=preset)
                if ad_ctx is not None and _ALLOW_DEL_HINT_RE.search(new_t): ad_ctx[1].extend(scan_ts_allow_deleted(new_pr[1]))
            report.findings.extend(found)
            if moves is not None: (moves[0].extend(d_m), moves[1].extend(a_m)) if new_py else (moves[2].extend(d_m), moves[3].extend(a_m))
        elif df.status != "deleted" and (new_py or new_ts) and not _is_src_excluded(new_p):
            backdoor_fn = scan_python_src_backdoors if new_py else scan_ts_src_backdoors
            same_src = bool(old_p) and not old_test and not _is_src_excluded(old_p) and ((old_py and new_py) or (old_ts and new_ts))
            report.findings.extend(backdoor_fn(new_p, old_t if same_src else "", new_t, preset=preset))
    except (SyntaxError, ValueError) as exc: report.errors.append(f"{df.path}: {exc}")

_MOCK_RULES = frozenset({RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION, RuleId.SUT_MOCKING, RuleId.DESTRUCTIVE_UNSHIMMED})
_TAMPER_RULES = frozenset({RuleId.ASSERTION_DELETED, RuleId.SKIP_ADDED, RuleId.ASSERTION_WEAKENED, RuleId.EXIT_ZERO_IN_TEST, RuleId.CI_FORCE_GREEN, RuleId.UNREASONED_ALLOW})
_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")

def _run_scan_with_context(
    diff_text: str, *, base_ref: str | None = None, head_ref: str | None = None, repo_dir: Path | None = None,
    base_sources: Mapping[str, str] | None = None, head_sources: Mapping[str, str] | None = None,
    policy: CloudPolicyBundle | None = None, preset: str = "standard",
) -> tuple[ScanReport, set[str]]:
    """Parse diff_text, run deterministic rules, and return loaded policy paths."""
    if preset not in _PRESETS: raise ValueError(f"invalid preset: {preset!r}")
    root, files, report = repo_dir or Path.cwd(), parse_unified_diff(diff_text), ScanReport()
    policy_sources: dict[str, str] = dict(head_sources or {})
    moves: tuple[list, list, list, list] = ([], [], [], [])
    ad_ctx: tuple[list, list, set[str]] = ([], [], set())
    tree_cache: dict[tuple[str, str], list[str] | None] = {}
    for df in files:
        report.files_scanned += 1
        if df.is_binary or not _needs_source(df, policy): continue
        old_src, new_src, errs, skipped = _resolve_sources(df, base_ref, head_ref, root, base_sources, head_sources)
        report.errors.extend(errs)
        if df.new_path and df.status != "deleted" and new_src is not None: policy_sources[df.new_path] = new_src
        if not errs and not skipped: _scan_file(df, old_src, new_src, report, moves, autouse_ruled_out=df.status != "deleted" and bool(df.old_path and df.new_path) and _is_py_file(df.old_path) and _is_py_file(df.new_path) and _is_test_file(df.old_path) and _is_test_file(df.new_path) and _pytest_autouse_ruled_out([df.old_path, df.new_path], base_ref, head_ref, root, base_sources, head_sources, tree_cache), preset=preset, ad_ctx=ad_ctx)
    _resolve_cross_file_moves(report, moves[0], moves[1], preset=preset, allow_deleted=ad_ctx[0], deleted_paths=ad_ctx[2])
    _resolve_cross_file_moves(report, moves[2], moves[3], preset=preset, allow_deleted=ad_ctx[1], deleted_paths=ad_ctx[2], is_ts=True)
    if policy is not None:
        if head_ref is not None:
            norm_loaded = {_norm_rel(k) for k in policy_sources}
            touched_old = {_norm_rel(f.old_path) for f in files if f.old_path and f.status != "copied" and f.old_path != f.new_path}
            touched_new = {_norm_rel(f.new_path) for f in files if f.new_path}
            for raw_p in policy.pinned_test_hashes:
                norm_p = _norm_rel(raw_p)
                if norm_p not in norm_loaded and norm_p not in touched_old and norm_p not in touched_new:
                    try:
                        text, note = _read_git_file(root, head_ref, norm_p)
                        if text is not None: policy_sources[norm_p] = text
                        elif note: report.errors.append(f"{norm_p}: {note}")
                    except (RuntimeError, ValueError) as exc: report.errors.append(f"{norm_p}: {exc}")
        report.findings.extend(evaluate_holdout_policy(files, policy, file_sources=policy_sources))
    report.findings.sort(key=lambda f: (f.path, f.line, f.rule_id.value, f.symbol))
    return report, {_norm_rel(k) for k in policy_sources}
def run_scan(
    diff_text: str, *, base_ref: str | None = None, head_ref: str | None = None, repo_dir: Path | None = None,
    base_sources: Mapping[str, str] | None = None, head_sources: Mapping[str, str] | None = None,
    policy: CloudPolicyBundle | None = None, preset: str = "standard",
) -> ScanReport:
    """Parse diff_text and run all applicable AssertGate deterministic rule packs."""
    return _run_scan_with_context(diff_text, base_ref=base_ref, head_ref=head_ref, repo_dir=repo_dir, base_sources=base_sources, head_sources=head_sources, policy=policy, preset=preset)[0]

def _esc_data(val: str) -> str: return val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
def _esc_prop(val: str) -> str: return _esc_data(val).replace(":", "%3A").replace(",", "%2C")
def _esc_md(val: str) -> str: return val.replace("|", "\\|").replace("\r", " ").replace("\n", " ")

def format_report(report: ScanReport, fmt: str) -> str:
    """Render a ScanReport as check annotations, json, sarif, or markdown."""
    if fmt == "json": return json.dumps(report.to_dict(), indent=2)
    if fmt == "sarif":
        rules = {f.rule_id.value: {"id": f.rule_id.value, "shortDescription": {"text": f.rule_id.value.replace("_", " ")}} for f in report.findings}
        results = []
        for f in report.findings:
            item: dict[str, object] = {"ruleId": f.rule_id.value, "level": _SARIF_LEVEL[f.severity], "message": {"text": f.message}}
            if f.path:
                phys: dict[str, object] = {"artifactLocation": {"uri": f.path}}
                if f.line > 0: phys["region"] = {"startLine": f.line}
                item["locations"] = [{"physicalLocation": phys}]
            results.append(item)
        driver: dict[str, object] = {"name": "assertgate", "version": __version__, "rules": list(rules.values())}
        inv: dict[str, object] = {"executionSuccessful": not report.errors}
        if report.errors:
            driver["notifications"] = [{"id": "assertgate_error", "shortDescription": {"text": "assertgate scan error"}}]
            inv["toolExecutionNotifications"] = [{"descriptor": {"id": "assertgate_error"}, "level": "error", "message": {"text": err}} for err in report.errors]
        return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": driver}, "invocations": [inv], "results": results}]}, indent=2)
    if fmt == "markdown":
        lines = ["### AssertGate check summary", "", f"Files scanned: `{report.files_scanned}` | Flags: `{len(report.findings)}` | Errors: `{len(report.errors)}`", ""]
        if report.findings:
            lines.extend(["| Severity | Rule | Location | Message |", "| --- | --- | --- | --- |"])
            lines.extend(f"| {f.severity.value} | `{f.rule_id.value}` | `{_esc_md(f.path)}:{f.line}` | {_esc_md(f.message)} |" if f.path and f.line > 0 else f"| {f.severity.value} | `{f.rule_id.value}` | `{_esc_md(f.path or '<pr>')}` | {_esc_md(f.message)} |" for f in report.findings)
        lines.extend(f"- Error: {_esc_md(err)}" for err in report.errors)
        return "\n".join(lines)
    out = [f"::{_CHECK_CMD[f.severity]} {','.join([f'title={_esc_prop(f.rule_id.value)}', *([f'file={_esc_prop(f.path)}'] if f.path else []), *([f'line={f.line}'] if f.line > 0 else [])])}::{_esc_data(f.message)}" for f in report.findings]
    out.extend(f"::error title=assertgate_error::{_esc_data(err)}" for err in report.errors)
    return "\n".join(out) if out else f"assertgate: scanned {report.files_scanned} files, 0 flags"

def _critic_findings(verdict: CriticVerdict) -> list[Finding]:
    return [Finding(RuleId.CRITIC_CLAIM, Severity.ERROR if c.status == ClaimStatus.CONTRADICTED else Severity.WARNING, c.path or "<pr>", c.line or 0, f"{c.status.value}: {c.claim} ({c.evidence})", "claim_vs_diff_critic") for c in verdict.claims if c.status != ClaimStatus.VERIFIED]
def _rule_summary(report: ScanReport, diff_text: str, policy: CloudPolicyBundle | None, loaded_paths: set[str], verdict: CriticVerdict | None) -> dict[str, int | str]:
    summary: dict[str, int | str] = {"diff_sha256": hashlib.sha256(diff_text.encode("utf-8")).hexdigest(), "findings": len(report.findings), "mock_only": sum(1 for f in report.findings if f.rule_id in _MOCK_RULES), "tampering": sum(1 for f in report.findings if f.rule_id in _TAMPER_RULES), "src_backdoors": sum(1 for f in report.findings if f.rule_id == RuleId.SRC_TEST_BACKDOOR), "policy_violations": sum(1 for f in report.findings if f.rule_id == RuleId.POLICY_VIOLATION)}
    if policy is not None and policy.pinned_test_hashes:
        norm_pinned = {_norm_rel(k) for k in policy.pinned_test_hashes}
        failed = {_norm_rel(f.path) for f in report.findings if f.rule_id == RuleId.POLICY_VIOLATION and f.symbol == "pinned_test_hashes"} & norm_pinned
        summary["pinned_test_hashes_failed"], summary["pinned_test_hashes_verified"] = len(failed), len((norm_pinned & loaded_paths) - failed)
    if verdict is not None: summary.update(verdict.to_summary_counts())
    return summary
def _resolve_head_sha(repo_dir: Path, head_ref: str | None) -> str:
    if not head_ref: raise ValueError("posting a cloud receipt requires --head resolving to a commit SHA")
    if _SHA_RE.fullmatch(head_ref): return head_ref
    sha = _git_bytes(repo_dir, ["rev-parse", _safe_git_ref(head_ref)]).decode("utf-8", "replace").strip()
    if not _SHA_RE.fullmatch(sha): raise ValueError(f"resolved --head is not a hex commit SHA: {sha!r}")
    return sha
def _should_fail(report: ScanReport, fail_on: str) -> bool:
    return bool(report.errors) or (fail_on != "none" and any(_SEVERITY_RANK[f.severity.value] >= _SEVERITY_RANK[fail_on] for f in report.findings))

def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 (clean/report-only) or 1 (flagged/error)."""
    ap = argparse.ArgumentParser(prog="assertgate", description="Deterministic PR check that flags deleted, skipped, weakened, or mocked-out tests.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--base", help="Base git ref (e.g. origin/main or commit SHA).")
    ap.add_argument("--head", help="Head git ref (e.g. HEAD or commit SHA).")
    ap.add_argument("--diff-file", help="Path to unified diff file (overrides git diff).")
    ap.add_argument("--repo-dir", default=".", help="Git repository directory (default: .).")
    ap.add_argument("--policy-file", help="Path to local holdout policy JSON file.")
    ap.add_argument("--replay-base-tests", help="Run untouched base-branch tests against PR head src/ using this command.")
    ap.add_argument("--replay-results-file", help="Path to precomputed replay-base-tests JSON results.")
    ap.add_argument("--cloud-url", help="Optional AssertGate Cloud API base URL (uses ASSERTGATE_API_KEY env).")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""), help="Repository slug for cloud policy/receipt calls.")
    ap.add_argument("--pr-number", type=int, help="PR number; when set with --cloud-url, uploads a hash-only receipt.")
    ap.add_argument("--fail-mode", choices=("closed", "open"), default="closed", help="Behavior on retryable cloud/critic outages.")
    ap.add_argument("--enable-critic", action="store_true", help="Run Claim-vs-Diff critic (uses ASSERTGATE_CRITIC_API_KEY env).")
    ap.add_argument("--pr-title", default="", help="PR title for --enable-critic.")
    ap.add_argument("--pr-body-file", help="Path to file containing PR body for --enable-critic.")
    ap.add_argument("--critic-endpoint", default=os.environ.get("ASSERTGATE_CRITIC_ENDPOINT", ""), help="Critic HTTP endpoint URL.")
    ap.add_argument("--critic-model", default=os.environ.get("ASSERTGATE_CRITIC_MODEL", ""), help="Critic model identifier.")
    ap.add_argument("--format", choices=("check", "json", "sarif", "markdown"), default="check", dest="fmt")
    ap.add_argument("--preset", choices=("standard", "strict"), default="standard", help="Rule preset: standard (warns on replaced deleted tests, conditional skip_added, and empty catch/except swallowing in src) or strict (errors on all deleted tests, conditional skip_added, and empty catch/except swallowing in src).")
    ap.add_argument("--fail-on", choices=("error", "warning", "info", "none"), default="error")
    args = ap.parse_args(argv)
    repo_dir, cloud_key = Path(args.repo_dir), os.environ.get("ASSERTGATE_API_KEY", "")
    try:
        if args.policy_file and args.cloud_url: raise ValueError("use either --policy-file or --cloud-url, not both")
        if args.replay_base_tests and args.replay_results_file: raise ValueError("use either --replay-base-tests or --replay-results-file, not both")
        if args.replay_base_tests and not (args.base and args.head): raise ValueError("--replay-base-tests requires --base and --head")
        if args.cloud_url:
            if not args.repo or not cloud_key: raise ValueError("--cloud-url requires --repo (or GITHUB_REPOSITORY) and ASSERTGATE_API_KEY")
            policy = fetch_holdout_policy(args.cloud_url, cloud_key, args.repo, fail_mode=args.fail_mode)
            if policy is None: print("assertgate: warning: cloud policy unavailable (fail-mode=open)", file=sys.stderr)
        else: policy = parse_policy_bundle(json.loads(Path(args.policy_file).read_text("utf-8"))) if args.policy_file else None
        if args.diff_file: diff_text = Path(args.diff_file).read_text("utf-8")
        elif args.base and args.head: diff_text = _git_bytes(repo_dir, ["-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", _safe_git_ref(args.base), _safe_git_ref(args.head), "--"]).decode("utf-8", "replace")
        else: ap.error("provide --diff-file or both --base and --head")
        report, loaded_paths = _run_scan_with_context(diff_text, base_ref=args.base, head_ref=args.head, repo_dir=repo_dir, policy=policy, preset=args.preset)
        if args.replay_results_file:
            rd = json.loads(Path(args.replay_results_file).read_text("utf-8"))
            report.findings.extend(Finding(RuleId(f["rule_id"]), Severity(f["severity"]), f["path"], int(f["line"]), f["message"], f.get("symbol", "")) for f in rd.get("findings", []))
            report.errors.extend(str(e) for e in rd.get("errors", []))
            if rd.get("note"): print(f"assertgate: replay-base-tests skipped: {rd['note']}", file=sys.stderr)
        elif args.replay_base_tests:
            r_findings, r_errors, r_note = replay_base_tests(repo_dir, args.base, args.head, args.replay_base_tests, is_test_file_fn=_is_test_file)
            report.findings.extend(r_findings); report.errors.extend(r_errors)
            if r_note: print(f"assertgate: replay-base-tests skipped: {r_note}", file=sys.stderr)
        verdict: CriticVerdict | None = None
        if args.enable_critic:
            critic_key = os.environ.get("ASSERTGATE_CRITIC_API_KEY", "")
            if not args.critic_endpoint or not args.critic_model or not critic_key: raise ValueError("--enable-critic requires --critic-endpoint, --critic-model, and ASSERTGATE_CRITIC_API_KEY")
            pr_body = Path(args.pr_body_file).read_text("utf-8") if args.pr_body_file else ""
            try:
                result = run_claim_vs_diff_critic(args.pr_title, pr_body, diff_text, args.critic_endpoint, critic_key, args.critic_model)
                if not result.claims:
                    has_claims = bool(args.pr_title.strip() or pr_body.strip())
                    raise CriticError("returned no evaluated claims" if has_claims else "no PR claims provided", status=200 if has_claims else None, retryable=False)
                verdict = result; report.findings.extend(_critic_findings(verdict))
            except CriticError as exc:
                if args.fail_mode == "open" and exc.retryable: print(f"assertgate: warning: critic unavailable ({exc})", file=sys.stderr)
                else: report.errors.append(f"critic: {exc}")
        report.findings.sort(key=lambda f: (f.path, f.line, f.rule_id.value, f.symbol))
        failed = _should_fail(report, args.fail_on)
        if args.cloud_url and args.pr_number is not None:
            status = "fail" if failed else ("warn" if report.findings else "pass")
            payload = build_receipt_payload(args.repo, args.pr_number, _resolve_head_sha(repo_dir, args.head), status, _rule_summary(report, diff_text, policy, loaded_paths, verdict))
            try:
                if post_signed_receipt(args.cloud_url, cloud_key, payload, fail_mode=args.fail_mode) is None: print("assertgate: warning: cloud receipt upload skipped (fail-mode=open)", file=sys.stderr)
            except CloudClientError as exc: report.errors.append(f"cloud receipt: {exc}"); failed = True
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"::error title=assertgate_error::{_esc_data(str(exc))}" if args.fmt == "check" else f"assertgate: {exc}", file=sys.stderr)
        return 1
    print(format_report(report, args.fmt))
    return 1 if failed else 0

if __name__ == "__main__": raise SystemExit(main())
