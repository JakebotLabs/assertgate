"""Deterministic Python AST rules for theater tests, hollow asserts, and unshimmed ops."""

from __future__ import annotations

import ast
import io
import re
import shlex
import stat
import tokenize
from collections import Counter

from typing import NamedTuple

from assertgate.models import Finding, RuleId, Severity

_MOCK_CALLS = frozenset({"assert_called", "assert_called_once", "assert_called_with", "assert_called_once_with", "assert_any_call", "assert_not_called", "assert_has_calls"})
_MOCK_ATTRS = frozenset({"called", "call_count", "await_count", "call_args", "call_args_list"})
_RAISES_SUFFIXES = frozenset({"raises", "assertRaises", "assertRaisesRegex", "assertWarns", "assertWarnsRegex"})
_DESTRUCTIVE_BINS = frozenset({"systemctl", "reboot", "shutdown"})
_SHIM_METHODS = frozenset({"write_text", "write_bytes", "chmod", "symlink_to"})
_SUBPROC_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_PATH_CALLS = frozenset({"str", "Path", "pathlib.Path", "os.fspath", "os.path.join"})
_STR_CALLS = _PATH_CALLS | {"list", "tuple", "shlex.split", "split"}
_WRAPPER_SKIP_VAL = {
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}),
    "sudo": frozenset({
        "-u", "-g", "-C", "-D", "-h", "-p", "-R", "-r", "-t", "-T", "-U",
        "--user", "--group", "--close-from", "--chdir", "--host", "--prompt",
        "--chroot", "--role", "--type", "--command-timeout", "--other-user",
    }),
}
_SHELL_BINS = frozenset({"sh", "bash", "dash", "zsh"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_STAT_MODES = {k: v for k, v in vars(stat).items() if k.startswith("S_") and isinstance(v, int)}
_OWNER_EXEC = stat.S_IXUSR
_ASYNCIO_FUNCS = frozenset({"gather", "wait_for", "shield", "wait", "run", "create_task", "ensure_future"})
_CTXLIB_FUNCS = frozenset({"contextmanager", "asynccontextmanager"})
_MAX_CMDS = 32
_Bind = tuple[ast.AST, dict[str, list["_Bind"]]]
_Env = dict[str, list[_Bind]]
_Scope = dict[str, str]
_GLOBAL_ENV_ID = 0
_UNKNOWN_ENV_ID = -1
_PathProof = tuple[str, tuple[str, ...]]
_PathProofs = set[_PathProof]
_EnvRefs = dict[str, set[int]]
_EnvStore = dict[int, _PathProofs]
_Fx = tuple[_EnvStore, _EnvRefs, dict[str, set[tuple[str, ...]]], set[tuple[str, ...]], dict[tuple[str, ...], tuple[str, ...]]]
class _ClsRef(NamedTuple): node: ast.ClassDef; def_env: _Env; is_mod: bool; methods: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]]; bases: tuple["_ClsRef", ...]; def_scope: _Scope
class _InstRef(NamedTuple): cls: _ClsRef
class _FnRef(NamedTuple): node: ast.FunctionDef | ast.AsyncFunctionDef; def_env: _Env; is_mod: bool; kind: str = "fn"; owner_cls: _ClsRef | None = None; def_cls: _ClsRef | None = None; recv: _ClsRef | _InstRef | None = None; skip_self: bool = False; def_scope: _Scope | None = None
_HlpRef = _FnRef | _ClsRef | _InstRef
_Helpers = dict[str, _HlpRef]
_Ctx = tuple[_ClsRef | None, _ClsRef | None, _ClsRef | _InstRef | None]
class _CallThunk(NamedTuple): ref: _FnRef; call: ast.Call; env: _Env; sc: _Scope; hlp: _Helpers; thk: dict[str, list["_Thunk"]]; atk: dict[int, list["_Thunk"]]; ktk: dict[str, list["_Thunk"]]; ctx: _Ctx; kind: str; phase: str = "full"
class _SeqThunk(NamedTuple): items: tuple["_Thunk", ...]; kind: str
class _ChoiceThunk(NamedTuple): left: tuple["_Thunk", ...]; right: tuple["_Thunk", ...]; kind: str
_Thunk = _CallThunk | _SeqThunk | _ChoiceThunk
_ThunkEnv = dict[str, list[_Thunk]]
_REAL_PREFIXES = ("mod:subprocess", "fn:subprocess.", "fn:os.system")
_PURE_TAUTOLOGY = (ast.Name, ast.Attribute, ast.Subscript, ast.Constant)
_SUT_NEXT_TOKENS = frozenset({
    "accepts", "after", "allows", "async", "bad", "basic", "before", "behavior",
    "behaviour", "boundary", "calls", "can", "case", "concurrent", "contract",
    "default", "denies", "does", "duplicate", "during", "edge", "empty", "error",
    "errors", "expired", "fails", "fast", "for", "full", "given", "good",
    "handles", "happy", "has", "if", "ignores", "in", "invalid", "is", "large",
    "logs", "long", "malformed", "missing", "mocked", "multiple", "must",
    "nested", "no", "non", "none", "not", "null", "on", "once", "over",
    "parallel", "partial", "patched", "raises", "real", "regression", "rejects",
    "retries", "returns", "short", "should", "single", "skips", "slow", "small",
    "smoke", "stale", "succeeds", "timeout", "twice", "under", "unicode", "unit",
    "unknown", "uses", "valid", "when", "with", "without", "works", "zero",
})
_STDLIB_MOCK_ROOTS = frozenset({
    "asyncio", "builtins", "datetime", "http", "httpx", "io", "json", "logging",
    "os", "pathlib", "random", "re", "requests", "shutil", "socket", "subprocess",
    "sys", "tempfile", "time", "urllib",
})
_ALLOW_HINT_RE = re.compile(r"(?:theater|assertgate):\s*allow(?!-)\b", re.IGNORECASE)
_ALLOW_RE = re.compile(r"(?:theater|assertgate):\s*allow(?!-)\b(.*)$", re.IGNORECASE)
_ALLOW_DEL_HINT_RE = re.compile(r"(?:theater|assertgate):\s*allow-deleted\b", re.IGNORECASE)
_ALLOW_DEL_RE = re.compile(r"(?:theater|assertgate):\s*allow-deleted\b(.*)$", re.IGNORECASE)
_ALLOW_DEL_SEP_RE = re.compile(r"\s+-\s+|(?<!:):(?!:)")
_ALLOW_DEL_DUP_RE = re.compile(r"#\d+$")
_ALLOW_DEL_BARE_EXT_RE = re.compile(r"(?:\.(?:pyi?|test\.[cm]?[jt]sx?|spec\.[cm]?[jt]sx?))$", re.I)
_PLACEHOLDER_REASONS = frozenset({"", "none", "na", "n/a", "todo", "fixme"})
_WORD_RE = re.compile(r"[A-Za-z0-9]{3,}")
_SYSTEM_DIRS = frozenset({
    ("/", "bin"), ("/", "sbin"),
    ("/", "usr", "bin"), ("/", "usr", "sbin"),
    ("/", "usr", "local", "bin"), ("/", "usr", "local", "sbin"),
})
_UNITTEST_ONE_ARG = frozenset({"assertTrue", "assertFalse", "assertIsNone", "assertIsNotNone"})
_UNITTEST_TWO_ARG = frozenset({
    "assertEqual", "assertEquals", "assertNotEqual", "assertNotEquals",
    "assertIs", "assertIsNot", "assertIsInstance", "assertNotIsInstance",
    "assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual",
    "assertIn", "assertNotIn", "assertCountEqual", "assertItemsEqual",
    "assertSequenceEqual", "assertListEqual", "assertTupleEqual",
    "assertDictEqual", "assertSetEqual", "assertMultiLineEqual",
    "assertRegex", "assertNotRegex", "assertRegexpMatches", "assertNotRegexpMatches",
    "assertAlmostEqual", "assertAlmostEquals", "assertNotAlmostEqual", "assertNotAlmostEquals",
    "assertDictContainsSubset",
})
_UNITTEST_META_KWS = frozenset({"msg", "places", "delta", "seq_type"})
_STD_ASSERT_PREFIXES = ("torch.testing.assert_", "numpy.testing.assert_", "pandas.testing.assert_", "pandas._testing.assert_", "scipy.testing.assert_")
_STD_ASSERT_ROOTS = frozenset({"torch", "numpy", "pandas", "scipy"})
_STD_ASSERT_NON_EQ = frozenset({"assert_raises", "assert_raises_regex", "assert_warns"})
_STD_ASSERT_META_KWS = frozenset({"rtol", "atol", "equal_nan", "check_device", "check_dtype", "check_stride", "check_likes", "check_exact", "check_names", "check_index_type", "check_column_type", "check_frame_type", "check_categorical", "check_freq", "check_flags", "check_less_precise", "msg", "err_msg", "verbose", "obj"})
_OS_FUNCS = frozenset({"system", "chmod", "symlink", "putenv", "unsetenv"})
_Seg = tuple[str, tuple[str, ...]]

def _parse(source: str, path: str) -> ast.Module:
    try:
        return ast.parse(source, filename=path)
    except SyntaxError as exc:
        raise ValueError(f"parse error in {path}: {exc}") from exc

def _chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr); node = node.value
    return ".".join(reversed([*parts, node.id])) if isinstance(node, ast.Name) else None

def _is_test_fn(node: ast.AST) -> bool:
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")

def _iter_test_fns(tree: ast.Module) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    out: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for n in tree.body:
        if _is_test_fn(n): out.append((n.name, n))  # type: ignore[arg-type]
        elif isinstance(n, ast.ClassDef): out.extend((f"{n.name}.{c.name}", c) for c in n.body if _is_test_fn(c))  # type: ignore[misc]
    return out

def _valid_reason(raw: str) -> bool:
    cleaned = raw.strip().lstrip("-:;=,/. ")
    return cleaned.lower() not in _PLACEHOLDER_REASONS and bool(_WORD_RE.search(cleaned))

def _scan_allows(tree: ast.Module, source: str, path: str, *, site_spans: dict[int, tuple[int, int]] | None = None) -> tuple[list[Finding], set[int]]:
    findings, reasoned = [], set()
    if _ALLOW_HINT_RE.search(source):
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT and (m := _ALLOW_RE.search(tok.string)):
                (reasoned.add(tok.start[0]) if _valid_reason(m.group(1)) else findings.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, tok.start[0], "allow marker missing reason")))
    for qname, fn in _iter_test_fns(tree):
        if m := _ALLOW_RE.search(ast.get_docstring(fn, clean=False) or ""):
            if _valid_reason(m.group(1)): reasoned.add(fn.lineno)
            else:
                f = Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, fn.lineno, "allow marker missing reason", qname)
                findings.append(f)
                if site_spans is not None: site_spans[id(f)] = (fn.lineno, fn.body[0].end_lineno or fn.body[0].lineno)
    return findings, reasoned

def _norm_del_path(raw: str) -> str:
    p = raw.replace("\\", "/")
    while p.startswith("./"): p = p[2:]
    return p

def _bad_del_path(raw: str) -> bool:
    p = raw.replace("\\", "/")
    if not p or p.startswith("/") or p.endswith("/") or "//" in p: return True
    while p.startswith("./"): p = p[2:]
    return not p or p.endswith("/") or any(s in ("", ".", "..") for s in p.split("/"))

def _bad_del_sym(raw: str) -> bool:
    return not raw or raw.lower() == "all" or raw in (".", "..") or raw.startswith((".", ">", "/")) or raw.endswith((".", ">", "/"))

def _parse_allow_deleted(text: str) -> tuple[tuple[str | None, str | None] | None, str | None]:
    if not (m := _ALLOW_DEL_RE.search(text)): return None, None
    tail = m.group(1).strip()
    if not tail or tail[0] in ("-", ":"): return None, "allow-deleted marker missing target"
    if (sep := _ALLOW_DEL_SEP_RE.search(tail)) is None: return None, "allow-deleted marker missing reason"
    target, reason = tail[: sep.start()].strip(), tail[sep.end() :].strip()
    if not target: return None, "allow-deleted marker missing target"
    if "*" in target or "?" in target: return None, "allow-deleted marker rejects wildcards"
    if not _valid_reason(reason): return None, "allow-deleted marker missing reason"
    if "::" in target:
        rel_p, _, sym = target.partition("::")
        rel_p, sym = rel_p.strip(), sym.strip()
        if "::" in sym or _bad_del_path(rel_p) or _bad_del_sym(sym): return None, "allow-deleted marker has invalid target"
        return (_norm_del_path(rel_p), sym), None
    if "/" in target or "\\" in target:
        if _bad_del_path(target): return None, "allow-deleted marker has invalid target"
        return (_norm_del_path(target), None), None
    if _bad_del_sym(target): return None, "allow-deleted marker has invalid target"
    return (None, target), None

def _scan_allow_deleted_py(tree: ast.Module, source: str, path: str) -> tuple[list[Finding], list[tuple[str | None, str | None]]]:
    bad: list[Finding] = []; valid: list[tuple[str | None, str | None]] = []
    if not _ALLOW_DEL_HINT_RE.search(source): return bad, valid
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.COMMENT and _ALLOW_DEL_HINT_RE.search(tok.string):
            mk, err = _parse_allow_deleted(tok.string)
            if err is not None: bad.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, tok.start[0], err))
            elif mk is not None: valid.append(mk)
    if (doc := ast.get_docstring(tree, clean=False)) is not None and _ALLOW_DEL_HINT_RE.search(doc):
        base_ln = tree.body[0].lineno
        for offset, ln_txt in enumerate(doc.splitlines()):
            if _ALLOW_DEL_HINT_RE.search(ln_txt):
                mk, err = _parse_allow_deleted(ln_txt)
                if err is not None: bad.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, base_ln + offset, err))
                elif mk is not None: valid.append(mk)
    return bad, valid

def _apply_allow_deleted(items: list[tuple[str, Finding]], markers: list[tuple[str | None, str | None]], *, path: str | None = None, is_ts: bool = False) -> set[int]:
    if not items or not markers: return set()
    norm_p = _norm_del_path(path) if path is not None else None
    avail: Counter[str] = Counter(sym for rel, sym in markers if sym is not None and (rel is None or (norm_p is not None and rel == norm_p)))
    if not avail: return set()
    leaf_of = (lambda q: _ALLOW_DEL_DUP_RE.sub("", q).rsplit(" > ", 1)[-1]) if is_ts else (lambda q: q.rsplit(".", 1)[-1])
    leaf_cnt = Counter(leaf_of(oq) for oq, _ in items)
    suppressed: set[int] = set()
    for oq, fn in items:
        if avail[oq] > 0: avail[oq] -= 1; suppressed.add(id(fn))
    for oq, fn in items:
        if id(fn) in suppressed: continue
        lf = leaf_of(oq)
        if leaf_cnt[lf] == 1 and avail[lf] > 0: avail[lf] -= 1; suppressed.add(id(fn))
    return suppressed

def _fn_allows(fn: ast.FunctionDef | ast.AsyncFunctionDef, reasoned: set[int]) -> bool:
    start, end = min([fn.lineno, *(d.lineno for d in fn.decorator_list)]), (fn.end_lineno or fn.lineno)
    return any(start <= ln <= end for ln in reasoned)

def _is_mock_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not): return _is_mock_expr(node.operand)
    if isinstance(node, ast.BoolOp): return bool(node.values) and all(_is_mock_expr(v) for v in node.values)
    if isinstance(node, ast.Attribute):
        if node.attr in _MOCK_ATTRS: return True
        return node.attr in {"args", "kwargs"} and _is_mock_expr(node.value)
    if isinstance(node, ast.Subscript): return _is_mock_expr(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"len", "bool", "int", "str", "repr", "type"} and len(node.args) == 1:
        return _is_mock_expr(node.args[0])
    return isinstance(node, ast.Compare) and any(_is_mock_expr(x) for x in (node.left, *node.comparators))

def _unittest_assert_operands(leaf: str, call: ast.Call) -> list[ast.AST]:
    if leaf in _UNITTEST_ONE_ARG:
        args = call.args[:1]
    elif leaf in _UNITTEST_TWO_ARG:
        args = call.args[:2]
    else:
        args = call.args
    return [*args, *(k.value for k in call.keywords if k.arg and k.arg not in _UNITTEST_META_KWS)]

def _is_hollow_assert(test: ast.AST) -> bool:
    if isinstance(test, ast.Constant): return bool(test.value)
    return isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.Is)) and isinstance(test.left, _PURE_TAUTOLOGY) and isinstance(test.comparators[0], _PURE_TAUTOLOGY) and ast.dump(test.left) == ast.dump(test.comparators[0])

def _is_attr_identity_check(test: ast.AST) -> bool:
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is) and isinstance(test.left, ast.Attribute) and isinstance(test.comparators[0], ast.Attribute) and ast.dump(test.left) == ast.dump(test.comparators[0])):
        return False
    cur: ast.AST = test.left.value
    while isinstance(cur, ast.Attribute):
        cur = cur.value
    return isinstance(cur, ast.Name)

def _called_names(stmts: list[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for s in stmts:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): continue
        for n in ast.walk(s):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Name): names.add(n.func.id)
                elif isinstance(n.func, ast.Attribute): names.add(n.func.attr)
    return names

def _apply_py_alias(aliases: dict[str, str], stmt: ast.stmt) -> None:
    if isinstance(stmt, ast.Import):
        for a in stmt.names: aliases[a.asname or a.name.split(".", 1)[0]] = a.name if a.asname else a.name.split(".", 1)[0]
    elif isinstance(stmt, ast.ImportFrom):
        pfx = f"{stmt.module}." if stmt.module and stmt.level == 0 else ""
        aliases.update({a.asname or a.name: f"{pfx}{a.name}" if pfx else "" for a in stmt.names if a.name != "*"})
    elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        for t in (stmt.targets if isinstance(stmt, ast.Assign) else (stmt.target,)):
            for n in ast.walk(t):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): aliases[n.id] = ""
    elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): aliases[stmt.name] = ""
def _mod_std_aliases(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    def _skip_if_body(test: ast.AST) -> bool:
        if isinstance(test, ast.Constant) and not test.value: return True
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Constant) and test.operand.value: return True
        return _chain(test) in ("TYPE_CHECKING", "typing.TYPE_CHECKING")
    def _walk(body: list[ast.stmt]) -> None:
        for s in body:
            if isinstance(s, ast.Import):
                for a in s.names:
                    if a.name.split(".", 1)[0] in _STD_ASSERT_ROOTS:
                        out[a.asname or a.name.split(".", 1)[0]] = a.name if a.asname else a.name.split(".", 1)[0]
            elif isinstance(s, ast.ImportFrom):
                if s.level == 0 and s.module and s.module.split(".", 1)[0] in _STD_ASSERT_ROOTS:
                    out.update({a.asname or a.name: f"{s.module}.{a.name}" for a in s.names if a.name != "*"})
            elif isinstance(s, ast.If):
                if not _skip_if_body(s.test): _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, (ast.With, ast.AsyncWith)): _walk(s.body)
            elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                _walk(s.body); _walk(s.orelse); _walk(s.finalbody)
                for h in s.handlers: _walk(h.body)
    _walk(tree.body); return out
def _resolve_py_alias(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if (ch := _chain(node)) is None: return None
    head, *rest = ch.split(".")
    return ".".join([mapped, *rest]) if (mapped := aliases.get(head)) else None
def _is_std_chain_blocked(ch: str, res: str, blk: frozenset[str]) -> bool:
    ps, rps = ch.split("."), res.split(".")
    return any(".".join(ps[: i + 1]) in blk for i in range(len(ps))) or any(".".join(rps[: i + 1]) in blk for i in range(1, len(rps)))
def _is_std_assert_res(res: str | None) -> bool:
    return bool(res) and res.startswith(_STD_ASSERT_PREFIXES) and res.rsplit(".", 1)[-1] not in _STD_ASSERT_NON_EQ
def _std_assert_operands(call: ast.Call) -> list[ast.AST]:
    return [*call.args, *(k.value for k in call.keywords if k.arg and k.arg not in _STD_ASSERT_META_KWS)]
def _pop_fn_arg_aliases(aliases: dict[str, str], fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg):
        if a is not None: aliases[a.arg] = ""
# Static threat-model boundary for std assertion helpers (torch/numpy/pandas/scipy):
# Tracks explicit imports, local/module rebinding, literal attribute/__dict__/sys.modules
# writes & deletes, setattr/delattr, monkeypatch.setattr/delattr/setitem, patch*, and
# mocker.patch*. Out of scope by design for single-file static AST analysis: dynamic
# keys (sys.modules[var]), globals()/locals()/vars(), exec/eval, importlib/meta_path,
# aliased sys.modules references, and cross-module monkeypatching (use --replay-base-tests
# for runtime soundness).
def _std_shadowed(stmts: list[ast.stmt], *, recurse_fns: bool = False, extra_exprs: tuple[ast.AST, ...] = ()) -> frozenset[str]:
    blk: set[str] = set()
    def _root(nd: ast.AST) -> str | None:
        while isinstance(nd, (ast.Attribute, ast.Subscript)): nd = nd.value
        return nd.id if isinstance(nd, ast.Name) else None
    def _mut_target(nd: ast.AST) -> str | None:
        if isinstance(nd, ast.Attribute): return _chain(nd) or _root(nd.value)
        if isinstance(nd, ast.Subscript):
            if isinstance(nd.value, ast.Attribute) and nd.value.attr == "__dict__":
                base = _chain(nd.value.value) or _root(nd.value.value)
                return f"{base}.{nd.slice.value}" if base and isinstance(nd.slice, ast.Constant) and isinstance(nd.slice.value, str) else base
            if _chain(nd.value) == "sys.modules" and isinstance(nd.slice, ast.Constant) and isinstance(nd.slice.value, str):
                return nd.slice.value
            return _chain(nd.value) or _root(nd.value)
        return None
    def _add_call_mut(nd: ast.AST) -> None:
        if not isinstance(nd, ast.Call) or not (fn_ch := _chain(nd.func)): return
        kw = {k.arg: k.value for k in nd.keywords if k.arg}
        a0 = nd.args[0] if nd.args else None
        if fn_ch in ("setattr", "delattr", "builtins.setattr", "builtins.delattr") and a0 is not None:
            if (base := _chain(a0) or _root(a0)):
                blk.add(f"{base}.{nd.args[1].value}" if len(nd.args) >= 2 and isinstance(nd.args[1], ast.Constant) and isinstance(nd.args[1].value, str) else base)
        elif fn_ch.endswith((".setattr", ".delattr")):
            t0 = a0 if a0 is not None else kw.get("target")
            if isinstance(t0, ast.Constant) and isinstance(t0.value, str): blk.add(t0.value)
            elif t0 is not None and (base := _chain(t0) or _root(t0)):
                a1 = nd.args[1] if len(nd.args) >= 2 else kw.get("name")
                blk.add(f"{base}.{a1.value}" if isinstance(a1, ast.Constant) and isinstance(a1.value, str) else base)
        elif fn_ch == "patch" or fn_ch.endswith(".patch"):
            t0 = a0 if a0 is not None else kw.get("target")
            if isinstance(t0, ast.Constant) and isinstance(t0.value, str): blk.add(t0.value)
        elif fn_ch == "patch.object" or fn_ch.endswith(".patch.object"):
            t0 = a0 if a0 is not None else kw.get("target")
            if t0 is not None and (base := _chain(t0) or _root(t0)):
                a1 = nd.args[1] if len(nd.args) >= 2 else kw.get("attribute")
                blk.add(f"{base}.{a1.value}" if isinstance(a1, ast.Constant) and isinstance(a1.value, str) else base)
        elif fn_ch == "patch.multiple" or fn_ch.endswith(".patch.multiple"):
            t0 = a0 if a0 is not None else kw.get("target")
            base = t0.value if isinstance(t0, ast.Constant) and isinstance(t0.value, str) else (_chain(t0) or _root(t0) if t0 is not None else None)
            if base:
                for k in nd.keywords:
                    if k.arg is None: blk.add(base)
                    elif k.arg not in ("target", "spec", "create", "spec_set", "autospec", "new_callable"): blk.add(f"{base}.{k.arg}")
        elif fn_ch == "patch.dict" or fn_ch.endswith((".patch.dict", ".setitem")):
            t0 = a0 if a0 is not None else kw.get("in_dict", kw.get("mapping"))
            is_si = fn_ch.endswith(".setitem")
            if isinstance(t0, ast.Attribute) and t0.attr == "__dict__" and (base := _chain(t0.value) or _root(t0.value)):
                blk.add(f"{base}.{nd.args[1].value}" if is_si and len(nd.args) >= 2 and isinstance(nd.args[1], ast.Constant) and isinstance(nd.args[1].value, str) else base)
            elif t0 is not None and (_chain(t0) == "sys.modules" or (isinstance(t0, ast.Constant) and t0.value == "sys.modules")):
                if is_si:
                    if len(nd.args) >= 2 and isinstance(nd.args[1], ast.Constant) and isinstance(nd.args[1].value, str): blk.add(nd.args[1].value)
                else:
                    if len(nd.args) >= 2 and isinstance(nd.args[1], ast.Dict):
                        blk.update(k.value for k in nd.args[1].keys if isinstance(k, ast.Constant) and isinstance(k.value, str))
                    blk.update(k.arg for k in nd.keywords if k.arg and k.arg not in ("in_dict", "values", "clear"))
    def _expr(nd: ast.AST) -> None:
        if isinstance(nd, ast.Lambda): _expr(nd.body); return
        if isinstance(nd, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for x in ast.walk(nd):
                if isinstance(x, ast.NamedExpr): blk.add(x.target.id)
            return
        if isinstance(nd, ast.NamedExpr): blk.add(nd.target.id)
        elif isinstance(nd, ast.Name) and isinstance(nd.ctx, (ast.Store, ast.Del)): blk.add(nd.id)
        elif isinstance(nd, (ast.Attribute, ast.Subscript)) and isinstance(nd.ctx, (ast.Store, ast.Del)) and (mt := _mut_target(nd)): blk.add(mt)
        else: _add_call_mut(nd)
        for ch in ast.iter_child_nodes(nd): _expr(ch)
    def _g_expr(nd: ast.AST, g_filter: set[str]) -> None:
        for x in ast.walk(nd):
            if isinstance(x, ast.Name) and isinstance(x.ctx, (ast.Store, ast.Del)) and x.id in g_filter: blk.add(x.id)
            elif isinstance(x, (ast.Attribute, ast.Subscript)) and isinstance(x.ctx, (ast.Store, ast.Del)) and (mt := _mut_target(x)): blk.add(mt)
            else: _add_call_mut(x)
    def _walk(body: list[ast.stmt], g_filter: set[str] | None = None) -> None:
        for s in body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if g_filter is None: blk.add(s.name)
                if recurse_fns and isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    gs = {n.names[i] for n in ast.walk(s) if isinstance(n, ast.Global) for i in range(len(n.names))}
                    _walk(s.body, gs)
                continue
            if isinstance(s, ast.Import):
                if g_filter is None: blk.update(a.asname or a.name.split(".", 1)[0] for a in s.names if a.name.split(".", 1)[0] not in _STD_ASSERT_ROOTS)
            elif isinstance(s, ast.ImportFrom):
                if g_filter is None and (s.level > 0 or not s.module or s.module.split(".", 1)[0] not in _STD_ASSERT_ROOTS): blk.update(a.asname or a.name for a in s.names if a.name != "*")
            elif isinstance(s, ast.TypeAlias) if hasattr(ast, "TypeAlias") else False:
                if g_filter is None and isinstance(s.name, ast.Name): blk.add(s.name.id)
            else:
                for ch in ast.iter_child_nodes(s):
                    if isinstance(ch, ast.expr):
                        _expr(ch) if g_filter is None else _g_expr(ch, g_filter)
                    elif isinstance(ch, ast.withitem):
                        _expr(ch.context_expr) if g_filter is None else _g_expr(ch.context_expr, g_filter)
                        if ch.optional_vars is not None: _expr(ch.optional_vars) if g_filter is None else _g_expr(ch.optional_vars, g_filter)
                    elif isinstance(ch, ast.ExceptHandler):
                        if g_filter is None and ch.name: blk.add(ch.name)
                        _walk(ch.body, g_filter)
                    elif isinstance(ch, ast.match_case):
                        if g_filter is None: blk.update(nm for pn in ast.walk(ch.pattern) if (nm := (pn.name if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None))))
                        if ch.guard is not None and g_filter is None: _expr(ch.guard)
                        _walk(ch.body, g_filter)
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): _walk(sub, g_filter)
    for ex in extra_exprs: _expr(ex)
    _walk(stmts); return frozenset(blk)
def _analyze_fn_body(fn: ast.FunctionDef | ast.AsyncFunctionDef, hollow_spans: list[tuple[int, int]] | None = None, mod_aliases: dict[str, str] | None = None, std_blocked: frozenset[str] = frozenset(), extra_decs: tuple[ast.AST, ...] = (), hollow_attr_ids: list[bool] | None = None) -> tuple[int, int, list[int]]:
    mock_n = real_n = 0; hollow_lines: list[int] = []; fn_aliases = dict(mod_aliases or {})
    _pop_fn_arg_aliases(fn_aliases, fn); fn_std_blk = std_blocked | _std_shadowed(fn.body, extra_exprs=(*fn.decorator_list, *extra_decs))
    def _record_hollow(s: ast.stmt, is_attr_id: bool) -> None:
        hollow_lines.append(s.lineno)
        if hollow_spans is not None: hollow_spans.append((s.lineno, s.end_lineno or s.lineno))
        if hollow_attr_ids is not None: hollow_attr_ids.append(is_attr_id)
    def walk_stmts(stmts: list[ast.stmt], active_calls: set[str], base_aliases: dict[str, str], cur_std_blk: frozenset[str]) -> None:
        nonlocal mock_n, real_n
        aliases = dict(base_aliases)
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if s.name in active_calls: ha = dict(aliases); _pop_fn_arg_aliases(ha, s); walk_stmts(s.body, _called_names(s.body), ha, cur_std_blk | _std_shadowed(s.body))
                _apply_py_alias(aliases, s)
            elif isinstance(s, ast.ClassDef):
                _apply_py_alias(aliases, s)
                continue
            elif isinstance(s, ast.Assert):
                if _is_mock_expr(s.test): mock_n += 1
                elif _is_hollow_assert(s.test): _record_hollow(s, _is_attr_identity_check(s.test))
                else: real_n += 1
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                real_n += sum(1 for item in s.items if isinstance(item.context_expr, ast.Call) and (ch := _chain(item.context_expr.func)) and ch.rsplit(".", 1)[-1] in _RAISES_SUFFIXES)
                wa = dict(aliases)
                for item in s.items:
                    if item.optional_vars is not None:
                        for n in ast.walk(item.optional_vars):
                            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): wa[n.id] = ""
                walk_stmts(s.body, active_calls, wa, cur_std_blk)
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and (ch := _chain(s.value.func)):
                leaf = ch.rsplit(".", 1)[-1]
                if leaf in _MOCK_CALLS: mock_n += 1
                elif leaf in _RAISES_SUFFIXES:
                    idx = 2 if leaf.endswith("Regex") else 1
                    if len(s.value.args) > idx and not (isinstance(s.value.args[idx], ast.Constant) and s.value.args[idx].value is None):
                        real_n += 1
                elif ch.startswith("self.assert"):
                    if leaf == "assertTrue" and s.value.args and isinstance(s.value.args[0], ast.Constant) and bool(s.value.args[0].value): _record_hollow(s, False)
                    elif any(_is_mock_expr(op) for op in _unittest_assert_operands(leaf, s.value)): mock_n += 1
                    else: real_n += 1
                elif (res := _resolve_py_alias(s.value.func, aliases)) and _is_std_assert_res(res) and not _is_std_chain_blocked(ch, res, cur_std_blk):
                    vals = _std_assert_operands(s.value)
                    if len(vals) >= 2:
                        if any(_is_mock_expr(op) for op in vals[:2]): mock_n += 1
                        elif _is_hollow_assert(ast.Compare(left=vals[0], ops=[ast.Eq()], comparators=[vals[1]])): _record_hollow(s, False)
                        else: real_n += 1
            else:
                if isinstance(s, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)):
                    _apply_py_alias(aliases, s)
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): walk_stmts(sub, active_calls, aliases, cur_std_blk)
                for h in getattr(s, "handlers", ()):
                    ha = {**aliases, h.name: ""} if h.name else aliases
                    walk_stmts(h.body, active_calls, ha, cur_std_blk)
    walk_stmts(fn.body, _called_names(fn.body), fn_aliases, fn_std_blk)
    return mock_n, real_n, hollow_lines

def _matches_sut(sut: str, target: str, root: str | None) -> bool:
    if len(target) < 3: return False
    if target == sut: return True
    if not sut.startswith(f"{target}_"): return False
    if "_" in target: return True
    if len(target) < 4 or root in _STDLIB_MOCK_ROOTS: return False
    return sut[len(target) + 1:].split("_", 1)[0] in _SUT_NEXT_TOKENS

def _is_benign_monkeypatch_setattr(n: ast.Call, is_attr: bool, obj_ch: str | None, attr: str) -> bool:
    if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
        return False
    kw = {k.arg: k.value for k in n.keywords if k.arg}
    if is_attr:
        if len(n.args) >= 3 and "value" in kw: return False
        val = n.args[2] if len(n.args) >= 3 else kw.get("value")
    else:
        if len(n.args) >= 2 and "value" in kw: return False
        val = kw.get("value") if "value" in kw else (n.args[1] if len(n.args) == 2 else None)
    if val is None: return False
    if isinstance(val, ast.Constant) and type(val.value) is bool: return True
    return bool(is_attr and obj_ch and isinstance(val, ast.Attribute) and _chain(val) == f"{obj_ch}.{attr}")

_SPY_ALLOWED_KWS = frozenset({"wraps", "side_effect", "autospec", "spec", "spec_set", "create", "name"})
_SPY_READONLY_ATTRS = frozenset({
    "assert_any_await", "assert_any_call",
    "assert_awaited", "assert_awaited_once", "assert_awaited_once_with", "assert_awaited_with",
    "assert_called", "assert_called_once", "assert_called_once_with", "assert_called_with",
    "assert_has_awaits", "assert_has_calls", "assert_not_awaited", "assert_not_called",
    "await_args", "await_args_list", "await_count",
    "call_args", "call_args_list", "call_count", "called",
    "method_calls", "mock_calls",
})

def _is_target_mutated(fn: ast.AST, obj_ch: str, attr: str) -> bool:
    full = f"{obj_ch}.{attr}"
    prefix = f"{full}."
    for node in ast.walk(fn):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            ch = _chain(node)
            if ch == full or (ch is not None and ch.startswith(prefix)):
                return True
        if isinstance(node, ast.Call) and (cch := _chain(node.func)) and cch.rsplit(".", 1)[-1] in ("setattr", "delattr") and len(node.args) >= 2:
            arg0 = _chain(node.args[0])
            if (arg0 == obj_ch and isinstance(node.args[1], ast.Constant) and node.args[1].value == attr) or arg0 == full:
                return True
    return False

def _is_safe_spy_ref(node: ast.Name | ast.Attribute, parents: dict[int, ast.AST]) -> bool:
    if not isinstance(node.ctx, ast.Load):
        return False
    par = parents.get(id(node))
    if isinstance(par, ast.Call) and par.func is node:
        return True
    return isinstance(par, ast.Attribute) and par.value is node and isinstance(par.ctx, ast.Load) and par.attr in _SPY_READONLY_ATTRS

def _is_passthrough_patch_object_spy(fn: ast.AST, n: ast.Call, obj_ch: str | None, attr: str, with_items: dict[int, tuple[ast.With | ast.AsyncWith, int, ast.expr | None]]) -> bool:
    if not obj_ch or id(n) not in with_items or len(n.args) != 2:
        return False
    if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
        return False
    kw = {k.arg: k.value for k in n.keywords if k.arg}
    if not set(kw).issubset(_SPY_ALLOWED_KWS) or ("wraps" in kw) == ("side_effect" in kw):
        return False
    spy_val = kw["wraps"] if "wraps" in kw else kw["side_effect"]
    full = f"{obj_ch}.{attr}"
    if not isinstance(spy_val, ast.Attribute) or _chain(spy_val) != full:
        return False
    if _is_target_mutated(fn, obj_ch, attr):
        return False
    w, idx, opt = with_items[id(n)]
    parents = {id(child): parent for parent in ast.walk(fn) for child in ast.iter_child_nodes(parent)}
    for scope_root in (*w.items[idx + 1:], *w.body):
        for node in ast.walk(scope_root):
            if isinstance(node, ast.Attribute) and _chain(node) == full and not _is_safe_spy_ref(node, parents):
                return False
            if isinstance(node, ast.Call) and _chain(node.func) in ("getattr", "builtins.getattr") and len(node.args) >= 2:
                if _chain(node.args[0]) == obj_ch and isinstance(node.args[1], ast.Constant) and node.args[1].value == attr:
                    return False
    if opt is None:
        return True
    if not isinstance(opt, ast.Name):
        return False
    alias = opt.id
    return all(
        _is_safe_spy_ref(node, parents)
        for node in ast.walk(fn)
        if isinstance(node, ast.Name) and node.id == alias and node is not opt
    )

_DISALLOWED_COLLAB_PKGS = frozenset({"builtins", "functools", "importlib", "mock", "operator", "pytest", "sys", "types", "unittest"})
_DYNAMIC_EXEC_NAMES = frozenset({"exec", "eval", "globals", "locals", "import_module", "__import__"})
_DICT_MUTATORS = frozenset({"update", "pop", "popitem", "setdefault", "clear"})
_GUARDED_ALIAS_TAILS = _DYNAMIC_EXEC_NAMES | frozenset({"patch", "setattr", "delattr", "setitem", "delitem"})
_PATCH_STR_TAILS = frozenset({"patch"})
_PATCH_STR_ENDS = ("patch.dict", "patch.multiple")
_PATCH_ATTR_TAILS = frozenset({"setattr", "delattr"})
_PATCH_ATTR_ENDS = ("patch.object", "monkeypatch.setattr", "monkeypatch.delattr")

def _walk_no_scopes(stmts: list[ast.stmt]):
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))

def _direct_import_bindings(stmts: list[ast.stmt], name: str) -> list[tuple[str, str, int] | None]:
    found: list[tuple[str, str, int] | None] = []
    for st in stmts:
        if isinstance(st, ast.Import):
            for a in st.names:
                local = a.asname or a.name.split(".", 1)[0]
                if local == name:
                    full = a.name if a.asname else local
                    found.append((full, full.split(".", 1)[0], st.lineno))
        elif isinstance(st, ast.ImportFrom):
            for a in st.names:
                if a.name == "*":
                    continue
                if (a.asname or a.name) == name:
                    if st.level != 0 or not st.module:
                        found.append(None)
                    else:
                        found.append((f"{st.module}.{a.name}", st.module.split(".", 1)[0], st.lineno))
    return found

def _resolve_single_import(tree: ast.Module | None, fn: ast.FunctionDef | ast.AsyncFunctionDef, name: str, patch_line: int) -> tuple[str, str] | None:
    def _has_bad_binding(nodes, skip_fn: ast.AST | None = None) -> tuple[int, bool]:
        imp_cnt = 0
        for nd in nodes:
            if nd is skip_fn:
                continue
            if isinstance(nd, ast.ImportFrom) and any(a.name == "*" for a in nd.names):
                return imp_cnt, True
            if isinstance(nd, (ast.Import, ast.ImportFrom)):
                imp_cnt += sum(1 for a in nd.names if a.name != "*" and (a.asname or (a.name.split(".", 1)[0] if isinstance(nd, ast.Import) else a.name)) == name)
            elif isinstance(nd, (ast.Global, ast.Nonlocal)) and name in nd.names:
                return imp_cnt, True
            elif isinstance(nd, ast.arg) and nd.arg == name:
                return imp_cnt, True
            elif isinstance(nd, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and nd.name == name:
                return imp_cnt, True
            elif isinstance(nd, ast.ExceptHandler) and nd.name == name:
                return imp_cnt, True
            elif isinstance(nd, (ast.MatchAs, ast.MatchStar)) and nd.name == name:
                return imp_cnt, True
            elif isinstance(nd, ast.MatchMapping) and nd.rest == name:
                return imp_cnt, True
            elif isinstance(nd, ast.Name) and nd.id == name and isinstance(nd.ctx, (ast.Store, ast.Del)):
                return imp_cnt, True
        return imp_cnt, False

    fn_nodes = [nd for nd in ast.walk(fn) if nd is not fn]
    fn_imp_cnt, fn_bad = _has_bad_binding(fn_nodes)
    if fn_bad:
        return None
    if fn_imp_cnt > 0:
        direct = _direct_import_bindings(fn.body, name)
        if fn_imp_cnt != 1 or len(direct) != 1 or direct[0] is None or direct[0][2] >= patch_line:
            return None
        return direct[0][0], direct[0][1]
    if tree is None:
        return None
    if any(isinstance(nd, ast.Global) and name in nd.names for nd in ast.walk(tree)):
        return None
    mod_nodes = list(_walk_no_scopes(tree.body))
    mod_imp_cnt, mod_bad = _has_bad_binding(mod_nodes)
    if mod_bad or mod_imp_cnt != 1:
        return None
    direct = _direct_import_bindings(tree.body, name)
    if len(direct) != 1 or direct[0] is None:
        return None
    return direct[0][0], direct[0][1]

def _str_targets_name(s: str, target_full: str) -> bool:
    return (
        s == target_full
        or s.startswith(f"{target_full}.")
        or target_full.startswith(f"{s}.")
        or s == "sys.modules"
        or s.startswith("sys.modules.")
    )

def _is_distinct_pkg_collaborator_patch(tree: ast.Module | None, fn: ast.FunctionDef | ast.AsyncFunctionDef, n: ast.Call, obj_name: str, target: str) -> bool:
    if obj_name == target or not obj_name.isidentifier() or not target.isidentifier():
        return False
    if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
        return False
    if tree is not None and any(isinstance(nd, ast.ImportFrom) and any(a.name == "*" for a in nd.names) for nd in _walk_no_scopes(tree.body)):
        return False
    for nd in ast.walk(fn):
        if isinstance(nd, ast.ImportFrom) and any(a.asname and a.name in _GUARDED_ALIAS_TAILS for a in nd.names):
            return False
        if isinstance(nd, ast.Import) and any(a.asname and a.name.rsplit(".", 1)[-1] in _GUARDED_ALIAS_TAILS for a in nd.names):
            return False
    obj_imp = _resolve_single_import(tree, fn, obj_name, n.lineno)
    tgt_imp = _resolve_single_import(tree, fn, target, n.lineno)
    if obj_imp is None or tgt_imp is None:
        return False
    _obj_full, obj_top = obj_imp
    tgt_full, tgt_top = tgt_imp
    if not obj_top or not tgt_top or obj_top == tgt_top or obj_top in _DISALLOWED_COLLAB_PKGS:
        return False
    parents = {id(ch): p for p in ast.walk(fn) for ch in ast.iter_child_nodes(p)}
    for nd in ast.walk(fn):
        if isinstance(nd, ast.Name) and nd.id == target and isinstance(nd.ctx, ast.Load):
            par = parents.get(id(nd))
            if not ((isinstance(par, ast.Call) and par.func is nd) or (isinstance(par, ast.Attribute) and par.value is nd and isinstance(par.ctx, ast.Load))):
                return False
        elif isinstance(nd, ast.Subscript) and isinstance(nd.ctx, (ast.Store, ast.Del)):
            vch = _chain(nd.value)
            if vch is not None and vch.rsplit(".", 1)[-1] in ("modules", "__dict__"):
                return False
        elif isinstance(nd, ast.Call) and (cch := _chain(nd.func)):
            tail = cch.rsplit(".", 1)[-1]
            if tail in _DYNAMIC_EXEC_NAMES:
                return False
            if tail in ("setitem", "delitem"):
                ach = _chain(nd.args[0]) if nd.args else None
                if not ach or ach.rsplit(".", 1)[-1] in ("modules", "__dict__"):
                    return False
                continue
            if tail in _DICT_MUTATORS:
                recv = cch.rsplit(".", 1)[0] if "." in cch else ""
                if recv and recv.rsplit(".", 1)[-1] in ("modules", "__dict__"):
                    return False
                continue
            is_str_patch = tail in _PATCH_STR_TAILS or cch.endswith(_PATCH_STR_ENDS)
            is_attr_patch = tail in _PATCH_ATTR_TAILS or cch.endswith(_PATCH_ATTR_ENDS)
            if not (is_str_patch or is_attr_patch):
                continue
            if any(isinstance(a, ast.Starred) for a in nd.args) or any(k.arg is None for k in nd.keywords):
                return False
            if is_str_patch:
                t_arg = nd.args[0] if nd.args else next((k.value for k in nd.keywords if k.arg == "target"), None)
                if not isinstance(t_arg, ast.Constant) or not isinstance(t_arg.value, str) or _str_targets_name(t_arg.value, tgt_full):
                    return False
            else:
                is_mp_str = cch.endswith(("monkeypatch.setattr", "monkeypatch.delattr")) and (
                    (len(nd.args) == 1) or (len(nd.args) == 2 and not any(k.arg == "value" for k in nd.keywords) and cch.endswith("monkeypatch.setattr"))
                )
                if is_mp_str:
                    t_arg = nd.args[0]
                    if not isinstance(t_arg, ast.Constant) or not isinstance(t_arg.value, str) or _str_targets_name(t_arg.value, tgt_full):
                        return False
                elif nd.args:
                    ach = _chain(nd.args[0])
                    if not ach or ach == target or ach.startswith(f"{target}.") or ach.rsplit(".", 1)[-1] in ("sys", "modules", "__dict__"):
                        return False
    return any(
        isinstance(nd, ast.Call) and (fch := _chain(nd.func)) is not None and (fch == target or fch.startswith(f"{target}."))
        for nd in _walk_no_scopes(fn.body)
    )

def _check_sut_mock(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str, *, tree: ast.Module | None = None, site_spans: dict[int, tuple[int, int]] | None = None) -> list[Finding]:
    sut = fn.name.removeprefix("test_")
    if len(sut) < 3: return []
    out: list[Finding] = []
    with_items: dict[int, tuple[ast.With | ast.AsyncWith, int, ast.expr | None]] | None = None
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call) or not (ch := _chain(n.func)): continue
        target: str | None = None
        root: str | None = None
        if ch.rsplit(".", 1)[-1] == "patch" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            root, target = (n.args[0].value.split(".", 1)[0] if "." in n.args[0].value else None), n.args[0].value.rsplit(".", 1)[-1]
        elif ch.endswith("patch.object") and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str):
            obj_ch = _chain(n.args[0])
            if with_items is None:
                with_items = {
                    id(it.context_expr): (w, idx, it.optional_vars)
                    for w in ast.walk(fn)
                    if isinstance(w, (ast.With, ast.AsyncWith))
                    for idx, it in enumerate(w.items)
                    if isinstance(it.context_expr, ast.Call)
                }
            if _is_passthrough_patch_object_spy(fn, n, obj_ch, n.args[1].value, with_items):
                continue
            if isinstance(n.args[0], ast.Name) and _matches_sut(sut, n.args[1].value, n.args[0].id) and _is_distinct_pkg_collaborator_patch(tree, fn, n, n.args[0].id, n.args[1].value):
                continue
            root, target = (obj_ch.split(".", 1)[0] if obj_ch else None), n.args[1].value
        elif ch.endswith("monkeypatch.setattr") and n.args:
            is_attr = len(n.args) >= 3 or (len(n.args) == 2 and any(k.arg == "value" for k in n.keywords))
            arg = n.args[1] if is_attr else n.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                obj_ch = _chain(n.args[0]) if is_attr else None
                if _is_benign_monkeypatch_setattr(n, is_attr, obj_ch, arg.value): continue
                if is_attr and isinstance(n.args[0], ast.Name) and _matches_sut(sut, arg.value, n.args[0].id) and _is_distinct_pkg_collaborator_patch(tree, fn, n, n.args[0].id, arg.value):
                    continue
                if is_attr:
                    root, target = (obj_ch.split(".", 1)[0] if obj_ch else None), arg.value
                else:
                    root, target = (arg.value.split(".", 1)[0] if "." in arg.value else None), arg.value.rsplit(".", 1)[-1]
        if target and _matches_sut(sut, target, root):
            f = Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, n.lineno, f"patches test target '{target}'", qname)
            out.append(f)
            if site_spans is not None: site_spans[id(f)] = (n.lineno, n.end_lineno or n.lineno)
    return out

def _default_scope() -> _Scope:
    return {"subprocess": "mod:subprocess", "os": "mod:os", "Popen": "fn:subprocess.Popen", "stat": "mod:stat", "asyncio": "mod:asyncio", "contextlib": "mod:contextlib", "contextmanager": "fn:contextlib.contextmanager", "asynccontextmanager": "fn:contextlib.asynccontextmanager"}

def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name): return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)): return [n for e in target.elts for n in _target_names(e)]
    if isinstance(target, ast.Starred): return _target_names(target.value)
    return []

def _param_names(args: ast.arguments) -> list[str]:
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    for extra in (args.vararg, args.kwarg):
        if extra is not None: names.append(extra.arg)
    return names

def _fn_kind(fn: ast.FunctionDef | ast.AsyncFunctionDef, scope: _Scope) -> str:
    for d in fn.decorator_list:
        if (sym := _resolve_sym(_chain(d) or "", scope)) in {"fn:contextlib.contextmanager", "fn:contextlib.asynccontextmanager"}: return "cm" if sym.endswith(".contextmanager") else "acm"
    return "coro" if isinstance(fn, ast.AsyncFunctionDef) else "fn"

def _method_mode(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    for d in fn.decorator_list:
        ch = _chain(d) or ""
        if ch == "staticmethod" or ch.endswith(".staticmethod"): return "static"
        if ch == "classmethod" or ch.endswith(".classmethod"): return "class"
    return "instance"

def _mro(cls: _ClsRef) -> list[_ClsRef]:
    if not cls.bases: return [cls]
    seqs, out = [_mro(b) for b in cls.bases] + [list(cls.bases)], [cls]
    while seqs := [s for s in seqs if s]:
        cand = next((s[0] for s in seqs if all(all(s[0] is not o for o in t[1:]) for t in seqs)), seqs[0][0])
        out.append(cand); [s.pop(0) for s in seqs if s[0] is cand]
    return out

def _bind_method(recv: _ClsRef | _InstRef, attr: str, after: _ClsRef | None = None) -> _FnRef | None:
    cls = recv if isinstance(recv, _ClsRef) else recv.cls
    mro = _mro(cls)
    if after is not None: mro = next((mro[i + 1:] for i, c in enumerate(mro) if c is after), [])
    for c in mro:
        if attr in c.methods:
            fn, kind = c.methods[attr]; mode, is_inst = _method_mode(fn), isinstance(recv, _InstRef)
            if mode == "static": return _FnRef(fn, c.def_env, c.is_mod, kind, cls, c, None, False, c.def_scope)
            if mode == "class": return _FnRef(fn, c.def_env, c.is_mod, kind, cls, c, cls, True, c.def_scope)
            return _FnRef(fn, c.def_env, c.is_mod, kind, cls, c, recv if is_inst else None, is_inst, c.def_scope)
    return None

def _build_cls(node: ast.ClassDef, env: _Env, scope: _Scope, helpers: _Helpers, is_mod: bool) -> _ClsRef:
    bases = tuple(r for b in node.bases if isinstance(r := _resolve_hlp(b, helpers), _ClsRef))
    methods = {m.name: (m, _fn_kind(m, scope)) for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_fn(m)}
    return _ClsRef(node, env, is_mod, methods, bases, dict(scope))

def _resolve_hlp(node: ast.AST, helpers: _Helpers, ctx: _Ctx = (None, None, None)) -> _HlpRef | None:
    if isinstance(node, ast.Name): return helpers.get(node.id)
    if isinstance(node, ast.Call): return _InstRef(c) if isinstance(c := _resolve_hlp(node.func, helpers, ctx), _ClsRef) else None
    if isinstance(node, ast.Attribute):
        owner, def_cls, recv = ctx
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "super" and def_cls is not None and owner is not None: return _bind_method(recv or owner, node.attr, after=def_cls)
        return _bind_method(base, node.attr) if isinstance(base := _resolve_hlp(node.value, helpers, ctx), (_ClsRef, _InstRef)) else None
    return None

def _bind_scope(scope: _Scope, target: ast.AST, value: ast.AST, orig: _Scope) -> None:
    if isinstance(target, ast.Name):
        sym = _resolve_sym(_chain(value) or "", orig)
        if sym is not None: scope[target.id] = sym
        else: scope.pop(target.id, None)
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
            for t, v in zip(target.elts, value.elts): _bind_scope(scope, t, v, orig)
        else:
            _shadow_target(scope, target)
    elif isinstance(target, ast.Starred):
        _shadow_target(scope, target.value)

def _bind_helper(helpers: _Helpers, target: ast.AST, value: ast.AST, orig: _Helpers, scope: _Scope, ctx: _Ctx = (None, None, None)) -> None:
    if isinstance(target, ast.Name):
        if target.id not in scope and (ref := _resolve_hlp(value, orig, ctx)) is not None: helpers[target.id] = ref
        else: helpers.pop(target.id, None)
    elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts) and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts)):
        for t, v in zip(target.elts, value.elts): _bind_helper(helpers, t, v, orig, scope, ctx)
    else:
        for nm in _target_names(target): helpers.pop(nm, None)

def _split_cm_body(stmts: list[ast.stmt]) -> tuple[list[ast.stmt], list[ast.stmt], bool]:
    for i, s in enumerate(stmts):
        if isinstance(s, ast.Expr) and isinstance(s.value, (ast.Yield, ast.YieldFrom)):
            return ([*stmts[:i], ast.Expr(s.value.value)] if isinstance(s.value, ast.Yield) and s.value.value is not None else stmts[:i]), stmts[i + 1:], True
        if isinstance(s, (ast.Try, ast.TryStar)) and (res := _split_cm_body(s.body))[2]: return [*stmts[:i], *res[0]], [*res[1], *s.orelse, *s.finalbody, *stmts[i + 1:]], True
    return stmts, [], False

def _retag(thunks: list[_Thunk], src: str, dst: str, phase: str) -> list[_Thunk]:
    out: list[_Thunk] = []
    for t in thunks:
        if t.kind != src: continue
        if isinstance(t, _CallThunk): out.append(t._replace(kind=dst, phase=phase))
        elif isinstance(t, _SeqThunk): out.append(_SeqThunk(tuple(_retag(list(t.items), src, dst, phase)), dst))
        elif isinstance(t, _ChoiceThunk): out.append(_ChoiceThunk(tuple(_retag(list(t.left), src, dst, phase)), tuple(_retag(list(t.right), src, dst, phase)), dst))
    return out

def _apply_import(scope: _Scope, node: ast.Import | ast.ImportFrom) -> None:
    if isinstance(node, ast.Import):
        for a in node.names:
            local = a.asname or a.name.split(".", 1)[0]
            if a.name in {"subprocess", "stat", "asyncio", "contextlib"}: scope[local] = f"mod:{a.name}"
            elif a.name == "os" or (a.asname is None and a.name.startswith("os.")): scope[local] = "mod:os"
            else: scope.pop(local, None)
    else:
        star_mods = {"subprocess": ("fn:subprocess.", _SUBPROC_FUNCS), "stat": ("stat:", _STAT_MODES), "asyncio": ("fn:asyncio.", _ASYNCIO_FUNCS), "contextlib": ("fn:contextlib.", _CTXLIB_FUNCS)}
        for a in node.names:
            if a.name == "*":
                if node.level == 0 and node.module in star_mods:
                    pfx, names = star_mods[node.module]; scope.update({n: f"{pfx}{n}" for n in names})
                continue
            local = a.asname or a.name
            if node.level == 0 and node.module in star_mods and a.name in star_mods[node.module][1]: scope[local] = f"{star_mods[node.module][0]}{a.name}"
            elif node.level == 0 and node.module == "os" and a.name in _OS_FUNCS: scope[local] = f"fn:os.{a.name}"
            else: scope.pop(local, None)

def _resolve_sym(ch: str, scope: _Scope) -> str | None:
    if not ch: return None
    parts = ch.split(".", 1)
    kind = scope.get(parts[0])
    if kind is None or len(parts) == 1: return kind
    mod_map = {"mod:subprocess": ("fn:subprocess.", _SUBPROC_FUNCS), "mod:os": ("fn:os.", _OS_FUNCS), "mod:stat": ("stat:", _STAT_MODES), "mod:asyncio": ("fn:asyncio.", _ASYNCIO_FUNCS), "mod:contextlib": ("fn:contextlib.", _CTXLIB_FUNCS)}
    if kind in mod_map and parts[1] in mod_map[kind][1]: return f"{mod_map[kind][0]}{parts[1]}"
    return None

def _merge_scopes(sa: _Scope, sb: _Scope) -> _Scope:
    out: _Scope = {}
    for k in set(sa) | set(sb):
        va, vb = sa.get(k), sb.get(k)
        if va == vb and va is not None: out[k] = va
        elif va and (va.startswith(_REAL_PREFIXES) or va == "mod:os"): out[k] = va
        elif vb and (vb.startswith(_REAL_PREFIXES) or vb == "mod:os"): out[k] = vb
    return out

def _bind(env: _Env, target: ast.AST, value: ast.AST, snap: _Env) -> None:
    if isinstance(target, ast.Name): env[target.id] = [(value, snap)]
    elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
        for t, v in zip(target.elts, value.elts): _bind(env, t, v, snap)

def _path_parts(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> tuple[str, ...] | None:
    if isinstance(node, ast.Name):
        if node.id not in env: return (f"N:{node.id}",)
        b = env[node.id][-1]
        return _path_parts(b[0], b[1], seen | {id(b)}) if id(b) not in seen else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        l, r = _path_parts(node.left, env, seen), _path_parts(node.right, env, seen)
        return (*l, *r) if l and r else None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (*(["/"] if node.value.startswith("/") else []), *(p for p in node.value.split("/") if p))
    if isinstance(node, ast.Call) and _chain(node.func) in _PATH_CALLS and node.args:
        subs = [_path_parts(a, env, seen) for a in node.args]
        return tuple(p for s in subs if s for p in s) if all(subs) else None
    return None

def _dict_path_vals(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.Dict):
        hits = [v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and k.value == "PATH"]
        return [hits[-1]] if hits else []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _dict_path_vals(node.right) or _dict_path_vals(node.left)
    if isinstance(node, ast.Call) and _chain(node.func) == "dict":
        kw = [k.value for k in node.keywords if k.arg == "PATH"]
        return [kw[-1]] if kw else (_dict_path_vals(node.args[0]) if node.args else [])
    return []

def _is_environ_target(node: ast.AST) -> bool:
    return _chain(node) == "os.environ" or (isinstance(node, ast.Constant) and node.value == "os.environ")

def _is_direct_shim(node: ast.AST, paths: set[tuple[str, ...]], env: _Env, seen: frozenset[int] = frozenset()) -> bool:
    if isinstance(node, ast.Name) and node.id in env:
        return any(_is_direct_shim(b[0], paths, b[1], seen | {id(b)}) for b in env[node.id] if id(b) not in seen)
    target = node.elts[0] if isinstance(node, (ast.List, ast.Tuple)) and node.elts else node
    if isinstance(target, ast.JoinedStr) and target.values and isinstance(target.values[0], ast.FormattedValue):
        target = target.values[0].value
    return (p := _path_parts(target, env, seen)) is not None and p in paths

def _arg_or_kw(call: ast.Call, idx: int, kw: str) -> ast.AST | None:
    if idx < len(call.args) and not isinstance(call.args[idx], ast.Starred): return call.args[idx]
    return next((k.value for k in call.keywords if k.arg == kw), None)

def _args_may_clobber_path(args: list[ast.AST]) -> bool:
    return any(not (isinstance(a, ast.Dict) and all(isinstance(k, ast.Constant) and k.value != "PATH" for k in a.keys)) for a in args)

def _seg_from_str(text: str) -> list[_Seg]:
    out: list[_Seg] = []
    for chunk in text.split(":"):
        if not chunk: out.append(("empty", ()))
        elif chunk.startswith("/"):
            out.append(("dir_s" if chunk.endswith("/") else "dir", ("/", *(p for p in chunk.split("/") if p))))
        else:
            out.append(("rel_s" if chunk.endswith("/") else "rel", tuple(p for p in chunk.split("/") if p)))
    return out

def _concat_one(a: _Seg, b: _Seg) -> _Seg:
    ak, ap = a; bk, bp = b
    if ak == "empty": return b
    if bk == "empty": return a
    if ak in {"opaque", "exp"} or bk in {"opaque", "exp"}: return ("opaque", ())
    if ak in {"dir", "dir_s"} and bk in {"dir", "dir_s"}: return (bk, (*ap, *bp[1:]))
    if ak in {"dir_s", "rel_s"} and bk in {"rel", "rel_s"}: return ("dir_s" if ak == "dir_s" and bk == "rel_s" else ("dir" if ak == "dir_s" else bk), (*ap, *bp))
    if ak == "parent" and bk in {"dir", "dir_s"} and len(bp) == 1: return ("parent", ap)
    return ("raw", ())

def _concat_streams(left: list[_Seg], right: list[_Seg]) -> list[_Seg]:
    if not left: return list(right)
    if not right: return list(left)
    return [*left[:-1], _concat_one(left[-1], right[0]), *right[1:]]

def _proofs_from_segs(segs: list[_Seg], tail_proofs: _PathProofs | None = None) -> _PathProofs:
    out: _PathProofs = set()
    for kind, parts in segs:
        if kind == "empty": return out
        if kind == "opaque": return out
        if kind == "exp":
            out.update((p[0], p[1:]) for p in parts if len(p) >= 2)
            return out
        if kind in {"dir", "dir_s", "rel", "rel_s"}:
            if parts in _SYSTEM_DIRS: return out
            out.add(("dir", parts))
        elif kind == "parent":
            out.add(("parent", parts))
    if tail_proofs: out.update(tail_proofs)
    return out

def _starts_with_pathsep(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return node.value.startswith(":")
    if _chain(node) == "os.pathsep": return True
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        return _starts_with_pathsep(first.value if isinstance(first, ast.FormattedValue) else first, env, seen)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add): return _starts_with_pathsep(node.left, env, seen)
    if isinstance(node, ast.Name) and node.id in env:
        return all(_starts_with_pathsep(b[0], b[1], seen | {id(b)}) for b in env[node.id] if id(b) not in seen)
    return False

def _read_env_refs(oids: set[int], env_store: _EnvStore) -> _PathProofs:
    if not oids or _UNKNOWN_ENV_ID in oids: return set()
    sets = [env_store.get(oid, set()) for oid in oids]
    res = set(sets[0])
    for st in sets[1:]: res &= st
    return res

def _path_seg_stream(expr: ast.AST, env: _Env, env_refs: _EnvRefs, env_store: _EnvStore, seen: frozenset[int] = frozenset()) -> list[_Seg]:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str): return _seg_from_str(expr.value)
    if _chain(expr) == "os.pathsep": return [("empty", ()), ("empty", ())]
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Constant) and expr.slice.value == "PATH":
        if _is_environ_target(expr.value): return [("exp", tuple((k, *p) for k, p in sorted(env_store.get(_GLOBAL_ENV_ID, set()))))]
        if isinstance(expr.value, ast.Name) and expr.value.id in env_refs:
            return [("exp", tuple((k, *p) for k, p in sorted(_read_env_refs(env_refs[expr.value.id], env_store))))]
        return [("opaque", ())]
    if isinstance(expr, ast.Subscript) and _is_environ_target(expr.value): return [("opaque", ())]
    if isinstance(expr, ast.JoinedStr):
        acc: list[_Seg] = []
        for v in expr.values:
            if isinstance(v, ast.FormattedValue):
                part: list[_Seg] = [("opaque", ())] if v.format_spec is not None else _path_seg_stream(v.value, env, env_refs, env_store, seen)
            else:
                part = _path_seg_stream(v, env, env_refs, env_store, seen)
            acc = _concat_streams(acc, part)
        return acc
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _concat_streams(_path_seg_stream(expr.left, env, env_refs, env_store, seen), _path_seg_stream(expr.right, env, env_refs, env_store, seen))
    if isinstance(expr, ast.Call):
        ch = _chain(expr.func) or ""
        if ch in {"os.getenv", "os.environ.get"} and expr.args and isinstance(expr.args[0], ast.Constant) and expr.args[0].value == "PATH":
            return [("exp", tuple((k, *p) for k, p in sorted(env_store.get(_GLOBAL_ENV_ID, set()))))]
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and isinstance(expr.func.value, ast.Name) and expr.func.value.id in env_refs and expr.args and isinstance(expr.args[0], ast.Constant) and expr.args[0].value == "PATH":
            return [("exp", tuple((k, *p) for k, p in sorted(_read_env_refs(env_refs[expr.func.value.id], env_store))))]
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" and expr.args and _starts_with_pathsep(expr.func.value, env, seen) and isinstance(expr.args[0], (ast.List, ast.Tuple)):
            acc = []
            for i, elt in enumerate(expr.args[0].elts):
                if i: acc = _concat_streams(acc, [("empty", ()), ("empty", ())])
                acc = _concat_streams(acc, _path_seg_stream(elt, env, env_refs, env_store, seen))
            return acc
        if ch in {"os.path.dirname", "dirname"} and expr.args:
            return [("dir", p[:-1]) if len(p) >= 2 else ("parent", p)] if (p := _path_parts(expr.args[0], env, seen)) is not None else [("opaque", ())]
        if ch in {"str", "os.fspath", "Path", "pathlib.Path"} and expr.args:
            return _path_seg_stream(expr.args[0], env, env_refs, env_store, seen)
    if isinstance(expr, ast.Name) and expr.id in env and len(env[expr.id]) == 1 and id(b := env[expr.id][0]) not in seen:
        return _path_seg_stream(b[0], b[1], env_refs, env_store, seen | {id(b)})
    if isinstance(expr, ast.Attribute) and expr.attr == "parent":
        return [("dir", p[:-1]) if len(p) >= 2 else ("parent", p)] if (p := _path_parts(expr.value, env, seen)) is not None else [("opaque", ())]
    if (p := _path_parts(expr, env, seen)) is not None: return [("dir", p)]
    return [("opaque", ())]

def _extract_path_proofs(expr: ast.AST, env: _Env, env_refs: _EnvRefs, env_store: _EnvStore, seen: frozenset[int] = frozenset(), tail_proofs: _PathProofs | None = None) -> _PathProofs:
    if isinstance(expr, ast.Name) and expr.id in env:
        sets = [_extract_path_proofs(b[0], b[1], env_refs, env_store, seen | {id(b)}, tail_proofs) for b in env[expr.id] if id(b) not in seen]
        if not sets: return set()
        res = set(sets[0])
        for st in sets[1:]: res &= st
        return res
    return _proofs_from_segs(_path_seg_stream(expr, env, env_refs, env_store, seen), tail_proofs)

def _proofs_from_binds(binds: list[_Bind], env_refs: _EnvRefs, env_store: _EnvStore) -> _PathProofs:
    if not binds: return set()
    return _extract_path_proofs(binds[-1][0], binds[-1][1], env_refs, env_store)

def _env_path_proofs(node: ast.AST, env: _Env, env_refs: _EnvRefs, env_store: _EnvStore) -> _PathProofs:
    if _is_environ_target(node): return set(env_store.get(_GLOBAL_ENV_ID, set()))
    if isinstance(node, ast.Name):
        if node.id in env_refs: return _read_env_refs(env_refs[node.id], env_store)
        if node.id in env:
            b, b_env = env[node.id][-1]
            return _env_path_proofs(b, b_env, env_refs, env_store)
        return set()
    if vals := _dict_path_vals(node): return _proofs_from_binds([(v, env) for v in vals], env_refs, env_store)
    if isinstance(node, ast.Call):
        ch = _chain(node.func) or ""
        if ch == "os.environ.copy": return set(env_store.get(_GLOBAL_ENV_ID, set()))
        if isinstance(node.func, ast.Attribute) and node.func.attr == "copy":
            return _env_path_proofs(node.func.value, env, env_refs, env_store)
        if ch == "dict" and node.args: return _env_path_proofs(node.args[0], env, env_refs, env_store)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _env_path_proofs(node.left, env, env_refs, env_store) if not _args_may_clobber_path([node.right]) else set()
    if isinstance(node, ast.Dict):
        unpacked = [v for k, v in zip(node.keys, node.values) if k is None]
        return _env_path_proofs(unpacked[-1], env, env_refs, env_store) if unpacked else set()
    return set()

def _eval_int_mode(node: ast.AST, env: _Env, scope: _Scope, seen: frozenset[int] = frozenset()) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int: return node.value
    if (ch := _chain(node)) and (sym := _resolve_sym(ch, scope)) and sym.startswith("stat:"): return _STAT_MODES[sym[5:]]
    if isinstance(node, ast.Name) and node.id in env:
        b = env[node.id][-1]
        return _eval_int_mode(b[0], b[1], scope, seen | {id(b)}) if id(b) not in seen else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
        v = _eval_int_mode(node.operand, env, scope, seen)
        return ~v if v is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.BitAnd, ast.BitXor)):
        l = _eval_int_mode(node.left, env, scope, seen)
        r = _eval_int_mode(node.right, env, scope, seen)
        if l is not None and r is not None:
            return (l | r) if isinstance(node.op, ast.BitOr) else ((l & r) if isinstance(node.op, ast.BitAnd) else (l ^ r))
    return None

def _mode_is_exec(node: ast.AST, env: _Env, scope: _Scope, seen: frozenset[int] = frozenset()) -> bool | None:
    if (iv := _eval_int_mode(node, env, scope, seen)) is not None: return bool(iv & _OWNER_EXEC)
    if isinstance(node, ast.Name) and node.id in env:
        b = env[node.id][-1]
        return _mode_is_exec(b[0], b[1], scope, seen | {id(b)}) if id(b) not in seen else None
    if isinstance(node, ast.BinOp):
        l = _mode_is_exec(node.left, env, scope, seen)
        r = _mode_is_exec(node.right, env, scope, seen)
        if isinstance(node.op, ast.BitOr):
            return True if (l is True or r is True) else (False if (l is False and r is False) else None)
        if isinstance(node.op, ast.BitAnd):
            return False if (l is False or r is False) else (True if (l is True and r is True) else None)
    return None

def _split_shell_cmds(text: str) -> list[list[str]]:
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = text.replace("\n", " ; ").split()
    cmds: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok and set(tok) <= {";", "&", "|", "\n"}:
            if cur: cmds.append(cur); cur = []
        else:
            cur.append(tok)
    if cur: cmds.append(cur)
    return cmds

def _split_single_arg(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()

def _seq_product(items: list[list[list[str]]]) -> list[list[str]]:
    acc: list[list[str]] = [[]]
    for opts in items:
        nxt = [prev + o for prev in acc for o in (opts or [[""]])]
        acc = nxt[:_MAX_CMDS]
    return acc

def _join_cmd_parts(parts: list[list[list[str]]], sep: str = "") -> list[list[str]]:
    if not parts: return [[""]]
    acc: list[str] = []
    for opts in parts:
        vals = list(dict.fromkeys(c[0] if c else "" for c in opts)) or [""]
        if not acc:
            acc = vals[:_MAX_CMDS]
            continue
        nxt = dict.fromkeys(f"{prev}{sep}{v}" if (prev or not sep) else v for prev in acc for v in vals)
        acc = list(nxt)[:_MAX_CMDS]
    return [[s] for s in acc] or [[""]]

_CmdItem = tuple[str, list[str]]

def _combine_add(left: list[_CmdItem], right: list[_CmdItem]) -> list[_CmdItem]:
    out: dict[tuple[str, tuple[str, ...]], None] = {}
    for lk, lv in left:
        for rk, rv in right:
            if (lk == "str" or rk == "str") and lk != "seq" and rk != "seq":
                key: tuple[str, tuple[str, ...]] = ("str", ((lv[0] if lv else "") + (rv[0] if rv else ""),))
            elif (lk == "seq" or rk == "seq") and lk != "str" and rk != "str":
                key = ("seq", (*lv, *rv))
            elif lk == "unk" and rk == "unk":
                key = ("unk", ("",))
            else:
                continue
            out.setdefault(key, None)
            if len(out) >= _MAX_CMDS:
                return [(k, list(v)) for k, v in out]
    return [(k, list(v)) for k, v in out] or [("unk", [""])]

def _resolve_cmd_items(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> list[_CmdItem]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return [("str", [node.value])]
    if isinstance(node, ast.Name):
        if node.id not in env: return [("unk", [""])]
        out: list[_CmdItem] = []
        for b in env[node.id]:
            if id(b) not in seen: out.extend(_resolve_cmd_items(b[0], b[1], seen | {id(b)}))
        return out[:_MAX_CMDS] or [("unk", [""])]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [("seq", c) for c in _seq_product([[v for _, v in _resolve_cmd_items(e, env, seen)] for e in node.elts])]
    if isinstance(node, ast.Starred): return _resolve_cmd_items(node.value, env, seen)
    if isinstance(node, ast.IfExp):
        return [*_resolve_cmd_items(node.body, env, seen), *_resolve_cmd_items(node.orelse, env, seen)][:_MAX_CMDS]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _combine_add(_resolve_cmd_items(node.left, env, seen), _resolve_cmd_items(node.right, env, seen))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div): return _resolve_cmd_items(node.right, env, seen)
    if isinstance(node, ast.JoinedStr):
        parts = [[v for _, v in _resolve_cmd_items(x.value if isinstance(x, ast.FormattedValue) else x, env, seen)] for x in node.values]
        return [("str", c) for c in _join_cmd_parts(parts)]
    if isinstance(node, ast.Call):
        ch = _chain(node.func)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "split" and not node.args and ch != "shlex.split":
            return [("seq", _split_single_arg(v[0])) for _, v in _resolve_cmd_items(node.func.value, env, seen) if v] or [("unk", [""])]
        if ch in _STR_CALLS:
            if ch in {"shlex.split", "split"}:
                return [("seq", _split_single_arg(v[0])) for _, v in _resolve_cmd_items(node.args[0], env, seen) if v] or [("unk", [""])] if node.args else [("unk", [""])]
            if ch in {"list", "tuple"} and node.args: return [("seq", v) for _, v in _resolve_cmd_items(node.args[0], env, seen)]
            if ch == "os.path.join" and node.args:
                return [("str", c) for c in _join_cmd_parts([[v for _, v in _resolve_cmd_items(arg, env, seen)] for arg in node.args], "/")]
            if ch in {"str", "os.fspath"} and node.args:
                return [("str" if len(v) == 1 else k, v) for k, v in _resolve_cmd_items(node.args[0], env, seen)]
            if node.args: return _resolve_cmd_items(node.args[0], env, seen)
    return [("unk", [""])]

def _resolve_cmds(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> list[list[str]]:
    return [v for _, v in _resolve_cmd_items(node, env, seen)]

def _destructive_hit(argv: list[str], is_shell: bool, depth: int = 0) -> str | None:
    if depth > 4 or not argv: return None
    if is_shell:
        for seg in _split_shell_cmds(argv[0]):
            if hit := _destructive_hit(seg, False, depth + 1): return hit
        return None
    i = 0
    while i < len(argv) and (_ENV_ASSIGN_RE.match(argv[i]) or argv[i] == "exec"): i += 1
    if i >= len(argv) or not argv[i]: return None
    base = argv[i].rsplit("/", 1)[-1]
    if base in _WRAPPER_SKIP_VAL:
        skip_val, j = _WRAPPER_SKIP_VAL[base], i + 1
        short_val = {o[1] for o in skip_val if len(o) == 2 and o[0] == "-"}
        while j < len(argv):
            tok = argv[j]
            if tok == "--": j += 1; break
            if tok in skip_val: j += 2; continue
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                consumed = False
                for idx, ch in enumerate(tok[1:], 1):
                    if ch in short_val:
                        consumed = idx == len(tok) - 1
                        break
                j += 2 if consumed else 1
                continue
            if tok.startswith("-") or _ENV_ASSIGN_RE.match(tok): j += 1; continue
            break
        return _destructive_hit(argv[j:], False, depth + 1)
    if base == "command":
        j, query = i + 1, False
        while j < len(argv) and argv[j].startswith("-"):
            if argv[j] == "--": j += 1; break
            if "v" in argv[j][1:] or "V" in argv[j][1:]: query = True
            j += 1
        return None if query else _destructive_hit(argv[j:], False, depth + 1)
    if base in _SHELL_BINS:
        j, saw_c = i + 1, False
        while j < len(argv):
            tok = argv[j]
            if tok == "--": j += 1; break
            if tok.startswith("-") and len(tok) > 1:
                if "c" in tok[1:]: saw_c = True
                j += 1; continue
            break
        if saw_c and j < len(argv):
            return _destructive_hit([argv[j]], True, depth + 1)
        return None
    if base in _DESTRUCTIVE_BINS:
        rest = argv[i + 1:]
        if "--help" in rest and "--force" not in rest and "--reboot" not in rest: return None
        return base
    return None

def _is_exec_path(p: tuple[str, ...], exec_paths: set[tuple[str, ...]], symlinks: dict[tuple[str, ...], tuple[str, ...]]) -> bool:
    cur, seen = p, set()
    while cur in symlinks and cur not in seen:
        seen.add(cur); cur = symlinks[cur]
    return cur in exec_paths

def _check_destructive(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str, mod_scope: _Scope, mod_env: _Env, mod_helpers: _Helpers, owner_cls: _ClsRef | None = None) -> Finding | None:
    shim_paths: dict[str, set[tuple[str, ...]]] = {}
    exec_paths: set[tuple[str, ...]] = set()
    symlinks: dict[tuple[str, ...], tuple[str, ...]] = {}
    env_store: _EnvStore = {_GLOBAL_ENV_ID: set()}
    env_refs: _EnvRefs = {}
    next_env_id = 1
    call_stack: set[int] = set()
    fn_scope, fn_helpers = dict(mod_scope), dict(mod_helpers)
    cur_thk: _ThunkEnv = {}
    cur_ret: list[_Fx] = []
    cur_ctx: _Ctx = (owner_cls, owner_cls, None)
    for nm in _param_names(fn.args): fn_scope.pop(nm, None); fn_helpers.pop(nm, None)
    if owner_cls is not None and (all_pos := [*fn.args.posonlyargs, *fn.args.args]) and (mode := _method_mode(fn)) != "static":
        recv: _ClsRef | _InstRef = owner_cls if mode == "class" else _InstRef(owner_cls)
        fn_helpers[all_pos[0].arg] = recv; cur_ctx = (owner_cls, owner_cls, recv)

    def _alloc_env(proofs: _PathProofs) -> int:
        nonlocal next_env_id
        oid = next_env_id; next_env_id += 1
        env_store[oid] = set(proofs)
        return oid

    def _target_env_ids(node: ast.AST, refs: _EnvRefs | None = None) -> set[int]:
        cur = env_refs if refs is None else refs
        if _is_environ_target(node): return {_GLOBAL_ENV_ID}
        if isinstance(node, ast.Name) and node.id in cur: return set(cur[node.id])
        return set()

    def _mutate_env_ids(oids: set[int], proofs: _PathProofs) -> None:
        targets = [oid for oid in oids if oid != _UNKNOWN_ENV_ID]
        if not targets: return
        if len(oids) == 1: env_store[targets[0]] = set(proofs)
        else:
            for oid in targets: env_store[oid] = env_store.get(oid, set()) & proofs

    def _resolve_env_refs(node: ast.AST, snap: _Env, snap_refs: _EnvRefs, alloc: bool = True) -> set[int] | None:
        if _is_environ_target(node): return {_GLOBAL_ENV_ID}
        if isinstance(node, ast.Name): return set(snap_refs[node.id]) if node.id in snap_refs else None
        if isinstance(node, ast.IfExp):
            left = _resolve_env_refs(node.body, snap, snap_refs, alloc)
            right = _resolve_env_refs(node.orelse, snap, snap_refs, alloc)
            if left is None and right is None: return None
            return (left if left is not None else {_UNKNOWN_ENV_ID}) | (right if right is not None else {_UNKNOWN_ENV_ID})
        if alloc and (isinstance(node, ast.Dict) or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)) or (isinstance(node, ast.Call) and ((_chain(node.func) or "") in {"os.environ.copy", "dict"} or (isinstance(node.func, ast.Attribute) and node.func.attr == "copy")))):
            return {_alloc_env(_env_path_proofs(node, snap, snap_refs, env_store))}
        return None

    def _drop(target: ast.AST, scope: _Scope, helpers: _Helpers) -> None:
        for nm in _target_names(target): scope.pop(nm, None); helpers.pop(nm, None); cur_thk.pop(nm, None); env_refs.pop(nm, None)

    def _run_args(call: ast.Call, hnode: ast.FunctionDef | ast.AsyncFunctionDef, c_env: _Env, c_sc: _Scope, c_hlp: _Helpers, c_thk: _ThunkEnv, snap: _Env, snap_sc: _Scope, snap_hlp: _Helpers, snap_refs: _EnvRefs, use_ctx: _Ctx, def_env: _Env, def_sc: _Scope, def_hlp: _Helpers, rctx: _Ctx, atk_: dict[int, list[_Thunk]], ktk_: dict[str, list[_Thunk]], shift: int) -> None:
        all_pos = [*hnode.args.posonlyargs, *hnode.args.args]; off = len(all_pos) - len(hnode.args.defaults)
        def _b(name: str, expr: ast.AST, a_env: _Env, a_sc: _Scope, a_hlp: _Helpers, a_refs: _EnvRefs, a_thk: list[_Thunk], a_ctx: _Ctx) -> None:
            c_env[name] = [(expr, a_env)]
            if (sym := _resolve_sym(_chain(expr) or "", a_sc)) is not None: c_sc[name] = sym
            elif (href := _resolve_hlp(expr, a_hlp, a_ctx)) is not None: c_hlp[name] = href
            if (oids := _resolve_env_refs(expr, a_env, a_refs, alloc=False)) is not None: env_refs[name] = oids
            if a_thk: c_thk[name] = list(a_thk)
        for k, p in enumerate(all_pos[shift:]):
            i, kw = k + shift, next((x.value for x in call.keywords if x.arg == p.arg), None)
            if k < len(call.args) and not isinstance(call.args[k], ast.Starred): _b(p.arg, call.args[k], snap, snap_sc, snap_hlp, snap_refs, atk_.get(k, []), use_ctx)
            elif kw is not None: _b(p.arg, kw, snap, snap_sc, snap_hlp, snap_refs, ktk_.get(p.arg, []), use_ctx)
            elif i >= off: _b(p.arg, hnode.args.defaults[i - off], def_env, def_sc, def_hlp, {}, [], rctx)
        for p, dv in zip(hnode.args.kwonlyargs, hnode.args.kw_defaults):
            kw = next((x.value for x in call.keywords if x.arg == p.arg), None)
            if kw is not None: _b(p.arg, kw, snap, snap_sc, snap_hlp, snap_refs, ktk_.get(p.arg, []), use_ctx)
            elif dv is not None: _b(p.arg, dv, def_env, def_sc, def_hlp, {}, [], rctx)

    def call_helper(ref: _FnRef, call: ast.Call, env: _Env, scope: _Scope, helpers: _Helpers, atk: dict[int, list[_Thunk]] | None = None, ktk: dict[str, list[_Thunk]] | None = None, phase: str = "full", thk_snap: _ThunkEnv | None = None, ctx_snap: _Ctx | None = None) -> Finding | None:
        nonlocal env_refs, cur_thk, cur_ret, cur_ctx
        hnode, def_env, is_mod = ref.node, ref.def_env, ref.is_mod
        if id(hnode) in call_stack: return None
        snap, snap_sc, snap_hlp, o_refs, o_thk, o_ret, o_ctx = dict(env), dict(scope), dict(helpers), env_refs, cur_thk, cur_ret, cur_ctx
        use_ctx, use_thk = ctx_snap or cur_ctx, thk_snap if thk_snap is not None else cur_thk
        def_sc = ref.def_scope if (is_mod and ref.def_scope is not None) else (mod_scope if is_mod else scope)
        def_hlp, rctx = (mod_helpers if is_mod else helpers), (ref.owner_cls, ref.def_cls, ref.recv)
        c_env, c_sc, c_hlp, c_thk = (dict(def_env), dict(mod_scope), dict(mod_helpers), {}) if is_mod else (dict(env), dict(scope), dict(helpers), dict(use_thk))
        c_refs: _EnvRefs = {} if is_mod else {k: set(v) for k, v in o_refs.items()}
        for nm in _param_names(hnode.args): c_sc.pop(nm, None); c_hlp.pop(nm, None); c_thk.pop(nm, None); c_refs.pop(nm, None)
        all_pos = [*hnode.args.posonlyargs, *hnode.args.args]; shift = 1 if (ref.skip_self and all_pos) else 0
        if shift and ref.recv is not None: c_env.pop(all_pos[0].arg, None); c_hlp[all_pos[0].arg] = ref.recv
        stmts = hnode.body if phase == "full" else _split_cm_body(hnode.body)[0 if phase == "enter" else 1]
        ret_exits: list[_Fx] = []
        call_stack.add(id(hnode)); env_refs, cur_thk, cur_ret, cur_ctx = c_refs, c_thk, ret_exits, rctx
        try:
            _run_args(call, hnode, c_env, c_sc, c_hlp, c_thk, snap, snap_sc, snap_hlp, o_refs, use_ctx, def_env, def_sc, def_hlp, rctx, atk or {}, ktk or {}, shift)
            bad, falls = walk_stmts(stmts, c_env, c_sc, c_hlp)
            if bad: return bad
            if ret_exits:
                _restore_fx(_fx_reduce([*ret_exits, _snap_fx()] if falls else ret_exits))
            return None
        finally:
            call_stack.discard(id(hnode)); env_refs, cur_thk, cur_ret, cur_ctx = o_refs, o_thk, o_ret, o_ctx

    def run_thunks(thunks: list[_Thunk], want: str, phase: str | None = None) -> Finding | None:
        for t in thunks:
            if t.kind != want: continue
            if isinstance(t, _CallThunk):
                if bad := call_helper(t.ref, t.call, t.env, t.sc, t.hlp, t.atk, t.ktk, phase or t.phase, t.thk, t.ctx): return bad
            elif isinstance(t, _SeqThunk):
                if bad := run_thunks(list(t.items), want, phase): return bad
            elif isinstance(t, _ChoiceThunk):
                saved = _snap_fx()
                if bad := run_thunks(list(t.left), want, phase): return bad
                fx_a = _snap_fx(); _restore_fx(saved)
                if bad := run_thunks(list(t.right), want, phase): return bad
                _intersect_fx(fx_a, _snap_fx())
        return None

    def _record_shim(parts: tuple[str, ...]) -> None:
        if parts[-1] in _DESTRUCTIVE_BINS:
            shim_paths.setdefault(parts[-1], set()).add(parts)

    def _record_chmod(target: ast.AST, mode_expr: ast.AST | None, env: _Env, scope: _Scope) -> None:
        if not (parts := _path_parts(target, env)): return
        _record_shim(parts)
        is_exec = _mode_is_exec(mode_expr, env, scope) if mode_expr is not None else None
        cur, seen = parts, set()
        while cur in symlinks and cur not in seen:
            seen.add(cur); cur = symlinks[cur]
        if is_exec is True: exec_paths.add(cur)
        else: exec_paths.discard(cur)

    def _record_symlink(link: ast.AST, target: ast.AST, env: _Env) -> None:
        if not (lparts := _path_parts(link, env)): return
        _record_shim(lparts)
        if tparts := _path_parts(target, env):
            symlinks[lparts] = tparts
            exec_paths.discard(lparts)

    def _snap_fx() -> _Fx:
        return {k: set(v) for k, v in env_store.items()}, {k: set(v) for k, v in env_refs.items()}, {k: set(v) for k, v in shim_paths.items()}, set(exec_paths), dict(symlinks)

    def _restore_fx(st: _Fx) -> None:
        nonlocal env_store, env_refs, shim_paths, exec_paths, symlinks
        env_store, env_refs = {k: set(v) for k, v in st[0].items()}, {k: set(v) for k, v in st[1].items()}
        shim_paths, exec_paths, symlinks = {k: set(v) for k, v in st[2].items()}, set(st[3]), dict(st[4])

    def _fx_join(a: _Fx, b: _Fx) -> _Fx:
        store_a, refs_a, store_b, refs_b = a[0], a[1], b[0], b[1]
        joined_store = {
            oid: (store_a[oid] & store_b[oid]) if (oid in store_a and oid in store_b) else set(store_a[oid] if oid in store_a else store_b[oid])
            for oid in set(store_a) | set(store_b)
        }
        joined_refs = {
            k: (refs_a[k] | refs_b[k]) if (k in refs_a and k in refs_b) else ((refs_a.get(k) or refs_b.get(k) or set()) | {_UNKNOWN_ENV_ID})
            for k in set(refs_a) | set(refs_b)
        }
        return (
            joined_store,
            joined_refs,
            {k: a[2][k] & b[2][k] for k in set(a[2]) & set(b[2])},
            a[3] & b[3],
            {k: v for k, v in a[4].items() if b[4].get(k) == v},
        )

    def _fx_reduce(items: list[_Fx]) -> _Fx:
        res = items[0]
        for st in items[1:]:
            res = _fx_join(res, st)
        return res

    def _intersect_fx(a: _Fx, b: _Fx) -> None:
        _restore_fx(_fx_join(a, b))

    def _merge_env(dst: _Env, *sources: _Env) -> None:
        for src in sources:
            for k, vb in src.items():
                va = dst.get(k, [])
                if va != vb:
                    seen = {id(x) for x in va}
                    dst[k] = [*va, *(b for b in vb if id(b) not in seen)]

    def scan_expr(node: ast.AST, env: _Env, scope: _Scope, helpers: _Helpers, out: list[_Thunk] | None = None) -> Finding | None:
        nonlocal cur_thk
        if isinstance(node, ast.Lambda): return None
        if isinstance(node, ast.Name):
            if out is not None: out.extend(cur_thk.get(node.id, ()))
            return None
        if isinstance(node, ast.Await):
            items: list[_Thunk] = []
            return scan_expr(node.value, env, scope, helpers, items) or run_thunks(items, "coro")
        if isinstance(node, ast.IfExp):
            if bad := scan_expr(node.test, env, scope, helpers): return bad
            saved, t_saved, t_a, t_b = _snap_fx(), dict(cur_thk), [], []
            cur_thk = dict(t_saved)
            if bad := scan_expr(node.body, env, dict(scope), dict(helpers), t_a): cur_thk = t_saved; return bad
            fx_a = _snap_fx(); _restore_fx(saved); cur_thk = dict(t_saved)
            if bad := scan_expr(node.orelse, env, dict(scope), dict(helpers), t_b): cur_thk = t_saved; return bad
            _intersect_fx(fx_a, _snap_fx()); cur_thk = t_saved
            if out is not None:
                out.extend(_ChoiceThunk(tuple(t for t in t_a if t.kind == k), tuple(t for t in t_b if t.kind == k), k) for k in sorted({t.kind for t in (*t_a, *t_b)}))
            return None
        if isinstance(node, ast.NamedExpr):
            items = []
            if bad := scan_expr(node.value, env, scope, helpers, items): return bad
            orig_sc, orig_hlp, snap_refs = dict(scope), dict(helpers), {k: set(v) for k, v in env_refs.items()}
            rhs_refs = _resolve_env_refs(node.value, env, snap_refs)
            _drop(node.target, scope, helpers)
            if isinstance(node.target, ast.Name) and rhs_refs is not None: env_refs[node.target.id] = set(rhs_refs)
            _bind_scope(scope, node.target, node.value, orig_sc)
            _bind_helper(helpers, node.target, node.value, orig_hlp, scope, cur_ctx)
            if isinstance(node.target, ast.Name) and items: cur_thk[node.target.id] = list(items)
            if out is not None: out.extend(items)
            return None
        if isinstance(node, ast.Call):
            atk: dict[int, list[_Thunk]] = {}; ktk: dict[str, list[_Thunk]] = {}; func_thk: list[_Thunk] = []
            is_wait = _resolve_sym(_chain(node.func) or "", scope) == "fn:asyncio.wait"
            def _scan_arg(expr: ast.AST, expand: bool, ts: list[_Thunk]) -> Finding | None:
                seq = expr.value if isinstance(expr, ast.Starred) else expr
                if expand and isinstance(seq, (ast.List, ast.Tuple, ast.Set)):
                    return next((b for e in seq.elts if (b := scan_expr(e, env, scope, helpers, ts))), None)
                return scan_expr(expr, env, scope, helpers, ts)
            for i, arg in enumerate(node.args):
                ts: list[_Thunk] = []
                if bad := _scan_arg(arg, isinstance(arg, ast.Starred) or (i == 0 and is_wait), ts): return bad
                atk[i] = ts
            for k in node.keywords:
                ts = []
                if bad := _scan_arg(k.value, is_wait and k.arg == "fs", ts): return bad
                if k.arg: ktk[k.arg] = ts
            if bad := scan_expr(node.func, env, scope, helpers, func_thk): return bad
            ch = _chain(node.func) or ""
            sym = _resolve_sym(ch, scope)
            if sym == "fn:os.chmod":
                tgt = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "path"), None)
                mode = node.args[1] if len(node.args) >= 2 else next((k.value for k in node.keywords if k.arg == "mode"), None)
                if tgt is not None: _record_chmod(tgt, mode, env, scope)
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "chmod":
                mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
                _record_chmod(node.func.value, mode, env, scope)
            elif sym == "fn:os.symlink":
                src = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "src"), None)
                dst = node.args[1] if len(node.args) >= 2 else next((k.value for k in node.keywords if k.arg == "dst"), None)
                if src is not None and dst is not None: _record_symlink(dst, src, env)
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "symlink_to":
                tgt = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "target"), None)
                if tgt is not None: _record_symlink(node.func.value, tgt, env)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in _SHIM_METHODS:
                if parts := _path_parts(node.func.value, env): _record_shim(parts)
            elif ch.endswith("monkeypatch.setenv"):
                name, val, prep = _arg_or_kw(node, 0, "name"), _arg_or_kw(node, 1, "value"), _arg_or_kw(node, 2, "prepend")
                if isinstance(name, ast.Constant) and name.value == "PATH" and val is not None:
                    has_prep = prep is not None and not (isinstance(prep, ast.Constant) and not prep.value)
                    cur_g = env_store.get(_GLOBAL_ENV_ID, set())
                    if has_prep and _starts_with_pathsep(prep, env):  # type: ignore[arg-type]
                        env_store[_GLOBAL_ENV_ID] = _extract_path_proofs(val, env, env_refs, env_store, tail_proofs=cur_g)
                    elif has_prep and isinstance(prep, ast.Constant):
                        env_store[_GLOBAL_ENV_ID] = set()
                    else:
                        env_store[_GLOBAL_ENV_ID] = _extract_path_proofs(val, env, env_refs, env_store)
            elif ch.endswith("monkeypatch.delenv"):
                name = _arg_or_kw(node, 0, "name")
                if isinstance(name, ast.Constant) and name.value == "PATH": env_store[_GLOBAL_ENV_ID] = set()
            elif ch.endswith("monkeypatch.undo"):
                env_store[_GLOBAL_ENV_ID] = set()
            elif ch.endswith("monkeypatch.setitem") or ch.endswith("monkeypatch.delitem"):
                dic, name = _arg_or_kw(node, 0, "dic"), _arg_or_kw(node, 1, "name")
                if dic is not None and isinstance(name, ast.Constant) and name.value == "PATH":
                    oids = _target_env_ids(dic)
                    if ch.endswith("delitem"): _mutate_env_ids(oids, set())
                    elif (val := _arg_or_kw(node, 2, "value")) is not None:
                        _mutate_env_ids(oids, _extract_path_proofs(val, env, env_refs, env_store))
            elif sym == "fn:os.unsetenv" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "PATH":
                env_store[_GLOBAL_ENV_ID] = set()
            elif sym == "fn:os.putenv" and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and node.args[0].value == "PATH":
                env_store[_GLOBAL_ENV_ID] = _extract_path_proofs(node.args[1], env, env_refs, env_store)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"pop", "clear", "popitem"}:
                if (oids := _target_env_ids(node.func.value)) and (node.func.attr != "pop" or (node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "PATH")):
                    _mutate_env_ids(oids, set())
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "update":
                oids = _target_env_ids(node.func.value)
                vals = [(v, dict(env)) for a in node.args for v in _dict_path_vals(a)] + [(k.value, dict(env)) for k in node.keywords if k.arg == "PATH"]
                if vals: _mutate_env_ids(oids, _proofs_from_binds(vals, env_refs, env_store))
                elif _args_may_clobber_path(node.args) or any(k.arg is None for k in node.keywords): _mutate_env_ids(oids, set())
            elif sym and (sym.startswith("fn:subprocess.") or sym == "fn:os.system"):
                cmd = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
                if cmd is not None:
                    is_shell = (sym == "fn:os.system") or any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
                    exec_kw = next((k.value for k in node.keywords if k.arg == "executable"), None)
                    use_exec = exec_kw is not None and not (isinstance(exec_kw, ast.Constant) and exec_kw.value is None)
                    cands = [[e[0], *c[1:]] for e in _resolve_cmds(exec_kw, env) if e for c in (_resolve_cmds(cmd, env) or [[]])] if use_exec else _resolve_cmds(cmd, env)  # type: ignore[arg-type]
                    hit = next((h for argv in cands if (h := _destructive_hit(argv, is_shell))), None)
                    direct_target = exec_kw if use_exec else cmd
                    if hit and not _is_direct_shim(direct_target, shim_paths.get(hit, set()), env):  # type: ignore[arg-type]
                        exec_hits = {p for p in exec_paths | set(symlinks) if p[-1] == hit and _is_exec_path(p, exec_paths, symlinks)}
                        exec_dirs = {p[:-1] for p in exec_hits if len(p) >= 2}
                        env_kw = next((k.value for k in node.keywords if k.arg == "env"), None)
                        use_env = env_kw is not None and not (isinstance(env_kw, ast.Constant) and env_kw.value is None)
                        pproofs = _env_path_proofs(env_kw, env, env_refs, env_store) if use_env else env_store.get(_GLOBAL_ENV_ID, set())  # type: ignore[arg-type]
                        if not any((kind == "dir" and p in exec_dirs) or (kind == "parent" and p in exec_hits) for kind, p in pproofs):
                            return Finding(RuleId.DESTRUCTIVE_UNSHIMMED, Severity.ERROR, path, node.lineno, f"unshimmed destructive command '{hit}'", qname)
            elif sym == "fn:asyncio.run": return run_thunks(atk.get(0, ktk.get("main", [])), "coro")
            elif sym in {"fn:asyncio.gather", "fn:asyncio.wait"}:
                items = [t for i in range(len(node.args)) for t in atk.get(i, []) if t.kind == "coro"] if sym.endswith("gather") else [t for t in atk.get(0, ktk.get("fs", [])) if t.kind == "coro"]
                if out is not None and items: out.append(_SeqThunk(tuple(items), "coro"))
            elif sym in {"fn:asyncio.wait_for", "fn:asyncio.shield", "fn:asyncio.create_task", "fn:asyncio.ensure_future"}:
                if out is not None: out.extend(t for t in atk.get(0, ktk.get("fut", ktk.get("coro", ktk.get("arg", [])))) if t.kind == "coro")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"enter_context", "enter_async_context", "__enter__", "__aenter__"}:
                at = node.func.attr
                if at == "enter_context" and node.args: return run_thunks(atk.get(0, []), "cm", "enter")
                if at == "__enter__": return run_thunks(func_thk, "cm", "enter")
                if out is not None and (at == "__aenter__" or node.args): out.extend(_retag(func_thk if at == "__aenter__" else atk.get(0, []), "acm", "coro", "enter"))
            elif (callee := _resolve_hlp(node.func, helpers, cur_ctx)) is not None:
                if isinstance(callee, _ClsRef): callee = _bind_method(_InstRef(callee), "__init__")
                elif isinstance(callee, _InstRef): callee = _bind_method(callee, "__call__")
                if isinstance(callee, _FnRef):
                    if callee.kind == "fn": return call_helper(callee, node, env, scope, helpers, atk, ktk)
                    if out is not None: out.append(_CallThunk(callee, node, dict(env), dict(scope), dict(helpers), dict(cur_thk), atk, ktk, cur_ctx, callee.kind))
            return None
        for child in ast.iter_child_nodes(node):
            if bad := scan_expr(child, env, scope, helpers): return bad
        return None

    def _assign_env_refs(target: ast.AST, value: ast.AST, snap: _Env, snap_refs: _EnvRefs, rhs_refs: set[int] | None) -> None:
        if isinstance(target, ast.Name):
            if rhs_refs is not None: env_refs[target.id] = set(rhs_refs)
            else: env_refs.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts) and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts)):
            for t, v in zip(target.elts, value.elts): _assign_env_refs(t, v, snap, snap_refs, _resolve_env_refs(v, snap, snap_refs))
        else:
            for nm in _target_names(target): env_refs.pop(nm, None)

    def assign_target(target: ast.AST, value: ast.AST, env: _Env, snap: _Env, scope: _Scope, orig_sc: _Scope, helpers: _Helpers, orig_hlp: _Helpers, snap_refs: _EnvRefs, rhs_refs: set[int] | None) -> None:
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value == "PATH":
            _mutate_env_ids(_target_env_ids(target.value, snap_refs), _extract_path_proofs(value, snap, snap_refs, env_store))
            return
        _drop(target, scope, helpers)
        _assign_env_refs(target, value, snap, snap_refs, rhs_refs)
        _bind_scope(scope, target, value, orig_sc)
        _bind_helper(helpers, target, value, orig_hlp, scope, cur_ctx)
        _bind(env, target, value, snap)

    def _merge_thk(ta: _ThunkEnv, tb: _ThunkEnv) -> _ThunkEnv:
        return {k: v for k, v in ta.items() if tb.get(k) == v}

    def _restore_saved_oids(st: _Fx, saved_oids: dict[int, _PathProofs]) -> _Fx:
        new_store = {k: set(v) for k, v in st[0].items()}
        for oid, proofs in saved_oids.items(): new_store[oid] = set(proofs)
        return (new_store, {k: set(v) for k, v in st[1].items()}, {k: set(v) for k, v in st[2].items()}, set(st[3]), dict(st[4]))

    def walk_stmts(stmts: list[ast.stmt], env: _Env, scope: _Scope, helpers: _Helpers) -> tuple[Finding | None, bool]:
        nonlocal env_store, env_refs, shim_paths, exec_paths, symlinks, cur_thk, cur_ret
        for s in stmts:
            if isinstance(s, ast.Return):
                if s.value is not None and (bad := scan_expr(s.value, env, scope, helpers)): return bad, True
                cur_ret.append(_snap_fx())
                return None, False
            elif isinstance(s, ast.Raise):
                for child in ast.iter_child_nodes(s):
                    if bad := scan_expr(child, env, scope, helpers): return bad, True
                return None, False
            elif isinstance(s, (ast.Import, ast.ImportFrom)):
                _apply_import(scope, s)
                for a in s.names:
                    if a.name != "*": nm = a.asname or a.name.split(".", 1)[0]; helpers.pop(nm, None); cur_thk.pop(nm, None); env_refs.pop(nm, None)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                helpers[s.name] = _FnRef(s, dict(env), False, _fn_kind(s, scope), def_scope=dict(scope)); scope.pop(s.name, None); cur_thk.pop(s.name, None); env_refs.pop(s.name, None)
            elif isinstance(s, ast.ClassDef):
                helpers[s.name] = _build_cls(s, dict(env), scope, helpers, False); scope.pop(s.name, None); cur_thk.pop(s.name, None); env_refs.pop(s.name, None)
            elif isinstance(s, ast.Assign) or (isinstance(s, ast.AnnAssign) and s.value is not None):
                val_thk: list[_Thunk] = []
                if bad := scan_expr(s.value, env, scope, helpers, val_thk): return bad, True  # type: ignore[arg-type]
                snap, orig_sc, orig_hlp, snap_refs = dict(env), dict(scope), dict(helpers), {k: set(v) for k, v in env_refs.items()}
                rhs_refs = _resolve_env_refs(s.value, snap, snap_refs)  # type: ignore[arg-type]
                for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)):
                    assign_target(t, s.value, env, snap, scope, orig_sc, helpers, orig_hlp, snap_refs, rhs_refs)  # type: ignore[arg-type]
                    if isinstance(t, ast.Name) and val_thk: cur_thk[t.id] = list(val_thk)
            elif isinstance(s, ast.AugAssign):
                if bad := scan_expr(s.value, env, scope, helpers): return bad, True
                if isinstance(s.target, ast.Subscript) and isinstance(s.target.slice, ast.Constant) and s.target.slice.value == "PATH":
                    if not (isinstance(s.op, ast.Add) and _starts_with_pathsep(s.value, env)):
                        _mutate_env_ids(_target_env_ids(s.target.value), set())
                elif isinstance(s.op, ast.BitOr) and (oids := _target_env_ids(s.target)):
                    if vals := _dict_path_vals(s.value):
                        _mutate_env_ids(oids, _proofs_from_binds([(v, dict(env)) for v in vals], env_refs, env_store))
                    elif _args_may_clobber_path([s.value]):
                        _mutate_env_ids(oids, set())
                    for nm in _target_names(s.target): scope.pop(nm, None); helpers.pop(nm, None); cur_thk.pop(nm, None)
                    continue
                _drop(s.target, scope, helpers)
            elif isinstance(s, ast.Delete):
                for t in s.targets:
                    if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and t.slice.value == "PATH":
                        _mutate_env_ids(_target_env_ids(t.value), set())
                    elif _chain(t) == "os.environ": env_store[_GLOBAL_ENV_ID] = set()
                    elif isinstance(t, ast.Name): env_refs.pop(t.id, None); _drop(t, scope, helpers)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                saved_oids = {_GLOBAL_ENV_ID: set(env_store.get(_GLOBAL_ENV_ID, set()))}
                is_async, exit_thk = isinstance(s, ast.AsyncWith), []
                want_kind = "acm" if is_async else "cm"
                for item in s.items:
                    items: list[_Thunk] = []
                    if bad := scan_expr(item.context_expr, env, scope, helpers, items): return bad, True
                    c = item.context_expr
                    if isinstance(c, ast.Call) and (_chain(c.func) or "").endswith("patch.dict") and len(c.args) >= 2 and (oids := _target_env_ids(c.args[0])):
                        if len(oids) == 1:
                            for oid in oids:
                                if oid != _UNKNOWN_ENV_ID and oid not in saved_oids: saved_oids[oid] = set(env_store.get(oid, set()))
                        vals = [(v, dict(env)) for v in _dict_path_vals(c.args[1])] + [(k.value, dict(env)) for k in c.keywords if k.arg == "PATH"]
                        if vals: _mutate_env_ids(oids, _proofs_from_binds(vals, env_refs, env_store))
                        elif any(k.arg == "clear" and isinstance(k.value, ast.Constant) and k.value.value for k in c.keywords): _mutate_env_ids(oids, set())
                    if bad := run_thunks(items, want_kind, "enter"): return bad, True
                    exit_thk.extend(t for t in items if t.kind == want_kind)
                    if isinstance(h := _resolve_hlp(c, helpers, cur_ctx), _InstRef) and (m := _bind_method(h, "__aenter__" if is_async else "__enter__")):
                        if m.kind == ("coro" if is_async else "fn") and (bad := call_helper(m, ast.Call(c, [], []), env, scope, helpers)): return bad, True
                    if item.optional_vars is not None: _drop(item.optional_vars, scope, helpers)
                o_ret = cur_ret; body_ret: list[_Fx] = []; cur_ret = body_ret
                bad, b_falls = walk_stmts(s.body, env, scope, helpers)
                cur_ret = o_ret
                if bad: return bad, True
                body_fx, rev_exit = _snap_fx(), list(reversed(exit_thk))
                if body_ret:
                    _restore_fx(_restore_saved_oids(_fx_reduce(body_ret), saved_oids))
                    if bad := run_thunks(rev_exit, want_kind, "exit"): return bad, True
                    cur_ret.append(_snap_fx())
                _restore_fx(_restore_saved_oids(body_fx, saved_oids))
                if not b_falls: return None, False
                if bad := run_thunks(rev_exit, want_kind, "exit"): return bad, True
            elif isinstance(s, ast.If):
                if bad := scan_expr(s.test, env, scope, helpers): return bad, True
                env_a, env_b, sc_a, sc_b = dict(env), dict(env), dict(scope), dict(scope)
                h_a, h_b, t_saved, fx_saved = dict(helpers), dict(helpers), dict(cur_thk), _snap_fx()
                cur_thk = dict(t_saved)
                bad, falls_a = walk_stmts(s.body, env_a, sc_a, h_a)
                if bad: return bad, True
                t_a, fx_a = dict(cur_thk), _snap_fx()
                cur_thk = dict(t_saved); _restore_fx(fx_saved)
                bad, falls_b = walk_stmts(s.orelse, env_b, sc_b, h_b)
                if bad: return bad, True
                t_b, fx_b = dict(cur_thk), _snap_fx()
                if falls_a and falls_b:
                    _restore_fx(_fx_join(fx_a, fx_b))
                    scope.clear(); scope.update(_merge_scopes(sc_a, sc_b))
                    helpers.clear(); helpers.update({k: v for k, v in h_a.items() if h_b.get(k) == v})
                    cur_thk = _merge_thk(t_a, t_b)
                    env.clear(); _merge_env(env, env_a, env_b)
                elif falls_a:
                    _restore_fx(fx_a); scope.clear(); scope.update(sc_a); helpers.clear(); helpers.update(h_a); cur_thk = t_a
                    env.clear(); env.update(env_a)
                elif falls_b:
                    _restore_fx(fx_b); scope.clear(); scope.update(sc_b); helpers.clear(); helpers.update(h_b); cur_thk = t_b
                    env.clear(); env.update(env_b)
                else:
                    return None, False
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
                if bad := scan_expr(s.test if isinstance(s, ast.While) else s.iter, env, scope, helpers): return bad, True
                pre_env, pre_sc, pre_h, pre_t, pre_fx = dict(env), dict(scope), dict(helpers), dict(cur_thk), _snap_fx()
                b_env, b_sc, b_h = dict(pre_env), dict(pre_sc), dict(pre_h)
                cur_thk = dict(pre_t)
                if not isinstance(s, ast.While): _drop(s.target, b_sc, b_h)
                bad, b_falls = walk_stmts(s.body, b_env, b_sc, b_h)
                if bad: return bad, True
                if b_falls:
                    merged_sc, merged_h = _merge_scopes(pre_sc, b_sc), {k: v for k, v in pre_h.items() if b_h.get(k) == v}
                    merged_t, merged_fx = _merge_thk(pre_t, cur_thk), _fx_join(pre_fx, _snap_fx())
                    _merge_env(env, b_env)
                else:
                    merged_sc, merged_h, merged_t, merged_fx = pre_sc, pre_h, pre_t, pre_fx
                if s.orelse:
                    o_env, o_sc, o_h = dict(env), dict(merged_sc), dict(merged_h)
                    cur_thk = dict(merged_t); _restore_fx(merged_fx)
                    bad, o_falls = walk_stmts(s.orelse, o_env, o_sc, o_h)
                    if bad: return bad, True
                    if o_falls:
                        merged_sc, merged_h = _merge_scopes(merged_sc, o_sc), {k: v for k, v in merged_h.items() if o_h.get(k) == v}
                        merged_t, merged_fx = _merge_thk(merged_t, cur_thk), _fx_join(merged_fx, _snap_fx())
                        _merge_env(env, o_env)
                scope.clear(); scope.update(merged_sc); helpers.clear(); helpers.update(merged_h)
                cur_thk = merged_t; _restore_fx(merged_fx)
            elif isinstance(s, (ast.Try, ast.TryStar)):
                pre_env, pre_sc, pre_h, pre_t, pre_fx = dict(env), dict(scope), dict(helpers), dict(cur_thk), _snap_fx()
                o_ret = cur_ret; body_ret: list[_Fx] = []; try_ret: list[_Fx] = []
                b_env, b_sc, b_h = dict(pre_env), dict(pre_sc), dict(pre_h)
                cur_ret = body_ret
                bad, b_falls = walk_stmts(s.body, b_env, b_sc, b_h)
                cur_ret = o_ret
                if bad: return bad, True
                body_fx = _snap_fx(); try_ret.extend(body_ret)
                n_falls, n_env, n_sc, n_h, n_t, n_fx = b_falls, dict(b_env), dict(b_sc), dict(b_h), dict(cur_thk), body_fx
                if b_falls and s.orelse:
                    ol_ret: list[_Fx] = []; cur_ret = ol_ret
                    bad, n_falls = walk_stmts(s.orelse, n_env, n_sc, n_h)
                    cur_ret = o_ret
                    if bad: return bad, True
                    n_t, n_fx = dict(cur_thk), _snap_fx(); try_ret.extend(ol_ret)
                exits: list[tuple[_Env, _Scope, _Helpers, _ThunkEnv, _Fx]] = [(n_env, n_sc, n_h, n_t, n_fx)] if n_falls else []
                all_envs: list[_Env] = [b_env, n_env]
                h_entry_fx = _fx_join(pre_fx, _fx_reduce([body_fx, *body_ret]) if b_falls else (_fx_reduce(body_ret) if body_ret else body_fx))
                for h in s.handlers:
                    h_env, h_sc, h_hlp = dict(pre_env), dict(pre_sc), dict(pre_h)
                    h_ret: list[_Fx] = []
                    cur_thk, cur_ret = dict(pre_t), h_ret; _restore_fx(h_entry_fx)
                    if h.name: h_sc.pop(h.name, None); h_hlp.pop(h.name, None); cur_thk.pop(h.name, None); env_refs.pop(h.name, None)
                    bad, h_falls = walk_stmts(h.body, h_env, h_sc, h_hlp)
                    cur_ret = o_ret
                    if bad: return bad, True
                    try_ret.extend(h_ret); all_envs.append(h_env)
                    if h_falls: exits.append((h_env, h_sc, h_hlp, dict(cur_thk), _snap_fx()))
                env.clear()
                if exits: _merge_env(env, *(e[0] for e in exits))
                fin_env = dict(pre_env); _merge_env(fin_env, *all_envs)
                if exits:
                    merged_sc, merged_h, merged_t, merged_fx = exits[0][1], exits[0][2], exits[0][3], exits[0][4]
                    for _, e_sc, e_h, e_t, e_fx in exits[1:]:
                        merged_sc = _merge_scopes(merged_sc, e_sc)
                        merged_h = {k: v for k, v in merged_h.items() if e_h.get(k) == v}
                        merged_t = _merge_thk(merged_t, e_t)
                        merged_fx = _fx_join(merged_fx, e_fx)
                if s.finalbody:
                    cur_thk, cur_ret = dict(pre_t), o_ret; _restore_fx(h_entry_fx)
                    bad, _ = walk_stmts(s.finalbody, dict(fin_env), dict(pre_sc), dict(pre_h))
                    if bad: return bad, True
                    if try_ret:
                        cur_thk, cur_ret = dict(pre_t), o_ret; _restore_fx(_fx_reduce(try_ret))
                        bad, fin_rfalls = walk_stmts(s.finalbody, dict(fin_env), dict(pre_sc), dict(pre_h))
                        if bad: return bad, True
                        if fin_rfalls: cur_ret.append(_snap_fx())
                    if exits:
                        cur_thk, cur_ret = dict(merged_t), o_ret; _restore_fx(merged_fx)
                        bad, fin_falls = walk_stmts(s.finalbody, env, merged_sc, merged_h)
                        if bad: return bad, True
                        if not fin_falls: return None, False
                        merged_t, merged_fx = dict(cur_thk), _snap_fx()
                else:
                    cur_ret.extend(try_ret)
                if not exits: return None, False
                scope.clear(); scope.update(merged_sc); helpers.clear(); helpers.update(merged_h)
                cur_thk = merged_t; _restore_fx(merged_fx)
            else:
                for child in ast.iter_child_nodes(s):
                    if bad := scan_expr(child, env, scope, helpers): return bad, True
        return None, True

    return walk_stmts(fn.body, dict(mod_env), fn_scope, fn_helpers)[0]

def _shadow_target(scope: _Scope, target: ast.AST) -> None:
    for nm in _target_names(target): scope.pop(nm, None)

def _walk_mod_scope(stmts: list[ast.stmt], scope: _Scope) -> None:
    for s in stmts:
        if isinstance(s, (ast.Import, ast.ImportFrom)): _apply_import(scope, s)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): scope.pop(s.name, None)
        elif isinstance(s, ast.Assign):
            orig = dict(scope)
            for t in s.targets: _bind_scope(scope, t, s.value, orig)
        elif isinstance(s, ast.AnnAssign) and s.value is not None: _bind_scope(scope, s.target, s.value, dict(scope))
        elif isinstance(s, ast.AugAssign): _shadow_target(scope, s.target)
        elif isinstance(s, (ast.If, ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            if isinstance(s, (ast.For, ast.AsyncFor)): _shadow_target(scope, s.target)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                for item in s.items:
                    if item.optional_vars is not None: _shadow_target(scope, item.optional_vars)
            sa = dict(scope)
            _walk_mod_scope(s.body, sa)
            if isinstance(s, ast.If):
                sb = dict(scope); _walk_mod_scope(s.orelse, sb); merged = _merge_scopes(sa, sb)
            elif isinstance(s, (ast.Try, ast.TryStar)):
                merged = sa
                for h in s.handlers:
                    sh = dict(scope)
                    if h.name: sh.pop(h.name, None)
                    _walk_mod_scope(h.body, sh); merged = _merge_scopes(merged, sh)
                if s.orelse: _walk_mod_scope(s.orelse, sa); merged = _merge_scopes(merged, sa)
                if s.finalbody: _walk_mod_scope(s.finalbody, merged)
            else:
                if getattr(s, "orelse", None): _walk_mod_scope(s.orelse, sa)
                merged = _merge_scopes(scope, sa)
            scope.clear(); scope.update(merged)

def _module_scope(tree: ast.Module) -> _Scope:
    scope = _default_scope()
    _walk_mod_scope(tree.body, scope)
    return scope

def _module_env(tree: ast.Module) -> _Env:
    env: _Env = {}
    for s in tree.body:
        if isinstance(s, ast.Assign):
            snap = dict(env)
            for t in s.targets: _bind(env, t, s.value, snap)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            _bind(env, s.target, s.value, dict(env))
    return env

def _module_helpers(tree: ast.Module, mod_env: _Env, mod_scope: _Scope) -> tuple[_Helpers, dict[int, _ClsRef]]:
    helpers: _Helpers = {}; owners: dict[int, _ClsRef] = {}; def_sc = _default_scope()
    for s in tree.body:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            def_sc.pop(s.name, None)
            if _is_test_fn(s): helpers.pop(s.name, None)
            else: helpers[s.name] = _FnRef(s, mod_env, True, _fn_kind(s, def_sc), def_scope=dict(def_sc))
        elif isinstance(s, ast.ClassDef):
            def_sc.pop(s.name, None)
            helpers[s.name] = cls_ref = _build_cls(s, mod_env, def_sc, helpers, True)
            for c in s.body:
                if _is_test_fn(c): owners[id(c)] = cls_ref
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            _apply_import(def_sc, s)
            for a in s.names:
                if a.name != "*": helpers.pop(a.asname or a.name.split(".", 1)[0], None)
        elif isinstance(s, ast.AugAssign):
            _shadow_target(def_sc, s.target)
            for nm in _target_names(s.target): helpers.pop(nm, None)
        elif isinstance(s, ast.Assign) or (isinstance(s, ast.AnnAssign) and s.value is not None):
            orig_sc, orig_hlp = dict(def_sc), dict(helpers)
            for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)): _bind_scope(def_sc, t, s.value, orig_sc); _bind_helper(helpers, t, s.value, orig_hlp, mod_scope)  # type: ignore[arg-type]
    return helpers, owners

def _test_line_spans(source: str, path: str) -> dict[str, list[tuple[int, int]]]:
    spans: dict[str, list[tuple[int, int]]] = {}
    for qname, fn in _iter_test_fns(_parse(source, path)):
        spans.setdefault(qname, []).append((min([fn.lineno, *(d.lineno for d in fn.decorator_list)]), fn.end_lineno or fn.lineno))
    return spans

def _scan_python_theater_with_sites(path: str, source: str) -> tuple[list[Finding], dict[int, tuple[int, int]]]:
    tree = _parse(source, path)
    mod_scope = _module_scope(tree)
    mod_env = _module_env(tree)
    mod_helpers, owners = _module_helpers(tree, mod_env, mod_scope)
    mod_aliases = _mod_std_aliases(tree)
    for stmt in tree.body: _apply_py_alias(mod_aliases, stmt)
    mod_std_blk = _std_shadowed(tree.body, recurse_fns=True)
    site_spans: dict[int, tuple[int, int]] = {}
    findings, reasoned = _scan_allows(tree, source, path, site_spans=site_spans)
    for qname, fn in _iter_test_fns(tree):
        if _fn_allows(fn, reasoned): continue
        hollow_spans: list[tuple[int, int]] = []
        hollow_attr_ids: list[bool] = []
        mock_n, real_n, hollow_lines = _analyze_fn_body(fn, hollow_spans, mod_aliases, mod_std_blk, tuple(ow.node.decorator_list) if (ow := owners.get(id(fn))) else (), hollow_attr_ids)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, fn.lineno, f"mock_asserts={mock_n} real_asserts=0", qname))
        for ln, hsp, is_attr_id in zip(hollow_lines, hollow_spans, hollow_attr_ids):
            if is_attr_id and real_n > 0:
                hf = Finding(RuleId.HOLLOW_ASSERTION, Severity.WARNING, path, ln, "property identity check or tautological assertion", qname)
            else:
                hf = Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, ln, "hollow constant or tautological assertion", qname)
            findings.append(hf)
            site_spans[id(hf)] = hsp
        findings.extend(_check_sut_mock(fn, qname, path, tree=tree, site_spans=site_spans))
        if bad := _check_destructive(fn, qname, path, mod_scope, mod_env, mod_helpers, owners.get(id(fn))): findings.append(bad)
    return findings, site_spans

def scan_python_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow asserts, SUT mocks, unshimmed ops, and unreasoned allows."""
    return _scan_python_theater_with_sites(path, source)[0]
