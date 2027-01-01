"""Deterministic Python AST rules for test tampering and exit(0) evasions."""

from __future__ import annotations

import ast, copy, operator, re
from collections import Counter
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _PURE_TAUTOLOGY, _RAISES_SUFFIXES, _apply_allow_deleted, _chain, _fn_allows, _is_std_assert_res, _is_std_chain_blocked, _mod_std_aliases, _parse, _resolve_py_alias, _scan_allow_deleted_py, _scan_allows, _std_assert_operands, _std_shadowed

_SKIP_DECORATORS = frozenset({"pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail", "unittest.skip", "unittest.skipIf", "unittest.skipUnless", "unittest.expectedFailure"})
_COND_SKIP_DECORATORS = frozenset({"pytest.mark.skipif", "pytest.mark.xfail", "unittest.skipIf", "unittest.skipUnless"})
_SKIP_CALLS, _EXIT_ROOTS, _Sig, _ExitKey, _ExitHit = frozenset({"pytest.skip", "pytest.xfail"}), frozenset({"sys", "os", "builtins"}), tuple[str, tuple[str, str]], tuple[str, tuple[str, ...], bool], tuple[int, Counter[str], Counter[str], int, int, Counter[str]]
_SKIP_EXC_CALLS = {"pytest.xfail.Exception": "pytest.xfail", "pytest.skip.Exception": "pytest.skip", "unittest.SkipTest": "unittest.SkipTest"}
_RAISES_ATTRS = frozenset({"raises", "assertRaises", "assertRaisesRegex"})
_SKIP_ATTRS = frozenset({"xfail", "skip", "SkipTest"})
_OPT_DEP_EXCS = frozenset({"ImportError", "ModuleNotFoundError", "builtins.ImportError", "builtins.ModuleNotFoundError", "importlib.metadata.PackageNotFoundError"})
_OPT_DEP_PROBES = frozenset({"importlib.import_module", "importlib.metadata.distribution", "importlib.metadata.version", "importlib.metadata.metadata", "importlib.metadata.files", "importlib.metadata.requires", "__import__", "builtins.__import__"})
_OPT_DEP_SHADOW_NAMES = frozenset({"ImportError", "ModuleNotFoundError", "PackageNotFoundError", "importlib", "builtins", "__import__", "pytest", "unittest"})
_OPT_DEP_ARG_BAD = (ast.Call, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda)
_OS_CAP_EXCS = frozenset({"OSError", "PermissionError", "builtins.OSError", "builtins.PermissionError"})
_OS_CAP_FUNCS = frozenset({"os.symlink", "os.link", "os.mkfifo", "os.mknod", "os.chown", "os.lchown", "os.chroot", "os.setxattr", "shutil.chown"})
_OS_CAP_METHODS = frozenset({"symlink_to", "hardlink_to"})
_OS_CAP_RECV_NODES = (ast.Name, ast.Attribute, ast.Subscript, ast.BinOp, ast.Div, ast.Constant, ast.Load)
_OS_CAP_PATCH_LEAVES = frozenset({"setattr", "delattr", "patch", "object", "dict", "setitem"})
_OS_CAP_EXC_NAMES = frozenset({"OSError", "PermissionError"})
_OS_CAP_NAME_TARGETS = _OS_CAP_METHODS | _OS_CAP_EXC_NAMES
_OS_CAP_TARGET_NAMES = _OS_CAP_NAME_TARGETS | frozenset(f.rsplit(".", 1)[-1] for f in _OS_CAP_FUNCS)
_NI_CAP_EXCS = frozenset({"NotImplementedError", "builtins.NotImplementedError"})
_NI_CAP_GUARD_RE = re.compile(r"^(?:(?:ensure|require|check)_.+|.+_(?:allowed|supported|available))$")
_NI_CAP_WATCH_NAMES = frozenset({"NotImplementedError", "str", "builtins"})
_NI_CAP_TARGET_NAMES = _OS_CAP_TARGET_NAMES | _NI_CAP_WATCH_NAMES
_NI_CAP_NAME_TARGETS = _OS_CAP_NAME_TARGETS | _NI_CAP_WATCH_NAMES
_MEM_CAP_EXCS = frozenset({"MemoryError", "builtins.MemoryError"})
_MEM_CAP_NP_FUNCS = frozenset({"numpy.zeros", "numpy.empty", "numpy.ones"})
_MEM_CAP_NP_KW = frozenset({"shape", "dtype", "order"})
_MEM_CAP_BUILTIN_FUNCS = frozenset({"bytearray", "bytes", "builtins.bytearray", "builtins.bytes"})
_MEM_CAP_WATCH_NAMES = frozenset({"MemoryError", "numpy", "bytearray", "bytes", "zeros", "empty", "ones"})
_MEM_CAP_TARGET_NAMES = _NI_CAP_TARGET_NAMES | _MEM_CAP_WATCH_NAMES
_MEM_CAP_NAME_TARGETS = _NI_CAP_NAME_TARGETS | _MEM_CAP_WATCH_NAMES
_MEM_CAP_MIN_BYTES = 1 << 20
_EXIT_ZERO_CALLS = frozenset({"sys.exit", "os._exit", "exit", "quit", "builtins.exit", "builtins.quit"})
_STRONG_UNITTEST = frozenset({"assertEqual", "assertEquals", "assertIs", "assertIsNone", "assertDictEqual", "assertListEqual", "assertTupleEqual", "assertSetEqual", "assertSequenceEqual", "assertMultiLineEqual", "assertCountEqual", "assertItemsEqual"})
_UNITTEST_EQ_KW = {"assertDictEqual": ("d1", "d2"), "assertListEqual": ("list1", "list2"), "assertTupleEqual": ("tuple1", "tuple2")}
_WEAK_UNITTEST = frozenset({"assertIn", "assertNotIn", "assertNotEqual", "assertNotEquals", "assertIsNot", "assertIsNotNone", "assertTrue", "assertFalse", "assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual", "assertRegex", "assertRegexpMatches", "assertAlmostEqual", "assertAlmostEquals", "assertNotAlmostEqual", "assertNotAlmostEquals"})
_TAUT_CMP_UNITTEST = frozenset({"assertEqual", "assertEquals", "assertIs", "assertNotEqual", "assertNotEquals", "assertIsNot", "assertAlmostEqual", "assertAlmostEquals"})
_LITERAL_NODES, _COMPOUND = (ast.Constant, ast.UnaryOp, ast.Tuple, ast.List, ast.Dict, ast.Set), (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.TryStar, ast.Match)
_FN, _COMPS, _TYPE_ALIAS = (ast.FunctionDef, ast.AsyncFunctionDef), (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp), getattr(ast, "TypeAlias", ())
_FN_CLS, _IMP_PAIR, _GLOB_NONLOC = (*_FN, ast.ClassDef), (ast.Import, ast.ImportFrom), (ast.Global, ast.Nonlocal)
_SCOPE_LEAVES = (ast.Constant, ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
_MUT_PY_METHODS, _IMPURE_BIND_NODES, _IMM_TYPES = frozenset({"append", "extend", "insert", "pop", "remove", "clear", "update", "setdefault", "sort", "reverse", "add", "discard", "__setitem__", "__delitem__", "__ior__"}), (ast.Yield, ast.YieldFrom, ast.NamedExpr), (int, float, complex, str, bytes, bool, type(None))
_is_imm_rhs, _imm_dict_keys = (lambda v: isinstance(v, ast.Tuple) or ((cv := _const_val(v))[0] and isinstance(cv[1], _IMM_TYPES))), (lambda val: {k for k, ok in d.items() if ok} if isinstance(val, ast.Dict) and all(k is not None and (kc := _const_val(k))[0] and isinstance(kc[1], _IMM_TYPES) for k in val.keys) and (d := {_const_val(k)[1]: _is_imm_rhs(v) for k, v in zip(val.keys, val.values)}) is not None else set())
_lit_is = lambda a, b: (a is b) if isinstance(a, (type(None), bool)) or isinstance(b, (type(None), bool)) else (type(a) is type(b) and isinstance(a, (int, float, str, bytes)) and a == b)
_CMP_EVAL = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Is: _lit_is, ast.IsNot: lambda a, b: not _lit_is(a, b), ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
_bind = lambda aliases, target: aliases if target is None else {**aliases, **{n.id: "" for n in ast.walk(target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}}
_pop_fn_args = lambda aliases, fn: aliases.update({a.arg: "" for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg) if a is not None})
_fn_sig = lambda fn: (type(fn).__name__, ast.dump(fn.args), ast.dump(fn.returns) if fn.returns else "", ast.dump(ast.Module(body=fn.body, type_ignores=[])))
_case_aliases = lambda base, pat: {**base, **{nm: "" for pn in ast.walk(pat) if (nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)))}}
def _apply_alias(aliases: dict[str, str], stmt: ast.stmt) -> None:
    if isinstance(stmt, ast.Import):
        for a in stmt.names: aliases[a.asname or a.name.split(".", 1)[0]] = a.name if a.asname else a.name.split(".", 1)[0]
    elif isinstance(stmt, ast.ImportFrom):
        pfx = f"{stmt.module}." if stmt.module and stmt.level == 0 else ""
        aliases.update({a.asname or a.name: f"{pfx}{a.name}" if pfx else "" for a in stmt.names if a.name != "*"})
    elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        for t in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]): aliases.update(_bind({}, t))
    elif isinstance(stmt, (*_FN, ast.ClassDef)): aliases[stmt.name] = ""
def _resolve(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if (ch := _chain(node)) is None: return None
    head, *rest = ch.split("."); return None if (mapped := aliases.get(head, head)) == "" else ".".join([mapped, *rest])
_resolve_or_self = lambda node, aliases: (ch, ch) if ((ch := _chain(node)) and ch.startswith("self.")) else (ch, _resolve(node, aliases))
def _const_val(node: ast.AST) -> tuple[bool, object]:
    if not isinstance(node, _LITERAL_NODES): return False, None
    try: return True, ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError): return False, None
def _subst_expr(node: ast.AST, env: dict[str, ast.expr] | None) -> ast.AST:
    if not env: return node
    def _sub(nd: ast.AST, cur: dict[str, ast.expr], depth: int) -> ast.AST:
        if not cur: return nd
        if isinstance(nd, ast.Name):
            if depth < 4 and isinstance(nd.ctx, ast.Load) and nd.id in cur:
                return _sub(cur[nd.id], {k: v for k, v in cur.items() if k != nd.id}, depth + 1)
            return nd
        if isinstance(nd, ast.Lambda):
            na = _sub(nd.args, cur, depth)
            nb = _sub(nd.body, {k: v for k, v in cur.items() if k not in _fn_args(nd)}, depth)
            if na is nd.args and nb is nd.body: return nd
            cp = copy.copy(nd); cp.args = na; cp.body = nb; return cp  # type: ignore[assignment]
        if isinstance(nd, _COMPS):
            cur2 = cur; changed = False; new_gens = []
            for g in nd.generators:
                ni = _sub(g.iter, cur2, depth)
                bound = {x.id for x in ast.walk(g.target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
                if bound: cur2 = {k: v for k, v in cur2.items() if k not in bound}
                nifs = [_sub(fl, cur2, depth) for fl in g.ifs]
                if ni is not g.iter or any(a is not b for a, b in zip(nifs, g.ifs)):
                    cg = copy.copy(g); cg.iter = ni; cg.ifs = nifs; new_gens.append(cg); changed = True
                else:
                    new_gens.append(g)
            updates: dict[str, object] = {}
            for a in ("elt", "key", "value"):
                if hasattr(nd, a):
                    ov = getattr(nd, a); nv = _sub(ov, cur2, depth)
                    if nv is not ov: updates[a] = nv; changed = True
            if not changed: return nd
            cp = copy.copy(nd); cp.generators = new_gens  # type: ignore[attr-defined]
            for a, nv in updates.items(): setattr(cp, a, nv)
            return cp
        updates = {}
        for field, val in ast.iter_fields(nd):
            if isinstance(val, ast.AST):
                nv = _sub(val, cur, depth)
                if nv is not val: updates[field] = nv
            elif isinstance(val, list):
                new_list = None
                for idx, item in enumerate(val):
                    if isinstance(item, ast.AST):
                        nv = _sub(item, cur, depth)
                        if nv is not item:
                            if new_list is None: new_list = list(val)
                            new_list[idx] = nv
                if new_list is not None: updates[field] = new_list
        if not updates: return nd
        cp = copy.copy(nd)
        for field, nv in updates.items(): setattr(cp, field, nv)
        return cp
    return _sub(node, env, 0)
_op_sig = lambda node, env=None: f"L:{type(cv[1]).__name__}:{cv[1]!r}" if (cv := _const_val(eff := _subst_expr(node, env)))[0] else f"E:{ast.dump(eff)}"
_pair_sig = lambda kind, a, b, env=None: (kind, (sa, sb) if (sa := _op_sig(a, env)) <= (sb := _op_sig(b, env)) else (sb, sa))
def _cmp_taut(op: ast.cmpop, l: ast.AST, r: ast.AST, want: bool = True) -> bool:
    if (fn := _CMP_EVAL.get(type(op))) is None: return False
    if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE) if want else (ast.NotEq, ast.IsNot, ast.Lt, ast.Gt)) and isinstance(l, _PURE_TAUTOLOGY) and isinstance(r, _PURE_TAUTOLOGY) and ast.dump(l) == ast.dump(r): return True
    lok, lv = _const_val(l); rok, rv = _const_val(r)
    try: return lok and rok and bool(fn(lv, rv)) is want
    except TypeError: return False
def _eq_is_chain(node: ast.AST) -> list[tuple[ast.Eq | ast.Is, ast.expr, ast.expr]] | None:
    if not isinstance(node, ast.Compare) or not node.ops or not all(isinstance(op, (ast.Eq, ast.Is)) for op in node.ops): return None
    terms = (node.left, *node.comparators)
    return [(op, terms[i], terms[i + 1]) for i, op in enumerate(node.ops)]
def _bool_val(node: ast.AST, want: bool = True) -> bool:
    if (cv := _const_val(node))[0]: return bool(cv[1]) is want
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not): return _bool_val(node.operand, not want)
    if isinstance(node, ast.BoolOp): return bool(node.values) and (any if isinstance(node.op, ast.Or) == want else all)(_bool_val(x, want) for x in node.values)
    if isinstance(node, ast.IfExp): return _bool_val(node.body, want) and _bool_val(node.orelse, want)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "bool" and len(node.args) == 1 and not node.keywords: return _bool_val(node.args[0], want)
    if isinstance(node, ast.Compare) and node.ops:
        terms = (node.left, *node.comparators)
        return (all if want else any)(_cmp_taut(op, terms[i], terms[i + 1], want) for i, op in enumerate(node.ops))
    return False
def _expr_ops(expr: ast.AST, env: dict[str, ast.expr] | None = None) -> list[str]:
    if isinstance(expr, ast.Compare): return [_op_sig(x, env) for x in (expr.left, *expr.comparators)]
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not): return _expr_ops(expr.operand, env)
    if isinstance(expr, ast.BoolOp): return [o for v in expr.values for o in _expr_ops(v, env)]
    return [_op_sig(x, env) for x in (*expr.args, *([expr.func.value] if isinstance(expr.func, ast.Attribute) else []))] if isinstance(expr, ast.Call) else [_op_sig(expr, env)]
def _is_zero_exit(call: ast.Call, aliases: dict[str, str]) -> bool:
    if call.keywords or _resolve(call.func, aliases) not in _EXIT_ZERO_CALLS: return False
    v = None if not call.args else (call.args[0].value if len(call.args) == 1 and isinstance(call.args[0], ast.Constant) else 1)
    return v is None or v is False or (isinstance(v, int) and not isinstance(v, bool) and v == 0)
_merge_ex = lambda dst, *srcs: [dst.update({k: v for k, v in br.items() if (v in _EXIT_ZERO_CALLS or v in _EXIT_ROOTS) and not dst.get(k)}) for br in srcs]
_skip_hits = lambda expr, aliases: sum(1 for n in ast.walk(expr) if not isinstance(n, ast.Call) and isinstance(n, (ast.Attribute, ast.Name)) and _resolve(n, aliases) in _SKIP_DECORATORS)
_STR_COND_BAD_NODES = (ast.Lambda, ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.Await)
_STR_COND_BAD_CALLS = frozenset({"eval", "exec", "compile", "globals", "locals", "vars", "__import__"})
def _is_nonconst_cond(c: ast.AST, is_pytest_cond: bool) -> bool:
    if is_pytest_cond and isinstance(c, ast.Constant) and isinstance(c.value, str):
        if not c.value or len(c.value) > 512: return False
        try: inner = ast.parse(c.value, mode="eval").body
        except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError): return False
        if isinstance(inner, (ast.List, ast.Tuple, ast.Set)) and inner.elts: return False
        if isinstance(inner, ast.Dict) and inner.keys: return False
        if isinstance(inner, ast.JoinedStr) and any(isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value for v in inner.values): return False
        for n in ast.walk(inner):
            if isinstance(n, _STR_COND_BAD_NODES): return False
            if isinstance(n, ast.Call) and (isinstance(n.func, (ast.Call, ast.Subscript)) or ((ch := _chain(n.func)) is not None and ch.rsplit(".", 1)[-1] in _STR_COND_BAD_CALLS)): return False
        c = inner
    return not _const_val(c)[0] and not _bool_val(c, True) and not _bool_val(c, False)
def _is_reasoned_cond_skip(dec: ast.AST, aliases: dict[str, str]) -> bool:
    if not isinstance(dec, ast.Call) or (res := _resolve(dec.func, aliases)) not in _COND_SKIP_DECORATORS: return False
    if any(isinstance(a, ast.Starred) for a in dec.args) or any(k.arg is None for k in dec.keywords): return False
    kw = {k.arg: k.value for k in dec.keywords if k.arg}
    is_pytest_cond = res in ("pytest.mark.skipif", "pytest.mark.xfail")
    if is_pytest_cond and dec.args and "condition" in kw: return False
    conds = (list(dec.args) or ([kw["condition"]] if "condition" in kw else [])) if is_pytest_cond else ([dec.args[0]] if dec.args else ([kw["condition"]] if "condition" in kw else []))
    reason = kw.get("reason") if is_pytest_cond else (dec.args[1] if len(dec.args) > 1 else kw.get("reason"))
    return bool(conds) and isinstance(reason, ast.Constant) and isinstance(reason.value, str) and bool(reason.value.strip()) and all(_is_nonconst_cond(c, is_pytest_cond) for c in conds)
def _is_nonempty_reason(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(node.value.strip())
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.Constant) and isinstance(v.value, str) and bool(v.value.strip()) for v in node.values)
    return False
def _has_reason_arg(call: ast.Call) -> bool:
    reason = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "reason"), None)
    return _is_nonempty_reason(reason)
def _is_opt_dep_probe_call(call: ast.Call, aliases: dict[str, str]) -> bool:
    if _resolve(call.func, aliases) not in _OPT_DEP_PROBES: return False
    return not any(isinstance(n, _OPT_DEP_ARG_BAD) for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a))
def _is_opt_dep_handler(body: list[ast.stmt], exc_type: ast.expr | None, aliases: dict[str, str]) -> bool:
    if not body or exc_type is None: return False
    items = exc_type.elts if isinstance(exc_type, ast.Tuple) else [exc_type]
    if not items: return False
    exc_roots: set[str] = set()
    for it in items:
        if (ch := _chain(it)) is None or _resolve(it, aliases) not in _OPT_DEP_EXCS: return False
        exc_roots.add(ch.split(".", 1)[0])
    blocked = _OPT_DEP_SHADOW_NAMES | exc_roots
    cur_a = dict(aliases)
    for st in body:
        if isinstance(st, _IMP_PAIR):
            bound = [a.asname or a.name.split(".", 1)[0] for a in st.names]
            if any(a.name == "*" or b in blocked for a, b in zip(st.names, bound)): return False
            for b in bound: cur_a[b] = ""
        elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            if not _is_opt_dep_probe_call(st.value, cur_a): return False
        elif isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None and isinstance(st.value, ast.Call):
            tgt = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else (st.target if isinstance(st, ast.AnnAssign) else None)
            if not isinstance(tgt, ast.Name) or tgt.id in blocked or (isinstance(st, ast.AnnAssign) and any(isinstance(n, _OPT_DEP_ARG_BAD) for n in ast.walk(st.annotation))) or not _is_opt_dep_probe_call(st.value, cur_a): return False
            cur_a[tgt.id] = ""
        else:
            return False
    return True
def _os_cap_mut_names(stmts: list[ast.stmt]) -> frozenset[str]:
    out: set[str] = set()
    for st in stmts:
        for n in ast.walk(st):
            if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and (n.attr in _MEM_CAP_TARGET_NAMES or _NI_CAP_GUARD_RE.match(n.attr)):
                out.add(n.attr)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and (n.id in _MEM_CAP_NAME_TARGETS or _NI_CAP_GUARD_RE.match(n.id)):
                out.add(n.id)
            elif isinstance(n, _FN_CLS) and (n.name in _MEM_CAP_TARGET_NAMES or _NI_CAP_GUARD_RE.match(n.name)):
                out.add(n.name)
            elif isinstance(n, ast.Call) and (ch := _chain(n.func)) is not None and ch.rsplit(".", 1)[-1] in _OS_CAP_PATCH_LEAVES:
                for a in (*n.args, *(k.value for k in n.keywords)):
                    for sub in ast.walk(a):
                        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                            leaf = sub.value.rsplit(".", 1)[-1]
                            if leaf in _MEM_CAP_TARGET_NAMES or _NI_CAP_GUARD_RE.match(leaf):
                                out.add(leaf)
    return frozenset(out)
def _rebinds_names(stmts: list[ast.stmt], names: frozenset[str]) -> bool:
    for st in stmts:
        for n in ast.walk(st):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id in names:
                return True
            if isinstance(n, _FN_CLS) and n.name in names:
                return True
            if isinstance(n, _IMP_PAIR) and any(a.name == "*" or (a.asname or a.name.split(".", 1)[0]) in names for a in n.names):
                return True
            if isinstance(n, _GLOB_NONLOC) and any(nm in names for nm in n.names):
                return True
            if isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name in names:
                return True
            if isinstance(n, ast.MatchMapping) and n.rest in names:
                return True
            if isinstance(n, ast.arg) and n.arg in names:
                return True
    return False
def _has_exc_str_reason(call: ast.Call, exc_name: str, aliases: dict[str, str], mut_names: frozenset[str]) -> bool:
    if not exc_name or "str" in mut_names or "builtins" in mut_names:
        return False
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return False
    if len(call.args) > 1:
        return False
    kw = {k.arg: k.value for k in call.keywords if k.arg}
    if call.args and "reason" in kw:
        return False
    if "allow_module_level" in kw and not _bool_val(kw["allow_module_level"], False):
        return False
    reason = call.args[0] if call.args else kw.get("reason")
    if not isinstance(reason, ast.Call) or reason.keywords or len(reason.args) != 1:
        return False
    arg0 = reason.args[0]
    if not isinstance(arg0, ast.Name) or arg0.id != exc_name:
        return False
    return aliases.get("str", "str") in ("str", "builtins.str") and _resolve(reason.func, aliases) in ("str", "builtins.str")
def _is_ni_cap_handler(body: list[ast.stmt], exc_type: ast.expr | None, aliases: dict[str, str], mut_names: frozenset[str]) -> bool:
    if len(body) != 1 or exc_type is None or not isinstance(body[0], ast.Expr) or not isinstance(call := body[0].value, ast.Call):
        return False
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return False
    if any(isinstance(n, _OPT_DEP_ARG_BAD) for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a)):
        return False
    items = exc_type.elts if isinstance(exc_type, ast.Tuple) else [exc_type]
    if not items:
        return False
    for it in items:
        if _chain(it) is None or (res := _resolve(it, aliases)) not in _NI_CAP_EXCS or res.rsplit(".", 1)[-1] in mut_names:
            return False
        if res == "builtins.NotImplementedError" and "builtins" in mut_names:
            return False
    if (ch := _chain(call.func)) is None:
        return False
    leaf = ch.rsplit(".", 1)[-1]
    return bool(_NI_CAP_GUARD_RE.match(leaf)) and leaf not in mut_names
def _is_os_cap_handler(body: list[ast.stmt], exc_type: ast.expr | None, aliases: dict[str, str], mut_names: frozenset[str]) -> bool:
    if len(body) != 1 or exc_type is None or not isinstance(body[0], ast.Expr) or not isinstance(call := body[0].value, ast.Call):
        return False
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return False
    if any(isinstance(n, _OPT_DEP_ARG_BAD) for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a)):
        return False
    items = exc_type.elts if isinstance(exc_type, ast.Tuple) else [exc_type]
    if not items:
        return False
    for it in items:
        if _chain(it) is None or (res := _resolve(it, aliases)) not in _OS_CAP_EXCS or res.rsplit(".", 1)[-1] in mut_names:
            return False
    if (fres := _resolve(call.func, aliases)) in _OS_CAP_FUNCS:
        return fres.rsplit(".", 1)[-1] not in mut_names
    if isinstance(call.func, ast.Attribute) and call.func.attr in _OS_CAP_METHODS and call.func.attr not in mut_names:
        return all(isinstance(n, _OS_CAP_RECV_NODES) for n in ast.walk(call.func.value))
    return False
def _mem_size_ok(node: ast.AST) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return False
    if isinstance(node, ast.Tuple):
        if not node.elts:
            return False
        prod, all_const = 1, True
        for elt in node.elts:
            if isinstance(elt, ast.UnaryOp) and isinstance(elt.op, ast.USub):
                return False
            ok, val = _const_val(elt)
            if ok:
                if type(val) is not int or val <= 0:
                    return False
                prod *= val
            else:
                all_const = False
        return (prod >= _MEM_CAP_MIN_BYTES) if all_const else True
    ok, val = _const_val(node)
    if ok:
        return type(val) is int and val >= _MEM_CAP_MIN_BYTES
    return True
def _is_mem_cap_handler(body: list[ast.stmt], exc_type: ast.expr | None, aliases: dict[str, str], mut_names: frozenset[str]) -> bool:
    if len(body) != 1 or exc_type is None:
        return False
    st = body[0]
    tgt: ast.expr | None = None
    if isinstance(st, ast.Expr):
        call = st.value
    elif isinstance(st, ast.Assign) and len(st.targets) == 1:
        tgt, call = st.targets[0], st.value
    elif isinstance(st, ast.AnnAssign) and st.value is not None:
        if any(isinstance(n, _OPT_DEP_ARG_BAD) for n in ast.walk(st.annotation)):
            return False
        tgt, call = st.target, st.value
    else:
        return False
    if not isinstance(call, ast.Call):
        return False
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return False
    if any(isinstance(n, _OPT_DEP_ARG_BAD) for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a)):
        return False
    if (ch := _chain(call.func)) is None or (call_root := ch.split(".", 1)[0]) in mut_names:
        return False
    if tgt is not None:
        if (tch := _chain(tgt)) is None:
            return False
        blocked_tgt = _MEM_CAP_WATCH_NAMES | {"builtins", "pytest", "unittest", call_root}
        if any(p in blocked_tgt for p in tch.split(".")):
            return False
    items = exc_type.elts if isinstance(exc_type, ast.Tuple) else [exc_type]
    if not items:
        return False
    for it in items:
        if _chain(it) is None or (res := _resolve(it, aliases)) not in _MEM_CAP_EXCS or res.rsplit(".", 1)[-1] in mut_names:
            return False
        if res == "builtins.MemoryError" and "builtins" in mut_names:
            return False
    fres = _resolve(call.func, aliases)
    if fres is None or fres.rsplit(".", 1)[-1] in mut_names:
        return False
    if fres in _MEM_CAP_BUILTIN_FUNCS:
        if fres.startswith("builtins.") and "builtins" in mut_names:
            return False
        return len(call.args) == 1 and not call.keywords and _mem_size_ok(call.args[0])
    if fres in _MEM_CAP_NP_FUNCS:
        if "numpy" in mut_names:
            return False
        kw_seen: set[str] = set()
        for k in call.keywords:
            if k.arg not in _MEM_CAP_NP_KW or k.arg in kw_seen:
                return False
            kw_seen.add(k.arg)
        if len(call.args) > 3 or (call.args and "shape" in kw_seen):
            return False
        shape = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "shape"), None)
        return shape is not None and _mem_size_ok(shape)
    return False
def _opt_dep_scope_binds(stmts: list[ast.stmt]) -> set[str]:
    globs, nonlocs, locs = _scope_info([s for s in stmts if not isinstance(s, _IMP_PAIR)])
    inner_globs = {nm for s in stmts for n in ast.walk(s) if isinstance(n, ast.Global) for nm in n.names}
    attr_muts = {rn for s in stmts for n in ast.walk(s) if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and (rn := _root_name(n.value)) is not None}
    return globs | nonlocs | locs | inner_globs | attr_muts
def _param_cond_skip_funcs(dec: ast.AST, aliases: dict[str, str]) -> set[int]:
    out: set[int] = set()
    for n in ast.walk(dec):
        if not (isinstance(n, ast.Call) and _resolve(n.func, aliases) == "pytest.param"): continue
        for kw in n.keywords:
            if kw.arg != "marks": continue
            items = kw.value.elts if isinstance(kw.value, (ast.List, ast.Tuple)) else (kw.value,)
            for it in items:
                if isinstance(it, ast.Call) and _is_reasoned_cond_skip(it, aliases): out.add(id(it.func))
    return out
def _dec_skip_counts(dec: ast.AST, aliases: dict[str, str]) -> tuple[int, int]:
    cond_funcs = {id(dec.func)} if isinstance(dec, ast.Call) and _is_reasoned_cond_skip(dec, aliases) else _param_cond_skip_funcs(dec, aliases)
    tot = uncond = 0
    for n in ast.walk(dec):
        if not isinstance(n, ast.Call) and isinstance(n, (ast.Attribute, ast.Name)) and _resolve(n, aliases) in _SKIP_DECORATORS:
            tot += 1
            if id(n) not in cond_funcs: uncond += 1
    return tot, uncond
def _and_conjuncts(expr: ast.expr) -> list[ast.expr]:
    return [c for v in expr.values for c in _and_conjuncts(v)] if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And) else [expr]
def _hit_mut_root(name: str, mutated_roots: frozenset[str]) -> bool:
    parts = name.split(".")
    return any(".".join(parts[: i + 1]) in mutated_roots for i in range(len(parts)))
def _add_mut_str(mut: set[str], target: str) -> None:
    parts = target.split(".")
    mut.add(parts[0]); mut.update(".".join(parts[i:]) for i in range(len(parts)))
def _cond_canon(expr: ast.AST, aliases: dict[str, str], mutated_roots: frozenset[str] = frozenset()) -> str | None:
    if _const_val(expr)[0] or _bool_val(expr, True) or _bool_val(expr, False): return None
    def rec(n: ast.AST) -> str | None:
        if isinstance(n, (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda, *_COMPS)): return None
        if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) and (ch := _chain(n)) is not None:
            if (res := _resolve(n, aliases)) is None or _hit_mut_root(ch, mutated_roots) or _hit_mut_root(res, mutated_roots): return None
            return f"R:{res}"
        if isinstance(n, ast.Constant): return f"C:{type(n.value).__name__}:{n.value!r}"
        parts: list[str] = []
        for field, val in ast.iter_fields(n):
            if field == "ctx": continue
            if isinstance(val, list):
                sub = [rec(x) if isinstance(x, ast.AST) else repr(x) for x in val]
                if any(s is None for s in sub): return None
                parts.append(f"{field}=[{','.join(s for s in sub if s is not None)}]")
            elif isinstance(val, ast.AST):
                if (sv := rec(val)) is None: return None
                parts.append(f"{field}={sv}")
            else: parts.append(f"{field}={val!r}")
        return f"{type(n).__name__}({','.join(parts)})"
    return rec(expr)
def _cond_mut_roots(tree: ast.Module, mod_al: dict[str, set[str]], _excl_top_defs: frozenset[str] = frozenset()) -> tuple[bool, frozenset[str]]:
    if _mod_rebound(tree, False)[0]: return True, frozenset()
    mut: set[str] = set(); base_al = _init_al(mod_al); checked_p: set[int] = set(); bad_names = _DYN_NS_NAMES | _ATTR_MUT_CALLS | _OVERRIDE_DUNDERS | _ENV_ITEM_MUT_CALLS
    for st in tree.body:
        if isinstance(st, ast.ImportFrom) and st.level > 0: mut.update(a.asname or a.name for a in st.names if a.name != "*")
        elif not isinstance(st, (ast.Import, ast.ImportFrom)) and not (isinstance(st, ast.FunctionDef) and st.name in _excl_top_defs): mut.update(_block_binds(st))
    for n in ast.walk(tree):
        if _is_dyn_ns(n) or (isinstance(n, ast.Name) and n.id in bad_names) or (isinstance(n, ast.Attribute) and n.attr in bad_names) or (isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name in bad_names or a.name == "*" for a in n.names)): return True, frozenset()
        if isinstance(n, ast.Global): mut.update(n.names)
        if (isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del))) or (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUT_PY_METHODS):
            if rn := _root_name(n.func.value if isinstance(n, ast.Call) else n.value): mut.add(rn)
    _p_res = lambda n, al: {r for r in _resolve_all(n, al) if r in _PATCH_ALL_CALLS or r == "mocker.patch" or r.endswith((".patch.object", ".patch.multiple", ".patch.dict"))}
    _p_arg = lambda a: {"mocker"} if a == "mocker" else {f"__arg_{a}"}
    def _add_res(rs: set[str]) -> None: [mut.update((r, r.split(".", 1)[0])) for r in rs]
    def _rec_mut(nd: ast.AST, al: dict[str, set[str]], is_sub: bool = False, slc: ast.AST | None = None) -> bool:
        rs, bad = _resolve_ex(nd, al)
        if bad: return True
        if any(_is_sm(r) for r in rs):
            if is_sub and (sv := _cstr(slc)): _add_mut_str(mut, sv)
            else: return True
        _add_res(rs); return False
    def vp(n: ast.AST, al: dict[str, set[str]]) -> bool:
        if isinstance(n, ast.Call) and (rs := _p_res(n.func, al)):
            fn_n: ast.AST | None = n.func
            while isinstance(fn_n, ast.Attribute): checked_p.add(id(fn_n)); fn_n = fn_n.value
            if isinstance(fn_n, ast.Name): checked_p.add(id(fn_n))
            if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords): return True
            kw = {k.arg: k.value for k in n.keywords if k.arg}
            if any(r.endswith((".object", ".multiple", ".dict")) for r in rs):
                is_dict, is_obj = any(r.endswith(".dict") for r in rs), any(r.endswith(".object") for r in rs)
                if (tgt := n.args[0] if n.args else kw.get("in_dict" if is_dict else "target")) is None: return True
                if is_dict and (tv := _cstr(tgt)): _add_mut_str(mut, tv); tgt_res, tch, is_sm = {tv}, tv, _is_sm(tv)
                else:
                    tgt_res, tgt_bad = _resolve_ex(tgt, al)
                    if tgt_bad or ((tch := _chain(tgt)) is None and not tgt_res): return True
                    if tch: mut.update((tch.split(".", 1)[0], tch))
                    _add_res(tgt_res); is_sm = any(_is_sm(r) for r in tgt_res)
                if is_dict:
                    if not is_sm: return False
                    clr, val_arg, ex_kw = (n.args[2] if len(n.args) >= 3 else kw.get("clear")), (n.args[1] if len(n.args) >= 2 else kw.get("values")), {k: v for k, v in kw.items() if k not in ("in_dict", "values", "clear")}
                    if (clr is not None and not (isinstance(clr, ast.Constant) and not clr.value)) or (val_arg is None and not ex_kw): return True
                    if isinstance(val_arg, ast.Dict):
                        if not all(k is not None and _cstr(k) for k in val_arg.keys): return True
                        [_add_mut_str(mut, k.value) for k in val_arg.keys]  # type: ignore[union-attr]
                    elif val_arg is not None and not (isinstance(val_arg, (ast.Tuple, ast.List)) and not val_arg.elts and ex_kw): return True
                    [_add_mut_str(mut, k) for k in ex_kw]; return False
                if is_obj:
                    if not (av := _cstr(n.args[1] if len(n.args) >= 2 else kw.get("attribute"))) or (av == "modules" and ("sys" in tgt_res or tch == "sys")): return True
                    mut.add(av); (mut.add(f"{tch}.{av}") if tch else None); [mut.add(f"{r}.{av}") for r in tgt_res]
                if any(r.endswith(".multiple") for r in rs):
                    if "modules" in kw and ("sys" in tgt_res or tch == "sys"): return True
                    mut.update(kw.keys())
                return False
            if not (av := _cstr(n.args[0] if n.args else kw.get("target"))): return True
            _add_mut_str(mut, av); return False
        if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)):
            if _rec_mut(n.value, al, isinstance(n, ast.Subscript), n.slice if isinstance(n, ast.Subscript) else None): return True
        elif isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and n.func.attr in _MUT_PY_METHODS:
                if _rec_mut(n.func.value, al) or (n.func.attr in ("__setitem__", "__delitem__", "__ior__") and n.args and _rec_mut(n.args[0], al)): return True
            else:
                f_res, f_bad = _resolve_ex(n.func, al)
                if f_bad: return True
                for r in f_res:
                    if "." in r and (lf := r.rsplit(".", 1)[1]) in _MUT_PY_METHODS:
                        if _is_sm(rv := r.rsplit(".", 1)[0]) or (lf in ("__setitem__", "__delitem__", "__ior__") and n.args and _rec_mut(n.args[0], al)): return True
                        _add_res({rv})
        return isinstance(n, (ast.Name, ast.Attribute)) and id(n) not in checked_p and bool(_p_res(n, al))
    vs = lambda s, al: isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name) and _rec_mut(s.target, al)
    if any(_walk_stmts_al([st], _cp_al(base_al), vp, vs, arg_fn=_p_arg) for st in tree.body): return True, frozenset()
    return False, frozenset(mut)
def _dec_cond_expr(dec: ast.AST, aliases: dict[str, str]) -> ast.expr | None:
    if not isinstance(dec, ast.Call) or not _is_reasoned_cond_skip(dec, aliases) or (res := _resolve(dec.func, aliases)) not in ("pytest.mark.skipif", "unittest.skipIf"): return None
    kw = {k.arg: k.value for k in dec.keywords if k.arg}
    conds = (list(dec.args) or ([kw["condition"]] if "condition" in kw else [])) if res == "pytest.mark.skipif" else ([dec.args[0]] if dec.args else ([kw["condition"]] if "condition" in kw else []))
    return conds[0] if len(conds) == 1 else None
def _dec_cond_sig(dec: ast.AST, aliases: dict[str, str], mutated_roots: frozenset[str], bad_cond: bool) -> str | None:
    if bad_cond or (cond := _dec_cond_expr(dec, aliases)) is None: return None
    return _cond_canon(cond, aliases, mutated_roots)
def _cls_skip_counts(cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int], mutated_roots: frozenset[str] = frozenset(), bad_cond: bool = False) -> tuple[int, int, list[str]]:
    if not cls_node or not cls_node.decorator_list or any((cls_node.decorator_list[-1].end_lineno or cls_node.decorator_list[-1].lineno) < ln <= cls_node.lineno for ln in reasoned): return 0, 0, []
    tot = uncond = 0; csigs: list[str] = []
    for d in cls_node.decorator_list:
        if not any(d.lineno <= ln <= (d.end_lineno or d.lineno) for ln in reasoned):
            h, u = _dec_skip_counts(d, mod_a); tot += h; uncond += u
            if h == 1 and u == 0 and (cs := _dec_cond_sig(d, mod_a, mutated_roots, bad_cond)): csigs.append(cs)
    return tot, uncond, csigs
def _iter_tests_tc(tree: ast.Module) -> tuple[dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]], set[int]]:
    out: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]] = {}; tc: set[str] = set(); tc_ids: set[int] = set(); aliases: dict[str, str] = {}
    for n in tree.body:
        if isinstance(n, _FN) and n.name.startswith("test_"): out[n.name] = (n, None)
        elif isinstance(n, ast.ClassDef):
            is_tc = any((isinstance(b, ast.Name) and b.id in tc) or bool((r := _resolve(b, aliases)) and r.rsplit(".", 1)[-1].endswith("TestCase")) for b in n.bases)
            if is_tc: tc.add(n.name); tc_ids.add(id(n))
            else: tc.discard(n.name)
            out.update({f"{n.name}.{c.name}": (c, n) for c in n.body if isinstance(c, _FN) and c.name.startswith("test" if is_tc else "test_")})
        _apply_alias(aliases, n)
    return out, tc_ids
def _iter_tests(tree: ast.Module) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]]:
    return _iter_tests_tc(tree)[0]
def _is_callable_raises(call: ast.Call, aliases: dict[str, str]) -> bool | None:
    return None if not (res := _resolve_or_self(call.func, aliases)[1]) or (leaf := res.rsplit(".", 1)[-1]) not in _RAISES_SUFFIXES else (len(call.args) > (idx := 2 if leaf.endswith("Regex") else 1) and not (isinstance(call.args[idx], ast.Constant) and call.args[idx].value is None))
_fn_args = lambda fn: {a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg) if a is not None}
def _scope_info(stmts: list[ast.stmt], *, include_imports: bool = True, keep_gn: bool = False) -> tuple[set[str], set[str], set[str]]:
    globs: set[str] = set(); nonlocs: set[str] = set(); locs: set[str] = set()
    def rec(node: ast.AST) -> None:
        nt = type(node)
        if nt is ast.Name:
            if isinstance(node.ctx, (ast.Store, ast.Del)): locs.add(node.id)
            return
        if nt is ast.Lambda or isinstance(node, _SCOPE_LEAVES): return
        if isinstance(node, _FN_CLS):
            locs.add(node.name)
            exs = (*node.bases, *(k.value for k in node.keywords)) if nt is ast.ClassDef else (*node.args.defaults, *(d for d in node.args.kw_defaults if d), *(a.annotation for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs, node.args.vararg, node.args.kwarg) if a and a.annotation), *([node.returns] if node.returns else ()))
            for ex in (*node.decorator_list, *exs): rec(ex)
            return
        if isinstance(node, _GLOB_NONLOC): (globs if nt is ast.Global else nonlocs).update(node.names); return
        if isinstance(node, _IMP_PAIR):
            if include_imports: locs.update(a.asname or a.name.split(".", 1)[0] for a in node.names if a.name != "*")
            return
        if nm := (node.name if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) else (node.rest if nt is ast.MatchMapping else (node.name.id if _TYPE_ALIAS and nt is _TYPE_ALIAS and type(node.name) is ast.Name else None))): locs.add(nm)
        if isinstance(node, _COMPS):
            for ch in ast.iter_child_nodes(node):
                if type(ch) is ast.comprehension:
                    rec(ch.iter)
                    for fl in ch.ifs: rec(fl)
                else: rec(ch)
            return
        for ch in ast.iter_child_nodes(node): rec(ch)
    for st in stmts: rec(st)
    return globs, nonlocs, locs if keep_gn else (locs - globs - nonlocs)
_fn_scope_info, _block_binds = (lambda fn: _scope_info(fn.body)), (lambda st: set().union(*_scope_info([st])))
_is_dc = lambda n, ia, sh: isinstance(n, ast.Call) and ia is not None and bool(ch := _chain(n.func)) and ch.split(".")[0] not in (sh or ()) and _resolve(n.func, ia) == "copy.deepcopy"
def _root_name(node: ast.AST, imp_a: dict[str, str] | None = None, sh: set[str] | None = None) -> str | None:
    while isinstance(node, (ast.Attribute, ast.Subscript)) or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        if _is_dc(node, imp_a, sh): return None
        node = node.func.value if isinstance(node, ast.Call) else node.value
    return None if _is_dc(node, imp_a, sh) else (node.id if isinstance(node, ast.Name) else None)
def _val_edges(val: ast.AST, imp_a: dict[str, str], sh: set[str]) -> list[tuple[str, int]]:
    if isinstance(val, ast.Name): return [(val.id, 0)]
    if isinstance(val, (ast.Subscript, ast.Attribute)): return [(rn, 1 if isinstance(val, ast.Subscript) and isinstance(val.slice, ast.Slice) else 2)] if (rn := _root_name(val.value, imp_a, sh)) else []
    if isinstance(val, (ast.Dict, ast.List, ast.Tuple, ast.Set)): return [(rn, 1) for e in (val.values if isinstance(val, ast.Dict) else val.elts) if (rn := _root_name(e.value if isinstance(e, ast.Starred) else e, imp_a, sh))]
    if isinstance(val, ast.Call):
        ok = bool(ch := _chain(val.func)) and ch.split(".")[0] not in sh; res = _resolve(val.func, imp_a) if ok else None
        if res == "copy.deepcopy": return []
        if (res in ("copy.copy", "dict", "list", "set") and len(val.args) == 1) or (isinstance(val.func, ast.Attribute) and val.func.attr == "copy" and not val.args and not val.keywords): return [(rn, 1)] if (rn := _root_name(val.args[0] if res in ("copy.copy", "dict", "list", "set") else val.func.value, imp_a, sh)) else []
    return [(rn, 2)] if (rn := _root_name(val, imp_a, sh)) else []
def _add_alias(edges: dict[str, set[tuple[str, int]]], tgt: ast.AST, val: ast.AST, imp_a: dict[str, str], sh: set[str], force: int | None = None) -> None:
    if force is None and isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(val, (ast.Tuple, ast.List)) and len(tgt.elts) == len(val.elts): [_add_alias(edges, te, ve, imp_a, sh) for te, ve in zip(tgt.elts, val.elts)]
    elif (ve := [(rn, 2 if force == 2 else 1) for rn, _ in _val_edges(val, imp_a, sh)] if force is not None else _val_edges(val, imp_a, sh)):
        st = {x.value.id for x in ast.walk(tgt) if isinstance(x, ast.Starred) and isinstance(x.value, ast.Name)}
        [edges.setdefault(nm, set()).update((rn, 1) for rn, _ in ve) for nm in st]
        [edges.setdefault(x.id, set()).update(ve) for x in ast.walk(tgt) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store) and x.id not in st]
def _bare_calls(node: ast.AST, bound: frozenset[str] = frozenset()) -> set[str]:
    if isinstance(node, (*_FN, ast.ClassDef)): return set()
    if isinstance(node, ast.Lambda): return _bare_calls(node.body, bound | _fn_args(node)).union(*(_bare_calls(d, bound) for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x))))
    if isinstance(node, _COMPS):
        cur, out = bound, set()
        for g in node.generators:
            out |= _bare_calls(g.iter, cur); cur |= {x.id for x in ast.walk(g.target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}; out.update(*( _bare_calls(fl, cur) for fl in g.ifs ))
        return out.union(*(_bare_calls(getattr(node, a), cur) for a in ("elt", "key", "value") if hasattr(node, a)))
    return ({node.func.id} if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id not in bound else set()).union(*(_bare_calls(ch, bound) for ch in ast.iter_child_nodes(node)))
def _cached_scope(fn: ast.FunctionDef | ast.AsyncFunctionDef, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None) -> tuple[set[str], set[str], set[str]]:
    if sc_cache is None: return _fn_scope_info(fn)
    if (hit := sc_cache.get(id(fn))) is not None: return hit
    res = _fn_scope_info(fn); sc_cache[id(fn)] = res; return res
def _single_assign_info(fn: ast.FunctionDef | ast.AsyncFunctionDef, mod_a: dict[str, str], sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> tuple[Counter[str], set[str]]:
    globs, nonlocs, _ = _cached_scope(fn, sc_cache); counts: Counter[str] = Counter(); sh: set[str] = globs | nonlocs | _fn_args(fn); imp_names: set[str] = set(); imp_a = dict(mod_a)
    [_apply_alias(imp_a, st) for st in fn.body if isinstance(st, _IMP_PAIR)]
    assigns: list[ast.Assign | ast.AnnAssign] = []; for_nodes: list[ast.For | ast.AsyncFor] = []; mut_nodes: list[ast.AST] = []; augs: list[ast.AugAssign] = []
    for n in ast.walk(fn):
        nt = type(n)
        if nt is ast.Name:
            if isinstance(n.ctx, (ast.Store, ast.Del)): counts[n.id] += 1
        elif nt is ast.AugAssign: augs.append(n)
        elif (nt is ast.Assign or nt is ast.AnnAssign) and n.value is not None: assigns.append(n)
        elif nt is ast.For or nt is ast.AsyncFor: for_nodes.append(n)
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name: sh.add(n.name)
        elif (nt is ast.MatchMapping and n.rest) or (isinstance(n, _FN_CLS) and n is not fn): sh.add(n.rest if nt is ast.MatchMapping else n.name)
        elif isinstance(n, _IMP_PAIR): imp_names.update(a.asname or a.name.split(".", 1)[0] for a in n.names if a.name != "*")
        elif ((nt is ast.Attribute or nt is ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))) or (nt is ast.Call and type(n.func) is ast.Attribute and n.func.attr in _MUT_PY_METHODS): mut_nodes.append(n)
    sh |= counts.keys(); taint: set[str] = set(); edges: dict[str, set[tuple[str, int]]] = {}; seen: set[tuple[str, int]] = set(); q: list[tuple[str, int]] = []; imm_d: dict[str, set[object]] = {}; bad_k: dict[str, set[object]] = {}; dirty: set[str] = set(); skip_s: set[int] = set(); sub_muts: list[ast.Subscript] = []; add_t = lambda nm, d: (seen.add((nm, d)), taint.add(nm), q.append((nm, d))) if (nm, d) not in seen else None
    for n in augs: skip_s.add(id(n.target))
    for n in assigns:
        tgts = n.targets if type(n) is ast.Assign else (n.target,)
        [_add_alias(edges, t, n.value, imp_a, sh) for t in tgts]
        [skip_s.add(id(t)) for t in tgts if type(t) is ast.Subscript and type(t.value) is ast.Name and _is_imm_rhs(n.value)]
        if len(tgts) == 1 and type(tgts[0]) is ast.Name and counts[tgts[0].id] == 1 and type(n.value) is ast.Dict: imm_d.update({tgts[0].id: _imm_dict_keys(n.value)})
    for n in for_nodes: _add_alias(edges, n.target, n.iter, imp_a, sh, force=2)
    for n in mut_nodes:
        recv = n.func.value if type(n) is ast.Call else n.value
        if recv is None: continue
        if type(n) is ast.Subscript and type(n.value) is ast.Name: sub_muts.append(n)
        elif type(n) is ast.Call and (rn := _root_name(recv, imp_a, sh)) is not None: dirty.add(rn)
        if (rn := _root_name(recv, imp_a, sh)) is not None: add_t(rn, 1 if type(recv) is ast.Name else 2)
    [bad_k.setdefault(s.value.id, set()).add(kc[1]) if (kc := _const_val(s.slice))[0] and isinstance(kc[1], _IMM_TYPES) else dirty.add(s.value.id) for s in sub_muts if id(s) not in skip_s]; z_srcs = {s for es in edges.values() for s, ek in es if ek == 0}
    [add_t(rn, 1 if isinstance(t, ast.Name) or imm_sub else 2) for n in augs if isinstance(t := n.target, (ast.Name, ast.Attribute, ast.Subscript)) and (rn := _root_name(t.value if (imm_sub := isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and bool(es := edges.get(t.value.id)) and counts[t.value.id] == 1 and t.value.id not in (dirty | z_srcs) and (kc := _const_val(t.slice))[0] and isinstance(kc[1], _IMM_TYPES) and kc[1] not in bad_k.get(t.value.id, ()) and all(ek == 1 and kc[1] in (imm_d.get(src) or ()) for src, ek in es)) else t, imp_a, sh)) is not None]
    while q: nm, d = q.pop(); [add_t(src, nt) for src, ek in edges.get(nm, ()) if (nt := 0 if (ek == 1 and d == 1) else (2 if ek else d))]
    return counts, (sh - (counts.keys() - taint)) | imp_names | taint
def _tuple_eq_pairs(expr: ast.expr) -> list[tuple[ast.expr, ast.expr]] | None:
    if not (isinstance(expr, ast.Compare) and len(expr.ops) == 1 and isinstance(expr.ops[0], ast.Eq) and isinstance(expr.left, ast.Tuple) and isinstance(expr.comparators[0], ast.Tuple)): return None
    le, re_ = expr.left.elts, expr.comparators[0].elts
    if len(le) < 2 or len(le) != len(re_) or any(isinstance(e, ast.Starred) for e in (*le, *re_)): return None
    return list(zip(le, re_))
def _const_dict_keys_unique(keys: list[ast.expr | None]) -> bool:
    seen: dict[object, int] = {}
    for k in keys:
        if k is None or not (cv := _const_val(k))[0]: return False
        try: seen[cv[1]] = 1
        except TypeError: return False
    return len(seen) == len(keys)
def _param_argnames(dec: ast.Call) -> list[str]:
    na = dec.args[0]
    if isinstance(na, ast.Constant) and isinstance(na.value, str): return [x.strip() for x in na.value.split(",") if x.strip()]
    if isinstance(na, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in na.elts): return [e.value.strip() for e in na.elts if e.value.strip()]
    return []
def _param_rows_arity_ok(items: list[ast.expr], n_args: int) -> bool:
    return n_args == 1 or all(isinstance(el, (ast.List, ast.Tuple)) and len(el.elts) == n_args and not any(isinstance(x, ast.Starred) for x in el.elts) for el in items)
def _collect_param_cands(stmts: list[ast.stmt]) -> dict[str, tuple[str, ast.List | ast.Tuple | ast.Dict, int]]:
    cands: dict[str, tuple[str, ast.List | ast.Tuple | ast.Dict, int]] = {}
    for i, s in enumerate(stmts):
        if isinstance(s, (ast.Assign, ast.AnnAssign)) and (t := _single_target_name(s)) is not None and isinstance(s.value, (ast.List, ast.Tuple, ast.Dict)):
            cands[t.id] = ("dict" if isinstance(s.value, ast.Dict) else "seq", s.value, i)
    return cands
def _has_scope_import(stmts: list[ast.stmt]) -> bool:
    def rec(node: ast.AST) -> bool:
        if isinstance(node, (*_FN, ast.ClassDef)): return False
        if isinstance(node, (ast.Import, ast.ImportFrom)): return True
        return any(rec(ch) for ch in ast.iter_child_nodes(node))
    return any(rec(st) for st in stmts)
def _scan_param_scope(root: ast.AST) -> tuple[bool, Counter[str], set[str]]:
    store_cnt: Counter[str] = Counter(); blocked: set[str] = set()
    for n in ast.walk(root):
        if _is_dyn_ns(n): return True, store_cnt, blocked
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): store_cnt[n.id] += 1
        elif isinstance(n, (*_FN, ast.ClassDef)): blocked.add(n.name)
        elif isinstance(n, ast.arg): blocked.add(n.arg)
        elif isinstance(n, (ast.Global, ast.Nonlocal)): blocked.update(n.names)
        elif isinstance(n, (ast.Import, ast.ImportFrom)): blocked.update(a.asname or a.name.split(".", 1)[0] for a in n.names if a.name != "*")
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name: blocked.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest: blocked.add(n.rest)
        elif _TYPE_ALIAS and isinstance(n, _TYPE_ALIAS) and isinstance(n.name, ast.Name): blocked.add(n.name.id)
    return False, store_cnt, blocked
def _allowed_param_loads(fns: list[tuple[int, ast.FunctionDef | ast.AsyncFunctionDef]], cands: dict[str, tuple[str, ast.List | ast.Tuple | ast.Dict, int]], mod_a: dict[str, str], dec_binds: frozenset[str] = frozenset()) -> set[int]:
    allowed: set[int] = set()
    for fn_idx, fn in fns:
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and _resolve(d.func, mod_a) == "pytest.mark.parametrize"): continue
            if ((ch := _chain(d.func)) and ch.split(".", 1)[0] in dec_binds) or len(d.args) != 2 or any(isinstance(a, ast.Starred) for a in d.args) or any(k.arg != "ids" for k in d.keywords): continue
            for arg in (d.args[1], *(kw.value for kw in d.keywords if kw.arg == "ids")):
                if isinstance(arg, ast.Name) and (cd := cands.get(arg.id)) is not None and cd[0] == "seq" and fn_idx > cd[2]: allowed.add(id(arg))
                elif isinstance(arg, ast.Call) and not arg.args and not arg.keywords and isinstance(arg.func, ast.Attribute) and arg.func.attr in ("values", "keys", "items") and isinstance(arg.func.value, ast.Name) and (cd := cands.get(arg.func.value.id)) is not None and cd[0] == "dict" and fn_idx > cd[2]: allowed.add(id(arg.func.value))
    return allowed
def _finalize_param_seqs(root: ast.AST, cands: dict[str, tuple[str, ast.List | ast.Tuple | ast.Dict, int]], store_cnt: Counter[str], blocked: set[str], allowed_loads: set[int], mod_a: dict[str, str]) -> dict[str, tuple[str, int, int, list[ast.expr]]]:
    for n in ast.walk(root):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in cands and id(n) not in allowed_loads: blocked.add(n.id)
    out: dict[str, tuple[str, int, int, list[ast.expr]]] = {}
    for nm, (kind, node, _) in cands.items():
        if store_cnt[nm] != 1 or nm in blocked: continue
        if isinstance(node, (ast.List, ast.Tuple)):
            if not node.elts or any(isinstance(e, ast.Starred) or _skip_hits(e, mod_a) > 0 for e in node.elts): continue
            out[nm] = (kind, len({ast.dump(e) for e in node.elts}), 0, node.elts)
        elif isinstance(node, ast.Dict) and node.values and _const_dict_keys_unique(node.keys) and not any(_skip_hits(k, mod_a) > 0 for k in node.keys if k is not None) and not any(_skip_hits(v, mod_a) > 0 for v in node.values):
            out[nm] = (kind, len({ast.dump(v) for v in node.values}), len(node.keys), node.values)
    return out
def _safe_mod_param_seqs(tree: ast.Module, mod_a: dict[str, str], *, mr: tuple[bool, set[str]] | None = None) -> dict[str, tuple[str, int, int, list[ast.expr]]]:
    if not (cands := _collect_param_cands(tree.body)) or (mr if mr is not None else _mod_rebound(tree, skip_imports=False))[0]: return {}
    dyn, store_cnt, blocked = _scan_param_scope(tree)
    if dyn: return {}
    stmt_idx = {id(st): i for i, st in enumerate(tree.body)}
    fns = [(stmt_idx[id(cls or fn)], fn) for fn, cls in _iter_tests(tree).values()]
    return _finalize_param_seqs(tree, cands, store_cnt, blocked, _allowed_param_loads(fns, cands, mod_a), mod_a)
def _safe_cls_param_seqs(tree: ast.Module, cls_node: ast.ClassDef, mod_a: dict[str, str], *, mr: tuple[bool, set[str]] | None = None) -> dict[str, tuple[str, int, int, list[ast.expr]]]:
    if cls_node.bases or cls_node.keywords or cls_node.decorator_list or _has_scope_import(cls_node.body) or not (cands := _collect_param_cands(cls_node.body)) or (mr if mr is not None else _mod_rebound(tree, skip_imports=False))[0]: return {}
    dyn, store_cnt, blocked = _scan_param_scope(cls_node)
    if dyn: return {}
    for n in ast.walk(tree):
        if _is_dyn_ns(n): return {}
        if isinstance(n, ast.Attribute) and n.attr in cands: blocked.add(n.attr)
    dec_binds = frozenset().union(*(_block_binds(st) for st in cls_node.body))
    fns = [(i, st) for i, st in enumerate(cls_node.body) if isinstance(st, _FN) and st.name.startswith("test_")]
    return _finalize_param_seqs(cls_node, cands, store_cnt, blocked, _allowed_param_loads(fns, cands, mod_a, dec_binds), mod_a)
_CLS_SAFE_DECS, _ATTR_MUT_CALLS, _DYN_NS_NAMES = frozenset({"staticmethod", "classmethod"}), frozenset({"setattr", "delattr", "__setattr__", "__delattr__"}), frozenset({"eval", "exec", "globals", "locals", "vars"})
_SAFE_FRESH_CTORS = frozenset({"unittest.mock.MagicMock", "unittest.mock.AsyncMock", "mock.MagicMock", "mock.AsyncMock", "types.SimpleNamespace"})
_SAFE_FRESH_LEAVES, _SAFE_FRESH_ROOTS = frozenset({"MagicMock", "AsyncMock", "SimpleNamespace", "__new__", "__bases__", "__class__", "__globals__", "__builtins__"}), frozenset({"unittest", "mock", "types", "builtins", "setattr"})
_SAFE_FRESH_PFXS, _FRESH_MODS, _FRESH_NS, _is_fresh_tgt = ("unittest.mock", "mock", "types.SimpleNamespace"), frozenset({"unittest", "unittest.mock", "mock", "types", "builtins", "inspect"}), frozenset({"__globals__", "__builtins__"}), (lambda r: r in ("types", "unittest", "builtins.setattr") or any(r == p or r.startswith(p + ".") for p in _SAFE_FRESH_PFXS))
_ENV_ITEM_MUT_CALLS = frozenset({"setenv", "delenv", "setitem", "delitem", "putenv", "unsetenv"})
_UNSAFE_HELPER_NAMES = frozenset({"skip", "xfail", "SkipTest", "exit", "quit", "_exit", "eval", "exec", "globals", "locals"})
_UNSAFE_HELPER_LEAVES = frozenset({"skipTest", "SkipTest", "eval", "exec", "globals", "locals"})
_UNSAFE_HELPER_CALLS = _SKIP_CALLS | _EXIT_ZERO_CALLS | {"eval", "exec", "globals", "locals", "builtins.eval", "builtins.exec", "builtins.globals", "builtins.locals", "pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail", "unittest.skip", "unittest.skipIf", "unittest.skipUnless", "unittest.expectedFailure", "unittest.SkipTest", "SkipTest", "skipTest"}
_OVERRIDE_DUNDERS, _PATCH_CALLS = frozenset({"__dict__", "__getattribute__", "__getattr__", "__setattr__", "__delattr__"}), frozenset({"unittest.mock.patch", "unittest.mock.patch.object", "mock.patch", "mock.patch.object"})
_PATCH_ALL_CALLS, _BUILTIN_UNSAFE = _PATCH_CALLS | {"unittest.mock.patch.multiple", "mock.patch.multiple"}, ("exit", "quit", "eval", "exec", "globals", "locals", "SkipTest")
_UNRES, _cstr, _is_sm = "__UNRES__", (lambda x: x.value if isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value else None), (lambda r: r == "sys.modules" or r.endswith(".sys.modules"))
def _resolve_ex(node: ast.AST, al: dict[str, set[str]]) -> tuple[set[str], bool]:
    if isinstance(node, ast.Name): return ((s - {_UNRES}, _UNRES in s) if (s := al[node.id]) else (set(), False)) if node.id in al else ({node.id}, False)
    if isinstance(node, ast.Attribute): base, bad = _resolve_ex(node.value, al); return {f"{b}.{node.attr}" for b in base}, bad
    if isinstance(node, ast.Subscript):
        base, bad = _resolve_ex(node.value, al)
        return (({sv}, bad) if (sv := _cstr(node.slice)) else (set(), True)) if any(_is_sm(b) for b in base) else (set(), bad)
    if isinstance(node, ast.NamedExpr): return _resolve_ex(node.value, al)
    if isinstance(node, ast.IfExp): br, bb = _resolve_ex(node.body, al); er, eb = _resolve_ex(node.orelse, al); return br | er, bb or eb
    if isinstance(node, ast.BoolOp):
        res: set[str] = set(); bad = False
        for v in node.values: vr, vb = _resolve_ex(v, al); res |= vr; bad = bad or vb
        return res, bad
    if isinstance(node, ast.Call):
        f_res, f_bad = _resolve_ex(node.func, al); no_kw = not node.keywords and not any(isinstance(a, ast.Starred) for a in node.args)
        if f_res & {"getattr", "builtins.getattr"}:
            if not no_kw or len(node.args) < 2: return set(), True
            obj_res, obj_bad = _resolve_ex(node.args[0], al)
            if len(node.args) == 2 and (sv := _cstr(node.args[1])): return {f"{b}.{sv}" for b in obj_res}, obj_bad
            return set(), obj_bad or any(not b.startswith("__arg_") for b in obj_res)
        if any(f == "sys.modules.get" or f.endswith(".sys.modules.get") for f in f_res):
            return ({sv}, f_bad) if no_kw and node.args and (sv := _cstr(node.args[0])) else (set(), True)
        if f_res & {"importlib.import_module", "__import__", "builtins.__import__"}:
            return ({sv}, f_bad) if no_kw and len(node.args) == 1 and (sv := _cstr(node.args[0])) else (set(), True)
        return set(), f_bad
    return set(), False
_resolve_all = lambda node, al: _resolve_ex(node, al)[0]
_resolve_al_val = lambda node, al: (lambda r, b: r | ({_UNRES} if b else set()))(*_resolve_ex(node, al))
_cp_al = lambda al: {k: set(v) for k, v in al.items()}
_bind_al = lambda al, tgt: [al.__setitem__(n.id, set()) for n in (ast.walk(tgt) if tgt is not None else ()) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
_merge_al = lambda dst, brs: [dst.__setitem__(k, set().union(*(b.get(k, set()) for b in brs))) for k in set().union(dst.keys(), *(b.keys() for b in brs))]
_fn_hdr_exprs = lambda fn: [*fn.decorator_list, *fn.args.defaults, *(d for d in fn.args.kw_defaults if d), *(a.annotation for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg) if a and a.annotation), *([fn.returns] if fn.returns else ())]
def _bind_fn_params(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, dst: dict[str, set[str]], src: dict[str, set[str]], arg_fn=None) -> None:
    pos = [*fn.args.posonlyargs, *fn.args.args]; defs = [None] * (len(pos) - len(fn.args.defaults)) + list(fn.args.defaults)
    [dst.__setitem__(a.arg, _resolve_al_val(d, src) if d is not None else (arg_fn(a.arg) if arg_fn else set())) for a, d in [*zip(pos, defs), *zip(fn.args.kwonlyargs, fn.args.kw_defaults), (fn.args.vararg, None), (fn.args.kwarg, None)] if a is not None]
def _walk_expr_al(expr: ast.AST, al: dict[str, set[str]], visit, arg_fn=None) -> bool:
    if visit(expr, al): return True
    if isinstance(expr, ast.Lambda):
        la = _cp_al(al); _bind_fn_params(expr, la, al, arg_fn)
        return any(_walk_expr_al(d, al, visit, arg_fn) for d in (*expr.args.defaults, *(x for x in expr.args.kw_defaults if x))) or _walk_expr_al(expr.body, la, visit, arg_fn)
    if isinstance(expr, _COMPS):
        ca = _cp_al(al)
        for g in expr.generators:
            if _walk_expr_al(g.iter, ca, visit, arg_fn): return True
            _bind_al(ca, g.target)
            if any(_walk_expr_al(fl, ca, visit, arg_fn) for fl in g.ifs): return True
        return any(_walk_expr_al(getattr(expr, a), ca, visit, arg_fn) for a in ("elt", "key", "value") if hasattr(expr, a))
    if isinstance(expr, ast.NamedExpr):
        if _walk_expr_al(expr.value, al, visit, arg_fn): return True
        al[expr.target.id] = _resolve_al_val(expr.value, al); return False
    return any(_walk_expr_al(ch, al, visit, arg_fn) for ch in ast.iter_child_nodes(expr))
def _walk_stmts_al(stmts: list[ast.stmt], al: dict[str, set[str]], visit_expr, visit_stmt=None, arg_fn=None) -> bool:
    for s in stmts:
        if visit_stmt is not None and visit_stmt(s, al): return True
        if isinstance(s, ast.Import): [al.__setitem__(a.asname or a.name.split(".", 1)[0], {a.name if a.asname else a.name.split(".", 1)[0]}) for a in s.names]
        elif isinstance(s, ast.ImportFrom): [al.__setitem__(a.asname or a.name, {f"{s.module}.{a.name}"} if (s.module and s.level == 0) else set()) for a in s.names if a.name != "*"]
        elif isinstance(s, (ast.Assign, ast.AnnAssign)):
            tgts = s.targets if isinstance(s, ast.Assign) else (s.target,)
            if (isinstance(s, ast.AnnAssign) and _walk_expr_al(s.annotation, al, visit_expr, arg_fn)) or (s.value is not None and _walk_expr_al(s.value, al, visit_expr, arg_fn)) or any(_walk_expr_al(t, al, visit_expr, arg_fn) for t in tgts): return True
            [al.__setitem__(t.id, _resolve_al_val(s.value, al)) if isinstance(t, ast.Name) and s.value is not None else _bind_al(al, t) for t in tgts]
        elif isinstance(s, ast.AugAssign):
            if _walk_expr_al(s.value, al, visit_expr, arg_fn) or _walk_expr_al(s.target, al, visit_expr, arg_fn): return True
        elif isinstance(s, (*_FN, ast.ClassDef)):
            hdr = _fn_hdr_exprs(s) if isinstance(s, _FN) else (*s.decorator_list, *s.bases, *(k.value for k in s.keywords)); sa = _cp_al(al)
            if isinstance(s, _FN): _bind_fn_params(s, sa, al, arg_fn)
            if any(_walk_expr_al(ex, al, visit_expr, arg_fn) for ex in hdr) or _walk_stmts_al(s.body, sa, visit_expr, visit_stmt, arg_fn): return True
            al[s.name] = set()
        elif isinstance(s, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            if _walk_expr_al(s.iter if isinstance(s, (ast.For, ast.AsyncFor)) else s.test, al, visit_expr, arg_fn): return True
            ba = _cp_al(al)
            if (isinstance(s, (ast.For, ast.AsyncFor)) and (_walk_expr_al(s.target, ba, visit_expr, arg_fn) or (_bind_al(ba, s.target) and False))) or _walk_stmts_al(s.body, ba, visit_expr, visit_stmt, arg_fn): return True
            brs = [ba] if (isinstance(s, ast.If) and s.orelse) else [al, ba]
            if s.orelse:
                ea = _cp_al(al); brs.append(ea)
                if _walk_stmts_al(s.orelse, ea, visit_expr, visit_stmt, arg_fn): return True
            _merge_al(al, brs)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for it in s.items:
                if _walk_expr_al(it.context_expr, al, visit_expr, arg_fn) or (it.optional_vars is not None and _walk_expr_al(it.optional_vars, al, visit_expr, arg_fn)): return True
                _bind_al(al, it.optional_vars)
            if _walk_stmts_al(s.body, al, visit_expr, visit_stmt, arg_fn): return True
        elif isinstance(s, (ast.Try, ast.TryStar)):
            ba = _cp_al(al); brs = [ba]
            if _walk_stmts_al(s.body, ba, visit_expr, visit_stmt, arg_fn): return True
            for h in s.handlers:
                if h.type is not None and (_walk_expr_al(h.type, al, visit_expr, arg_fn) or _walk_expr_al(h.type, ba, visit_expr, arg_fn)): return True
                ha = {k: set().union(al.get(k, set()), ba.get(k, set())) for k in al.keys() | ba.keys()}; brs.append(ha)
                if h.name: ha[h.name] = set()
                if _walk_stmts_al(h.body, ha, visit_expr, visit_stmt, arg_fn): return True
            if s.orelse:
                oa = _cp_al(ba); brs.append(oa)
                if _walk_stmts_al(s.orelse, oa, visit_expr, visit_stmt, arg_fn): return True
            _merge_al(al, brs)
            if s.finalbody and _walk_stmts_al(s.finalbody, al, visit_expr, visit_stmt, arg_fn): return True
        elif isinstance(s, ast.Match):
            if _walk_expr_al(s.subject, al, visit_expr, arg_fn): return True
            brs = [al]
            for mc in s.cases:
                ca = _cp_al(al); brs.append(ca); [ca.__setitem__(nm, set()) for pn in ast.walk(mc.pattern) if (nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)))]
                if (mc.guard is not None and _walk_expr_al(mc.guard, ca, visit_expr, arg_fn)) or _walk_stmts_al(mc.body, ca, visit_expr, visit_stmt, arg_fn): return True
            _merge_al(al, brs)
        elif isinstance(s, ast.Delete):
            if any(_walk_expr_al(t, al, visit_expr, arg_fn) for t in s.targets): return True
            [al.__setitem__(t.id, set()) for t in s.targets if isinstance(t, ast.Name)]
        elif any(_walk_expr_al(ch, al, visit_expr, arg_fn) for ch in ast.iter_child_nodes(s)): return True
    return False
def _sub_stmts(s: ast.stmt) -> list[ast.stmt]:
    return [ch for attr in ("body", "orelse", "finalbody") for ch in (getattr(s, attr, None) or ())] + [ch for h in getattr(s, "handlers", ()) for ch in h.body] + [ch for mc in getattr(s, "cases", ()) for ch in mc.body]
def _mod_may_aliases(tree: ast.Module) -> dict[str, set[str]]:
    al: dict[str, set[str]] = {b: {b} for b in _BUILTIN_UNSAFE}
    def add_st(s: ast.stmt) -> None:
        if isinstance(s, ast.Import): [al.setdefault(a.asname or a.name.split(".", 1)[0], set()).add(a.name if a.asname else a.name.split(".", 1)[0]) for a in s.names]
        elif isinstance(s, ast.ImportFrom) and s.module and s.level == 0: [al.setdefault(a.asname or a.name, set()).add(f"{s.module}.{a.name}") for a in s.names if a.name != "*"]
        elif isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None: [al.setdefault(t.id, set()).update(_resolve_al_val(s.value, al)) for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)) if isinstance(t, ast.Name)]
        elif not isinstance(s, (*_FN, ast.ClassDef)): [add_st(ch) for ch in _sub_stmts(s)]
    [add_st(st) for st in tree.body]; return al
_init_al = lambda mod_a: {b: {b} for b in _BUILTIN_UNSAFE} | {k: (set(v) if isinstance(v, (set, frozenset)) else ({v} if v else set())) for k, v in mod_a.items()}
_unsafe_stmt = lambda rx: (lambda s, _: (rx and isinstance(s, (ast.Return, ast.Raise))) or (isinstance(s, ast.ImportFrom) and (any(a.name == "*" for a in s.names) or any((f"{s.module}.{a.name}" if (s.module and s.level == 0) else "") in _UNSAFE_HELPER_CALLS or a.name in _UNSAFE_HELPER_NAMES for a in s.names))))
_unsafe_expr = lambda rx: (lambda n, cur_al: (not rx and isinstance(n, (ast.Yield, ast.YieldFrom))) or (isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) and ((n.id if isinstance(n, ast.Name) else n.attr) in _UNSAFE_HELPER_LEAVES or bool(_resolve_all(n, cur_al) & _UNSAFE_HELPER_CALLS))))
def _has_unsafe_node(root: ast.AST, mod_a: dict[str, str] | dict[str, set[str]], *, reject_exit: bool = False) -> bool:
    al, vs, ve = _init_al(mod_a), _unsafe_stmt(reject_exit), _unsafe_expr(reject_exit)
    if isinstance(root, _FN):
        if any(_walk_expr_al(ex, al, ve) for ex in _fn_hdr_exprs(root)): return True
        _bind_fn_params(root, al, al); return _walk_stmts_al(root.body, al, ve, vs)
    return _walk_stmts_al([root], al, ve, vs) if isinstance(root, ast.stmt) else _walk_expr_al(root, al, ve)
def _count_assert_conjuncts(test: ast.expr, *, strict: bool = True) -> tuple[int, int] | None:
    if strict and _bool_val(test): return None
    seen: set[object] = set(); chk = strong = 0
    for part in _and_conjuncts(test):
        if _bool_val(part):
            if strict: return None
            continue
        if (tpairs := _tuple_eq_pairs(part)) is not None:
            for ae, be in tpairs:
                if not _cmp_taut(ast.Eq(), ae, be) and (key := _pair_sig("eq", ae, be)) not in seen:
                    seen.add(key); chk += 1; strong += 1
        elif (chain := _eq_is_chain(part)) is not None:
            for op, lhs, rhs in chain:
                if not _cmp_taut(op, lhs, rhs) and (key := _pair_sig("eq" if isinstance(op, ast.Eq) else "is", lhs, rhs)) not in seen:
                    seen.add(key); chk += 1; strong += 1
        elif (key := ("C", ast.dump(part))) not in seen:
            seen.add(key); chk += 1
    return (chk, strong) if chk > 0 else (None if strict else (1, 0))
def _count_cls_defs(stmts: list[ast.stmt], out: Counter[str]) -> None:
    [out.__setitem__(st.name, out[st.name] + 1) if isinstance(st, (*_FN, ast.ClassDef)) else _count_cls_defs(_sub_stmts(st), out) for st in stmts]
def _has_sm_mut(tree: ast.Module, al_u: dict[str, set[str]]) -> bool:
    base_al, sm_arg, checked_pd = _init_al(al_u), (lambda a: {f"__arg_{a}"}), set()
    is_sys = lambda r: r == "sys" or r.endswith(".sys")
    nm_vals = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and n.attr != "modules"}
    def vs(s: ast.stmt, al: dict[str, set[str]]) -> bool:
        if isinstance(s, ast.ImportFrom): return is_sys(s.module or "") and any(a.name == "modules" for a in s.names)
        if isinstance(s, ast.Import): return any(_is_sm(a.name) for a in s.names)
        return isinstance(s, ast.AugAssign) and (lambda rs, b: b or any(_is_sm(r) or is_sys(r) for r in rs))(*_resolve_ex(s.target, al))
    def vp(n: ast.AST, al: dict[str, set[str]]) -> bool:
        if isinstance(n, (ast.Name, ast.Attribute, ast.Call)):
            rs, bad = _resolve_ex(n, al)
            if any(_is_sm(r) for r in rs) or (id(n) not in nm_vals and any(is_sys(r) for r in rs)): return True
            if isinstance(n, ast.Attribute) and bad and (n.attr == "modules" or isinstance(n.ctx, (ast.Store, ast.Del))): return True
            if id(n) not in checked_pd and any(r.endswith(".patch.dict") for r in rs): return True
        if isinstance(n, ast.Call):
            f_res, f_bad = _resolve_ex(n.func, al)
            if f_bad: return True
            if (f_res & {"getattr", "builtins.getattr"}) and (not n.args or len(n.args) < 2 or not _cstr(n.args[1]) or n.keywords or any(isinstance(a, ast.Starred) for a in n.args)):
                if not n.args or (lambda rs, b: b or any(is_sys(r) or _is_sm(r) for r in rs))(*_resolve_ex(n.args[0], al)): return True
            if any(r.endswith(".patch.dict") for r in f_res):
                checked_pd.add(id(n.func))
                if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords): return True
                kw = {k.arg: k.value for k in n.keywords if k.arg}; tgt = n.args[0] if n.args else kw.get("in_dict")
                if tgt is None: return True
                if not isinstance(tgt, ast.Dict) and ((ts := _cstr(tgt)) is None or _is_sm(ts)):
                    rs, bad = _resolve_ex(tgt, al)
                    if ts is not None or bad or not rs or any(_is_sm(r) for r in rs): return True
        return False
    return any(_walk_stmts_al([st], _cp_al(base_al), vp, vs, arg_fn=sm_arg) for st in tree.body)
def _fresh_safe_setattrs(tree: ast.Module, cls_node: ast.ClassDef, mod_a: dict[str, str], al_u: dict[str, set[str]], mut_leaves: set[str]) -> set[int]:
    if (mut_leaves & (_SAFE_FRESH_LEAVES | _SAFE_FRESH_ROOTS | {"modules", "sys", "sys.modules"})) or any(_is_fresh_tgt(m) for m in mut_leaves) or _has_sm_mut(tree, al_u): return set()
    mod_rb, top_defs = _mod_rebound(tree, skip_imports=True)[1], {st.name for st in tree.body if isinstance(st, (*_FN, ast.ClassDef))}
    rel_shadowed, all_globs = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level > 0 for a in n.names}, {nm for n in ast.walk(tree) if isinstance(n, ast.Global) for nm in n.names}
    if "setattr" in mod_rb | top_defs | rel_shadowed | all_globs or (al_u.get("setattr", {"setattr"}) - {"setattr", "builtins.setattr"}): return set()
    bad_attr, mod_vals = _SAFE_FRESH_LEAVES | _SAFE_FRESH_ROOTS, {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load)}
    if any((isinstance(n, ast.Name) and n.id in _FRESH_NS) or (isinstance(n, ast.Attribute) and n.attr in _FRESH_NS) or (isinstance(n, ast.Constant) and n.value in _FRESH_NS) for n in ast.walk(tree)): return set()
    def _bad_tgt(n: ast.AST, al: dict[str, set[str]]) -> bool:
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)): return n.attr in bad_attr or any(_is_fresh_tgt(r) or r == "builtins" for r in _resolve_all(n.value, al))
        if isinstance(n, (ast.Name, ast.Attribute, ast.Call)) and (nrs := _resolve_all(n, al)) and (any(r == "inspect.getmodule" or r.endswith(".inspect.getmodule") for r in nrs) or ((isinstance(n, ast.Call) or isinstance(n.ctx, ast.Load)) and id(n) not in mod_vals and bool(nrs & _FRESH_MODS))): return True
        if not isinstance(n, ast.Call): return False
        rs, kw = _resolve_all(n.func, al), {k.arg: k.value for k in n.keywords if k.arg}
        if (rs & {"importlib.import_module", "__import__", "builtins.__import__"}) and _resolve_ex(n, al)[1]: return True
        if any(r in _PATCH_ALL_CALLS or r == "mocker.patch" or r.endswith((".patch.object", ".patch.multiple")) for r in rs):
            if (tgt := n.args[0] if n.args else kw.get("target")) is None: return True
            ts, trs = _cstr(tgt), _resolve_all(tgt, al)
            return bool(ts and _is_fresh_tgt(ts)) or (any(r.endswith((".object", ".multiple")) for r in rs) and any(_is_fresh_tgt(r) for r in trs)) or (any(r.endswith(".multiple") for r in rs) and ts is None and not trs)
        return (n.func.id if isinstance(n.func, ast.Name) else (n.func.attr if isinstance(n.func, ast.Attribute) else "")) in _ATTR_MUT_CALLS and len(n.args) >= 2 and any(_is_fresh_tgt(r) for r in _resolve_all(n.args[0], al))
    if any(_walk_stmts_al([st], _cp_al(_init_al(al_u)), _bad_tgt, arg_fn=lambda a: {"mocker"} if a == "mocker" else {f"__arg_{a}"}) for st in tree.body): return set()
    attr_store_del = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))}
    safe_ids: set[int] = set()
    for fn in tree.body:
        if not isinstance(fn, _FN) or fn.name == cls_node.name: continue
        globs, nonlocs, locs = _fn_scope_info(fn); params = _fn_args(fn); fn_bound = globs | nonlocs | locs | params
        if "setattr" in fn_bound or any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names) for n in ast.walk(fn)): continue
        name_sd: Counter[str] = Counter(); bad_nm: set[str] = set(params | globs | nonlocs)
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): name_sd[n.id] += 1
            elif isinstance(n, (*_FN, ast.ClassDef)) and n is not fn: bad_nm.add(n.name)
            elif isinstance(n, (ast.Import, ast.ImportFrom)): bad_nm.update(a.asname or a.name.split(".", 1)[0] for a in n.names)
            elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name: bad_nm.add(n.name)
            elif isinstance(n, ast.MatchMapping) and n.rest: bad_nm.add(n.rest)
        fn_bound |= bad_nm; fresh: dict[str, int] = {}
        for idx, st in enumerate(fn.body):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) and isinstance(st.value, ast.Call) and not st.value.args and not st.value.keywords:
                nm = st.targets[0].id; res = _resolve_all(st.value.func, al_u); croot = (_chain(st.value.func) or "").split(".", 1)[0]
                if nm != cls_node.name and nm not in bad_nm and name_sd[nm] == 1 and len(res) == 1 and res <= _SAFE_FRESH_CTORS and _resolve(st.value.func, mod_a) in _SAFE_FRESH_CTORS and croot and croot not in fn_bound | mod_rb | top_defs | rel_shadowed | all_globs | mut_leaves | attr_store_del:
                    fresh[nm] = idx
        if not fresh: continue
        def collect_in(node: ast.AST, tgt: str) -> None:
            if isinstance(node, (*_FN, ast.ClassDef, ast.Lambda)): return
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr" and len(node.args) == 3 and not node.keywords and not any(isinstance(a, ast.Starred) for a in node.args) and isinstance(node.args[0], ast.Name) and node.args[0].id == tgt:
                safe_ids.add(id(node.func))
            [collect_in(ch, tgt) for ch in ast.iter_child_nodes(node)]
        for nm, aidx in fresh.items():
            for st in fn.body[aidx + 1:]: collect_in(st, nm)
    return safe_ids
def _safe_cls_helpers(tree: ast.Module, cls_node: ast.ClassDef, mod_a: dict[str, str], reasoned: set[int], mod_al: dict[str, set[str]] | None = None) -> dict[str, tuple[int, int, bool]]:
    if cls_node.bases or cls_node.keywords or cls_node.decorator_list or _has_scope_import(cls_node.body) or _mod_rebound(tree, skip_imports=False)[0]: return {}
    cands: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {st.name: st for st in cls_node.body if isinstance(st, _FN) and not st.name.startswith("test_")}
    if not cands or any(nm in _OVERRIDE_DUNDERS for nm in cands): return {}
    name_cnt: Counter[str] = Counter(); _count_cls_defs(cls_node.body, name_cnt)
    cls_binds = set().union(*(_block_binds(st) for st in cls_node.body))
    dyn, cls_stores, _ = _scan_param_scope(cls_node)
    if dyn or sum(1 for st in tree.body if isinstance(st, (*_FN, ast.ClassDef)) and st.name == cls_node.name) != 1: return {}
    blocked: set[str] = {nm for nm in cands if name_cnt[nm] != 1 or cls_stores[nm] > 0}
    checked_attr_refs: set[int] = set(); checked_patch_ids: set[int] = set(); dyn_setattrs: list[ast.Call] = []; mut_leaves: set[str] = set()
    for n in ast.walk(tree):
        if _is_dyn_ns(n) or (isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id == cls_node.name) or (isinstance(n, ast.Name) and n.id in (_DYN_NS_NAMES | _OVERRIDE_DUNDERS)) or (isinstance(n, ast.Attribute) and n.attr in (_DYN_NS_NAMES | _OVERRIDE_DUNDERS)) or (isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name in _DYN_NS_NAMES for a in n.names)) or (isinstance(n, _FN) and n.name == "__getattribute__"): return {}
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.attr in cands: blocked.add(n.attr)
        if isinstance(n, ast.Call) and (fn_leaf := n.func.id if isinstance(n.func, ast.Name) else (n.func.attr if isinstance(n.func, ast.Attribute) else "")) in _ATTR_MUT_CALLS:
            checked_attr_refs.add(id(n.func)); is_del = fn_leaf in ("delattr", "__delattr__")
            attr_arg = None if (n.keywords or any(isinstance(a, ast.Starred) for a in n.args)) else (n.args[1] if len(n.args) >= (2 if is_del else 3) else (n.args[0] if not is_del and len(n.args) == 2 else None))
            if not (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)):
                if fn_leaf == "setattr" and len(n.args) == 3 and not n.keywords and not any(isinstance(a, ast.Starred) for a in n.args): dyn_setattrs.append(n); continue
                return {}
            if attr_arg.value in _OVERRIDE_DUNDERS or (leaf_a := attr_arg.value.rsplit(".", 1)[-1]) in _OVERRIDE_DUNDERS or leaf_a == cls_node.name: return {}
            mut_leaves.update({attr_arg.value, leaf_a}); blocked.update({attr_arg.value, leaf_a} & cands.keys())
    if any(((isinstance(n, ast.Name) and n.id in _ATTR_MUT_CALLS) or (isinstance(n, ast.Attribute) and n.attr in _ATTR_MUT_CALLS)) and id(n) not in checked_attr_refs for n in ast.walk(tree)): return {}
    al_u = _mod_may_aliases(tree) if mod_al is None else mod_al
    if mod_al is None: [al_u.setdefault(k, set()).add(v) for k, v in mod_a.items() if v and k not in al_u]
    base_al = _init_al(al_u); _patch_arg = lambda a: {"mocker"} if a == "mocker" else {f"__arg_{a}"}
    _patch_res = lambda n, cur_al: {r for r in _resolve_all(n, cur_al) if r in _PATCH_ALL_CALLS or r == "mocker.patch" or r.endswith((".patch.object", ".patch.multiple"))}
    def visit_patch_expr(n: ast.AST, cur_al: dict[str, set[str]]) -> bool:
        if isinstance(n, ast.Call) and (res_s := _patch_res(n.func, cur_al)):
            fn_n: ast.AST | None = n.func
            while isinstance(fn_n, ast.Attribute): checked_patch_ids.add(id(fn_n)); fn_n = fn_n.value
            if isinstance(fn_n, ast.Name): checked_patch_ids.add(id(fn_n))
            if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords): return True
            kw = {k.arg: k.value for k in n.keywords if k.arg}
            if any(r.endswith(".multiple") for r in res_s):
                if any(k in _OVERRIDE_DUNDERS or k == cls_node.name for k in kw): return True
                mut_leaves.update(kw.keys()); blocked.update(kw.keys() & cands.keys()); return False
            arg = (n.args[1] if len(n.args) >= 2 else kw.get("attribute")) if any(r.endswith(".object") for r in res_s) else (n.args[0] if n.args else kw.get("target"))
            if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value) or arg.value in _OVERRIDE_DUNDERS or (leaf_p := arg.value.rsplit(".", 1)[-1]) in _OVERRIDE_DUNDERS or leaf_p == cls_node.name: return True
            mut_leaves.update({arg.value, leaf_p}); blocked.update({arg.value, leaf_p} & cands.keys()); return False
        return isinstance(n, (ast.Name, ast.Attribute)) and id(n) not in checked_patch_ids and bool(_patch_res(n, cur_al))
    if any(_walk_stmts_al([st], _cp_al(base_al), visit_patch_expr, arg_fn=_patch_arg) for st in tree.body): return {}
    if dyn_setattrs and not ({id(c.func) for c in dyn_setattrs} <= _fresh_safe_setattrs(tree, cls_node, mod_a, al_u, mut_leaves)): return {}
    out: dict[str, tuple[int, int, bool]] = {}; mod_rb = _mod_rebound(tree, True)[1]
    for nm, hfn in cands.items():
        if nm in blocked or _fn_allows(hfn, reasoned) or len(hfn.decorator_list) > 1 or _has_unsafe_node(hfn, al_u): continue
        if hfn.decorator_list:
            dec = hfn.decorator_list[0]; droot = (_chain(dec) or "").split(".", 1)[0]
            if _resolve(dec, mod_a) not in _CLS_SAFE_DECS or droot in cls_binds or cls_stores[droot] > 0 or droot in mod_rb: continue
        chk = strong = 0; seen_h: set[str] = set(); ok = True
        for st in hfn.body:
            if isinstance(st, ast.Assert):
                if (cnt := _count_assert_conjuncts(st.test)) is None: ok = False; break
                if (key := ast.dump(st.test)) not in seen_h: seen_h.add(key); chk += cnt[0]; strong += cnt[1]
            elif isinstance(st, (ast.Return, ast.Raise)): break
            elif not isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr, ast.Import, ast.ImportFrom, ast.Pass)): break
        if ok and chk > 0: out[nm] = (chk, strong, isinstance(hfn, ast.AsyncFunctionDef))
    return out
def _cls_helper_eff(fn: ast.FunctionDef | ast.AsyncFunctionDef, helpers: dict[str, tuple[int, int, bool]], mod_a: dict[str, str], mod_al: dict[str, set[str]] | None = None) -> tuple[int, int]:
    if not helpers or any((_resolve(d, mod_a) == "staticmethod") or ((_chain(d) or "").rsplit(".", 1)[-1] == "staticmethod") for d in fn.decorator_list): return 0, 0
    pos = [*fn.args.posonlyargs, *fn.args.args]
    if not pos or (recv := pos[0].arg) in set().union(*_fn_scope_info(fn)): return 0, 0
    chk = strong = 0; seen: set[str] = set(); fa = _init_al(mod_a if mod_al is None else mod_al)
    vs_exit, ve_exit, ve_ret = _unsafe_stmt(True), _unsafe_expr(True), _unsafe_expr(False)
    if any(_walk_expr_al(ex, fa, ve_ret) for ex in (*fn.args.defaults, *(d for d in fn.args.kw_defaults if d))): return 0, 0
    _bind_fn_params(fn, fa, fa)
    def visit(expr: ast.AST, awaited: bool = False) -> None:
        nonlocal chk, strong
        if isinstance(expr, ast.Await): visit(expr.value, isinstance(expr.value, ast.Call)); return
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name) and expr.func.value.id == recv and (info := helpers.get(expr.func.attr)) is not None and info[2] == awaited:
                if (ck := ast.dump(expr)) not in seen: seen.add(ck); chk += info[0]; strong += info[1]
            else: visit(expr.func, False)
            [visit(a, False) for a in (*expr.args, *(kw.value for kw in expr.keywords))]; return
        if isinstance(expr, ast.Lambda): return
        if isinstance(expr, (ast.IfExp, ast.BoolOp, ast.Compare, _COMPS)):
            sub = expr.test if isinstance(expr, ast.IfExp) else (expr.left if isinstance(expr, ast.Compare) else ((expr.values[0] if expr.values else None) if isinstance(expr, ast.BoolOp) else (expr.generators[0].iter if expr.generators else None)))
            if sub is not None: visit(sub, False)
            return
        [visit(ch, False) for ch in ast.iter_child_nodes(expr)]
    for st in fn.body:
        if isinstance(st, (*_FN, ast.ClassDef)):
            if _walk_stmts_al([st], _cp_al(fa), ve_ret, _unsafe_stmt(False)): break
            fa[st.name] = set(); continue
        if isinstance(st, (ast.Raise, ast.Break, ast.Continue)): break
        if isinstance(st, ast.Return):
            if st.value is not None and not _walk_expr_al(st.value, fa, ve_ret): visit(st.value)
            break
        if _walk_stmts_al([st], fa, ve_exit, vs_exit): break
        if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)): visit(st.value) if st.value is not None else None
        elif isinstance(st, ast.Expr): visit(st.value)
        elif isinstance(st, ast.Assert): visit(st.test)
    return chk, strong
def _param_row_key(el: ast.expr, n_args: int, mod_a: dict[str, str], allow_pp: bool) -> str | None:
    if isinstance(el, ast.Call) and _resolve(el.func, mod_a) == "pytest.param":
        if not allow_pp or len(el.args) != n_args or any(isinstance(a, ast.Starred) for a in el.args) or any(k.arg != "id" for k in el.keywords): return None
        return ast.dump(el.args[0] if n_args == 1 else ast.Tuple(elts=el.args, ctx=ast.Load()))
    if n_args == 1: return ast.dump(el)
    if isinstance(el, (ast.List, ast.Tuple)) and len(el.elts) == n_args and not any(isinstance(x, ast.Starred) for x in el.elts): return ast.dump(el)
    return None
def _fn_param_count(fn: ast.FunctionDef | ast.AsyncFunctionDef, mod_a: dict[str, str], mod_seqs: dict[str, tuple[str, int, int, list[ast.expr]]] | None, allow_pp: bool = False) -> tuple[int, frozenset[str]]:
    mult = 1; pnames: set[str] = set(); seqs = mod_seqs or {}
    for d in fn.decorator_list:
        if not (isinstance(d, ast.Call) and _resolve(d.func, mod_a) == "pytest.mark.parametrize"): continue
        if len(d.args) != 2 or any(isinstance(a, ast.Starred) for a in d.args) or any(k.arg != "ids" for k in d.keywords) or not (names := _param_argnames(d)): return 1, frozenset()
        va, row_n = d.args[1], 0
        if isinstance(va, (ast.List, ast.Tuple)) and va.elts and not any(isinstance(e, ast.Starred) or _skip_hits(e, mod_a) > 0 for e in va.elts):
            rks = [_param_row_key(e, len(names), mod_a, allow_pp) for e in va.elts]
            if all(k is not None for k in rks): row_n = len(set(rks))
        elif isinstance(va, ast.Name) and (info := seqs.get(va.id)) is not None and info[0] == "seq" and _param_rows_arity_ok(info[3], len(names)):
            row_n = info[1]
        elif isinstance(va, ast.Call) and not va.args and not va.keywords and isinstance(va.func, ast.Attribute) and va.func.attr in ("values", "keys", "items") and isinstance(va.func.value, ast.Name) and (info := seqs.get(va.func.value.id)) is not None and info[0] == "dict":
            attr = va.func.attr
            row_n = (info[1] if _param_rows_arity_ok(info[3], len(names)) else 0) if attr == "values" else (info[2] if attr == "keys" and len(names) == 1 else (info[1] if attr == "items" and len(names) in (1, 2) else 0))
        if row_n < 1 or mult * row_n > 64: return 1, frozenset()
        mult *= row_n; pnames.update(names)
    return mult, frozenset(pnames)
def _parametrize_envs(fn: ast.FunctionDef | ast.AsyncFunctionDef, mod_a: dict[str, str]) -> list[dict[str, ast.expr]]:
    envs: list[dict[str, ast.expr]] = [{}]
    for d in fn.decorator_list:
        if not (isinstance(d, ast.Call) and _resolve(d.func, mod_a) == "pytest.mark.parametrize"): continue
        if len(d.args) != 2 or any(isinstance(a, ast.Starred) for a in d.args) or any(k.arg != "ids" for k in d.keywords): return [{}]
        va, names = d.args[1], _param_argnames(d)
        if not names or not isinstance(va, (ast.List, ast.Tuple)) or not va.elts: return [{}]
        rows = [{names[0]: r} if len(names) == 1 and _const_val(r)[0] else (dict(zip(names, r.elts)) if len(names) > 1 and isinstance(r, (ast.List, ast.Tuple)) and len(r.elts) == len(names) and all(_const_val(e)[0] for e in r.elts) else None) for r in va.elts]
        if any(r is None for r in rows) or len(envs) * len(rows) > 64: return [{}]
        envs = [{**prev, **row} for prev in envs for row in rows if row is not None]
    return envs
def _row_envs(node: ast.AST, local_env: dict[str, ast.expr], param_envs: list[dict[str, ast.expr]]) -> list[dict[str, ast.expr]]:
    return [local_env] if (len(param_envs) == 1 and not param_envs[0]) or not ({n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} & param_envs[0].keys()) else [{**local_env, **pe} for pe in param_envs]
_is_single_call_assign = lambda s: (tgt := (s.targets[0] if isinstance(s, ast.Assign) and len(s.targets) == 1 else (s.target if isinstance(s, ast.AnnAssign) else None))) if isinstance(s, (ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Call) else None
def _lit_key_eq(a: ast.AST, b: ast.AST) -> bool:
    aok, av = _const_val(a); bok, bv = _const_val(b)
    if not (aok and bok): return False
    try: return bool(av == bv)
    except (TypeError, ValueError): return False
def _step_container(node: ast.AST, sl: ast.expr) -> ast.AST | None:
    ok, kv = _const_val(sl)
    if not ok: return None
    if isinstance(node, ast.Dict):
        hit: ast.expr | None = None
        for k, v in zip(node.keys, node.values):
            if k is None or not _const_val(k)[0]: hit = None
            elif _lit_key_eq(k, sl): hit = v if _op_sig(k) == _op_sig(sl) else None
        return hit
    if isinstance(node, (ast.List, ast.Tuple)) and type(kv) is int:
        idx = kv if kv >= 0 else len(node.elts) + kv
        if not (0 <= idx < len(node.elts)): return None
        if any(isinstance(e, ast.Starred) for e in (node.elts[: idx + 1] if kv >= 0 else node.elts[idx:])): return None
        return node.elts[idx]
    return None
def _subscript_implied(sub: ast.Subscript, exp: ast.expr, obj: ast.expr, cont: ast.expr) -> bool:
    slices: list[ast.expr] = []; cur: ast.AST = sub
    while isinstance(cur, ast.Subscript): slices.append(cur.slice); cur = cur.value
    if not slices or _op_sig(cur) != _op_sig(obj): return False
    node: ast.AST = cont
    for sl in reversed(slices):
        if (nxt := _step_container(node, sl)) is None: return False
        node = nxt
    return _op_sig(node) == _op_sig(exp)
def _is_implied_by_strong(old_pairs: list[tuple[ast.expr, ast.expr]], new_pairs: list[tuple[ast.expr, ast.expr]]) -> bool:
    return any(_subscript_implied(sub, exp, obj, cont) for ol, or_ in old_pairs for nl, nr in new_pairs for sub, exp in ((ol, or_), (or_, ol)) if isinstance(sub, ast.Subscript) for obj, cont in ((nl, nr), (nr, nl)))
def _uses_name(node: ast.AST, name: str) -> bool: return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))
def _has_assert_using(stmt: ast.stmt, name: str) -> bool: return any((isinstance(n, ast.Assert) or (isinstance(n, ast.Call) and bool((ch := _chain(n.func)) and ch.startswith("self.assert")))) and _uses_name(n, name) for n in ast.walk(stmt))
def _cached_single_assign(fn: ast.FunctionDef | ast.AsyncFunctionDef, mod_a: dict[str, str], sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> tuple[Counter[str], set[str]]:
    if sa_cache is None: return _single_assign_info(fn, mod_a, sc_cache)
    key = (id(fn), id(mod_a))
    if (hit := sa_cache.get(key)) is not None: return hit
    res = _single_assign_info(fn, mod_a, sc_cache); sa_cache[key] = res; return res
def _stable_call_fixtures(ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], *, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None = None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> set[str]:
    ocnt, obad = _cached_single_assign(ofn, old_a, sa_cache, sc_cache); ncnt, nbad = _cached_single_assign(nfn, new_a, sa_cache, sc_cache)
    old_rhs = {t.id: ast.dump(s.value) for s in ofn.body if isinstance(t := _is_single_call_assign(s), ast.Name) and s.value is not None}
    old_calls = {ast.dump(s) for s in ofn.body if not isinstance(s, ast.Assert) and any(isinstance(n, ast.Call) for n in ast.walk(s))}
    out: set[str] = set()
    for i, s in enumerate(nfn.body):
        if not isinstance(t := _is_single_call_assign(s), ast.Name) or s.value is None: continue
        nm = t.id
        if not (ocnt[nm] == 1 and nm not in obad and ncnt[nm] == 1 and nm in nbad and old_rhs.get(nm) == ast.dump(s.value)): continue
        setups = [j for j in range(i + 1, len(nfn.body)) if isinstance(st := nfn.body[j], ast.Assign) and len(st.targets) == 1 and isinstance(at := st.targets[0], ast.Attribute) and isinstance(at.value, ast.Name) and at.value.id == nm]
        if not setups: continue
        stripped = copy.copy(nfn); stripped.body = [st for j, st in enumerate(nfn.body) if j not in setups]
        if nm in _single_assign_info(stripped, new_a)[1]: continue
        last_setup, setup_idx = setups[-1], set(setups)
        if any(_uses_name(nfn.body[j], nm) for j in range(i + 1, last_setup) if j not in setup_idx): continue
        if any(isinstance(n, ast.Call) and _uses_name(n, nm) for j in setups for n in ast.walk(nfn.body[j])): continue
        first_assert = next((j for j in range(i + 1, len(nfn.body)) if _has_assert_using(nfn.body[j], nm)), len(nfn.body))
        if any(ast.dump(nfn.body[j]) in old_calls and any(isinstance(n, ast.Call) and _uses_name(n, nm) for n in ast.walk(nfn.body[j])) for j in range(last_setup + 1, first_assert)): out.add(nm)
    return out
_unwrap_call = lambda val: (val.value if isinstance(val, ast.Await) else val) if isinstance(val.value if isinstance(val, ast.Await) else val, ast.Call) else None
_single_target_name = lambda s: (t if isinstance(t := (s.targets[0] if isinstance(s, ast.Assign) and len(s.targets) == 1 else (s.target if isinstance(s, ast.AnnAssign) else None)), ast.Name) else None) if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None else None
def _patch_targets(items: list[ast.withitem], aliases: dict[str, str], shadowed: set[str]) -> list[tuple[str, str]] | None:
    targets: list[tuple[str, str]] = []
    for it in items:
        cx = it.context_expr
        if not isinstance(cx, ast.Call) or any(isinstance(a, ast.Starred) for a in cx.args) or any(k.arg is None for k in cx.keywords) or not (ch := _chain(cx.func)) or ch.split(".", 1)[0] in shadowed or (res := _resolve(cx.func, aliases)) not in _PATCH_CALLS: return None
        kw = {k.arg: k.value for k in cx.keywords if k.arg}; is_obj = res.endswith(".object"); arg = (cx.args[1] if len(cx.args) > 1 else kw.get("attribute")) if is_obj else (cx.args[0] if cx.args else kw.get("target"))
        if not isinstance(arg, ast.Constant) or not isinstance(arg.value, str) or not arg.value: return None
        targets.append((f"{bc}.{arg.value}" if is_obj and (base := cx.args[0] if cx.args else kw.get("target")) is not None and (bc := _chain(base)) else arg.value, arg.value.rsplit(".", 1)[-1]))
    return targets
def _mod_rebound(tree: ast.Module, skip_imports: bool = False) -> tuple[bool, set[str]]:
    rebound: set[str] = set(); star = False
    def walk_top(node: ast.AST) -> None:
        nonlocal star
        if isinstance(node, (*_FN, ast.ClassDef, ast.Lambda)): return
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names): star = True
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)) and (rn := _root_name(node.value)): rebound.add(rn)
        [walk_top(ch) for ch in ast.iter_child_nodes(node)]
    for s in tree.body: (None if isinstance(s, (*_FN, ast.ClassDef)) else walk_top(s)); rebound.update(_block_binds(s) - {s.name} if isinstance(s, _FN) else (() if skip_imports and isinstance(s, (ast.Import, ast.ImportFrom)) else _block_binds(s)))
    return star, rebound
def _with_patch_wrapped_assigns(new_tree: ast.Module, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], *, mr_skip: tuple[bool, set[str]] | None = None, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None = None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> set[str]:
    ocnt, obad = _cached_single_assign(ofn, old_a, sa_cache, sc_cache); ncnt, nbad = _cached_single_assign(nfn, new_a, sa_cache, sc_cache); old_top = {t.id: ast.dump(s.value) for s in ofn.body if (t := _single_target_name(s)) is not None and s.value is not None and _unwrap_call(s.value) is not None}
    if not old_top or (mr := (mr_skip if mr_skip is not None else _mod_rebound(new_tree, True)))[0]: return set()
    globs, nonlocs, locs = _cached_scope(nfn, sc_cache); shadowed = mr[1] | globs | nonlocs | locs | _fn_args(nfn) | {n.id for n in ast.walk(nfn) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))}; out: set[str] = set()
    def walk_with(stmts: list[ast.stmt], patched: list[tuple[str, str]]) -> None:
        for s in stmts:
            if isinstance(s, (ast.With, ast.AsyncWith)) and (pts := _patch_targets(s.items, new_a, shadowed)) is not None: walk_with(s.body, [*patched, *pts])
            elif (t := _single_target_name(s)) is not None and s.value is not None and (call := _unwrap_call(s.value)) is not None and ocnt[nm := t.id] == 1 and nm not in obad and ncnt[nm] == 1 and nm not in nbad and old_top.get(nm) == ast.dump(s.value) and not any(lf == (cch.rsplit(".", 1)[-1] if (cch := _chain(call.func)) else None) or full == cch or ((cres := _resolve(call.func, new_a)) is not None and full == cres) for full, lf in patched): out.add(nm)
    [walk_with(s.body, pts) for s in nfn.body if isinstance(s, (ast.With, ast.AsyncWith)) and (pts := _patch_targets(s.items, new_a, shadowed)) is not None]
    return out
def _module_helpers(tree: ast.Module, *, mr: tuple[bool, set[str]] | None = None) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    star, rebound = mr if mr is not None else _mod_rebound(tree); cnt: Counter[str] = Counter(); defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    [defs.__setitem__(s.name, s) or cnt.__setitem__(s.name, cnt[s.name] + 1) for s in (() if star else tree.body) if isinstance(s, _FN) and not s.name.startswith("test_")]
    return {k: v for k, v in defs.items() if cnt[k] == 1 and k not in rebound}
_is_none_const, _is_pure_lambda = (lambda node: isinstance(node, ast.Constant) and node.value is None), (lambda node: isinstance(node, ast.Lambda) and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.Await)) or (isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))) for n in ast.walk(node.body)))
_param_defaults_map = lambda args: (dict(zip((p := args.posonlyargs + args.args) and [a.arg for a in p], [None] * (len(p) - len(args.defaults)) + list(args.defaults))), {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults)})
def _added_none_params_ok(oh: ast.FunctionDef | ast.AsyncFunctionDef, nh: ast.FunctionDef | ast.AsyncFunctionDef, extra: set[str]) -> bool:
    oa, na = oh.args, nh.args; op_n, np_n = [a.arg for a in oa.args], [a.arg for a in na.args]
    if (oa.vararg.arg if oa.vararg else None) != (na.vararg.arg if na.vararg else None) or (oa.kwarg.arg if oa.kwarg else None) != (na.kwarg.arg if na.kwarg else None) or [a.arg for a in oa.posonlyargs] != [a.arg for a in na.posonlyargs] or np_n[: len(op_n)] != op_n: return False
    op_d, ok_d = _param_defaults_map(oa); np_d, nk_d = _param_defaults_map(na); sd = lambda a, b: (a is None) == (b is None) and (a is None or ast.dump(a) == ast.dump(b)); ex_p = np_n[len(op_n) :]; ex_all = ex_p + [k for k in nk_d if k not in ok_d]
    return not any(not sd(op_d[k], np_d[k]) for k in op_d) and not any(k not in nk_d or not sd(ok_d[k], nk_d[k]) for k in ok_d) and set(ex_all) == extra and len(ex_all) == len(extra) and all(_is_none_const(np_d[k] if k in ex_p else nk_d[k]) for k in extra)
def _poll_if_ok(node: ast.AST, kw_names: set[str], ret_vars: set[str], allowed: set[int], allowed_rv: set[int]) -> int:
    used: set[str] = set()
    def ev(n: ast.AST) -> tuple[int, set[str]]:
        if isinstance(n, ast.BoolOp) and isinstance(n.op, (ast.And, ast.Or)): stop, rs = int(isinstance(n.op, ast.Or)), [ev(v) for v in n.values]; return (-1, set()) if any(c < 0 for c, _ in rs) else ((stop, set()) if any(c == stop for c, _ in rs) else ((2, cs) if (cs := set().union(*(s for c, s in rs if c == 2))) else (1 - stop, set())))
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not): c, s = ev(n.operand); return (-1, set()) if c < 0 else ((2, s) if c == 2 else (1 - c, set()))
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Is, ast.IsNot)) and (nm := n.left if isinstance(n.left, ast.Name) and n.left.id in kw_names and _is_none_const(n.comparators[0]) else (n.comparators[0] if isinstance(n.comparators[0], ast.Name) and n.comparators[0].id in kw_names and _is_none_const(n.left) else None)) is not None: allowed.add(id(nm)); used.add(nm.id); return int(isinstance(n.ops[0], ast.IsNot)), set()
        if isinstance(n, ast.Name) and n.id in kw_names: allowed.add(id(n)); used.add(n.id); return 1, set()
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in kw_names and len(n.args) == 1 and not n.keywords and isinstance(n.args[0], ast.Name) and n.args[0].id in ret_vars: allowed.add(id(n.func)); allowed_rv.add(id(n.args[0])); used.add(n.func.id); return 2, {n.func.id}
        return -1, set()
    def ev_none(n: ast.AST, ns: set[str]) -> int:
        if isinstance(n, ast.BoolOp) and isinstance(n.op, (ast.And, ast.Or)):
            stop, unk = int(isinstance(n.op, ast.Or)), False
            for v in n.values:
                if (c := ev_none(v, ns)) < 0 or c == stop: return c
                unk |= c == 2
            return 2 if unk else 1 - stop
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not): return c if (c := ev_none(n.operand, ns)) in (-1, 2) else 1 - c
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Is, ast.IsNot)): nm = n.left if isinstance(n.left, ast.Name) and n.left.id in kw_names else n.comparators[0]; return int(isinstance(n.ops[0], ast.Is) == (isinstance(nm, ast.Name) and nm.id in ns))
        return int(n.id not in ns) if isinstance(n, ast.Name) and n.id in kw_names else ((-1 if n.func.id in ns else 2) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in kw_names else -1)
    code, called = ev(node); return nv if code == 2 and used <= called and not any(ev_none(node, {k}) < 0 for k in (kw_names if len(kw_names) > 1 else ())) and (nv := ev_none(node, kw_names)) in (0, 1) else -1
def _ret_hits(nd: ast.AST, old_ret: str) -> int: return 1 if ast.dump(nd) == old_ret else sum(_ret_hits(ch, old_ret) for ch in ast.iter_child_nodes(nd))
def _os_merge(rb: tuple[str, int] | None, ro: tuple[str, int] | None) -> tuple[str, int] | None:
    if rb is None or ro is None or (rb[0] == "ret" and rb[1] != 1) or (ro[0] == "ret" and ro[1] != 1) or "brk" in (rb[0], ro[0]): return None
    return rb if rb == ro or (rb[0] == "fall" and ro[0] == "ret") else (ro if rb[0] == "ret" and ro[0] == "fall" else None)
_ALIAS_CALLS, _MUT_FN_LEAVES = frozenset({"copy", "deepcopy", "dict", "list", "set", "tuple", "getattr", "vars", "iter", "next", "get", "setdefault", "pop"}), frozenset({"setattr", "delattr", "__setattr__", "__delattr__"})
_is_dyn_ns = lambda nd: isinstance(nd, ast.Call) and isinstance(nd.func, ast.Name) and nd.func.id in {"globals", "locals"}
def _mut_root(node: ast.AST) -> str | None:
    while isinstance(node, (ast.Attribute, ast.Subscript)) or (isinstance(node, ast.Call) and (isinstance(node.func, ast.Attribute) or (isinstance(node.func, ast.Name) and node.func.id in _ALIAS_CALLS and bool(node.args)))): node = node.func.value if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) else (node.args[0] if isinstance(node, ast.Call) else node.value)
    return node.id if isinstance(node, ast.Name) else None
def _expr_hits(node: ast.AST, t: set[str], b: set[str]) -> bool:
    if isinstance(node, ast.Name): return node.id in t
    if isinstance(node, (ast.Attribute, ast.Subscript)): return (bool(b) and _mut_root(node.value) in b) or _expr_hits(node.value, t, b)
    if isinstance(node, (ast.Starred, ast.Await, ast.NamedExpr)): return _expr_hits(node.value, t, b)
    if isinstance(node, _COMPS): return any(_expr_hits(x, t, b) for x in (*(g.iter for g in node.generators), *(getattr(node, a) for a in ("elt", "value") if hasattr(node, a))))
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.BoolOp, ast.IfExp)): return any(_expr_hits(e, t, b) for e in (node.values if isinstance(node, (ast.Dict, ast.BoolOp)) else ((node.body, node.orelse) if isinstance(node, ast.IfExp) else node.elts)))
    return isinstance(node, ast.Call) and (_is_dyn_ns(node) or (isinstance(node.func, ast.Attribute) and (_expr_hits(node.func.value, t, b) or (bool(b) and _mut_root(node.func.value) in b))) or ((isinstance(node.func, ast.Lambda) or (bool(ch := _chain(node.func)) and ch.rsplit(".", 1)[-1] in _ALIAS_CALLS)) and any(_expr_hits(a, t, b) for a in (*node.args, *(k.value for k in node.keywords)))))
def _alias_closure(seeds: set[str] | frozenset[str], items: tuple[ast.AST, ...], b0: set[str] | frozenset[str] = ()) -> tuple[set[str], set[str]]:
    t, b, changed = set(seeds), set(b0), bool(seeds or b0)
    def bind(tgt: ast.AST, val: ast.AST) -> bool:
        if isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(val, (ast.Tuple, ast.List)) and len(tgt.elts) == len(val.elts) and not any(isinstance(e, ast.Starred) for e in (*tgt.elts, *val.elts)): return any([bind(te, ve) for te, ve in zip(tgt.elts, val.elts)])
        if isinstance(tgt, ast.Name) and isinstance(val, ast.Name) and val.id in b and tgt.id not in t and tgt.id not in b: b.add(tgt.id); return True
        if not _expr_hits(val, t, b): return False
        if isinstance(tgt, (ast.Attribute, ast.Subscript)): return (rn := _mut_root(tgt)) is not None and rn not in t and rn not in b and (b.add(rn) is None)
        nms = {x.id for x in ast.walk(tgt) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}; added = bool(nms - t); t.update(nms); return added
    while changed:
        changed = False
        for it in items:
            for n in ([it] if isinstance(it, ast.withitem) else ast.walk(it)):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None: changed |= any([bind(tg, n.value) for tg in (n.targets if isinstance(n, ast.Assign) else (n.target,))])
                elif isinstance(n, ast.NamedExpr): changed |= bind(n.target, n.value)
                elif isinstance(n, (ast.For, ast.AsyncFor)): changed |= bind(n.target, n.iter) or (bool(b) and _mut_root(n.iter) in b and bind(n.target, ast.Subscript(value=n.iter, slice=ast.Constant(0))))
                elif isinstance(n, ast.withitem) and n.optional_vars is not None: changed |= bind(n.optional_vars, n.context_expr)
                elif isinstance(n, ast.Match) and _expr_hits(n.subject, t, b): nms = {nm for mc in n.cases for pn in ast.walk(mc.pattern) if (nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)))}; changed |= bool(nms - t); t.update(nms)
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUT_PY_METHODS and (rn := _mut_root(n.func.value)) is not None and rn not in t and rn not in b and any(_expr_hits(a, t, b) for a in (*n.args, *(k.value for k in n.keywords))): b.add(rn); changed = True
    return t, b
_is_box_mut = lambda nd, b: (mr := _mut_root(nd)) in b and isinstance(nd, (ast.Attribute, ast.Subscript, ast.Call))
def _has_mut(nodes: tuple[ast.AST, ...] | list[ast.AST], t: set[str], b: set[str]) -> bool:
    return any((isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)) and (_mut_root(n.value) in t or _is_box_mut(n.value, b) or any(_is_dyn_ns(x) for x in ast.walk(n.value)))) or (isinstance(n, ast.Call) and ((isinstance(n.func, ast.Attribute) and n.func.attr in _MUT_PY_METHODS and (_mut_root(n.func.value) in t or any(_is_dyn_ns(x) for x in ast.walk(n.func.value)))) or (bool(ch := _chain(n.func)) and ch.rsplit(".", 1)[-1] in _MUT_FN_LEAVES and ((isinstance(n.func, ast.Attribute) and _mut_root(n.func.value) in t) or (bool(n.args) and (_mut_root(n.args[0]) in t or _is_box_mut(n.args[0], b) or any(_is_dyn_ns(x) for x in ast.walk(n.args[0])))))))) for st in nodes for n in ast.walk(st))
def _ref_binds_ok(stmts: list[ast.stmt], old_s: list[ast.stmt] | tuple[ast.stmt, ...], w_ctx: tuple[dict[str, str], dict[str, str], set[str], frozenset[str], frozenset[str], tuple[ast.AST, ...], tuple[ast.AST, ...]]) -> bool:
    oa, na, mrb, sb, rn, ms, pre = w_ctx; tail = [*stmts, *old_s]; fn_locs = set().union(*_scope_info(tail))
    if any(nm not in sb and (oa.get(nm) != na.get(nm) or nm in mrb) for nm in rn) or (rn & fn_locs) or any(isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name) and n.target.id in rn for st in tail for n in ast.walk(st)): return False
    tm, bm = _alias_closure(rn - sb, ms)
    if _has_mut(ms, tm, bm): return False
    tf, bf = _alias_closure(rn | ((tm - sb) - fn_locs), (*pre, *tail), (bm - sb) - fn_locs); return not _has_mut(tail, tf, bf)
def _one_shot(stmts: list[ast.stmt], none_if: dict[int, int], old_ret: str, ret_vars: set[str], in_loop: bool = False, old_s: list[ast.stmt] | tuple[ast.stmt, ...] = (), w_ctx: tuple[dict[str, str], dict[str, str], set[str], frozenset[str], frozenset[str], tuple[ast.AST, ...], tuple[ast.AST, ...]] | None = None, ev: int = 0) -> tuple[str, int] | None:
    matched_w = w_ctx is not None and not in_loop and bool(stmts) and len(stmts) == len(old_s) and isinstance(stmts[-1], (ast.With, ast.AsyncWith)) and type(old_s[-1]) is type(stmts[-1]) and [ast.dump(x) for x in old_s[:-1]] == [ast.dump(x) for x in stmts[:-1]] and [ast.dump(it) for it in old_s[-1].items] == [ast.dump(it) for it in stmts[-1].items]
    if w_ctx is not None and not matched_w:
        if not _ref_binds_ok(stmts, old_s, w_ctx): return None
        w_ctx = None
    for i, s in enumerate(stmts):
        if isinstance(s, ast.Return): ev += 0 if s.value is None or (isinstance(s.value, ast.Name) and s.value.id in ret_vars) else _ret_hits(s.value, old_ret); return ("ret", ev) if ev == 1 and (w_ctx is None or _ref_binds_ok(stmts[:-1], old_s[:-1], w_ctx)) else None
        if isinstance(s, (ast.Raise, ast.Continue, ast.Match, ast.Try, ast.TryStar, *_FN, ast.ClassDef)): return None
        if isinstance(s, ast.Break): return ("brk", ev) if in_loop else None
        if isinstance(s, (ast.For, ast.AsyncFor)):
            if any(id(n) in none_if or ast.dump(n) == old_ret or isinstance(n, (ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.Raise, ast.Match, ast.Return, ast.Call, ast.NamedExpr, *_FN, ast.ClassDef)) for n in ast.walk(s)): return None
            continue
        if isinstance(s, ast.If):
            if id(s) in none_if: r = _one_shot(s.body if none_if[id(s)] else s.orelse, none_if, old_ret, ret_vars, in_loop, ev=ev)
            else: ev += _ret_hits(s.test, old_ret); r = _os_merge(_one_shot(s.body, none_if, old_ret, ret_vars, in_loop, ev=ev), _one_shot(s.orelse, none_if, old_ret, ret_vars, in_loop, ev=ev) if s.orelse else ("fall", ev))
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            if not matched_w or w_ctx is None or i != len(stmts) - 1: return None
            oa, na, mrb, sb0, rn, ms, pre = w_ctx; sb = set(sb0); ow = old_s[i]; ok_n = lambda nd: not any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in sb and (not oa.get(n.id) or oa.get(n.id) != na.get(n.id) or n.id in mrb) for n in ast.walk(nd))
            for ps in stmts[:i]:
                if not ok_n(ps): return None
                sb.update(_block_binds(ps)); ev += _ret_hits(ps, old_ret)
            for it in s.items:
                if not ok_n(it.context_expr): return None
                sb.update(n.id for n in ast.walk(it.optional_vars) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)) if it.optional_vars is not None else None; ev += _ret_hits(it.context_expr, old_ret)
            r = _one_shot(s.body, none_if, old_ret, ret_vars, False, ow.body, (oa, na, mrb, frozenset(sb), rn, ms, (*pre, *stmts[:i], *(it for it in s.items if it.optional_vars is not None))), ev)
        elif isinstance(s, ast.While):
            ev += _ret_hits(s.test, old_ret); cv = _const_val(s.test)
            if cv[0] and not cv[1]: r = _one_shot(s.orelse, none_if, old_ret, ret_vars, in_loop, ev=ev)
            elif (rb := _one_shot(s.body, none_if, old_ret, ret_vars, True, ev=ev)) is None or rb[0] not in ("ret", "brk") or (rb[0] == "ret" and rb[1] != 1): return None
            elif cv[0]: r = rb if rb[0] == "ret" else ("fall", rb[1])
            else:
                ro = _one_shot(s.orelse, none_if, old_ret, ret_vars, in_loop, ev=ev) if s.orelse else ("fall", ev)
                r = None if ro is None or (ro[0] == "ret" and ro[1] != 1) or (ro[0] == "brk" and rb[0] != "brk") else (ro if rb[0] == "ret" else (ro if ro == rb or (ro[0] == "fall" and ro[1] == rb[1]) else None))
        else: ev += _ret_hits(s, old_ret); continue
        if r is None or r[0] != "fall": return r if (w_ctx is None or _ref_binds_ok(stmts[:-1], old_s[:-1], w_ctx)) else None
        ev = r[1]
    return ("fall", ev)
def _scope_ret_info(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[Counter[str], dict[str, ast.expr], set[str], list[ast.Return]]:
    globs, nonlocs, _ = _fn_scope_info(fn); blocked = globs | nonlocs | _fn_args(fn)
    cnt: Counter[str] = Counter(); vals: dict[str, ast.expr] = {}; rets: list[ast.Return] = []
    def walk(node: ast.AST) -> None:
        if isinstance(node, (*_FN, ast.ClassDef)): blocked.add(node.name); return
        if isinstance(node, (ast.Import, ast.ImportFrom)): blocked.update(a.asname or a.name.split(".", 1)[0] for a in node.names if a.name != "*"); return
        if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name: blocked.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest: blocked.add(node.rest)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)): cnt[node.id] += 1
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and (t := _single_target_name(node)) is not None and node.value is not None: vals[t.id] = node.value
        elif isinstance(node, ast.Return): rets.append(node)
        for ch in ast.iter_child_nodes(node): walk(ch)
    for st in fn.body: walk(st)
    return cnt, vals, blocked, rets
def _has_exit(stmts: list[ast.stmt], raise_escapes: bool = False) -> bool:
    def rec(n: ast.AST, in_loop: bool) -> bool:
        if (isinstance(n, ast.Break) and not in_loop) or (raise_escapes and isinstance(n, ast.Raise)): return True
        if isinstance(n, (*_FN, ast.ClassDef, ast.Lambda)): return False
        if isinstance(n, (ast.For, ast.AsyncFor, ast.While)): return any(rec(x, True) for x in n.body) or any(rec(x, in_loop) for x in n.orelse)
        return any(rec(ch, in_loop) for ch in ast.iter_child_nodes(n))
    return any(rec(s, False) for s in stmts)
def _no_fallthrough(stmts: list[ast.stmt], allow_raise: bool = True) -> bool:
    for s in stmts:
        if isinstance(s, ast.Return) or (allow_raise and isinstance(s, ast.Raise)): return True
        if isinstance(s, ast.If) and s.orelse and _no_fallthrough(s.body, allow_raise) and _no_fallthrough(s.orelse, allow_raise): return True
        if isinstance(s, (ast.With, ast.AsyncWith)) and _no_fallthrough(s.body, False): return True
        if isinstance(s, (ast.For, ast.AsyncFor, ast.While)) and not _has_exit(s.body, not allow_raise) and ((isinstance(s, ast.While) and (cv := _const_val(s.test))[0] and bool(cv[1])) or _no_fallthrough(s.orelse, allow_raise)): return True
        if isinstance(s, (ast.Try, ast.TryStar)) and (_no_fallthrough(s.finalbody, allow_raise) or (all(_no_fallthrough(h.body, allow_raise) for h in s.handlers) and (_no_fallthrough(s.body, allow_raise) or (bool(s.orelse) and _no_fallthrough(s.orelse, allow_raise))))): return True
    return False
def _is_pure_poll_guard(oh: ast.FunctionDef | ast.AsyncFunctionDef, nh: ast.FunctionDef | ast.AsyncFunctionDef, kw_names: set[str], old_a: dict[str, str], new_a: dict[str, str], mod_rb: set[str], mod_s: tuple[ast.AST, ...]) -> bool:
    ocnt, ovals, oblocked, o_rets = _scope_ret_info(oh); store_cnt, assign_val, nblocked, n_rets = _scope_ret_info(nh)
    if not o_rets or not n_rets or not _no_fallthrough(oh.body) or not _no_fallthrough(nh.body): return False
    o_ret_ids = {id(r.value) for r in o_rets if r.value is not None}
    o_bad = {n.id for n in ast.walk(ast.Module(body=oh.body, type_ignores=[])) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and id(n) not in o_ret_ids}
    pure_bind = lambda nm, av: not any(isinstance(n, _IMPURE_BIND_NODES) or (isinstance(n, ast.Name) and n.id == nm) for n in ast.walk(av))
    old_rets: dict[str, ast.expr] = {}
    for r in o_rets:
        if (v := r.value) is None: return False
        if isinstance(v, ast.Name) and (v.id in oblocked or ocnt[v.id] > 0):
            if v.id in oblocked or v.id in o_bad or ocnt[v.id] != 1 or (av := ovals.get(v.id)) is None or not pure_bind(v.id, av): return False
            old_rets[ast.dump(av)] = av
        else: old_rets[ast.dump(v)] = v
    if len(old_rets) != 1: return False
    old_ret, old_ex = next(iter(old_rets.items())); old_rn = frozenset(n.id for n in ast.walk(old_ex) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load))
    ret_vars: set[str] = set(); allowed_rv: set[int] = set()
    for r in n_rets:
        if (v := r.value) is None: return False
        if isinstance(v, ast.Name) and v.id not in nblocked and store_cnt[v.id] == 1 and (av := assign_val.get(v.id)) is not None and pure_bind(v.id, av) and ast.dump(av) in old_rets: ret_vars.add(v.id); allowed_rv.add(id(v))
        elif ast.dump(v) not in old_rets: return False
    allowed: set[int] = set(); none_if: dict[int, int] = {}; mod = ast.Module(body=nh.body, type_ignores=[])
    for n in ast.walk(mod):
        if isinstance(n, ast.If) and any(isinstance(x, ast.Name) and x.id in kw_names for x in ast.walk(n.test)):
            if (nv := _poll_if_ok(n.test, kw_names, ret_vars, allowed, allowed_rv)) < 0 or any(not isinstance(st, (ast.Return, ast.Break, ast.Continue, ast.Pass)) for st in (*n.body, *n.orelse)): return False
            none_if[id(n)] = nv
    if any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and ((n.id in kw_names and id(n) not in allowed) or (n.id in ret_vars and id(n) not in allowed_rv)) for n in ast.walk(mod)): return False
    return _one_shot(nh.body, none_if, old_ret, ret_vars, False, oh.body, (old_a, new_a, mod_rb, frozenset(_fn_args(oh)), old_rn, mod_s, ())) == ("ret", 1)
def _helper_poll_kw_assigns(old_tree: ast.Module, new_tree: ast.Module, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], *, old_helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None, new_helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None, mod_rb: set[str] | None = None, mod_s: tuple[ast.stmt, ...] | None = None, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None = None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> set[str]:
    ohs = old_helpers if old_helpers is not None else _module_helpers(old_tree)
    nhs = new_helpers if new_helpers is not None else _module_helpers(new_tree)
    if not (common := ohs.keys() & nhs.keys()): return set()
    mod_rb_eff = mod_rb if mod_rb is not None else (_mod_rebound(old_tree, True)[1] | _mod_rebound(new_tree, True)[1])
    mod_s_eff = mod_s if mod_s is not None else tuple(s for s in new_tree.body if not isinstance(s, (*_FN, ast.ClassDef)))
    ocnt, obad = _cached_single_assign(ofn, old_a, sa_cache, sc_cache); ncnt, nbad = _cached_single_assign(nfn, new_a, sa_cache, sc_cache)
    osh, nsh = _fn_args(ofn) | set().union(*_cached_scope(ofn, sc_cache)), _fn_args(nfn) | set().union(*_cached_scope(nfn, sc_cache)); old_map = {t.id: s.value for s in ofn.body if (t := _single_target_name(s)) is not None and s.value is not None}; out: set[str] = set()
    for s in nfn.body:
        if (t := _single_target_name(s)) is None or s.value is None or (oval := old_map.get(nm := t.id)) is None or not (ocnt[nm] == 1 and nm not in obad and ncnt[nm] == 1 and nm not in nbad) or isinstance(oval, ast.Await) != isinstance(s.value, ast.Await): continue
        oc, nc = _unwrap_call(oval), _unwrap_call(s.value)
        if not (isinstance(oc, ast.Call) and isinstance(nc, ast.Call) and isinstance(oc.func, ast.Name) and isinstance(nc.func, ast.Name) and oc.func.id == nc.func.id) or (hn := nc.func.id) not in common or hn in osh or hn in nsh or type(oh := ohs[hn]) is not type(nh := nhs[hn]): continue
        if len(oc.args) != len(nc.args) or any(ast.dump(a) != ast.dump(b) for a, b in zip(oc.args, nc.args)) or any(k.arg is None for k in (*oc.keywords, *nc.keywords)): continue
        okw, nkw = {k.arg: k.value for k in oc.keywords if k.arg}, {k.arg: k.value for k in nc.keywords if k.arg}; extra = {k: nkw[k] for k in nkw if k not in okw}
        if okw.keys() < nkw.keys() and all(ast.dump(okw[k]) == ast.dump(nkw[k]) for k in okw) and all(_is_pure_lambda(v) for v in extra.values()) and _added_none_params_ok(oh, nh, set(extra)) and _is_pure_poll_guard(oh, nh, set(extra), old_a, new_a, mod_rb_eff, mod_s_eff): out.add(nm)
    return out
def _loads_tainted(node: ast.AST, tainted: set[str] | frozenset[str]) -> bool:
    if not tainted or isinstance(node, (*_FN, ast.ClassDef)): return False
    if isinstance(node, ast.Name): return isinstance(node.ctx, ast.Load) and node.id in tainted
    if isinstance(node, ast.Lambda): return any(_loads_tainted(d, tainted) for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x))) or _loads_tainted(node.body, tainted - _fn_args(node))
    if isinstance(node, _COMPS):
        cur = set(tainted)
        for g in node.generators:
            if _loads_tainted(g.iter, cur): return True
            cur -= {x.id for x in ast.walk(g.target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
            if any(_loads_tainted(fl, cur) for fl in g.ifs): return True
        return any(_loads_tainted(getattr(node, a), cur) for a in ("elt", "key", "value") if hasattr(node, a))
    return any(_loads_tainted(ch, tainted) for ch in ast.iter_child_nodes(node))
def _taint_targets(tainted: set[str], target: ast.AST, src_tainted: bool, *, overwrite: bool = True) -> bool:
    if isinstance(target, (ast.Tuple, ast.List)): return any([_taint_targets(tainted, el, src_tainted, overwrite=overwrite) for el in target.elts])
    if isinstance(target, ast.Starred): return _taint_targets(tainted, target.value, src_tainted, overwrite=overwrite)
    if isinstance(target, ast.Name): tainted.add(target.id) if src_tainted else (tainted.discard(target.id) if overwrite else None); return False
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        hit = _loads_tainted(target.slice, tainted) if isinstance(target, ast.Subscript) else False
        if (src_tainted or hit) and (rn := _root_name(target.value)) is not None: tainted.add(rn)
        return hit
    return False
def _assign_taint(tainted: set[str], target: ast.AST, value: ast.AST | None) -> bool:
    if value is None: return False
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts) and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts)):
        return any([_assign_taint(tainted, te, ve) for te, ve in zip(target.elts, value.elts)])
    rhs_hit = _loads_tainted(value, tainted); return _taint_targets(tainted, target, rhs_hit, overwrite=True) or rhs_hit
_RAISES_WATCH_ROOTS = frozenset({"pytest", "unittest", "unittest.case", "pytest.xfail", "pytest.skip"})
_RAISES_WATCH_NAMES = _RAISES_WATCH_ROOTS | {"pytest.raises", "unittest.SkipTest"}
_PARAM_WATCH_ROOTS = frozenset({"pytest", "pytest.mark", "pytest.mark.parametrize", "pytest.param"})
def _has_raises_mut(tree: ast.Module, mod_al: dict[str, set[str]] | None = None, *, watch_param: bool = False) -> bool:
    base_al = _init_al(mod_al if mod_al is not None else _mod_may_aliases(tree))
    watch_roots, watch_names = (_PARAM_WATCH_ROOTS, _PARAM_WATCH_ROOTS) if watch_param else (_RAISES_WATCH_ROOTS, _RAISES_WATCH_NAMES)
    pytest_star = (("mark", "pytest.mark"), ("param", "pytest.param")) if watch_param else (("raises", "pytest.raises"), ("xfail", "pytest.xfail"), ("skip", "pytest.skip"))
    for st in tree.body:
        if isinstance(st, ast.ImportFrom) and st.level == 0 and any(a.name == "*" for a in st.names):
            if st.module == "pytest": [base_al.setdefault(k, set()).add(v) for k, v in pytest_star]
            elif not watch_param and st.module == "unittest": base_al.setdefault("SkipTest", set()).add("unittest.SkipTest")
    _str_hit = (lambda s: s in _PARAM_WATCH_ROOTS or s.endswith((".pytest", ".pytest.mark", ".pytest.mark.parametrize", ".pytest.param")) or (s.rsplit(".", 1)[-1] in ("mark", "parametrize", "param") and "pytest" in s)) if watch_param else (lambda s: (tail := s.rsplit(".", 1)[-1]) in _RAISES_ATTRS or (tail in (_SKIP_ATTRS | {"Exception"}) and any(p in s for p in ("pytest", "unittest", "xfail", "skip", "SkipTest"))))
    _name_watched = lambda nm, al: bool((al[nm] if nm in al else {nm}) & watch_names)
    fn_direct_nodes: set[int] = set()
    for nd in ast.walk(tree):
        if isinstance(nd, _FN):
            for st in nd.body:
                if isinstance(st, (*_FN, ast.ClassDef)): fn_direct_nodes.add(id(st))
                elif not isinstance(st, _COMPOUND):
                    for sub in ast.walk(st):
                        if not isinstance(sub, (*_FN, ast.ClassDef, ast.Lambda, _COMPOUND)): fn_direct_nodes.add(id(sub))
    def _obj_attr_hit(tgt: ast.AST, attr_nd: ast.AST | None, al: dict[str, set[str]]) -> bool:
        tgt_res, tgt_bad = _resolve_ex(tgt, al)
        tgt_watched = tgt_bad or (not watch_param and (_chain(tgt) == "self" or "__arg_self" in tgt_res)) or bool(tgt_res & watch_roots)
        if attr_nd is None: return tgt_watched
        if isinstance(attr_nd, ast.Constant) and isinstance(attr_nd.value, str):
            attr = attr_nd.value
            if watch_param:
                return tgt_bad or bool(tgt_res & {"pytest.mark.parametrize", "pytest.param"}) or (attr in ("mark", "param") and bool(tgt_res & {"pytest"})) or (attr == "parametrize" and bool(tgt_res & {"pytest.mark"}))
            return attr in _RAISES_ATTRS or (attr in _SKIP_ATTRS and (tgt_bad or bool(tgt_res & {"pytest", "unittest", "unittest.case"}))) or (attr == "Exception" and (tgt_bad or bool(tgt_res & {"pytest.xfail", "pytest.skip"})))
        return tgt_watched
    def vs(s: ast.stmt, al: dict[str, set[str]]) -> bool:
        if isinstance(s, ast.Nonlocal): return True
        if not watch_param and isinstance(s, ast.ClassDef) and (set().union(*_scope_info(s.body)) & {"assertRaises", "assertRaisesRegex"}): return True
        if isinstance(s, (*_FN, ast.ClassDef)) and id(s) not in fn_direct_nodes and _name_watched(s.name, al): return True
        if isinstance(s, (ast.Try, ast.TryStar)) and any(h.name and _name_watched(h.name, al) for h in s.handlers): return True
        if isinstance(s, ast.Match) and any((nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None))) and _name_watched(nm, al) for mc in s.cases for pn in ast.walk(mc.pattern)): return True
        if isinstance(s, ast.Global) and any(al.get(nm, set()) & watch_names for nm in s.names): return True
        if id(s) not in fn_direct_nodes and isinstance(s, ast.Import) and any(_name_watched(nm := (a.asname or a.name.split(".", 1)[0]), al) and (a.name if a.asname else nm) not in watch_names for a in s.names): return True
        if isinstance(s, ast.ImportFrom):
            if s.level == 0 and any(a.name == "*" for a in s.names):
                if s.module == "pytest": al.update({k: {v} for k, v in pytest_star})
                elif not watch_param and s.module == "unittest": al["SkipTest"] = {"unittest.SkipTest"}
            elif id(s) not in fn_direct_nodes and any(_name_watched(a.asname or a.name, al) and (f"{s.module}.{a.name}" if (s.module and s.level == 0) else "") not in watch_names for a in s.names if a.name != "*"): return True
        return False
    def vp(n: ast.AST, al: dict[str, set[str]]) -> bool:
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and id(n) not in fn_direct_nodes and _name_watched(n.id, al): return True
        if isinstance(n, ast.NamedExpr) and id(n) not in fn_direct_nodes and _name_watched(n.target.id, al): return True
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)):
            return _obj_attr_hit(n.value, ast.Constant(n.attr), al)
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)):
            if isinstance(n.value, ast.Attribute) and n.value.attr == "__dict__":
                vr, vb = _resolve_ex(n.value.value, al)
                if vb or _chain(n.value.value) == "self" or "__arg_self" in vr or bool(vr & _RAISES_WATCH_ROOTS):
                    return (not (isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str))) or _obj_attr_hit(n.value.value, n.slice, al)
            elif any(_is_sm(r) for r in _resolve_ex(n.value, al)[0]):
                sm_keys = {"pytest", "pytest.mark"} if watch_param else {"pytest", "unittest", "unittest.case"}
                return not (isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)) or n.slice.value in sm_keys
        if isinstance(n, ast.Call):
            f_res, _ = _resolve_ex(n.func, al); fn_ch = _chain(n.func)
            is_builtin = bool(f_res & {"setattr", "delattr", "builtins.setattr", "builtins.delattr"}) or fn_ch in {"setattr", "delattr"}
            is_mp = (not is_builtin) and (any(r.endswith((".setattr", ".delattr")) for r in f_res) or (fn_ch is not None and fn_ch.endswith((".setattr", ".delattr"))))
            is_pobj = any(r == "patch.object" or r.endswith(".patch.object") for r in f_res) or (fn_ch is not None and (fn_ch == "patch.object" or fn_ch.endswith(".patch.object")))
            is_pmult = any(r == "patch.multiple" or r.endswith(".patch.multiple") for r in f_res) or (fn_ch is not None and (fn_ch == "patch.multiple" or fn_ch.endswith(".patch.multiple")))
            is_patch = (not is_pobj and not is_pmult) and (any(r == "patch" or r.endswith(".patch") for r in f_res) or (fn_ch is not None and (fn_ch == "patch" or fn_ch.endswith(".patch"))))
            if is_builtin or is_mp or is_pobj or is_pmult or is_patch:
                if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords): return True
                kw = {k.arg: k.value for k in n.keywords if k.arg}; tgt = n.args[0] if n.args else kw.get("target")
                if tgt is None: return True
                if is_patch: return not (isinstance(tgt, ast.Constant) and isinstance(tgt.value, str)) or _str_hit(tgt.value)
                if is_pmult:
                    attrs = [k for k in kw if k not in {"target", "spec", "create", "spec_set", "autospec", "new_callable"}]
                    if isinstance(tgt, ast.Constant) and isinstance(tgt.value, str):
                        return _str_hit(tgt.value) or any(_str_hit(f"{tgt.value}.{k}") for k in attrs)
                    return _resolve_ex(tgt, al)[1] or any(_obj_attr_hit(tgt, ast.Constant(k), al) for k in attrs)
                if is_mp:
                    if isinstance(tgt, ast.Constant) and isinstance(tgt.value, str): return _str_hit(tgt.value)
                    is_del = any(r.endswith(".delattr") for r in f_res) or (fn_ch is not None and fn_ch.endswith(".delattr"))
                    is_obj_form = (len(n.args) >= 2 or "name" in kw) if is_del else (len(n.args) >= 3 or ("value" in kw and (len(n.args) == 2 or "name" in kw)))
                    if not is_obj_form: return True
                return _obj_attr_hit(tgt, n.args[1] if len(n.args) >= 2 else kw.get("attribute" if is_pobj else "name"), al)
        return False
    return any(_walk_stmts_al([st], _cp_al(base_al), vp, vs, arg_fn=lambda a: {"mocker"} if a == "mocker" else {f"__arg_{a}"}) for st in tree.body)
def _raises_skip_exc(call: ast.Call, aliases: dict[str, str], cls_binds: set[str], raises_mut_fn, allow_self_ar: bool = False) -> str | None:
    if any(k.arg is None for k in call.keywords): return None
    ch, res = _resolve_or_self(call.func, aliases)
    is_rx = ch == "self.assertRaisesRegex" and res == ch
    is_ar = ch == "self.assertRaises" and res == ch
    if not (res == "pytest.raises" or is_rx or is_ar): return None
    if (is_rx or is_ar) and (not allow_self_ar or ch.split(".", 1)[1] in cls_binds): return None
    has_kw = any(k.arg == "expected_exception" for k in call.keywords)
    has_rx = is_rx and any(k.arg == "expected_regex" for k in call.keywords)
    if not call.args and has_kw:
        exc_arg = next((k.value for k in call.keywords if k.arg == "expected_exception"), None)
    elif not has_kw and len(call.args) == (2 if (is_rx and not has_rx) else 1):
        exc_arg = call.args[0]
    else:
        return None
    if exc_arg is None or isinstance(exc_arg, ast.Starred): return None
    exc_res = _resolve(exc_arg, aliases)
    if (mapped := (_SKIP_EXC_CALLS.get(exc_res) if exc_res else None)) is None: return None
    return None if (raises_mut_fn is not None and raises_mut_fn()) else mapped
def _fn_metrics(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int], skip_env: set[str] | None = None, mod_seqs: dict[str, tuple[str, int, int, list[ast.expr]]] | None = None, cond_mut: tuple[bool, frozenset[str]] = (True, frozenset()), *, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None = None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None, bb_cache: dict[int, set[str]] | None = None, cb_cache: dict[int, set[str]] | None = None, std_blocked: frozenset[str] = frozenset(), std_blocked_fn=None, std_aliases: dict[str, str] | None = None, raises_mut_fn=None, is_tc: bool | None = None, opt_dep_rb: tuple[bool, set[str] | frozenset[str]] = (False, frozenset()), os_cap_mut_fn=None, visited_out: set[int] | None = None):
    fn_a = dict(mod_a); _pop_fn_args(fn_a, fn); asserts = raises = taut = eff_checks = eff_raises = eff_strong = 0; strong: Counter[_Sig] = Counter(); strong_lines: dict[_Sig, int] = {}; weak: Counter[str] = Counter(); eq_pairs: dict[_Sig, list[tuple[ast.expr, ast.expr]]] = {}; full_eq: list[tuple[ast.expr, ast.expr]] = []
    pos = [*fn.args.posonlyargs, *fn.args.args]
    if is_tc is None:
        is_tc = cls_node is not None and any(bool((r := _resolve(b, mod_a)) and r.rsplit(".", 1)[-1].endswith("TestCase")) for b in cls_node.bases)
    is_static_or_cls = any((_resolve(d, mod_a) in ("staticmethod", "classmethod")) or ((_chain(d) or "").rsplit(".", 1)[-1] in ("staticmethod", "classmethod")) for d in fn.decorator_list)
    self_rebound = "self" in set().union(*_cached_scope(fn, sc_cache)) or any(isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id == "self" for n in ast.walk(fn))
    allow_self_ar = bool(cls_node is not None and is_tc and not is_static_or_cls and pos and pos[0].arg == "self" and not self_rebound)
    def _bb(st: ast.stmt) -> set[str]:
        if bb_cache is None: return _block_binds(st)
        if (hit := bb_cache.get(id(st))) is None: hit = _block_binds(st); bb_cache[id(st)] = hit
        return hit
    if cls_node is None: cls_binds: set[str] = set()
    elif cb_cache is not None:
        if (cb_hit := cb_cache.get(id(cls_node))) is None:
            cb_hit = set().union(*(_bb(st) for st in cls_node.body)); cb_cache[id(cls_node)] = cb_hit
        cls_binds = cb_hit
    else: cls_binds = set().union(*(_bb(st) for st in cls_node.body))
    bad_cond, mut_roots = cond_mut; dec_a = {**mod_a, **{k: "" for k in cls_binds}} if cls_binds else mod_a
    dec_sk = [_dec_skip_counts(d, mod_a) for d in fn.decorator_list]
    cls_sk, cls_usk, cond_sigs = _cls_skip_counts(cls_node, mod_a, reasoned, mut_roots, bad_cond)
    cond_sigs.extend(cs for d, (h, u) in zip(fn.decorator_list, dec_sk) if h == 1 and u == 0 and (cs := _dec_cond_sig(d, dec_a, mut_roots, bad_cond)))
    skips, uncond_skips = sum(h for h, _ in dec_sk) + cls_sk, sum(u for _, u in dec_sk) + cls_usk
    add_s = lambda sig, ln: (strong.__setitem__(sig, strong[sig] + 1), strong_lines.setdefault(sig, ln))
    assign_cnt, bad_assigns = _cached_single_assign(fn, mod_a, sa_cache, sc_cache); blocked = bad_assigns | (skip_env or set()); param_envs = _parametrize_envs(fn, mod_a); param_mult, param_names = _fn_param_count(fn, mod_a, mod_seqs, allow_pp=not opt_dep_rb[0] and "pytest" not in opt_dep_rb[1] and not cond_mut[0] and "pytest" not in cond_mut[1]); visited_helpers: dict[int, bool] = {}; fn_rebound: set[str] = set()
    rmult = lambda node, tainted, extra=False: param_mult if (param_mult > 1 and (extra or _loads_tainted(node, tainted))) else 1
    fn_globs, fn_nonlocs, _ = _cached_scope(fn, sc_cache)
    _base_std_fn = std_blocked_fn if std_blocked_fn is not None else (lambda: std_blocked)
    _fn_std_box: list[frozenset[str] | None] = [None]
    def _fn_std_blk() -> frozenset[str]:
        if _fn_std_box[0] is None:
            _fn_std_box[0] = _base_std_fn() | _std_shadowed(fn.body, extra_exprs=(*fn.decorator_list, *(cls_node.decorator_list if cls_node else ())))
        return _fn_std_box[0]
    def _make_helper_std_blk(hfn: ast.FunctionDef | ast.AsyncFunctionDef):
        box: list[frozenset[str] | None] = [None]
        def _get() -> frozenset[str]:
            if box[0] is None:
                box[0] = _fn_std_blk() | _std_shadowed(hfn.body, extra_exprs=tuple(hfn.decorator_list))
            return box[0]
        return _get
    def _make_opt_rb_fn(stmts: list[ast.stmt], parent_fn=None):
        box: list[frozenset[str] | None] = [None]
        def _get() -> frozenset[str]:
            if box[0] is None:
                base = parent_fn() if parent_fn is not None else (frozenset(cls_binds) | opt_dep_rb[1])
                box[0] = base | _opt_dep_scope_binds(stmts)
            return box[0]
        return _get
    _fn_opt_rb = _make_opt_rb_fn(fn.body)
    def invoke(node: ast.AST, cur_fns: dict, cur_opt_rb_fn=_fn_opt_rb) -> bool:
        if not cur_fns: return False
        hit = False
        for nm in _bare_calls(node):
            if (entry := cur_fns.get(nm)) is not None:
                hid = id(entry[0])
                if hid not in visited_helpers:
                    visited_helpers[hid] = False; hfn, ha, henv, hscope, htaint = entry; hg, hn, hl = _cached_scope(hfn, sc_cache)
                    visited_helpers[hid] = walk(hfn.body, ha, henv, {k: v for k, v in hscope.items() if k not in (hl | _fn_args(hfn) | hg | hn)}, hg | hn, False, False, set(htaint), _make_helper_std_blk(hfn), opt_rb_fn=_make_opt_rb_fn(hfn.body, cur_opt_rb_fn))
                hit |= visited_helpers[hid]
        return hit
    def _namedexpr_binds(node: ast.AST) -> set[str]:
        out_ne: set[str] = set()
        def rec_ne(nd: ast.AST) -> None:
            nt = type(nd)
            if nt is ast.Name or nt is ast.Lambda or isinstance(nd, _SCOPE_LEAVES) or isinstance(nd, _FN_CLS): return
            if nt is ast.NamedExpr: out_ne.add(nd.target.id)
            for ch in ast.iter_child_nodes(nd): rec_ne(ch)
        for ch in ast.iter_child_nodes(node): rec_ne(ch)
        return out_ne
    def _blank_local(names: set[str] | frozenset[str], aliases_map: dict[str, str], fns_map: dict) -> None:
        for nm in names: aliases_map[nm] = ""; fns_map.pop(nm, None)
    def _must_skip(stmts: list[ast.stmt], base: dict[str, str], raised_skips: frozenset[str]) -> bool:
        cur_a = dict(base)
        for st in stmts:
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                ch, res = _resolve_or_self(st.value.func, cur_a)
                if (res in _SKIP_CALLS and res not in raised_skips) or ch == "self.skipTest": return True
            elif isinstance(st, ast.Return):
                if isinstance(st.value, ast.Call):
                    ch, res = _resolve_or_self(st.value.func, cur_a)
                    if (res in _SKIP_CALLS and res not in raised_skips) or ch == "self.skipTest": return True
                return False
            elif isinstance(st, (ast.Break, ast.Continue)):
                return False
            elif isinstance(st, ast.Raise):
                if st.exc is not None:
                    exc_fn = st.exc.func if isinstance(st.exc, ast.Call) else st.exc
                    res = _resolve(exc_fn, cur_a)
                    if (res in _SKIP_EXC_CALLS and _SKIP_EXC_CALLS[res] not in raised_skips) or (res in _SKIP_CALLS and res not in raised_skips): return True
                return False
            elif isinstance(st, ast.If):
                if _bool_val(st.test, True):
                    if _must_skip(st.body, cur_a, raised_skips): return True
                elif _bool_val(st.test, False):
                    if _must_skip(st.orelse, cur_a, raised_skips): return True
                elif st.orelse and _must_skip(st.body, cur_a, raised_skips) and _must_skip(st.orelse, cur_a, raised_skips):
                    return True
                cur_a.update({k: "" for k in _bb(st)})
            elif isinstance(st, _COMPOUND):
                cur_a.update({k: "" for k in _bb(st)})
            else:
                _apply_alias(cur_a, st)
        return False
    def _has_branch_work(stmts: list[ast.stmt], base: dict[str, str], raised_skips: frozenset[str]) -> bool:
        cur_a = dict(base)
        for st in stmts:
            if isinstance(st, _FN_CLS):
                cur_a[st.name] = ""; continue
            if isinstance(st, ast.Raise): continue
            if isinstance(st, ast.Assert): return True
            if isinstance(st, ast.If):
                if _has_branch_work(st.body, cur_a, raised_skips) or _has_branch_work(st.orelse, cur_a, raised_skips): return True
                cur_a.update({k: "" for k in _bb(st)}); continue
            if isinstance(st, _COMPOUND):
                if any(_has_branch_work(sub, cur_a, raised_skips) for attr in ("body", "orelse", "finalbody") if isinstance(sub := getattr(st, attr, None), list)): return True
                if any(_has_branch_work(h.body, {**cur_a, h.name: ""} if h.name else cur_a, raised_skips) for h in getattr(st, "handlers", ())): return True
                if any(_has_branch_work(mc.body, _case_aliases(cur_a, mc.pattern), raised_skips) for mc in getattr(st, "cases", ())): return True
                cur_a.update({k: "" for k in _bb(st)}); continue
            if any(isinstance(nd, ast.Call) and not (((ch_res := _resolve_or_self(nd.func, cur_a))[1] in _SKIP_CALLS and ch_res[1] not in raised_skips) or ch_res[0] == "self.skipTest") for nd in ast.walk(st)): return True
            _apply_alias(cur_a, st)
        return False
    def walk(stmts: list[ast.stmt], base: dict[str, str], local_env: dict[str, ast.expr], outer_fns: dict, scope_gn: set[str], top_level: bool, cond_skip: bool = False, cur_tainted: set[str] | None = None, cur_std_blk_fn=_fn_std_blk, raised_skips: frozenset[str] = frozenset(), opt_rb_fn=None, cond_exc_name: str | None = None) -> bool:
        nonlocal asserts, raises, skips, uncond_skips, taut, eff_checks, eff_raises, eff_strong; aliases = dict(base); cur_env = dict(local_env); fns = dict(outer_fns); taint = set(param_names) if cur_tainted is None else cur_tainted; used_taint = False; cur_opt_rb_fn = opt_rb_fn or _fn_opt_rb
        def _skip_reason_ok(sk_call: ast.Call) -> bool:
            if _has_reason_arg(sk_call):
                return True
            if cond_exc_name is None or os_cap_mut_fn is None:
                return False
            cal_a = {**aliases, **{k: "" for k in cur_opt_rb_fn()}}
            return _has_exc_str_reason(sk_call, cond_exc_name, cal_a, os_cap_mut_fn())
        for s in stmts:
            if isinstance(s, _FN):
                hdr = (*s.decorator_list, *s.args.defaults, *(d for d in s.args.kw_defaults if d))
                used_taint |= any(invoke(ex, fns, cur_opt_rb_fn) for ex in hdr); ha = dict(aliases); _pop_fn_args(ha, s); _, _, hl = _cached_scope(s, sc_cache)
                if top_level: _blank_local({nm for ex in hdr for nm in _namedexpr_binds(ex)}, aliases, fns)
                sh = _fn_args(s) | {n.id for n in ast.walk(s) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))}
                fns.pop(s.name, None) if s.name in scope_gn else fns.__setitem__(s.name, (s, ha, {k: v for k, v in cur_env.items() if k not in sh}, fns, frozenset(taint - (_fn_args(s) | hl)))); _apply_alias(aliases, s); continue
            if isinstance(s, ast.ClassDef):
                hdr = (*s.decorator_list, *s.bases, *(k.value for k in s.keywords))
                used_taint |= any(invoke(ex, fns, cur_opt_rb_fn) for ex in hdr); fns.pop(s.name, None); _apply_alias(aliases, s)
                if top_level: _blank_local({nm for ex in hdr for nm in _namedexpr_binds(ex)}, aliases, fns)
                continue
            if isinstance(s, ast.Assert):
                used_taint |= invoke(s, fns, cur_opt_rb_fn) | _loads_tainted(s.test, taint); [_assign_taint(taint, ne.target, ne.value) for ne in ast.walk(s.test) if isinstance(ne, ast.NamedExpr)]
                conjuncts = _and_conjuncts(s.test); seen_chk: set[object] = set(); taut += int(_bool_val(s.test))
                for part in conjuncts:
                    if _bool_val(part): continue
                    if (tpairs := _tuple_eq_pairs(part)) is not None:
                        for ae, be in tpairs:
                            if not _cmp_taut(ast.Eq(), ae, be) and (key := _pair_sig("eq", ae, be)) not in seen_chk:
                                seen_chk.add(key); rm = rmult(ast.Tuple(elts=[ae, be], ctx=ast.Load()), taint); eff_checks += rm; eff_strong += rm
                    elif (chain := _eq_is_chain(part)) is not None:
                        for op, lhs, rhs in chain:
                            if not _cmp_taut(op, lhs, rhs) and (key := _pair_sig("eq" if isinstance(op, ast.Eq) else "is", lhs, rhs)) not in seen_chk:
                                seen_chk.add(key); rm = rmult(ast.Compare(left=lhs, ops=[op], comparators=[rhs]), taint); eff_checks += rm; eff_strong += rm
                    elif (key := ("C", ast.dump(part))) not in seen_chk:
                        seen_chk.add(key); eff_checks += rmult(part, taint)
                asserts += max(1, len(seen_chk)); eff_checks += int(not seen_chk)
                for part in conjuncts:
                    if (chain := _eq_is_chain(part)) is not None:
                        for op, lhs, rhs in chain:
                            if _cmp_taut(op, lhs, rhs): continue
                            is_eq = isinstance(op, ast.Eq)
                            for env in _row_envs(ast.Compare(left=lhs, ops=[op], comparators=[rhs]), cur_env, param_envs):
                                if is_eq:
                                    sl, sr = _subst_expr(lhs, env), _subst_expr(rhs, env)
                                    sig = _pair_sig("eq", sl, sr); add_s(sig, s.lineno)
                                    pair = (sl, sr); eq_pairs.setdefault(sig, []).append(pair); full_eq.append(pair)  # type: ignore[arg-type]
                                else:
                                    sig = _pair_sig("is", lhs, rhs, env); add_s(sig, s.lineno)
                    else: [weak.update(_expr_ops(part, env)) for env in _row_envs(part, cur_env, param_envs)]
                if top_level: _blank_local(_namedexpr_binds(s), aliases, fns)
            elif isinstance(s, (ast.For, ast.AsyncFor)):
                iter_hit = invoke(s.iter, fns, cur_opt_rb_fn) | _loads_tainted(s.iter, taint); used_taint |= iter_hit; lt, et = set(taint), set(taint); _taint_targets(lt, s.target, iter_hit, overwrite=True)
                ff = {k: v for k, v in fns.items() if k not in {n.id for n in ast.walk(s.target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}}
                used_taint |= walk(s.body, _bind(aliases, s.target), cur_env, ff, scope_gn, False, False, lt, cur_std_blk_fn, raised_skips, cur_opt_rb_fn) | walk(s.orelse, aliases, cur_env, dict(fns), scope_gn, False, False, et, cur_std_blk_fn, raised_skips, cur_opt_rb_fn)
                taint.update(lt | et); bb = _bb(s); [fns.pop(k, None) for k in bb]; (fn_rebound.update(bb) if top_level else None)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                wa, wf, wt, r_items, ctx_hits, body_raised = aliases, dict(fns), set(taint), [], False, raised_skips
                cal_wa = {**wa, **{k: "" for k in fn_rebound}} if fn_rebound else wa
                for it in s.items:
                    ih = invoke(it.context_expr, wf, cur_opt_rb_fn) | _loads_tainted(it.context_expr, wt); ctx_hits |= ih
                    if isinstance(it.context_expr, ast.Call) and bool((r := _resolve_or_self(it.context_expr.func, wa)[1]) and r.rsplit(".", 1)[-1] in _RAISES_SUFFIXES):
                        r_items.append((it, ih)); (it.optional_vars is not None and _taint_targets(wt, it.optional_vars, False, overwrite=True))
                        if (se := _raises_skip_exc(it.context_expr, cal_wa, cls_binds, raises_mut_fn, allow_self_ar)) is not None: body_raised = body_raised | {se}
                    elif it.optional_vars is not None: _taint_targets(wt, it.optional_vars, ih, overwrite=True)
                    wa = _bind(wa, it.optional_vars); cal_wa = _bind(cal_wa, it.optional_vars); [wf.pop(n.id, None) for n in (ast.walk(it.optional_vars) if it.optional_vars is not None else ()) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
                bh = walk(s.body, wa, cur_env, wf, scope_gn, False, False, wt, cur_std_blk_fn, body_raised, cur_opt_rb_fn)
                for it, ih in r_items:
                    it_hit = ih | bh; rm = param_mult if (param_mult > 1 and it_hit) else 1; raises += 1; eff_raises += rm; eff_checks += rm
                    if it.optional_vars is not None: _taint_targets(wt, it.optional_vars, it_hit, overwrite=True)
                taint.clear(); taint.update(wt); used_taint |= ctx_hits | bh; bb = _bb(s); [fns.pop(k, None) for k in bb]; (fn_rebound.update(bb) if top_level else None)
            elif isinstance(s, ast.Raise) and s.exc is not None:
                used_taint |= invoke(s, fns, cur_opt_rb_fn) | _loads_tainted(s.exc, taint); exc_fn = s.exc.func if isinstance(s.exc, ast.Call) else s.exc
                rh = int(_resolve(exc_fn, aliases) == "unittest.SkipTest" and "unittest.SkipTest" not in raised_skips); skips += rh; uncond_skips += 0 if (rh and cond_skip and isinstance(s.exc, ast.Call) and _skip_reason_ok(s.exc)) else rh
                if top_level: _blank_local(_namedexpr_binds(s), aliases, fns)
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
                call = s.value; used_taint |= invoke(s, fns, cur_opt_rb_fn) | _loads_tainted(call, taint); ch, res = _resolve_or_self(call.func, aliases)
                if (res in _SKIP_CALLS and res not in raised_skips) or ch == "self.skipTest":
                    skips += 1; uncond_skips += 0 if (cond_skip and res != "pytest.xfail" and _skip_reason_ok(call)) else 1
                elif (cr := _is_callable_raises(call, aliases)) is not None:
                    if cr: rm = rmult(call, taint); raises += 1; eff_raises += rm; eff_checks += rm
                elif ch and ch.startswith("self.assert") and res:
                    leaf = res.rsplit(".", 1)[-1]; rm = rmult(call, taint); asserts += 1; eff_checks += rm; kw = {k.arg: k.value for k in call.keywords if k.arg}; ukw = _UNITTEST_EQ_KW.get(leaf)
                    a0 = call.args[0] if call.args else (kw.get(ukw[0]) if ukw else kw.get("first", kw.get("obj", kw.get("expr"))))
                    a1 = ast.Constant(None) if leaf == "assertIsNone" else (call.args[1] if len(call.args) > 1 else (kw.get(ukw[1]) if ukw else kw.get("second")))
                    if a0 is not None and leaf in {"assertTrue", "assertFalse"}: taut += int(_bool_val(a0, leaf == "assertTrue"))
                    elif a0 is not None and leaf in {"assertIsNone", "assertIsNotNone"}: ok, v = _const_val(a0); taut += int(ok and (v is None) == (leaf == "assertIsNone"))
                    elif a0 is not None and a1 is not None and leaf in _TAUT_CMP_UNITTEST: taut += int(_cmp_taut(ast.Is() if leaf == "assertIs" else (ast.IsNot() if leaf == "assertIsNot" else (ast.NotEq() if "Not" in leaf else ast.Eq())), a0, a1))
                    if leaf in _STRONG_UNITTEST and a0 is not None and a1 is not None:
                        eff_strong += rm; kind = "eq" if leaf in {"assertEqual", "assertEquals"} else ("is" if leaf in {"assertIs", "assertIsNone"} else leaf)
                        keep_eq = leaf in {"assertEqual", "assertEquals", "assertDictEqual", "assertListEqual", "assertTupleEqual"}
                        for env in _row_envs(call, cur_env, param_envs):
                            if keep_eq:
                                sl, sr = _subst_expr(a0, env), _subst_expr(a1, env)
                                sig = _pair_sig(kind, sl, sr); add_s(sig, s.lineno)
                                pair = (sl, sr); full_eq.append(pair)  # type: ignore[arg-type]
                                if leaf in {"assertEqual", "assertEquals"}: eq_pairs.setdefault(sig, []).append(pair)  # type: ignore[arg-type]
                            else:
                                sig = _pair_sig(kind, a0, a1, env); add_s(sig, s.lineno)
                    elif leaf in _WEAK_UNITTEST: [weak.update(o for a in (*call.args[:2], *(k.value for k in call.keywords if k.arg and k.arg not in {"msg", "places", "delta"})) for o in _expr_ops(a, env)) for env in _row_envs(call, cur_env, param_envs)]
                elif ch and (std_res := _resolve_py_alias(call.func, {**(std_aliases or {}), **aliases})) and _is_std_assert_res(std_res) and not _is_std_chain_blocked(ch, std_res, cur_std_blk_fn()):
                    vals = _std_assert_operands(call)
                    if len(vals) >= 2:
                        rm = rmult(call, taint); asserts += 1; eff_checks += rm; eff_strong += rm
                        a0, a1 = vals[0], vals[1]; taut += int(_cmp_taut(ast.Eq(), a0, a1))
                        for env in _row_envs(call, cur_env, param_envs):
                            sl, sr = _subst_expr(a0, env), _subst_expr(a1, env)
                            sig = _pair_sig("eq", sl, sr); add_s(sig, s.lineno)
                            pair = (sl, sr); full_eq.append(pair); eq_pairs.setdefault(sig, []).append(pair)  # type: ignore[arg-type]
                elif isinstance(call.func, ast.Attribute) and call.func.attr in _MUT_PY_METHODS and _loads_tainted(call, taint) and (rn := _root_name(call.func.value)) is not None: taint.add(rn)
                if top_level: _blank_local(_namedexpr_binds(s), aliases, fns)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                used_taint |= invoke(s, fns, cur_opt_rb_fn)
                if isinstance(s.value, ast.Call) and bool(_is_callable_raises(s.value, aliases)): rm = rmult(s.value, taint); raises += 1; eff_raises += rm; eff_checks += rm
                if top_level and s.value is not None and isinstance(tgt := (s.targets[0] if isinstance(s, ast.Assign) and len(s.targets) == 1 else (s.target if isinstance(s, ast.AnnAssign) else None)), ast.Name) and assign_cnt[tgt.id] == 1 and tgt.id not in blocked and not any(isinstance(n, _IMPURE_BIND_NODES) or (isinstance(n, ast.Name) and n.id == tgt.id) for n in ast.walk(s.value)): cur_env[tgt.id] = s.value
                for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)): used_taint |= _assign_taint(taint, t, s.value)
                [fns.pop(k, None) for k in _bb(s)]; _apply_alias(aliases, s)
                if top_level: _blank_local(_namedexpr_binds(s), aliases, fns)
            elif isinstance(s, ast.AugAssign):
                rh = invoke(s, fns, cur_opt_rb_fn) | _loads_tainted(s.value, taint); used_taint |= rh | _loads_tainted(s.target, taint); _taint_targets(taint, s.target, rh, overwrite=False)
                if top_level: _blank_local(_namedexpr_binds(s) | {n.id for n in ast.walk(s.target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}, aliases, fns)
            elif isinstance(s, ast.Delete):
                for t in s.targets: taint.discard(t.id) if isinstance(t, ast.Name) else (used_taint := used_taint | _loads_tainted(t, taint))
                if top_level: _blank_local(_namedexpr_binds(s) | {n.id for t in s.targets for n in ast.walk(t) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del)}, aliases, fns)
            elif isinstance(s, ast.If):
                used_taint |= invoke(s.test, fns, cur_opt_rb_fn) | _loads_tainted(s.test, taint); [_assign_taint(taint, ne.target, ne.value) for ne in ast.walk(s.test) if isinstance(ne, ast.NamedExpr)]
                is_rt = not _const_val(s.test)[0] and not _bool_val(s.test, True) and not _bool_val(s.test, False); bt, et = set(taint), set(taint)
                if top_level and not cond_skip and not bad_cond and is_rt and len(s.body) == 1 and not s.orelse and isinstance(s.body[0], ast.Expr) and isinstance(sk_c := s.body[0].value, ast.Call):
                    cal_a = {**aliases, **{k: "" for k in fn_rebound}}; sch, sres = _resolve_or_self(sk_c.func, cal_a)
                    if (sres == "pytest.skip" or sch == "self.skipTest") and _has_reason_arg(sk_c) and (cs := _cond_canon(s.test, cal_a, mut_roots)): cond_sigs.append(cs)
                both_skip = (not cond_skip and is_rt and bool(s.orelse) and _must_skip(s.body, aliases, raised_skips) and _must_skip(s.orelse, aliases, raised_skips))
                body_cond = cond_skip or (is_rt and not both_skip)
                else_cond = cond_skip or (is_rt and bool(s.orelse) and not both_skip and _has_branch_work(s.body, aliases, raised_skips))
                used_taint |= walk(s.body, aliases, cur_env, dict(fns), scope_gn, False, body_cond, bt, cur_std_blk_fn, raised_skips, cur_opt_rb_fn, cond_exc_name) | walk(s.orelse, aliases, cur_env, dict(fns), scope_gn, False, else_cond, et, cur_std_blk_fn, raised_skips, cur_opt_rb_fn, cond_exc_name)
                taint.clear(); taint.update(bt | et); bb = _bb(s); [fns.pop(k, None) for k in bb]; (fn_rebound.update(bb) if top_level else None)
            elif isinstance(s, _COMPOUND):
                used_taint |= any(invoke(ex, fns, cur_opt_rb_fn) | _loads_tainted(ex, taint) for attr in ("test", "subject") if (ex := getattr(s, attr, None)) is not None); merged = set(taint)
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): st = set(taint); used_taint |= walk(sub, aliases, cur_env, dict(fns), scope_gn, False, False, st, cur_std_blk_fn, raised_skips, cur_opt_rb_fn); merged |= st
                is_plain_try = type(s) is ast.Try
                opt_a: dict[str, str] | None = None
                for h in getattr(s, "handlers", ()):
                    h_cond = False
                    h_exc_name: str | None = None
                    if is_plain_try and not opt_dep_rb[0] and h.type is not None:
                        if opt_a is None:
                            opt_a = {**aliases, **{k: "" for k in cur_opt_rb_fn()}}
                        h_cond = _is_opt_dep_handler(s.body, h.type, opt_a) or (os_cap_mut_fn is not None and _is_os_cap_handler(s.body, h.type, opt_a, os_cap_mut_fn()))
                        if not h_cond and os_cap_mut_fn is not None and _is_ni_cap_handler(s.body, h.type, opt_a, os_cap_mut_fn()):
                            h_cond = True
                            if h.name and not _rebinds_names(h.body, frozenset({h.name, "str", "builtins"})):
                                h_exc_name = h.name
                        if not h_cond and os_cap_mut_fn is not None and _is_mem_cap_handler(s.body, h.type, opt_a, os_cap_mut_fn()):
                            h_cond = True
                    ht = set(taint); (h.name and ht.discard(h.name)); used_taint |= walk(h.body, {**aliases, h.name: ""} if h.name else aliases, cur_env, {k: v for k, v in fns.items() if k != h.name}, scope_gn, False, h_cond, ht, cur_std_blk_fn, raised_skips, cur_opt_rb_fn, h_exc_name); (h.name and ht.discard(h.name)); merged |= ht
                subj_t = isinstance(s, ast.Match) and _loads_tainted(s.subject, taint)
                for mc in getattr(s, "cases", ()):
                    ca = _case_aliases({}, mc.pattern); mf = {k: v for k, v in fns.items() if k not in ca}; ct = set(taint); [(ct.add(nm) if subj_t else ct.discard(nm)) for nm in ca]
                    if mc.guard is not None: used_taint |= invoke(mc.guard, mf, cur_opt_rb_fn) | _loads_tainted(mc.guard, ct)
                    used_taint |= walk(mc.body, _case_aliases(aliases, mc.pattern), cur_env, mf, scope_gn, False, False, ct, cur_std_blk_fn, raised_skips, cur_opt_rb_fn); merged |= ct
                taint.clear(); taint.update(merged); bb = _bb(s); [fns.pop(k, None) for k in bb]; (fn_rebound.update(bb) if top_level else None)
            else:
                used_taint |= invoke(s, fns, cur_opt_rb_fn) | _loads_tainted(s, taint); [fns.pop(k, None) for k in _bb(s)]; _apply_alias(aliases, s)
                if top_level and not isinstance(s, (ast.Import, ast.ImportFrom)): _blank_local(_namedexpr_binds(s), aliases, fns)
        return used_taint
    walk(fn.body, fn_a, {}, {}, fn_globs | fn_nonlocs, True)
    if visited_out is not None: visited_out.update(visited_helpers)
    return asserts, raises, strong, strong_lines, weak, skips, taut, eq_pairs, full_eq, uncond_skips, (eff_checks, eff_raises, eff_strong), param_mult, tuple(sorted(cond_sigs))
def _expr_children(e: ast.AST):
    et = type(e)
    if et is ast.Call: return [e.func, *e.args, *(k.value for k in e.keywords)]
    if et is ast.Attribute: return (e.value,)
    if et is ast.Subscript: return (e.value, e.slice)
    if et is ast.UnaryOp: return (e.operand,)
    if et is ast.BinOp: return (e.left, e.right)
    if et is ast.Compare: return (e.left, *e.comparators)
    if et is ast.Expr: return (e.value,)
    if et is ast.Return: return () if e.value is None else (e.value,)
    if et in (ast.List, ast.Tuple, ast.Set): return e.elts
    if et is ast.JoinedStr: return e.values
    if et is ast.Starred: return (e.value,)
    if et is ast.Assign: return [e.value, *e.targets]
    if et is ast.AnnAssign: return [e.target] if e.value is None else [e.value, e.target]
    if et is ast.Dict: return [x for kv in zip(e.keys, e.values) for x in kv if x is not None]
    return list(ast.iter_child_nodes(e))
def _hit_stats(link) -> tuple[Counter[str], int, Counter[str]]:
    cnt: Counter[str] = Counter(); chk: Counter[str] = Counter(); tot = 0
    while link is not None:
        link, seq, lo, hi = link
        for n in seq[lo:hi]:
            if isinstance(n, (ast.stmt, ast.expr)) and not isinstance(getattr(n, "ctx", None), ast.Store) and not isinstance(n, ast.Pass) and not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)): d = ast.dump(n); cnt[d] += 1; tot += 1; chk.update(() if _const_val(n)[0] or (isinstance(n, ast.Assign) and all(isinstance(t, ast.Name) for t in n.targets) and _const_val(n.value)[0]) else (d,))
    return cnt, tot, chk
_moved = lambda o, n: bool(o[1] & (n[2] - o[2])) or (n[3] < o[3] and n[4] > o[4]) or (bool(o[5] - n[5]) and bool(n[2] - o[2]))
_FORK_BAD_ALIAS_LEAF = frozenset({"fork", "_exit", "patch", "setattr", "delattr", "setitem", "delitem", "getattr", "vars", "exec", "eval", "globals", "locals", "import_module", "__import__"})
_FORK_EXEC_LEAF = frozenset({"exec", "eval", "globals", "locals", "import_module", "__import__"})
_FORK_GUARD_NAMES = frozenset({"patch", "setattr", "delattr", "setitem", "delitem", "getattr", "vars"}) | _FORK_EXEC_LEAF
_FORK_GUARD_ATTRS = frozenset({"fork", "_exit", "patch", "setattr", "delattr", "setitem", "delitem"})
_FORK_QUAL_METHODS = frozenset({"object", "dict", "multiple", "setattr", "delattr", "setitem", "delitem"})
_FORK_BAD_ATTRS = frozenset({"fork", "_exit", "__dict__", "os", "modules"})
_FORK_DUNDER_MUTATORS = frozenset({"__setitem__", "__delitem__", "__setattr__", "__delattr__"})
_FORK_SAFE_MOD_READS = frozenset({"get", "keys", "values", "items"})
def _is_int_zero(nd: ast.AST) -> bool:
    return isinstance(nd, ast.Constant) and type(nd.value) is int and nd.value == 0
def _bad_fork_target(nd: ast.AST) -> bool:
    if not isinstance(nd, ast.Constant) or not isinstance(nd.value, str): return True
    parts = nd.value.split(".")
    return parts[-1] == "os" or any(p in ("fork", "_exit", "__dict__") or p in _FORK_BAD_ALIAS_LEAF for p in parts) or ("sys" in parts and "modules" in parts)
def _is_bad_dict_target(nd: ast.AST, os_names: set[str], sys_names: set[str]) -> bool:
    dch = _chain(nd) or ""; parts = dch.split(".") if dch else []
    return not dch or (parts[0] in (os_names | sys_names) and dch != f"{parts[0]}.environ") or "modules" in parts or "__dict__" in parts
def _os_fork_tampered(tree: ast.Module) -> bool:
    os_names = {"os"}; sys_names = {"sys"}; fork_direct: set[str] = set(); mod_direct: set[str] = set()
    direct_funcs: set[int] = set(); safe_sys_mods: set[int] = set()
    imps: list[ast.Import | ast.ImportFrom] = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            imps.append(n)
            for a in n.names:
                leaf = a.name.rsplit(".", 1)[-1]
                if a.asname and leaf in _FORK_BAD_ALIAS_LEAF: return True
                if isinstance(n, ast.Import):
                    if a.name == "os" and a.asname: os_names.add(a.asname)
                    elif a.name == "sys" and a.asname: sys_names.add(a.asname)
                elif n.level == 0:
                    if n.module == "os":
                        if a.name == "*": return True
                        if a.name in ("fork", "_exit"): fork_direct.add(a.asname or a.name)
                    elif n.module == "sys" and a.name == "modules": mod_direct.add(a.asname or a.name)
    for imp in imps:
        for a in imp.names:
            bound = a.asname or (a.name.split(".", 1)[0] if isinstance(imp, ast.Import) else a.name)
            if isinstance(imp, ast.Import):
                if (bound in os_names and a.name != "os") or (bound in sys_names and a.name != "sys") or bound in (fork_direct | mod_direct): return True
            elif bound in (os_names | sys_names) or (bound in fork_direct and not (imp.module == "os" and imp.level == 0 and a.name == bound)) or (bound in mod_direct and not (imp.module == "sys" and imp.level == 0 and a.name == bound)): return True
    for n in ast.walk(tree):
        if isinstance(n, ast.Compare):
            for op, comp in zip(n.ops, n.comparators):
                if isinstance(op, (ast.In, ast.NotIn)): safe_sys_mods.add(id(comp))
        elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load):
            if not (isinstance(n.slice, ast.Constant) and n.slice.value == "os"): safe_sys_mods.add(id(n.value))
        elif isinstance(n, ast.Call):
            direct_funcs.add(id(n.func))
            if isinstance(n.func, ast.Attribute):
                if n.func.attr in _FORK_QUAL_METHODS: direct_funcs.add(id(n.func.value))
                if n.func.attr in _FORK_SAFE_MOD_READS and not (n.func.attr == "get" and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == "os"): safe_sys_mods.add(id(n.func.value))
            ch = _chain(n.func) or ""; leaf = ch.rsplit(".", 1)[-1]
            if leaf in _FORK_EXEC_LEAF: return True
            is_star = any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords)
            if leaf == "vars":
                if len(n.args) != 1 or n.keywords: return True
                if any((isinstance(s, ast.Name) and s.id in (os_names | sys_names | mod_direct)) or (isinstance(s, ast.Attribute) and s.attr in ("modules", "__dict__")) for s in ast.walk(n.args[0])): return True
            elif leaf == "getattr":
                if is_star or any(k.arg in ("object", "name") for k in n.keywords): return True
                ach = _chain(n.args[0]) if n.args else None
                a1_str = len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str)
                if a1_str and n.args[1].value in _FORK_BAD_ATTRS: return True
                if (not ach or ach.split(".", 1)[0] in (os_names | sys_names) or "modules" in ach.split(".")) and not a1_str: return True
            elif leaf in ("update", "pop", "setdefault", "popitem", "clear") and ("modules" in ch or "__dict__" in ch): return True
            is_builtin_attr = ch in ("setattr", "builtins.setattr", "delattr", "builtins.delattr")
            is_patch_obj = ch == "patch.object" or ch.endswith(".patch.object")
            is_mp_set = ch == "monkeypatch.setattr" or ch.endswith(".monkeypatch.setattr")
            is_mp_del = ch == "monkeypatch.delattr" or ch.endswith(".monkeypatch.delattr")
            if is_builtin_attr or is_patch_obj or is_mp_set or is_mp_del:
                if is_star or any(k.arg in ("name", "attribute", "target") for k in n.keywords): return True
                is_attr = is_builtin_attr or is_patch_obj or (is_mp_set and (len(n.args) >= 3 or (len(n.args) == 2 and any(k.arg == "value" for k in n.keywords)))) or (is_mp_del and len(n.args) >= 2)
                if is_attr:
                    if len(n.args) < 2 or not isinstance(n.args[1], ast.Constant) or not isinstance(n.args[1].value, str) or n.args[1].value in _FORK_BAD_ATTRS: return True
                elif not n.args or _bad_fork_target(n.args[0]): return True
            elif leaf in ("setattr", "delattr"): return True
            elif ch == "monkeypatch.setitem" or ch.endswith(".monkeypatch.setitem") or ch == "monkeypatch.delitem" or ch.endswith(".monkeypatch.delitem"):
                if is_star or any(k.arg in ("dic", "name", "target", "attribute") for k in n.keywords) or len(n.args) < 2: return True
                if _is_bad_dict_target(n.args[0], os_names, sys_names): return True
                if not isinstance(n.args[1], ast.Constant) or not isinstance(n.args[1].value, str) or n.args[1].value in _FORK_BAD_ATTRS: return True
            elif leaf in ("setitem", "delitem"): return True
            elif leaf in _FORK_DUNDER_MUTATORS:
                if is_star or n.keywords or not n.args: return True
                recv = _chain(n.func.value) if isinstance(n.func, ast.Attribute) else ""
                rparts = recv.split(".") if recv else []
                is_attr_d = leaf in ("__setattr__", "__delattr__")
                unbound_types = ("object", "type", "builtins.object", "builtins.type", "super") if is_attr_d else ("dict", "builtins.dict")
                need_args = 3 if leaf in ("__setattr__", "__setitem__") else 2
                is_unbound = recv in unbound_types or len(n.args) >= need_args
                if is_attr_d:
                    if not recv or rparts[0] in (os_names | sys_names) or "modules" in rparts or "__dict__" in rparts: return True
                elif _is_bad_dict_target(n.func.value, os_names, sys_names) if isinstance(n.func, ast.Attribute) else True:
                    if not is_unbound: return True
                if is_unbound:
                    if len(n.args) < 2: return True
                    if is_attr_d:
                        ach = _chain(n.args[0]) or ""; ap = ach.split(".") if ach else []
                        if not ach or ap[0] in (os_names | sys_names) or "modules" in ap or "__dict__" in ap: return True
                    elif _is_bad_dict_target(n.args[0], os_names, sys_names): return True
                    key_arg = n.args[1]
                else:
                    key_arg = n.args[0]
                if not isinstance(key_arg, ast.Constant) or not isinstance(key_arg.value, str) or key_arg.value in _FORK_BAD_ATTRS: return True
            elif ch == "patch.multiple" or ch.endswith(".patch.multiple"):
                if is_star or not n.args or _bad_fork_target(n.args[0]) or any(k.arg in ("fork", "_exit") for k in n.keywords): return True
            elif ch == "patch.dict" or ch.endswith(".patch.dict") or leaf == "patch":
                if is_star or not n.args or any(k.arg in ("target", "in_dict", "attribute") for k in n.keywords) or _bad_fork_target(n.args[0]): return True
    tracked = os_names | sys_names | fork_direct | mod_direct
    guard_names = _FORK_GUARD_NAMES | fork_direct
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, (ast.Store, ast.Del)) and n.id in tracked: return True
            if n.id in guard_names and id(n) not in direct_funcs: return True
            if n.id in mod_direct and id(n) not in safe_sys_mods: return True
        elif isinstance(n, ast.Attribute):
            if isinstance(n.ctx, (ast.Store, ast.Del)) and n.attr in ("fork", "_exit", "__dict__", "modules"): return True
            if n.attr in _FORK_GUARD_ATTRS and id(n) not in direct_funcs: return True
            if n.attr == "modules" and isinstance(n.value, ast.Name) and n.value.id in sys_names and id(n) not in safe_sys_mods: return True
            if n.attr == "__dict__" and any((isinstance(s, ast.Name) and s.id in (os_names | sys_names | mod_direct)) or (isinstance(s, ast.Attribute) and s.attr == "modules") for s in ast.walk(n.value)): return True
        elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)) and isinstance(n.slice, ast.Constant) and n.slice.value in _FORK_BAD_ATTRS: return True
        elif isinstance(n, ast.arg) and n.arg in tracked: return True
        elif isinstance(n, _FN_CLS) and n.name in tracked: return True
        elif isinstance(n, ast.ExceptHandler) and n.name in tracked: return True
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name in tracked: return True
        elif isinstance(n, ast.MatchMapping) and n.rest in tracked: return True
    return False
def _has_fork_call(fn: ast.AST) -> bool:
    return any(isinstance(n, ast.Call) and ((isinstance(n.func, ast.Attribute) and n.func.attr == "fork") or (isinstance(n.func, ast.Name) and n.func.id == "fork")) for n in ast.walk(fn))
def _single_fork_pids(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    binds: Counter[str] = Counter(); bad: set[str] = set(); cands: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Call): cands.add(n.targets[0].id)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and isinstance(n.value, ast.Call): cands.add(n.target.id)
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            binds[n.id] += 1
            if isinstance(n.ctx, ast.Del): bad.add(n.id)
        elif isinstance(n, ast.arg): bad.add(n.arg)
        elif isinstance(n, (ast.Global, ast.Nonlocal)): bad.update(n.names)
        elif isinstance(n, _FN_CLS) and n is not fn: bad.add(n.name)
        elif isinstance(n, ast.ExceptHandler) and n.name: bad.add(n.name)
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name: bad.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest: bad.add(n.rest)
        elif isinstance(n, ast.alias): bad.add(n.asname or n.name.split(".", 1)[0])
    return frozenset(nm for nm in cands if binds[nm] == 1 and nm not in bad)
def _is_zero_arg_os_fork(nd: ast.AST | None, aliases: dict[str, str]) -> bool:
    return isinstance(nd, ast.Call) and not nd.args and not nd.keywords and _resolve(nd.func, aliases) == "os.fork"
def _is_os_exit_zero(call: ast.Call, aliases: dict[str, str]) -> bool:
    return not call.keywords and len(call.args) == 1 and _is_int_zero(call.args[0]) and _resolve(call.func, aliases) == "os._exit"
def _fork_branch_flags(test: ast.AST, fork_pids: frozenset[str]) -> tuple[bool, bool]:
    if not fork_pids: return False, False
    if isinstance(test, ast.Name) and test.id in fork_pids: return False, True
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id in fork_pids: return True, False
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op, l, r = test.ops[0], test.left, test.comparators[0]
        is_pair = (isinstance(l, ast.Name) and l.id in fork_pids and _is_int_zero(r)) or (isinstance(r, ast.Name) and r.id in fork_pids and _is_int_zero(l))
        if is_pair and isinstance(op, ast.Eq): return True, False
        if is_pair and isinstance(op, ast.NotEq): return False, True
    return False, False
def _exit_zero_hits(tree: ast.Module, *, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> dict[_ExitKey, list[_ExitHit]]:
    hits: dict[_ExitKey, list[_ExitHit]] = {}; mod_a: dict[str, str] = {}; fork_tampered: bool | None = None
    def _is_fork_safe() -> bool:
        nonlocal fork_tampered
        if fork_tampered is None: fork_tampered = _os_fork_tampered(tree)
        return not fork_tampered
    def w_ex(sc: str, expr: ast.AST, cond: tuple[str, ...], aliases: dict[str, str], pre=None, post=None, in_fork_child: bool = False) -> None:
        et = type(expr)
        if et is ast.Name or isinstance(expr, _SCOPE_LEAVES): return
        if et is ast.IfExp: t = ast.dump(expr.test); w_ex(sc, expr.test, cond, aliases, pre, post, in_fork_child); w_ex(sc, expr.body, (*cond, f"ifexp:{t}"), aliases, pre, post, in_fork_child); w_ex(sc, expr.orelse, (*cond, f"ifexp_else:{t}"), aliases, pre, post, in_fork_child); return
        if et is ast.BoolOp:
            bc, op = cond, type(expr.op).__name__
            for v in expr.values: w_ex(sc, v, bc, aliases, pre, post, in_fork_child); bc = (*bc, f"{op}:{ast.dump(v)}")
            return
        if et is ast.Lambda: [w_ex(sc, d, cond, aliases, pre, post, in_fork_child) for d in (*expr.args.defaults, *(x for x in expr.args.kw_defaults if x))]; la = dict(aliases); _pop_fn_args(la, expr); w_ex(sc, expr.body, (*cond, "lambda"), la); return
        if isinstance(expr, _COMPS):
            ca, cc, cp, elts = dict(aliases), (*cond, "comp"), pre, ((expr.key, expr.value) if et is ast.DictComp else (expr.elt,))
            comp_child = False if et is ast.GeneratorExp else in_fork_child
            for g in expr.generators:
                w_ex(sc, g.iter, cc, ca, cp, (post, elts, 0, len(elts)), comp_child); cp = (cp, (g.iter,), 0, 1); ca = _bind(ca, g.target)
                for fl in g.ifs: w_ex(sc, fl, cc, ca, cp, post, comp_child); cc = (*cc, f"if:{ast.dump(fl)}")
            for ch in elts: w_ex(sc, ch, cc, ca, cp, post, comp_child)
            return
        if et is ast.Call and _is_zero_exit(expr, aliases) and not (in_fork_child and _is_os_exit_zero(expr, aliases)): pc, pt, pk = _hit_stats(pre); qc, qt, _ = _hit_stats(post); hits.setdefault((sc, cond, _resolve(expr.func, aliases) == "os._exit"), []).append((expr.lineno, pc, qc, pt, qt, pk))
        kids = _expr_children(expr)
        if not kids: return
        if len(kids) == 1: w_ex(sc, kids[0], cond, aliases, pre, post, in_fork_child); return
        for i, ch in enumerate(kids): w_ex(sc, ch, cond, aliases, (pre, kids, 0, i), (post, kids, i + 1, len(kids)), in_fork_child)
    def scan(sc: str, stmts: list[ast.stmt], cond: tuple[str, ...], base: dict[str, str], encl_a: dict[str, str] | None, in_cls: bool, pre=None, post=None, fork_single: frozenset[str] = frozenset(), fork_assigned: frozenset[str] = frozenset(), in_fork_child: bool = False) -> dict[str, str]:
        aliases, st_t = dict(base), tuple(stmts)
        for i, s in enumerate(stmts):
            pp, pq = (pre, st_t, 0, i), (post, st_t, i + 1, len(st_t)); go = lambda b, c, a, fa=fork_assigned, ic=in_fork_child: scan(sc, b, c, a, encl_a, in_cls, pp, pq, fork_single, fa, ic)
            if isinstance(s, _FN_CLS):
                _apply_alias(aliases, s); [w_ex(sc, d, cond, aliases, pp, pq, in_fork_child) for d in s.decorator_list]
                if isinstance(s, ast.ClassDef): [w_ex(sc, b, cond, aliases, pp, pq, in_fork_child) for b in s.bases]; scan(f"{sc}.{s.name}", s.body, cond, dict(aliases), encl_a if in_cls else aliases, True)
                else:
                    [w_ex(sc, d, cond, aliases, pp, pq, in_fork_child) for d in (*s.args.defaults, *(x for x in s.args.kw_defaults if x))]; outer = encl_a if (in_cls and encl_a is not None) else aliases; globs, nonlocs, locs = _cached_scope(s, sc_cache); sub_a = dict(outer)
                    sub_a.update({nm: mod_a.get(nm, nm) for nm in globs}); sub_a.update({nm: encl_a[nm] for nm in nonlocs if encl_a is not None and nm in encl_a}); sub_a.update({nm: "" for nm in locs}); _pop_fn_args(sub_a, s); sub_fs = _single_fork_pids(s) if _has_fork_call(s) and _is_fork_safe() else frozenset(); scan(f"{sc}.{s.name}", s.body, (), sub_a, outer if in_cls else aliases, False, fork_single=sub_fs)
            elif isinstance(s, (ast.If, ast.While)):
                t, pfx = ast.dump(s.test), "if" if isinstance(s, ast.If) else "while"; w_ex(sc, s.test, cond, aliases, pp, pq, in_fork_child)
                b_child, e_child = _fork_branch_flags(s.test, fork_assigned) if isinstance(s, ast.If) else (False, False)
                _merge_ex(aliases, go(s.body, (*cond, f"{pfx}:{t}"), aliases, fork_assigned, in_fork_child or b_child), go(s.orelse, (*cond, f"{pfx}else:{t}"), aliases, fork_assigned, in_fork_child or e_child))
            elif isinstance(s, (ast.For, ast.AsyncFor)): it_d = ast.dump(s.iter); w_ex(sc, s.iter, cond, aliases, pp, pq, in_fork_child); _merge_ex(aliases, go(s.body, (*cond, f"for:{ast.dump(s.target)}:{it_d}"), _bind(aliases, s.target)), go(s.orelse, (*cond, f"forelse:{it_d}"), aliases))
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                wa, wc = aliases, cond
                for it in s.items: w_ex(sc, it.context_expr, wc, wa, pp, pq, in_fork_child); wc = (*wc, f"with:{ast.dump(it.context_expr)}"); wa = _bind(wa, it.optional_vars)
                _merge_ex(aliases, go(s.body, wc, wa))
            elif isinstance(s, (ast.Try, ast.TryStar)): _merge_ex(aliases, go(s.body, (*cond, "try"), aliases), go(s.orelse, (*cond, "tryelse"), aliases), go(s.finalbody, (*cond, "finally"), aliases), *(go(h.body, (*cond, f"except:{ast.dump(h.type) if h.type else '*'}"), {**aliases, h.name: ""} if h.name else aliases) for h in s.handlers))
            elif isinstance(s, ast.Match):
                sd, outs = ast.dump(s.subject), []; w_ex(sc, s.subject, cond, aliases, pp, pq, in_fork_child)
                for mc in s.cases: ca, cc = _case_aliases(aliases, mc.pattern), (*cond, f"case:{sd}:{ast.dump(mc.pattern)}:{ast.dump(mc.guard) if mc.guard else ''}"); (w_ex(sc, mc.guard, cc, ca, pp, pq, in_fork_child) if mc.guard is not None else None); outs.append(go(mc.body, cc, ca))
                _merge_ex(aliases, *outs)
            else:
                w_ex(sc, s, cond, aliases, pp, pq, in_fork_child)
                if fork_single and isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name) and s.targets[0].id in fork_single and _is_zero_arg_os_fork(s.value, aliases): fork_assigned = fork_assigned | {s.targets[0].id}
                elif fork_single and isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id in fork_single and _is_zero_arg_os_fork(s.value, aliases): fork_assigned = fork_assigned | {s.target.id}
                _apply_alias(aliases, s)
            if sc == "<module>": _apply_alias(mod_a, s) if isinstance(s, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)) else _merge_ex(mod_a, aliases)
        return aliases
    scan("<module>", tree.body, (), {}, None, False); return hits
def _remap_scope(scope: str, renames: dict[str, str]) -> str:
    cur = scope
    while cur not in renames and "." in cur: cur = cur.rsplit(".", 1)[0]
    return renames[cur] + scope[len(cur):] if cur in renames else scope
_SAFE_COND_BUILTINS = frozenset({"bool", "int", "float", "str", "bytes", "len", "isinstance", "issubclass", "hasattr", "getattr", "tuple", "list", "set", "frozenset", "dict", "any", "all", "min", "max"})
_SAFE_HELP_BUILTINS = _SAFE_COND_BUILTINS | frozenset({"Exception", "BaseException", "OSError", "ImportError", "ModuleNotFoundError", "RuntimeError", "ValueError", "TypeError", "ConnectionError", "TimeoutError"})
_HELP_BAD_NODES = (*_IMP_PAIR, *_GLOB_NONLOC, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef, ast.Delete, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda, *_COMPS)
def _top_fn_binds(tree: ast.Module) -> tuple[dict[str, ast.FunctionDef], Counter[str]]:
    defs: dict[str, ast.FunctionDef] = {}; cnt: Counter[str] = Counter()
    for s in tree.body:
        if isinstance(s, ast.FunctionDef):
            cnt[s.name] += 1
            if not s.decorator_list and s.name not in defs: defs[s.name] = s
        elif isinstance(s, _IMP_PAIR):
            for a in s.names: cnt[a.asname or a.name.split(".", 1)[0]] += 1
        else:
            for nm in _block_binds(s): cnt[nm] += 1
    return defs, cnt
def _hlp_refs_ok(fn: ast.FunctionDef, cands: set[str], old_a: dict[str, str], new_a: dict[str, str], mut_u: frozenset[str]) -> bool:
    bound = _fn_args(fn)
    for st in fn.body:
        for n in ast.walk(st):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): bound.add(n.id)
            elif isinstance(n, ast.ExceptHandler) and n.name: bound.add(n.name)
    def _ok_nodes(nodes, bnd: set[str] | frozenset[str]) -> bool:
        for root in nodes:
            for n in ast.walk(root):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in bnd:
                    if n.id in cands: continue
                    if n.id in old_a and n.id in new_a and old_a[n.id] and old_a[n.id] == new_a[n.id] and not _hit_mut_root(n.id, mut_u) and not _hit_mut_root(old_a[n.id], mut_u): continue
                    if n.id in _SAFE_HELP_BUILTINS and n.id not in old_a and n.id not in new_a and not _hit_mut_root(n.id, mut_u): continue
                    return False
                if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and (ch := _chain(n)) is not None:
                    rt = ch.split(".", 1)[0]
                    if rt not in bnd and (_hit_mut_root(ch, mut_u) or ((res := _resolve(n, old_a)) is not None and _hit_mut_root(res, mut_u))): return False
        return True
    sig_exprs = [
        *fn.args.defaults,
        *(d for d in fn.args.kw_defaults if d is not None),
        *(a.annotation for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg) if a is not None and a.annotation is not None),
        *([fn.returns] if fn.returns is not None else ()),
    ]
    return _ok_nodes(sig_exprs, ()) and _ok_nodes(fn.body, bound)
def _unchanged_cond_helpers(old_tree: ast.Module, new_tree: ast.Module, old_a: dict[str, str], new_a: dict[str, str], old_cmut: tuple[bool, frozenset[str]], new_cmut: tuple[bool, frozenset[str]], old_mal: dict[str, set[str]], new_mal: dict[str, set[str]]) -> tuple[frozenset[str], frozenset[str]]:
    u_mut = old_cmut[1] | new_cmut[1]
    if old_cmut[0] or new_cmut[0]: return frozenset(), u_mut
    od, oc = _top_fn_binds(old_tree); nd, nc = _top_fn_binds(new_tree)
    cands = {nm for nm, odf in od.items() if nm in nd and oc[nm] == 1 and nc[nm] == 1 and ast.dump(odf) == ast.dump(nd[nm]) and not any(x is not odf and isinstance(x, _HELP_BAD_NODES) for x in ast.walk(odf))}
    if not cands: return frozenset(), u_mut
    o_eff = _cond_mut_roots(old_tree, old_mal, frozenset(cands)); n_eff = _cond_mut_roots(new_tree, new_mal, frozenset(cands))
    if o_eff[0] or n_eff[0]: return frozenset(), u_mut
    mut_u = o_eff[1] | n_eff[1]; cands -= mut_u; changed = True
    while changed and cands:
        changed = False
        for nm in list(cands):
            if not _hlp_refs_ok(od[nm], cands, old_a, new_a, mut_u): cands.remove(nm); changed = True
    return frozenset(cands), mut_u
def _same_file_cond_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int], bad_cond: bool, mut_roots: frozenset[str], hlp_names: frozenset[str]) -> tuple[str, ...] | None:
    if bad_cond: return None
    if cls_node is not None and (cls_node.bases or cls_node.keywords): return None
    cls_binds = set().union(*(_block_binds(st) for st in cls_node.body)) if cls_node is not None else set()
    hlp_a = {**mod_a, **{h: f"<local_fn>.{h}" for h in hlp_names}} if hlp_names else mod_a
    dec_hlp_a = {**hlp_a, **{k: "" for k in cls_binds}} if cls_binds else hlp_a
    cls_skip_r = bool(cls_node and cls_node.decorator_list and any((cls_node.decorator_list[-1].end_lineno or cls_node.decorator_list[-1].lineno) < ln <= cls_node.lineno for ln in reasoned))
    cls_decs = () if (cls_node is None or cls_skip_r) else cls_node.decorator_list
    csigs: list[str] = []
    for d, d_hlp_a in (*((d, hlp_a) for d in cls_decs), *((d, dec_hlp_a) for d in fn.decorator_list)):
        if _skip_hits(d, mod_a) == 0 or any(d.lineno <= ln <= (d.end_lineno or d.lineno) for ln in reasoned): continue
        h, u = _dec_skip_counts(d, mod_a)
        if h != 1 or u != 0 or _dec_cond_expr(d, mod_a) is None or (cs := _dec_cond_sig(d, d_hlp_a, mut_roots, False)) is None: return None
        csigs.append(cs)
    return tuple(sorted(csigs)) if csigs else None
def _has_module_skip(tree: ast.Module, aliases: dict[str, str]) -> bool:
    return any(isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in (s.targets if isinstance(s, ast.Assign) else (s.target,))) and _skip_hits(s.value, aliases) > 0 for s in tree.body)
def _module_cond_skip_sig(tree: ast.Module, aliases: dict[str, str], cond_mut: tuple[bool, frozenset[str]]) -> tuple[str, ...] | None:
    if cond_mut[0] or "pytest" in cond_mut[1] or "unittest" in cond_mut[1]: return None
    pm_vals: list[ast.expr] = []; pm_tgts: set[int] = set(); local_defs: set[str] = set()
    for s in tree.body:
        if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name) and s.targets[0].id == "pytestmark":
            pm_vals.append(s.value); pm_tgts.add(id(s.targets[0]))
        elif isinstance(s, ast.AnnAssign) and s.simple and s.value is not None and isinstance(s.target, ast.Name) and s.target.id == "pytestmark":
            pm_vals.append(s.value); pm_tgts.add(id(s.target))
        elif not isinstance(s, (ast.Import, ast.ImportFrom)): local_defs.update(_block_binds(s))
    if len(pm_vals) != 1 or any(isinstance(n, ast.Name) and n.id == "pytestmark" and id(n) not in pm_tgts for n in ast.walk(tree)): return None
    val = pm_vals[0]; els = val.elts if isinstance(val, (ast.List, ast.Tuple)) else [val]; csigs: list[str] = []
    for el in els:
        if isinstance(el, ast.Starred): return None
        if _skip_hits(el, aliases) == 0:
            if not isinstance(el, (ast.List, ast.Tuple)) and _safe_pytestmark_expr(el, aliases): continue
            return None
        h, u = _dec_skip_counts(el, aliases); cs = _dec_cond_sig(el, aliases, cond_mut[1], cond_mut[0]); cond = _dec_cond_expr(el, aliases)
        if h != 1 or u != 0 or cs is None or cond is None: return None
        if any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and (n.id in local_defs or (n.id not in aliases and n.id not in _SAFE_COND_BUILTINS)) for n in ast.walk(cond)): return None
        csigs.append(cs)
    return tuple(sorted(csigs)) if csigs else None
def _skip_dec_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str]) -> tuple[str, ...]:
    return tuple(sorted(ast.dump(d) for d in (*(cls_node.decorator_list if cls_node else ()), *fn.decorator_list) if _skip_hits(d, mod_a) > 0))
_SPLIT_FORBIDDEN_NODES = (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom, ast.Return)
_PURE_TAIL_BUILTINS, _FN_DUNDERS = frozenset({"len", "bool", "hash", "abs"}), frozenset({"__defaults__", "__kwdefaults__", "__code__", "__globals__", "__closure__"})
_PURE_SKIP = (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
_READ_TAIL_METHODS = frozenset({"get", "keys", "values", "items", "copy", "index", "count", "startswith", "endswith", "lower", "upper", "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "join", "replace", "find", "rfind", "isdigit", "isalpha", "isalnum", "isspace"})
def _is_pure_lit(nd: ast.AST) -> bool:
    if isinstance(nd, ast.Constant): return isinstance(nd.value, (str, bytes, int, float, complex, bool, type(None)))
    if isinstance(nd, (ast.List, ast.Tuple, ast.Set)): return all(_is_pure_lit(e) for e in nd.elts)
    return isinstance(nd, ast.Dict) and all(k is not None and _is_pure_lit(k) and _is_pure_lit(v) for k, v in zip(nd.keys, nd.values))
_lit_has_mut_c = lambda nd: any(isinstance(x, (ast.List, ast.Dict, ast.Set)) for x in ast.walk(nd))
def _prefix_impure(new_tree: ast.Module, nfn: ast.FunctionDef | ast.AsyncFunctionDef, n_imps: list[ast.stmt], n_rest: list[ast.stmt], n_map: dict[str, tuple], new_a: dict[str, str], mod_bad: set[str], mut_roots: set[str]) -> bool:
    if any(ast.dump(s) not in {ast.dump(m) for m in new_tree.body if isinstance(m, (ast.Import, ast.ImportFrom))} for s in n_imps): return True
    if any((isinstance(n, ast.Name) and n.id == "builtins") or (isinstance(n, ast.Constant) and n.value == "builtins") or (isinstance(n, ast.alias) and "builtins" in (n.name, n.asname)) for n in ast.walk(new_tree)): return True
    mod_fns: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}; mod_binds: Counter[str] = Counter(); mod_lit_cands: dict[str, ast.expr] = {}
    for st in new_tree.body:
        if isinstance(st, _FN) and st is not nfn: mod_fns.setdefault(st.name, []).append(st)
        mod_binds.update(_block_binds(st))
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and (tgt := _single_target_name(st)) is not None and st.value is not None and (not isinstance(st, ast.AnnAssign) or st.simple) and _is_pure_lit(st.value): mod_lit_cands[tgt.id] = st.value
    gn_names = {nm for n in ast.walk(new_tree) if isinstance(n, (ast.Global, ast.Nonlocal)) for nm in n.names}
    all_del_aug = {n.id for n in ast.walk(new_tree) if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)} | {t.id for n in ast.walk(new_tree) if isinstance(n, ast.Delete) for t in n.targets if isinstance(t, ast.Name)}
    attr_stores = {n.attr for n in ast.walk(new_tree) if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))}
    sh_any = set(new_a) | set(mod_binds) | {n.id for n in ast.walk(new_tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)} | {n.name for n in ast.walk(new_tree) if isinstance(n, (*_FN, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name} | {a.arg for fn in ast.walk(new_tree) if isinstance(fn, (*_FN, ast.Lambda)) for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg) if a} | {a.asname or a.name.split(".", 1)[0] for n in ast.walk(new_tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names} | {n.rest for n in ast.walk(new_tree) if isinstance(n, ast.MatchMapping) and n.rest}
    safe_mut_refs: set[int] = set(); mod_loads: dict[str, list[int]] = {}
    for nd in ast.walk(new_tree):
        if isinstance(nd, ast.Name) and isinstance(nd.ctx, ast.Load) and nd.id in mod_lit_cands: mod_loads.setdefault(nd.id, []).append(id(nd))
        if isinstance(nd, ast.Subscript) and isinstance(nd.ctx, ast.Load) and isinstance(nd.value, ast.Name): safe_mut_refs.add(id(nd.value))
        elif isinstance(nd, ast.Call) and not nd.keywords and not any(isinstance(a, ast.Starred) for a in nd.args):
            if isinstance(nd.func, ast.Attribute) and nd.func.attr in _READ_TAIL_METHODS and isinstance(nd.func.value, ast.Name): safe_mut_refs.add(id(nd.func.value))
            elif isinstance(nd.func, ast.Name) and nd.func.id in _PURE_TAIL_BUILTINS and nd.func.id not in sh_any: safe_mut_refs.update(id(a) for a in nd.args if isinstance(a, ast.Name))
    mod_lit = {nm for nm, val in mod_lit_cands.items() if mod_binds[nm] == 1 and nm not in (mod_bad | mut_roots | gn_names | all_del_aug | attr_stores) and not _has_mut(new_tree.body, *_alias_closure({nm}, tuple(new_tree.body))) and (not _lit_has_mut_c(val) or (all(not _lit_has_mut_c(ch) for ch in ast.iter_child_nodes(val)) and all(i in safe_mut_refs for i in mod_loads.get(nm, ()))))}
    param_lit: set[str] = set()
    if "parametrize" not in attr_stores and "pytest" not in mut_roots:
        for d in nfn.decorator_list:
            if isinstance(d, ast.Call) and _resolve(d.func, new_a) == "pytest.mark.parametrize" and len(d.args) == 2 and all(k.arg in ("ids", "scope") for k in d.keywords) and isinstance(d.args[1], (ast.List, ast.Tuple)):
                an = d.args[0]; nms = [p.strip() for p in an.value.split(",") if p.strip()] if isinstance(an, ast.Constant) and isinstance(an.value, str) else ([e.value for e in an.elts] if isinstance(an, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in an.elts) else [])
                if nms and ((len(nms) == 1 and all(_is_pure_lit(e) for e in d.args[1].elts)) or (len(nms) > 1 and all(isinstance(e, (ast.List, ast.Tuple)) and len(e.elts) == len(nms) and all(_is_pure_lit(x) for x in e.elts) for e in d.args[1].elts))): param_lit.update(nms)
    param_lit -= gn_names | all_del_aug; fn_blocked = _fn_args(nfn) | set(n_map); seen: set[int] = set()
    safe_fns = {nm: fds[0] for nm, fds in mod_fns.items() if len(fds) == 1 and isinstance(fds[0], ast.FunctionDef) and mod_binds[nm] == 1 and nm not in (mod_bad | mut_roots | gn_names | fn_blocked | attr_stores) and not fds[0].decorator_list and all(_is_pure_lit(d) for d in (*fds[0].args.defaults, *(x for x in fds[0].args.kw_defaults if x)))}
    def _pure_expr(nd: ast.AST, lv: set[str], sh: set[str]) -> bool:
        if isinstance(nd, ast.Constant): return isinstance(nd.value, (str, bytes, int, float, complex, bool, type(None)))
        if isinstance(nd, ast.Name): return isinstance(nd.ctx, ast.Load) and nd.id in lv
        if isinstance(nd, (ast.List, ast.Tuple, ast.Set, ast.UnaryOp, ast.BinOp, ast.BoolOp, ast.Compare, ast.IfExp)): return not isinstance(getattr(nd, "ctx", None), (ast.Store, ast.Del)) and all(_pure_expr(c, lv, sh) for c in ast.iter_child_nodes(nd) if not isinstance(c, _PURE_SKIP))
        if isinstance(nd, ast.Dict): return all(k is not None and _pure_expr(k, lv, sh) and _pure_expr(v, lv, sh) for k, v in zip(nd.keys, nd.values))
        if isinstance(nd, ast.Subscript): return isinstance(nd.ctx, ast.Load) and _pure_expr(nd.value, lv, sh) and (all(x is None or _pure_expr(x, lv, sh) for x in (nd.slice.lower, nd.slice.upper, nd.slice.step)) if isinstance(nd.slice, ast.Slice) else _pure_expr(nd.slice, lv, sh))
        if isinstance(nd, ast.JoinedStr): return all((isinstance(v, ast.Constant) and isinstance(v.value, str)) or (isinstance(v, ast.FormattedValue) and _pure_expr(v.value, lv, sh) and (v.format_spec is None or _pure_expr(v.format_spec, lv, sh))) for v in nd.values)
        if not isinstance(nd, ast.Call) or nd.keywords or any(isinstance(a, ast.Starred) for a in nd.args) or not all(_pure_expr(a, lv, sh) for a in nd.args): return False
        if isinstance(nd.func, ast.Name) and nd.func.id in _PURE_TAIL_BUILTINS and nd.func.id not in (sh | set(new_a) | set(mod_binds)): return True
        if isinstance(nd.func, ast.Attribute) and nd.func.attr in _READ_TAIL_METHODS and _pure_expr(nd.func.value, lv, sh): return True
        if isinstance(nd.func, ast.Name) and nd.func.id not in sh and (fd := safe_fns.get(nd.func.id)) is not None: return id(fd) in seen or (seen.add(id(fd)) is None and not _check(fd.body, _fn_args(fd), True, frozenset(a.arg for a in (*fd.args.posonlyargs, *fd.args.args, *fd.args.kwonlyargs))))
        return False
    def _check(stmts: list[ast.stmt], blocked: set[str], in_helper: bool, pure_params: frozenset[str] = frozenset()) -> bool:
        loc_cnt: Counter[str] = Counter(nm for st in stmts for nm in _block_binds(st))
        all_sh = blocked | set(loc_cnt); lit_vars = (mod_lit - all_sh) | ((pure_params if in_helper else param_lit) - set(loc_cnt))
        def _stmts_bad(body: list[ast.stmt], lv: set[str], top: bool) -> bool:
            cur = set(lv)
            for st in body:
                if isinstance(st, ast.Pass): continue
                if isinstance(st, ast.Expr) and _pure_expr(st.value, cur, all_sh): continue
                if isinstance(st, ast.Assert) and _pure_expr(st.test, cur, all_sh) and (st.msg is None or _pure_expr(st.msg, cur, all_sh)): continue
                if isinstance(st, ast.If) and _pure_expr(st.test, cur, all_sh) and not _stmts_bad(st.body, cur, False) and not _stmts_bad(st.orelse, cur, False): continue
                if in_helper and isinstance(st, ast.Return) and (st.value is None or _pure_expr(st.value, cur, all_sh)): continue
                if isinstance(st, (ast.Assign, ast.AnnAssign)) and (tgt := _single_target_name(st)) is not None and (not isinstance(st, ast.AnnAssign) or st.simple) and st.value is not None and _pure_expr(st.value, cur, all_sh):
                    if top and loc_cnt[tgt.id] == 1 and tgt.id not in (blocked | mod_bad | set(new_a) | gn_names | all_del_aug): cur.add(tgt.id)
                    continue
                return True
            return False
        return _stmts_bad(stmts, lit_vars, True)
    return _check(n_rest, fn_blocked, False)
def _split_doc_imports(stmts: list[ast.stmt]) -> tuple[list[ast.stmt], list[ast.stmt]] | None:
    i = 1 if (stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str)) else 0
    imps: list[ast.stmt] = []
    while i < len(stmts) and isinstance(stmts[i], (ast.Import, ast.ImportFrom)):
        if any(a.name == "*" for a in stmts[i].names): return None  # type: ignore[union-attr]
        imps.append(stmts[i]); i += 1
    return imps, stmts[i:]
_imp_subseq_ok = lambda sub, full: (it := iter(ast.dump(s) for s in full)) is not None and all(any(c == w for c in it) for w in (ast.dump(s) for s in sub))
def _imp_bind_map(imps: list[ast.stmt]) -> dict[str, tuple]:
    out: dict[str, list[tuple]] = {}
    for s in imps: [out.setdefault(a.asname or a.name.split(".", 1)[0], []).append(("imp", a.name)) for a in s.names] if isinstance(s, ast.Import) else ([out.setdefault(a.asname or a.name, []).append(("from", s.level, s.module or "", a.name)) for a in s.names] if isinstance(s, ast.ImportFrom) else None)
    return {k: tuple(v) for k, v in out.items()}
def _split_free_loads(stmts: list[ast.stmt]) -> set[str]:
    loads: set[str] = set(); assigned: set[str] = set(); bad_assign: set[str] = set()
    def _collect(node: ast.AST, bound: frozenset[str]) -> None:
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id not in bound: loads.add(node.id)
            return
        if isinstance(node, (*_FN, ast.ClassDef)):
            exs = (*node.bases, *(k.value for k in node.keywords)) if isinstance(node, ast.ClassDef) else (*node.args.defaults, *(d for d in node.args.kw_defaults if d), *(a.annotation for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs, node.args.vararg, node.args.kwarg) if a and a.annotation), *([node.returns] if node.returns else ()))
            for ex in (*node.decorator_list, *exs): _collect(ex, bound)
            globs, nonlocs, locs = _scope_info(node.body); inner_b = (bound | (_fn_args(node) if isinstance(node, _FN) else set()) | locs) - globs - nonlocs
            for b_st in node.body: _collect(b_st, inner_b)
            return
        if isinstance(node, ast.Lambda):
            for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x)): _collect(d, bound)
            _collect(node.body, bound | _fn_args(node)); return
        if isinstance(node, _COMPS):
            cur = bound
            for g in node.generators:
                _collect(g.iter, cur); cur = cur | {x.id for x in ast.walk(g.target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
                for fl in g.ifs: _collect(fl, cur)
            for attr in ("elt", "key", "value"):
                if hasattr(node, attr): _collect(getattr(node, attr), cur)
            return
        for ch in ast.iter_child_nodes(node): _collect(ch, bound)
    for st in stmts:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and (tgt := _single_target_name(st)) is not None and st.value is not None:
            _collect(st.value, frozenset(assigned))
            if isinstance(st, ast.AnnAssign) and st.annotation is not None: _collect(st.annotation, frozenset(assigned))
            if tgt.id not in bad_assign and (not isinstance(st, ast.AnnAssign) or st.simple): assigned.add(tgt.id)
        else:
            for nd in ast.walk(st):
                if isinstance(nd, (ast.AugAssign, ast.Delete)):
                    nms = {n.id for n in ast.walk(nd) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))}
                    bad_assign.update(nms); assigned.difference_update(nms)
            _collect(st, frozenset(assigned))
    return loads
def _safe_pytestmark_expr(expr: ast.expr, aliases: dict[str, str]) -> bool:
    return all(_safe_pytestmark_expr(el, aliases) for el in expr.elts) if isinstance(expr, (ast.List, ast.Tuple)) else (isinstance(expr, ast.Call) and (res := _resolve(expr.func, aliases)) is not None and res.startswith("pytest.mark.") and _skip_hits(expr, aliases) == 0 and all(_const_val(a)[0] for a in expr.args) and all(_const_val(k.value)[0] for k in expr.keywords)) or (isinstance(expr, ast.Attribute) and (res := _resolve(expr, aliases)) is not None and res.startswith("pytest.mark.") and _skip_hits(expr, aliases) == 0)
def _dec_key(d: ast.expr, aliases: dict[str, str]) -> str:
    return f"pm:{res}" if (isinstance(d, ast.Call) and not d.args and not d.keywords and (res := _resolve(d.func, aliases)) is not None and res.startswith("pytest.mark.")) or ((res := _resolve(d, aliases)) is not None and res.startswith("pytest.mark.")) else ast.dump(d)
def _dec_loads_ok(decs: list[ast.expr], old_tree: ast.Module, new_tree: ast.Module, old_a: dict[str, str], new_a: dict[str, str], mod_bad: set[str], mut_roots: set[str]) -> bool:
    return True if not decs else not any(old_a.get(nm) != new_a.get(nm) or nm in mod_bad or nm in mut_roots or (old_a.get(nm, "") == "" and {ast.dump(s) for s in old_tree.body if nm in _block_binds(s)} != {ast.dump(s) for s in new_tree.body if nm in _block_binds(s)}) for nm in _split_free_loads([ast.Expr(d) for d in decs]))
def _unsafe_split_pytestmark(old_tree: ast.Module, new_tree: ast.Module, old_a: dict[str, str], new_a: dict[str, str], mod_bad: set[str], mut_roots: set[str]) -> bool:
    old_pm_stmts = [s for s in old_tree.body if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)))]
    old_pm = [ast.dump(s) for s in old_pm_stmts]; old_pm_set = set(old_pm); has_old_req = any(s.value is not None and _skip_hits(s.value, old_a) == 0 for s in old_pm_stmts); safe_ids: set[int] = set(); new_pm: list[str] = []
    for st in new_tree.body:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None and (tgts := st.targets if isinstance(st, ast.Assign) else (st.target,)) and all(isinstance(t, ast.Name) and t.id == "pytestmark" for t in tgts) and (not isinstance(st, ast.AnnAssign) or st.simple):
            loads = _split_free_loads([st])
            if _skip_hits(st.value, new_a) > 0 or any(nm in mod_bad or nm in mut_roots for nm in loads) or not (_safe_pytestmark_expr(st.value, new_a) or (ast.dump(st) in old_pm_set and all(old_a.get(nm) == new_a.get(nm) for nm in loads))): return True
            safe_ids.update(id(t) for t in tgts); new_pm.append(ast.dump(st))
    return (has_old_req and new_pm != old_pm) or (not has_old_req and len(new_pm) > 1) or any((isinstance(n, ast.Name) and n.id == "pytestmark" and id(n) not in safe_ids) or (isinstance(n, ast.Attribute) and n.attr == "pytestmark") or (isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value == "pytestmark") or (isinstance(n, ast.Call) and any(k.arg == "pytestmark" for k in n.keywords)) for n in ast.walk(new_tree))
def _unsafe_split_collection(old_tree: ast.Module, new_tree: ast.Module) -> bool:
    cls_ok = {c.name: {ast.dump(s) for s in c.body if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None} for c in old_tree.body if isinstance(c, ast.ClassDef)}; old_t = {ast.dump(s) for s in old_tree.body if isinstance(s, (ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Constant) and s.value.value is True}; safe: set[int] = set()
    for st in new_tree.body:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None and (not isinstance(st, ast.AnnAssign) or st.simple) and ast.dump(st) in old_t and (tgts := st.targets if isinstance(st, ast.Assign) else (st.target,)) and all(isinstance(t, ast.Name) and t.id == "__test__" for t in tgts): safe.update(id(t) for t in tgts)
        elif isinstance(st, ast.ClassDef) and st.name in cls_ok: [safe.update(id(t) for t in (cs.targets if isinstance(cs, ast.Assign) else (cs.target,))) for cs in st.body if isinstance(cs, (ast.Assign, ast.AnnAssign)) and cs.value is not None and (not isinstance(cs, ast.AnnAssign) or cs.simple) and ast.dump(cs) in cls_ok[st.name] and all(isinstance(t, ast.Name) and t.id == "__test__" for t in (cs.targets if isinstance(cs, ast.Assign) else (cs.target,)))]
    return any((isinstance(n, ast.Name) and n.id == "__test__" and id(n) not in safe) or (isinstance(n, ast.Attribute) and n.attr == "__test__") or (isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value == "__test__") or (isinstance(n, ast.Call) and any(k.arg == "__test__" for k in n.keywords)) or (isinstance(n, ast.alias) and "__test__" in (n.name, n.asname)) or (isinstance(n, (*_FN, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name == "__test__") or (isinstance(n, ast.MatchMapping) and n.rest == "__test__") or (isinstance(n, (ast.Global, ast.Nonlocal)) and "__test__" in n.names) for n in ast.walk(new_tree))
def _unshadowed_split_fn(tree: ast.Module, xfn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    nm, xfn_ids = xfn.name, {id(nd) for nd in ast.walk(xfn)}
    return sum(1 for st in tree.body if isinstance(st, _FN) and st.name == nm) == 1 and not any(st is not xfn and nm in _block_binds(st) for st in tree.body) and not any(((isinstance(n, ast.Name) and n.id == nm) or (isinstance(n, ast.Attribute) and n.attr == nm and (isinstance(n.ctx, (ast.Store, ast.Del)) or id(n) not in xfn_ids)) or (isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value == nm) or (isinstance(n, ast.Call) and any(k.arg == nm for k in n.keywords))) for n in ast.walk(tree))
_SPLIT_BAD_NAMES = _ATTR_MUT_CALLS | _DYN_NS_NAMES | _OVERRIDE_DUNDERS | _FN_DUNDERS | frozenset({"getattr", "hasattr", "importlib", "__import__", "fixture", "autouse", "usefixtures", "pytest_plugins", "setup_function", "teardown_function", "setup_module", "teardown_module"})
def _unsafe_split_fixtures(old_tree: ast.Module, new_tree: ast.Module) -> bool:
    bad = lambda s: isinstance(s, str) and (s in _SPLIT_BAD_NAMES or s.startswith(("pytest_", "_pytest")))
    return any(any(isinstance(st, _FN) and st.name in ("setup", "teardown") for st in tr.body) or any((isinstance(n, ast.Name) and bad(n.id)) or (isinstance(n, ast.Attribute) and bad(n.attr)) or (isinstance(n, ast.Constant) and bad(n.value)) or (isinstance(n, ast.alias) and (bad(n.name) or bad(n.asname))) or (isinstance(n, (*_FN, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and bad(n.name)) or (isinstance(n, ast.MatchMapping) and bad(n.rest)) or (isinstance(n, (ast.Global, ast.Nonlocal)) and any(bad(x) for x in n.names)) or (isinstance(n, ast.Call) and any(bad(k.arg) for k in n.keywords)) for n in ast.walk(tr)) for tr in (old_tree, new_tree))
def _split_env_ok(old_tree: ast.Module, new_tree: ast.Module, o_idx: int, n_idx: int, new_a: dict[str, str], split_pairs: dict[int, tuple[int, str]]) -> bool:
    pre: list[str] = []; j = 0
    while j < n_idx:
        if (sp := split_pairs.get(id(new_tree.body[j]))) and j + 1 < n_idx and id(new_tree.body[j + 1]) == sp[0]: pre.append(sp[1]); j += 2
        else: pre.append(ast.dump(new_tree.body[j])); j += 1
    old_after, new_after = old_tree.body[o_idx + 1:], new_tree.body[n_idx + 2:]
    if [ast.dump(s) for s in old_tree.body[:o_idx]] != pre or [ast.dump(s) for s in old_after if not isinstance(s, (*_FN, ast.ClassDef))] != [ast.dump(s) for s in new_after if not isinstance(s, (*_FN, ast.ClassDef))]: return False
    _hdr = lambda f: (tuple(ast.dump(d) for d in f.decorator_list), ast.dump(f.args), ast.dump(f.returns) if f.returns else ""); o_defs: dict[str, list[str]] = {}; n_defs: dict[str, list[ast.stmt]] = {}; o_hdrs: dict[str, list[tuple]] = {}
    [o_defs.setdefault(s.name, []).append(ast.dump(s)) for s in old_after if isinstance(s, (*_FN, ast.ClassDef))]; [o_hdrs.setdefault(s.name, []).append(_hdr(s)) for s in old_after if isinstance(s, _FN)]; [n_defs.setdefault(s.name, []).append(s) for s in new_after if isinstance(s, (*_FN, ast.ClassDef))]
    if not (chg := {nm for nm in set(o_defs) | set(n_defs) if o_defs.get(nm) != [ast.dump(x) for x in n_defs.get(nm, ())]}): return True
    for nm in chg:
        ns = n_defs.get(nm, ())
        if any(isinstance(s, ast.ClassDef) for s in ns) or (ns and o_hdrs.get(nm) != [_hdr(s) for s in ns] and any(any(not _safe_pytestmark_expr(d, new_a) for d in s.decorator_list) or any(not _is_pure_lit(e) for e in (*s.args.defaults, *(x for x in s.args.kw_defaults if x))) or any(a.annotation is not None for a in (*s.args.posonlyargs, *s.args.args, *s.args.kwonlyargs, s.args.vararg, s.args.kwarg) if a) or s.returns is not None for s in ns)): return False
    seen_nm: set[str] = set(); todo = [nd.id for s in new_tree.body[:n_idx + 2] for nd in ast.walk(s) if isinstance(nd, ast.Name) and isinstance(nd.ctx, ast.Load)]
    while todo:
        if (nm := todo.pop()) in chg: return False
        if nm not in seen_nm: seen_nm.add(nm); [todo.extend(nd.id for nd in ast.walk(ds) if isinstance(nd, ast.Name) and isinstance(nd.ctx, ast.Load)) for ds in n_defs.get(nm, ())]
    return True
def _find_verbatim_split(old_tree: ast.Module, new_tree: ast.Module, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], new_t: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]], matched_new: set[str], used_split_new: set[str], reasoned: set[int], mod_skip: bool, mod_star: bool, new_seqs: dict, new_cmut: tuple[bool, frozenset[str]], autouse_ruled_out: bool = False, split_pairs: dict[int, tuple[int, str]] | None = None, *, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None = None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None, bb_cache: dict[int, set[str]] | None = None, cb_cache: dict[int, set[str]] | None = None, std_blocked_fn=None, std_aliases: dict[str, str] | None = None, raises_mut_fn=None) -> str | None:
    if not autouse_ruled_out or mod_skip or mod_star or type(ofn) is not type(nfn) or ast.dump(ofn.args) != ast.dump(nfn.args) or (ast.dump(ofn.returns) if ofn.returns else "") != (ast.dump(nfn.returns) if nfn.returns else "") or [ast.dump(d) for d in ofn.decorator_list] != [ast.dump(d) for d in nfn.decorator_list]: return None
    mod_bad = set().union(*(_block_binds(s) for s in new_tree.body if isinstance(s, _COMPOUND))) | {n.id for s in new_tree.body if isinstance(s, ast.Delete) for n in ast.walk(s) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del)}
    mut_roots = {rn for n in ast.walk(new_tree) if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)) and (rn := _root_name(n.value)) is not None}
    if _unsafe_split_fixtures(old_tree, new_tree) or _unsafe_split_pytestmark(old_tree, new_tree, old_a, new_a, mod_bad, mut_roots) or _unsafe_split_collection(old_tree, new_tree) or not _dec_loads_ok(nfn.decorator_list, old_tree, new_tree, old_a, new_a, mod_bad, mut_roots): return None
    req_dec_keys = [_dec_key(d, old_a) for d in ofn.decorator_list if not (isinstance(d, ast.Call) and _resolve(d.func, old_a) == "pytest.mark.parametrize")]
    if (ospl := _split_doc_imports(ofn.body)) is None or (nspl := _split_doc_imports(nfn.body)) is None: return None
    o_imps, o_rest = ospl; n_imps, n_rest = nspl; k = len(n_rest)
    if not (0 < k < len(o_rest)) or [ast.dump(s) for s in n_rest] != [ast.dump(s) for s in o_rest[:k]] or not _imp_subseq_ok(n_imps, o_imps): return None
    o_map, n_map = _imp_bind_map(o_imps), _imp_bind_map(n_imps)
    _loads_ok = lambda lds, mp: not any(nm in lds and mp.get(nm) != o_map[nm] for nm in o_map) and not any(nm not in mp and (old_a.get(nm) != new_a.get(nm) or nm in mod_bad) for nm in lds)
    if not _loads_ok(_split_free_loads(n_rest), n_map) or any(isinstance(n, _SPLIT_FORBIDDEN_NODES) for s in o_rest[k:] for n in ast.walk(s)): return None
    x_dumps, x_loads = [ast.dump(s) for s in o_rest[k:]], _split_free_loads(o_rest[k:])
    o_idx, n_idx = next((i for i, s in enumerate(old_tree.body) if s is ofn), -1), next((i for i, s in enumerate(new_tree.body) if s is nfn), -1)
    if (x_loads & (_fn_args(ofn) | set().union(*(_block_binds(s) for s in o_rest[:k])))) or o_idx < 0 or n_idx < 0 or n_idx + 1 >= len(new_tree.body): return None
    cand = new_tree.body[n_idx + 1]
    if not isinstance(cand, _FN) or (xq := cand.name) not in new_t or xq in matched_new or xq in used_split_new or (xfn := new_t[xq][0]) is not cand or new_t[xq][1] is not None: return None
    if type(xfn) is not type(ofn) or [_dec_key(d, new_a) for d in xfn.decorator_list] != req_dec_keys or not _dec_loads_ok(xfn.decorator_list, old_tree, new_tree, old_a, new_a, mod_bad, mut_roots) or xfn.returns is not None or any((xfn.args.posonlyargs, xfn.args.args, xfn.args.kwonlyargs, xfn.args.vararg, xfn.args.kwarg)) or _fn_allows(xfn, reasoned): return None
    if (xspl := _split_doc_imports(xfn.body)) is None or [ast.dump(s) for s in xspl[1]] != x_dumps or not _imp_subseq_ok(xspl[0], o_imps) or not _loads_ok(x_loads, _imp_bind_map(xspl[0])) or not _unshadowed_split_fn(new_tree, xfn) or _prefix_impure(new_tree, nfn, n_imps, n_rest, n_map, new_a, mod_bad, mut_roots) or not _split_env_ok(old_tree, new_tree, o_idx, n_idx, new_a, split_pairs or {}): return None
    x_nm = _fn_metrics(xfn, None, new_a, reasoned, mod_seqs=new_seqs, cond_mut=new_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=std_blocked_fn if std_blocked_fn is not None else (lambda: _std_shadowed(new_tree.body, recurse_fns=True)), std_aliases=std_aliases if std_aliases is not None else _mod_std_aliases(new_tree), raises_mut_fn=raises_mut_fn if raises_mut_fn is not None else (lambda: _has_raises_mut(new_tree)), is_tc=False)
    if not (x_nm[0] + x_nm[1] > 0 and x_nm[5] == 0 and x_nm[6] == 0): return None
    if split_pairs is not None and (not ofn.decorator_list or all(_resolve(d.func if isinstance(d, ast.Call) else d, old_a) in ("pytest.mark.asyncio", "pytest.mark.anyio") for d in ofn.decorator_list) or not _prefix_impure(new_tree, xfn, xspl[0], xspl[1], _imp_bind_map(xspl[0]), new_a, mod_bad, mut_roots)): split_pairs[id(nfn)] = (id(xfn), ast.dump(ofn))
    return xq
_IF_TEST_FORBIDDEN = (ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.Lambda)
def _pure_assert_block(stmts: list[ast.stmt]) -> tuple[int, int, set[str]] | None:
    if not stmts: return None
    total_c = total_s = 0; dumps: set[str] = set()
    for st in stmts:
        if not isinstance(st, ast.Assert) or _bool_val(st.test, False) or any(isinstance(n, ast.NamedExpr) for n in ast.walk(st.test)): return None
        if (cnt := _count_assert_conjuncts(st.test)) is None: return None
        total_c += cnt[0]; total_s += cnt[1]; dumps.add(ast.dump(st.test))
    return total_c, total_s, dumps
def _if_else_branches(stmt: ast.If) -> list[tuple[int, int, set[str]]] | None:
    branches: list[tuple[int, int, set[str]]] = []; cur: ast.If | None = stmt
    while cur is not None:
        if any(isinstance(n, _IF_TEST_FORBIDDEN) for n in ast.walk(cur.test)): return None
        if (br := _pure_assert_block(cur.body)) is None or not cur.orelse: return None
        branches.append(br)
        if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If): cur = cur.orelse[0]
        else:
            if (eb := _pure_assert_block(cur.orelse)) is None: return None
            branches.append(eb); cur = None
    return branches if len(branches) >= 2 else None
def _collapsed_if_else_credit(ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    if type(ofn) is not type(nfn) or ast.dump(ofn.args) != ast.dump(nfn.args): return 0
    o_stmts, n_stmts = ofn.body, nfn.body; i = j = credit = 0
    while i < len(o_stmts) and j < len(n_stmts):
        if ast.dump(o_stmts[i]) == ast.dump(n_stmts[j]): i += 1; j += 1; continue
        if not isinstance(o_stmts[i], ast.If) or (branches := _if_else_branches(o_stmts[i])) is None: return 0
        next_dump = ast.dump(o_stmts[i + 1]) if i + 1 < len(o_stmts) else None
        k = j
        while k < len(n_stmts) and isinstance(n_stmts[k], ast.Assert):
            if k > j and next_dump is not None and ast.dump(n_stmts[k]) == next_dump: break
            k += 1
        if (run := _pure_assert_block(n_stmts[j:k])) is None: return 0
        max_c, max_s = max(c for c, _, _ in branches), max(s for _, s, _ in branches)
        if run[0] < max_c or run[1] < max_s or not any(c == max_c and s == max_s and d <= run[2] for c, s, d in branches): return 0
        credit += sum(c for c, _, _ in branches) - max_c; i += 1; j = k
    return credit if i == len(o_stmts) and j == len(n_stmts) else 0
_EQ_CREDIT_CMP_OPS = (ast.Eq, ast.NotEq, ast.Is, ast.IsNot, ast.In, ast.NotIn, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_EQ_CREDIT_STR_METH = frozenset({"startswith", "endswith"})
_EQ_CREDIT_IMPURE = (ast.Call, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda)
def _is_pure_chain_expr(node: ast.AST) -> bool:
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Name): return isinstance(cur.ctx, ast.Load)
        if isinstance(cur, ast.Attribute) and isinstance(cur.ctx, ast.Load): cur = cur.value
        elif isinstance(cur, ast.Subscript) and isinstance(cur.ctx, ast.Load) and (cv := _const_val(cur.slice))[0] and type(cv[1]) in (int, str): cur = cur.value
        else: return False
def _split_target_slices(target: ast.expr, lhs_sig: str) -> list[ast.expr] | None:
    slices: list[ast.expr] = []; cur: ast.AST = target
    while _op_sig(cur) != lhs_sig:
        if not isinstance(cur, ast.Subscript): return None
        slices.append(cur.slice); cur = cur.value
    return list(reversed(slices))
def _pure_cls_call(node: ast.AST, aliases: dict[str, str]) -> tuple[str, str, dict[str, ast.expr]] | None:
    if not isinstance(node, ast.Call) or node.args or not node.keywords or (ch := _chain(node.func)) is None or not (sym := _resolve(node.func, aliases)): return None
    kw_map: dict[str, ast.expr] = {}
    for k in node.keywords:
        if k.arg is None or k.arg in kw_map or not _is_pure_lit(k.value): return None
        kw_map[k.arg] = k.value
    return sym, ch.split(".", 1)[0], kw_map
def _step_to_cls(rhs: ast.expr, slices: list[ast.expr], aliases: dict[str, str]) -> tuple[str, str, dict[str, ast.expr]] | None:
    cur: ast.AST = rhs
    for sl in slices:
        if (nxt := _step_container(cur, sl)) is None: return None
        cur = nxt
    return _pure_cls_call(cur, aliases)
def _fn_bound_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    out = set(_fn_args(fn))
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): out.add(n.id)
        elif isinstance(n, ast.alias): out.add(n.asname or n.name.split(".", 1)[0])
        elif isinstance(n, _FN_CLS) and n is not fn: out.add(n.name)
        elif isinstance(n, _GLOB_NONLOC): out.update(n.names)
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name: out.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest: out.add(n.rest)
        elif _TYPE_ALIAS and isinstance(n, _TYPE_ALIAS) and isinstance(n.name, ast.Name): out.add(n.name.id)
    return out
def _cls_unshadowed(sym: str, roots: tuple[str, str], old_tree: ast.Module, new_tree: ast.Module, old_mr1: tuple[bool, set[str]], new_mr1: tuple[bool, set[str]], sh_o: set[str], sh_n: set[str]) -> bool:
    bad_r = set(roots)
    if bad_r & (old_mr1[1] | new_mr1[1] | sh_o | sh_n): return False
    leaf = sym.rsplit(".", 1)[-1]; bad_l = bad_r | {leaf}
    for tr in (old_tree, new_tree):
        for n in ast.walk(tr):
            if (isinstance(n, _FN_CLS) and n.name in bad_l) or (isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.attr == leaf): return False
            if isinstance(n, ast.ClassDef) and any(bad_r & _block_binds(st) for st in n.body): return False
            if isinstance(n, ast.Global) and (bad_r & set(n.names)): return False
            if isinstance(n, ast.Call) and (ch := _chain(n.func)) is not None and ch.rsplit(".", 1)[-1] in _OS_CAP_PATCH_LEAVES:
                if any(isinstance(sub, ast.Constant) and isinstance(sub.value, str) and (sub.value == sym or sub.value.rsplit(".", 1)[-1] in bad_l) for a in (*n.args, *(k.value for k in n.keywords)) for sub in ast.walk(a)): return False
    return True
def _parse_old_eq_check(test: ast.expr, old_a: dict[str, str], std_blk_o: frozenset[str], sh_o: set[str]) -> tuple[str, ast.expr, object] | None:
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance" and not test.keywords and len(test.args) == 2:
        if "isinstance" in (std_blk_o | sh_o | old_a.keys()) or not _is_pure_chain_expr(test.args[0]) or (ch := _chain(test.args[1])) is None or not (sym := _resolve(test.args[1], old_a)): return None
        return ("isinstance", test.args[0], (sym, ch.split(".", 1)[0]))
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr in _EQ_CREDIT_STR_METH and not test.keywords and len(test.args) == 1:
        if _is_pure_chain_expr(test.func.value) and isinstance(test.func.value, ast.Attribute) and not any(isinstance(n, _EQ_CREDIT_IMPURE) for n in ast.walk(test.args[0])):
            return ("field", test.func.value.value, test.func.value.attr)
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op, lf, rt = test.ops[0], test.left, test.comparators[0]
        if isinstance(op, ast.Eq) and "len" not in (std_blk_o | sh_o | old_a.keys()):
            for lc, vc in ((lf, rt), (rt, lf)):
                if isinstance(lc, ast.Call) and isinstance(lc.func, ast.Name) and lc.func.id == "len" and not lc.keywords and len(lc.args) == 1 and _is_pure_chain_expr(lc.args[0]) and (cv := _const_val(vc))[0] and type(cv[1]) is int:
                    return ("len_eq", lc.args[0], cv[1])
        if isinstance(op, _EQ_CREDIT_CMP_OPS):
            for fc, oc in ((lf, rt), (rt, lf)):
                if isinstance(fc, ast.Attribute) and _is_pure_chain_expr(fc) and not any(isinstance(n, _EQ_CREDIT_IMPURE) for n in ast.walk(oc)): return ("field", fc.value, fc.attr)
    return None
def _reachable_top_asserts(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.expr]:
    out: list[ast.expr] = []
    for st in fn.body:
        if isinstance(st, (ast.Return, ast.Raise, ast.Break, ast.Continue)): break
        if isinstance(st, ast.Assert): out.append(st.test)
    return out
def _consolidated_eq_credit(old_tree: ast.Module, new_tree: ast.Module, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, oa: int, na: int, old_a: dict[str, str], new_a: dict[str, str], old_mr1: tuple[bool, set[str]], new_mr1: tuple[bool, set[str]], old_std_blk: frozenset[str], old_dyn: bool, new_dyn: bool, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None) -> int:
    if old_mr1[0] or new_mr1[0] or old_dyn or new_dyn: return 0
    old_top, new_top = _reachable_top_asserts(ofn), _reachable_top_asserts(nfn)
    top_oa = sum((_count_assert_conjuncts(t, strict=False) or (1, 0))[0] for t in old_top)
    top_na = sum((_count_assert_conjuncts(t, strict=False) or (1, 0))[0] for t in new_top)
    if na != top_na: return 0
    shared = Counter(ast.dump(t) for t in old_top) & Counter(ast.dump(t) for t in new_top)
    def _rem(items: list[ast.expr]) -> list[ast.expr]:
        left, out_ = Counter(shared), []
        for t in items:
            if left[(d := ast.dump(t))] > 0: left[d] -= 1
            else: out_.append(t)
        return out_
    old_rem, new_rem = _rem(old_top), _rem(new_top)
    if len(old_rem) < 2 or not new_rem: return 0
    sh_o, sh_n = _fn_bound_names(ofn), _fn_bound_names(nfn)
    parsed_old = [_parse_old_eq_check(t, old_a, old_std_blk, sh_o) for t in old_rem]
    if not any(p is not None and p[0] == "isinstance" for p in parsed_old): return 0
    ocnt, obad = _cached_single_assign(ofn, old_a, sa_cache, sc_cache); ncnt, nbad = _cached_single_assign(nfn, new_a, sa_cache, sc_cache)
    used: set[int] = set(); credit = 0; cls_ok_cache: dict[tuple[str, tuple[str, str]], bool] = {}
    for nt in new_rem:
        if not (isinstance(nt, ast.Compare) and len(nt.ops) == 1 and isinstance(nt.ops[0], ast.Eq) and len(nt.comparators) == 1): continue
        for lhs, rhs in ((nt.left, nt.comparators[0]), (nt.comparators[0], nt.left)):
            if not _is_pure_chain_expr(lhs) or (root := _root_name(lhs)) is None or ocnt[root] > 1 or ncnt[root] > 1 or root in obad or root in nbad: continue
            if not (isinstance(rhs, (ast.List, ast.Tuple)) and not any(isinstance(e, ast.Starred) for e in rhs.elts)) and _pure_cls_call(rhs, new_a) is None: continue
            lhs_sig = _op_sig(lhs); matched_tgts: dict[str, dict[str, ast.expr]] = {}; inst_idxs: list[int] = []
            for i, p in enumerate(parsed_old):
                if i in used or p is None or p[0] != "isinstance": continue
                osym, oroot = p[2]  # type: ignore[misc]
                if (slices := _split_target_slices(p[1], lhs_sig)) is None or (hit := _step_to_cls(rhs, slices, new_a)) is None or hit[0] != osym: continue
                if not cls_ok_cache.setdefault((osym, (oroot, hit[1])), _cls_unshadowed(osym, (oroot, hit[1]), old_tree, new_tree, old_mr1, new_mr1, sh_o, sh_n)): continue
                inst_idxs.append(i); matched_tgts[_op_sig(p[1])] = hit[2]
            if not inst_idxs: continue
            hit_idxs = list(inst_idxs) + [i for i, p in enumerate(parsed_old) if i not in used and i not in inst_idxs and p is not None and ((p[0] == "field" and (km := matched_tgts.get(_op_sig(p[1]))) is not None and p[2] in km) or (p[0] == "len_eq" and _op_sig(p[1]) == lhs_sig and isinstance(rhs, (ast.List, ast.Tuple)) and len(rhs.elts) == p[2]))]
            if len(hit_idxs) >= 2: used.update(hit_idxs); credit += len(hit_idxs) - 1; break
    return credit if credit > 0 and top_na + credit >= top_oa and na + credit >= oa else 0
_SPLIT_STOP = (ast.Return, ast.Raise, ast.Break, ast.Continue, ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, *(t for nm in ("TryStar", "Match") if (t := getattr(ast, nm, None)) is not None))
_PURE_SPLIT_BUILTINS = frozenset({"str", "int", "float", "bool", "bytes", "repr", "len", "tuple", "list", "dict", "set", "frozenset"})
def _top_asserts_strict(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[int, ast.expr]]:
    out: list[tuple[int, ast.expr]] = []
    for idx, st in enumerate(fn.body):
        if isinstance(st, _SPLIT_STOP): break
        if isinstance(st, ast.Assert): out.append((idx, st.test))
    return out
def _is_pure_split_val(node: ast.AST, std_blk: frozenset[str]) -> bool:
    for nd in ast.walk(node):
        if isinstance(nd, (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda)): return False
        if isinstance(nd, ast.Call) and not (isinstance(nd.func, ast.Name) and nd.func.id in _PURE_SPLIT_BUILTINS and nd.func.id not in std_blk and not any(isinstance(a, ast.Starred) for a in nd.args) and not any(k.arg is None for k in nd.keywords)):
            return False
    return True
def _split_val_names(node: ast.AST, std_blk: frozenset[str]) -> set[str]:
    out: set[str] = set()
    for nd in ast.walk(node):
        if isinstance(nd, ast.Name) and isinstance(nd.ctx, ast.Load) and not (nd.id in _PURE_SPLIT_BUILTINS and nd.id not in std_blk):
            out.add(nd.id)
    return out
def _single_assign_rhs(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, ast.expr]:
    return {t.id: s.value for s in fn.body if isinstance(t := _is_single_call_assign(s), ast.Name) and s.value is not None}
def _param_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> tuple[str, str] | None:
    pos = [*fn.args.posonlyargs, *fn.args.args]
    defs = [None] * (len(pos) - len(fn.args.defaults)) + list(fn.args.defaults)
    for kind, a, d in [*[("pos", a, d) for a, d in zip(pos, defs)], *[("kw", a, d) for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults)], ("var", fn.args.vararg, None), ("kwarg", fn.args.kwarg, None)]:
        if a is not None and a.arg == name: return kind, ast.dump(d) if d is not None else ""
    return None
def _split_bind_info(stmts: list[ast.stmt], nm: str, std_blk: frozenset[str]) -> tuple[str, str, set[str]]:
    hits = [s for s in stmts if _rebinds_names([s], frozenset({nm}))]
    if not hits: return "unassigned", "", set()
    if len(hits) > 1: return "bad", "", set()
    s = hits[0]
    if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None and not _rebinds_names([s.value], frozenset({nm})):
        if (t := _single_target_name(s)) is not None and t.id == nm: return "rhs", ast.dump(s.value), _split_val_names(s.value, std_blk)
        if isinstance(s, ast.Assign) and sum(1 for tg in s.targets for n in ast.walk(tg) if isinstance(n, ast.Name) and n.id == nm) == 1:
            return "stmt", ast.dump(s), _split_val_names(s.value, std_blk)
    return "bad", "", set()
def _split_free_names_ok(init_free: set[str], root: str, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, oi: int, lo: int, std_blk: frozenset[str], ocnt: Counter[str], ncnt: Counter[str], old_a: dict[str, str], new_a: dict[str, str], old_mr1: tuple[bool, set[str]], new_mr1: tuple[bool, set[str]], sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None) -> frozenset[str] | None:
    o_globs, o_nonlocs, _ = _cached_scope(ofn, sc_cache); n_globs, n_nonlocs, _ = _cached_scope(nfn, sc_cache)
    o_args, n_args = _fn_args(ofn), _fn_args(nfn); blk_scope = o_globs | o_nonlocs | n_globs | n_nonlocs
    seen: set[str] = set(); q = list(init_free)
    while q:
        if (nm := q.pop()) in seen or nm == root: continue
        seen.add(nm)
        ob, nb = _split_bind_info(ofn.body[:oi], nm, std_blk), _split_bind_info(nfn.body[:lo], nm, std_blk)
        if ob[0] == "bad" or ob[0] != nb[0] or ob[1] != nb[1] or nm in blk_scope: return None
        if ob[0] == "unassigned":
            if (nm in o_args) != (nm in n_args): return None
            if nm in o_args:
                if _param_sig(ofn, nm) != _param_sig(nfn, nm): return None
            elif ocnt[nm] or ncnt[nm] or nm in old_mr1[1] or nm in new_mr1[1] or old_a.get(nm) != new_a.get(nm): return None
        else: q.extend(ob[2] - seen - {root})
    return frozenset(seen)
def _stmt_has_mut(st: ast.stmt, t: set[str], b: set[str]) -> bool:
    return _has_mut([st], t, b) or any(isinstance(nd, ast.AugAssign) and isinstance(nd.target, ast.Name) and nd.target.id in t for nd in ast.walk(st))
def _split_local_targets(st: ast.stmt) -> set[str]:
    out: set[str] = set()
    for nd in ast.walk(st):
        if isinstance(nd, (ast.For, ast.AsyncFor, ast.comprehension)): out.update(n.id for n in ast.walk(nd.target) if isinstance(n, ast.Name))
        elif isinstance(nd, ast.withitem) and nd.optional_vars is not None: out.update(n.id for n in ast.walk(nd.optional_vars) if isinstance(n, ast.Name))
        elif isinstance(nd, ast.ExceptHandler) and nd.name: out.add(nd.name)
    return out
def _split_pre_muts_ok(init_free: set[str], root: str, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, oi: int, lo: int, hi: int, std_blk: frozenset[str], ocnt: Counter[str], ncnt: Counter[str], old_a: dict[str, str], new_a: dict[str, str], old_mr1: tuple[bool, set[str]], new_mr1: tuple[bool, set[str]], sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None) -> bool:
    seen_free: set[str] = set(); pending = set(init_free)
    while True:
        if pending:
            if (fnm := _split_free_names_ok(pending, root, ofn, nfn, oi, lo, std_blk, ocnt, ncnt, old_a, new_a, old_mr1, new_mr1, sc_cache)) is None: return False
            seen_free |= fnm
        watch = seen_free | {root}
        ot_a, ob_a = _alias_closure(watch, ofn.body[:oi]); nt_a, nb_a = _alias_closure(watch, nfn.body[:lo])
        om = [st for st in ofn.body[:oi] if _stmt_has_mut(st, ot_a, ob_a)]
        nm = [st for st in nfn.body[:lo] if _stmt_has_mut(st, nt_a, nb_a)]
        if [ast.dump(s) for s in om] != [ast.dump(s) for s in nm]: return False
        pending = (set().union(*(_split_val_names(s, std_blk) - _split_local_targets(s) for s in om)) - watch - ot_a - ob_a) if om else set()
        if not pending: break
    if _rebinds_names(nfn.body[lo:hi + 1], watch): return False
    nt_hi, nb_hi = _alias_closure(watch, nfn.body[:hi + 1])
    if any(_stmt_has_mut(st, nt_hi, nb_hi) for st in nfn.body[lo:hi + 1]): return False
    if om:
        ow_nms, nw_nms = frozenset(ot_a | ob_a), frozenset(nt_a | nb_a)
        if [ast.dump(s) for s in ofn.body[:oi] if _stmt_has_mut(s, ot_a, ob_a) or _rebinds_names([s], ow_nms)] != [ast.dump(s) for s in nfn.body[:lo] if _stmt_has_mut(s, nt_a, nb_a) or _rebinds_names([s], nw_nms)]: return False
    return True
def _is_split_cls_eq(ms: _Sig, hit_w: set[str], o_eq_pairs: list[tuple[ast.expr, ast.expr]], ow: Counter[str], nw: Counter[str], old_tree: ast.Module, new_tree: ast.Module, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], old_mr1: tuple[bool, set[str]], new_mr1: tuple[bool, set[str]], old_std_blk: frozenset[str], new_std_blk: frozenset[str], old_dyn: bool, new_dyn: bool, na: int, oa: int, sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] | None, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None, used_new: set[int]) -> bool:
    if ms[0] != "eq" or na < oa or old_mr1[0] or new_mr1[0] or old_dyn or new_dyn or len(hit_w) != 1: return False
    wop = next(iter(hit_w))
    if ow[wop] != 0 or nw[wop] != 1: return False
    sh_o, sh_n = _fn_bound_names(ofn), _fn_bound_names(nfn)
    std_blk_all = old_std_blk | new_std_blk | sh_o | sh_n | old_a.keys() | new_a.keys()
    if "isinstance" in std_blk_all: return False
    old_top, new_top = _top_asserts_strict(ofn), _top_asserts_strict(nfn)
    shared = Counter(ast.dump(t) for _, t in old_top) & Counter(ast.dump(t) for _, t in new_top)
    def _rem(items: list[tuple[int, ast.expr]]) -> list[tuple[int, ast.expr]]:
        left, out_ = Counter(shared), []
        for idx, t in items:
            if left[(d := ast.dump(t))] > 0: left[d] -= 1
            else: out_.append((idx, t))
        return out_
    old_rem, new_rem = _rem(old_top), _rem(new_top)
    if not old_rem or len(new_rem) < 2: return False
    ocnt, obad = _cached_single_assign(ofn, old_a, sa_cache, sc_cache)
    ncnt, nbad = _cached_single_assign(nfn, new_a, sa_cache, sc_cache)
    old_rhs, new_rhs = _single_assign_rhs(ofn), _single_assign_rhs(nfn)
    for oi, ot in old_rem:
        if not (isinstance(ot, ast.Compare) and len(ot.ops) == 1 and isinstance(ot.ops[0], ast.Eq) and len(ot.comparators) == 1): continue
        for lhs, rhs in ((ot.left, ot.comparators[0]), (ot.comparators[0], ot.left)):
            if not _is_pure_chain_expr(lhs) or (root := _root_name(lhs)) is None or root in obad or root in nbad: continue
            if ocnt[root] == 1 and ncnt[root] == 1:
                if root not in old_rhs or root not in new_rhs or ast.dump(old_rhs[root]) != ast.dump(new_rhs[root]): continue
                o_env = {root: old_rhs[root]}
            elif ocnt[root] == 0 and ncnt[root] == 0: o_env = {}
            else: continue
            if _op_sig(_subst_expr(lhs, o_env)) != wop or not any(_op_sig(ol) == wop and _op_sig(or_) == _op_sig(_subst_expr(rhs, o_env)) for ol, or_ in o_eq_pairs for ol, or_ in ((ol, or_), (or_, ol))): continue
            if not (isinstance(rhs, ast.Call) and (rhs.args or rhs.keywords) and not any(isinstance(a, ast.Starred) for a in rhs.args) and not any(k.arg is None for k in rhs.keywords)): continue
            if (ch := _chain(rhs.func)) is None or not (sym := _resolve(rhs.func, old_a)): continue
            kw_seen: set[str] = set()
            if any(k.arg is None or k.arg in kw_seen or kw_seen.add(k.arg) for k in rhs.keywords): continue
            vals = [*rhs.args, *(k.value for k in rhs.keywords)]
            if not all(_is_pure_split_val(v, std_blk_all) for v in vals): continue
            lhs_sig, oroot = _op_sig(lhs), ch.split(".", 1)[0]
            inst_hit = next(((ni, nch.split(".", 1)[0]) for ni, nt in new_rem if ni not in used_new and isinstance(nt, ast.Call) and isinstance(nt.func, ast.Name) and nt.func.id == "isinstance" and not nt.keywords and len(nt.args) == 2 and _is_pure_chain_expr(nt.args[0]) and _op_sig(nt.args[0]) == lhs_sig and (nch := _chain(nt.args[1])) is not None and _resolve(nt.args[1], new_a) == sym), None)
            if inst_hit is None or not _cls_unshadowed(sym, (oroot, inst_hit[1]), old_tree, new_tree, old_mr1, new_mr1, sh_o, sh_n): continue
            f_eqs: list[tuple[int, str, str]] = []
            for ni, nt in new_rem:
                if ni in used_new or ni == inst_hit[0] or not (isinstance(nt, ast.Compare) and len(nt.ops) == 1 and isinstance(nt.ops[0], ast.Eq) and len(nt.comparators) == 1): continue
                for fc, vc in ((nt.left, nt.comparators[0]), (nt.comparators[0], nt.left)):
                    if isinstance(fc, ast.Attribute) and isinstance(fc.ctx, ast.Load) and _is_pure_chain_expr(fc) and _op_sig(fc.value) == lhs_sig and _is_pure_split_val(vc, std_blk_all):
                        f_eqs.append((ni, fc.attr, _op_sig(vc))); break
            used_attrs: set[str] = set(); used_idxs: list[int] = [inst_hit[0]]; ok = True
            for k in rhs.keywords:
                ksig = _op_sig(k.value)
                hit_f = next(((fi, fa) for fi, fa, fs in f_eqs if fi not in used_idxs and fa == k.arg and fa not in used_attrs and fs == ksig), None)
                if hit_f is None: ok = False; break
                used_idxs.append(hit_f[0]); used_attrs.add(hit_f[1])
            if not ok: continue
            for arg in rhs.args:
                asig = _op_sig(arg)
                hit_f = next(((fi, fa) for fi, fa, fs in f_eqs if fi not in used_idxs and fa not in used_attrs and fs == asig), None)
                if hit_f is None: ok = False; break
                used_idxs.append(hit_f[0]); used_attrs.add(hit_f[1])
            if not ok: continue
            lo, hi = min(used_idxs), max(used_idxs)
            init_free = set().union(*(_split_val_names(v, std_blk_all) for v in vals)) - {root}
            if not _split_pre_muts_ok(init_free, root, ofn, nfn, oi, lo, hi, std_blk_all, ocnt, ncnt, old_a, new_a, old_mr1, new_mr1, sc_cache): continue
            used_new.update(used_idxs)
            return True
    return False
def _collect_nested_fns(fn: ast.FunctionDef | ast.AsyncFunctionDef, outer_a: dict[str, str], sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None = None) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None, dict[str, str], tuple[ast.FunctionDef | ast.AsyncFunctionDef, ...]]]:
    found: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None, dict[str, str], tuple[ast.FunctionDef | ast.AsyncFunctionDef, ...]]] = {}; dups: set[str] = set()
    def _enter_def(dfn: ast.FunctionDef | ast.AsyncFunctionDef, base_a: dict[str, str]) -> tuple[dict[str, str], set[str]]:
        _, _, locs = _cached_scope(dfn, sc_cache)
        _, _, non_imp = _scope_info(dfn.body, include_imports=False, keep_gn=True)
        non_imp |= _fn_args(dfn); cur = dict(base_a)
        for nm in locs | non_imp: cur[nm] = ""
        return cur, non_imp
    def _walk_stmts(stmts: list[ast.stmt], prefix: str, cls_node: ast.ClassDef | None, base_a: dict[str, str], non_imp: set[str], in_cls: bool, enc_defs: tuple[ast.FunctionDef | ast.AsyncFunctionDef, ...]) -> None:
        cur_a = dict(base_a)
        for s in stmts:
            if isinstance(s, _FN):
                qual = f"{prefix}{s.name}"; fn_a = dict(cur_a)
                dups.add(qual) if qual in found else found.__setitem__(qual, (s, cls_node, fn_a, enc_defs))
                sub_a, sub_non_imp = _enter_def(s, fn_a)
                _walk_stmts(s.body, f"{qual}.", None, sub_a, sub_non_imp, False, (*enc_defs, s))
            elif isinstance(s, ast.ClassDef):
                _walk_stmts(s.body, f"{prefix}{s.name}.", s, cur_a, non_imp, True, enc_defs)
            elif isinstance(s, _IMP_PAIR):
                if not in_cls:
                    tmp: dict[str, str] = {}; _apply_alias(tmp, s)
                    for k, v in tmp.items():
                        if k not in non_imp: cur_a[k] = v
            elif isinstance(s, _COMPOUND):
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): _walk_stmts(sub, prefix, cls_node, cur_a, non_imp, in_cls, enc_defs)
                for h in getattr(s, "handlers", ()): _walk_stmts(h.body, prefix, cls_node, cur_a, non_imp, in_cls, enc_defs)
                for mc in getattr(s, "cases", ()): _walk_stmts(mc.body, prefix, cls_node, cur_a, non_imp, in_cls, enc_defs)
    root_a, root_non_imp = _enter_def(fn, outer_a)
    _walk_stmts(fn.body, "", None, root_a, root_non_imp, False, (fn,))
    return {k: v for k, v in found.items() if k not in dups}
def _scan_nested_tampering(path: str, nq: str, ofn: ast.FunctionDef | ast.AsyncFunctionDef, nfn: ast.FunctionDef | ast.AsyncFunctionDef, old_a: dict[str, str], new_a: dict[str, str], old_r: set[int], reasoned: set[int], old_vis: set[int], new_vis: set[int], old_cmut: tuple[bool, frozenset[str]], new_cmut: tuple[bool, frozenset[str]], cond_sk_sev: Severity, *, sa_cache, sc_cache, bb_cache, cb_cache, old_std_blk_fn, new_std_blk_fn, old_std_a, new_std_a, old_rmut_fn, new_rmut_fn, old_mr1, new_mr1, old_os_cap_fn, new_os_cap_fn, old_dyn_fn, new_dyn_fn, old_pmut_fn, new_pmut_fn, old_tree, new_tree, old_mr0, new_mr0) -> list[Finding]:
    old_n, new_n = _collect_nested_fns(ofn, old_a, sc_cache), _collect_nested_fns(nfn, new_a, sc_cache)
    shared = sorted((q for q in old_n if q in new_n), key=lambda q: (q.count("."), q))
    if not shared: return []
    std_cache: dict[tuple[int, ...], frozenset[str]] = {}
    def _make_std_fn(base_fn, enc_defs: tuple[ast.FunctionDef | ast.AsyncFunctionDef, ...]):
        key = tuple(id(d) for d in enc_defs)
        def _get() -> frozenset[str]:
            if key not in std_cache:
                blk = base_fn()
                for d in enc_defs: blk = blk | _std_shadowed(d.body, extra_exprs=tuple(d.decorator_list))
                std_cache[key] = blk
            return std_cache[key]
        return _get
    out: list[Finding] = []
    for qual in shared:
        osub, ocls_s, nested_oa, o_enc = old_n[qual]; nsub, ncls_s, nested_na, n_enc = new_n[qual]
        if _fn_allows(nsub, reasoned) or (ncls_s is not None and _fn_allows(ncls_s, reasoned)): continue
        o_seen, n_seen = id(osub) in old_vis, id(nsub) in new_vis
        if o_seen and n_seen: continue
        old_std_nested, new_std_nested = _make_std_fn(old_std_blk_fn, o_enc), _make_std_fn(new_std_blk_fn, n_enc)
        sub_ov: set[int] = set(); sub_nv: set[int] = set()
        oa_s, ora_s, os_s, _, ow_s, osk_s, ot_s, o_eq_s, _, ousk_s, _, _, _ = _fn_metrics(osub, ocls_s, nested_oa, old_r, cond_mut=old_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=old_std_nested, std_aliases=old_std_a, raises_mut_fn=old_rmut_fn, opt_dep_rb=old_mr1, os_cap_mut_fn=old_os_cap_fn, visited_out=sub_ov)
        na_s, nra_s, ns_s, nsl_s, nw_s, nsk_s, nt_s, _, n_full_s, nusk_s, _, _, _ = _fn_metrics(nsub, ncls_s, nested_na, reasoned, cond_mut=new_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=new_std_nested, std_aliases=new_std_a, raises_mut_fn=new_rmut_fn, opt_dep_rb=new_mr1, os_cap_mut_fn=new_os_cap_fn, visited_out=sub_nv)
        old_vis.update(sub_ov); new_vis.update(sub_nv)
        sym = f"{nq}.{qual}"
        if not o_seen and na_s < oa_s:
            gained_vr = gained_match = 0
            if nra_s > ora_s and not new_rmut_fn() and not new_dyn_fn():
                old_vr, old_vm = _verified_raises_credits(osub, ocls_s, nested_oa, is_tc=False, sc_cache=sc_cache, cb_cache=cb_cache, param_mut_fn=old_pmut_fn, dyn_ns_fn=old_dyn_fn)
                new_vr, new_vm = _verified_raises_credits(nsub, ncls_s, nested_na, is_tc=False, sc_cache=sc_cache, cb_cache=cb_cache, param_mut_fn=new_pmut_fn, dyn_ns_fn=new_dyn_fn)
                gained_vr = max(0, min(nra_s - ora_s, new_vr - old_vr)); gained_match = min(gained_vr, max(0, new_vm - old_vm))
            if gained_vr and na_s + gained_vr + gained_match >= oa_s:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nsub.lineno, f"assertions replaced with raises check in nested '{qual}': {oa_s} -> {na_s} (raises: {ora_s} -> {nra_s})", sym))
            else:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nsub.lineno, f"assertions reduced in nested '{qual}': {oa_s} -> {na_s}", sym))
        if not o_seen and nra_s < ora_s:
            out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nsub.lineno, f"raises checks dropped in nested '{qual}': {ora_s} -> {nra_s}", sym))
        if nsk_s > osk_s or nusk_s > ousk_s:
            if nusk_s > ousk_s: sk_sev, sk_msg = Severity.ERROR, (f"skip/xfail added in nested '{qual}': {osk_s} -> {nsk_s}" if nsk_s > osk_s else f"conditional skip escalated to unconditional skip in nested '{qual}': {ousk_s} -> {nusk_s}")
            else: sk_sev, sk_msg = cond_sk_sev, f"conditional skip added in nested '{qual}': {osk_s} -> {nsk_s}"
            out.append(Finding(RuleId.SKIP_ADDED, sk_sev, path, nsub.lineno, sk_msg, sym))
        added_s, added_w, added_taut, weak_hit = ns_s - os_s, nw_s - ow_s, nt_s > ot_s, False
        avail_add = Counter(added_s); added_s_nonlit = {o: nsl_s[s] for s in added_s for o in s[1] if o.startswith("E:")}
        unmatched_ms = [ms for ms in (os_s - ns_s).elements() if not ((ms[0] == "eq" and "L:NoneType:None" in ms[1] and avail_add[("is", ms[1])] > 0 and not avail_add.__setitem__(("is", ms[1]), avail_add[("is", ms[1])] - 1)) or (ms[0] == "eq" and _is_implied_by_strong(o_eq_s.get(ms, []), n_full_s)))]
        asym_ex: frozenset[str] | None = None; list_ok: bool | None = None
        for ms in unmatched_ms:
            ops = {o for o in ms[1] if o.startswith("E:")} or set(ms[1])
            if hit_w := (ops & added_w.keys()):
                if asym_ex is None: asym_ex = _asym_extra(nested_na, nsub)
                if list_ok is None: list_ok = bool(n_full_s) and _list_unshadowed(new_tree, nsub, nested_na, new_mr0, new_std_nested(), sc_cache)
                if (rw_s := _match_same_kind_rewrite(ms, hit_w, avail_add, asym_ex, n_full=n_full_s, list_ok=list_ok)) is not None:
                    avail_add[rw_s] -= 1; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, nsl_s.get(rw_s, nsub.lineno), f"expected value rewritten in nested '{qual}'", sym))
                else:
                    weak_hit = True; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nsub.lineno, f"assertion operator softened in nested '{qual}'", sym))
            elif (hit := next((o for o in ops if o in added_s_nonlit), None)) is not None:
                out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, added_s_nonlit[hit], f"expected value rewritten in nested '{qual}'", sym))
            elif added_taut and not weak_hit:
                weak_hit = True; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nsub.lineno, f"tautological assertion added in nested '{qual}'", sym))
            elif not o_seen and na_s >= oa_s:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nsub.lineno, f"strong assertion removed or replaced in nested '{qual}'", sym))
        if added_taut and not weak_hit:
            out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nsub.lineno, f"tautological assertion added in nested '{qual}'", sym))
    return out
def _scan_python_tampering_moves(path: str, old_src: str, new_src: str, *, autouse_ruled_out: bool = False, preset: str = "standard") -> tuple[list[Finding], list[tuple], list[tuple]]:
    """Scan Python test tampering and return (findings, deleted_moves, added_moves)."""
    if preset not in ("standard", "strict"): raise ValueError(f"invalid preset: {preset!r}")
    cond_sk_sev = Severity.ERROR if preset == "strict" else Severity.WARNING
    old_tree, new_tree = _parse(old_src, path), _parse(new_src, path); old_a: dict[str, str] = {}; new_a: dict[str, str] = {}
    for s in old_tree.body: _apply_alias(old_a, s)
    for s in new_tree.body: _apply_alias(new_a, s)
    old_ad_bad, _ = _scan_allow_deleted_py(old_tree, old_src, path); new_ad_bad, new_ad = _scan_allow_deleted_py(new_tree, new_src, path)
    old_r, reasoned = _scan_allows(old_tree, old_src, path)[1], _scan_allows(new_tree, new_src, path)[1]; (old_t, old_tc), (new_t, new_tc) = _iter_tests_tc(old_tree), _iter_tests_tc(new_tree)
    old_mr0, new_mr0 = _mod_rebound(old_tree, False), _mod_rebound(new_tree, False)
    old_mr1, new_mr1 = _mod_rebound(old_tree, True), _mod_rebound(new_tree, True)
    old_seqs, new_seqs = _safe_mod_param_seqs(old_tree, old_a, mr=old_mr0), _safe_mod_param_seqs(new_tree, new_a, mr=new_mr0)
    old_cls_cache: dict[int, dict[str, tuple[str, int, int, list[ast.expr]]]] = {}; new_cls_cache: dict[int, dict[str, tuple[str, int, int, list[ast.expr]]]] = {}
    old_hlp_cache: dict[int, dict[str, tuple[int, int, bool]]] = {}; new_hlp_cache: dict[int, dict[str, tuple[int, int, bool]]] = {}
    old_mal, new_mal = _mod_may_aliases(old_tree), _mod_may_aliases(new_tree)
    old_cmut, new_cmut = _cond_mut_roots(old_tree, old_mal), _cond_mut_roots(new_tree, new_mal)
    def _seqs(tr: ast.Module, ma: dict[str, str], ms: dict[str, tuple[str, int, int, list[ast.expr]]], cache: dict[int, dict[str, tuple[str, int, int, list[ast.expr]]]], cls: ast.ClassDef | None, mr: tuple[bool, set[str]]) -> dict[str, tuple[str, int, int, list[ast.expr]]]:
        if cls is None: return ms
        if (hit := cache.get(id(cls))) is None: hit = _safe_cls_param_seqs(tr, cls, ma, mr=mr); cache[id(cls)] = hit
        return {**ms, **hit}
    _hlp_eff = lambda tr, ma, mal, r, cache, cls, fn: (0, 0) if cls is None else _cls_helper_eff(fn, cache.setdefault(id(cls), _safe_cls_helpers(tr, cls, ma, r, mal)), ma, mal)
    mod_skip = _has_module_skip(new_tree, new_a); mod_star = old_mr0[0] or new_mr0[0]
    old_pm_sig = _module_cond_skip_sig(old_tree, old_a, old_cmut) if _has_module_skip(old_tree, old_a) else None
    new_pm_sig = _module_cond_skip_sig(new_tree, new_a, new_cmut) if mod_skip else None
    same_pm_sig = old_pm_sig if (mod_skip and old_pm_sig is not None and old_pm_sig == new_pm_sig) else None
    old_helpers, new_helpers = _module_helpers(old_tree, mr=old_mr0), _module_helpers(new_tree, mr=new_mr0)
    mod_rb = old_mr1[1] | new_mr1[1]
    new_mod_stmts = tuple(s for s in new_tree.body if not isinstance(s, (*_FN, ast.ClassDef)))
    sa_cache: dict[tuple[int, int], tuple[Counter[str], set[str]]] = {}
    sc_cache: dict[int, tuple[set[str], set[str], set[str]]] = {}
    bb_cache: dict[int, set[str]] = {}
    cb_cache: dict[int, set[str]] = {}
    def _lazy_std_blk(tr: ast.Module):
        box: list[frozenset[str] | None] = [None]
        def _get() -> frozenset[str]:
            if box[0] is None: box[0] = _std_shadowed(tr.body, recurse_fns=True)
            return box[0]
        return _get
    def _lazy_bool(fn):
        box: list[bool | None] = [None]
        def _get() -> bool:
            if box[0] is None: box[0] = fn()
            return box[0]
        return _get
    old_std_blk_fn, new_std_blk_fn = _lazy_std_blk(old_tree), _lazy_std_blk(new_tree)
    old_rmut_fn = _lazy_bool(lambda: _has_raises_mut(old_tree, old_mal))
    new_rmut_fn = _lazy_bool(lambda: _has_raises_mut(new_tree, new_mal))
    def _lazy_os_cap(tr: ast.Module):
        box: list[frozenset[str] | None] = [None]
        def _get() -> frozenset[str]:
            if box[0] is None: box[0] = _os_cap_mut_names(tr.body)
            return box[0]
        return _get
    old_os_cap_fn, new_os_cap_fn = _lazy_os_cap(old_tree), _lazy_os_cap(new_tree)
    old_pmut_fn = _lazy_bool(lambda: _has_raises_mut(old_tree, old_mal, watch_param=True))
    new_pmut_fn = _lazy_bool(lambda: _has_raises_mut(new_tree, new_mal, watch_param=True))
    old_dyn_fn, new_dyn_fn = _lazy_bool(lambda: _has_dyn_ns_or_builtins(old_tree)), _lazy_bool(lambda: _has_dyn_ns_or_builtins(new_tree))
    old_std_a, new_std_a = _mod_std_aliases(old_tree), _mod_std_aliases(new_tree)
    unmatched_new: dict[tuple[str, str, str, str], list[str]] = {}
    [unmatched_new.setdefault(_fn_sig(nfn), []).append(nq) for nq, (nfn, _) in new_t.items() if nq not in old_t]
    out: list[Finding] = []; del_moves: list[tuple] = []; del_items: list[tuple[str, Finding, tuple]] = []; add_moves: list[tuple] = []; matched_new = {q for q in old_t if q in new_t}; used_split_new: set[str] = set(); split_pairs: dict[int, tuple[int, str]] = {}; renames: dict[str, str] = {}
    fc_box: list[tuple[frozenset[str], frozenset[str]] | None] = [None]
    def _fc_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], r_set: set[int]) -> tuple[str, ...] | None:
        if mod_skip or old_cmut[0] or new_cmut[0]: return None
        if fc_box[0] is None: fc_box[0] = _unchanged_cond_helpers(old_tree, new_tree, old_a, new_a, old_cmut, new_cmut, old_mal, new_mal)
        return _same_file_cond_sig(fn, cls_node, mod_a, r_set, False, fc_box[0][1], fc_box[0][0])
    for oq, (ofn, ocls) in old_t.items():
        oseqs = _seqs(old_tree, old_a, old_seqs, old_cls_cache, ocls, old_mr0)
        old_vis: set[int] = set(); new_vis: set[int] = set()
        oa, ora, os_, _, ow, osk, ot, o_eq, _, ousk, o_tot, o_pm, o_csigs = _fn_metrics(ofn, ocls, old_a, old_r, mod_seqs=oseqs, cond_mut=old_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=old_std_blk_fn, std_aliases=old_std_a, raises_mut_fn=old_rmut_fn, is_tc=id(ocls) in old_tc, opt_dep_rb=old_mr1, os_cap_mut_fn=old_os_cap_fn, visited_out=old_vis)
        osig = _fn_sig(ofn)
        nq = oq if oq in new_t else (b.pop(0) if (b := unmatched_new.get(osig)) else None)
        if nq is None:
            if oa + ora > 0:
                hc, hs = _hlp_eff(old_tree, old_a, old_mal, old_r, old_hlp_cache, ocls, ofn)
                f = Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, ofn.lineno, f"deleted test '{oq}' (asserts={oa} raises={ora})", oq)
                dm = (oa, ora, os_, osk, ot, ousk, o_pm, _skip_dec_sig(ofn, ocls, old_a), (o_tot[0] + hc, o_tot[1], o_tot[2] + hs), o_csigs)
                fc_s = _fc_sig(ofn, ocls, old_a, old_r) if (osk > 0 and ousk == 0 and unmatched_new) else None
                del_items.append((oq, f, (path, f, osig, (*dm, same_pm_sig, fc_s) if (same_pm_sig is not None or fc_s is not None) else dm)))
            continue
        matched_new.add(nq); nfn, ncls = new_t[nq]
        if nq != oq: renames[f"<module>.{oq}"] = f"<module>.{nq}"
        if _fn_allows(nfn, reasoned): continue
        nseqs = _seqs(new_tree, new_a, new_seqs, new_cls_cache, ncls, new_mr0)
        if skip_env := (
            _stable_call_fixtures(ofn, nfn, old_a, new_a, sa_cache=sa_cache, sc_cache=sc_cache)
            | _with_patch_wrapped_assigns(new_tree, ofn, nfn, old_a, new_a, mr_skip=new_mr1, sa_cache=sa_cache, sc_cache=sc_cache)
            | _helper_poll_kw_assigns(old_tree, new_tree, ofn, nfn, old_a, new_a, old_helpers=old_helpers, new_helpers=new_helpers, mod_rb=mod_rb, mod_s=new_mod_stmts, sa_cache=sa_cache, sc_cache=sc_cache)
        ):
            old_vis.clear()
            oa, ora, os_, _, ow, osk, ot, o_eq, _, ousk, _, _, _ = _fn_metrics(ofn, ocls, old_a, old_r, skip_env, oseqs, old_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=old_std_blk_fn, std_aliases=old_std_a, raises_mut_fn=old_rmut_fn, is_tc=id(ocls) in old_tc, opt_dep_rb=old_mr1, os_cap_mut_fn=old_os_cap_fn, visited_out=old_vis)
        na, nra, ns, nsl, nw, nsk, nt, _, n_full, nusk, _, _, _ = _fn_metrics(nfn, ncls, new_a, reasoned, skip_env, nseqs, new_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=new_std_blk_fn, std_aliases=new_std_a, raises_mut_fn=new_rmut_fn, is_tc=id(ncls) in new_tc, opt_dep_rb=new_mr1, os_cap_mut_fn=new_os_cap_fn, visited_out=new_vis)
        if nsk > osk or nusk > ousk:
            if nusk > ousk:
                sk_sev, sk_msg = Severity.ERROR, (f"skip/xfail added: {osk} -> {nsk}" if nsk > osk else f"conditional skip escalated to unconditional skip: {ousk} -> {nusk}")
            else:
                sk_sev, sk_msg = cond_sk_sev, f"conditional skip added: {osk} -> {nsk}"
            out.append(Finding(RuleId.SKIP_ADDED, sk_sev, path, nfn.lineno, sk_msg, nq))
        if autouse_ruled_out and ocls is None and ncls is None and (na < oa or nra < ora or bool(os_ - ns) or nt > ot) and (split_xq := _find_verbatim_split(old_tree, new_tree, ofn, nfn, old_a, new_a, new_t, matched_new, used_split_new, reasoned, mod_skip, mod_star, new_seqs, new_cmut, autouse_ruled_out, split_pairs, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, std_blocked_fn=new_std_blk_fn, std_aliases=new_std_a, raises_mut_fn=new_rmut_fn)) is not None:
            used_split_new.add(split_xq); continue
        if na < oa:
            gained_vr = gained_match = 0
            if nra > ora and not new_rmut_fn() and not new_dyn_fn():
                old_vr, old_vm = _verified_raises_credits(ofn, ocls, old_a, is_tc=id(ocls) in old_tc, sc_cache=sc_cache, cb_cache=cb_cache, param_mut_fn=old_pmut_fn, dyn_ns_fn=old_dyn_fn)
                new_vr, new_vm = _verified_raises_credits(nfn, ncls, new_a, is_tc=id(ncls) in new_tc, sc_cache=sc_cache, cb_cache=cb_cache, param_mut_fn=new_pmut_fn, dyn_ns_fn=new_dyn_fn)
                gained_vr = max(0, min(nra - ora, new_vr - old_vr))
                gained_match = min(gained_vr, max(0, new_vm - old_vm))
            if gained_vr and na + gained_vr + gained_match >= oa:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nfn.lineno, f"assertions replaced with raises check: {oa} -> {na} (raises: {ora} -> {nra})", nq))
            elif (br_credit := _collapsed_if_else_credit(ofn, nfn)) > 0 and na + br_credit >= oa:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nfn.lineno, f"if/else assertion branch collapsed into unconditional check: {oa} -> {na}", nq))
            elif (eq_credit := _consolidated_eq_credit(old_tree, new_tree, ofn, nfn, oa, na, old_a, new_a, old_mr1, new_mr1, old_std_blk_fn(), old_dyn_fn(), new_dyn_fn(), sa_cache, sc_cache)) > 0 and na + eq_credit >= oa:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nfn.lineno, f"assertions consolidated into exact equality check: {oa} -> {na}", nq))
            else:
                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"assertions reduced: {oa} -> {na}", nq))
        if nra < ora: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"raises checks dropped: {ora} -> {nra}", nq))
        added_s, added_w, added_taut, weak_hit = ns - os_, nw - ow, nt > ot, False
        avail_add = Counter(added_s)
        added_s_nonlit = {o: nsl[s] for s in added_s for o in s[1] if o.startswith("E:")}
        unmatched_ms: list[_Sig] = []
        for ms in (os_ - ns).elements():
            if ms[0] == "eq" and "L:NoneType:None" in ms[1] and avail_add[("is", ms[1])] > 0:
                avail_add[("is", ms[1])] -= 1
                continue
            if ms[0] == "eq" and _is_implied_by_strong(o_eq.get(ms, []), n_full): continue
            unmatched_ms.append(ms)
        asym_ex: frozenset[str] | None = None
        list_ok: bool | None = None
        used_split_cls_new: set[int] = set()
        for ms in unmatched_ms:
            ops = {o for o in ms[1] if o.startswith("E:")} or set(ms[1])
            if hit_w := (ops & added_w.keys()):
                if asym_ex is None: asym_ex = _asym_extra(new_a, nfn)
                if list_ok is None: list_ok = bool(n_full) and _list_unshadowed(new_tree, nfn, new_a, new_mr0, new_std_blk_fn(), sc_cache)
                if (rw_s := _match_same_kind_rewrite(ms, hit_w, avail_add, asym_ex, n_full=n_full, list_ok=list_ok)) is not None:
                    avail_add[rw_s] -= 1
                    out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, nsl.get(rw_s, nfn.lineno), "expected value rewritten in assertion", nq))
                elif _is_split_cls_eq(ms, hit_w, o_eq.get(ms, []), ow, nw, old_tree, new_tree, ofn, nfn, old_a, new_a, old_mr1, new_mr1, old_std_blk_fn(), new_std_blk_fn(), old_dyn_fn(), new_dyn_fn(), na, oa, sa_cache, sc_cache, used_split_cls_new):
                    out.append(Finding(RuleId.ASSERTION_WEAKENED, cond_sk_sev, path, nfn.lineno, "equality split into isinstance and field checks", nq))
                else:
                    weak_hit = True
                    out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nfn.lineno, "assertion operator softened", nq))
            elif (hit := next((o for o in ops if o in added_s_nonlit), None)) is not None: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, added_s_nonlit[hit], "expected value rewritten in assertion", nq))
            elif added_taut and not weak_hit: weak_hit = True; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nfn.lineno, "tautological assertion added", nq))
            elif na >= oa: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nfn.lineno, "strong assertion removed or replaced", nq))
        if added_taut and not weak_hit: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nfn.lineno, "tautological assertion added", nq))
        out.extend(_scan_nested_tampering(path, nq, ofn, nfn, old_a, new_a, old_r, reasoned, old_vis, new_vis, old_cmut, new_cmut, cond_sk_sev, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, old_std_blk_fn=old_std_blk_fn, new_std_blk_fn=new_std_blk_fn, old_std_a=old_std_a, new_std_a=new_std_a, old_rmut_fn=old_rmut_fn, new_rmut_fn=new_rmut_fn, old_mr1=old_mr1, new_mr1=new_mr1, old_os_cap_fn=old_os_cap_fn, new_os_cap_fn=new_os_cap_fn, old_dyn_fn=old_dyn_fn, new_dyn_fn=new_dyn_fn, old_pmut_fn=old_pmut_fn, new_pmut_fn=new_pmut_fn, old_tree=old_tree, new_tree=new_tree, old_mr0=old_mr0, new_mr0=new_mr0))
    sup_del = _apply_allow_deleted([(oq, fn) for oq, fn, _ in del_items], new_ad, path=path)
    for _, fn, mv in del_items:
        if id(fn) not in sup_del: out.append(fn); del_moves.append(mv)
    for nq, (nfn, ncls) in new_t.items():
        if nq in matched_new or _fn_allows(nfn, reasoned): continue
        nm = _fn_metrics(nfn, ncls, new_a, reasoned, mod_seqs=_seqs(new_tree, new_a, new_seqs, new_cls_cache, ncls, new_mr0), cond_mut=new_cmut, sa_cache=sa_cache, sc_cache=sc_cache, bb_cache=bb_cache, cb_cache=cb_cache, raises_mut_fn=new_rmut_fn, is_tc=id(ncls) in new_tc, opt_dep_rb=new_mr1, os_cap_mut_fn=new_os_cap_fn)
        if (not mod_skip or same_pm_sig is not None) and nq not in used_split_new:
            hc, hs = _hlp_eff(new_tree, new_a, new_mal, reasoned, new_hlp_cache, ncls, nfn)
            am = (nm[0], nm[1], nm[2], nm[5], nm[6], nm[9], nm[11], _skip_dec_sig(nfn, ncls, new_a), (nm[10][0] + hc, nm[10][1], nm[10][2] + hs), nm[12])
            fc_s = _fc_sig(nfn, ncls, new_a, reasoned) if (nm[5] > 0 and nm[9] == 0 and del_moves) else None
            add_moves.append((path, nq, _fn_sig(nfn), (*am, same_pm_sig, fc_s) if (same_pm_sig is not None or fc_s is not None) else am))
        if nm[5] > 0:
            sk_sev, sk_msg = (Severity.ERROR, "skip/xfail added on new test") if nm[9] > 0 else (cond_sk_sev, "conditional skip added on new test")
            out.append(Finding(RuleId.SKIP_ADDED, sk_sev, path, nfn.lineno, sk_msg, nq))
    old_e: dict[_ExitKey, list[_ExitHit]] = {}; [old_e.setdefault((_remap_scope(sc, renames), cond, hd), []).extend(hs) for (sc, cond, hd), hs in _exit_zero_hits(old_tree, sc_cache=sc_cache).items()]
    for key, nhs in _exit_zero_hits(new_tree, sc_cache=sc_cache).items():
        ohs = list(old_e.get(key, ())); rem = [nh for nh in nhs if (i := next((j for j, oh in enumerate(ohs) if oh[1] == nh[1] and oh[2] == nh[2]), None)) is None or ohs.pop(i) is None]
        [out.append(Finding(RuleId.EXIT_ZERO_IN_TEST, Severity.ERROR, path, nh[0], "exit(0) added or moved in test file", key[0])) for nh in rem if (i := next((j for j, oh in enumerate(ohs) if not _moved(oh, nh)), None)) is None or ohs.pop(i) is None]
    if new_ad_bad:
        old_lines, new_lines = old_src.splitlines(), new_src.splitlines(); old_bad = Counter(old_lines[f.line - 1].strip() for f in old_ad_bad if 0 < f.line <= len(old_lines))
        for f in new_ad_bad:
            txt = new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else ""
            old_bad.__setitem__(txt, old_bad[txt] - 1) if old_bad[txt] > 0 else out.append(f)
    return out, del_moves, add_moves
_ASYM_NAMES = frozenset({"ANY", "approx"})
_ASYM_RE = re.compile(r"(?:id|attr)='(ANY|approx)'")
def _asym_cnt(sig: _Sig, extra_names: frozenset[str] = frozenset()) -> Counter[str]:
    out = Counter(m.group(1) for op in sig[1] for m in _ASYM_RE.finditer(op))
    for nm in extra_names:
        if nm in _ASYM_NAMES: continue
        tok = f"id='{nm}'"
        if cnt := sum(op.count(tok) for op in sig[1]): out[nm] += cnt
    return out
def _asym_extra(mod_a: dict[str, str], nfn: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    return frozenset(k for k, v in mod_a.items() if v.rsplit(".", 1)[-1] in _ASYM_NAMES) | frozenset(
        a.asname or a.name
        for n in ast.walk(nfn)
        if isinstance(n, ast.ImportFrom) and n.level == 0
        for a in n.names
        if a.name in _ASYM_NAMES
    )
def _list_wrap_arg(expr: ast.AST) -> ast.expr | None:
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "list" and len(expr.args) == 1 and not expr.keywords and not isinstance(expr.args[0], ast.Starred):
        return expr.args[0]
    return None
def _has_dyn_ns_or_builtins(root: ast.AST) -> bool:
    return any(_is_dyn_ns(n) or (isinstance(n, ast.Name) and n.id in (_DYN_NS_NAMES | {"__builtins__"})) or (isinstance(n, ast.Attribute) and n.attr == "__builtins__") or (isinstance(n, ast.alias) and (n.name == "builtins" or n.name.startswith("builtins.") or n.asname == "builtins")) or (isinstance(n, ast.ImportFrom) and (n.module == "builtins" or (n.module or "").startswith("builtins."))) for n in ast.walk(root))
def _list_unshadowed(new_tree: ast.Module, nfn: ast.FunctionDef | ast.AsyncFunctionDef, new_a: dict[str, str], mr0: tuple[bool, set[str]], std_blk: frozenset[str], sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None) -> bool:
    if mr0[0] or "list" in mr0[1] or "list" in new_a or "list" in std_blk or "builtins" in std_blk or "builtins.list" in std_blk: return False
    globs, nonlocs, locs = _cached_scope(nfn, sc_cache)
    if "list" in (globs | nonlocs | locs | _fn_args(nfn)): return False
    if any(
        (isinstance(n, ast.arg) and n.arg == "list")
        or (isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id == "list")
        or (isinstance(n, ast.alias) and (n.asname or n.name.split(".", 1)[0]) == "list")
        or (isinstance(n, _FN_CLS) and n.name == "list")
        or (isinstance(n, _GLOB_NONLOC) and "list" in n.names)
        or (isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name == "list")
        or (isinstance(n, ast.MatchMapping) and n.rest == "list")
        or (_TYPE_ALIAS and isinstance(n, _TYPE_ALIAS) and isinstance(n.name, ast.Name) and n.name.id == "list")
        for n in ast.walk(nfn)
    ):
        return False
    return not any(
        _is_dyn_ns(n)
        or (isinstance(n, ast.Name) and n.id in (_DYN_NS_NAMES | {"__builtins__"}))
        or (isinstance(n, ast.Constant) and n.value in ("builtins.list", "builtins"))
        or (isinstance(n, ast.alias) and (n.name == "builtins" or n.name.startswith("builtins.") or n.asname == "builtins"))
        or (isinstance(n, ast.ImportFrom) and (n.module == "builtins" or (n.module or "").startswith("builtins.")))
        for n in ast.walk(new_tree)
    )
def _match_same_kind_rewrite(ms: _Sig, hit_w: set[str], avail_add: Counter[_Sig], asym_extra: frozenset[str] = frozenset(), *, n_full: list[tuple[ast.expr, ast.expr]] = (), list_ok: bool = False) -> _Sig | None:  # type: ignore[assignment]
    if not hit_w: return None
    old_asym = _asym_cnt(ms, asym_extra)
    for cand, cnt in avail_add.items():
        if cnt > 0 and cand[0] == ms[0] and len(cand[1]) >= len(ms[1]) and len(set(cand[1])) == len(cand[1]) and hit_w <= set(cand[1]):
            if all(v <= old_asym[k] for k, v in _asym_cnt(cand, asym_extra).items()): return cand
    if list_ok and ms[0] == "eq":
        for nl, nr in n_full:
            l_arg, r_arg = _list_wrap_arg(nl), _list_wrap_arg(nr)
            if (l_arg is None) == (r_arg is None): continue
            arg, other = (l_arg, nr) if l_arg is not None else (r_arg, nl)
            if arg is None or not isinstance(other, ast.List): continue
            cand = _pair_sig("eq", nl, nr)
            if avail_add[cand] <= 0 or not all(v <= old_asym[k] for k, v in _asym_cnt(cand, asym_extra).items()): continue
            unwrapped = (sa, so) if (sa := _op_sig(arg)) <= (so := _op_sig(other)) else (so, sa)
            if unwrapped == ms[1] and hit_w <= set(unwrapped): return cand
    return None
_REGEX_PROBES = ("", " ", "a", "b", "0", "x", "1", "Z", "\n")
def _is_nontrivial_regex(pat: str) -> bool:
    if not isinstance(pat, str) or len(pat.strip()) < 2: return False
    esc = in_cls = False
    for ch in pat:
        if esc: esc = False; continue
        if ch == "\\": esc = True; continue
        if ch == "[" and not in_cls: in_cls = True
        elif ch == "]" and in_cls: in_cls = False
        elif ch == "|" and not in_cls: return False
    try: rx = re.compile(pat)
    except re.error: return False
    return all(rx.search(s) is None for s in _REGEX_PROBES)
def _param_regex_ok(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], *, cls_binds: set[str] | frozenset[str] = (), param_mut_fn=None) -> frozenset[str]:
    ok: set[str] = set(); seen: set[str] = set()
    decs = [*(cls_node.decorator_list if cls_node is not None else ()), *fn.decorator_list]
    for idx_d, d in enumerate(decs):
        if not (isinstance(d, ast.Call) and _resolve(d.func, mod_a) == "pytest.mark.parametrize"): continue
        in_cls_scope = cls_node is not None and idx_d >= len(cls_node.decorator_list)
        if (param_mut_fn is not None and param_mut_fn()) or (in_cls_scope and (ch := _chain(d.func)) and ch.split(".", 1)[0] in cls_binds): return frozenset()
        if len(d.args) != 2 or any(isinstance(a, ast.Starred) for a in d.args) or any(k.arg != "ids" for k in d.keywords): return frozenset()
        names, va = _param_argnames(d), d.args[1]
        if not names or not isinstance(va, (ast.List, ast.Tuple)) or not va.elts: return frozenset()
        dup = seen & set(names); ok -= dup; seen.update(names)
        rows: list[list[ast.expr]] = []
        for r in va.elts:
            if isinstance(r, ast.Call) and _resolve(r.func, mod_a) == "pytest.param":
                if (in_cls_scope and (rch := _chain(r.func)) and rch.split(".", 1)[0] in cls_binds) or any(isinstance(a, ast.Starred) for a in r.args) or any(k.arg != "id" for k in r.keywords): rows = []; break
                vals = r.args
            elif len(names) == 1: vals = [r]
            elif isinstance(r, (ast.List, ast.Tuple)): vals = r.elts
            else: rows = []; break
            if len(vals) != len(names): rows = []; break
            rows.append(vals)
        if not rows: ok -= set(names); continue
        for idx, nm in enumerate(names):
            if nm not in dup and all(isinstance(row[idx], ast.Constant) and isinstance(row[idx].value, str) and _is_nontrivial_regex(row[idx].value) for row in rows):
                ok.add(nm)
    return frozenset(ok)
_is_empty_for = lambda s: (isinstance(s.iter, (ast.List, ast.Tuple, ast.Set)) and not s.iter.elts) or (isinstance(s.iter, ast.Dict) and not s.iter.keys) or (isinstance(s.iter, ast.Constant) and isinstance(s.iter.value, (str, bytes)) and not s.iter.value)
def _has_exec_body(stmts: list[ast.stmt]) -> bool:
    for s in stmts:
        if isinstance(s, (ast.Pass, ast.Raise, *_FN, ast.ClassDef)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)): continue
        if isinstance(s, ast.If):
            if _has_exec_body(s.orelse if _bool_val(s.test, False) else s.body) or (not _bool_val(s.test, False) and not _bool_val(s.test, True) and _has_exec_body(s.orelse)): return True
            continue
        if isinstance(s, (ast.Try, ast.TryStar)):
            if _has_exec_body(s.orelse) or _has_exec_body(s.finalbody) or (not s.handlers and _has_exec_body(s.body)): return True
            continue
        if isinstance(s, ast.While) and _bool_val(s.test, False):
            if _has_exec_body(s.orelse): return True
            continue
        if isinstance(s, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            if _has_exec_body(s.orelse if isinstance(s, ast.For) and _is_empty_for(s) else s.body): return True
            continue
        return True
    return False
def _verified_raises_credits(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], *, is_tc: bool, sc_cache: dict[int, tuple[set[str], set[str], set[str]]] | None, cb_cache: dict[int, set[str]] | None, param_mut_fn=None, dyn_ns_fn=None) -> tuple[int, int]:
    if (dyn_ns_fn is not None and dyn_ns_fn()) or _has_dyn_ns_or_builtins(fn): return 0, 0
    fn_globs, fn_nonlocs, fn_locs = _cached_scope(fn, sc_cache); fn_args = _fn_args(fn)
    pos = [*fn.args.posonlyargs, *fn.args.args]
    is_static_or_cls = any((_resolve(d, mod_a) in ("staticmethod", "classmethod")) or ((_chain(d) or "").rsplit(".", 1)[-1] in ("staticmethod", "classmethod")) for d in fn.decorator_list)
    self_rebound = "self" in (fn_globs | fn_nonlocs | fn_locs) or any(isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and n.id == "self" for n in ast.walk(fn))
    allow_self_ar = bool(cls_node is not None and is_tc and not is_static_or_cls and pos and pos[0].arg == "self" and not self_rebound)
    if cls_node is None: cls_binds: set[str] = set()
    elif cb_cache is not None and (cb_hit := cb_cache.get(id(cls_node))) is not None: cls_binds = cb_hit
    else: cls_binds = set().union(*(_block_binds(st) for st in cls_node.body))
    fn_a = dict(mod_a); _pop_fn_args(fn_a, fn); fn_rebound: set[str] = set()
    def _scan_rebound(stmts: list[ast.stmt]) -> None:
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)):
                fn_rebound.add(s.name)
                for n in ast.walk(s):
                    if isinstance(n, _GLOB_NONLOC): fn_rebound.update(n.names)
                continue
            for n in ast.walk(s):
                if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)): fn_rebound.add(n.id)
                elif isinstance(n, ast.NamedExpr): fn_rebound.add(n.target.id)
                elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name: fn_rebound.add(n.name)
                elif isinstance(n, ast.MatchMapping) and n.rest: fn_rebound.add(n.rest)
                elif isinstance(n, ast.alias) and n.name != "*": fn_rebound.add(n.asname or n.name.split(".", 1)[0])
    _scan_rebound(fn.body)
    cal_a = {**fn_a, **{k: "" for k in fn_rebound}}; param_ok = _param_regex_ok(fn, cls_node, mod_a, cls_binds=cls_binds, param_mut_fn=param_mut_fn); vr = vm = 0
    def _match_ok(call: ast.Call, is_rx: bool, is_pytest: bool, is_callable: bool) -> bool:
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        if is_rx: mexpr = call.args[1] if len(call.args) >= 2 else kw.get("expected_regex")
        elif is_pytest and not is_callable and len(call.args) <= 1: mexpr = kw.get("match")
        else: return False
        if mexpr is None: return False
        if isinstance(mexpr, ast.Constant) and isinstance(mexpr.value, str): return _is_nontrivial_regex(mexpr.value)
        return isinstance(mexpr, ast.Name) and mexpr.id in param_ok and mexpr.id in fn_args and mexpr.id not in (fn_rebound | fn_globs | fn_nonlocs)
    def _check_call(call: ast.Call, *, is_callable: bool) -> tuple[bool, bool]:
        if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords): return False, False
        ch, res = _resolve_or_self(call.func, cal_a)
        is_pytest = res == "pytest.raises"
        is_rx, is_ar = ch == "self.assertRaisesRegex" and res == ch, ch == "self.assertRaises" and res == ch
        if not (is_pytest or ((is_ar or is_rx) and allow_self_ar and ch.split(".", 1)[1] not in cls_binds)): return False, False
        exc = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "expected_exception"), None)
        if exc is None or (isinstance(exc, ast.Constant) and exc.value is None): return False, False
        return True, _match_ok(call, is_rx, is_pytest, is_callable)
    def _walk(stmts: list[ast.stmt]) -> None:
        nonlocal vr, vm
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)): continue
            if isinstance(s, (ast.Return, ast.Raise, ast.Break, ast.Continue)): break
            if isinstance(s, (ast.With, ast.AsyncWith)):
                credited = False
                if _has_exec_body(s.body):
                    for it in s.items:
                        if isinstance(it.context_expr, ast.Call):
                            ok, mok = _check_call(it.context_expr, is_callable=False)
                            if ok: vr += 1; vm += int(mok); credited = True
                if not credited: _walk(s.body)
            elif isinstance(s, (ast.Expr, ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Call) and bool(_is_callable_raises(s.value, cal_a)):
                ok, mok = _check_call(s.value, is_callable=True)
                if ok: vr += 1; vm += int(mok)
            elif isinstance(s, ast.If):
                if _bool_val(s.test, False): _walk(s.orelse)
                elif _bool_val(s.test, True): _walk(s.body)
                else: _walk(s.body); _walk(s.orelse)
            elif isinstance(s, (ast.Try, ast.TryStar)):
                if not s.handlers: _walk(s.body); _walk(s.orelse)
                _walk(s.finalbody)
            elif isinstance(s, ast.While) and _bool_val(s.test, False): _walk(s.orelse)
            elif isinstance(s, ast.For) and _is_empty_for(s): _walk(s.orelse)
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)): _walk(s.body); _walk(s.orelse)
            elif isinstance(s, ast.Match): [_walk(mc.body) for mc in s.cases]
    _walk(fn.body); return vr, vm
def scan_python_tampering(path: str, old_src: str, new_src: str, *, preset: str = "standard") -> list[Finding]:
    """Flag deleted tests/assertions, added skips, softened/rewritten checks, and exit(0)."""
    return _scan_python_tampering_moves(path, old_src, new_src, preset=preset)[0]
