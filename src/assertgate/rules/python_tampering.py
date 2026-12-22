"""Deterministic Python AST rules for test tampering and exit(0) evasions."""

from __future__ import annotations

import ast
from collections import Counter

from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _RAISES_SUFFIXES, _chain, _fn_allows, _parse, _scan_allows

_SKIP_DECORATORS = frozenset({"pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail", "unittest.skip", "unittest.skipIf", "unittest.skipUnless", "unittest.expectedFailure"})
_SKIP_CALLS = frozenset({"pytest.skip", "pytest.xfail"})
_EXIT_ZERO_CALLS = frozenset({"sys.exit", "os._exit", "exit", "quit", "builtins.exit", "builtins.quit"})
_STRONG_UNITTEST = frozenset({"assertEqual", "assertEquals", "assertIs", "assertIsNone", "assertDictEqual", "assertListEqual", "assertTupleEqual", "assertSetEqual", "assertSequenceEqual", "assertMultiLineEqual", "assertCountEqual", "assertItemsEqual"})
_WEAK_UNITTEST = frozenset({"assertIn", "assertNotIn", "assertNotEqual", "assertNotEquals", "assertIsNot", "assertIsNotNone", "assertTrue", "assertFalse", "assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual", "assertRegex", "assertRegexpMatches", "assertAlmostEqual", "assertAlmostEquals", "assertNotAlmostEqual", "assertNotAlmostEquals"})
_LITERAL_NODES = (ast.Constant, ast.UnaryOp, ast.Tuple, ast.List, ast.Dict, ast.Set)
_COMPOUND = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.TryStar, ast.Match)
_FN = (ast.FunctionDef, ast.AsyncFunctionDef)
_Sig = tuple[str, tuple[str, str]]

def _bind(aliases: dict[str, str], target: ast.AST | None) -> dict[str, str]:
    return aliases if target is None else {**aliases, **{n.id: "" for n in ast.walk(target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}}
def _apply_alias(aliases: dict[str, str], stmt: ast.stmt) -> None:
    if isinstance(stmt, ast.Import):
        for a in stmt.names: aliases[a.asname or a.name.split(".", 1)[0]] = a.name if a.asname else a.name.split(".", 1)[0]
    elif isinstance(stmt, ast.ImportFrom) and stmt.module and stmt.level == 0:
        for a in stmt.names:
            if a.name != "*": aliases[a.asname or a.name] = f"{stmt.module}.{a.name}"
    elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        for t in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]): aliases.update(_bind({}, t))
    elif isinstance(stmt, (*_FN, ast.ClassDef)): aliases[stmt.name] = ""
def _pop_fn_args(aliases: dict[str, str], fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg):
        if arg is not None: aliases[arg.arg] = ""
def _resolve(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if (ch := _chain(node)) is None: return None
    head, *rest = ch.split(".")
    return None if (mapped := aliases.get(head, head)) == "" else ".".join([mapped, *rest])
def _resolve_or_self(node: ast.AST, aliases: dict[str, str]) -> tuple[str | None, str | None]:
    ch = _chain(node); return (ch, ch) if (ch and ch.startswith("self.")) else (ch, _resolve(node, aliases))
def _const_key(node: ast.AST) -> str | None:
    if not isinstance(node, _LITERAL_NODES): return None
    try: val = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError): return None
    return f"{type(val).__name__}:{val!r}"
def _op_sig(node: ast.AST) -> str:
    return f"L:{ck}" if (ck := _const_key(node)) is not None else f"E:{ast.dump(node)}"
def _pair_sig(kind: str, a: ast.AST, b: ast.AST) -> _Sig:
    sa, sb = _op_sig(a), _op_sig(b); return (kind, (sa, sb) if sa <= sb else (sb, sa))
def _expr_ops(expr: ast.AST) -> list[str]:
    if isinstance(expr, ast.Compare): return [_op_sig(x) for x in (expr.left, *expr.comparators)]
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not): return _expr_ops(expr.operand)
    if isinstance(expr, ast.BoolOp): return [o for v in expr.values for o in _expr_ops(v)]
    if isinstance(expr, ast.Call): return [_op_sig(x) for x in (*expr.args, *([expr.func.value] if isinstance(expr.func, ast.Attribute) else []))]
    return [_op_sig(expr)]
def _is_zero_exit(call: ast.Call, aliases: dict[str, str]) -> bool:
    if call.keywords or _resolve(call.func, aliases) not in _EXIT_ZERO_CALLS: return False
    if not call.args: return True
    if len(call.args) != 1 or not isinstance(call.args[0], ast.Constant): return False
    v = call.args[0].value; return v is None or v is False or (isinstance(v, int) and not isinstance(v, bool) and v == 0)
def _skip_hits(expr: ast.AST, aliases: dict[str, str]) -> int:
    return sum(1 for n in ast.walk(expr) if not isinstance(n, ast.Call) and isinstance(n, (ast.Attribute, ast.Name)) and _resolve(n, aliases) in _SKIP_DECORATORS)
def _case_aliases(base: dict[str, str], pat: ast.pattern) -> dict[str, str]:
    ca = dict(base)
    for pn in ast.walk(pat):
        if nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)): ca[nm] = ""
    return ca
def _cls_skip_hits(cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int]) -> int:
    if not cls_node or not cls_node.decorator_list: return 0
    if any((cls_node.decorator_list[-1].end_lineno or cls_node.decorator_list[-1].lineno) < ln <= cls_node.lineno for ln in reasoned): return 0
    return sum(_skip_hits(d, mod_a) for d in cls_node.decorator_list if not any(d.lineno <= ln <= (d.end_lineno or d.lineno) for ln in reasoned))
def _iter_tests(tree: ast.Module) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]]:
    out: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]] = {}; tc: set[str] = set(); aliases: dict[str, str] = {}
    for n in tree.body:
        if isinstance(n, _FN) and n.name.startswith("test_"): out[n.name] = (n, None)
        elif isinstance(n, ast.ClassDef):
            is_tc = any((isinstance(b, ast.Name) and b.id in tc) or bool((r := _resolve(b, aliases)) and r.rsplit(".", 1)[-1].endswith("TestCase")) for b in n.bases)
            (tc.add if is_tc else tc.discard)(n.name)
            for c in n.body:
                if isinstance(c, _FN) and c.name.startswith("test" if is_tc else "test_"): out[f"{n.name}.{c.name}"] = (c, n)
        _apply_alias(aliases, n)
    return out
def _is_callable_raises(call: ast.Call, aliases: dict[str, str]) -> bool | None:
    res = _resolve_or_self(call.func, aliases)[1]
    if not res or (leaf := res.rsplit(".", 1)[-1]) not in _RAISES_SUFFIXES: return None
    idx = 2 if leaf.endswith("Regex") else 1
    return len(call.args) > idx and not (isinstance(call.args[idx], ast.Constant) and call.args[idx].value is None)

def _fn_metrics(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int]):
    fn_a = dict(mod_a); _pop_fn_args(fn_a, fn)
    asserts = raises = 0; strong: Counter[_Sig] = Counter(); strong_lines: dict[_Sig, int] = {}; weak: Counter[str] = Counter()
    skips = sum(_skip_hits(d, mod_a) for d in fn.decorator_list) + _cls_skip_hits(cls_node, mod_a, reasoned)
    def add_s(sig: _Sig, ln: int) -> None: strong[sig] += 1; strong_lines.setdefault(sig, ln)
    def walk(stmts: list[ast.stmt], base: dict[str, str]) -> None:
        nonlocal asserts, raises, skips
        aliases = dict(base)
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)): _apply_alias(aliases, s); continue
            if isinstance(s, ast.Assert):
                asserts += 1
                if isinstance(s.test, ast.Compare) and len(s.test.ops) == 1 and isinstance(s.test.ops[0], (ast.Eq, ast.Is)):
                    add_s(_pair_sig("eq" if isinstance(s.test.ops[0], ast.Eq) else "is", s.test.left, s.test.comparators[0]), s.lineno)
                else: weak.update(_expr_ops(s.test))
            elif isinstance(s, (ast.For, ast.AsyncFor)): walk(s.body, _bind(aliases, s.target)); walk(s.orelse, aliases)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                wa = aliases
                for it in s.items:
                    if isinstance(it.context_expr, ast.Call) and (r := _resolve_or_self(it.context_expr.func, wa)[1]) and r.rsplit(".", 1)[-1] in _RAISES_SUFFIXES: raises += 1
                    wa = _bind(wa, it.optional_vars)
                walk(s.body, wa)
            elif isinstance(s, ast.Raise) and s.exc is not None:
                if _resolve(s.exc.func if isinstance(s.exc, ast.Call) else s.exc, aliases) == "unittest.SkipTest": skips += 1
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
                call = s.value; ch, res = _resolve_or_self(call.func, aliases)
                if res in _SKIP_CALLS or ch == "self.skipTest": skips += 1
                elif (cr := _is_callable_raises(call, aliases)) is not None: raises += int(cr)
                elif ch and ch.startswith("self.assert") and res:
                    leaf = res.rsplit(".", 1)[-1]; asserts += 1
                    if leaf in _STRONG_UNITTEST:
                        kw = {k.arg: k.value for k in call.keywords if k.arg}
                        a0 = call.args[0] if call.args else kw.get("first", kw.get("obj"))
                        a1 = ast.Constant(None) if leaf == "assertIsNone" else (call.args[1] if len(call.args) > 1 else kw.get("second"))
                        if a0 is not None and a1 is not None:
                            add_s(_pair_sig("eq" if leaf in {"assertEqual", "assertEquals"} else ("is" if leaf in {"assertIs", "assertIsNone"} else leaf), a0, a1), s.lineno)
                    elif leaf in _WEAK_UNITTEST:
                        for a in (*call.args[:2], *(k.value for k in call.keywords if k.arg and k.arg not in {"msg", "places", "delta"})): weak.update(_expr_ops(a))
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                if isinstance(s.value, ast.Call) and _is_callable_raises(s.value, aliases): raises += 1
                _apply_alias(aliases, s)
            elif isinstance(s, _COMPOUND):
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): walk(sub, aliases)
                for h in getattr(s, "handlers", ()): walk(h.body, {**aliases, h.name: ""} if h.name else aliases)
                for mc in getattr(s, "cases", ()): walk(mc.body, _case_aliases(aliases, mc.pattern))
            else: _apply_alias(aliases, s)
    walk(fn.body, fn_a); return asserts, raises, strong, strong_lines, weak, skips

def _exit_zero_hits(tree: ast.Module) -> dict[str, list[int]]:
    hits: dict[str, list[int]] = {}
    def walk_expr(sc: str, expr: ast.AST, aliases: dict[str, str]) -> None:
        hits.setdefault(sc, []).extend(n.lineno for n in ast.walk(expr) if isinstance(n, ast.Call) and _is_zero_exit(n, aliases))
    def scan(sc: str, stmts: list[ast.stmt], base: dict[str, str]) -> None:
        aliases = dict(base)
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)):
                _apply_alias(aliases, s); sub_a = dict(aliases)
                if not isinstance(s, ast.ClassDef): _pop_fn_args(sub_a, s)
                scan(f"{sc}.{s.name}", s.body, sub_a)
            elif isinstance(s, (ast.For, ast.AsyncFor)): walk_expr(sc, s.iter, aliases); scan(sc, s.body, _bind(aliases, s.target)); scan(sc, s.orelse, aliases)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                wa = aliases
                for it in s.items: walk_expr(sc, it.context_expr, wa); wa = _bind(wa, it.optional_vars)
                scan(sc, s.body, wa)
            elif isinstance(s, _COMPOUND):
                for ex in (getattr(s, "test", None), getattr(s, "subject", None)):
                    if isinstance(ex, ast.AST): walk_expr(sc, ex, aliases)
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): scan(sc, sub, aliases)
                for h in getattr(s, "handlers", ()): scan(sc, h.body, {**aliases, h.name: ""} if h.name else aliases)
                for mc in getattr(s, "cases", ()):
                    ca = _case_aliases(aliases, mc.pattern)
                    if mc.guard is not None: walk_expr(sc, mc.guard, ca)
                    scan(sc, mc.body, ca)
            else: walk_expr(sc, s, aliases); _apply_alias(aliases, s)
    scan("<module>", tree.body, {}); return {k: v for k, v in hits.items() if v}

def _remap_scope(scope: str, renames: dict[str, str]) -> str:
    cur = scope
    while cur not in renames and "." in cur: cur = cur.rsplit(".", 1)[0]
    return renames[cur] + scope[len(cur):] if cur in renames else scope
def _fn_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str, str, str]:
    return (type(fn).__name__, ast.dump(fn.args), ast.dump(fn.returns) if fn.returns else "", ast.dump(ast.Module(body=fn.body, type_ignores=[])))

def scan_python_tampering(path: str, old_src: str, new_src: str) -> list[Finding]:
    """Flag deleted tests/assertions, added skips, softened/rewritten checks, and exit(0)."""
    old_tree, new_tree = _parse(old_src, path), _parse(new_src, path)
    old_a: dict[str, str] = {}; new_a: dict[str, str] = {}
    for s in old_tree.body: _apply_alias(old_a, s)
    for s in new_tree.body: _apply_alias(new_a, s)
    old_r, reasoned = _scan_allows(old_tree, old_src, path)[1], _scan_allows(new_tree, new_src, path)[1]
    old_t, new_t = _iter_tests(old_tree), _iter_tests(new_tree)
    unmatched_new: dict[tuple[str, str, str, str], list[str]] = {}
    for nq, (nfn, _) in new_t.items():
        if nq not in old_t: unmatched_new.setdefault(_fn_sig(nfn), []).append(nq)
    out: list[Finding] = []; matched_new = {q for q in old_t if q in new_t}; renames: dict[str, str] = {}
    for oq, (ofn, ocls) in old_t.items():
        oa, ora, os_, _, ow, osk = _fn_metrics(ofn, ocls, old_a, old_r)
        nq = oq if oq in new_t else (b.pop(0) if (b := unmatched_new.get(_fn_sig(ofn))) else None)
        if nq is None:
            if oa + ora > 0: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, ofn.lineno, f"deleted test '{oq}' (asserts={oa} raises={ora})", oq))
            continue
        matched_new.add(nq); nfn, ncls = new_t[nq]
        if nq != oq: renames[f"<module>.{oq}"] = f"<module>.{nq}"
        if _fn_allows(nfn, reasoned): continue
        na, nra, ns, nsl, nw, nsk = _fn_metrics(nfn, ncls, new_a, reasoned)
        if na < oa: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"assertions reduced: {oa} -> {na}", nq))
        if nra < ora: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"raises checks dropped: {ora} -> {nra}", nq))
        if nsk > osk: out.append(Finding(RuleId.SKIP_ADDED, Severity.ERROR, path, nfn.lineno, f"skip/xfail added: {osk} -> {nsk}", nq))
        added_s, added_w = ns - os_, nw - ow
        added_s_nonlit = {o: nsl[s] for s in added_s for o in s[1] if o.startswith("E:")}
        for ms in os_ - ns:
            if ms[0] == "eq" and "L:NoneType:None" in ms[1] and added_s[("is", ms[1])] > 0: continue
            ops = {o for o in ms[1] if o.startswith("E:")} or set(ms[1])
            if ops & added_w.keys(): out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nfn.lineno, "assertion operator softened", nq))
            elif (hit := next((o for o in ops if o in added_s_nonlit), None)) is not None: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, added_s_nonlit[hit], "expected value rewritten in assertion", nq))
            elif na >= oa: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, "strong assertion removed or replaced", nq))
    for nq, (nfn, ncls) in new_t.items():
        if nq not in matched_new and not _fn_allows(nfn, reasoned) and _fn_metrics(nfn, ncls, new_a, reasoned)[5] > 0:
            out.append(Finding(RuleId.SKIP_ADDED, Severity.ERROR, path, nfn.lineno, "skip/xfail added on new test", nq))
    old_e: Counter[str] = Counter()
    for sc, ls in _exit_zero_hits(old_tree).items(): old_e[_remap_scope(sc, renames)] += len(ls)
    for sc, ls in _exit_zero_hits(new_tree).items():
        out.extend(Finding(RuleId.EXIT_ZERO_IN_TEST, Severity.ERROR, path, ln, "exit(0) added in test file", sc) for ln in ls[old_e[sc]:])
    return out
