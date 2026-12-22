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
_WEAK_OPS = (ast.In, ast.NotIn, ast.NotEq, ast.IsNot, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_LITERAL_NODES = (ast.Constant, ast.UnaryOp, ast.Tuple, ast.List, ast.Dict, ast.Set)
_COMPOUND = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.TryStar, ast.Match)
_FN = (ast.FunctionDef, ast.AsyncFunctionDef)

def _apply_alias(aliases: dict[str, str], stmt: ast.stmt) -> None:
    if isinstance(stmt, ast.Import):
        for a in stmt.names: aliases[a.asname or a.name.split(".", 1)[0]] = a.name if a.asname else a.name.split(".", 1)[0]
    elif isinstance(stmt, ast.ImportFrom) and stmt.module and stmt.level == 0:
        for a in stmt.names:
            if a.name != "*": aliases[a.asname or a.name] = f"{stmt.module}.{a.name}"
    elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        for t in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]):
            if isinstance(t, ast.Name): aliases[t.id] = ""
    elif isinstance(stmt, (*_FN, ast.ClassDef)):
        aliases[stmt.name] = ""

def _pop_fn_args(aliases: dict[str, str], fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg):
        if arg is not None: aliases[arg.arg] = ""

def _resolve(node: ast.AST, aliases: dict[str, str]) -> str | None:
    ch = _chain(node)
    if ch is None: return None
    head, *rest = ch.split(".")
    mapped = aliases.get(head, head)
    return None if mapped == "" else ".".join([mapped, *rest])

def _resolve_or_self(node: ast.AST, aliases: dict[str, str]) -> tuple[str | None, str | None]:
    ch = _chain(node)
    return (ch, ch) if (ch and ch.startswith("self.")) else (ch, _resolve(node, aliases))

def _const_key(node: ast.AST) -> str | None:
    if not isinstance(node, _LITERAL_NODES): return None
    try: val = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError): return None
    return f"{type(val).__name__}:{val!r}"

def _is_zero_exit(call: ast.Call, aliases: dict[str, str]) -> bool:
    if call.keywords or _resolve(call.func, aliases) not in _EXIT_ZERO_CALLS: return False
    if not call.args: return True
    if len(call.args) != 1 or not isinstance(call.args[0], ast.Constant): return False
    v = call.args[0].value
    return v is None or v is False or (isinstance(v, int) and not isinstance(v, bool) and v == 0)

def _skip_hits(expr: ast.AST, aliases: dict[str, str]) -> int:
    return sum(1 for n in ast.walk(expr) if not isinstance(n, ast.Call) and isinstance(n, (ast.Attribute, ast.Name)) and _resolve(n, aliases) in _SKIP_DECORATORS)

def _case_aliases(base: dict[str, str], pat: ast.pattern) -> dict[str, str]:
    ca = dict(base)
    for pn in ast.walk(pat):
        nm = getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)
        if nm: ca[nm] = ""
    return ca

def _cls_skip_hits(cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int]) -> int:
    if not cls_node or not cls_node.decorator_list: return 0
    last_end = cls_node.decorator_list[-1].end_lineno or cls_node.decorator_list[-1].lineno
    if any(last_end < ln <= cls_node.lineno for ln in reasoned): return 0
    return sum(_skip_hits(d, mod_a) for d in cls_node.decorator_list if not any(d.lineno <= ln <= (d.end_lineno or d.lineno) for ln in reasoned))

def _iter_tests(tree: ast.Module) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]]:
    out: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]] = {}
    tc: set[str] = set(); aliases: dict[str, str] = {}
    for n in tree.body:
        if isinstance(n, _FN) and n.name.startswith("test_"): out[n.name] = (n, None)
        elif isinstance(n, ast.ClassDef):
            is_tc = any((isinstance(b, ast.Name) and b.id in tc) or bool((r := _resolve(b, aliases)) and r.rsplit(".", 1)[-1].endswith("TestCase")) for b in n.bases)
            (tc.add if is_tc else tc.discard)(n.name)
            pfx = "test" if is_tc else "test_"
            for c in n.body:
                if isinstance(c, _FN) and c.name.startswith(pfx): out[f"{n.name}.{c.name}"] = (c, n)
        _apply_alias(aliases, n)
    return out

def _is_callable_raises(call: ast.Call, aliases: dict[str, str]) -> bool | None:
    res = _resolve_or_self(call.func, aliases)[1]
    if not res or (leaf := res.rsplit(".", 1)[-1]) not in _RAISES_SUFFIXES: return None
    idx = 2 if leaf.endswith("Regex") else 1
    return len(call.args) > idx and not (isinstance(call.args[idx], ast.Constant) and call.args[idx].value is None)

def _fn_metrics(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls_node: ast.ClassDef | None, mod_a: dict[str, str], reasoned: set[int]):
    fn_a = dict(mod_a); _pop_fn_args(fn_a, fn)
    asserts = raises = strong = weak = 0
    lits: dict[str, Counter[str]] = {}; lit_lines: dict[tuple[str, str], int] = {}
    skips = sum(_skip_hits(d, mod_a) for d in fn.decorator_list) + _cls_skip_hits(cls_node, mod_a, reasoned)

    def rec_eq(lhs: ast.AST, rhs: ast.AST, lineno: int) -> None:
        lk, rk = _const_key(lhs), _const_key(rhs)
        if (lk is None) == (rk is None): return
        subj, key = ast.dump(rhs if lk is not None else lhs), (lk if lk is not None else rk)
        lits.setdefault(subj, Counter())[key] += 1  # type: ignore[index]
        lit_lines.setdefault((subj, key), lineno)  # type: ignore[arg-type]

    def walk(stmts: list[ast.stmt], base: dict[str, str]) -> None:
        nonlocal asserts, raises, strong, weak, skips
        aliases = dict(base)
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)): _apply_alias(aliases, s); continue
            if isinstance(s, ast.Assert):
                asserts += 1
                if isinstance(s.test, ast.Compare) and len(s.test.ops) == 1:
                    op = s.test.ops[0]
                    if isinstance(op, (ast.Eq, ast.Is)):
                        strong += 1
                        if isinstance(op, ast.Eq): rec_eq(s.test.left, s.test.comparators[0], s.lineno)
                    elif isinstance(op, _WEAK_OPS): weak += 1
                else: weak += 1
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                raises += sum(1 for it in s.items if isinstance(it.context_expr, ast.Call) and (r := _resolve_or_self(it.context_expr.func, aliases)[1]) and r.rsplit(".", 1)[-1] in _RAISES_SUFFIXES)
                walk(s.body, aliases)
            elif isinstance(s, ast.Raise) and s.exc is not None:
                if _resolve(s.exc.func if isinstance(s.exc, ast.Call) else s.exc, aliases) == "unittest.SkipTest": skips += 1
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
                call = s.value; ch, res = _resolve_or_self(call.func, aliases)
                if res in _SKIP_CALLS or ch == "self.skipTest": skips += 1
                elif (cr := _is_callable_raises(call, aliases)) is not None: raises += int(cr)
                elif ch and ch.startswith("self.assert") and res:
                    leaf = res.rsplit(".", 1)[-1]
                    asserts += 1
                    if leaf in _STRONG_UNITTEST:
                        strong += 1
                        if leaf in {"assertEqual", "assertEquals"}:
                            kw = {k.arg: k.value for k in call.keywords if k.arg}
                            a0 = call.args[0] if call.args else kw.get("first")
                            a1 = call.args[1] if len(call.args) > 1 else kw.get("second")
                            if a0 is not None and a1 is not None: rec_eq(a0, a1, s.lineno)
                    elif leaf in _WEAK_UNITTEST: weak += 1
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                if isinstance(s.value, ast.Call) and _is_callable_raises(s.value, aliases): raises += 1
                _apply_alias(aliases, s)
            elif isinstance(s, _COMPOUND):
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): walk(sub, aliases)
                for h in getattr(s, "handlers", ()): walk(h.body, aliases)
                for mc in getattr(s, "cases", ()): walk(mc.body, _case_aliases(aliases, mc.pattern))
            else:
                _apply_alias(aliases, s)

    walk(fn.body, fn_a)
    return asserts, raises, strong, weak, skips, lits, lit_lines

def _exit_zero_hits(tree: ast.Module) -> dict[str, list[int]]:
    hits: dict[str, list[int]] = {}
    def walk_expr(scope: str, expr: ast.AST, aliases: dict[str, str]) -> None:
        hits.setdefault(scope, []).extend(n.lineno for n in ast.walk(expr) if isinstance(n, ast.Call) and _is_zero_exit(n, aliases))
    def scan(scope: str, stmts: list[ast.stmt], base: dict[str, str]) -> None:
        aliases = dict(base)
        for s in stmts:
            if isinstance(s, (*_FN, ast.ClassDef)):
                _apply_alias(aliases, s); sub_a = dict(aliases)
                if not isinstance(s, ast.ClassDef): _pop_fn_args(sub_a, s)
                scan(f"{scope}.{s.name}", s.body, sub_a)
            elif isinstance(s, _COMPOUND):
                for ex in (getattr(s, "test", None), getattr(s, "iter", None), getattr(s, "subject", None), *(it.context_expr for it in getattr(s, "items", ()))):
                    if isinstance(ex, ast.AST): walk_expr(scope, ex, aliases)
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): scan(scope, sub, aliases)
                for h in getattr(s, "handlers", ()): scan(scope, h.body, aliases)
                for mc in getattr(s, "cases", ()):
                    ca = _case_aliases(aliases, mc.pattern)
                    if mc.guard is not None: walk_expr(scope, mc.guard, ca)
                    scan(scope, mc.body, ca)
            else:
                walk_expr(scope, s, aliases); _apply_alias(aliases, s)
    scan("<module>", tree.body, {})
    return {k: v for k, v in hits.items() if v}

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
    out: list[Finding] = []; matched_new = {q for q in old_t if q in new_t}
    for oq, (ofn, ocls) in old_t.items():
        oa, ora, os_, ow, osk, olits, _ = _fn_metrics(ofn, ocls, old_a, old_r)
        nq = oq if oq in new_t else (b.pop(0) if (b := unmatched_new.get(_fn_sig(ofn))) else None)
        if nq is None:
            if oa + ora > 0: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, ofn.lineno, f"deleted test '{oq}' (asserts={oa} raises={ora})", oq))
            continue
        matched_new.add(nq); nfn, ncls = new_t[nq]
        if _fn_allows(nfn, reasoned): continue
        na, nra, ns, nw, nsk, nlits, nlines = _fn_metrics(nfn, ncls, new_a, reasoned)
        if na < oa: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"assertions reduced: {oa} -> {na}", nq))
        if nra < ora: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nfn.lineno, f"raises checks dropped: {ora} -> {nra}", nq))
        if nsk > osk: out.append(Finding(RuleId.SKIP_ADDED, Severity.ERROR, path, nfn.lineno, f"skip/xfail added: {osk} -> {nsk}", nq))
        if ns < os_ and nw > ow: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nfn.lineno, f"assertion operator softened: strong {os_}->{ns}, weak {ow}->{nw}", nq))
        for subj, oc in olits.items():
            if (nc := nlits.get(subj)) and (oc - nc) and (nc - oc):
                out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nlines.get((subj, next(iter((nc - oc).keys()))), nfn.lineno), "expected literal rewritten in assertion", nq))
    for nq, (nfn, ncls) in new_t.items():
        if nq not in matched_new and not _fn_allows(nfn, reasoned) and _fn_metrics(nfn, ncls, new_a, reasoned)[4] > 0:
            out.append(Finding(RuleId.SKIP_ADDED, Severity.ERROR, path, nfn.lineno, "skip/xfail added on new test", nq))
    old_e, new_e = _exit_zero_hits(old_tree), _exit_zero_hits(new_tree)
    for scope, lines in new_e.items():
        out.extend(Finding(RuleId.EXIT_ZERO_IN_TEST, Severity.ERROR, path, ln, "exit(0) added in test file", scope) for ln in lines[len(old_e.get(scope, ())):])
    return out
