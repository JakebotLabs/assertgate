"""Deterministic Python AST rules for src/ test-env backdoors and silent excepts."""
from __future__ import annotations
import ast
from collections import Counter
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _chain, _parse, _scan_allows
from assertgate.rules.python_tampering import _fn_sig, _remap_scope

_TEST_ENV_VARS = frozenset({"PYTEST_CURRENT_TEST", "PYTEST_VERSION"})
_BROAD_EXCEPTS = frozenset({"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"})
_ENV_GET_CALLS, _ENV_MAP_ROOTS = frozenset({"os.getenv", "os.getenvb"}), frozenset({"os.environ", "os.environb"})
_FN_NODES, _Hit, _Key, _Map = (ast.FunctionDef, ast.AsyncFunctionDef), tuple[int, int, str], tuple[str, str, str], dict[str, str]

def _const_str(node: ast.AST, c: _Map) -> str | None:
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else (node.value.decode("utf-8", "ignore") if isinstance(node.value, bytes) else None)
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load): return c.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left, c), _const_str(node.right, c)
        return (left + right) if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str): parts.append(v.value)
            elif isinstance(v, ast.FormattedValue) and not v.format_spec and v.conversion == -1 and (cv := _const_str(v.value, c)) is not None: parts.append(cv)
            else: return None
        return "".join(parts)
    return None

def _resolve(node: ast.AST, a: _Map, c: _Map) -> str | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and a.get(node.func.id, node.func.id) in {"getattr", "builtins.getattr"}:
        return f"{base}.{attr}" if len(node.args) in {2, 3} and (attr := _const_str(node.args[1], c)) and (base := _resolve(node.args[0], a, c)) else None
    if isinstance(node, ast.Attribute): return f"{base}.{node.attr}" if (base := _resolve(node.value, a, c)) else None
    if (ch := _chain(node)) is None: return None
    head, *rest = ch.split(".")
    return None if (mapped := a.get(head, head)) == "" else ".".join([mapped, *rest])

def _is_env_map(node: ast.AST, a: _Map, c: _Map, allow_keys: bool = False) -> tuple[bool, bool]:
    if isinstance(node, ast.NamedExpr): return _is_env_map(node.value, a, c, allow_keys)
    if isinstance(node, ast.Call):
        res = _resolve(node.func, a, c)
        if res in {"dict", "builtins.dict"} and len(node.args) == 1 and not node.keywords: return (_is_env_map(node.args[0], a, c)[0], True)
        if isinstance(node.func, ast.Attribute) and not node.args and not node.keywords:
            if node.func.attr == "copy": return (_is_env_map(node.func.value, a, c)[0], True)
            if allow_keys and node.func.attr == "keys": return _is_env_map(node.func.value, a, c)
        return False, False
    res = _resolve(node, a, c)
    return (True, False) if res in _ENV_MAP_ROOTS else ((True, True) if res and res.endswith("#copy") else (False, False))

def _broad_exc_name(node: ast.expr | None, a: _Map, c: _Map) -> str | None:
    if node is None: return "bare"
    if isinstance(node, ast.Tuple): return next((found for elt in node.elts if (found := _broad_exc_name(elt, a, c)) is not None), None)
    return res.rsplit(".", 1)[-1] if (res := _resolve(node, a, c)) in _BROAD_EXCEPTS else None

def _is_noop_body(stmts: list[ast.stmt]) -> bool:
    return bool(stmts) and all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in stmts)

def _shadow(name: str, a: _Map, c: _Map, val: str = "") -> None:
    a[name] = val; c.pop(name, None)

def _bind_args(args: ast.arguments, a: _Map, c: _Map) -> None:
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if arg is not None: _shadow(arg.arg, a, c)

def _bind_target(target: ast.AST, a: _Map, c: _Map, value: ast.AST | None = None, aug_add: bool = False) -> None:
    if isinstance(target, ast.Name):
        # Evaluate RHS before clearing target so `os = os.environ` and `k += "TEST"` keep prior bindings.
        env_info = _is_env_map(value, a, c) if value is not None and not aug_add else (False, False)
        cv = (_const_str(ast.BinOp(ast.Name(target.id, ast.Load()), ast.Add(), value), c) if aug_add else _const_str(value, c)) if value is not None else None
        _shadow(target.id, a, c, ("os.environ#copy" if env_info[1] else "os.environ") if env_info[0] else "")
        if cv is not None: c[target.id] = cv
        return
    for n in ast.walk(target):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): _shadow(n.id, a, c)

def _merge_maps(base: _Map, branches: list[_Map], keep_imports: bool = False) -> _Map:
    out = dict(base)
    for k in (set().union(*branches) if branches else set()):
        vals = {b.get(k, base.get(k)) for b in branches}
        if len(vals) == 1: out.pop(k, None) if (v := next(iter(vals))) is None else out.__setitem__(k, v)
        elif keep_imports:
            ne = {v for v in vals if v}
            out[k] = next(iter(ne)) if len(ne) == 1 and next(iter(ne)) != base.get(k) else ("" if k in out else out.get(k, ""))
        else: out.pop(k, None)
    return out

def _collect_hits(tree: ast.Module) -> tuple[dict[_Key, list[_Hit]], dict[str, tuple[str, str, str, str]]]:
    hits: dict[_Key, list[_Hit]] = {}; fns: dict[str, tuple[str, str, str, str]] = {}
    def add(scope: str, kind: str, detail: str, node: ast.AST, msg: str, end_line: int | None = None) -> None:
        ln = getattr(node, "lineno", 1); hits.setdefault((scope, kind, detail), []).append((ln, end_line or getattr(node, "end_lineno", ln) or ln, msg))
    def check_env_call(node: ast.Call, scope: str, c: _Map) -> None:
        key_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
        if key_node is not None and (var := _const_str(key_node, c)) in _TEST_ENV_VARS: add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
    def scan_expr(node: ast.AST, scope: str, a: _Map, c: _Map, stmt_expr: bool = False) -> None:
        if isinstance(node, ast.Call):
            if _resolve(node.func, a, c) in _ENV_GET_CALLS: check_env_call(node, scope, c)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "pop"}:
                is_env, is_copy = _is_env_map(node.func.value, a, c)
                if is_env and not (stmt_expr and is_copy and node.func.attr == "pop"): check_env_call(node, scope, c)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            if _is_env_map(node.value, a, c)[0] and (var := _const_str(node.slice, c)) in _TEST_ENV_VARS: add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
        elif isinstance(node, ast.Compare):
            scan_expr(node.left, scope, a, c); left = node.left
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)) and _is_env_map(comp, a, c, allow_keys=True)[0] and (var := _const_str(left, c)) in _TEST_ENV_VARS:
                    add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
                scan_expr(comp, scope, a, c); left = comp
            return
        elif isinstance(node, ast.Lambda):
            la, lc = dict(a), dict(c); _bind_args(node.args, la, lc); return scan_expr(node.body, scope, la, lc)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            ca, cc = dict(a), dict(c)
            for gen in node.generators:
                scan_expr(gen.iter, scope, ca, cc); _bind_target(gen.target, ca, cc)
                for cond in gen.ifs: scan_expr(cond, scope, ca, cc)
            for ch in (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,): scan_expr(ch, scope, ca, cc)
            return
        elif isinstance(node, ast.NamedExpr):
            scan_expr(node.value, scope, a, c); return _bind_target(node.target, a, c, node.value)
        for ch in ast.iter_child_nodes(node): scan_expr(ch, scope, a, c)
    def scan_stmts(stmts: list[ast.stmt], scope: str, aliases: _Map, consts: _Map) -> tuple[_Map, _Map]:
        a, c = dict(aliases), dict(consts)
        for s in stmts:
            if isinstance(s, ast.Import):
                for imp in s.names: k = imp.asname or imp.name.split(".", 1)[0]; _shadow(k, a, c, imp.name if imp.asname else k)
            elif isinstance(s, ast.ImportFrom) and s.module and s.level == 0:
                for imp in s.names:
                    if imp.name != "*": _shadow(imp.asname or imp.name, a, c, f"{s.module}.{imp.name}")
            elif isinstance(s, ast.Assign):
                scan_expr(s.value, scope, a, c)
                env_info, cv = _is_env_map(s.value, a, c), _const_str(s.value, c)
                for t in s.targets:
                    if isinstance(t, ast.Name):
                        _shadow(t.id, a, c, ("os.environ#copy" if env_info[1] else "os.environ") if env_info[0] else "")
                        if cv is not None: c[t.id] = cv
                    else: _bind_target(t, a, c)
            elif isinstance(s, ast.AnnAssign):
                if s.value is not None: scan_expr(s.value, scope, a, c)
                if s.value is not None or (isinstance(s.target, ast.Name) and s.target.id not in a): _bind_target(s.target, a, c, s.value)
            elif isinstance(s, ast.AugAssign): scan_expr(s.value, scope, a, c); _bind_target(s.target, a, c, s.value, aug_add=isinstance(s.op, ast.Add))
            elif isinstance(s, ast.Delete):
                for t in s.targets:
                    if isinstance(t, ast.Name): a.pop(t.id, None); c.pop(t.id, None)
            elif isinstance(s, ast.Expr): scan_expr(s.value, scope, a, c, stmt_expr=True)
            elif isinstance(s, _FN_NODES):
                qname = f"{scope}.{s.name}"; fns[qname] = _fn_sig(s)
                for d in (*s.decorator_list, *s.args.defaults, *(x for x in s.args.kw_defaults if x is not None)): scan_expr(d, scope, a, c)
                fa, fc = dict(a), dict(c); _bind_args(s.args, fa, fc); scan_stmts(s.body, qname, fa, fc); _shadow(s.name, a, c)
            elif isinstance(s, ast.ClassDef):
                for d in (*s.decorator_list, *s.bases): scan_expr(d, scope, a, c)
                scan_stmts(s.body, f"{scope}.{s.name}", a, c); _shadow(s.name, a, c)
            elif isinstance(s, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                scan_expr(s.iter if isinstance(s, (ast.For, ast.AsyncFor)) else s.test, scope, a, c); la, lc = dict(a), dict(c)
                if isinstance(s, (ast.For, ast.AsyncFor)): _bind_target(s.target, la, lc)
                ba, bc = scan_stmts(s.body, scope, la, lc); ea, ec = scan_stmts(s.orelse, scope, a, c)
                a, c = _merge_maps(a, [ba, ea], keep_imports=True), _merge_maps(c, [bc, ec])
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                for item in s.items:
                    scan_expr(item.context_expr, scope, a, c)
                    if item.optional_vars is not None: _bind_target(item.optional_vars, a, c)
                a, c = scan_stmts(s.body, scope, a, c)
            elif isinstance(s, (ast.Try, ast.TryStar)):
                ba, bc = scan_stmts(s.body, scope, a, c); ma, mc = [ba], [bc]
                for h in s.handlers:
                    if h.type is not None: scan_expr(h.type, scope, a, c)
                    if (kind := _broad_exc_name(h.type, a, c)) is not None and _is_noop_body(h.body):
                        msg = "bare except: pass swallowing added in src" if kind == "bare" else f"broad except {kind}: pass swallowing added in src"
                        add(scope, "except", kind, h, msg, end_line=h.body[-1].end_lineno or h.body[-1].lineno)
                    ha, hc = dict(a), dict(c)
                    if h.name: _shadow(h.name, ha, hc)
                    ha, hc = scan_stmts(h.body, scope, ha, hc); ma.append(ha); mc.append(hc)
                if s.orelse: ea, ec = scan_stmts(s.orelse, scope, ba, bc); ma.append(ea); mc.append(ec)
                a, c = _merge_maps(a, ma, keep_imports=True), _merge_maps(c, mc)
                if s.finalbody: a, c = scan_stmts(s.finalbody, scope, a, c)
            elif isinstance(s, ast.Match):
                scan_expr(s.subject, scope, a, c); ma, mc = [], []
                for case in s.cases:
                    ca, cc = dict(a), dict(c)
                    for pn in ast.walk(case.pattern):
                        if nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)): _shadow(nm, ca, cc)
                    if case.guard is not None: scan_expr(case.guard, scope, ca, cc)
                    ca, cc = scan_stmts(case.body, scope, ca, cc); ma.append(ca); mc.append(cc)
                a, c = _merge_maps(a, ma, keep_imports=True), _merge_maps(c, mc)
            else:
                for ch in ast.iter_child_nodes(s):
                    if isinstance(ch, ast.expr): scan_expr(ch, scope, a, c)
        return a, c
    scan_stmts(tree.body, "<module>", {}, {}); return hits, fns

def scan_python_src_backdoors(path: str, old_src: str, new_src: str) -> list[Finding]:
    """Flag newly added test-env probes and bare/broad silent excepts in src Python files."""
    old_tree, new_tree = _parse(old_src, path), _parse(new_src, path)
    old_un, old_r = _scan_allows(old_tree, old_src, path); new_un, new_r = _scan_allows(new_tree, new_src, path)
    old_hits, old_fns = _collect_hits(old_tree); new_hits, new_fns = _collect_hits(new_tree)
    unmatched: dict[tuple[str, str, str, str], list[str]] = {}
    [unmatched.setdefault(sig, []).append(qname) for qname, sig in new_fns.items() if qname not in old_fns]
    renames = {q: b.pop(0) for q, sig in old_fns.items() if q not in new_fns and (b := unmatched.get(sig))}
    old_unallowed: Counter[_Key] = Counter()
    for (scope, kind, detail), items in old_hits.items():
        old_unallowed[(_remap_scope(scope, renames), kind, detail)] += sum(1 for it in items if not any(it[0] <= ln <= it[1] for ln in old_r))
    out: list[Finding] = []
    for key, items in new_hits.items():
        unallowed = [it for it in items if not any(it[0] <= ln <= it[1] for ln in new_r)]
        if (delta := len(unallowed) - old_unallowed[key]) > 0:
            out.extend(Finding(RuleId.SRC_TEST_BACKDOOR, Severity.ERROR, path, ln, msg, key[0]) for ln, _end, msg in unallowed[-delta:])
    old_lines, new_lines = old_src.splitlines(), new_src.splitlines()
    old_allow_text = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    for f in new_un:
        txt = new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else ""
        if old_allow_text[txt] > 0: old_allow_text[txt] -= 1
        else: out.append(f)
    return out
