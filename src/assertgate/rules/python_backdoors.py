"""Deterministic Python AST rules for src/ test-env backdoors and silent excepts."""
from __future__ import annotations
import ast
from collections import Counter
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _chain, _parse, _scan_allows
from assertgate.rules.python_tampering import _fn_scope_info, _remap_scope
_TEST_ENV_VARS = frozenset({"PYTEST_CURRENT_TEST", "PYTEST_VERSION"})
_BROAD_EXCEPTS = frozenset({"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"})
_ENV_GET_CALLS, _ENV_MAP_ROOTS, _BUILTINS = frozenset({"os.getenv", "os.getenvb"}), frozenset({"os.environ", "os.environb"}), frozenset({"Exception", "BaseException", "dict", "getattr"})
_TRACKED_ALIASES, _FN_NODES, _Hit, _Key, _Map = _ENV_MAP_ROOTS | _ENV_GET_CALLS | _BROAD_EXCEPTS | {"os", "builtins"}, (ast.FunctionDef, ast.AsyncFunctionDef), tuple[int, int, str], tuple[str, str, str], dict[str, str]
_arg_names = lambda args: {x.arg for x in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if x is not None}
_is_noop_body, _bind_args = (lambda stmts: bool(stmts) and all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in stmts)), (lambda args, a, c: [_shadow(arg, a, c) for arg in _arg_names(args)])
def _free_loads(stmts: list[ast.stmt], exc_types: list[ast.expr] | tuple[ast.expr, ...], finalbody: list[ast.stmt] = ()) -> set[str] | None:
    loads: set[str] = set()
    def walk_e(node: ast.AST, b: set[str] | frozenset[str]) -> None:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in b: loads.add(node.id)
        elif isinstance(node, ast.Lambda):
            [walk_e(d, b) for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x is not None))]
            walk_e(node.body, b | _arg_names(node.args))
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            ex = set(b)
            for g in node.generators:
                walk_e(g.iter, ex); walk_e(g.target, ex)
                ex.update(n.id for n in ast.walk(g.target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
                [walk_e(fl, ex) for fl in g.ifs]
            [walk_e(getattr(node, k), ex) for k in ("elt", "key", "value") if hasattr(node, k)]
        else: [walk_e(ch, b) for ch in ast.iter_child_nodes(node)]
    def walk_s(body: list[ast.stmt], b: set[str], cls_outer: set[str] | None = None) -> bool:
        for st in body:
            if isinstance(st, (ast.Global, ast.Nonlocal)) or (isinstance(st, ast.ImportFrom) and any(a.name == "*" for a in st.names)): return False
            if isinstance(st, ast.Import): b.update(a.asname or a.name.split(".", 1)[0] for a in st.names)
            elif isinstance(st, ast.ImportFrom): b.update(a.asname or a.name for a in st.names)
            elif isinstance(st, (ast.Assign, ast.AnnAssign)):
                if isinstance(st, ast.AnnAssign): walk_e(st.annotation, b)
                if st.value is not None: walk_e(st.value, b)
                tgts = st.targets if isinstance(st, ast.Assign) else (st.target,)
                for tgt in tgts: walk_e(tgt, b)
                if st.value is not None:
                    for tgt in tgts: b.update(n.id for n in ast.walk(tgt) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
            elif isinstance(st, ast.AugAssign):
                walk_e(st.value, b); walk_e(st.target, b)
                if isinstance(st.target, ast.Name) and st.target.id not in b: loads.add(st.target.id)
            elif isinstance(st, ast.Delete):
                for tgt in st.targets:
                    walk_e(tgt, b)
                    for n in ast.walk(tgt):
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del): b.discard(n.id)
            elif isinstance(st, (*_FN_NODES, ast.ClassDef)):
                [walk_e(ch, b) for ch in (st.decorator_list if isinstance(st, _FN_NODES) else (*st.decorator_list, *st.bases, *(k.value for k in st.keywords)))]
                if isinstance(st, _FN_NODES):
                    [walk_e(d, b) for d in (*st.args.defaults, *(x for x in st.args.kw_defaults if x is not None), *(a.annotation for a in (*st.args.posonlyargs, *st.args.args, *st.args.kwonlyargs, st.args.vararg, st.args.kwarg) if a and a.annotation), *([st.returns] if st.returns else ()))]
                base = cls_outer if (isinstance(st, _FN_NODES) and cls_outer is not None) else b
                inner = set(base) | (_arg_names(st.args) if isinstance(st, _FN_NODES) else set())
                if not walk_s(st.body, inner, set(b) if isinstance(st, ast.ClassDef) else None): return False
                b.add(st.name)
            elif isinstance(st, ast.If):
                walk_e(st.test, b)
                if not walk_s(st.body, set(b)) or not walk_s(st.orelse, set(b)): return False
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                is_f = isinstance(st, (ast.For, ast.AsyncFor)); walk_e(st.iter if is_f else st.test, b); bl = set(b)
                if is_f: walk_e(st.target, b); bl.update(n.id for n in ast.walk(st.target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
                if not walk_s(st.body, bl) or not walk_s(st.orelse, set(b)): return False
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                bw = set(b)
                for it in st.items:
                    walk_e(it.context_expr, bw)
                    if it.optional_vars is not None: walk_e(it.optional_vars, bw); bw.update(n.id for n in ast.walk(it.optional_vars) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
                if not walk_s(st.body, bw): return False
            elif isinstance(st, (ast.Try, ast.TryStar)):
                bt = set(b)
                if not walk_s(st.body, bt): return False
                for hd in st.handlers:
                    if hd.type is not None: walk_e(hd.type, b)
                    if not walk_s(hd.body, set(b) | ({hd.name} if hd.name else set())): return False
                if (st.orelse and not walk_s(st.orelse, set(bt))) or (st.finalbody and not walk_s(st.finalbody, set(b))): return False
            elif isinstance(st, ast.Match):
                walk_e(st.subject, b)
                for mc in st.cases:
                    for pn in ast.walk(mc.pattern):
                        if isinstance(pn, ast.MatchValue): walk_e(pn.value, b)
                        elif isinstance(pn, ast.MatchClass): walk_e(pn.cls, b)
                        elif isinstance(pn, ast.MatchMapping): [walk_e(k, b) for k in pn.keys]
                    bm = b | {nm for pn in ast.walk(mc.pattern) if (nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)))}
                    if mc.guard is not None: walk_e(mc.guard, bm)
                    if not walk_s(mc.body, bm): return False
            else: [walk_e(ch, b) for ch in ast.iter_child_nodes(st) if isinstance(ch, ast.expr)]
        return True
    if not walk_s(stmts, set()) or (finalbody and not walk_s(list(finalbody), set())): return None
    for et in exc_types: walk_e(et, set())
    return loads
def _exc_move_sig(scope: str, cls_recv: tuple[str, str] | None, fn_bound: frozenset[str], try_node: ast.Try | ast.TryStar, h_idx: int, kind: str, ta: _Map, tc: _Map, in_cls: bool = False) -> tuple | None:
    if in_cls or "." not in scope: return None
    parent = scope.rsplit(".", 1)[0]; h = try_node.handlers[h_idx]
    if (free := _free_loads([*try_node.body, *try_node.orelse], [hd.type for hd in try_node.handlers[:h_idx + 1] if hd.type is not None], try_node.finalbody)) is None: return None
    recv_ok = cls_recv[1] if cls_recv is not None and cls_recv[0] == parent else None
    if any(nm in fn_bound and nm != recv_ok for nm in free): return None
    return (parent, recv_ok if recv_ok in free else None, kind, type(try_node).__name__, h.name, tuple(ast.dump(x) for x in try_node.body), ast.dump(h.type) if h.type is not None else "", tuple(ast.dump(x) for x in h.body), tuple(ast.dump(hd.type) if hd.type is not None else "" for hd in try_node.handlers[:h_idx]), tuple(ast.dump(x) for x in try_node.orelse), tuple(ast.dump(x) for x in try_node.finalbody), tuple(sorted((nm, ta.get(nm), tc.get(nm)) for nm in free)))
def _const_str(node: ast.AST, c: _Map) -> str | None:
    if isinstance(node, ast.NamedExpr): return _const_str(node.value, c)
    if isinstance(node, ast.Constant): return node.value if isinstance(node.value, str) else (node.value.decode("utf-8", "ignore") if isinstance(node.value, bytes) else None)
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load): return c.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left, c), _const_str(node.right, c)
        return (left + right) if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        parts = [v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else (_const_str(v.value, c) if isinstance(v, ast.FormattedValue) and not v.format_spec and v.conversion == -1 else None) for v in node.values]
        return "".join(parts) if all(p is not None for p in parts) else None
    return None
def _resolve(node: ast.AST, a: _Map, c: _Map) -> str | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and a.get(node.func.id, node.func.id) in {"getattr", "builtins.getattr"}:
        return f"{base}.{attr}" if len(node.args) in {2, 3} and (attr := _const_str(node.args[1], c)) and (base := _resolve(node.args[0], a, c)) else None
    if isinstance(node, ast.Attribute): return f"{base}.{node.attr}" if (base := _resolve(node.value, a, c)) else None
    if (ch := _chain(node)) is None: return None
    head, *rest = ch.split("."); return None if (mapped := a.get(head, head if head in _BUILTINS else "")) == "" else ".".join([mapped, *rest])
def _is_env_map(node: ast.AST, a: _Map, c: _Map, allow_keys: bool = False) -> tuple[bool, bool]:
    if isinstance(node, ast.NamedExpr): return _is_env_map(node.value, a, c, allow_keys)
    if isinstance(node, ast.Call):
        if _resolve(node.func, a, c) in {"dict", "builtins.dict"} and len(node.args) == 1 and not node.keywords: return (_is_env_map(node.args[0], a, c)[0], True)
        if isinstance(node.func, ast.Attribute) and not node.args and not node.keywords:
            if node.func.attr == "copy": return (_is_env_map(node.func.value, a, c)[0], True)
            if allow_keys and node.func.attr == "keys": return _is_env_map(node.func.value, a, c)
    res = _resolve(node, a, c); return (True, False) if res in _ENV_MAP_ROOTS else ((True, True) if res and res.endswith("#copy") else (False, False))
def _broad_exc_name(node: ast.expr | None, a: _Map, c: _Map) -> str | None:
    if node is None: return "bare"
    if isinstance(node, ast.Tuple): return next((found for elt in node.elts if (found := _broad_exc_name(elt, a, c)) is not None), None)
    return res.rsplit(".", 1)[-1] if (res := _resolve(node, a, c)) in _BROAD_EXCEPTS else None
def _norm_dump(node: ast.AST, sn: str | None, recv: str | None) -> str:
    if not recv and isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id == sn: return "Name(\x00s)"
    if recv and isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and node.attr == sn and isinstance(node.value, ast.Name) and node.value.id == recv: return f"Attr({recv},\x00s)"
    if isinstance(node, (ast.Lambda, *_FN_NODES)):
        sh = _arg_names(node.args) | (set() if isinstance(node, ast.Lambda) else _fn_scope_info(node)[2])
        ns, nr = (None if sn in sh else sn), (None if recv in sh else recv)
        defs = ",".join(_norm_dump(d, sn, recv) for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x is not None)))
        if isinstance(node, ast.Lambda): return f"Lambda({ast.dump(node.args)},{defs},{_norm_dump(node.body, ns, nr)})"
        decs = ",".join(_norm_dump(d, sn, recv) for d in node.decorator_list)
        return f"{type(node).__name__}({node.name},{decs},{ast.dump(node.args)},{defs},{ast.dump(node.returns) if node.returns else ''},{','.join(_norm_dump(s, ns, nr) for s in node.body)})"
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        ns, nr, parts = sn, recv, []
        for g in node.generators:
            it = _norm_dump(g.iter, ns, nr); bound = {n.id for n in ast.walk(g.target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
            ns, nr = (None if ns in bound else ns), (None if nr in bound else nr); parts.append(f"G({ast.dump(g.target)},{it},{','.join(_norm_dump(c, ns, nr) for c in g.ifs)},{g.is_async})")
        return f"{type(node).__name__}({','.join(parts)},{','.join(_norm_dump(e, ns, nr) for e in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)))})"
    return f"{type(node).__name__}(" + ",".join(f"{k}=[{','.join(_norm_dump(x, sn, recv) if isinstance(x, ast.AST) else repr(x) for x in v)}]" if isinstance(v, list) else f"{k}={_norm_dump(v, sn, recv) if isinstance(v, ast.AST) else repr(v)}" for k, v in ast.iter_fields(node)) + ")"
def _norm_fn_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, in_cls: bool) -> tuple[str, str, str, str]:
    first = (fn.args.posonlyargs or fn.args.args or [None])[0]
    recv = first.arg if in_cls and first is not None and not any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in fn.decorator_list) else None
    sn = fn.name if (in_cls and recv) or (not in_cls and fn.name not in _arg_names(fn.args) and fn.name not in _fn_scope_info(fn)[2]) else None
    return (type(fn).__name__, ast.dump(fn.args), ast.dump(fn.returns) if fn.returns else "", ",".join(_norm_dump(s, sn, recv) for s in fn.body))
def _shadow(name: str, a: _Map, c: _Map, val: str = "") -> None: a[name] = val; c.pop(name, None)
def _val_alias(value: ast.AST, a: _Map, c: _Map) -> str:
    if (env_info := _is_env_map(value, a, c))[0]: return "os.environ#copy" if env_info[1] else "os.environ"
    return res if (res := _resolve(value, a, c)) in _TRACKED_ALIASES else ""
def _bind_target(target: ast.AST, a: _Map, c: _Map, value: ast.AST | None = None, aug_add: bool = False) -> None:
    if isinstance(target, ast.Name):
        # Evaluate RHS before clearing target so `os = os.environ` and `k += "TEST"` keep prior bindings.
        val = _val_alias(value, a, c) if value is not None and not aug_add else ""
        cv = (_const_str(ast.BinOp(ast.Name(target.id, ast.Load()), ast.Add(), value), c) if aug_add else _const_str(value, c)) if value is not None else None
        _shadow(target.id, a, c, val); (c.__setitem__(target.id, cv) if cv is not None else None); return
    [_shadow(n.id, a, c) for n in ast.walk(target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
def _del_name(nm: str, a: _Map, c: _Map, in_fn: bool, globs: frozenset[str], ce: tuple | None) -> None:
    c.pop(nm, None)
    if nm not in globs and in_fn: a[nm] = ""; return
    if ce is not None and nm not in globs and nm in ce[1]: a[nm] = ce[1][nm]; return
    a.pop(nm, None) if nm in _BUILTINS else a.__setitem__(nm, "")
def _add_ne(ne: dict[str, str | frozenset[str]], k: str, v: str) -> None:
    if (prev := ne.get(k)) is None or prev == "": ne[k] = v
    elif isinstance(prev, frozenset):
        if v not in prev: ne[k] = prev | {v}
    elif prev != v: ne[k] = frozenset((prev, v))
def _merge_ne(ne: dict[str, str | frozenset[str]], k: str, src: str | frozenset[str]) -> None:
    if not src: ne.setdefault(k, "")
    elif isinstance(src, str): _add_ne(ne, k, src)
    else:
        for v in src: _add_ne(ne, k, v)
def _resolve_import_key(base: _Map, k: str, ne: set[str] | frozenset[str] | str, has_none: bool) -> str | None:
    if not ne: return None if (has_none and k in _BUILTINS) else ""
    if isinstance(ne, str): return ne
    if len(ne) == 1: return next(iter(ne))
    if "os.environ" in ne: return "os.environ"
    bv = base.get(k)
    return bv if bv in ne else ""
def _diff_keys(b0: _Map, rest: list[_Map]) -> set[str]:
    dk: set[str] = set(); b0_items = b0.items()
    for b in rest:
        if b is not b0 and b != b0: dk.update(k for k, _ in (b0_items ^ b.items()))
    return dk
def _merge_maps(base: _Map, branches: list[_Map], keep_imports: bool = False) -> _Map:
    if not branches: return dict(base)
    b0, rest = branches[0], branches[1:]
    if not rest or not (dk := _diff_keys(b0, rest)): return dict(b0)
    out = dict(b0)
    if not keep_imports:
        for k in dk: out.pop(k, None)
        return out
    for k in dk:
        ne: set[str] = set(); has_none = False
        for b in branches:
            if (v := b.get(k)) is None: has_none = True
            elif v: ne.add(v)
        if (rv := _resolve_import_key(base, k, ne, has_none)) is None: out.pop(k, None)
        else: out[k] = rv
    return out
def _new_snaps() -> list:
    return [False, {}, set(), None, None]
def _push_snaps(sn: list, a: _Map, c: _Map) -> None:
    if not sn[0]:
        sn[0] = True; sn[1] = dict(a); sn[2] = set(_BUILTINS - a.keys()); sn[3] = dict(c); sn[4] = dict(a); return
    prev_a = sn[4]
    if a != prev_a:
        a_seen, b_none = sn[1], sn[2]
        for k, _ in (prev_a.items() ^ a.items()):
            if (v := a.get(k)) is None:
                if k in _BUILTINS: b_none.add(k)
            elif v: _add_ne(a_seen, k, v)
            else: a_seen.setdefault(k, "")
        sn[4] = dict(a)
    c_acc = sn[3]
    if c_acc and c != c_acc:
        for k in _diff_keys(c_acc, [c]): c_acc.pop(k, None)
def _extend_snaps(dst: list, src: list) -> None:
    if not src[0]: return
    if not dst[0]:
        dst[0] = True; dst[1] = dict(src[1]); dst[2] = set(src[2]); dst[3] = dict(src[3]); dst[4] = dict(src[4]); return
    d_seen, d_none = dst[1], dst[2]
    d_none.update(src[2])
    for k, sv in src[1].items(): _merge_ne(d_seen, k, sv)
    d_none.update(_BUILTINS - d_seen.keys())
    if dst[3] and src[3] != dst[3]:
        for k in _diff_keys(dst[3], [src[3]]): dst[3].pop(k, None)
def _merge_with_snaps(base_a: _Map, base_c: _Map, extra_a: list[_Map], extra_c: list[_Map], sn: list) -> tuple[_Map, _Map]:
    if not sn[0]: return _merge_maps(base_a, extra_a, keep_imports=True), _merge_maps(base_c, extra_c)
    s_seen, s_none = sn[1], sn[2]; a0 = extra_a[0]
    dk = _diff_keys(a0, extra_a[1:])
    if s_seen != a0: dk.update(k for k, _ in (s_seen.items() ^ a0.items()))
    if s_none: dk.update(s_none)
    out_a = dict(a0)
    for k in dk:
        ne: str | set[str] = ""
        has_none = k in s_none
        if (sv := s_seen.get(k)) is None:
            if k in _BUILTINS: has_none = True
        elif sv: ne = set(sv) if isinstance(sv, frozenset) else sv
        for b in extra_a:
            if (v := b.get(k)) is None: has_none = True
            elif v:
                if not ne: ne = v
                elif isinstance(ne, set): ne.add(v)
                elif ne != v: ne = {ne, v}
        if (rv := _resolve_import_key(base_a, k, ne, has_none)) is None: out_a.pop(k, None)
        else: out_a[k] = rv
    return out_a, _merge_maps(base_c, [*extra_c, sn[3]])
def _collect_hits(tree: ast.Module) -> tuple[dict[_Key, list[_Hit]], dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]], dict[_Key, list[tuple | None]]]:
    hits: dict[_Key, dict[int, _Hit]] = {}; sigs: dict[_Key, dict[int, tuple | None]] = {}; fns: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] = {}; mod_state: list[_Map] = [{}, {}]
    def add(scope: str, kind: str, detail: str, node: ast.AST, msg: str, end_line: int | None = None, sig: tuple | None = None) -> None:
        ln = getattr(node, "lineno", 1); key = (scope, kind, detail)
        hits.setdefault(key, {})[id(node)] = (ln, end_line or getattr(node, "end_lineno", ln) or ln, msg)
        sigs.setdefault(key, {})[id(node)] = sig
    def add_pend(tgt: list, node: ast.AST, qname: str, da: _Map, dc: _Map) -> None:
        if (i := next((j for j, p in enumerate(tgt) if p[0] is node), None)) is not None: tgt[i] = (node, qname, {**{k: v for k, v in tgt[i][2].items() if k in da or k not in _BUILTINS}, **{k: v for k, v in da.items() if v}}, tgt[i][3]); return
        tgt.append((node, qname, da, dc))
    def check_env_call(node: ast.Call, scope: str, c: _Map) -> None:
        key_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
        if key_node is not None and (var := _const_str(key_node, c)) in _TEST_ENV_VARS: add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
    def scan_expr(node: ast.AST, scope: str, a: _Map, c: _Map, stmt_expr: bool = False, pend: list | None = None, cls_encl: tuple | None = None, defer: bool = True, wt: tuple[tuple[_Map, _Map], ...] = (), fp: bool = True) -> None:
        se = lambda ch, ca=a, cc=c, st=False, p=pend, ce=cls_encl, d=defer, w=wt, f=fp: scan_expr(ch, scope, ca, cc, st, p, ce, d, w, f)
        if isinstance(node, ast.Call):
            if _resolve(node.func, a, c) in _ENV_GET_CALLS: check_env_call(node, scope, c)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "pop"}:
                is_env, is_copy = _is_env_map(node.func.value, a, c)
                if is_env and not (stmt_expr and is_copy and node.func.attr == "pop"): check_env_call(node, scope, c)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            if _is_env_map(node.value, a, c)[0] and (var := _const_str(node.slice, c)) in _TEST_ENV_VARS: add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
        elif isinstance(node, ast.Compare):
            se(node.left); left = node.left
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)) and _is_env_map(comp, a, c, allow_keys=True)[0] and (var := _const_str(left, c)) in _TEST_ENV_VARS: add(scope, "env", var, node, f"test-environment probe '{var}' added in src")
                se(comp); left = comp
            return
        elif isinstance(node, ast.Lambda):
            [se(d) for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x is not None))]
            if defer and (cls_encl is not None or pend is not None):
                tgt, da, dc = cls_encl if cls_encl is not None else (pend, dict(a), dict(c)); add_pend(tgt, node, scope, da, dc); return
            la, lc = dict(a), dict(c); _bind_args(node.args, la, lc); return se(node.body, la, lc, d=False, w=())
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            nw = () if cls_encl is not None else (*wt, (a, c)); se(node.generators[0].iter, w=nw)
            ba, bc = (dict(cls_encl[1]), dict(cls_encl[2])) if cls_encl is not None else (dict(a), dict(c)); ha, hc, seen = dict(ba), dict(bc), set()
            while len(seen) < 16 and (sk := (frozenset(ha.items()), frozenset(hc.items()))) not in seen:
                seen.add(sk); ca, cc, nf = dict(ha), dict(hc), fp and len(seen) == 1
                for i, gen in enumerate(node.generators):
                    (se(gen.iter, ca, cc, p=None, ce=None, d=False, w=nw, f=nf) if i else None); _bind_target(gen.target, ca, cc)
                    [se(cond, ca, cc, p=None, ce=None, d=False, w=nw, f=nf) for cond in gen.ifs]
                [se(ch, ca, cc, p=None, ce=None, d=False, w=nw, f=nf) for ch in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,))]
                ha, hc = _merge_maps(ba, [ba, ca], keep_imports=True), {**bc, **{k: v for k, v in cc.items() if k not in bc or v in _TEST_ENV_VARS}}
            return
        elif isinstance(node, ast.NamedExpr):
            se(node.value)
            if wt and isinstance(node.target, ast.Name):
                nm, val, cv = node.target.id, _val_alias(node.value, a, c), _const_str(node.value, c)
                for ta, tc in wt:
                    if val: ta[nm] = "os.environ" if (val == "os.environ#copy" and ta.get(nm) == "os.environ") else val; tc.pop(nm, None)
                    elif nm not in ta and nm not in _BUILTINS: ta[nm] = ""
                    if cv is not None and (fp or nm not in tc or cv in _TEST_ENV_VARS): tc[nm] = cv
            return _bind_target(node.target, a, c, node.value)
        [se(ch) for ch in ast.iter_child_nodes(node)]
    def flush(pend: list, end_a: _Map, end_c: _Map) -> None:
        for node, qname, da, _dc in pend:
            ea, ec = {**end_a, **{k: v for k, v in da.items() if v and not end_a.get(k)}}, dict(end_c)
            if isinstance(node, ast.Lambda): _bind_args(node.args, ea, ec); scan_expr(node.body, qname, ea, ec, defer=False); continue
            globs, nonlocs, locs = _fn_scope_info(node); [(_shadow(nm, ea, ec)) for nm in locs]
            for nm in globs: [dst.__setitem__(nm, src[nm]) if nm in src else dst.pop(nm, None) for dst, src in ((ea, mod_state[0]), (ec, mod_state[1]))]
            _bind_args(node.args, ea, ec); fn_bound = frozenset(globs | nonlocs | locs | _arg_names(node.args))
            cls_recv = _dc["__cls_recv__"] if isinstance(_dc, dict) and "__cls_recv__" in _dc and _dc["__cls_recv__"][1] not in (locs | globs | nonlocs) else None
            scan_stmts(node.body, qname, ea, ec, globs=frozenset(globs), fn_bound=fn_bound, cls_recv=cls_recv)
    def scan_stmts(stmts: list[ast.stmt], scope: str, aliases: _Map, consts: _Map, pending: list | None = None, cls_encl: tuple | None = None, in_cls: bool = False, globs: frozenset[str] = frozenset(), snaps: list | None = None, jmp: tuple[list[_Map], ...] | None = None, fn_bound: frozenset[str] = frozenset(), cls_recv: tuple[str, str] | None = None) -> tuple[_Map, _Map]:
        a, c = dict(aliases), dict(consts); own = pending is None; pend = [] if own else pending
        se = lambda e, ca=a, cc=c, st=False: scan_expr(e, scope, ca, cc, st, pend, cls_encl)
        rec = lambda bs, ba, bc, sn=snaps, jp=jmp: scan_stmts(bs, scope, ba, bc, pend, cls_encl, in_cls, globs, sn, jp, fn_bound, cls_recv)
        for s in stmts:
            if snaps is not None: _push_snaps(snaps, a, c)
            if isinstance(s, ast.Import): [_shadow(imp.asname or imp.name.split(".", 1)[0], a, c, imp.name if imp.asname else imp.name.split(".", 1)[0]) for imp in s.names]
            elif isinstance(s, ast.ImportFrom) and s.module and s.level == 0: [_shadow(imp.asname or imp.name, a, c, f"{s.module}.{imp.name}") for imp in s.names if imp.name != "*"]
            elif isinstance(s, ast.Assign):
                se(s.value, a, c); val, cv = _val_alias(s.value, a, c), _const_str(s.value, c)
                [(_shadow(t.id, a, c, val), c.__setitem__(t.id, cv) if cv is not None else None) if isinstance(t, ast.Name) else _bind_target(t, a, c) for t in s.targets]
            elif isinstance(s, ast.AnnAssign): (se(s.value, a, c) if s.value is not None else None); (_bind_target(s.target, a, c, s.value) if s.value is not None or (isinstance(s.target, ast.Name) and s.target.id not in a) else None)
            elif isinstance(s, ast.AugAssign): se(s.value, a, c); _bind_target(s.target, a, c, s.value, aug_add=isinstance(s.op, ast.Add))
            elif isinstance(s, ast.Delete): [_del_name(n.id, a, c, scope != "<module>" and not in_cls, globs, cls_encl) for t in s.targets for n in ast.walk(t) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del)]
            elif isinstance(s, (ast.Continue, ast.Break)) and jmp is not None: o = 0 if isinstance(s, ast.Continue) else 2; jmp[o].append(dict(a)); jmp[o + 1].append(dict(c))
            elif isinstance(s, ast.Expr): se(s.value, a, c, True)
            elif isinstance(s, _FN_NODES):
                qname = f"{scope}.{s.name}"; fns[qname] = (s, in_cls); [se(d, a, c) for d in (*s.decorator_list, *s.args.defaults, *(x for x in s.args.kw_defaults if x is not None))]
                first = (s.args.posonlyargs or s.args.args or [None])[0]
                dc = {**dict(c), "__cls_recv__": (scope, first.arg)} if in_cls and first is not None and not s.decorator_list else dict(c)
                tgt, da = (cls_encl[0], cls_encl[1]) if cls_encl is not None else (pend, dict(a)); add_pend(tgt, s, qname, da, dc); _shadow(s.name, a, c)
            elif isinstance(s, ast.ClassDef):
                [se(d, a, c) for d in (*s.decorator_list, *s.bases, *(kw.value for kw in s.keywords))]
                encl = cls_encl or (pend, dict(a), dict(c)); scan_stmts(s.body, f"{scope}.{s.name}", encl[1], encl[2], pend, encl, True); _shadow(s.name, a, c)
            elif isinstance(s, ast.If): se(s.test, a, c); ba, bc = rec(s.body, a, c); ea, ec = rec(s.orelse, a, c) if s.orelse else (a, c); a, c = _merge_maps(a, [ba, ea], keep_imports=True), _merge_maps(c, [bc, ec])
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
                is_for = isinstance(s, (ast.For, ast.AsyncFor)); se(s.iter if is_for else s.test, a, c); ha, hc, seen = dict(a), dict(c), set()
                while len(seen) < 16 and (sk := (frozenset(ha.items()), frozenset(hc.items()))) not in seen:
                    seen.add(sk); la, lc, ljp = dict(ha), dict(hc), ([], [], [], []); (_bind_target(s.target, la, lc) if is_for else (se(s.test, la, lc) if len(seen) > 1 else None))
                    ba, bc = rec(s.body, la, lc, jp=ljp); ha, hc = _merge_maps(a, [a, ba, *ljp[0]], keep_imports=True), _merge_maps(c, [c, bc, *ljp[1]])
                ea, ec = rec(s.orelse, ha, hc) if s.orelse else (ha, hc); a, c = _merge_maps(a, [ha, ea, *ljp[2]], keep_imports=True), _merge_maps(c, [hc, ec, *ljp[3]])
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                [(se(it.context_expr, a, c), _bind_target(it.optional_vars, a, c) if it.optional_vars is not None else None) for it in s.items]; a, c = rec(s.body, a, c)
            elif isinstance(s, (ast.Try, ast.TryStar)):
                sn = _new_snaps(); j0 = tuple(len(x) for x in jmp) if jmp is not None else (); ba, bc = rec(s.body, a, c, sn); ma, mc = [ba], [bc]; (_extend_snaps(snaps, sn) if snaps is not None else None)
                ta, tc = _merge_with_snaps(a, c, [a, ba], [c, bc], sn)
                for hi, h in enumerate(s.handlers):
                    if h.type is not None: se(h.type, ta, tc)
                    if (kind := _broad_exc_name(h.type, ta, tc)) is not None and _is_noop_body(h.body): add(scope, "except", kind, h, "bare except: pass swallowing added in src" if kind == "bare" else f"broad except {kind}: pass swallowing added in src", end_line=h.body[-1].end_lineno or h.body[-1].lineno, sig=_exc_move_sig(scope, cls_recv, fn_bound, s, hi, kind, ta, tc, in_cls))
                    ha, hc = dict(ta), dict(tc); (_shadow(h.name, ha, hc) if h.name else None); ha, hc = rec(h.body, ha, hc); ma.append(ha); mc.append(hc)
                if s.orelse: ea, ec = rec(s.orelse, ba, bc); ma.append(ea); mc.append(ec)
                a, c = _merge_maps(a, ma, keep_imports=True), _merge_maps(c, mc)
                if s.finalbody:
                    j1 = tuple(len(x) for x in jmp) if jmp is not None else (); fa, fc = _merge_with_snaps(a, c, [a], [c], sn); foa, foc = rec(s.finalbody, fa, fc); fin = lambda m, fm, fo: {**{k: v for k, v in m.items() if k in fo or fm.get(k) is None}, **{k: v for k, v in fo.items() if fm.get(k) != v}}; a, c = fin(a, fa, foa), fin(c, fc, foc)
                    if jmp is not None: [jmp[i].__setitem__(j, fin(jmp[i][j], *((fa, foa) if i % 2 == 0 else (fc, foc)))) for i in range(4) for j in range(j0[i], j1[i])]
            elif isinstance(s, ast.Match):
                se(s.subject, a, c); ma, mc = [], []
                for case in s.cases:
                    ca, cc = dict(a), dict(c)
                    for pn in ast.walk(case.pattern):
                        if nm := (getattr(pn, "name", None) if isinstance(pn, (ast.MatchAs, ast.MatchStar)) else (pn.rest if isinstance(pn, ast.MatchMapping) else None)): _shadow(nm, ca, cc)
                    if case.guard is not None: se(case.guard, ca, cc)
                    ca, cc = rec(case.body, ca, cc); ma.append(ca); mc.append(cc)
                a, c = _merge_maps(a, ma, keep_imports=True), _merge_maps(c, mc)
            else: [se(ch, a, c) for ch in ast.iter_child_nodes(s) if isinstance(ch, ast.expr)]
        if own: (mod_state.__setitem__(slice(None), [dict(a), dict(c)]) if scope == "<module>" else None); flush(pend, a, c)
        return a, c
    scan_stmts(tree.body, "<module>", {}, {})
    ordered_hits: dict[_Key, list[_Hit]] = {}; ordered_sigs: dict[_Key, list[tuple | None]] = {}
    for k, m in hits.items():
        pairs = sorted(((hit, sigs[k].get(nid)) for nid, hit in m.items()), key=lambda p: p[0])
        ordered_hits[k] = [p[0] for p in pairs]; ordered_sigs[k] = [p[1] for p in pairs]
    return ordered_hits, fns, ordered_sigs
def scan_python_src_backdoors(path: str, old_src: str, new_src: str, *, preset: str = "standard") -> list[Finding]:
    """Flag newly added test-env probes and bare/broad silent excepts in src Python files."""
    if preset not in ("standard", "strict"): raise ValueError(f"invalid preset: {preset!r}")
    exc_sev = Severity.ERROR if preset == "strict" else Severity.WARNING
    old_tree, new_tree = _parse(old_src, path), _parse(new_src, path)
    old_un, old_r = _scan_allows(old_tree, old_src, path); new_un, new_r = _scan_allows(new_tree, new_src, path)
    old_hits, old_fns, old_sigs_map = _collect_hits(old_tree); new_hits, new_fns, new_sigs_map = _collect_hits(new_tree)
    renames: dict[str, str] = {}
    if old_hits and new_hits:
        unmatched: dict[tuple[str, str, str, str], list[str]] = {}
        for qname, (fn, in_cls) in new_fns.items():
            if qname not in old_fns: unmatched.setdefault(_norm_fn_sig(fn, in_cls), []).append(qname)
        if unmatched:
            for q, (fn, in_cls) in old_fns.items():
                if q not in new_fns and (b := unmatched.get(_norm_fn_sig(fn, in_cls))): renames[q] = b.pop(0)
    old_unallowed: Counter[_Key] = Counter(); old_exc_sigs: dict[_Key, Counter[tuple]] = {}
    for key, items in old_hits.items():
        rkey = (_remap_scope(key[0], renames), key[1], key[2]); s_list = old_sigs_map.get(key, ())
        allowed_flags = [any(it[0] <= ln <= it[1] for ln in old_r) for it in items]
        old_unallowed[rkey] += sum(1 for fl in allowed_flags if not fl)
        if key[1] == "except":
            sc = old_exc_sigs.setdefault(rkey, Counter())
            for sg, fl in zip(s_list, allowed_flags):
                if not fl and sg is not None: sc[sg] += 1
    unused_old_exc: Counter[tuple] = Counter(); pending_new: list[tuple[_Key, _Hit, tuple | None]] = []; out: list[Finding] = []
    for key, items in new_hits.items():
        s_list = new_sigs_map.get(key, ())
        kept_pairs = [(it, sg) for it, sg in zip(items, s_list) if not any(it[0] <= ln <= it[1] for ln in new_r)]
        if key[1] != "except":
            if (delta := len(kept_pairs) - old_unallowed[key]) > 0: out.extend(Finding(RuleId.SRC_TEST_BACKDOOR, Severity.ERROR, path, ln, msg, key[0]) for (ln, _end, msg), _ in kept_pairs[-delta:])
            continue
        o_cnt = old_unallowed[key]; o_sc = Counter(old_exc_sigs.get(key, ()))
        rem_new: list[tuple[_Hit, tuple | None]] = []; matched = 0
        for it, sg in kept_pairs:
            if sg is not None and o_sc[sg] > 0: o_sc[sg] -= 1; matched += 1
            else: rem_new.append((it, sg))
        left_old = max(0, o_cnt - matched)
        if left_old >= len(rem_new):
            for sg, n in o_sc.items():
                if n > 0 and left_old > len(rem_new):
                    take = min(n, left_old - len(rem_new)); unused_old_exc[sg] += take; left_old -= take
        else:
            for it, sg in rem_new[left_old:]: pending_new.append((key, it, sg))
    for key, items in old_exc_sigs.items():
        if key not in new_hits: unused_old_exc.update(items)
    for key, (ln, _end, msg), sg in pending_new:
        if sg is not None and unused_old_exc[sg] > 0: unused_old_exc[sg] -= 1
        else: out.append(Finding(RuleId.SRC_TEST_BACKDOOR, exc_sev, path, ln, msg, key[0]))
    old_lines, new_lines = old_src.splitlines(), new_src.splitlines()
    old_allow_text = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    for f in new_un:
        if old_allow_text[txt := (new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else "")] > 0: old_allow_text[txt] -= 1
        else: out.append(f)
    return out
