"""Minimal Class A/C AST theater-lint gate for AssertGate CI."""

from __future__ import annotations

import argparse
import ast
import builtins
import operator
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path

MOCK_ASSERT_ATTRS = frozenset({"assert_called", "assert_called_once", "assert_called_with", "assert_called_once_with", "assert_any_call", "assert_not_called", "assert_has_calls"})
MOCK_BOOL_ATTRS = frozenset({"called", "call_count"})
SUBPROCESS_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
DESTRUCTIVE_BINS = ("systemctl", "reboot", "shutdown", "poweroff", "halt")
SKIP_PARTS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".tox"})
_ALLOW_REASON_RE = re.compile(r"theater:[ \t]*allow(?:[ \t]*[:\-][ \t]*|[ \t]+)(\S[^\n]*)")
_SHIM_TOKENS = ("write_text", "write_bytes", "chmod", "PATH", "tmp_path", "tmpdir", "TemporaryDirectory")
_PASSTHROUGH_CALLS = frozenset({"str", "list", "tuple", "Path", "pathlib.Path", "os.fspath", "shlex.split", "split"})
_BUILTIN_NAMES = frozenset(dir(builtins))
_UNKNOWN = object()
_CONST_TYPES = (int, float, complex, bool, str, bytes, type(None))
_BUILTIN_EXCS: dict[str, type[BaseException]] = {
    name: obj
    for name, obj in vars(builtins).items()
    if isinstance(obj, type) and issubclass(obj, BaseException)
}
_BUILTIN_EXC_SET = frozenset(_BUILTIN_EXCS.values())
_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
}
_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
    ast.Not: operator.not_,
}
_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}
_ExcSet = frozenset[type[BaseException]] | None


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    name: str
    line: int
    detail: str


@dataclass(frozen=True)
class _Binding:
    expr: ast.AST
    env: dict[str, list[_Binding]] | None
    span: range
    ambiguous: bool = False


@dataclass(frozen=True)
class _FnSym:
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    owner_cls: ast.ClassDef | None = None
    scope_id: int = 0
    defaults: tuple[tuple[str, _Binding], ...] = ()


@dataclass(frozen=True)
class _ClassSym:
    node: ast.ClassDef
    scope_id: int = 0


@dataclass(frozen=True)
class _InstSym:
    node: ast.ClassDef
    scope_id: int = 0


_Sym = _FnSym | _ClassSym | _InstSym
_SymMap = dict[str, list[_Sym]]
_CallRecord = tuple[
    ast.Call,
    dict[str, list[_Binding]],
    dict[str, str],
    _SymMap,
    int,
]
_ScopeState = tuple[dict[str, list[_Binding]], dict[str, str], _SymMap]
_AssertCount = list[int]  # [mock_n, real_n]


def _attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    return ".".join(reversed([*parts, cur.id])) if isinstance(cur, ast.Name) else None


def _is_test_func(node: ast.AST) -> bool:
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")


def _is_mock_assert_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in MOCK_BOOL_ATTRS
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_mock_assert_expr(node.operand)
    return isinstance(node, ast.Compare) and isinstance(node.left, ast.Attribute) and node.left.attr in MOCK_BOOL_ATTRS


def _merge_syms(left: _SymMap, right: _SymMap) -> _SymMap:
    out: _SymMap = {k: list(v) for k, v in left.items()}
    for k, vals in right.items():
        if k not in out:
            out[k] = list(vals)
            continue
        cur = out[k]
        seen = {(type(s), id(s.node), getattr(s, "owner_cls", None), s.scope_id) for s in cur}
        for s in vals:
            key = (type(s), id(s.node), getattr(s, "owner_cls", None), s.scope_id)
            if key not in seen:
                seen.add(key)
                cur.append(s)
    return out


def _fn_default_bindings(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    env: dict[str, list[_Binding]],
    span: range,
) -> tuple[tuple[str, _Binding], ...]:
    out: list[tuple[str, _Binding]] = []
    pos_params = [p.arg for p in (*node.args.posonlyargs, *node.args.args)]
    if node.args.defaults:
        snap = dict(env)
        for param, default in zip(pos_params[-len(node.args.defaults) :], node.args.defaults):
            out.append((param, _Binding(default, snap, span)))
    if node.args.kw_defaults:
        snap = dict(env)
        for p, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
            if default is not None:
                out.append((p.arg, _Binding(default, snap, span)))
    return tuple(out)


def _lookup_class_sym(
    name: str,
    syms: _SymMap,
    module_classes: dict[str, ast.ClassDef],
) -> _ClassSym | None:
    if name in syms:
        for s in syms[name]:
            if isinstance(s, _ClassSym):
                return s
        return None
    cls = module_classes.get(name)
    return _ClassSym(cls, 0) if cls is not None else None


def _expr_syms(
    expr: ast.AST | None,
    syms: _SymMap,
    env: dict[str, list[_Binding]],
    scope_id: int,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
) -> list[_Sym]:
    if expr is None:
        return []
    if isinstance(expr, ast.Lambda):
        return [_FnSym(expr, None, scope_id, _fn_default_bindings(expr, env, _span(expr)))]
    if isinstance(expr, ast.Name):
        return list(syms.get(expr.id, []))
    if isinstance(expr, ast.Call):
        targets = _expr_syms(expr.func, syms, env, scope_id, classes, class_methods, resolved_bases)
        return [_InstSym(t.node, t.scope_id) for t in targets if isinstance(t, _ClassSym)]
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        if expr.value.id in syms:
            out: list[_Sym] = []
            for s in syms[expr.value.id]:
                if isinstance(s, (_ClassSym, _InstSym)):
                    hit = _lookup_class_method(
                        s.node, expr.attr, classes, class_methods, resolved_bases, include_self=True
                    )
                    if hit is not None:
                        method, found_cls, found_scope = hit
                        out.append(_FnSym(method, found_cls, found_scope))
            return out
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Call):
        insts = _expr_syms(expr.value, syms, env, scope_id, classes, class_methods, resolved_bases)
        out = []
        for s in insts:
            if isinstance(s, _InstSym):
                hit = _lookup_class_method(
                    s.node, expr.attr, classes, class_methods, resolved_bases, include_self=True
                )
                if hit is not None:
                    method, found_cls, found_scope = hit
                    out.append(_FnSym(method, found_cls, found_scope))
        return out
    return []


def _apply_syms(
    syms: _SymMap,
    target: ast.AST,
    value: ast.AST | None,
    orig_syms: _SymMap,
    env: dict[str, list[_Binding]],
    scope_id: int,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
) -> None:
    if isinstance(target, ast.Name):
        syms[target.id] = (
            _expr_syms(value, orig_syms, env, scope_id, classes, class_methods, resolved_bases)
            if value is not None
            else []
        )
    elif isinstance(target, ast.Starred):
        _apply_syms(syms, target.value, None, orig_syms, env, scope_id, classes, class_methods, resolved_bases)
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
            for t_elt, v_elt in zip(target.elts, value.elts):
                _apply_syms(syms, t_elt, v_elt, orig_syms, env, scope_id, classes, class_methods, resolved_bases)
        else:
            for t_elt in target.elts:
                _apply_syms(syms, t_elt, None, orig_syms, env, scope_id, classes, class_methods, resolved_bases)


def _shadow_syms(
    syms: _SymMap,
    target: ast.AST,
    value: ast.AST | None,
    env: dict[str, list[_Binding]],
    scope_id: int,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
) -> _SymMap:
    out: _SymMap = {k: list(v) for k, v in syms.items()}
    _apply_syms(out, target, value, syms, env, scope_id, classes, class_methods, resolved_bases)
    return out


def _record_assert_stmt(stmt: ast.stmt, assert_acc: _AssertCount | None) -> None:
    if assert_acc is None:
        return
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        chain = _attr_chain(stmt.value.func)
        if chain and chain.rsplit(".", 1)[-1] in MOCK_ASSERT_ATTRS:
            assert_acc[0] += 1
    elif isinstance(stmt, ast.Assert):
        if _is_mock_assert_expr(stmt.test):
            assert_acc[0] += 1
        else:
            assert_acc[1] += 1


def _has_reasoned_allow(node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]) -> bool:
    start = min([node.lineno, *(d.lineno for d in node.decorator_list)]) - 1
    end = node.end_lineno or node.lineno
    return bool(_ALLOW_REASON_RE.search("\n".join(lines[start:end])))


def _span(node: ast.AST) -> range:
    start = getattr(node, "lineno", 0)
    end = getattr(node, "end_lineno", start) or start
    return range(start, end + 1) if start else range(0)


def _split_cmd(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _merge_env(
    left: dict[str, list[_Binding]], right: dict[str, list[_Binding]]
) -> dict[str, list[_Binding]]:
    out = {k: list(v) for k, v in left.items()}
    for k, vals in right.items():
        if k not in out:
            out[k] = [_Binding(b.expr, b.env, b.span, True) for b in vals]
        elif out[k] != vals:
            seen = {id(b.expr) for b in out[k]}
            extra = [b for b in vals if id(b.expr) not in seen]
            if extra:
                out[k] = [_Binding(b.expr, b.env, b.span, True) for b in (*out[k], *extra)]
    return out


def _bind_target(
    env: dict[str, list[_Binding]],
    target: ast.AST,
    value: ast.AST,
    span: range,
    snapshot: dict[str, list[_Binding]],
) -> None:
    if isinstance(target, ast.Name):
        env[target.id] = [_Binding(value, snapshot, span)]
    elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
        if len(target.elts) == len(value.elts):
            for t_elt, v_elt in zip(target.elts, value.elts):
                _bind_target(env, t_elt, v_elt, span, snapshot)


def _module_bindings(tree: ast.Module) -> dict[str, list[_Binding]]:
    env: dict[str, list[_Binding]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            snap = dict(env)
            for target in stmt.targets:
                _bind_target(env, target, stmt.value, _span(stmt), snap)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            _bind_target(env, stmt.target, stmt.value, _span(stmt), dict(env))
    return env


def _resolve_expr(
    node: ast.AST,
    env: dict[str, list[_Binding]],
    used_spans: set[int],
    visiting: set[int],
    depth: int = 0,
) -> tuple[list[str], bool]:
    if depth > 8:
        return [], True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value], False
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[str] = []
        amb = False
        for elt in node.elts:
            s, a = _resolve_expr(elt, env, used_spans, visiting, depth + 1)
            out.extend(s)
            amb = amb or a
        return out, amb
    if isinstance(node, ast.Starred):
        return _resolve_expr(node.value, env, used_spans, visiting, depth + 1)
    if isinstance(node, ast.Name):
        if node.id not in env:
            return [], False
        out = []
        amb = False
        for b in env[node.id]:
            key = id(b)
            if key in visiting:
                continue
            visiting.add(key)
            try:
                amb = amb or b.ambiguous
                used_spans.update(b.span)
                s, a = _resolve_expr(
                    b.expr, b.env if b.env is not None else env, used_spans, visiting, depth + 1
                )
                out.extend(s)
                amb = amb or a
            finally:
                visiting.remove(key)
        return out, amb
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, la = _resolve_expr(node.left, env, used_spans, visiting, depth + 1)
        right, ra = _resolve_expr(node.right, env, used_spans, visiting, depth + 1)
        if isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
            if isinstance(node.left.value, str) and isinstance(node.right.value, str):
                return [node.left.value + node.right.value], la or ra
        return [*left, *right], la or ra
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        amb, all_single = False, True
        for val in node.values:
            s, a = _resolve_expr(val.value if isinstance(val, ast.FormattedValue) else val, env, used_spans, visiting, depth + 1)
            amb, all_single = amb or a, all_single and len(s) == 1
            parts.extend(s)
        return (["".join(parts)], amb) if all_single and parts else (parts, amb)
    if isinstance(node, ast.Call):
        chain = _attr_chain(node.func)
        if chain in _PASSTHROUGH_CALLS:
            out = []
            amb = False
            for arg in node.args:
                s, a = _resolve_expr(arg, env, used_spans, visiting, depth + 1)
                if chain in {"shlex.split", "split"}:
                    for item in s:
                        out.extend(_split_cmd(item))
                else:
                    out.extend(s)
                amb = amb or a
            return out, amb
    return [], False


def _call_strings(
    call: ast.Call, env: dict[str, list[_Binding]], used_spans: set[int]
) -> tuple[list[str], bool]:
    out: list[str] = []
    amb = False
    is_shell = any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )
    for arg in (*call.args, *(kw.value for kw in call.keywords)):
        s, a = _resolve_expr(arg, env, used_spans, set())
        if is_shell:
            for item in s:
                out.extend(_split_cmd(item))
        else:
            out.extend(s)
        amb = amb or a
    return out, amb


def _apply_import(stmt: ast.stmt, imports: dict[str, str]) -> None:
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            name = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "subprocess" and (alias.asname or "." not in alias.name):
                imports[name] = "module"
            else:
                imports[name] = "other"
    elif isinstance(stmt, ast.ImportFrom):
        if stmt.level == 0 and stmt.module == "subprocess":
            for alias in stmt.names:
                if alias.name == "*":
                    for fn_name in SUBPROCESS_FUNCS:
                        imports[fn_name] = "func"
                elif alias.name in SUBPROCESS_FUNCS:
                    imports[alias.asname or alias.name] = "func"
                else:
                    imports[alias.asname or alias.name] = "other"
        else:
            for alias in stmt.names:
                if alias.name != "*":
                    imports[alias.asname or alias.name] = "other"


def _merge_imports(left: dict[str, str], right: dict[str, str]) -> dict[str, str]:
    out = dict(left)
    for k, val in right.items():
        prev = out.get(k)
        if prev is None or val in {"module", "func"}:
            out[k] = val
    return out


def _expr_import_kind(expr: ast.AST, imports: dict[str, str]) -> str:
    chain = _attr_chain(expr)
    if not chain:
        return "other"
    parts = chain.split(".")
    if len(parts) == 1:
        kind = imports.get(parts[0])
        if kind in {"module", "func"}:
            return kind
        return "module" if parts[0] == "subprocess" and kind is None else "other"
    if len(parts) == 2 and parts[1] in SUBPROCESS_FUNCS:
        kind = imports.get(parts[0])
        if kind == "module" or (parts[0] == "subprocess" and kind is None):
            return "func"
    return "other"


def _apply_shadow(
    imports: dict[str, str],
    target: ast.AST,
    value: ast.AST | None,
    orig_imports: dict[str, str],
) -> None:
    if isinstance(target, ast.Name):
        imports[target.id] = _expr_import_kind(value, orig_imports) if value is not None else "other"
    elif isinstance(target, ast.Starred):
        _apply_shadow(imports, target.value, None, orig_imports)
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
            for t_elt, v_elt in zip(target.elts, value.elts):
                _apply_shadow(imports, t_elt, v_elt, orig_imports)
        else:
            for t_elt in target.elts:
                _apply_shadow(imports, t_elt, None, orig_imports)


def _shadow_imports(
    imports: dict[str, str],
    target: ast.AST,
    value: ast.AST | None = None,
) -> dict[str, str]:
    out = dict(imports)
    _apply_shadow(out, target, value, imports)
    return out


def _known_names(env: dict[str, list[_Binding]], imports: dict[str, str]) -> set[str]:
    return set(env.keys()) | set(imports.keys()) | set(_BUILTIN_NAMES)


def _union_excs(*items: _ExcSet) -> _ExcSet:
    out: set[type[BaseException]] = set()
    for item in items:
        if item is None:
            return None
        out.update(item)
    return frozenset(out)


def _eval_binop_const(op: ast.operator, left: object, right: object) -> tuple[object, _ExcSet]:
    fn = _BIN_OPS.get(type(op))
    if fn is None or type(left) not in _CONST_TYPES or type(right) not in _CONST_TYPES:
        return _UNKNOWN, None
    if isinstance(op, ast.Mod) and isinstance(left, (str, bytes)):
        return _UNKNOWN, None
    if isinstance(op, ast.Pow):
        if isinstance(left, (int, float)) and isinstance(right, (int, float)):
            if left == 0 and right < 0:
                return _UNKNOWN, frozenset({ZeroDivisionError})
            if abs(left) > 1000 or not (0 <= right <= 64):
                return _UNKNOWN, None
        else:
            return _UNKNOWN, None
    elif isinstance(op, (ast.LShift, ast.RShift)):
        if type(left) in (int, bool) and type(right) in (int, bool):
            if abs(int(right)) > 64 or int(left).bit_length() > 64:
                return _UNKNOWN, None
        else:
            return _UNKNOWN, None
    elif isinstance(op, ast.Mult):
        if isinstance(left, (str, bytes)) and type(right) in (int, bool):
            if len(left) > 1000 or abs(int(right)) > 1000 or len(left) * abs(int(right)) > 4096:
                return _UNKNOWN, None
        elif isinstance(right, (str, bytes)) and type(left) in (int, bool):
            if len(right) > 1000 or abs(int(left)) > 1000 or len(right) * abs(int(left)) > 4096:
                return _UNKNOWN, None
        elif type(left) in (int, bool) and type(right) in (int, bool):
            if int(left).bit_length() + int(right).bit_length() > 1024:
                return _UNKNOWN, None
    elif isinstance(op, ast.Add) and isinstance(left, (str, bytes)) and isinstance(right, (str, bytes)):
        if len(left) + len(right) > 1000:
            return _UNKNOWN, None
    try:
        return fn(left, right), frozenset()
    except BaseException as exc:
        exc_type = type(exc)
        return (_UNKNOWN, frozenset({exc_type})) if exc_type in _BUILTIN_EXC_SET else (_UNKNOWN, None)


def _eval_expr_const(
    expr: ast.AST,
    known_names: set[str],
    const_env: dict[str, object],
) -> tuple[object, _ExcSet]:
    if isinstance(expr, ast.Constant):
        return (expr.value, frozenset()) if type(expr.value) in _CONST_TYPES else (_UNKNOWN, frozenset())
    if isinstance(expr, ast.Name):
        if expr.id not in known_names:
            return _UNKNOWN, frozenset({NameError})
        if expr.id in const_env:
            return const_env[expr.id], frozenset()
        return _UNKNOWN, frozenset()
    if isinstance(expr, ast.UnaryOp):
        fn = _UNARY_OPS.get(type(expr.op))
        val, excs = _eval_expr_const(expr.operand, known_names, const_env)
        if val is _UNKNOWN or fn is None:
            return _UNKNOWN, excs if isinstance(expr.operand, ast.Name) and excs else None
        try:
            return fn(val), frozenset()
        except BaseException as exc:
            exc_type = type(exc)
            return (_UNKNOWN, frozenset({exc_type})) if exc_type in _BUILTIN_EXC_SET else (_UNKNOWN, None)
    if isinstance(expr, ast.BinOp):
        lval, lexcs = _eval_expr_const(expr.left, known_names, const_env)
        if lval is _UNKNOWN:
            return _UNKNOWN, lexcs if lexcs else None
        rval, rexcs = _eval_expr_const(expr.right, known_names, const_env)
        if rval is _UNKNOWN:
            return _UNKNOWN, rexcs if rexcs else None
        return _eval_binop_const(expr.op, lval, rval)
    if isinstance(expr, ast.BoolOp):
        acc_excs: _ExcSet = frozenset()
        last_val: object = _UNKNOWN
        for v in expr.values:
            val, vexcs = _eval_expr_const(v, known_names, const_env)
            acc_excs = _union_excs(acc_excs, vexcs)
            if val is _UNKNOWN:
                return _UNKNOWN, vexcs if vexcs else None
            if (isinstance(expr.op, ast.And) and not val) or (isinstance(expr.op, ast.Or) and val):
                return val, acc_excs
            last_val = val
        return last_val, acc_excs
    if isinstance(expr, ast.Compare):
        lval, lexcs = _eval_expr_const(expr.left, known_names, const_env)
        if lval is _UNKNOWN:
            return _UNKNOWN, lexcs if lexcs else None
        for op, comp in zip(expr.ops, expr.comparators):
            fn = _CMP_OPS.get(type(op))
            rval, rexcs = _eval_expr_const(comp, known_names, const_env)
            if rval is _UNKNOWN or fn is None:
                return _UNKNOWN, rexcs if rexcs else None
            try:
                res = bool(fn(lval, rval))
            except BaseException as exc:
                exc_type = type(exc)
                return (_UNKNOWN, frozenset({exc_type})) if exc_type in _BUILTIN_EXC_SET else (_UNKNOWN, None)
            if not res:
                return False, frozenset()
            lval = rval
        return True, frozenset()
    if isinstance(expr, ast.IfExp):
        tval, texcs = _eval_expr_const(expr.test, known_names, const_env)
        if tval is not _UNKNOWN:
            return _eval_expr_const(expr.body if tval else expr.orelse, known_names, const_env)
        return _UNKNOWN, texcs if texcs else None
    if isinstance(expr, ast.Lambda):
        defaults = [*expr.args.defaults, *(d for d in expr.args.kw_defaults if d is not None)]
        return _UNKNOWN, _union_excs(*(_expr_raises(d, known_names, const_env) for d in defaults))
    if isinstance(expr, (ast.List, ast.Tuple)):
        return _UNKNOWN, _union_excs(*(_expr_raises(e, known_names, const_env) for e in expr.elts))
    if isinstance(expr, ast.Set):
        out_excs: set[type[BaseException]] = set()
        for elt in expr.elts:
            val, excs = _eval_expr_const(elt, known_names, const_env)
            if val is _UNKNOWN:
                return _UNKNOWN, excs if excs else None
            if excs:
                out_excs.update(excs)
        return _UNKNOWN, frozenset(out_excs)
    if isinstance(expr, ast.Dict):
        out_excs = set()
        for k, v in zip(expr.keys, expr.values):
            if k is None:
                return _UNKNOWN, None
            kval, kexcs = _eval_expr_const(k, known_names, const_env)
            if kval is _UNKNOWN:
                return _UNKNOWN, kexcs if kexcs else None
            vexcs = _expr_raises(v, known_names, const_env)
            if vexcs is None:
                return _UNKNOWN, None
            if kexcs:
                out_excs.update(kexcs)
            out_excs.update(vexcs)
        return _UNKNOWN, frozenset(out_excs)
    if isinstance(expr, ast.JoinedStr):
        out_excs = set()
        parts: list[str] = []
        all_const = True
        for part in expr.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                parts.append(part.value)
            elif (
                isinstance(part, ast.FormattedValue)
                and part.format_spec is None
                and part.conversion in (-1, ord("s"), ord("r"), ord("a"))
            ):
                val, vexcs = _eval_expr_const(part.value, known_names, const_env)
                if val is _UNKNOWN:
                    return _UNKNOWN, vexcs if vexcs else None
                conv = {ord("s"): str, ord("r"): repr, ord("a"): ascii}.get(part.conversion, str)
                rendered = conv(val)
                if len(rendered) > 1000:
                    all_const = False
                else:
                    parts.append(rendered)
            else:
                return _UNKNOWN, None
        joined = "".join(parts)
        return (joined if all_const and len(joined) <= 1000 else _UNKNOWN), frozenset(out_excs)
    return _UNKNOWN, None


def _expr_raises(expr: ast.AST, known_names: set[str], const_env: dict[str, object]) -> _ExcSet:
    return _eval_expr_const(expr, known_names, const_env)[1]


def _builtin_exc_types(
    expr: ast.AST | None,
    env: dict[str, list[_Binding]],
    imports: dict[str, str],
) -> tuple[type[BaseException], ...] | None:
    if expr is None:
        return (BaseException,)
    if isinstance(expr, ast.Name):
        if expr.id not in env and expr.id not in imports and expr.id in _BUILTIN_EXCS:
            return (_BUILTIN_EXCS[expr.id],)
        return None
    if isinstance(expr, ast.Tuple):
        out: list[type[BaseException]] = []
        for elt in expr.elts:
            sub = _builtin_exc_types(elt, env, imports)
            if sub is None:
                return None
            out.extend(sub)
        return tuple(out) if out else None
    return None


def _raise_stmt_excs(
    stmt: ast.Raise,
    known_names: set[str],
    env: dict[str, list[_Binding]],
    imports: dict[str, str],
    const_env: dict[str, object],
) -> _ExcSet:
    if stmt.exc is None:
        return None
    if stmt.cause is not None:
        cval, cexcs = _eval_expr_const(stmt.cause, known_names, const_env)
        if cval is not None or cexcs is None or cexcs:
            return None
    exc_node = stmt.exc
    if isinstance(exc_node, ast.Name):
        types = _builtin_exc_types(exc_node, env, imports)
        return frozenset(types) if types is not None else None
    if (
        isinstance(exc_node, ast.Call)
        and isinstance(exc_node.func, ast.Name)
        and not exc_node.keywords
        and not any(isinstance(a, ast.Starred) for a in exc_node.args)
    ):
        types = _builtin_exc_types(exc_node.func, env, imports)
        if types is None:
            return None
        arg_excs = _union_excs(*(_expr_raises(a, known_names, const_env) for a in exc_node.args))
        if arg_excs is None:
            return None
        return frozenset(types) | arg_excs
    return None


def _target_raises(target: ast.AST, value: ast.AST | None) -> _ExcSet:
    if isinstance(target, ast.Name):
        return frozenset()
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
    ):
        return _union_excs(*(_target_raises(t, v) for t, v in zip(target.elts, value.elts)))
    return None


def _drop_const_target(const_env: dict[str, object], target: ast.AST) -> None:
    if isinstance(target, ast.Name):
        const_env.pop(target.id, None)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _drop_const_target(const_env, elt)
    elif isinstance(target, ast.Starred):
        _drop_const_target(const_env, target.value)


def _merge_const(left: dict[str, object], right: dict[str, object]) -> dict[str, object]:
    return {k: v for k, v in left.items() if k in right and type(right[k]) is type(v) and right[k] == v}


def _assigned_names_in_stmts(stmts: list[ast.stmt]) -> set[str]:
    names: set[str] = set()

    def add_target(node: ast.AST) -> None:
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for elt in node.elts:
                add_target(elt)
        elif isinstance(node, ast.Starred):
            add_target(node.value)

    for stmt in stmts:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                add_target(t)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            add_target(stmt.target)
        elif isinstance(stmt, ast.Delete):
            for t in stmt.targets:
                add_target(t)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name.split(".", 1)[0])
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(stmt.name)
            continue
        elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
            names.update(stmt.names)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            add_target(stmt.target)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    add_target(item.optional_vars)
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list):
                names.update(_assigned_names_in_stmts(sub))
        if isinstance(stmt, ast.Try):
            for h in stmt.handlers:
                if h.name:
                    names.add(h.name)
                names.update(_assigned_names_in_stmts(h.body))
    return names


def _scoped_nonconsts(stmts: list[ast.stmt]) -> frozenset[str]:
    out: set[str] = set()
    for stmt in stmts:
        if isinstance(stmt, (ast.Global, ast.Nonlocal)):
            out.update(stmt.names)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        else:
            for attr in ("body", "orelse", "finalbody"):
                sub = getattr(stmt, attr, None)
                if isinstance(sub, list):
                    out.update(_scoped_nonconsts(sub))
            if isinstance(stmt, ast.Try):
                for h in stmt.handlers:
                    out.update(_scoped_nonconsts(h.body))
    return frozenset(out)


def _merge_states(
    states: list[_ScopeState],
) -> _ScopeState:
    env, imp, syms = states[0]
    for next_env, next_imp, next_syms in states[1:]:
        env = _merge_env(env, next_env)
        imp = _merge_imports(imp, next_imp)
        syms = _merge_syms(syms, next_syms)
    return env, imp, syms


def _always_exits(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse and _always_exits(stmt.body) and _always_exits(stmt.orelse):
            return True
    return False


def _fn_base_imports(
    fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    parent_imports: dict[str, str],
) -> dict[str, str]:
    out = dict(parent_imports)
    params = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    if fn.args.vararg is not None:
        params.append(fn.args.vararg)
    if fn.args.kwarg is not None:
        params.append(fn.args.kwarg)
    for param in params:
        out[param.arg] = "other"
    return out


def _fn_base_syms(
    fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    parent_syms: _SymMap,
) -> _SymMap:
    out: _SymMap = {k: list(v) for k, v in parent_syms.items()}
    for name in _fn_param_names(fn):
        out[name] = []
    return out


def _collect_calls_in_stmts(
    stmts: list[ast.stmt],
    env: dict[str, list[_Binding]],
    imports: dict[str, str],
    out: list[_CallRecord],
    raise_acc: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet, _SymMap]] | None = None,
    const_env: dict[str, object] | None = None,
    nonconst_names: frozenset[str] | None = None,
    syms: _SymMap | None = None,
    *,
    scope_id: int = 0,
    module_classes: dict[str, ast.ClassDef] | None = None,
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]] | None = None,
    resolved_bases: dict[int, list[ast.ClassDef]] | None = None,
    assert_acc: _AssertCount | None = None,
) -> tuple[dict[str, list[_Binding]], dict[str, str], dict[str, object], _SymMap]:
    cur = dict(env)
    cur_imports = dict(imports)
    cur_const = dict(const_env) if const_env is not None else {}
    cur_syms: _SymMap = {k: list(v) for k, v in syms.items()} if syms is not None else {}
    blocked_const = nonconst_names if nonconst_names is not None else _scoped_nonconsts(stmts)
    mod_classes = module_classes if module_classes is not None else {}
    cls_methods = class_methods if class_methods is not None else {}
    res_bases = resolved_bases if resolved_bases is not None else {}

    def record_raise(exc_types: _ExcSet = None) -> None:
        if raise_acc is not None and (exc_types is None or exc_types):
            raise_acc.append((dict(cur), dict(cur_imports), exc_types, {k: list(v) for k, v in cur_syms.items()}))

    def visit_expr(
        expr: ast.AST | None,
        snap: dict[str, list[_Binding]],
        imp_snap: dict[str, str],
        sym_snap: _SymMap,
    ) -> None:
        if expr is None:
            return
        if isinstance(expr, ast.Lambda):
            for default in (*expr.args.defaults, *(d for d in expr.args.kw_defaults if d is not None)):
                visit_expr(default, snap, imp_snap, sym_snap)
            return
        if isinstance(expr, ast.Call):
            out.append((expr, snap, imp_snap, sym_snap, scope_id))
        for child in ast.iter_child_nodes(expr):
            visit_expr(child, snap, imp_snap, sym_snap)

    def recurse(
        sub: list[ast.stmt],
        r_env: dict[str, list[_Binding]],
        r_imp: dict[str, str],
        r_raise: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet, _SymMap]] | None,
        r_const: dict[str, object],
        r_syms: _SymMap,
    ) -> tuple[dict[str, list[_Binding]], dict[str, str], dict[str, object], _SymMap]:
        return _collect_calls_in_stmts(
            sub,
            r_env,
            r_imp,
            out,
            r_raise,
            r_const,
            blocked_const,
            r_syms,
            scope_id=scope_id,
            module_classes=mod_classes,
            class_methods=cls_methods,
            resolved_bases=res_bases,
            assert_acc=assert_acc,
        )

    for stmt in stmts:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            record_raise()
            cur_imports = dict(cur_imports)
            _apply_import(stmt, cur_imports)
            cur_syms = {k: list(v) for k, v in cur_syms.items()}
            for alias in stmt.names:
                if alias.name != "*":
                    bound_name = alias.asname or alias.name.split(".", 1)[0]
                    cur_const.pop(bound_name, None)
                    cur_syms[bound_name] = []
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            sym_snap = {k: list(v) for k, v in cur_syms.items()}
            for dec in stmt.decorator_list:
                visit_expr(dec, snap, imp_snap, sym_snap)
            for default in (*stmt.args.defaults, *(d for d in stmt.args.kw_defaults if d is not None)):
                visit_expr(default, snap, imp_snap, sym_snap)
            if stmt.decorator_list or stmt.args.defaults or any(d is not None for d in stmt.args.kw_defaults):
                record_raise()
            cur_imports = dict(cur_imports)
            cur_imports[stmt.name] = "other"
            cur_const.pop(stmt.name, None)
            fn_sym = _FnSym(stmt, None, scope_id, _fn_default_bindings(stmt, snap, _span(stmt)))
            if stmt.decorator_list:
                inner_dec = stmt.decorator_list[-1]
                arg_name = "__assertgate_dec_target__"
                arg_node = ast.copy_location(ast.Name(id=arg_name, ctx=ast.Load()), inner_dec)
                dec_call = ast.copy_location(ast.Call(func=inner_dec, args=[arg_node], keywords=[]), inner_dec)
                dec_syms = dict(sym_snap)
                dec_syms[arg_name] = [fn_sym]
                out.append((dec_call, snap, imp_snap, dec_syms, scope_id))
            cur_syms = {k: list(v) for k, v in cur_syms.items()}
            cur_syms[stmt.name] = [fn_sym]
        elif isinstance(stmt, ast.ClassDef):
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            sym_snap = {k: list(v) for k, v in cur_syms.items()}
            for dec in stmt.decorator_list:
                visit_expr(dec, snap, imp_snap, sym_snap)
            for base in stmt.bases:
                visit_expr(base, snap, imp_snap, sym_snap)
            for kw in stmt.keywords:
                visit_expr(kw.value, snap, imp_snap, sym_snap)
            if stmt.decorator_list or stmt.bases or stmt.keywords:
                record_raise()
            base_defs: list[ast.ClassDef] = []
            seen_base_ids: set[int] = set()
            for base in stmt.bases:
                if isinstance(base, ast.Name):
                    b_sym = _lookup_class_sym(base.id, sym_snap, mod_classes)
                    if b_sym is not None and id(b_sym.node) not in seen_base_ids:
                        seen_base_ids.add(id(b_sym.node))
                        base_defs.append(b_sym.node)
            res_bases[id(stmt)] = base_defs
            cls_methods[id(stmt)] = {
                m.name: (m, scope_id)
                for m in stmt.body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(m)
            }
            if stmt.body:
                recurse(stmt.body, snap, imp_snap, raise_acc, {}, sym_snap)
            cur_imports = dict(cur_imports)
            cur_imports[stmt.name] = "other"
            cur_const.pop(stmt.name, None)
            cur_syms = {k: list(v) for k, v in cur_syms.items()}
            cur_syms[stmt.name] = [_ClassSym(stmt, scope_id)]
        elif isinstance(stmt, ast.Assign):
            snap = dict(cur)
            orig_imp = cur_imports
            orig_syms = cur_syms
            visit_expr(stmt.value, snap, dict(orig_imp), {k: list(v) for k, v in orig_syms.items()})
            val_const, val_excs = _eval_expr_const(stmt.value, _known_names(cur, orig_imp), cur_const)
            tgt_excs = _union_excs(*(_target_raises(t, stmt.value) for t in stmt.targets))
            record_raise(_union_excs(val_excs, tgt_excs))
            new_imp = dict(orig_imp)
            new_syms: _SymMap = {k: list(v) for k, v in orig_syms.items()}
            for target in stmt.targets:
                _bind_target(cur, target, stmt.value, _span(stmt), snap)
                _apply_shadow(new_imp, target, stmt.value, orig_imp)
                _apply_syms(new_syms, target, stmt.value, orig_syms, snap, scope_id, mod_classes, cls_methods, res_bases)
                if isinstance(target, ast.Name) and val_const is not _UNKNOWN and target.id not in blocked_const:
                    cur_const[target.id] = val_const
                else:
                    _drop_const_target(cur_const, target)
            cur_imports = new_imp
            cur_syms = new_syms
        elif isinstance(stmt, ast.AnnAssign):
            snap = dict(cur)
            orig_syms = cur_syms
            visit_expr(stmt.value, snap, dict(cur_imports), {k: list(v) for k, v in orig_syms.items()})
            if stmt.value is not None:
                val_const, val_excs = _eval_expr_const(stmt.value, _known_names(cur, cur_imports), cur_const)
                record_raise(_union_excs(val_excs, _target_raises(stmt.target, stmt.value)))
                _bind_target(cur, stmt.target, stmt.value, _span(stmt), snap)
                cur_imports = _shadow_imports(cur_imports, stmt.target, stmt.value)
                cur_syms = _shadow_syms(orig_syms, stmt.target, stmt.value, snap, scope_id, mod_classes, cls_methods, res_bases)
                if isinstance(stmt.target, ast.Name) and val_const is not _UNKNOWN and stmt.target.id not in blocked_const:
                    cur_const[stmt.target.id] = val_const
                else:
                    _drop_const_target(cur_const, stmt.target)
        elif isinstance(stmt, ast.AugAssign):
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            sym_snap = {k: list(v) for k, v in cur_syms.items()}
            visit_expr(stmt.target, snap, imp_snap, sym_snap)
            visit_expr(stmt.value, snap, imp_snap, sym_snap)
            record_raise()
            if isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                cur[stmt.target.id] = [*cur.get(stmt.target.id, []), _Binding(stmt.value, snap, _span(stmt))]
            cur_imports = _shadow_imports(cur_imports, stmt.target)
            cur_syms = _shadow_syms(cur_syms, stmt.target, None, snap, scope_id, mod_classes, cls_methods, res_bases)
            _drop_const_target(cur_const, stmt.target)
        elif isinstance(stmt, ast.Delete):
            snap = dict(cur)
            orig_imp = cur_imports
            orig_syms = cur_syms
            imp_snap = dict(orig_imp)
            sym_snap = {k: list(v) for k, v in orig_syms.items()}
            known = _known_names(cur, orig_imp)
            if any(not isinstance(t, ast.Name) for t in stmt.targets):
                record_raise()
            elif any(isinstance(t, ast.Name) and t.id not in known for t in stmt.targets):
                record_raise(frozenset({NameError}))
            new_imp = dict(orig_imp)
            new_syms = {k: list(v) for k, v in orig_syms.items()}
            for target in stmt.targets:
                visit_expr(target, snap, imp_snap, sym_snap)
                _apply_shadow(new_imp, target, None, orig_imp)
                _apply_syms(new_syms, target, None, orig_syms, snap, scope_id, mod_classes, cls_methods, res_bases)
                _drop_const_target(cur_const, target)
            cur_imports = new_imp
            cur_syms = new_syms
        elif isinstance(stmt, ast.If):
            visit_expr(stmt.test, dict(cur), dict(cur_imports), {k: list(v) for k, v in cur_syms.items()})
            test_val, test_excs = _eval_expr_const(stmt.test, _known_names(cur, cur_imports), cur_const)
            record_raise(test_excs)
            if test_val is not _UNKNOWN and type(test_val) in _CONST_TYPES:
                taken = stmt.body if test_val else stmt.orelse
                cur, cur_imports, cur_const, cur_syms = recurse(taken, cur, cur_imports, raise_acc, cur_const, cur_syms)
                if _always_exits(taken):
                    break
            else:
                body_env, body_imp, body_const, body_syms = recurse(stmt.body, cur, cur_imports, raise_acc, cur_const, cur_syms)
                else_env, else_imp, else_const, else_syms = recurse(stmt.orelse, cur, cur_imports, raise_acc, cur_const, cur_syms)
                cur = _merge_env(body_env, else_env)
                cur_imports = _merge_imports(body_imp, else_imp)
                cur_const = _merge_const(body_const, else_const)
                cur_syms = _merge_syms(body_syms, else_syms)
                if stmt.orelse and _always_exits(stmt.body) and _always_exits(stmt.orelse):
                    break
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            loop_const = dict(cur_const)
            for name in _assigned_names_in_stmts(stmt.body):
                loop_const.pop(name, None)
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                _drop_const_target(loop_const, stmt.target)
            header = stmt.test if isinstance(stmt, ast.While) else stmt.iter
            visit_expr(header, dict(cur), dict(cur_imports), {k: list(v) for k, v in cur_syms.items()})
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                record_raise()
            else:
                header_val, header_excs = _eval_expr_const(header, _known_names(cur, cur_imports), loop_const)
                record_raise(header_excs)
                if header_val is not _UNKNOWN and type(header_val) in _CONST_TYPES and not header_val:
                    cur, cur_imports, cur_const, cur_syms = recurse(stmt.orelse, cur, cur_imports, raise_acc, cur_const, cur_syms)
                    continue
            body_start_imp = _shadow_imports(cur_imports, stmt.target) if isinstance(stmt, (ast.For, ast.AsyncFor)) else cur_imports
            body_start_syms = (
                _shadow_syms(cur_syms, stmt.target, None, cur, scope_id, mod_classes, cls_methods, res_bases)
                if isinstance(stmt, (ast.For, ast.AsyncFor))
                else cur_syms
            )
            body_env, body_imp, body_const, body_syms = recurse(stmt.body, cur, body_start_imp, raise_acc, loop_const, body_start_syms)
            else_env, else_imp, else_const, else_syms = recurse(
                stmt.orelse,
                _merge_env(cur, body_env),
                _merge_imports(cur_imports, body_imp),
                raise_acc,
                _merge_const(loop_const, body_const),
                _merge_syms(cur_syms, body_syms),
            )
            cur = _merge_env(cur, _merge_env(body_env, else_env))
            cur_imports = _merge_imports(cur_imports, _merge_imports(body_imp, else_imp))
            cur_const = _merge_const(loop_const, _merge_const(body_const, else_const))
            cur_syms = _merge_syms(cur_syms, _merge_syms(body_syms, else_syms))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                visit_expr(item.context_expr, dict(cur), dict(cur_imports), {k: list(v) for k, v in cur_syms.items()})
                record_raise()
                if item.optional_vars is not None:
                    cur_imports = _shadow_imports(cur_imports, item.optional_vars)
                    cur_syms = _shadow_syms(cur_syms, item.optional_vars, None, cur, scope_id, mod_classes, cls_methods, res_bases)
                    _drop_const_target(cur_const, item.optional_vars)
            cur, cur_imports, cur_const, cur_syms = recurse(stmt.body, cur, cur_imports, raise_acc, cur_const, cur_syms)
        elif isinstance(stmt, ast.Try):
            body_raises: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet, _SymMap]] = []
            body_env, body_imp, body_const, body_syms = recurse(stmt.body, cur, cur_imports, body_raises, cur_const, cur_syms)
            remaining = list(body_raises)
            if _always_exits(stmt.body):
                else_env, else_imp, else_const, else_syms = body_env, body_imp, body_const, body_syms
            else:
                else_env, else_imp, else_const, else_syms = recurse(stmt.orelse, body_env, body_imp, raise_acc, body_const, body_syms)
            exit_states: list[_ScopeState] = []
            exit_consts: list[dict[str, object]] = []
            if not _always_exits(stmt.body) and not _always_exits(stmt.orelse):
                exit_states.append((else_env, else_imp, else_syms))
                exit_consts.append(else_const)
            final_states: list[_ScopeState] = [
                (else_env, else_imp, else_syms),
                *((r_env, r_imp, r_syms) for r_env, r_imp, _, r_syms in body_raises),
            ]
            for handler in stmt.handlers:
                matched: list[_ScopeState] = []
                next_remaining: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet, _SymMap]] = []
                for r_env, r_imp, r_excs, r_syms in remaining:
                    if handler.type is None:
                        matched.append((r_env, r_imp, r_syms))
                        continue
                    h_types = _builtin_exc_types(handler.type, r_env, r_imp)
                    if h_types is None:
                        matched.append((r_env, r_imp, r_syms))
                        next_remaining.append((r_env, r_imp, r_excs, r_syms))
                    elif r_excs is None:
                        matched.append((r_env, r_imp, r_syms))
                        next_remaining.append((r_env, r_imp, None, r_syms))
                    else:
                        caught = {e for e in r_excs if issubclass(e, h_types)}
                        uncaught = r_excs - caught
                        if caught:
                            matched.append((r_env, r_imp, r_syms))
                        if uncaught:
                            next_remaining.append((r_env, r_imp, frozenset(uncaught), r_syms))
                remaining = next_remaining
                handler_in_env, handler_in_imp, handler_in_syms = (
                    _merge_states(matched) if matched else (body_env, body_imp, body_syms)
                )
                visit_expr(handler.type, handler_in_env, dict(handler_in_imp), {k: list(v) for k, v in handler_in_syms.items()})
                h_start_imp = dict(handler_in_imp)
                h_start_syms: _SymMap = {k: list(v) for k, v in handler_in_syms.items()}
                if handler.name:
                    h_start_imp[handler.name] = "other"
                    h_start_syms[handler.name] = []
                h_env, h_imp, h_const, h_syms = recurse(handler.body, handler_in_env, h_start_imp, raise_acc, {}, h_start_syms)
                if handler.name:
                    h_imp = dict(h_imp)
                    h_imp[handler.name] = "other"
                    h_syms = {k: list(v) for k, v in h_syms.items()}
                    h_syms[handler.name] = []
                final_states.append((h_env, h_imp, h_syms))
                if not _always_exits(handler.body):
                    exit_states.append((h_env, h_imp, h_syms))
                    exit_consts.append(h_const)
            if raise_acc is not None:
                raise_acc.extend(remaining)
            if stmt.finalbody:
                final_in_env, final_in_imp, final_in_syms = _merge_states(final_states)
                cur, cur_imports, cur_const, cur_syms = recurse(
                    stmt.finalbody, final_in_env, final_in_imp, raise_acc, {}, final_in_syms
                )
            elif exit_states:
                cur, cur_imports, cur_syms = _merge_states(exit_states)
                cur_const = exit_consts[0]
                for ec in exit_consts[1:]:
                    cur_const = _merge_const(cur_const, ec)
            else:
                cur, cur_imports, cur_const, cur_syms = body_env, body_imp, body_const, body_syms
        else:
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            sym_snap = {k: list(v) for k, v in cur_syms.items()}
            for child in ast.iter_child_nodes(stmt):
                visit_expr(child, snap, imp_snap, sym_snap)
            _record_assert_stmt(stmt, assert_acc)
            known = _known_names(cur, imp_snap)
            if isinstance(stmt, (ast.Pass, ast.Break, ast.Continue)):
                pass
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                for name in stmt.names:
                    cur_const.pop(name, None)
            elif isinstance(stmt, ast.Return):
                if stmt.value is not None:
                    record_raise(_expr_raises(stmt.value, known, cur_const))
            elif isinstance(stmt, ast.Expr):
                record_raise(_expr_raises(stmt.value, known, cur_const))
            elif isinstance(stmt, ast.Raise):
                record_raise(_raise_stmt_excs(stmt, known, cur, imp_snap, cur_const))
            elif isinstance(stmt, ast.Assert):
                test_val, test_excs = _eval_expr_const(stmt.test, known, cur_const)
                record_raise(test_excs)
                if test_val is not True:
                    msg_excs = _expr_raises(stmt.msg, known, cur_const) if stmt.msg is not None else frozenset()
                    record_raise(_union_excs(frozenset({AssertionError}), msg_excs))
            else:
                record_raise()
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Attribute)
                and isinstance(stmt.value.func.value, ast.Name)
                and stmt.value.func.attr in {"append", "extend"}
                and stmt.value.args
            ):
                var_name = stmt.value.func.value.id
                cur[var_name] = [*cur.get(var_name, []), _Binding(stmt.value.args[0], snap, _span(stmt))]
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                break
    return cur, cur_imports, cur_const, cur_syms


def _bind_call_args(
    helper: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    call: ast.Call,
    caller_env: dict[str, list[_Binding]],
    base_env: dict[str, list[_Binding]],
    caller_syms: _SymMap,
    base_syms: _SymMap,
    caller_scope_id: int,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
    defaults: tuple[tuple[str, _Binding], ...] = (),
    skip_self: bool = False,
) -> tuple[dict[str, list[_Binding]], _SymMap]:
    bound = dict(base_env)
    bound_syms: _SymMap = _fn_base_syms(helper, base_syms)
    span = _span(call)
    assigned: set[str] = set()
    params = [p.arg for p in (*helper.args.posonlyargs, *helper.args.args)]
    if skip_self and params:
        params = params[1:]
    for param, arg in zip(params, call.args):
        bound[param] = [_Binding(arg, caller_env, span)]
        bound_syms[param] = _expr_syms(arg, caller_syms, caller_env, caller_scope_id, classes, class_methods, resolved_bases)
        assigned.add(param)
    for kw in call.keywords:
        if kw.arg:
            bound[kw.arg] = [_Binding(kw.value, caller_env, span)]
            bound_syms[kw.arg] = _expr_syms(kw.value, caller_syms, caller_env, caller_scope_id, classes, class_methods, resolved_bases)
            assigned.add(kw.arg)
    for param, binding in defaults:
        if param not in assigned:
            bound[param] = [binding]
    return bound, bound_syms


def _fn_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    names = {p.arg for p in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)}
    if fn.args.vararg is not None:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        names.add(fn.args.kwarg.arg)
    return names


def _decorator_names(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    if isinstance(fn, ast.Lambda):
        return set()
    out: set[str] = set()
    for dec in fn.decorator_list:
        chain = _attr_chain(dec)
        if chain:
            out.add(chain.rsplit(".", 1)[-1])
    return out


def _receiver_name(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> str | None:
    params = [*fn.args.posonlyargs, *fn.args.args]
    return params[0].arg if params else None


def _c3_mro(
    cls: ast.ClassDef,
    classes: dict[str, ast.ClassDef],
    resolved_bases: dict[int, list[ast.ClassDef]],
    visiting: set[int] | None = None,
) -> list[ast.ClassDef]:
    if visiting is None:
        visiting = set()
    cid = id(cls)
    if cid in visiting:
        return [cls]
    visiting.add(cid)
    try:
        if cid in resolved_bases:
            direct_bases = list(resolved_bases[cid])
        else:
            direct_bases = []
            seen_bases: set[int] = set()
            for base in cls.bases:
                if isinstance(base, ast.Name) and base.id in classes:
                    b_cls = classes[base.id]
                    if id(b_cls) not in seen_bases:
                        seen_bases.add(id(b_cls))
                        direct_bases.append(b_cls)
        if not direct_bases:
            return [cls]
        seqs = [list(_c3_mro(b, classes, resolved_bases, visiting)) for b in direct_bases]
        seqs.append(list(direct_bases))
        result: list[ast.ClassDef] = [cls]
        while True:
            seqs = [s for s in seqs if s]
            if not seqs:
                break
            candidate: ast.ClassDef | None = None
            for seq in seqs:
                head = seq[0]
                if all(all(head is not x for x in s[1:]) for s in seqs):
                    candidate = head
                    break
            if candidate is None:
                for seq in seqs:
                    for item in seq:
                        if all(item is not r for r in result):
                            result.append(item)
                break
            result.append(candidate)
            for seq in seqs:
                if seq[0] is candidate:
                    seq.pop(0)
        return result
    finally:
        visiting.remove(cid)


def _class_bases(
    cls: ast.ClassDef,
    classes: dict[str, ast.ClassDef],
    resolved_bases: dict[int, list[ast.ClassDef]],
    *,
    include_self: bool = True,
    after_cls: ast.ClassDef | None = None,
) -> list[ast.ClassDef]:
    mro = _c3_mro(cls, classes, resolved_bases)
    if after_cls is not None:
        for idx, item in enumerate(mro):
            if item is after_cls:
                return mro[idx + 1 :]
    return mro if include_self else mro[1:]


def _lookup_class_method(
    cls: ast.ClassDef,
    name: str,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
    *,
    include_self: bool = True,
    after_cls: ast.ClassDef | None = None,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef, int] | None:
    for base in _class_bases(cls, classes, resolved_bases, include_self=include_self, after_cls=after_cls):
        hit = class_methods.get(id(base), {}).get(name)
        if hit is not None:
            method, scope_id = hit
            return method, base, scope_id
    return None


def _resolve_helper_calls(
    call: ast.Call,
    cur_fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    cur_cls: ast.ClassDef | None,
    def_cls: ast.ClassDef | None,
    snap: dict[str, list[_Binding]],
    sym_snap: _SymMap,
    cur_scope_id: int,
    helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    resolved_bases: dict[int, list[ast.ClassDef]],
) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, ast.ClassDef | None, ast.ClassDef | None, bool, int, tuple[tuple[str, _Binding], ...]]]:
    cur_params = _fn_param_names(cur_fn)
    if isinstance(call.func, ast.Lambda):
        return [(call.func, None, None, False, cur_scope_id, _fn_default_bindings(call.func, snap, _span(call.func)))]
    if isinstance(call.func, ast.Name):
        name = call.func.id
        if name in sym_snap:
            hits: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, ast.ClassDef | None, ast.ClassDef | None, bool, int, tuple[tuple[str, _Binding], ...]]] = []
            for sym in sym_snap[name]:
                if isinstance(sym, _FnSym):
                    skip = sym.owner_cls is not None and "staticmethod" not in _decorator_names(sym.node)
                    hits.append((sym.node, sym.owner_cls, sym.owner_cls, skip, sym.scope_id, sym.defaults))
                elif isinstance(sym, _ClassSym):
                    init = _lookup_class_method(sym.node, "__init__", classes, class_methods, resolved_bases, include_self=True)
                    if init is not None:
                        method, found_cls, found_scope = init
                        hits.append((method, sym.node, found_cls, True, found_scope, ()))
            return hits
        if name in helpers and name not in cur_params and name not in snap:
            h = helpers[name]
            return [(h, None, None, False, 0, _fn_default_bindings(h, {}, _span(h)))]
        if name in classes and name not in cur_params and name not in snap:
            cls = classes[name]
            init = _lookup_class_method(cls, "__init__", classes, class_methods, resolved_bases, include_self=True)
            if init is not None:
                method, found_cls, found_scope = init
                return [(method, cls, found_cls, True, found_scope, ())]
        return []
    if not isinstance(call.func, ast.Attribute):
        return []
    attr = call.func.attr
    recv = call.func.value
    cur_decs = _decorator_names(cur_fn)
    if (
        isinstance(recv, ast.Call)
        and isinstance(recv.func, ast.Name)
        and recv.func.id == "super"
        and def_cls is not None
        and "staticmethod" not in cur_decs
    ):
        search_cls = cur_cls if cur_cls is not None else def_cls
        hit = _lookup_class_method(search_cls, attr, classes, class_methods, resolved_bases, include_self=False, after_cls=def_cls)
        if hit is not None:
            method, found_cls, found_scope = hit
            return [(method, cur_cls, found_cls, "staticmethod" not in _decorator_names(method), found_scope, ())]
    if isinstance(recv, ast.Call):
        insts = _expr_syms(recv, sym_snap, snap, cur_scope_id, classes, class_methods, resolved_bases)
        hits = []
        for s in insts:
            if isinstance(s, _InstSym):
                hit = _lookup_class_method(s.node, attr, classes, class_methods, resolved_bases, include_self=True)
                if hit is not None:
                    method, found_cls, found_scope = hit
                    hits.append((method, s.node, found_cls, "staticmethod" not in _decorator_names(method), found_scope, ()))
        if hits:
            return hits
    if isinstance(recv, ast.Name):
        recv_param = _receiver_name(cur_fn)
        if cur_cls is not None and "staticmethod" not in cur_decs and recv.id == recv_param and recv.id not in snap:
            hit = _lookup_class_method(cur_cls, attr, classes, class_methods, resolved_bases, include_self=True)
            if hit is not None:
                method, found_cls, found_scope = hit
                return [(method, cur_cls, found_cls, "staticmethod" not in _decorator_names(method), found_scope, ())]
        if recv.id in sym_snap:
            hits = []
            for s in sym_snap[recv.id]:
                if isinstance(s, _InstSym):
                    hit = _lookup_class_method(s.node, attr, classes, class_methods, resolved_bases, include_self=True)
                    if hit is not None:
                        method, found_cls, found_scope = hit
                        hits.append((method, s.node, found_cls, "staticmethod" not in _decorator_names(method), found_scope, ()))
                elif isinstance(s, _ClassSym):
                    hit = _lookup_class_method(s.node, attr, classes, class_methods, resolved_bases, include_self=True)
                    if hit is not None:
                        method, found_cls, found_scope = hit
                        hits.append((method, s.node, found_cls, "classmethod" in _decorator_names(method), found_scope, ()))
            return hits
        if recv.id in classes and recv.id not in snap and recv.id not in cur_params:
            target_cls = classes[recv.id]
            hit = _lookup_class_method(target_cls, attr, classes, class_methods, resolved_bases, include_self=True)
            if hit is not None:
                method, found_cls, found_scope = hit
                return [(method, target_cls, found_cls, "classmethod" in _decorator_names(method), found_scope, ())]
    return []


def _is_subprocess_call(call: ast.Call, imports: dict[str, str]) -> bool:
    chain = _attr_chain(call.func)
    if not chain:
        return False
    parts = chain.split(".")
    if len(parts) == 1:
        return imports.get(parts[0]) == "func"
    if len(parts) == 2 and parts[1] in SUBPROCESS_FUNCS:
        target = imports.get(parts[0])
        return target == "module" or (parts[0] == "subprocess" and target is None)
    return False


def _analyze_test_fn(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    owner_cls: ast.ClassDef | None,
    helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]],
    module_env: dict[str, list[_Binding]],
    module_imports: dict[str, str],
    module_syms: _SymMap,
    module_resolved_bases: dict[int, list[ast.ClassDef]],
    lines: list[str],
) -> tuple[tuple[int, int], list[str]]:
    local_class_methods = {k: dict(v) for k, v in class_methods.items()}
    local_resolved_bases = {k: list(v) for k, v in module_resolved_bases.items()}
    next_scope_id = 1
    scope_frames: dict[int, _ScopeState] = {0: (module_env, module_imports, module_syms)}
    visited_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda] = [fn]
    visited_ids: set[int] = {id(fn)}
    seen_calls: set[tuple[int, int, tuple[str, ...], tuple[tuple[str, tuple[int, ...]], ...], tuple[tuple[str, str], ...]]] = set()
    assert_acc: _AssertCount = [0, 0]
    init_syms = _fn_base_syms(fn, module_syms)
    if owner_cls is not None:
        fn_decs = _decorator_names(fn)
        recv_param = _receiver_name(fn)
        if recv_param is not None and "staticmethod" not in fn_decs:
            sym: _Sym = _ClassSym(owner_cls, 0) if "classmethod" in fn_decs else _InstSym(owner_cls, 0)
            init_syms[recv_param] = [sym]
    queue: list[
        tuple[
            ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
            ast.ClassDef | None,
            ast.ClassDef | None,
            dict[str, list[_Binding]],
            dict[str, str],
            _SymMap,
            dict[int, _ScopeState],
            int,
            bool,
            int,
        ]
    ] = [
        (
            fn,
            owner_cls,
            owner_cls,
            dict(module_env),
            _fn_base_imports(fn, module_imports),
            init_syms,
            dict(scope_frames),
            next_scope_id,
            True,
            0,
        )
    ]
    next_scope_id += 1
    all_calls: list[_CallRecord] = []
    while queue and len(all_calls) < 512:
        cur, cur_cls, def_cls, cur_env, cur_imports, cur_syms, frames, cur_scope_id, count_asserts, depth = queue.pop(0)
        cur_calls: list[_CallRecord] = []
        body_stmts: list[ast.stmt] = [ast.Expr(cur.body)] if isinstance(cur, ast.Lambda) else cur.body
        _collect_calls_in_stmts(
            body_stmts,
            cur_env,
            cur_imports,
            cur_calls,
            None,
            None,
            None,
            cur_syms,
            scope_id=cur_scope_id,
            module_classes=classes,
            class_methods=local_class_methods,
            resolved_bases=local_resolved_bases,
            assert_acc=assert_acc if count_asserts else None,
        )
        all_calls.extend(cur_calls)
        if depth >= 8:
            continue
        for call, snap, imp_snap, sym_snap, call_scope_id in cur_calls:
            call_frames = dict(frames)
            call_frames[call_scope_id] = (snap, imp_snap, sym_snap)
            targets = _resolve_helper_calls(
                call, cur, cur_cls, def_cls, snap, sym_snap, call_scope_id, helpers, classes, local_class_methods, local_resolved_bases
            )
            for helper, next_cls, next_def_cls, skip_self, target_scope_id, defaults in targets:
                base_env, base_imp, base_syms = call_frames.get(target_scope_id, (module_env, module_imports, module_syms))
                bound_env, bound_syms = _bind_call_args(
                    helper,
                    call,
                    snap,
                    base_env,
                    sym_snap,
                    base_syms,
                    call_scope_id,
                    classes,
                    local_class_methods,
                    local_resolved_bases,
                    defaults=defaults,
                    skip_self=skip_self,
                )
                bound_imp = _fn_base_imports(helper, base_imp)
                sig_spans: set[int] = set()
                sig_args, _ = _call_strings(call, snap, sig_spans)
                env_sig = tuple(sorted((k, tuple(id(b.expr) for b in v)) for k, v in bound_env.items()))
                imp_sig = tuple(sorted((k, v) for k, v in bound_imp.items() if v in {"module", "func"}))
                key = (id(helper), id(next_cls) if next_cls is not None else 0, tuple(sig_args), env_sig, imp_sig)
                if key not in seen_calls and len(seen_calls) < 64:
                    seen_calls.add(key)
                    if id(helper) not in visited_ids:
                        visited_ids.add(id(helper))
                        visited_nodes.append(helper)
                    new_scope_id = next_scope_id
                    next_scope_id += 1
                    queue.append(
                        (
                            helper,
                            next_cls,
                            next_def_cls,
                            bound_env,
                            bound_imp,
                            bound_syms,
                            call_frames,
                            new_scope_id,
                            target_scope_id > 0,
                            depth + 1,
                        )
                    )

    used_spans: set[int] = set()
    sub_call_spans: set[int] = set()
    matched_bins: set[str] = set()
    for call, snap, imp_snap, _sym_snap, _sc in all_calls:
        if not _is_subprocess_call(call, imp_snap):
            continue
        sub_call_spans.update(_span(call))
        args, amb = _call_strings(call, snap, used_spans)
        if not amb and "--help" in args and "--force" not in args and "--reboot" not in args:
            continue
        for binary in DESTRUCTIVE_BINS:
            if any(a == binary or a.endswith(f"/{binary}") for a in args):
                matched_bins.add(binary)

    if not matched_bins:
        return (assert_acc[0], assert_acc[1]), []
    unvisited_lines: set[int] = set()
    for n in visited_nodes:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(n):
                if child is n:
                    continue
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(child) not in visited_ids:
                    start = child.body[0].lineno if child.body else child.lineno
                    end = child.end_lineno or start
                    unvisited_lines.update(range(start, end + 1))
                elif isinstance(child, ast.Lambda) and id(child) not in visited_ids:
                    unvisited_lines.update(_span(child))
    node_lines = sorted(
        {
            ln
            for n in visited_nodes
            if not isinstance(n, ast.Lambda)
            for ln in _span(n)
            if ln not in unvisited_lines
        }
    )
    non_sub = "\n".join(
        lines[ln - 1]
        for ln in node_lines
        if ln not in sub_call_spans
        and (ln not in used_spans or any(tok in lines[ln - 1] for tok in _SHIM_TOKENS))
        and "subprocess" not in lines[ln - 1]
        and "Popen" not in lines[ln - 1]
    )
    missing: set[str] = set()
    for binary in matched_bins:
        named = any(tok in non_sub for tok in (f'"{binary}"', f"'{binary}'", f"/{binary}"))
        if not (named and any(tok in non_sub for tok in _SHIM_TOKENS)):
            missing.add(binary)
    return (assert_acc[0], assert_acc[1]), sorted(missing)


def analyze_source(source: str, path: str = "<string>") -> list[Finding]:
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        raise ValueError(f"parse error in {path}: {exc}") from exc

    lines = source.splitlines()
    module_env = _module_bindings(tree)
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    class_methods: dict[int, dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]]] = {}
    resolved_bases: dict[int, list[ast.ClassDef]] = {}
    _, module_imports, _, raw_module_syms = _collect_calls_in_stmts(
        tree.body,
        {},
        {},
        [],
        module_classes=classes,
        class_methods=class_methods,
        resolved_bases=resolved_bases,
    )
    helpers = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(n)}
    for cls in classes.values():
        class_methods.setdefault(
            id(cls),
            {
                m.name: (m, 0)
                for m in cls.body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(m)
            },
        )
    test_names = {n.name for n in tree.body if _is_test_func(n)}
    module_syms: _SymMap = {
        k: [s for s in v if not (isinstance(s, _FnSym) and _is_test_func(s.node))]
        for k, v in raw_module_syms.items()
        if k not in test_names or not any(isinstance(s, _FnSym) and s.node.name == k for s in v)
    }
    findings: list[Finding] = []
    targets: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if _is_test_func(member):
                    assert isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
                    targets.append((member, node))
        elif _is_test_func(node):
            assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            targets.append((node, None))
    for fn, owner_cls in targets:
        if _has_reasoned_allow(fn, lines):
            continue
        (mock_n, real_n), missing = _analyze_test_fn(
            fn,
            owner_cls,
            helpers,
            classes,
            class_methods,
            module_env,
            module_imports,
            module_syms,
            resolved_bases,
            lines,
        )
        if mock_n > 0 and real_n == 0:
            findings.append(Finding("class_A_mock_only", path, fn.name, fn.lineno, f"mock_asserts={mock_n} real_asserts=0"))
        if missing:
            findings.append(Finding("class_C_destructive_unshimmed", path, fn.name, fn.lineno, f"missing_shims={missing}"))
    return findings


def iter_test_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return [p for p in sorted(root.rglob("*.py")) if not any(part in SKIP_PARTS for part in p.parts) and (p.name.startswith("test_") or p.name.endswith("_test.py"))]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail CI on Class A mock-only and Class C unshimmed tests.")
    parser.add_argument("paths", nargs="*", default=["tests"], help="Files or directories to scan")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    parse_errors = scanned = 0
    for raw in args.paths:
        root = Path(raw)
        if not root.exists():
            print(f"error: path not found: {root}", file=sys.stderr)
            return 2
        for path in iter_test_files(root):
            scanned += 1
            try:
                findings.extend(analyze_source(path.read_text(encoding="utf-8", errors="replace"), str(path)))
            except (OSError, ValueError) as exc:
                parse_errors += 1
                print(f"error: {exc}", file=sys.stderr)

    for f in findings:
        print(f"{f.path}:{f.line}: [{f.kind}] {f.name} - {f.detail}")
    print(f"theater-lint: scanned={scanned} findings={len(findings)} parse_errors={parse_errors}", file=sys.stderr)
    return 1 if findings or parse_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
