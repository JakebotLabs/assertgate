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


def _has_reasoned_allow(node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]) -> bool:
    start = min([node.lineno, *(d.lineno for d in node.decorator_list)]) - 1
    end = node.end_lineno or node.lineno
    return bool(_ALLOW_REASON_RE.search("\n".join(lines[start:end])))


def _count_asserts(body: list[ast.stmt]) -> tuple[int, int]:
    mock_n = real_n = 0

    def walk(stmts: list[ast.stmt]) -> None:
        nonlocal mock_n, real_n
        for stmt in stmts:
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                walk(stmt.body)
                walk(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                walk(stmt.body)
            elif isinstance(stmt, ast.Try):
                for block in (stmt.body, stmt.orelse, stmt.finalbody, *(h.body for h in stmt.handlers)):
                    walk(block)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                walk(stmt.body)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                chain = _attr_chain(stmt.value.func)
                if chain and chain.rsplit(".", 1)[-1] in MOCK_ASSERT_ATTRS:
                    mock_n += 1
            elif isinstance(stmt, ast.Assert):
                if _is_mock_assert_expr(stmt.test):
                    mock_n += 1
                else:
                    real_n += 1

    walk(body)
    return mock_n, real_n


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
    states: list[tuple[dict[str, list[_Binding]], dict[str, str]]],
) -> tuple[dict[str, list[_Binding]], dict[str, str]]:
    env, imp = states[0]
    for next_env, next_imp in states[1:]:
        env = _merge_env(env, next_env)
        imp = _merge_imports(imp, next_imp)
    return env, imp


def _always_exits(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse and _always_exits(stmt.body) and _always_exits(stmt.orelse):
            return True
    return False


def _fn_base_imports(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    module_imports: dict[str, str],
) -> dict[str, str]:
    out = dict(module_imports)
    params = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    if fn.args.vararg is not None:
        params.append(fn.args.vararg)
    if fn.args.kwarg is not None:
        params.append(fn.args.kwarg)
    for param in params:
        out[param.arg] = "other"
    return out


def _collect_calls_in_stmts(
    stmts: list[ast.stmt],
    env: dict[str, list[_Binding]],
    imports: dict[str, str],
    out: list[tuple[ast.Call, dict[str, list[_Binding]], dict[str, str]]],
    raise_acc: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet]] | None = None,
    const_env: dict[str, object] | None = None,
    nonconst_names: frozenset[str] | None = None,
) -> tuple[dict[str, list[_Binding]], dict[str, str], dict[str, object]]:
    cur = dict(env)
    cur_imports = dict(imports)
    cur_const = dict(const_env) if const_env is not None else {}
    blocked_const = nonconst_names if nonconst_names is not None else _scoped_nonconsts(stmts)

    def record_raise(exc_types: _ExcSet = None) -> None:
        if raise_acc is not None and (exc_types is None or exc_types):
            raise_acc.append((dict(cur), dict(cur_imports), exc_types))

    def visit_expr(
        expr: ast.AST | None,
        snap: dict[str, list[_Binding]],
        imp_snap: dict[str, str],
    ) -> None:
        if expr is None:
            return
        if isinstance(expr, ast.Call):
            out.append((expr, snap, imp_snap))
        for child in ast.iter_child_nodes(expr):
            visit_expr(child, snap, imp_snap)

    for stmt in stmts:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            record_raise()
            cur_imports = dict(cur_imports)
            _apply_import(stmt, cur_imports)
            for alias in stmt.names:
                if alias.name != "*":
                    cur_const.pop(alias.asname or alias.name.split(".", 1)[0], None)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if stmt.decorator_list or (isinstance(stmt, ast.ClassDef) and stmt.bases):
                record_raise()
            cur_imports = dict(cur_imports)
            cur_imports[stmt.name] = "other"
            cur_const.pop(stmt.name, None)
        elif isinstance(stmt, ast.Assign):
            snap = dict(cur)
            orig_imp = cur_imports
            visit_expr(stmt.value, snap, dict(orig_imp))
            val_const, val_excs = _eval_expr_const(stmt.value, _known_names(cur, orig_imp), cur_const)
            tgt_excs = _union_excs(*(_target_raises(t, stmt.value) for t in stmt.targets))
            record_raise(_union_excs(val_excs, tgt_excs))
            new_imp = dict(orig_imp)
            for target in stmt.targets:
                _bind_target(cur, target, stmt.value, _span(stmt), snap)
                _apply_shadow(new_imp, target, stmt.value, orig_imp)
                if isinstance(target, ast.Name) and val_const is not _UNKNOWN and target.id not in blocked_const:
                    cur_const[target.id] = val_const
                else:
                    _drop_const_target(cur_const, target)
            cur_imports = new_imp
        elif isinstance(stmt, ast.AnnAssign):
            snap = dict(cur)
            visit_expr(stmt.value, snap, dict(cur_imports))
            if stmt.value is not None:
                val_const, val_excs = _eval_expr_const(stmt.value, _known_names(cur, cur_imports), cur_const)
                record_raise(_union_excs(val_excs, _target_raises(stmt.target, stmt.value)))
                _bind_target(cur, stmt.target, stmt.value, _span(stmt), snap)
                cur_imports = _shadow_imports(cur_imports, stmt.target, stmt.value)
                if isinstance(stmt.target, ast.Name) and val_const is not _UNKNOWN and stmt.target.id not in blocked_const:
                    cur_const[stmt.target.id] = val_const
                else:
                    _drop_const_target(cur_const, stmt.target)
        elif isinstance(stmt, ast.AugAssign):
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            visit_expr(stmt.target, snap, imp_snap)
            visit_expr(stmt.value, snap, imp_snap)
            record_raise()
            if isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                cur[stmt.target.id] = [*cur.get(stmt.target.id, []), _Binding(stmt.value, snap, _span(stmt))]
            cur_imports = _shadow_imports(cur_imports, stmt.target)
            _drop_const_target(cur_const, stmt.target)
        elif isinstance(stmt, ast.Delete):
            snap = dict(cur)
            orig_imp = cur_imports
            imp_snap = dict(orig_imp)
            known = _known_names(cur, orig_imp)
            if any(not isinstance(t, ast.Name) for t in stmt.targets):
                record_raise()
            elif any(isinstance(t, ast.Name) and t.id not in known for t in stmt.targets):
                record_raise(frozenset({NameError}))
            new_imp = dict(orig_imp)
            for target in stmt.targets:
                visit_expr(target, snap, imp_snap)
                _apply_shadow(new_imp, target, None, orig_imp)
                _drop_const_target(cur_const, target)
            cur_imports = new_imp
        elif isinstance(stmt, ast.If):
            visit_expr(stmt.test, dict(cur), dict(cur_imports))
            record_raise(_expr_raises(stmt.test, _known_names(cur, cur_imports), cur_const))
            body_env, body_imp, body_const = _collect_calls_in_stmts(
                stmt.body, cur, cur_imports, out, raise_acc, cur_const, blocked_const
            )
            else_env, else_imp, else_const = _collect_calls_in_stmts(
                stmt.orelse, cur, cur_imports, out, raise_acc, cur_const, blocked_const
            )
            cur = _merge_env(body_env, else_env)
            cur_imports = _merge_imports(body_imp, else_imp)
            cur_const = _merge_const(body_const, else_const)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            loop_const = dict(cur_const)
            for name in _assigned_names_in_stmts(stmt.body):
                loop_const.pop(name, None)
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                _drop_const_target(loop_const, stmt.target)
            header = stmt.test if isinstance(stmt, ast.While) else stmt.iter
            visit_expr(header, dict(cur), dict(cur_imports))
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                record_raise()
            else:
                record_raise(_expr_raises(header, _known_names(cur, cur_imports), loop_const))
            body_start_imp = _shadow_imports(cur_imports, stmt.target) if isinstance(stmt, (ast.For, ast.AsyncFor)) else cur_imports
            body_env, body_imp, body_const = _collect_calls_in_stmts(
                stmt.body, cur, body_start_imp, out, raise_acc, loop_const, blocked_const
            )
            else_env, else_imp, else_const = _collect_calls_in_stmts(
                stmt.orelse,
                _merge_env(cur, body_env),
                _merge_imports(cur_imports, body_imp),
                out,
                raise_acc,
                _merge_const(loop_const, body_const),
                blocked_const,
            )
            cur = _merge_env(cur, _merge_env(body_env, else_env))
            cur_imports = _merge_imports(cur_imports, _merge_imports(body_imp, else_imp))
            cur_const = _merge_const(loop_const, _merge_const(body_const, else_const))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                visit_expr(item.context_expr, dict(cur), dict(cur_imports))
                record_raise()
                if item.optional_vars is not None:
                    cur_imports = _shadow_imports(cur_imports, item.optional_vars)
                    _drop_const_target(cur_const, item.optional_vars)
            cur, cur_imports, cur_const = _collect_calls_in_stmts(
                stmt.body, cur, cur_imports, out, raise_acc, cur_const, blocked_const
            )
        elif isinstance(stmt, ast.Try):
            body_raises: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet]] = []
            body_env, body_imp, body_const = _collect_calls_in_stmts(
                stmt.body, cur, cur_imports, out, body_raises, cur_const, blocked_const
            )
            remaining = list(body_raises)
            else_env, else_imp, else_const = _collect_calls_in_stmts(
                stmt.orelse, body_env, body_imp, out, raise_acc, body_const, blocked_const
            )
            exit_states: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = []
            exit_consts: list[dict[str, object]] = []
            if not _always_exits(stmt.body) and not _always_exits(stmt.orelse):
                exit_states.append((else_env, else_imp))
                exit_consts.append(else_const)
            final_states: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = [
                (else_env, else_imp),
                *((r_env, r_imp) for r_env, r_imp, _ in body_raises),
            ]
            for handler in stmt.handlers:
                matched: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = []
                next_remaining: list[tuple[dict[str, list[_Binding]], dict[str, str], _ExcSet]] = []
                for r_env, r_imp, r_excs in remaining:
                    if handler.type is None:
                        matched.append((r_env, r_imp))
                        continue
                    h_types = _builtin_exc_types(handler.type, r_env, r_imp)
                    if h_types is None:
                        matched.append((r_env, r_imp))
                        next_remaining.append((r_env, r_imp, r_excs))
                    elif r_excs is None:
                        matched.append((r_env, r_imp))
                        next_remaining.append((r_env, r_imp, None))
                    else:
                        caught = {e for e in r_excs if issubclass(e, h_types)}
                        uncaught = r_excs - caught
                        if caught:
                            matched.append((r_env, r_imp))
                        if uncaught:
                            next_remaining.append((r_env, r_imp, frozenset(uncaught)))
                remaining = next_remaining
                handler_in_env, handler_in_imp = _merge_states(matched) if matched else (body_env, body_imp)
                visit_expr(handler.type, handler_in_env, dict(handler_in_imp))
                h_start_imp = dict(handler_in_imp)
                if handler.name:
                    h_start_imp[handler.name] = "other"
                h_env, h_imp, h_const = _collect_calls_in_stmts(
                    handler.body, handler_in_env, h_start_imp, out, raise_acc, {}, blocked_const
                )
                if handler.name:
                    h_imp = dict(h_imp)
                    h_imp[handler.name] = "other"
                final_states.append((h_env, h_imp))
                if not _always_exits(handler.body):
                    exit_states.append((h_env, h_imp))
                    exit_consts.append(h_const)
            if raise_acc is not None:
                raise_acc.extend(remaining)
            if stmt.finalbody:
                final_in_env, final_in_imp = _merge_states(final_states)
                cur, cur_imports, cur_const = _collect_calls_in_stmts(
                    stmt.finalbody, final_in_env, final_in_imp, out, raise_acc, {}, blocked_const
                )
            elif exit_states:
                cur, cur_imports = _merge_states(exit_states)
                cur_const = exit_consts[0]
                for ec in exit_consts[1:]:
                    cur_const = _merge_const(cur_const, ec)
            else:
                cur, cur_imports, cur_const = body_env, body_imp, body_const
        else:
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            for child in ast.iter_child_nodes(stmt):
                visit_expr(child, snap, imp_snap)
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
    return cur, cur_imports, cur_const


def _bind_call_args(
    helper: ast.FunctionDef | ast.AsyncFunctionDef,
    call: ast.Call,
    caller_env: dict[str, list[_Binding]],
    base_env: dict[str, list[_Binding]],
    skip_self: bool = False,
) -> dict[str, list[_Binding]]:
    bound = dict(base_env)
    span = _span(call)
    params = [p.arg for p in (*helper.args.posonlyargs, *helper.args.args)]
    if skip_self and params:
        params = params[1:]
    for param, arg in zip(params, call.args):
        bound[param] = [_Binding(arg, caller_env, span)]
    for kw in call.keywords:
        if kw.arg:
            bound[kw.arg] = [_Binding(kw.value, caller_env, span)]
    return bound


def _fn_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = {p.arg for p in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)}
    if fn.args.vararg is not None:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        names.add(fn.args.kwarg.arg)
    return names


def _decorator_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    out: set[str] = set()
    for dec in fn.decorator_list:
        chain = _attr_chain(dec)
        if chain:
            out.add(chain.rsplit(".", 1)[-1])
    return out


def _receiver_name(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    params = [*fn.args.posonlyargs, *fn.args.args]
    return params[0].arg if params else None


def _c3_mro(
    cls: ast.ClassDef,
    classes: dict[str, ast.ClassDef],
    visiting: set[int] | None = None,
) -> list[ast.ClassDef]:
    if visiting is None:
        visiting = set()
    cid = id(cls)
    if cid in visiting:
        return [cls]
    visiting.add(cid)
    try:
        direct_bases: list[ast.ClassDef] = []
        seen_bases: set[int] = set()
        for base in cls.bases:
            if isinstance(base, ast.Name) and base.id in classes:
                b_cls = classes[base.id]
                if id(b_cls) not in seen_bases:
                    seen_bases.add(id(b_cls))
                    direct_bases.append(b_cls)
        if not direct_bases:
            return [cls]
        seqs = [list(_c3_mro(b, classes, visiting)) for b in direct_bases]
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
    *,
    include_self: bool = True,
    after_cls: ast.ClassDef | None = None,
) -> list[ast.ClassDef]:
    mro = _c3_mro(cls, classes)
    if after_cls is not None:
        for idx, item in enumerate(mro):
            if item is after_cls:
                return mro[idx + 1 :]
    return mro if include_self else mro[1:]


def _lookup_class_method(
    cls: ast.ClassDef,
    name: str,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]],
    *,
    include_self: bool = True,
    after_cls: ast.ClassDef | None = None,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef] | None:
    for base in _class_bases(cls, classes, include_self=include_self, after_cls=after_cls):
        method = class_methods.get(id(base), {}).get(name)
        if method is not None:
            return method, base
    return None


def _resolve_helper_call(
    call: ast.Call,
    cur_fn: ast.FunctionDef | ast.AsyncFunctionDef,
    cur_cls: ast.ClassDef | None,
    def_cls: ast.ClassDef | None,
    snap: dict[str, list[_Binding]],
    helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None, ast.ClassDef | None, bool] | None:
    cur_params = _fn_param_names(cur_fn)
    if isinstance(call.func, ast.Name) and call.func.id in helpers:
        if call.func.id not in cur_params and call.func.id not in snap:
            return helpers[call.func.id], None, None, False
        return None
    if not isinstance(call.func, ast.Attribute):
        return None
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
        hit = _lookup_class_method(search_cls, attr, classes, class_methods, include_self=False, after_cls=def_cls)
        if hit is not None:
            method, found_cls = hit
            return method, cur_cls, found_cls, "staticmethod" not in _decorator_names(method)
    if isinstance(recv, ast.Name):
        recv_param = _receiver_name(cur_fn)
        if cur_cls is not None and "staticmethod" not in cur_decs and recv.id == recv_param and recv.id not in snap:
            hit = _lookup_class_method(cur_cls, attr, classes, class_methods, include_self=True)
            if hit is not None:
                method, found_cls = hit
                return method, cur_cls, found_cls, "staticmethod" not in _decorator_names(method)
        if recv.id in classes and recv.id not in snap and recv.id not in cur_params:
            target_cls = classes[recv.id]
            hit = _lookup_class_method(target_cls, attr, classes, class_methods, include_self=True)
            if hit is not None:
                method, found_cls = hit
                return method, target_cls, found_cls, "classmethod" in _decorator_names(method)
    return None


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


def _missing_shims(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    owner_cls: ast.ClassDef | None,
    helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]],
    module_env: dict[str, list[_Binding]],
    module_imports: dict[str, str],
    lines: list[str],
) -> list[str]:
    visited_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = [fn]
    seen_calls: set[tuple[int, int, tuple[str, ...]]] = set()
    queue: list[
        tuple[
            ast.FunctionDef | ast.AsyncFunctionDef,
            ast.ClassDef | None,
            ast.ClassDef | None,
            dict[str, list[_Binding]],
            dict[str, str],
            int,
        ]
    ] = [(fn, owner_cls, owner_cls, dict(module_env), _fn_base_imports(fn, module_imports), 0)]
    all_calls: list[tuple[ast.Call, dict[str, list[_Binding]], dict[str, str]]] = []
    while queue and len(all_calls) < 512:
        cur, cur_cls, def_cls, cur_env, cur_imports, depth = queue.pop(0)
        cur_calls: list[tuple[ast.Call, dict[str, list[_Binding]], dict[str, str]]] = []
        _collect_calls_in_stmts(cur.body, cur_env, cur_imports, cur_calls)
        all_calls.extend(cur_calls)
        if depth >= 8:
            continue
        for call, snap, _imp_snap in cur_calls:
            resolved = _resolve_helper_call(call, cur, cur_cls, def_cls, snap, helpers, classes, class_methods)
            if resolved is None:
                continue
            helper, next_cls, next_def_cls, skip_self = resolved
            sig_spans: set[int] = set()
            sig_args, _ = _call_strings(call, snap, sig_spans)
            key = (id(helper), id(next_cls) if next_cls is not None else 0, tuple(sig_args))
            if key not in seen_calls and len(seen_calls) < 64:
                seen_calls.add(key)
                visited_nodes.append(helper)
                queue.append(
                    (
                        helper,
                        next_cls,
                        next_def_cls,
                        _bind_call_args(helper, call, snap, module_env, skip_self=skip_self),
                        _fn_base_imports(helper, module_imports),
                        depth + 1,
                    )
                )

    used_spans: set[int] = set()
    sub_call_spans: set[int] = set()
    matched_bins: set[str] = set()
    for call, snap, imp_snap in all_calls:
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
        return []
    node_lines = sorted({ln for n in visited_nodes for ln in range(n.lineno, (n.end_lineno or n.lineno) + 1)})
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
    return sorted(missing)


def analyze_source(source: str, path: str = "<string>") -> list[Finding]:
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        raise ValueError(f"parse error in {path}: {exc}") from exc

    lines = source.splitlines()
    module_env = _module_bindings(tree)
    module_imports = _collect_calls_in_stmts(tree.body, {}, {}, [])[1]
    helpers = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(n)}
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    class_methods = {
        id(cls): {
            m.name: m for m in cls.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(m)
        }
        for cls in classes.values()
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
        mock_n, real_n = _count_asserts(fn.body)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding("class_A_mock_only", path, fn.name, fn.lineno, f"mock_asserts={mock_n} real_asserts=0"))
        missing = _missing_shims(fn, owner_cls, helpers, classes, class_methods, module_env, module_imports, lines)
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
