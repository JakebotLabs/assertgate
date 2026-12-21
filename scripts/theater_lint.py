"""Minimal Class A/C AST theater-lint gate for AssertGate CI."""

from __future__ import annotations

import argparse
import ast
import builtins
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


def _expr_may_raise(expr: ast.AST, known_names: set[str]) -> bool:
    if isinstance(expr, ast.Constant):
        return False
    if isinstance(expr, ast.Name):
        return expr.id not in known_names
    if isinstance(expr, ast.Lambda):
        defaults = [*expr.args.defaults, *(d for d in expr.args.kw_defaults if d is not None)]
        return any(_expr_may_raise(d, known_names) for d in defaults)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return any(_expr_may_raise(e, known_names) for e in expr.elts)
    if isinstance(expr, ast.Dict):
        return any(
            k is None or _expr_may_raise(k, known_names) or _expr_may_raise(v, known_names)
            for k, v in zip(expr.keys, expr.values)
        )
    return True


def _target_may_raise(target: ast.AST, value: ast.AST | None) -> bool:
    if isinstance(target, ast.Name):
        return False
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
    ):
        return any(_target_may_raise(t, v) for t, v in zip(target.elts, value.elts))
    return True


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
    raise_acc: list[tuple[dict[str, list[_Binding]], dict[str, str]]] | None = None,
) -> tuple[dict[str, list[_Binding]], dict[str, str]]:
    cur = dict(env)
    cur_imports = dict(imports)

    def record_raise() -> None:
        if raise_acc is not None:
            raise_acc.append((dict(cur), dict(cur_imports)))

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
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if stmt.decorator_list or (isinstance(stmt, ast.ClassDef) and stmt.bases):
                record_raise()
            cur_imports = dict(cur_imports)
            cur_imports[stmt.name] = "other"
        elif isinstance(stmt, ast.Assign):
            snap = dict(cur)
            orig_imp = cur_imports
            visit_expr(stmt.value, snap, dict(orig_imp))
            if _expr_may_raise(stmt.value, _known_names(cur, orig_imp)) or any(
                _target_may_raise(t, stmt.value) for t in stmt.targets
            ):
                record_raise()
            new_imp = dict(orig_imp)
            for target in stmt.targets:
                _bind_target(cur, target, stmt.value, _span(stmt), snap)
                _apply_shadow(new_imp, target, stmt.value, orig_imp)
            cur_imports = new_imp
        elif isinstance(stmt, ast.AnnAssign):
            snap = dict(cur)
            visit_expr(stmt.value, snap, dict(cur_imports))
            if stmt.value is not None:
                if _expr_may_raise(stmt.value, _known_names(cur, cur_imports)) or _target_may_raise(
                    stmt.target, stmt.value
                ):
                    record_raise()
                _bind_target(cur, stmt.target, stmt.value, _span(stmt), snap)
                cur_imports = _shadow_imports(cur_imports, stmt.target, stmt.value)
        elif isinstance(stmt, ast.AugAssign):
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            visit_expr(stmt.target, snap, imp_snap)
            visit_expr(stmt.value, snap, imp_snap)
            record_raise()
            if isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                cur[stmt.target.id] = [*cur.get(stmt.target.id, []), _Binding(stmt.value, snap, _span(stmt))]
            cur_imports = _shadow_imports(cur_imports, stmt.target)
        elif isinstance(stmt, ast.Delete):
            snap = dict(cur)
            orig_imp = cur_imports
            imp_snap = dict(orig_imp)
            known = _known_names(cur, orig_imp)
            if any(not isinstance(t, ast.Name) or t.id not in known for t in stmt.targets):
                record_raise()
            new_imp = dict(orig_imp)
            for target in stmt.targets:
                visit_expr(target, snap, imp_snap)
                _apply_shadow(new_imp, target, None, orig_imp)
            cur_imports = new_imp
        elif isinstance(stmt, ast.If):
            visit_expr(stmt.test, dict(cur), dict(cur_imports))
            if _expr_may_raise(stmt.test, _known_names(cur, cur_imports)):
                record_raise()
            body_env, body_imp = _collect_calls_in_stmts(stmt.body, cur, cur_imports, out, raise_acc)
            else_env, else_imp = _collect_calls_in_stmts(stmt.orelse, cur, cur_imports, out, raise_acc)
            cur = _merge_env(body_env, else_env)
            cur_imports = _merge_imports(body_imp, else_imp)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            header = stmt.test if isinstance(stmt, ast.While) else stmt.iter
            visit_expr(header, dict(cur), dict(cur_imports))
            if isinstance(stmt, (ast.For, ast.AsyncFor)) or _expr_may_raise(
                header, _known_names(cur, cur_imports)
            ):
                record_raise()
            body_start_imp = _shadow_imports(cur_imports, stmt.target) if isinstance(stmt, (ast.For, ast.AsyncFor)) else cur_imports
            body_env, body_imp = _collect_calls_in_stmts(stmt.body, cur, body_start_imp, out, raise_acc)
            else_env, else_imp = _collect_calls_in_stmts(
                stmt.orelse, _merge_env(cur, body_env), _merge_imports(cur_imports, body_imp), out, raise_acc
            )
            cur = _merge_env(cur, _merge_env(body_env, else_env))
            cur_imports = _merge_imports(cur_imports, _merge_imports(body_imp, else_imp))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                visit_expr(item.context_expr, dict(cur), dict(cur_imports))
                record_raise()
                if item.optional_vars is not None:
                    cur_imports = _shadow_imports(cur_imports, item.optional_vars)
            cur, cur_imports = _collect_calls_in_stmts(stmt.body, cur, cur_imports, out, raise_acc)
        elif isinstance(stmt, ast.Try):
            body_raises: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = []
            body_env, body_imp = _collect_calls_in_stmts(stmt.body, cur, cur_imports, out, body_raises)
            if raise_acc is not None:
                raise_acc.extend(body_raises)
            handler_in_env, handler_in_imp = _merge_states(body_raises) if body_raises else (body_env, body_imp)
            else_env, else_imp = _collect_calls_in_stmts(stmt.orelse, body_env, body_imp, out, raise_acc)
            exit_states: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = []
            if not _always_exits(stmt.body) and not _always_exits(stmt.orelse):
                exit_states.append((else_env, else_imp))
            final_states: list[tuple[dict[str, list[_Binding]], dict[str, str]]] = [(else_env, else_imp), *body_raises]
            for handler in stmt.handlers:
                visit_expr(handler.type, handler_in_env, dict(handler_in_imp))
                h_start_imp = dict(handler_in_imp)
                if handler.name:
                    h_start_imp[handler.name] = "other"
                h_env, h_imp = _collect_calls_in_stmts(handler.body, handler_in_env, h_start_imp, out, raise_acc)
                if handler.name:
                    h_imp = dict(h_imp)
                    h_imp[handler.name] = "other"
                final_states.append((h_env, h_imp))
                if not _always_exits(handler.body):
                    exit_states.append((h_env, h_imp))
            if stmt.finalbody:
                final_in_env, final_in_imp = _merge_states(final_states)
                cur, cur_imports = _collect_calls_in_stmts(stmt.finalbody, final_in_env, final_in_imp, out, raise_acc)
            else:
                cur, cur_imports = _merge_states(exit_states) if exit_states else (body_env, body_imp)
        else:
            snap = dict(cur)
            imp_snap = dict(cur_imports)
            for child in ast.iter_child_nodes(stmt):
                visit_expr(child, snap, imp_snap)
            known = _known_names(cur, imp_snap)
            if isinstance(stmt, (ast.Pass, ast.Break, ast.Continue, ast.Global, ast.Nonlocal)):
                pass
            elif isinstance(stmt, ast.Return):
                if stmt.value is not None and _expr_may_raise(stmt.value, known):
                    record_raise()
            elif isinstance(stmt, ast.Expr):
                if _expr_may_raise(stmt.value, known):
                    record_raise()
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
    return cur, cur_imports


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


def _class_bases(
    cls: ast.ClassDef,
    classes: dict[str, ast.ClassDef],
    *,
    include_self: bool = True,
) -> list[ast.ClassDef]:
    out: list[ast.ClassDef] = []
    seen: set[int] = set()
    queue = (
        [cls]
        if include_self
        else [classes[b.id] for b in cls.bases if isinstance(b, ast.Name) and b.id in classes]
    )
    while queue:
        cur = queue.pop(0)
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        out.append(cur)
        for base in cur.bases:
            if isinstance(base, ast.Name) and base.id in classes:
                queue.append(classes[base.id])
    return out


def _lookup_class_method(
    cls: ast.ClassDef,
    name: str,
    classes: dict[str, ast.ClassDef],
    class_methods: dict[int, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]],
    *,
    include_self: bool = True,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef] | None:
    for base in _class_bases(cls, classes, include_self=include_self):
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
        hit = _lookup_class_method(def_cls, attr, classes, class_methods, include_self=False)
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
