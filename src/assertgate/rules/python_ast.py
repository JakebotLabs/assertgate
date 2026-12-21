"""Deterministic Python AST rules for theater tests, hollow asserts, and unshimmed ops."""

from __future__ import annotations

import ast
import io
import re
import tokenize

from assertgate.models import Finding, RuleId, Severity

_MOCK_CALLS = frozenset({"assert_called", "assert_called_once", "assert_called_with", "assert_called_once_with", "assert_any_call", "assert_not_called", "assert_has_calls"})
_MOCK_ATTRS = frozenset({"called", "call_count", "await_count", "call_args", "call_args_list"})
_RAISES_SUFFIXES = frozenset({"raises", "assertRaises", "assertRaisesRegex", "assertWarns", "assertWarnsRegex"})
_DESTRUCTIVE_BINS = frozenset({"systemctl", "reboot", "shutdown"})
_SHIM_METHODS = frozenset({"write_text", "write_bytes", "chmod", "symlink_to"})
_SUBPROC_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_PATH_CALLS = frozenset({"str", "Path", "pathlib.Path", "os.fspath", "os.path.join"})
_STR_CALLS = _PATH_CALLS | {"list", "tuple", "shlex.split", "split"}
_Bind = tuple[ast.AST, dict[str, list["_Bind"]]]
_Env = dict[str, list[_Bind]]
_PURE_TAUTOLOGY = (ast.Name, ast.Attribute, ast.Subscript, ast.Constant)
_ALLOW_RE = re.compile(r"(?:theater|assertgate):\s*allow\b(.*)$", re.IGNORECASE)
_PLACEHOLDER_REASONS = frozenset({"", "none", "na", "n/a", "todo", "fixme"})
_WORD_RE = re.compile(r"[A-Za-z0-9]{3,}")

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

def _scan_allows(tree: ast.Module, source: str, path: str) -> tuple[list[Finding], set[int]]:
    findings, reasoned = [], set()
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.COMMENT and (m := _ALLOW_RE.search(tok.string)):
            (reasoned.add(tok.start[0]) if _valid_reason(m.group(1)) else findings.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, tok.start[0], "allow marker missing reason")))
    for qname, fn in _iter_test_fns(tree):
        if m := _ALLOW_RE.search(ast.get_docstring(fn, clean=False) or ""):
            (reasoned.add(fn.lineno) if _valid_reason(m.group(1)) else findings.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, fn.lineno, "allow marker missing reason", qname)))
    return findings, reasoned

def _fn_allows(fn: ast.FunctionDef | ast.AsyncFunctionDef, reasoned: set[int]) -> bool:
    start, end = min([fn.lineno, *(d.lineno for d in fn.decorator_list)]), (fn.end_lineno or fn.lineno)
    return any(start <= ln <= end for ln in reasoned)

def _is_mock_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not): return _is_mock_expr(node.operand)
    if isinstance(node, ast.Attribute): return node.attr in _MOCK_ATTRS
    return isinstance(node, ast.Compare) and any(isinstance(x, ast.Attribute) and x.attr in _MOCK_ATTRS for x in (node.left, *node.comparators))

def _is_hollow_assert(test: ast.AST) -> bool:
    if isinstance(test, ast.Constant): return bool(test.value)
    return isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.Is)) and isinstance(test.left, _PURE_TAUTOLOGY) and isinstance(test.comparators[0], _PURE_TAUTOLOGY) and ast.dump(test.left) == ast.dump(test.comparators[0])

def _called_names(stmts: list[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for s in stmts:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): continue
        for n in ast.walk(s):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Name): names.add(n.func.id)
                elif isinstance(n.func, ast.Attribute): names.add(n.func.attr)
    return names

def _analyze_fn_body(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int, list[int]]:
    mock_n = real_n = 0
    hollow_lines: list[int] = []
    def walk_stmts(stmts: list[ast.stmt], active_calls: set[str]) -> None:
        nonlocal mock_n, real_n
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if s.name in active_calls: walk_stmts(s.body, _called_names(s.body))
            elif isinstance(s, ast.ClassDef):
                continue
            elif isinstance(s, ast.Assert):
                if _is_mock_expr(s.test): mock_n += 1
                elif _is_hollow_assert(s.test): hollow_lines.append(s.lineno)
                else: real_n += 1
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                real_n += sum(1 for item in s.items if isinstance(item.context_expr, ast.Call) and (ch := _chain(item.context_expr.func)) and ch.rsplit(".", 1)[-1] in _RAISES_SUFFIXES)
                walk_stmts(s.body, active_calls)
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and (ch := _chain(s.value.func)):
                leaf = ch.rsplit(".", 1)[-1]
                if leaf in _MOCK_CALLS: mock_n += 1
                elif leaf in _RAISES_SUFFIXES:
                    idx = 2 if leaf.endswith("Regex") else 1
                    if len(s.value.args) > idx and not (isinstance(s.value.args[idx], ast.Constant) and s.value.args[idx].value is None):
                        real_n += 1
                elif ch.startswith("self.assert"):
                    if leaf == "assertTrue" and s.value.args and isinstance(s.value.args[0], ast.Constant) and bool(s.value.args[0].value): hollow_lines.append(s.lineno)
                    else: real_n += 1
            else:
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list): walk_stmts(sub, active_calls)
                for h in getattr(s, "handlers", ()): walk_stmts(h.body, active_calls)
    walk_stmts(fn.body, _called_names(fn.body))
    return mock_n, real_n, hollow_lines

def _check_sut_mock(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str) -> list[Finding]:
    sut = fn.name.removeprefix("test_")
    if len(sut) < 3: return []
    out: list[Finding] = []
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call) or not (ch := _chain(n.func)): continue
        target: str | None = None
        if ch.rsplit(".", 1)[-1] == "patch" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            target = n.args[0].value.rsplit(".", 1)[-1]
        elif ch.endswith("patch.object") and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str):
            target = n.args[1].value
        elif ch.endswith("monkeypatch.setattr") and n.args:
            is_attr = len(n.args) >= 3 or (len(n.args) == 2 and any(k.arg == "value" for k in n.keywords))
            arg = n.args[1] if is_attr else n.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                target = arg.value if is_attr else arg.value.rsplit(".", 1)[-1]
        if target == sut:
            out.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, n.lineno, f"patches test target '{target}'", qname))
    return out

def _subproc_aliases(tree: ast.Module) -> set[str]:
    aliases = {"os.system", "Popen", *(f"subprocess.{f}" for f in _SUBPROC_FUNCS)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                name = a.asname or a.name
                if a.name == "subprocess": aliases.update(f"{name}.{f}" for f in _SUBPROC_FUNCS)
                elif a.asname == "subprocess": aliases.difference_update(f"subprocess.{f}" for f in _SUBPROC_FUNCS)
                elif a.name == "os": aliases.add(f"{name}.system")
        elif isinstance(n, ast.ImportFrom):
            if n.module == "subprocess":
                aliases.update(_SUBPROC_FUNCS if any(a.name == "*" for a in n.names) else (a.asname or a.name for a in n.names if a.name in _SUBPROC_FUNCS))
            elif n.module == "os":
                aliases.update(a.asname or a.name for a in n.names if a.name == "system")
    return aliases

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

def _resolve_strs(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return [node.value]
    if isinstance(node, ast.Name):
        return [s for b in env.get(node.id, ()) if id(b) not in seen for s in _resolve_strs(b[0], b[1], seen | {id(b)})]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [s for e in node.elts for s in _resolve_strs(e, env, seen)]
    if isinstance(node, ast.Starred): return _resolve_strs(node.value, env, seen)
    if isinstance(node, ast.IfExp): return [*_resolve_strs(node.body, env, seen), *_resolve_strs(node.orelse, env, seen)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l, r = _resolve_strs(node.left, env, seen), _resolve_strs(node.right, env, seen)
        return [l[0] + r[0]] if isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant) and l and r else [*l, *r]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div): return _resolve_strs(node.right, env, seen)
    if isinstance(node, ast.JoinedStr):
        parts = [_resolve_strs(v.value if isinstance(v, ast.FormattedValue) else v, env, seen) for v in node.values]
        return ["".join(p[0] for p in parts)] if parts and all(len(p) == 1 for p in parts) else [s for p in parts for s in p]
    if isinstance(node, ast.Call) and _chain(node.func) in _STR_CALLS:
        out = [s for a in node.args for s in _resolve_strs(a, env, seen)]
        return [t for item in out for t in item.split()] if _chain(node.func) in {"shlex.split", "split"} else out
    return []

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

def _is_environ_copy(node: ast.AST) -> bool:
    if _is_environ_target(node): return True
    if isinstance(node, ast.Call):
        ch = _chain(node.func) or ""
        return ch == "os.environ.copy" or (ch == "dict" and bool(node.args) and _is_environ_copy(node.args[0]))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_environ_copy(node.left) or _is_environ_copy(node.right)
    return isinstance(node, ast.Dict) and any(k is None and _is_environ_copy(v) for k, v in zip(node.keys, node.values))

def _has_environ_ref(node: ast.AST) -> bool:
    return any(_is_environ_target(n) for n in ast.walk(node))

def _is_direct_shim(node: ast.AST, paths: set[tuple[str, ...]], env: _Env, seen: frozenset[int] = frozenset()) -> bool:
    if isinstance(node, ast.Name) and node.id in env:
        return any(_is_direct_shim(b[0], paths, b[1], seen | {id(b)}) for b in env[node.id] if id(b) not in seen)
    target = node.elts[0] if isinstance(node, (ast.List, ast.Tuple)) and node.elts else node
    if isinstance(target, ast.JoinedStr) and target.values and isinstance(target.values[0], ast.FormattedValue):
        target = target.values[0].value
    return (p := _path_parts(target, env, seen)) is not None and p in paths

def _refs_shim_dir(expr: ast.AST, paths: set[tuple[str, ...]], dirs: set[tuple[str, ...]], env: _Env, seen: frozenset[int] = frozenset()) -> bool:
    if (p := _path_parts(expr, env, seen)) is not None: return p in dirs
    if isinstance(expr, ast.Attribute) and expr.attr == "parent":
        return (p := _path_parts(expr.value, env, seen)) is not None and p in paths
    if isinstance(expr, ast.Call) and _chain(expr.func) in {"os.path.dirname", "dirname"} and expr.args:
        return (p := _path_parts(expr.args[0], env, seen)) is not None and p in paths
    if isinstance(expr, ast.Name):
        return expr.id in env and any(_refs_shim_dir(b[0], paths, dirs, b[1], seen | {id(b)}) for b in env[expr.id] if id(b) not in seen)
    return any(_refs_shim_dir(c, paths, dirs, env, seen) for c in ast.iter_child_nodes(expr))

def _env_path_bindings(node: ast.AST, env: _Env, env_paths: dict[str, list[_Bind]], global_paths: list[_Bind]) -> list[_Bind]:
    if isinstance(node, ast.Name):
        if node.id in env_paths: return env_paths[node.id]
        if node.id in env:
            b, b_env = env[node.id][-1]
            return _env_path_bindings(b, b_env, env_paths, global_paths)
        return []
    if vals := _dict_path_vals(node): return [(v, env) for v in vals]
    return list(global_paths) if _is_environ_copy(node) else []

def _check_destructive(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str, aliases: set[str], mod_env: _Env) -> Finding | None:
    shim_paths: dict[str, set[tuple[str, ...]]] = {}
    shim_dirs: dict[str, set[tuple[str, ...]]] = {}
    env_paths: dict[str, list[_Bind]] = {}
    global_paths: list[_Bind] = []
    active = _called_names(fn.body)

    def scan_expr(node: ast.AST, env: _Env) -> Finding | None:
        nonlocal global_paths
        if isinstance(node, ast.Lambda): return None
        if isinstance(node, ast.Call):
            for arg in (*node.args, *(k.value for k in node.keywords)):
                if bad := scan_expr(arg, env): return bad
            if bad := scan_expr(node.func, env): return bad
            ch = _chain(node.func) or ""
            if isinstance(node.func, ast.Attribute) and node.func.attr in _SHIM_METHODS:
                if (parts := _path_parts(node.func.value, env)) and parts[-1] in _DESTRUCTIVE_BINS:
                    shim_paths.setdefault(parts[-1], set()).add(parts)
                    if len(parts) >= 2: shim_dirs.setdefault(parts[-1], set()).add(parts[:-1])
            elif ch.endswith("monkeypatch.setenv") and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "PATH":
                val = node.args[1] if len(node.args) >= 2 else next((k.value for k in node.keywords if k.arg == "value"), None)
                if val is not None:
                    keep = len(node.args) >= 3 or any(k.arg == "prepend" and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in node.keywords) or _has_environ_ref(val)
                    global_paths = [*global_paths, (val, dict(env))] if keep else [(val, dict(env))]
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "update":
                vals = [(v, dict(env)) for a in node.args for v in _dict_path_vals(a)] + [(k.value, dict(env)) for k in node.keywords if k.arg == "PATH"]
                if vals:
                    if _chain(node.func.value) == "os.environ": global_paths = [*global_paths, *vals] if any(_has_environ_ref(v) for v, _ in vals) else vals
                    elif isinstance(node.func.value, ast.Name): env_paths[node.func.value.id] = vals
            elif ch in aliases:
                cmd = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
                if cmd is not None:
                    tokens = [t for s in _resolve_strs(cmd, env) for t in (s.split() if " " in s else [s])]
                    if not (("--help" in tokens and "--force" not in tokens and "--reboot" not in tokens) or (tokens and tokens[0] == "bash" and "-n" in tokens)):
                        hit = next((b for b in _DESTRUCTIVE_BINS if any(t == b or t.endswith(f"/{b}") for t in tokens)), None)
                        if hit and not _is_direct_shim(cmd, shim_paths.get(hit, set()), env):
                            env_kw = next((k.value for k in node.keywords if k.arg == "env"), None)
                            use_env = env_kw is not None and not (isinstance(env_kw, ast.Constant) and env_kw.value is None)
                            pbinds = _env_path_bindings(env_kw, env, env_paths, global_paths) if use_env else global_paths  # type: ignore[arg-type]
                            if not any(_refs_shim_dir(e, shim_paths.get(hit, set()), shim_dirs.get(hit, set()), snap) for e, snap in pbinds):
                                return Finding(RuleId.DESTRUCTIVE_UNSHIMMED, Severity.ERROR, path, node.lineno, f"unshimmed destructive command '{hit}'", qname)
            return None
        for child in ast.iter_child_nodes(node):
            if bad := scan_expr(child, env): return bad
        return None

    def assign_target(target: ast.AST, value: ast.AST, env: _Env, snap: _Env) -> None:
        nonlocal global_paths
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value == "PATH":
            if _chain(target.value) == "os.environ":
                global_paths = [*global_paths, (value, snap)] if _has_environ_ref(value) else [(value, snap)]
            elif isinstance(target.value, ast.Name):
                keep = any(isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == target.value.id for n in ast.walk(value))
                env_paths[target.value.id] = [*env_paths.get(target.value.id, []), (value, snap)] if keep else [(value, snap)]
            return
        if isinstance(target, ast.Name):
            if vals := _dict_path_vals(value): env_paths[target.id] = [(v, snap) for v in vals]
            elif _is_environ_copy(value): env_paths[target.id] = list(global_paths)
            elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "copy" and isinstance(value.func.value, ast.Name) and value.func.value.id in env_paths:
                env_paths[target.id] = list(env_paths[value.func.value.id])
            else: env_paths.pop(target.id, None)
        _bind(env, target, value, snap)

    def walk_stmts(stmts: list[ast.stmt], env: _Env) -> Finding | None:
        nonlocal global_paths, env_paths
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if s.name in active and (bad := walk_stmts(s.body, dict(env))): return bad
            elif isinstance(s, ast.ClassDef):
                continue
            elif isinstance(s, ast.Assign) or (isinstance(s, ast.AnnAssign) and s.value is not None):
                if bad := scan_expr(s.value, env): return bad  # type: ignore[arg-type]
                snap = dict(env)
                for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)): assign_target(t, s.value, env, snap)  # type: ignore[arg-type]
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                saved = list(global_paths)
                for item in s.items:
                    if bad := scan_expr(item.context_expr, env): return bad
                    c = item.context_expr
                    if isinstance(c, ast.Call) and (_chain(c.func) or "").endswith("patch.dict") and len(c.args) >= 2 and _is_environ_target(c.args[0]):
                        vals = [(v, dict(env)) for v in _dict_path_vals(c.args[1])] + [(k.value, dict(env)) for k in c.keywords if k.arg == "PATH"]
                        if vals: global_paths = vals
                        elif any(k.arg == "clear" and isinstance(k.value, ast.Constant) and k.value.value for k in c.keywords): global_paths = []
                bad = walk_stmts(s.body, env)
                global_paths = saved
                if bad: return bad
            elif isinstance(s, ast.If):
                if bad := scan_expr(s.test, env): return bad
                env_a, env_b = dict(env), dict(env)
                gp_saved, ep_saved = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                if bad := walk_stmts(s.body, env_a): return bad
                gp_a, ep_a = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                global_paths, env_paths = list(gp_saved), {k: list(v) for k, v in ep_saved.items()}
                if bad := walk_stmts(s.orelse, env_b): return bad
                gp_b, ep_b = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                global_paths = [x for x in gp_a if x in gp_b] if s.orelse else list(gp_saved)
                env_paths = {k: [x for x in ep_a[k] if x in ep_b[k]] for k in set(ep_a) & set(ep_b)} if s.orelse else ep_saved
                for k in set(env_a) | set(env_b):
                    va, vb = env_a.get(k, []), env_b.get(k, [])
                    env[k] = va if va == vb else [*va, *(b for b in vb if id(b) not in {id(x) for x in va})]
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar)):
                for attr in ("iter", "test"):
                    if (expr := getattr(s, attr, None)) is not None and (bad := scan_expr(expr, env)): return bad
                for attr in ("body", "orelse", "finalbody"):
                    if isinstance(sub := getattr(s, attr, None), list) and (bad := walk_stmts(sub, env)): return bad
                for h in getattr(s, "handlers", ()):
                    if bad := walk_stmts(h.body, env): return bad
            else:
                for child in ast.iter_child_nodes(s):
                    if bad := scan_expr(child, env): return bad
        return None

    return walk_stmts(fn.body, dict(mod_env))

def _module_env(tree: ast.Module) -> _Env:
    env: _Env = {}
    for s in tree.body:
        if isinstance(s, ast.Assign):
            snap = dict(env)
            for t in s.targets: _bind(env, t, s.value, snap)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            _bind(env, s.target, s.value, dict(env))
    return env

def scan_python_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow asserts, SUT mocks, unshimmed ops, and unreasoned allows."""
    tree = _parse(source, path)
    aliases, mod_env = _subproc_aliases(tree), _module_env(tree)
    findings, reasoned = _scan_allows(tree, source, path)
    for qname, fn in _iter_test_fns(tree):
        if _fn_allows(fn, reasoned): continue
        mock_n, real_n, hollow_lines = _analyze_fn_body(fn)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, fn.lineno, f"mock_asserts={mock_n} real_asserts=0", qname))
        findings.extend(Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, ln, "hollow constant or tautological assertion", qname) for ln in hollow_lines)
        findings.extend(_check_sut_mock(fn, qname, path))
        if bad := _check_destructive(fn, qname, path, aliases, mod_env): findings.append(bad)
    return findings
