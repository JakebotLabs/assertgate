"""Deterministic Python AST rules for theater tests, hollow asserts, and unshimmed ops."""

from __future__ import annotations

import ast
import io
import re
import shlex
import stat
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
_MAX_CMDS = 32
_Bind = tuple[ast.AST, dict[str, list["_Bind"]]]
_Env = dict[str, list[_Bind]]
_Scope = dict[str, str]
_Helpers = dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, _Env, bool]]
_REAL_PREFIXES = ("mod:subprocess", "fn:subprocess.", "fn:os.system")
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

def _default_scope() -> _Scope:
    return {"subprocess": "mod:subprocess", "os": "mod:os", "Popen": "fn:subprocess.Popen", "stat": "mod:stat"}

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

def _bind_helper(helpers: _Helpers, target: ast.AST, value: ast.AST, orig: _Helpers, scope: _Scope) -> None:
    if isinstance(target, ast.Name):
        if isinstance(value, ast.Name) and value.id in orig and target.id not in scope:
            helpers[target.id] = orig[value.id]
        else:
            helpers.pop(target.id, None)
    else:
        for nm in _target_names(target): helpers.pop(nm, None)

def _apply_import(scope: _Scope, node: ast.Import | ast.ImportFrom) -> None:
    if isinstance(node, ast.Import):
        for a in node.names:
            local = a.asname or a.name.split(".", 1)[0]
            if a.name == "subprocess": scope[local] = "mod:subprocess"
            elif a.name == "os" or (a.asname is None and a.name.startswith("os.")): scope[local] = "mod:os"
            elif a.name == "stat": scope[local] = "mod:stat"
            else: scope.pop(local, None)
    else:
        for a in node.names:
            if a.name == "*":
                if node.level == 0 and node.module == "subprocess":
                    scope.update({f: f"fn:subprocess.{f}" for f in _SUBPROC_FUNCS})
                elif node.level == 0 and node.module == "stat":
                    scope.update({k: f"stat:{k}" for k in _STAT_MODES})
                continue
            local = a.asname or a.name
            if node.level == 0 and node.module == "subprocess" and a.name in _SUBPROC_FUNCS:
                scope[local] = f"fn:subprocess.{a.name}"
            elif node.level == 0 and node.module == "os" and a.name in {"system", "chmod", "symlink"}:
                scope[local] = f"fn:os.{a.name}"
            elif node.level == 0 and node.module == "stat" and a.name in _STAT_MODES:
                scope[local] = f"stat:{a.name}"
            else:
                scope.pop(local, None)

def _resolve_sym(ch: str, scope: _Scope) -> str | None:
    if not ch: return None
    parts = ch.split(".", 1)
    kind = scope.get(parts[0])
    if kind is None: return None
    if len(parts) == 1: return kind
    if kind == "mod:subprocess" and parts[1] in _SUBPROC_FUNCS: return f"fn:subprocess.{parts[1]}"
    if kind == "mod:os" and parts[1] in {"system", "chmod", "symlink"}: return f"fn:os.{parts[1]}"
    if kind == "mod:stat" and parts[1] in _STAT_MODES: return f"stat:{parts[1]}"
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

def _resolve_cmds(node: ast.AST, env: _Env, seen: frozenset[int] = frozenset()) -> list[list[str]]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return [[node.value]]
    if isinstance(node, ast.Name):
        if node.id not in env: return [[""]]
        out: list[list[str]] = []
        for b in env[node.id]:
            if id(b) not in seen: out.extend(_resolve_cmds(b[0], b[1], seen | {id(b)}))
        return out[:_MAX_CMDS] or [[""]]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return _seq_product([_resolve_cmds(e, env, seen) for e in node.elts])
    if isinstance(node, ast.Starred): return _resolve_cmds(node.value, env, seen)
    if isinstance(node, ast.IfExp):
        return [*_resolve_cmds(node.body, env, seen), *_resolve_cmds(node.orelse, env, seen)][:_MAX_CMDS]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l, r = _resolve_cmds(node.left, env, seen), _resolve_cmds(node.right, env, seen)
        is_str = isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant) and isinstance(node.left.value, str) and isinstance(node.right.value, str)
        if is_str and l and r: return [[l[0][0] + r[0][0]]]
        return _seq_product([l, r])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div): return _resolve_cmds(node.right, env, seen)
    if isinstance(node, ast.JoinedStr):
        parts = [_resolve_cmds(v.value if isinstance(v, ast.FormattedValue) else v, env, seen) for v in node.values]
        return [["".join(p[0][0] for p in parts if p and p[0])]] if parts else [[""]]
    if isinstance(node, ast.Call) and (ch := _chain(node.func)) in _STR_CALLS:
        if ch in {"shlex.split", "split"}:
            src = _resolve_cmds(node.args[0], env, seen) if node.args else ([_resolve_cmds(node.func.value, env, seen)[0]] if isinstance(node.func, ast.Attribute) else [])
            return [_split_single_arg(c[0]) for c in src if c] or [[""]]
        if ch in {"list", "tuple"} and node.args: return _resolve_cmds(node.args[0], env, seen)
        if ch == "os.path.join" and node.args:
            return [["/".join(c[0] for arg in node.args for c in _resolve_cmds(arg, env, seen)[:1] if c)]]
        if node.args: return _resolve_cmds(node.args[0], env, seen)
    return [[""]]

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

def _check_destructive(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str, mod_scope: _Scope, mod_env: _Env, mod_helpers: _Helpers) -> Finding | None:
    shim_paths: dict[str, set[tuple[str, ...]]] = {}
    exec_paths: set[tuple[str, ...]] = set()
    symlinks: dict[tuple[str, ...], tuple[str, ...]] = {}
    env_paths: dict[str, list[_Bind]] = {}
    global_paths: list[_Bind] = []
    call_stack: set[int] = set()
    fn_scope = dict(mod_scope)
    fn_helpers = dict(mod_helpers)
    for nm in _param_names(fn.args): fn_scope.pop(nm, None); fn_helpers.pop(nm, None)

    def _drop(target: ast.AST, scope: _Scope, helpers: _Helpers) -> None:
        for nm in _target_names(target):
            scope.pop(nm, None); helpers.pop(nm, None)

    def call_helper(hnode: ast.FunctionDef | ast.AsyncFunctionDef, def_env: _Env, is_mod: bool, call: ast.Call, env: _Env, scope: _Scope, helpers: _Helpers) -> Finding | None:
        if id(hnode) in call_stack: return None
        snap, snap_sc = dict(env), dict(scope)
        def_sc = mod_scope if is_mod else scope
        c_env = dict(def_env) if is_mod else dict(env)
        c_sc = dict(mod_scope) if is_mod else dict(scope)
        c_hlp = dict(mod_helpers) if is_mod else dict(helpers)
        for nm in _param_names(hnode.args): c_sc.pop(nm, None); c_hlp.pop(nm, None)
        def _bind_arg(name: str, expr: ast.AST, arg_env: _Env, arg_sc: _Scope) -> None:
            c_env[name] = [(expr, arg_env)]
            if (sym := _resolve_sym(_chain(expr) or "", arg_sc)) is not None: c_sc[name] = sym
        pos = [*hnode.args.posonlyargs, *hnode.args.args]
        off = len(pos) - len(hnode.args.defaults)
        for i, p in enumerate(pos):
            kw = next((k.value for k in call.keywords if k.arg == p.arg), None)
            if i < len(call.args) and not isinstance(call.args[i], ast.Starred): _bind_arg(p.arg, call.args[i], snap, snap_sc)
            elif kw is not None: _bind_arg(p.arg, kw, snap, snap_sc)
            elif i >= off: _bind_arg(p.arg, hnode.args.defaults[i - off], def_env, def_sc)
        for p, dv in zip(hnode.args.kwonlyargs, hnode.args.kw_defaults):
            kw = next((k.value for k in call.keywords if k.arg == p.arg), None)
            if kw is not None: _bind_arg(p.arg, kw, snap, snap_sc)
            elif dv is not None: _bind_arg(p.arg, dv, def_env, def_sc)
        call_stack.add(id(hnode))
        try: return walk_stmts(hnode.body, c_env, c_sc, c_hlp)
        finally: call_stack.discard(id(hnode))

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

    def _snap_fx() -> tuple[list[_Bind], dict[str, list[_Bind]], dict[str, set[tuple[str, ...]]], set[tuple[str, ...]], dict[tuple[str, ...], tuple[str, ...]]]:
        return list(global_paths), {k: list(v) for k, v in env_paths.items()}, {k: set(v) for k, v in shim_paths.items()}, set(exec_paths), dict(symlinks)

    def _restore_fx(st: tuple[list[_Bind], dict[str, list[_Bind]], dict[str, set[tuple[str, ...]]], set[tuple[str, ...]], dict[tuple[str, ...], tuple[str, ...]]]) -> None:
        nonlocal global_paths, env_paths, shim_paths, exec_paths, symlinks
        global_paths, env_paths = list(st[0]), {k: list(v) for k, v in st[1].items()}
        shim_paths, exec_paths, symlinks = {k: set(v) for k, v in st[2].items()}, set(st[3]), dict(st[4])

    def _intersect_fx(a: tuple[list[_Bind], dict[str, list[_Bind]], dict[str, set[tuple[str, ...]]], set[tuple[str, ...]], dict[tuple[str, ...], tuple[str, ...]]], b: tuple[list[_Bind], dict[str, list[_Bind]], dict[str, set[tuple[str, ...]]], set[tuple[str, ...]], dict[tuple[str, ...], tuple[str, ...]]]) -> None:
        nonlocal global_paths, env_paths, shim_paths, exec_paths, symlinks
        global_paths = [x for x in a[0] if x in b[0]]
        env_paths = {k: [x for x in a[1][k] if x in b[1][k]] for k in set(a[1]) & set(b[1])}
        shim_paths = {k: a[2][k] & b[2][k] for k in set(a[2]) & set(b[2])}
        exec_paths = a[3] & b[3]
        symlinks = {k: v for k, v in a[4].items() if b[4].get(k) == v}

    def scan_expr(node: ast.AST, env: _Env, scope: _Scope, helpers: _Helpers, awaited: bool = False) -> Finding | None:
        nonlocal global_paths
        if isinstance(node, ast.Lambda): return None
        if isinstance(node, ast.Await): return scan_expr(node.value, env, scope, helpers, awaited=True)
        if isinstance(node, ast.IfExp):
            if bad := scan_expr(node.test, env, scope, helpers): return bad
            saved = _snap_fx()
            if bad := scan_expr(node.body, env, dict(scope), dict(helpers), awaited): return bad
            fx_a = _snap_fx()
            _restore_fx(saved)
            if bad := scan_expr(node.orelse, env, dict(scope), dict(helpers), awaited): return bad
            _intersect_fx(fx_a, _snap_fx())
            return None
        if isinstance(node, ast.NamedExpr):
            if bad := scan_expr(node.value, env, scope, helpers, awaited): return bad
            orig_sc, orig_hlp = dict(scope), dict(helpers)
            _drop(node.target, scope, helpers)
            _bind_scope(scope, node.target, node.value, orig_sc)
            _bind_helper(helpers, node.target, node.value, orig_hlp, scope)
            return None
        if isinstance(node, ast.Call):
            for arg in (*node.args, *(k.value for k in node.keywords)):
                if bad := scan_expr(arg, env, scope, helpers): return bad
            if bad := scan_expr(node.func, env, scope, helpers): return bad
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
                        pbinds = _env_path_bindings(env_kw, env, env_paths, global_paths) if use_env else global_paths  # type: ignore[arg-type]
                        if not any(_refs_shim_dir(e, exec_hits, exec_dirs, snap) for e, snap in pbinds):
                            return Finding(RuleId.DESTRUCTIVE_UNSHIMMED, Severity.ERROR, path, node.lineno, f"unshimmed destructive command '{hit}'", qname)
            elif isinstance(node.func, ast.Name) and node.func.id in helpers:
                hnode, def_env, is_mod = helpers[node.func.id]
                if awaited or not isinstance(hnode, ast.AsyncFunctionDef):
                    if bad := call_helper(hnode, def_env, is_mod, node, env, scope, helpers): return bad
            return None
        for child in ast.iter_child_nodes(node):
            if bad := scan_expr(child, env, scope, helpers): return bad
        return None

    def assign_target(target: ast.AST, value: ast.AST, env: _Env, snap: _Env, scope: _Scope, orig_sc: _Scope, helpers: _Helpers, orig_hlp: _Helpers) -> None:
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
        _drop(target, scope, helpers)
        _bind_scope(scope, target, value, orig_sc)
        _bind_helper(helpers, target, value, orig_hlp, scope)
        _bind(env, target, value, snap)

    def walk_stmts(stmts: list[ast.stmt], env: _Env, scope: _Scope, helpers: _Helpers) -> Finding | None:
        nonlocal global_paths, env_paths, shim_paths, exec_paths, symlinks
        for s in stmts:
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                _apply_import(scope, s)
                for a in s.names:
                    if a.name != "*": helpers.pop(a.asname or a.name.split(".", 1)[0], None)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                helpers[s.name] = (s, dict(env), False); scope.pop(s.name, None)
            elif isinstance(s, ast.ClassDef):
                scope.pop(s.name, None); helpers.pop(s.name, None)
            elif isinstance(s, ast.Assign) or (isinstance(s, ast.AnnAssign) and s.value is not None):
                if bad := scan_expr(s.value, env, scope, helpers): return bad  # type: ignore[arg-type]
                snap, orig_sc, orig_hlp = dict(env), dict(scope), dict(helpers)
                for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)): assign_target(t, s.value, env, snap, scope, orig_sc, helpers, orig_hlp)  # type: ignore[arg-type]
            elif isinstance(s, ast.AugAssign):
                if bad := scan_expr(s.value, env, scope, helpers): return bad
                _drop(s.target, scope, helpers)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                saved = list(global_paths)
                for item in s.items:
                    if bad := scan_expr(item.context_expr, env, scope, helpers): return bad
                    c = item.context_expr
                    if isinstance(c, ast.Call) and (_chain(c.func) or "").endswith("patch.dict") and len(c.args) >= 2 and _is_environ_target(c.args[0]):
                        vals = [(v, dict(env)) for v in _dict_path_vals(c.args[1])] + [(k.value, dict(env)) for k in c.keywords if k.arg == "PATH"]
                        if vals: global_paths = vals
                        elif any(k.arg == "clear" and isinstance(k.value, ast.Constant) and k.value.value for k in c.keywords): global_paths = []
                    if item.optional_vars is not None: _drop(item.optional_vars, scope, helpers)
                bad = walk_stmts(s.body, env, scope, helpers)
                global_paths = saved
                if bad: return bad
            elif isinstance(s, ast.If):
                if bad := scan_expr(s.test, env, scope, helpers): return bad
                env_a, env_b, sc_a, sc_b, sc_saved = dict(env), dict(env), dict(scope), dict(scope), dict(scope)
                h_a, h_b, h_saved = dict(helpers), dict(helpers), dict(helpers)
                gp_saved, ep_saved = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                sh_saved, ex_saved, sy_saved = {k: set(v) for k, v in shim_paths.items()}, set(exec_paths), dict(symlinks)
                if bad := walk_stmts(s.body, env_a, sc_a, h_a): return bad
                gp_a, ep_a = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                sh_a, ex_a, sy_a = {k: set(v) for k, v in shim_paths.items()}, set(exec_paths), dict(symlinks)
                global_paths, env_paths = list(gp_saved), {k: list(v) for k, v in ep_saved.items()}
                shim_paths, exec_paths, symlinks = {k: set(v) for k, v in sh_saved.items()}, set(ex_saved), dict(sy_saved)
                if bad := walk_stmts(s.orelse, env_b, sc_b, h_b): return bad
                gp_b, ep_b = list(global_paths), {k: list(v) for k, v in env_paths.items()}
                sh_b, ex_b, sy_b = {k: set(v) for k, v in shim_paths.items()}, set(exec_paths), dict(symlinks)
                global_paths = [x for x in gp_a if x in gp_b] if s.orelse else list(gp_saved)
                env_paths = {k: [x for x in ep_a[k] if x in ep_b[k]] for k in set(ep_a) & set(ep_b)} if s.orelse else ep_saved
                shim_paths = {k: sh_a[k] & sh_b[k] for k in set(sh_a) & set(sh_b)} if s.orelse else sh_saved
                exec_paths = (ex_a & ex_b) if s.orelse else ex_saved
                symlinks = {k: v for k, v in sy_a.items() if sy_b.get(k) == v} if s.orelse else sy_saved
                merged_sc = _merge_scopes(sc_a, sc_b) if s.orelse else _merge_scopes(sc_saved, sc_a)
                scope.clear(); scope.update(merged_sc)
                merged_h = {k: v for k, v in h_a.items() if h_b.get(k) == v} if s.orelse else h_saved
                helpers.clear(); helpers.update(merged_h)
                for k in set(env_a) | set(env_b):
                    va, vb = env_a.get(k, []), env_b.get(k, [])
                    env[k] = va if va == vb else [*va, *(b for b in vb if id(b) not in {id(x) for x in va})]
            elif isinstance(s, (ast.For, ast.AsyncFor)):
                if bad := scan_expr(s.iter, env, scope, helpers): return bad
                _drop(s.target, scope, helpers)
                for attr in ("body", "orelse"):
                    if isinstance(sub := getattr(s, attr, None), list) and (bad := walk_stmts(sub, env, scope, helpers)): return bad
            elif isinstance(s, (ast.Try, ast.TryStar)):
                pre_sc, pre_h = dict(scope), dict(helpers)
                if bad := walk_stmts(s.body, env, scope, helpers): return bad
                merged_sc, merged_h = dict(scope), dict(helpers)
                for h in s.handlers:
                    h_sc, h_hlp = dict(pre_sc), dict(pre_h)
                    if h.name: h_sc.pop(h.name, None); h_hlp.pop(h.name, None)
                    if bad := walk_stmts(h.body, env, h_sc, h_hlp): return bad
                    merged_sc = _merge_scopes(merged_sc, h_sc)
                    merged_h = {k: v for k, v in merged_h.items() if h_hlp.get(k) == v}
                if s.orelse and (bad := walk_stmts(s.orelse, env, scope, helpers)): return bad
                merged_sc = _merge_scopes(merged_sc, scope)
                merged_h = {k: v for k, v in merged_h.items() if helpers.get(k) == v}
                if s.finalbody and (bad := walk_stmts(s.finalbody, env, merged_sc, merged_h)): return bad
                scope.clear(); scope.update(merged_sc); helpers.clear(); helpers.update(merged_h)
            elif isinstance(s, ast.While):
                if bad := scan_expr(s.test, env, scope, helpers): return bad
                for attr in ("body", "orelse"):
                    if isinstance(sub := getattr(s, attr, None), list) and (bad := walk_stmts(sub, env, scope, helpers)): return bad
            else:
                for child in ast.iter_child_nodes(s):
                    if bad := scan_expr(child, env, scope, helpers): return bad
        return None

    return walk_stmts(fn.body, dict(mod_env), fn_scope, fn_helpers)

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

def _module_helpers(tree: ast.Module, mod_env: _Env, mod_scope: _Scope) -> _Helpers:
    helpers: _Helpers = {}
    for s in tree.body:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_test_fn(s): helpers.pop(s.name, None)
            else: helpers[s.name] = (s, mod_env, True)
        elif isinstance(s, ast.ClassDef): helpers.pop(s.name, None)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            for a in s.names:
                if a.name != "*": helpers.pop(a.asname or a.name.split(".", 1)[0], None)
        elif isinstance(s, ast.Assign) or (isinstance(s, ast.AnnAssign) and s.value is not None):
            orig = dict(helpers)
            for t in (s.targets if isinstance(s, ast.Assign) else (s.target,)): _bind_helper(helpers, t, s.value, orig, mod_scope)  # type: ignore[arg-type]
    return helpers

def scan_python_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow asserts, SUT mocks, unshimmed ops, and unreasoned allows."""
    tree = _parse(source, path)
    mod_scope = _module_scope(tree)
    mod_env = _module_env(tree)
    mod_helpers = _module_helpers(tree, mod_env, mod_scope)
    findings, reasoned = _scan_allows(tree, source, path)
    for qname, fn in _iter_test_fns(tree):
        if _fn_allows(fn, reasoned): continue
        mock_n, real_n, hollow_lines = _analyze_fn_body(fn)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, fn.lineno, f"mock_asserts={mock_n} real_asserts=0", qname))
        findings.extend(Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, ln, "hollow constant or tautological assertion", qname) for ln in hollow_lines)
        findings.extend(_check_sut_mock(fn, qname, path))
        if bad := _check_destructive(fn, qname, path, mod_scope, mod_env, mod_helpers): findings.append(bad)
    return findings
