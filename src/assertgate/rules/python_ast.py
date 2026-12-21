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
                elif leaf in _RAISES_SUFFIXES: real_n += 1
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
        elif ch.endswith(("patch.object", "monkeypatch.setattr")) and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str):
            target = n.args[1].value
        if target == sut:
            out.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, n.lineno, f"patches test target '{target}'", qname))
    return out

def _subproc_aliases(tree: ast.Module) -> set[str]:
    aliases = {"os.system", "Popen"}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            aliases.update(f"{a.asname or a.name}." for a in n.names if a.name == "subprocess")
        elif isinstance(n, ast.ImportFrom) and n.module == "subprocess":
            aliases.update(a.asname or a.name for a in n.names if a.name in _SUBPROC_FUNCS)
    return aliases

def _fn_shims_bin(fn: ast.FunctionDef | ast.AsyncFunctionDef, binary: str) -> bool:
    bound: set[str] = set()
    for n in ast.walk(fn):
        tgts = n.targets if isinstance(n, ast.Assign) else ([n.target] if isinstance(n, ast.AnnAssign) and n.value else [])
        if tgts and n.value is not None and any(isinstance(c, ast.Constant) and isinstance(c.value, str) and binary in c.value for c in ast.walk(n.value)):
            bound.update(t.id for t in tgts if isinstance(t, ast.Name))
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _SHIM_METHODS:
            if any((isinstance(c, ast.Constant) and isinstance(c.value, str) and binary in c.value) or (isinstance(c, ast.Name) and c.id in bound) for c in ast.walk(n.func.value)):
                return True
    return False

def _check_destructive(fn: ast.FunctionDef | ast.AsyncFunctionDef, qname: str, path: str, aliases: set[str]) -> Finding | None:
    prefixes = tuple(a for a in aliases if a.endswith("."))
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and (ch := _chain(n.func)) and (ch in aliases or (prefixes and ch.startswith(prefixes))):
            strs = [c.value for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            if "--help" in strs or (strs and strs[0] == "bash" and "-n" in strs): continue
            hit = next((b for b in _DESTRUCTIVE_BINS if b in strs or any(s.split(" ", 1)[0] == b for s in strs)), None)
            if hit and not _fn_shims_bin(fn, hit):
                return Finding(RuleId.DESTRUCTIVE_UNSHIMMED, Severity.ERROR, path, n.lineno, f"unshimmed destructive command '{hit}'", qname)
    return None

def scan_python_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow asserts, SUT mocks, unshimmed ops, and unreasoned allows."""
    tree = _parse(source, path)
    aliases = _subproc_aliases(tree)
    findings, reasoned = _scan_allows(tree, source, path)
    for qname, fn in _iter_test_fns(tree):
        if _fn_allows(fn, reasoned): continue
        mock_n, real_n, hollow_lines = _analyze_fn_body(fn)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, fn.lineno, f"mock_asserts={mock_n} real_asserts=0", qname))
        findings.extend(Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, ln, "hollow constant or tautological assertion", qname) for ln in hollow_lines)
        findings.extend(_check_sut_mock(fn, qname, path))
        if bad := _check_destructive(fn, qname, path, aliases): findings.append(bad)
    return findings
