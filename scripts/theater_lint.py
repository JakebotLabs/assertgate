"""Minimal Class A/C AST theater-lint gate for AssertGate CI."""

from __future__ import annotations

import argparse
import ast
import re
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


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    name: str
    line: int
    detail: str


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


def _call_strings(call: ast.Call) -> list[str]:
    out: list[str] = []

    def collect(node: ast.AST) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
        elif isinstance(node, (ast.List, ast.Tuple)):
            for elt in node.elts:
                collect(elt)

    for arg in (*call.args, *(kw.value for kw in call.keywords)):
        collect(arg)
    return out


def _is_subprocess_call(call: ast.Call) -> bool:
    chain = _attr_chain(call.func)
    parts = chain.split(".") if chain else []
    return (len(parts) == 2 and parts[0] == "subprocess" and parts[1] in SUBPROCESS_FUNCS) or (
        bool(parts) and parts[-1] == "Popen"
    )


def _missing_shims(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    helpers: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    lines: list[str],
) -> list[str]:
    seen: set[str] = set()
    queue: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, int]] = [(fn, 0)]
    nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = [fn]
    while queue:
        cur, depth = queue.pop(0)
        if depth >= 8:
            continue
        for child in ast.walk(cur):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                name = child.func.id
                if name in helpers and name not in seen:
                    seen.add(name)
                    nodes.append(helpers[name])
                    queue.append((helpers[name], depth + 1))

    combined = "\n".join("\n".join(lines[n.lineno - 1 : (n.end_lineno or n.lineno)]) for n in nodes)
    non_sub = "\n".join(ln for ln in combined.splitlines() if "subprocess" not in ln and "Popen" not in ln)
    missing: set[str] = set()
    for node in nodes:
        for child in ast.walk(node):
            if not isinstance(child, ast.Call) or not _is_subprocess_call(child):
                continue
            args = _call_strings(child)
            if "--help" in args and "--force" not in args and "--reboot" not in args:
                continue
            for binary in DESTRUCTIVE_BINS:
                if any(a == binary or a.endswith(f"/{binary}") for a in args):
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
    helpers = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_test_func(n)}
    findings: list[Finding] = []
    targets = [fn for node in tree.body for fn in (node.body if isinstance(node, ast.ClassDef) else [node]) if _is_test_func(fn)]
    for fn in targets:
        assert isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
        if _has_reasoned_allow(fn, lines):
            continue
        mock_n, real_n = _count_asserts(fn.body)
        if mock_n > 0 and real_n == 0:
            findings.append(Finding("class_A_mock_only", path, fn.name, fn.lineno, f"mock_asserts={mock_n} real_asserts=0"))
        missing = _missing_shims(fn, helpers, lines)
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
