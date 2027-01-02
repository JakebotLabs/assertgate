"""Guard: the TS/JS credit scanners share one control-flow traversal instead of copying it."""
from __future__ import annotations
import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
TAMPERING = SRC / "assertgate" / "rules" / "ts_js_tampering.py"
SCAN_KW = ("if", "for", "while", "switch", "with", "try", "do", "function", "class")
VERIFIED_KW = ("if", "for", "while", "switch", "with", "do", "function", "class")
SCAN_HELPER, VERIFIED_HELPER = "_skip_scan_control", "_walk_verified_credits"
SCANNERS = ("_scan_str_consts_and_tocontain", "_scan_tobedefined_and_keys_eq", "_scan_io_and_ctor_map")
VERIFIED = ("_verified_throws_credits", "_verified_match_object_credits")

def _str_tuple(node: ast.AST) -> tuple[str, ...] | None:
    if isinstance(node, ast.Tuple) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return tuple(e.value for e in node.elts)
    return None

def _owners(tree: ast.Module) -> list[tuple[ast.AST, str]]:
    out: list[tuple[ast.AST, str]] = []
    def walk(node: ast.AST, owner: str) -> None:
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
            out.append((child, name)); walk(child, name)
    walk(tree, "<module>")
    return out

def _copied_traversals() -> list[str]:
    hits: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node, owner in _owners(tree):
            tup = _str_tuple(node)
            if tup == SCAN_KW and owner != SCAN_HELPER:
                hits.append(f"{path.relative_to(SRC)}:{node.lineno}: {owner}() copies the scanner control-flow skip")
            if tup == VERIFIED_KW and owner != VERIFIED_HELPER:
                hits.append(f"{path.relative_to(SRC)}:{node.lineno}: {owner}() copies the verified-credit control-flow skip")
    return hits

def _calls(tree: ast.Module, fn: str) -> set[str]:
    target = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn)
    return {n.func.id for n in ast.walk(target) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}

def test_credit_scanners_reuse_the_shared_traversal() -> None:
    hits = _copied_traversals()
    assert not hits, "copied TS/JS traversal; reuse the shared traversal (_skip_scan_control / _walk_verified_credits in ts_js_tampering.py):\n" + "\n".join(hits)

def test_credit_scanners_call_the_shared_traversal() -> None:
    tree = ast.parse(TAMPERING.read_text(encoding="utf-8"))
    defined = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    missing = [h for h in (SCAN_HELPER, VERIFIED_HELPER) if h not in defined]
    missing += [f"{fn}() -> {SCAN_HELPER}()" for fn in SCANNERS if fn in defined and SCAN_HELPER not in _calls(tree, fn)]
    missing += [f"{fn}() -> {VERIFIED_HELPER}()" for fn in VERIFIED if fn in defined and VERIFIED_HELPER not in _calls(tree, fn)]
    missing += [f"{fn}()" for fn in (*SCANNERS, *VERIFIED) if fn not in defined]
    assert not missing, "these must use the shared TS/JS traversal: " + ", ".join(missing)
