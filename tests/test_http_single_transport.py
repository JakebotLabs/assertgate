"""Guard against duplicating the shared HTTP transport."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "assertgate"
SHARED = "_http.py"


def _transport_violations(source: str) -> list[str]:
    tree = ast.parse(source)
    openers = {"build_opener", "OpenerDirector"}
    redirects = {"HTTPRedirectHandler"}

    def matches(node: ast.AST, names: set[str]) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr in names) or (isinstance(node, ast.Name) and node.id in names)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in openers:
                    openers.add(alias.asname or alias.name)
                elif alias.name == "HTTPRedirectHandler":
                    redirects.add(alias.asname or alias.name)
    # Follow simple assignments that alias the opener or redirect handler.
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for names in (openers, redirects):
                    if matches(node.value, names):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and target.id not in names:
                                names.add(target.id)
                                changed = True

    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and matches(node.func, openers):
            found.append(f"line {node.lineno}: builds an HTTP opener")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
            attr = node.args[1]
            if isinstance(attr, ast.Constant) and attr.value in ("build_opener", "OpenerDirector", "HTTPRedirectHandler"):
                found.append(f"line {node.lineno}: accesses {attr.value}")
        elif isinstance(node, ast.ClassDef):
            overrides = any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "redirect_request" for item in node.body)
            if overrides or any(matches(base, redirects) for base in node.bases):
                found.append(f"line {node.lineno}: defines redirect handler {node.name}")
    return found


def _scan(root: Path) -> dict[str, list[str]]:
    result = {}
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root).as_posix()
        if relative == SHARED:
            continue
        found = _transport_violations(path.read_text(encoding="utf-8"))
        if found:
            result[relative] = found
    return result


def test_http_opener_and_redirect_handler_are_only_defined_in_shared_module() -> None:
    violations = _scan(SRC)
    assert not violations, f"HTTP openers and redirect handlers belong only in src/assertgate/{SHARED}: {violations}"


def test_shared_module_provides_the_http_transport() -> None:
    shared = SRC / SHARED
    assert shared.is_file(), f"src/assertgate/{SHARED} must define the shared HTTP transport"
    found = _transport_violations(shared.read_text(encoding="utf-8"))
    assert any("builds an HTTP opener" in item for item in found)
    assert any("defines redirect handler" in item for item in found)


@pytest.mark.parametrize("source", [
    "import urllib.request\nopener = urllib.request.build_opener()",
    "import urllib.request as ur\nalias = ur.build_opener\nopener = alias()",
    "from urllib.request import build_opener as make\nopener = make()",
    "import urllib\nopener = urllib.request.OpenerDirector()",
    "import urllib.request\nclass NoRedirect(urllib.request.HTTPRedirectHandler):\n    pass",
    "from urllib.request import HTTPRedirectHandler as Redirect\nclass NoRedirect(Redirect):\n    pass",
    "from custom import Handler\nclass NoRedirect(Handler):\n    def redirect_request(self, *args):\n        return None",
    "import urllib.request\nopener = getattr(urllib.request, 'build_opener')()",
])
def test_transport_guard_detects_duplicate_transports(source: str) -> None:
    assert _transport_violations(source)


def test_transport_guard_allows_shared_transport_usage() -> None:
    assert _transport_violations("from assertgate import _http\nresult = _http.request_json('GET', '', '', None, 1, 1, frozenset())") == []
