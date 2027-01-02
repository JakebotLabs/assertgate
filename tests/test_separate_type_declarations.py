"""Type declarations must be separate assignments so mypy recognizes them."""
import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
ROOT = SRC.parent

FACTORIES = {"NamedTuple", "TypedDict", "NewType", "TypeVar", "ParamSpec", "TypeVarTuple"}
GENERIC_TYPES = {
    "tuple", "list", "dict", "set", "frozenset", "type",
    "Tuple", "List", "Dict", "Set", "FrozenSet", "Type",
    "Callable", "Union", "Optional", "Literal", "Annotated", "ClassVar",
    "Sequence", "MutableSequence", "Mapping", "MutableMapping",
    "Iterable", "Iterator", "Collection", "Generator", "AsyncIterable",
    "AsyncIterator", "Awaitable", "Coroutine", "AbstractSet",
}
SIMPLE_TYPES = {"str", "bytes", "int", "float", "complex", "bool", "object", "Any", "None"} | GENERIC_TYPES


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_type(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        return _name(node.func) in FACTORIES
    if isinstance(node, ast.Subscript):
        return _name(node.value) in GENERIC_TYPES
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_type(node.left) and _is_type(node.right)
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    return _name(node) in SIMPLE_TYPES


def _violations(source: str, path: str) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(source, filename=path)):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, (ast.Tuple, ast.List)) for t in node.targets):
            continue
        if isinstance(node.value, (ast.Tuple, ast.List)):
            declarations = [v for v in node.value.elts if not (isinstance(v, ast.Constant) and v.value is None) and _is_type(v)]
            if declarations:
                found.append(f"{path}:{node.lineno}")
    return sorted(set(found))


def test_type_declarations_use_separate_assignments() -> None:
    violations = []
    for path in sorted(SRC.rglob("*.py")):
        violations.extend(_violations(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix()))
    assert not violations, "Split type declarations into separate assignments:\n" + "\n".join(violations)
