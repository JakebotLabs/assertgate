"""Guard: capability-skip except handlers validate their call in one shared helper.

#95 (OS errors), #106 (NotImplementedError), and #115 (MemoryError) each added a
capability-skip except-handler predicate to ``python_tampering.py``, and each
copied the same call-validation block: reject starred arguments or ``**kwargs``,
then reject calls, walruses, awaits, yields, and lambdas inside the arguments.

``_cap_handler_call`` now holds that block once. This guard fails if the block
appears in any function other than ``_cap_handler_call``, or if one of the three
predicates stops calling the shared helper.
"""
import ast
from pathlib import Path

RULES = Path(__file__).resolve().parents[1] / "src" / "assertgate" / "rules" / "python_tampering.py"
SHARED = "_cap_handler_call"
PREDICATES = ("_is_ni_cap_handler", "_is_os_cap_handler", "_is_mem_cap_handler")
NO_STAR_OR_KWARGS = "any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords)"
NO_BAD_ARG_NODES = "any(isinstance(n, _OPT_DEP_ARG_BAD) for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a))"


def _norm(text: str) -> str:
    return ast.unparse(ast.parse(text, mode="eval").body)


def _functions(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _has_validation_block(fn: ast.AST) -> bool:
    tests = {ast.unparse(n.test) for n in ast.walk(fn) if isinstance(n, ast.If)}
    return _norm(NO_STAR_OR_KWARGS) in tests and _norm(NO_BAD_ARG_NODES) in tests


def validation_block_copies(path: Path = RULES) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [f"{fn.name}() line {fn.lineno}" for fn in _functions(tree) if fn.name != SHARED and _has_validation_block(fn)]


def test_call_validation_block_lives_only_in_shared_helper() -> None:
    copies = validation_block_copies()
    assert not copies, (
        "capability-skip call-validation block copied outside "
        f"{SHARED}(); call the shared helper instead: " + ", ".join(copies)
    )


def test_shared_helper_holds_the_validation_block_and_predicates_call_it() -> None:
    tree = ast.parse(RULES.read_text(encoding="utf-8"))
    funcs = {fn.name: fn for fn in _functions(tree)}
    assert SHARED in funcs, f"{SHARED}() is missing"
    assert _has_validation_block(funcs[SHARED]), f"{SHARED}() no longer holds the call-validation block"
    missing = [
        name for name in PREDICATES
        if name not in funcs or not any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == SHARED
            for n in ast.walk(funcs[name])
        )
    ]
    assert not missing, f"capability-skip predicates that do not call {SHARED}(): {missing}"
