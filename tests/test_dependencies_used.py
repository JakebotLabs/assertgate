import ast
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLING_EXTRAS = {"dev", "test", "tests", "testing", "lint", "docs"}
IMPORT_NAMES = {
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "pyyaml": "yaml",
}


def test_declared_dependencies_are_imported():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    groups = {"dependencies": project.get("dependencies", [])}
    for extra, requirements in project.get("optional-dependencies", {}).items():
        if extra not in TOOLING_EXTRAS:
            groups[f"optional-dependencies.{extra}"] = requirements

    imported: set[str] = set()
    for path in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call) and node.args:
                func = node.func
                name = ast.unparse(func)
                first = node.args[0]
                if (
                    name in {"importlib.import_module", "import_module", "__import__"}
                    and isinstance(first, ast.Constant)
                    and isinstance(first.value, str)
                ):
                    imported.add(first.value.split(".")[0])

    unused = []
    for group, requirements in groups.items():
        for requirement in requirements:
            match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
            assert match is not None, f"Cannot parse dependency in {group}: {requirement}"
            dist = re.sub(r"[-_.]+", "-", match.group(1)).lower()
            module = IMPORT_NAMES.get(dist, dist.replace("-", "_"))
            if module not in imported:
                unused.append(f"{match.group(1)} ({group}) is not imported in src/; remove the dependency or use it")

    assert not unused, "\n".join(unused)
