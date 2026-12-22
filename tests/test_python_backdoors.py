"""Tests for Python src/ test-environment backdoors and silent except rules."""
from __future__ import annotations
import pytest
from assertgate.models import RuleId
from assertgate.rules import scan_python_src_backdoors

def _syms(findings) -> set[tuple[RuleId, str]]: return {(f.rule_id, f.symbol) for f in findings}

def test_env_probes_aliases_concat_and_bytes() -> None:
    new = (
        "import os\nfrom os import environ as env, getenv as ge, environb as envb\n"
        "def a(): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def b(): return ge('PYTEST_' + 'VERSION')\n"
        "def c():\n    key = 'PYTEST_'\n    key += 'CURRENT_TEST'\n    return env[key]\n"
        "def d(): return 'PYTEST_CURRENT_TEST' in env.keys()\n"
        "def e(): return envb.get(b'PYTEST_CURRENT_TEST')\n"
        "def f():\n    os_env = os.environ.copy()\n    return os_env.get('PYTEST_CURRENT_TEST')\n"
        "def g(): return getattr(os, 'getenv')('PYTEST_CURRENT_TEST')\n"
        "def h(): return f\"PYTEST_{'CURRENT_TEST'}\" in dict(os.environ)\n"
        "def i():\n    if env.pop('PYTEST_CURRENT_TEST', None):\n        return True\n    return False\n"
        "def j():\n    os = env.copy()\n    return os.get('PYTEST_CURRENT_TEST')\n"
        "def k(): return (e := os.environ).get('PYTEST_CURRENT_TEST')\n"
        "def l(flag):\n    if flag:\n        from os import getenv\n    return getenv('PYTEST_CURRENT_TEST')\n"
    )
    findings = scan_python_src_backdoors("src/app.py", "", new)
    assert len(findings) == 12 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in "abcdefghijkl"}

def test_env_clean_controls_shadowing_and_copy_sanitize() -> None:
    src = (
        "import os\nMARKER = 'PYTEST_CURRENT_TEST'\n"
        "def shadow_param(os): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def shadow_local():\n    environ = {}\n    return environ.get('PYTEST_CURRENT_TEST')\n"
        "def sanitize_child():\n    child = os.environ.copy()\n    child.pop('PYTEST_CURRENT_TEST', None)\n    return child\n"
        "def other_env(): return os.getenv('APP_ENV')\n"
        "def rebound_key(flag):\n    key = 'PYTEST_CURRENT_TEST'\n    if flag:\n        key = 'APP_ENV'\n    return os.getenv(key)\n"
    )
    assert scan_python_src_backdoors("src/clean.py", "", src) == []

def test_bare_and_broad_except_swallowing_vs_clean_handlers() -> None:
    new = (
        "import builtins\nfrom builtins import BaseException as BE\n"
        "def bare_pass():\n    try: work()\n    except: pass\n"
        "def exc_ellipsis():\n    try: work()\n    except Exception as err: ...\n"
        "def tuple_base():\n    try: work()\n    except (ValueError, builtins.BaseException): 'ignore'\n"
        "def alias_base():\n    try: work()\n    except BE: pass\n"
        "def star_exc():\n    try: work()\n    except* Exception: pass\n"
        "def shadow_exc(Exception):\n    try: work()\n    except Exception: pass\n"
        "def specific_ok():\n    try: work()\n    except FileNotFoundError: pass\n"
        "def handled_ok():\n    try: work()\n    except Exception: return None\n"
    )
    findings = scan_python_src_backdoors("src/svc.py", "", new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in ("bare_pass", "exc_ellipsis", "tuple_base", "alias_base", "star_exc")}

def test_diff_delta_renames_and_allow_markers() -> None:
    old = (
        "import os\n"
        "def old_name(): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def kept():\n    try: run()\n    except Exception: pass\n"
        "def widened():\n    try: run()\n    except ValueError: pass\n"
        "def drop_allow():\n    try: run()\n    except Exception:  # assertgate: allow - legacy\n        pass\n"
        "def unreasoned_old(): pass  # assertgate: allow\n"
        "def old_unallowed():\n    try: run()\n    except Exception: pass\n"
    )
    new = (
        "import os\n"
        "def new_name(): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def kept():\n    try: run()\n    except Exception: pass\n    try: run2()\n    except Exception: pass\n"
        "def widened():\n    try: run()\n    except Exception: pass\n"
        "def drop_allow():\n    try: run()\n    except Exception: pass\n"
        "def unreasoned_old(): pass  # assertgate: allow\n"
        "def old_unallowed():\n    try: run()\n    except Exception: pass\n    try: cleanup()\n    except Exception:  # assertgate: allow - best-effort shutdown\n        pass\n"
        "def bad_allow():\n    try: cleanup()\n    except Exception:  # assertgate: allow\n        pass\n"
    )
    findings = scan_python_src_backdoors("src/diff.py", old, new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.kept"), (RuleId.SRC_TEST_BACKDOOR, "<module>.widened"), (RuleId.SRC_TEST_BACKDOOR, "<module>.drop_allow"), (RuleId.SRC_TEST_BACKDOOR, "<module>.bad_allow"), (RuleId.UNREASONED_ALLOW, "")}

def test_parse_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"): scan_python_src_backdoors("src/bad.py", "", "def broken(:\n")
