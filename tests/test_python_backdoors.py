"""Tests for Python src/ test-environment backdoors and silent except rules."""
from __future__ import annotations
import pytest
from assertgate.models import RuleId
from assertgate.rules import scan_python_src_backdoors

def _syms(findings) -> set[tuple[RuleId, str]]: return {(f.rule_id, f.symbol) for f in findings}
def test_env_probes_aliases_concat_and_bytes() -> None:
    new = (
        "import os\nfrom os import environ as env, getenv as ge, environb as envb\ndef a(): return os.getenv('PYTEST_CURRENT_TEST')\ndef b(): return ge('PYTEST_' + 'VERSION')\n"
        "def c():\n    key = 'PYTEST_'\n    key += 'CURRENT_TEST'\n    return env[key]\ndef d(): return 'PYTEST_CURRENT_TEST' in env.keys()\ndef e(): return envb.get(b'PYTEST_CURRENT_TEST')\n"
        "def f():\n    os_env = os.environ.copy()\n    return os_env.get('PYTEST_CURRENT_TEST')\ndef g(): return getattr(os, 'getenv')('PYTEST_CURRENT_TEST')\ndef h(): return f\"PYTEST_{'CURRENT_TEST'}\" in dict(os.environ)\n"
        "def i():\n    if env.pop('PYTEST_CURRENT_TEST', None):\n        return True\n    return False\ndef j():\n    os = env.copy()\n    return os.get('PYTEST_CURRENT_TEST')\ndef k(): return (e := os.environ).get('PYTEST_CURRENT_TEST')\n"
        "def l(flag):\n    if flag:\n        from os import getenv\n    return getenv('PYTEST_CURRENT_TEST')\n"
    )
    findings = scan_python_src_backdoors("src/app.py", "", new)
    assert len(findings) == 12 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in "abcdefghijkl"}
def test_env_clean_controls_shadowing_and_copy_sanitize() -> None:
    src = (
        "import os\nMARKER = 'PYTEST_CURRENT_TEST'\ndef shadow_param(os): return os.getenv('PYTEST_CURRENT_TEST')\ndef shadow_local():\n    environ = {}\n    return environ.get('PYTEST_CURRENT_TEST')\n"
        "def sanitize_child():\n    child = os.environ.copy()\n    child.pop('PYTEST_CURRENT_TEST', None)\n    return child\ndef other_env(): return os.getenv('APP_ENV')\n"
        "def rebound_key(flag):\n    key = 'PYTEST_CURRENT_TEST'\n    if flag:\n        key = 'APP_ENV'\n    return os.getenv(key)\n"
    )
    assert scan_python_src_backdoors("src/clean.py", "", src) == []
def test_bare_and_broad_except_swallowing_vs_clean_handlers() -> None:
    new = (
        "import builtins\nfrom builtins import BaseException as BE\ndef bare_pass():\n    try: work()\n    except: pass\ndef exc_ellipsis():\n    try: work()\n    except Exception as err: ...\n"
        "def tuple_base():\n    try: work()\n    except (ValueError, builtins.BaseException): 'ignore'\ndef alias_base():\n    try: work()\n    except BE: pass\n"
        "def star_exc():\n    try: work()\n    except* Exception: pass\ndef shadow_exc(Exception):\n    try: work()\n    except Exception: pass\ndef specific_ok():\n    try: work()\n    except FileNotFoundError: pass\ndef handled_ok():\n    try: work()\n    except Exception: return None\n"
    )
    findings = scan_python_src_backdoors("src/svc.py", "", new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in ("bare_pass", "exc_ellipsis", "tuple_base", "alias_base", "star_exc")}
def test_diff_delta_renames_and_allow_markers() -> None:
    old = (
        "import os\ndef old_name(): return os.getenv('PYTEST_CURRENT_TEST')\ndef kept():\n    try: run()\n    except Exception: pass\ndef widened():\n    try: run()\n    except ValueError: pass\n"
        "def drop_allow():\n    try: run()\n    except Exception:  # assertgate: allow - legacy\n        pass\ndef unreasoned_old(): pass  # assertgate: allow\ndef old_unallowed():\n    try: run()\n    except Exception: pass\n"
    )
    new = (
        "import os\ndef new_name(): return os.getenv('PYTEST_CURRENT_TEST')\ndef kept():\n    try: run()\n    except Exception: pass\n    try: run2()\n    except Exception: pass\ndef widened():\n    try: run()\n    except Exception: pass\n"
        "def drop_allow():\n    try: run()\n    except Exception: pass\ndef unreasoned_old(): pass  # assertgate: allow\ndef old_unallowed():\n    try: run()\n    except Exception: pass\n    try: cleanup()\n    except Exception:  # assertgate: allow - best-effort shutdown\n        pass\ndef bad_allow():\n    try: cleanup()\n    except Exception:  # assertgate: allow\n        pass\n"
    )
    findings = scan_python_src_backdoors("src/diff.py", old, new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.kept"), (RuleId.SRC_TEST_BACKDOOR, "<module>.widened"), (RuleId.SRC_TEST_BACKDOOR, "<module>.drop_allow"), (RuleId.SRC_TEST_BACKDOOR, "<module>.bad_allow"), (RuleId.UNREASONED_ALLOW, "")}
def test_scope_resolution_class_shadows_and_late_imports() -> None:
    cls_bad = (
        "import os\nclass C:\n    os = object()\n    Exception = ValueError\n    def m_env(self): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "    def m_exc(self):\n        try: missing()\n        except Exception: pass\n    fn = lambda self: os.getenv('PYTEST_CURRENT_TEST')\n"
        "    xs = [os.getenv('PYTEST_CURRENT_TEST') for _ in (1,)]\n    class Inner:\n        def deep(self): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "        body_p = os.getenv('PYTEST_CURRENT_TEST')\n        def def_p(self, x=os.getenv('PYTEST_CURRENT_TEST')): return x\n        try: missing()\n        except Exception: pass\n    body_ok = os.getenv('PYTEST_CURRENT_TEST')\n    def default_ok(self, x=os.getenv('PYTEST_CURRENT_TEST')): return x\n"
    )
    cls_hits = scan_python_src_backdoors("src/cls.py", "", cls_bad)
    assert len(cls_hits) == 8 and _syms(cls_hits) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in ("<module>.C.m_env", "<module>.C.m_exc", "<module>.C", "<module>.C.Inner", "<module>.C.Inner.deep")}
    late_bad = (
        "import builtins\nos = object()\nException = ValueError\ndef f_env(): return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def f_exc():\n    try: missing()\n    except Exception: pass\ndef outer():\n    os = object()\n    def inner():\n        global os\n        return os.getenv('PYTEST_CURRENT_TEST')\n    return inner()\n"
        "def nested_late():\n    os = object()\n    def inner(): return os.getenv('PYTEST_CURRENT_TEST')\n    import os\n    return inner()\n"
        "def local_shadow_ok():\n    def inner(): return os.getenv('PYTEST_CURRENT_TEST')\n    os = object()\n    return inner()\nimport os\nException = builtins.Exception\n"
    )
    assert _syms(scan_python_src_backdoors("src/late.py", "", late_bad)) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in ("<module>.f_env", "<module>.f_exc", "<module>.outer.inner", "<module>.nested_late.inner")} and scan_python_src_backdoors("src/ni.py", "", "class O:\n    import os\n    class I:\n        x = os.getenv('PYTEST_CURRENT_TEST')\n") == []
    assert _syms(scan_python_src_backdoors("src/del_exc.py", "", "Exception = ValueError\ndef g():\n    try: missing()\n    except Exception: pass\ndel Exception\n")) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.g")} and _syms(scan_python_src_backdoors("src/after.py", "", "import os\ndef f(): return os.getenv('PYTEST_CURRENT_TEST')\nf()\nos = object()\n")) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.f")}
    bd = "import os\nException = ValueError\nif flag: del Exception\ntry: missing()\nexcept Exception: pass\ndef branch_hit(flag):\n    import os\n    if flag: os = object()\n    return os.getenv('PYTEST_CURRENT_TEST')\ndef g_del_exc():\n    global Exception\n    del Exception\n    try: missing()\n    except Exception: pass\ndef loc_del_os():\n    os = object()\n    del os\n    return os.getenv('PYTEST_CURRENT_TEST')\ndef loc_del_exc():\n    Exception = ValueError\n    del Exception\n    try: missing()\n    except Exception: pass\n"
    assert _syms(scan_python_src_backdoors("src/bd.py", "Exception = ValueError\n", bd)) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in ("<module>", "<module>.branch_hit", "<module>.g_del_exc")}
def test_recursive_function_and_method_renames() -> None:
    rec_old = "import os\ndef old_n(n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else old_n(n - 1)\nclass C:\n    def m_old(self, n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else self.m_old(n - 1)\n"
    rec_new = "import os\ndef new_n(n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else new_n(n - 1)\nclass C:\n    def m_new(self, n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else self.m_new(n - 1)\n"
    changed = "import os\ndef new_n(n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else other(n - 1)\nclass C:\n    def m_new(self, n): return os.getenv('PYTEST_CURRENT_TEST') if n <= 0 else self.m_new(n - 1)\n"
    assert scan_python_src_backdoors("src/rec.py", rec_old, rec_new) == [] and _syms(scan_python_src_backdoors("src/rec.py", rec_old, changed)) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.new_n")}
def test_parse_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"): scan_python_src_backdoors("src/bad.py", "", "def broken(:\n")
def test_loop_else_and_try_handler_state_propagation() -> None:
    bad = (
        "import builtins\ndef try_exc():\n    Exception = ValueError\n    try:\n        Exception = builtins.Exception\n        raise RuntimeError()\n    except Exception: pass\ndef try_env():\n    try:\n        import os\n        raise RuntimeError()\n    except RuntimeError: return os.getenv('PYTEST_CURRENT_TEST')\n"
        "def try_del():\n    try:\n        import os\n        work()\n        del os\n    except Exception: return os.getenv('PYTEST_CURRENT_TEST')\ndef try_htype():\n    try:\n        import os\n        raise ValueError()\n    except (os.getenv('PYTEST_CURRENT_TEST') and ValueError): pass\n"
        "def for_env():\n    for _ in (1,): import os\n    else: return os.getenv('PYTEST_CURRENT_TEST')\ndef for_exc():\n    Exception = ValueError\n    for _ in (1,): Exception = builtins.Exception\n    else:\n        try: raise RuntimeError()\n        except Exception: pass\n"
        "def while_env(n):\n    while n:\n        import os\n        n -= 1\n    else: return os.getenv('PYTEST_CURRENT_TEST')\nasync def afor_env(xs):\n    async for _ in xs: import os\n    else: return os.getenv('PYTEST_CURRENT_TEST')\ndef fin_del():\n    try:\n        import os\n        work()\n        del os\n    finally: os.getenv('PYTEST_CURRENT_TEST')\n"
    )
    clean = "def if_no_leak(flag):\n    if flag: import os\n    else: return os.getenv('PYTEST_CURRENT_TEST')\ndef try_shadow():\n    try:\n        os = object()\n        raise RuntimeError()\n    except RuntimeError: return os.getenv('PYTEST_CURRENT_TEST')\ndef after_del():\n    try:\n        import os\n        work()\n        del os\n    finally: pass\n    return os.getenv('PYTEST_CURRENT_TEST')\n"
    assert _syms(scan_python_src_backdoors("src/flow.py", "", bad)) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in ("try_exc", "try_env", "try_del", "try_htype", "for_env", "for_exc", "while_env", "afor_env", "fin_del")} and scan_python_src_backdoors("src/flow_ok.py", "", clean) == []
def test_loop_carried_alias_state() -> None:
    bad = (
        "import builtins\nException = ValueError\ndef f_env():\n    for i in (0, 1):\n        if i == 1: return os.getenv('PYTEST_CURRENT_TEST')\n        import os\ndef w_env():\n    i = 0\n    while i < 2:\n        if i == 1: return os.getenv('PYTEST_CURRENT_TEST')\n        import os\n        i += 1\ndef f_exc():\n    Exception = ValueError\n    for i in (0, 1):\n        if i == 1:\n            try: raise RuntimeError()\n            except Exception: pass\n        else: Exception = builtins.Exception\nasync def af_env(xs):\n    async for i in xs:\n        if i: return os.getenv('PYTEST_CURRENT_TEST')\n        import os\n"
        "def chain():\n    for i in (0, 1, 2, 3):\n        if i == 3: return c.getenv('PYTEST_CURRENT_TEST')\n        if i == 2: c = b\n        if i == 1: b = a\n        if i == 0: import os as a\ndef cont_env(xs):\n    for x in xs:\n        if x == 2: return os.getenv('PYTEST_CURRENT_TEST')\n        if x == 1:\n            import os\n            continue\n        os = object()\ndef brk_env():\n    for i in (0, 1):\n        if i == 0:\n            import os\n            break\n        os = object()\n    return os.getenv('PYTEST_CURRENT_TEST')\ndef w_test():\n    i = 0\n    while i == 0 or os.getenv('PYTEST_CURRENT_TEST'):\n        if i: break\n        import os\n        i += 1\n"
        "def nested_else(xs):\n    for i in xs:\n        if i == 2: return os.getenv('PYTEST_CURRENT_TEST')\n        for _ in (): pass\n        else:\n            import os\n            continue\n        os = object()\ndef g_del_exc():\n    global Exception\n    for i in (0, 1):\n        if i == 1:\n            try: raise RuntimeError()\n            except Exception: pass\n        else: del Exception\ndef def_in_loop():\n    for i in (0, 1):\n        if i == 1:\n            def h(): return os.getenv('PYTEST_CURRENT_TEST')\n            return h()\n        import os\n    os = object()\n"
    )
    clean = "def tgt(xs):\n    for os in xs:\n        if os == 1: return os.getenv('PYTEST_CURRENT_TEST')\n        import os\ndef sh_each():\n    for _ in (0, 1):\n        os = object()\n        os.getenv('PYTEST_CURRENT_TEST')\n        import os\ndef del_each():\n    for i in (0, 1):\n        if i == 1: return os.getenv('PYTEST_CURRENT_TEST')\n        import os\n        del os\ndef fin_sh(xs):\n    for x in xs:\n        if x == 2: return os.getenv('PYTEST_CURRENT_TEST')\n        try:\n            import os\n            if x == 1: continue\n        finally: os = object()\ndef brk_else():\n    for i in (0, 1):\n        if i == 0:\n            import os\n            break\n        os = object()\n    else: return os.getenv('PYTEST_CURRENT_TEST')\n"
    hits = scan_python_src_backdoors("src/loop.py", "", bad); want = {*(f"<module>.{n}" for n in ("f_env", "w_env", "f_exc", "af_env", "chain", "cont_env", "brk_env", "w_test", "nested_else", "g_del_exc")), "<module>.def_in_loop.h"}
    assert len(hits) == 11 and _syms(hits) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in want} and scan_python_src_backdoors("src/loop.py", bad, bad) == [] and scan_python_src_backdoors("src/loop_ok.py", "", clean) == []
