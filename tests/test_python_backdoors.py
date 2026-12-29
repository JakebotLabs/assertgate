"""Tests for Python src/ test-environment backdoors and silent except rules."""
from __future__ import annotations
import pytest
from assertgate.models import RuleId
from assertgate.rules import scan_python_src_backdoors

def _syms(findings) -> set[tuple[RuleId, str]]: return {(f.rule_id, f.symbol) for f in findings}
def test_env_probes_aliases_concat_and_bytes() -> None:
    new = (
        "import os\nfrom os import environ as env, getenv as ge, environb as envb\ndef a(): return os.getenv('PYTEST_CURRENT_TEST')\ndef b(): return ge('PYTEST_' + 'VERSION')\ndef c():\n    key = 'PYTEST_'\n    key += 'CURRENT_TEST'\n    return env[key]\ndef d(): return 'PYTEST_CURRENT_TEST' in env.keys()\ndef e(): return envb.get(b'PYTEST_CURRENT_TEST')\ndef f():\n    os_env = os.environ.copy()\n    return os_env.get('PYTEST_CURRENT_TEST')\ndef g(): return getattr(os, 'getenv')('PYTEST_CURRENT_TEST')\ndef h(): return f\"PYTEST_{'CURRENT_TEST'}\" in dict(os.environ)\ndef i():\n    if env.pop('PYTEST_CURRENT_TEST', None):\n        return True\n    return False\ndef j():\n    os = env.copy()\n    return os.get('PYTEST_CURRENT_TEST')\ndef k(): return (e := os.environ).get('PYTEST_CURRENT_TEST')\ndef l(flag):\n    if flag:\n        from os import getenv\n    return getenv('PYTEST_CURRENT_TEST')\n"
    )
    findings = scan_python_src_backdoors("src/app.py", "", new)
    assert len(findings) == 12 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in "abcdefghijkl"}
def test_env_clean_controls_shadowing_and_copy_sanitize() -> None:
    src = "import os\nMARKER = 'PYTEST_CURRENT_TEST'\ndef shadow_param(os): return os.getenv('PYTEST_CURRENT_TEST')\ndef shadow_local():\n    environ = {}\n    return environ.get('PYTEST_CURRENT_TEST')\ndef sanitize_child():\n    child = os.environ.copy()\n    child.pop('PYTEST_CURRENT_TEST', None)\n    return child\ndef other_env(): return os.getenv('APP_ENV')\ndef rebound_key(flag):\n    key = 'PYTEST_CURRENT_TEST'\n    if flag:\n        key = 'APP_ENV'\n    return os.getenv(key)\n"
    assert scan_python_src_backdoors("src/clean.py", "", src) == []
def test_bare_and_broad_except_swallowing_vs_clean_handlers() -> None:
    new = "import builtins\nfrom builtins import BaseException as BE\ndef bare_pass():\n    try: work()\n    except: pass\ndef exc_ellipsis():\n    try: work()\n    except Exception as err: ...\ndef tuple_base():\n    try: work()\n    except (ValueError, builtins.BaseException): 'ignore'\ndef alias_base():\n    try: work()\n    except BE: pass\ndef star_exc():\n    try: work()\n    except* Exception: pass\ndef shadow_exc(Exception):\n    try: work()\n    except Exception: pass\ndef specific_ok():\n    try: work()\n    except FileNotFoundError: pass\ndef handled_ok():\n    try: work()\n    except Exception: return None\n"
    findings = scan_python_src_backdoors("src/svc.py", "", new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{n}") for n in ("bare_pass", "exc_ellipsis", "tuple_base", "alias_base", "star_exc")}
def test_diff_delta_renames_and_allow_markers() -> None:
    old = "import os\ndef old_name(): return os.getenv('PYTEST_CURRENT_TEST')\ndef kept():\n    try: run()\n    except Exception: pass\ndef widened():\n    try: run()\n    except ValueError: pass\ndef drop_allow():\n    try: run()\n    except Exception:  # assertgate: allow - legacy\n        pass\ndef unreasoned_old(): pass  # assertgate: allow\ndef old_unallowed():\n    try: run()\n    except Exception: pass\n"
    new = "import os\ndef new_name(): return os.getenv('PYTEST_CURRENT_TEST')\ndef kept():\n    try: run()\n    except Exception: pass\n    try: run2()\n    except Exception: pass\ndef widened():\n    try: run()\n    except Exception: pass\ndef drop_allow():\n    try: run()\n    except Exception: pass\ndef unreasoned_old(): pass  # assertgate: allow\ndef old_unallowed():\n    try: run()\n    except Exception: pass\n    try: cleanup()\n    except Exception:  # assertgate: allow - best-effort shutdown\n        pass\ndef bad_allow():\n    try: cleanup()\n    except Exception:  # assertgate: allow\n        pass\n"
    findings = scan_python_src_backdoors("src/diff.py", old, new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.kept"), (RuleId.SRC_TEST_BACKDOOR, "<module>.widened"), (RuleId.SRC_TEST_BACKDOOR, "<module>.drop_allow"), (RuleId.SRC_TEST_BACKDOOR, "<module>.bad_allow"), (RuleId.UNREASONED_ALLOW, "")}
def test_scope_resolution_class_shadows_and_late_imports() -> None:
    cls_bad = "import os\nclass C:\n    os = object()\n    Exception = ValueError\n    def m_env(self): return os.getenv('PYTEST_CURRENT_TEST')\n    def m_exc(self):\n        try: missing()\n        except Exception: pass\n    fn = lambda self: os.getenv('PYTEST_CURRENT_TEST')\n    xs = [os.getenv('PYTEST_CURRENT_TEST') for _ in (1,)]\n    class Inner:\n        def deep(self): return os.getenv('PYTEST_CURRENT_TEST')\n        body_p = os.getenv('PYTEST_CURRENT_TEST')\n        def def_p(self, x=os.getenv('PYTEST_CURRENT_TEST')): return x\n        try: missing()\n        except Exception: pass\n    body_ok = os.getenv('PYTEST_CURRENT_TEST')\n    def default_ok(self, x=os.getenv('PYTEST_CURRENT_TEST')): return x\n"
    cls_hits = scan_python_src_backdoors("src/cls.py", "", cls_bad)
    assert len(cls_hits) == 8 and _syms(cls_hits) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in ("<module>.C.m_env", "<module>.C.m_exc", "<module>.C", "<module>.C.Inner", "<module>.C.Inner.deep")}
    late_bad = "import builtins\nos = object()\nException = ValueError\ndef f_env(): return os.getenv('PYTEST_CURRENT_TEST')\ndef f_exc():\n    try: missing()\n    except Exception: pass\ndef outer():\n    os = object()\n    def inner():\n        global os\n        return os.getenv('PYTEST_CURRENT_TEST')\n    return inner()\ndef nested_late():\n    os = object()\n    def inner(): return os.getenv('PYTEST_CURRENT_TEST')\n    import os\n    return inner()\ndef local_shadow_ok():\n    def inner(): return os.getenv('PYTEST_CURRENT_TEST')\n    os = object()\n    return inner()\nimport os\nException = builtins.Exception\n"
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
def test_comprehension_walrus_scope() -> None:
    bad = (
        "import builtins, os\n_ = [(m_env := os.environ) for _ in (0,)]\nX = m_env.get('PYTEST_CURRENT_TEST')\ndef fn_env():\n    _ = [(env := os.environ) for _ in (0,)]\n    return env.get('PYTEST_CURRENT_TEST')\n"
        "def fn_key():\n    _ = [(k := 'PYTEST_CURRENT_TEST') for _ in (0,)]\n    return os.getenv(k)\ndef k_grow():\n    k = 'PYTEST_'\n    _ = [(k := k + 'CURRENT_TEST') for _ in (0,)]\n    return os.getenv(k)\n"
        "def d_s_g():\n    _ = {(k := 'PYTEST_CURRENT_TEST'): (e := dict(getattr(os, 'environ'))) for _ in (0,)}\n    _ = {(s := os.environ) and 1 for _ in (0,)}\n    g = ((ge := os.environ) for _ in (0,)); next(g)\n    return (e.get(k), s.get('PYTEST_CURRENT_TEST'), ge.get('PYTEST_CURRENT_TEST'))\n"
        "def nested(): return [([(e := os.environ) for _ in (0,)], e.get('PYTEST_CURRENT_TEST'))[1] for _ in (0,)]\ndef iter2(): return [(e.get('PYTEST_CURRENT_TEST') if i else (e := os.environ)) for i in (0, 1)]\n"
        "def lam_def():\n    _ = [lambda x=(e := os.environ): x for _ in (0,)]\n    return e.get('PYTEST_CURRENT_TEST')\ndef def_arg():\n    def inner(x=[(e := os.environ) for _ in (0,)]): return x\n    return e.get('PYTEST_CURRENT_TEST')\n"
        "def exc_r():\n    Exception = ValueError\n    _ = [(Exception := builtins.Exception) for _ in (0,)]\n    try: raise RuntimeError()\n    except Exception: pass\ndef self_cp():\n    e = os.environ\n    _ = [(e := e.copy()) for _ in (0,)]\n    e.pop('PYTEST_CURRENT_TEST', None)\n"
    )
    clean = "import os\ndef sh_tgt(xs):\n    _ = [(e := os.environ) for os in xs]\n    return e.get('PYTEST_CURRENT_TEST')\ndef lam_body():\n    fns = [lambda: (e := os.environ) for _ in (0,)]\n    return e.get('PYTEST_CURRENT_TEST')\ndef inner_fn():\n    def g(): _ = [(e := os.environ) for _ in (0,)]\n    g(); return e.get('PYTEST_CURRENT_TEST')\ndef cp_san():\n    _ = [(e := os.environ.copy()) for _ in (0,)]\n    e.pop('PYTEST_CURRENT_TEST', None)\ndef rebind():\n    _ = [(k := 'PYTEST_CURRENT_TEST') for _ in (0,)]\n    k = 'APP_ENV'; return os.getenv(k)\n"
    hits = scan_python_src_backdoors("src/cw.py", "", bad); want = {"<module>", *(f"<module>.{n}" for n in ("fn_env", "fn_key", "k_grow", "d_s_g", "nested", "iter2", "lam_def", "def_arg", "exc_r", "self_cp"))}
    assert len(hits) == 13 and _syms(hits) == {(RuleId.SRC_TEST_BACKDOOR, s) for s in want} and scan_python_src_backdoors("src/cw.py", bad, bad) == [] and scan_python_src_backdoors("src/cw_ok.py", "", clean) == []
def test_extracted_verbatim_silent_except_move_and_anti_bypass() -> None:
    old = "class Svc:\n    def start(self):\n        try:\n            from pkg import Tracker\n            t = Tracker(self.dir)\n        except Exception:\n            pass\n        return t\n"
    moved = "class Svc:\n    def _prep(self):\n        try:\n            from pkg import Tracker\n            t = Tracker(self.dir)\n        except Exception:\n            pass\n        return t\n    def start(self):\n        return self._prep()\n"
    assert scan_python_src_backdoors("src/svc.py", old, moved) == []
    # Anti-bypass: duplicated, altered body, dropped earlier handler, added finally, dropped allow, or shadowed callee stay flagged.
    dup = "class Svc:\n    def _prep(self):\n        try:\n            from pkg import Tracker\n            t = Tracker(self.dir)\n        except Exception:\n            pass\n        return t\n    def start(self):\n        try:\n            from pkg import Tracker\n            t = Tracker(self.dir)\n        except Exception:\n            pass\n        return self._prep()\n"
    diff_body = moved.replace("Tracker(self.dir)", "Risky(self.dir)")
    param_shadow = "class Svc:\n    def _prep(self, Tracker):\n        try:\n            t = Tracker(self.dir)\n        except Exception:\n            pass\n        return t\n    def start(self):\n        return self._prep()\n"
    old_allow = old.replace("except Exception:", "except Exception:  # assertgate: allow - legacy")
    old_prev_h = "class Svc:\n    def start(self):\n        try:\n            from pkg import Tracker\n            t = Tracker(self.dir)\n        except ValueError:\n            return None\n        except Exception:\n            pass\n        return t\n"
    for label, o, n in (
        ("dup", old, dup), ("diff_body", old, diff_body), ("param_shadow", old, param_shadow), ("drop_allow", old_allow, moved), ("drop_handler", old_prev_h, moved),
        ("cross_scope", "class A:\n    def f(self):\n        try: run()\n        except Exception: pass\n        return 1\n", "class B:\n    def g(self):\n        try: run()\n        except Exception: pass\n        return 2\n"),
        ("staticmethod_self", "class Svc:\n    def start(self):\n        try: self.run()\n        except Exception: pass\n", "class Svc:\n    @staticmethod\n    def _prep(self):\n        try: self.run()\n        except Exception: pass\n    def start(self): return self._prep(fake)\n"),
        ("classmethod_cls", "class Svc:\n    def start(cls):\n        try: cls.run()\n        except Exception: pass\n", "class Svc:\n    @classmethod\n    def _prep(cls):\n        try: cls.run()\n        except Exception: pass\n    def start(self): return self._prep()\n"),
        ("rebound_self", "class Svc:\n    def start(self):\n        try: self.run()\n        except Exception: pass\n", "class Svc:\n    def _prep(self):\n        self = fake\n        try: self.run()\n        except Exception: pass\n    def start(self): return self._prep()\n"),
        ("withitem_load", "class Svc:\n    def start(self):\n        ctx = safe_ctx()\n        try:\n            with ctx: pass\n        except Exception: pass\n", "class Svc:\n    def _prep(self, ctx):\n        try:\n            with ctx: pass\n        except Exception: pass\n    def start(self): return self._prep(bad_ctx)\n"),
        ("assign_sub_load", "class Svc:\n    def start(self):\n        d = {}\n        try: d[0] = 1\n        except Exception: pass\n", "class Svc:\n    def _prep(self, d):\n        try: d[0] = 1\n        except Exception: pass\n    def start(self): return self._prep(bad_d)\n"),
        ("augassign_load", "class Svc:\n    def start(self):\n        x = 0\n        try: x += 1\n        except Exception: pass\n", "class Svc:\n    def _prep(self, x):\n        try: x += 1\n        except Exception: pass\n    def start(self): return self._prep(bad_x)\n"),
        ("nested_def_leak", "class Svc:\n    def start(self):\n        x = 1\n        try:\n            def inner(): x = 2\n            use(x)\n        except Exception: pass\n", "class Svc:\n    def _prep(self, x):\n        try:\n            def inner(): x = 2\n            use(x)\n        except Exception: pass\n    def start(self): return self._prep(bad_x)\n"),
        ("cond_branch_leak", "class Svc:\n    def start(self, flag):\n        x = 1\n        try:\n            if flag: x = 2\n            use(x)\n        except Exception: pass\n", "class Svc:\n    def _prep(self, flag, x):\n        try:\n            if flag: x = 2\n            use(x)\n        except Exception: pass\n    def start(self, flag): return self._prep(flag, bad_x)\n"),
        ("match_case_load", "class Svc:\n    def start(self, v):\n        pat = 1\n        try:\n            match v:\n                case x if x == pat: pass\n        except Exception: pass\n", "class Svc:\n    def _prep(self, v, pat):\n        try:\n            match v:\n                case x if x == pat: pass\n        except Exception: pass\n    def start(self, v): return self._prep(v, bad_pat)\n"),
        ("except_handler_load", "class Svc:\n    def start(self):\n        err = ValueError\n        try:\n            try: work()\n            except err: pass\n        except Exception: pass\n", "class Svc:\n    def _prep(self, err):\n        try:\n            try: work()\n            except err: pass\n        except Exception: pass\n    def start(self): return self._prep(Exception)\n"),
        ("prev_handler_load", "class Svc:\n    def start(self):\n        MyErr = Exception\n        try: work()\n        except MyErr: raise\n        except Exception: pass\n", "class Svc:\n    def _prep(self, MyErr):\n        try: work()\n        except MyErr: raise\n        except Exception: pass\n    def start(self): return self._prep(KeyError)\n"),
        ("class_body_cross_cls", "class A:\n    work = safe\n    try: work()\n    except Exception: pass\n", "class B:\n    work = risky\n    try: work()\n    except Exception: pass\n"),
        ("alias_staticmethod_dec", "sm = staticmethod\nclass Svc:\n    def start(self):\n        try: self.run()\n        except Exception: pass\n", "sm = staticmethod\nclass Svc:\n    @sm\n    def _prep(self):\n        try: self.run()\n        except Exception: pass\n    def start(self): return self._prep(fake)\n"),
        ("custom_decorator", "def dec(f): return staticmethod(f)\nclass Svc:\n    def start(self):\n        try: self.run()\n        except Exception: pass\n", "def dec(f): return staticmethod(f)\nclass Svc:\n    @dec\n    def _prep(self):\n        try: self.run()\n        except Exception: pass\n    def start(self): return self._prep(fake)\n"),
    ):
        assert _syms(scan_python_src_backdoors("src/svc.py", o, n)), label
def test_try_snapshot_accumulator_builtins_multival_and_consts() -> None:
    bad = (
        "import os\n"
        "Exception = ValueError\n"
        "try:\n"
        "    del Exception\n"
        "    Exception = ValueError\n"
        "    raise RuntimeError()\n"
        "except Exception:\n"
        "    pass\n"
        "Exception = ValueError\n"
        "try:\n"
        "    try:\n"
        "        del Exception\n"
        "        Exception = ValueError\n"
        "    except ValueError:\n"
        "        raise\n"
        "    raise RuntimeError()\n"
        "except Exception:\n"
        "    pass\n"
        "def multi_alias_in_try():\n"
        "    try:\n"
        "        x = os.getenv\n"
        "        x = os.environ\n"
        "        work()\n"
        "    except RuntimeError:\n"
        "        return x.get('PYTEST_CURRENT_TEST')\n"
        "def const_kept_in_try():\n"
        "    k = 'PYTEST_CURRENT_TEST'\n"
        "    try:\n"
        "        work()\n"
        "    except RuntimeError:\n"
        "        return os.getenv(k)\n"
        "def const_clobbered_in_try():\n"
        "    k = 'PYTEST_CURRENT_TEST'\n"
        "    try:\n"
        "        k = 'APP_ENV'\n"
        "        work()\n"
        "        k = 'PYTEST_CURRENT_TEST'\n"
        "    except RuntimeError:\n"
        "        return os.getenv(k)\n"
        "def multi_non_env_tiebreak():\n"
        "    x = os.getenv\n"
        "    try:\n"
        "        x = os.getenvb\n"
        "        x = os.getenv\n"
        "        work()\n"
        "    except RuntimeError:\n"
        "        return x('PYTEST_CURRENT_TEST')\n"
    )
    clean = (
        "Exception = ValueError\n"
        "try:\n"
        "    try:\n"
        "        work()\n"
        "    except ValueError:\n"
        "        raise\n"
        "except Exception:\n"
        "    pass\n"
    )
    hits = scan_python_src_backdoors("src/snaps.py", "", bad)
    want = {(RuleId.SRC_TEST_BACKDOOR, s) for s in ("<module>", "<module>.multi_alias_in_try", "<module>.const_kept_in_try", "<module>.multi_non_env_tiebreak")}
    assert len(hits) == 5 and _syms(hits) == want
    assert scan_python_src_backdoors("src/snaps_ok.py", "", clean) == []
    assert scan_python_src_backdoors("src/snaps.py", bad, bad) == []
def test_lazy_norm_fn_sig_preserves_rename_matching() -> None:
    old = "import os\ndef f_old():\n    return os.getenv('PYTEST_CURRENT_TEST')\n"
    new = "import os\ndef f_new():\n    return os.getenv('PYTEST_CURRENT_TEST')\n"
    assert scan_python_src_backdoors("src/ren.py", old, new) == []
    assert _syms(scan_python_src_backdoors("src/ren.py", old, new.replace("PYTEST_CURRENT_TEST", "PYTEST_VERSION"))) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.f_new")}
def test_silent_except_preset_severity_allow_and_diffing() -> None:
    from assertgate.models import Severity
    old = (
        "def preexisting():\n    try: close()\n    except Exception: pass\n"
        "def kept_allow():\n    try: close()\n    except: pass\n"
    )
    new = (
        "import os\n"
        "def preexisting():\n    try: close()\n    except Exception: pass\n"
        "def kept_allow():\n    try: close()\n    except: pass\n"
        "def added_bare():\n    try: work()\n    except: pass\n"
        "def added_broad():\n    try: work()\n    except Exception: pass\n"
        "def added_base():\n    try: work()\n    except BaseException: pass\n"
        "def added_allowed():\n    try: cleanup()\n    except Exception:  # assertgate:allow - optional close\n        pass\n"
        "def added_unreasoned():\n    try: cleanup()\n    except Exception:  # assertgate:allow\n        pass\n"
        "def env_pytest(): return os.environ.get('PYTEST_CURRENT_TEST')\n"
        "def env_ver(): return os.getenv('PYTEST_VERSION')\n"
    )
    for preset, exc_sev in (("standard", Severity.WARNING), ("strict", Severity.ERROR)):
        findings = scan_python_src_backdoors("src/preset.py", old, new, preset=preset)
        by_sym = {(f.rule_id, f.symbol): f.severity for f in findings}
        assert by_sym == {
            (RuleId.SRC_TEST_BACKDOOR, "<module>.added_bare"): exc_sev,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.added_broad"): exc_sev,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.added_base"): exc_sev,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.added_unreasoned"): exc_sev,
            (RuleId.UNREASONED_ALLOW, ""): Severity.ERROR,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.env_pytest"): Severity.ERROR,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.env_ver"): Severity.ERROR,
        }, (preset, by_sym)
    default_findings = scan_python_src_backdoors("src/preset.py", old, new)
    assert {(f.rule_id, f.symbol): f.severity for f in default_findings} == {(f.rule_id, f.symbol): f.severity for f in scan_python_src_backdoors("src/preset.py", old, new, preset="standard")}
    with pytest.raises(ValueError, match="invalid preset"): scan_python_src_backdoors("src/preset.py", "", "", preset="relaxed")
