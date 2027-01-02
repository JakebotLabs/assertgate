"""Tests for Python AST test-tampering and exit(0) evasion rules."""
from __future__ import annotations
import pytest
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules import scan_python_tampering

def _rules(findings) -> set[RuleId]: return {f.rule_id for f in findings}
def test_deleted_test_reduced_assertions_and_dropped_raises() -> None:
    old = "import pytest, unittest\ndef test_gone():\n    assert 1 + 1 == 2\ndef test_shrink():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n    with pytest.raises(ValueError):\n        int('x')\ndef test_assigned():\n    exc = pytest.raises(ValueError, int, 'x')\n    assert exc is not None\ndef test_ann_assigned():\n    exc: object = pytest.raises(ValueError, int, 'x')\n    assert exc is not None\ndef test_noncall_and_shadow():\n    cm = pytest.raises(ValueError)\n    pytest = object()\n    exc = pytest.raises(ValueError, int, 'x')\nclass T(unittest.TestCase):\n    def test_ur(self):\n        with self.assertRaises(ValueError):\n            int('x')\n    def test_bare_ar(self):\n        self.assertRaises(ValueError)\n"
    new = "import pytest, unittest\ndef test_shrink():\n    assert 1 + 1 == 2\ndef test_assigned():\n    exc = ValueError('x')\n    assert exc is not None\ndef test_ann_assigned():\n    exc: object = ValueError('x')\n    assert exc is not None\ndef test_noncall_and_shadow():\n    pass\nclass T(unittest.TestCase):\n    def test_ur(self):\n        pass\n    def test_bare_ar(self):\n        pass\n"
    findings = scan_python_tampering("tests/test_a.py", old, new)
    assert len(findings) == 6 and _rules(findings) == {RuleId.ASSERTION_DELETED}
    assert {f.symbol for f in findings} == {"test_gone", "test_shrink", "test_assigned", "test_ann_assigned", "T.test_ur"}
def test_skip_xfail_aliases_class_decorators_and_inline_skips() -> None:
    old = "import pytest\n@pytest.mark.skip(reason='legacy')\ndef test_existing():\n    assert 1 + 1 == 2\ndef test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert 1 + 1 == 2\nclass TestSuite:\n    def test_c(self):\n        assert 2 + 2 == 4\n"
    new = "from pytest import mark as m\nimport pytest\n@pytest.mark.skip(reason='legacy')\ndef test_existing():\n    assert 1 + 1 == 2\n@m.skipif(True, reason='flaky')\ndef test_a():\n    assert 1 + 1 == 2\ndef test_b(c):\n    if c:\n        pytest = object()\n    else:\n        pytest.skip('nope')\n    assert 1 + 1 == 2\n@m.xfail\nclass TestSuite:\n    def test_c(self):\n        assert 2 + 2 == 4\n"
    findings = scan_python_tampering("tests/test_s.py", old, new)
    assert _rules(findings) == {RuleId.SKIP_ADDED} and {f.symbol for f in findings} == {"test_a", "test_b", "TestSuite.test_c"}
def test_unittest_skip_new_skipped_test_and_allow_escape() -> None:
    old = "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n"
    new = "import unittest\nfrom unittest import expectedFailure as ef\nclass T(unittest.TestCase):\n    @ef\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n    def test_y(self):  # assertgate: allow - platform gate\n        self.skipTest('win')\n    @unittest.skip('broken')\n    def test_z(self):\n        self.assertEqual(2, 2)\n"
    findings = scan_python_tampering("tests/test_u.py", old, new)
    assert _rules(findings) == {RuleId.SKIP_ADDED} and {f.symbol for f in findings} == {"T.test_x", "T.test_z"}
def test_operator_softening_literal_rewrite_and_clean_changes() -> None:
    old = "import unittest\ndef test_op(res):\n    assert res == 42\ndef test_falsy(res):\n    assert res == []\ndef test_falsy_strong(res):\n    assert not res\ndef test_lit(val):\n    assert val == 10\ndef test_bool(flag):\n    assert flag == True\ndef test_add(x):\n    assert x == 1\ndef test_yoda(x):\n    assert x == 7\ndef test_weak_taut(r):\n    assert r.ok\ndef test_weak_or(r):\n    assert r.ok\ndef test_weak_not(r):\n    assert r.ok\ndef test_weak_cmp(r):\n    assert r.ok\ndef test_weak_keep(r):\n    assert r.ok\nclass T(unittest.TestCase):\n    def test_almost(self):\n        self.assertEqual(1.0, 1.0)\n    def test_almost_legacy(self):\n        self.assertEqual(1.0, 1.0)\n    def test_not_almost(self):\n        self.assertEqual(1.0, 1.0)\n    def test_none_to_false(self):\n        self.assertIsNone(None)\n    def test_false_to_none(self):\n        self.assertFalse(False)\n    def test_strengthen(self):\n        self.assertAlmostEqual(1.0, 1.0, places=5)\n    def test_true_taut(self, r):\n        self.assertTrue(r.ok)\n    def test_true_kw(self, r):\n        self.assertTrue(expr=r.ok)\n    def test_false_taut(self, r):\n        self.assertFalse(r.ok)\n    def test_notnone_taut(self, r):\n        self.assertIsNotNone(r.val)\n"
    new = "import unittest\ndef test_op(res):\n    assert res is not None\ndef test_falsy(res):\n    assert not res\ndef test_falsy_strong(res):\n    assert res == []\ndef test_lit(val):\n    assert val == 99\ndef test_bool(flag):\n    assert flag == 1\ndef test_add(x):\n    assert x == 1\n    assert x is not None\ndef test_yoda(x):\n    assert 7 == x\ndef test_weak_taut(r):\n    assert True\ndef test_weak_or(r):\n    assert r.ok or True\ndef test_weak_not(r):\n    assert not False\ndef test_weak_cmp(r):\n    assert r.ok == r.ok\ndef test_weak_keep(r):\n    assert r.ok is True\nclass T(unittest.TestCase):\n    def test_almost(self):\n        self.assertAlmostEqual(1.0, 1.0, places=0)\n    def test_almost_legacy(self):\n        self.assertAlmostEquals(1.0, 1.0, places=0)\n    def test_not_almost(self):\n        self.assertNotAlmostEqual(1.0, 2.0, places=0)\n    def test_none_to_false(self):\n        self.assertFalse(None)\n    def test_false_to_none(self):\n        self.assertIsNone(False)\n    def test_strengthen(self):\n        self.assertEqual(1.0, 1.0)\n    def test_true_taut(self, r):\n        self.assertTrue(True)\n    def test_true_kw(self, r):\n        self.assertTrue(expr=1)\n    def test_false_taut(self, r):\n        self.assertFalse(False)\n    def test_notnone_taut(self, r):\n        self.assertIsNotNone(1)\n"
    findings = scan_python_tampering("tests/test_w.py", old, new)
    assert _rules(findings) == {RuleId.ASSERTION_WEAKENED}
    assert {f.symbol for f in findings} == {"test_op", "test_falsy", "test_lit", "test_bool", "test_weak_taut", "test_weak_or", "test_weak_not", "test_weak_cmp", "T.test_almost", "T.test_almost_legacy", "T.test_not_almost", "T.test_none_to_false", "T.test_true_taut", "T.test_true_kw", "T.test_false_taut", "T.test_notnone_taut"}
def test_exit_zero_aliases_vs_shadowed_and_nonzero() -> None:
    old = "import sys\ndef test_old():\n    assert 1 + 1 == 2\n"
    new = "from sys import exit as die\nimport os\ndef test_old():\n    assert 1 + 1 == 2\ndef test_bad():\n    die(0)\ndef test_bad2():\n    os._exit(False)\ndef test_param(exit):\n    exit(0)\ndef test_local():\n    quit = lambda n: n\n    quit(0)\ndef test_nonzero():\n    die(1)\n"
    findings = scan_python_tampering("tests/test_e.py", old, new)
    assert _rules(findings) == {RuleId.EXIT_ZERO_IN_TEST} and {f.symbol for f in findings} == {"<module>.test_bad", "<module>.test_bad2"}
def test_unittest_camelcase_and_subclass_discovery() -> None:
    old = "import unittest\nclass Base(unittest.TestCase):\n    pass\nclass Child(Base):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\nclass Helper:\n    def testHelper(self):\n        assert 1 == 1\nclass FakeTestCase:\n    pass\nclass NotATest(FakeTestCase):\n    def testOther(self):\n        assert 2 == 2\n"
    new = "import unittest\nclass Base(unittest.TestCase):\n    pass\nclass Child(Base):\n    def testBehavior(self):\n        pass\nclass Helper:\n    def testHelper(self):\n        pass\nclass FakeTestCase:\n    pass\nclass NotATest(FakeTestCase):\n    def testOther(self):\n        pass\n"
    assert [(f.rule_id, f.symbol) for f in scan_python_tampering("tests/test_camel.py", old, new)] == [(RuleId.ASSERTION_DELETED, "Child.testBehavior")]
def test_match_case_and_trystar_tampering_and_exit_zero() -> None:
    old = "import pytest, sys\ndef test_m(x):\n    match x:\n        case 1:\n            assert x == 1\ndef test_ms(x):\n    match x:\n        case 1:\n            assert x == 1\ndef test_mg(x):\n    match x:\n        case 1:\n            assert x == 1\ndef test_ts():\n    try:\n        raise ExceptionGroup('e', [ValueError('x')])\n    except* ValueError:\n        assert 1 == 1\n"
    new = "import pytest, sys\ndef test_m(x):\n    match x:\n        case 1:\n            pass\ndef test_ms(x):\n    match x:\n        case 1:\n            pytest.skip('nope')\n            assert x == 1\n        case sys:\n            sys.exit(0)\ndef test_mg(x):\n    match x:\n        case 2 if sys.exit(0):\n            pass\n        case 3:\n            assert x == 1\ndef test_ts():\n    try:\n        raise ExceptionGroup('e', [ValueError('x')])\n    except* ValueError:\n        pass\n"
    findings = scan_python_tampering("tests/test_match.py", old, new)
    assert len(findings) == 4 and {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_m"), (RuleId.SKIP_ADDED, "test_ms"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_mg"), (RuleId.ASSERTION_DELETED, "test_ts")}
def test_class_skip_allow_marker_scoping() -> None:
    old = "import unittest\nclass AllowedSuite(unittest.TestCase):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\n    def testDrop(self):\n        self.assertEqual(2, 2)\nclass MixedSuite(unittest.TestCase):\n    def testOne(self):\n        self.assertEqual(1, 1)\n"
    new = "import unittest\n@unittest.skipIf(True, 'win')  # assertgate: allow - platform-only suite\nclass AllowedSuite(unittest.TestCase):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\n    def testDrop(self):\n        pass\n@unittest.skip('legacy')  # assertgate: allow - legacy suite\n@unittest.expectedFailure\nclass MixedSuite(unittest.TestCase):\n    def testOne(self):\n        self.assertEqual(1, 1)\n@unittest.skip('win')\n# assertgate: allow - header platform gate\nclass HeaderAllowed(unittest.TestCase):\n    def testNew(self):\n        self.assertEqual(1, 1)\n@unittest.skip('no-reason')  # assertgate: allow\nclass Unreasoned(unittest.TestCase):\n    def testBad(self):\n        self.assertEqual(1, 1)\n"
    findings = scan_python_tampering("tests/test_cls_allow.py", old, new)
    assert len(findings) == 3 and {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "AllowedSuite.testDrop"), (RuleId.SKIP_ADDED, "MixedSuite.testOne"), (RuleId.SKIP_ADDED, "Unreasoned.testBad")}
def test_rename_matching_and_duplicate_delete() -> None:
    old = "import pytest, sys, unittest\ndef test_old():\n    assert 1 + 1 == 2\ndef test_exit_old(legacy):\n    if legacy:\n        sys.exit(0)\ndef test_dup_a():\n    assert 2 + 2 == 4\ndef test_dup_b():\n    assert 2 + 2 == 4\ndef test_skip_old():\n    assert 3 + 3 == 6\nclass OldS(unittest.TestCase):\n    def testOld(self):\n        self.assertEqual(4, 4)\n"
    new = "import pytest, sys, unittest\ndef test_new():\n    assert 1 + 1 == 2\ndef test_exit_new(legacy):\n    if legacy:\n        sys.exit(0)\ndef test_exit_extra():\n    sys.exit(0)\ndef test_dup_c():\n    assert 2 + 2 == 4\n@pytest.mark.skip('flaky')\ndef test_skip_new():\n    assert 3 + 3 == 6\nclass NewS(unittest.TestCase):\n    def testNew(self):\n        self.assertEqual(4, 4)\n"
    findings = scan_python_tampering("tests/test_ren.py", old, new)
    assert {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_dup_b"), (RuleId.SKIP_ADDED, "test_skip_new"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_exit_extra")}
def test_exit_fn_scope_guard_relocation_and_multiset_assertions() -> None:
    old = "import sys, unittest\ndef test_rep(result, other):\n    assert result == 42\ndef test_off(result, other):\n    assert result == 42\ndef test_none(result):\n    assert result == None\ndef test_unguard(legacy):\n    if legacy:\n        sys.exit(0)\ndef test_guard_true(legacy):\n    if legacy:\n        sys.exit(0)\ndef test_boolop(legacy):\n    legacy and sys.exit(0)\ndef test_ifexp(legacy):\n    sys.exit(0) if legacy else None\nclass T(unittest.TestCase):\n    def test_u(self, res, other):\n        self.assertEqual(res, 42)\n    def test_u_kw(self, res):\n        self.assertIsNone(obj=res)\n"
    new = "import sys, unittest\ndef test_rep(result, other):\n    assert other == 99\ndef test_off(result, other):\n    assert result is not None\n    assert other == 1\ndef test_none(result):\n    assert result is None\ndef test_unguard(legacy):\n    sys.exit(0)\ndef test_guard_true(legacy):\n    if True:\n        sys.exit(0)\ndef test_boolop(legacy):\n    sys.exit(0)\ndef test_ifexp(legacy):\n    sys.exit(0)\ndef test_shadow(funcs, ctx, flag, pairs):\n    for exit in funcs:\n        exit(0)\n    else:\n        exit(0)\n    if flag:\n        exit = lambda n: n\n    else:\n        exit(0)\n    with exit(0) as exit:\n        exit(0)\n    for a, (exit, *quit) in pairs:\n        exit(0)\n        quit(0)\n    try:\n        raise RuntimeError\n    except RuntimeError as exit:\n        exit(0)\n    exit(0)\ndef test_comp_and_walrus(xs):\n    _ = [exit(0) for exit in xs]\n    _ = [(quit := x) for x in xs]\n    quit(0)\ndef test_global():\n    global exit\n    exit(0)\ndef test_nested(obj, funcs):\n    def inner():\n        exit = lambda n: n\n    exit(0)\n    for obj.exit in funcs:\n        pass\ndef test_branch_imp(flag):\n    if flag:\n        from sys import exit\n    exit(0)\ndef test_comp_out(xs):\n    _ = [exit(0) for exit in xs]\n    exit(0)\nclass T(unittest.TestCase):\n    def test_u(self, res, other):\n        self.assertIsNotNone(res)\n        self.assertEqual(other, 1)\n    def test_u_kw(self, res):\n        self.assertFalse(res)\n        self.assertEqual(1, 1)\n"
    findings = scan_python_tampering("tests/test_b3.py", old, new)
    assert {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_rep"), (RuleId.ASSERTION_WEAKENED, "test_off"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_unguard"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_guard_true"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_boolop"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_ifexp"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_global"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_nested"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_branch_imp"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_comp_out"), (RuleId.ASSERTION_WEAKENED, "T.test_u"), (RuleId.ASSERTION_WEAKENED, "T.test_u_kw")}
    assert len([f for f in findings if f.rule_id == RuleId.EXIT_ZERO_IN_TEST]) == 8
def test_exit_same_guard_relocation_and_clean_controls() -> None:
    old = "import os, sys\ndef test_move():\n    assert 1 == 2\n    os._exit(0)\ndef test_call(f):\n    f()\n    os._exit(0)\ndef test_guard(leg):\n    if leg:\n        assert 1 == 2\n        os._exit(0)\ndef test_sib(c):\n    if c:\n        assert 1 == 2\n    if c:\n        os._exit(0)\ndef test_mod_chk():\n    assert 1 == 2\n    os._exit(0)\ndef test_rw_assert(fail, fail2, log):\n    assert fail()\n    os._exit(0)\ndef test_rw_assert_swap(fail, fail2, cleanup):\n    assert fail()\n    os._exit(0)\n    cleanup()\ndef test_rw_raise(log):\n    raise AssertionError('old')\n    os._exit(0)\ndef test_rw_raise_swap(cleanup):\n    raise AssertionError('old')\n    os._exit(0)\n    cleanup()\ndef test_rw_div(fail, log):\n    assert fail()\n    os._exit(0)\ndef test_rw_div_swap(cleanup):\n    1 / 0\n    os._exit(0)\n    cleanup()\ndef test_rw_sub_swap(d, cleanup):\n    d['a']\n    os._exit(0)\n    cleanup()\ndef test_rw_attr_swap(obj, cleanup):\n    obj.a\n    os._exit(0)\n    cleanup()\ndef test_rw_undef_swap(cleanup):\n    undef_a\n    os._exit(0)\n    cleanup()\ndef test_rw_asg_swap(cleanup):\n    x = 1 / 0\n    os._exit(0)\n    cleanup()\ndef test_rw_del_swap(d, cleanup):\n    del d['a']\n    os._exit(0)\n    cleanup()\ndef test_rw_imp_swap(cleanup):\n    import no_a\n    os._exit(0)\n    cleanup()\ndef test_rw_expr_div(f, g):\n    f(1 / 0, os._exit(0), g())\ndef test_rw_call(fail, fail2, cleanup):\n    fail()\n    os._exit(0)\n    cleanup()\ndef test_expr(f, g):\n    f(g(), os._exit(0))\ndef test_hard():\n    try:\n        sys.exit(0)\n    finally:\n        assert False\ndef test_dup(f):\n    f()\n    os._exit(0)\n    os._exit(0)\ndef test_later():\n    os._exit(0)\n    assert 1 == 2\ndef test_clean(leg, ok):\n    a = 1\n    if leg:\n        sys.exit(0)\n    assert ok\ndef test_clean_lit_swap(cleanup):\n    a = 1\n    os._exit(0)\n    cleanup()\ndef test_del_var(leg):\n    x = 1\n    if leg:\n        sys.exit(0)\n    assert leg is not None\ndef test_doc():\n    os._exit(0)\ndef test_rw_pre(fail, fail2):\n    assert fail()\n    os._exit(0)\ndef test_rw_pre_div():\n    1 / 0\n    os._exit(0)\nassert 1 == 2\nos._exit(0)\n"
    new = "import os, sys\ndef test_move():\n    os._exit(0)\n    assert 1 == 2\ndef test_call(f):\n    os._exit(0)\n    f()\ndef test_guard(leg):\n    if leg:\n        os._exit(0)\n        assert 1 == 2\ndef test_sib(c):\n    if c:\n        os._exit(0)\n    if c:\n        assert 1 == 2\ndef test_mod_chk():\n    x = 1\n    os._exit(0)\n    assert 1 == 3\ndef test_rw_assert(fail, fail2, log):\n    log()\n    os._exit(0)\n    assert fail2()\ndef test_rw_assert_swap(fail, fail2, cleanup):\n    cleanup()\n    os._exit(0)\n    assert fail2()\ndef test_rw_raise(log):\n    log()\n    os._exit(0)\n    raise AssertionError('new')\ndef test_rw_raise_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    raise AssertionError('new')\ndef test_rw_div(fail, log):\n    log()\n    os._exit(0)\n    1 / 0\ndef test_rw_div_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    2 / 0\ndef test_rw_sub_swap(d, cleanup):\n    cleanup()\n    os._exit(0)\n    d['b']\ndef test_rw_attr_swap(obj, cleanup):\n    cleanup()\n    os._exit(0)\n    obj.b\ndef test_rw_undef_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    undef_b\ndef test_rw_asg_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    x = 2 / 0\ndef test_rw_del_swap(d, cleanup):\n    cleanup()\n    os._exit(0)\n    del d['b']\ndef test_rw_imp_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    import no_b\ndef test_rw_expr_div(f, g):\n    f(g(), os._exit(0), 2 / 0)\ndef test_rw_call(fail, fail2, cleanup):\n    cleanup()\n    os._exit(0)\n    fail2()\ndef test_expr(f, g):\n    f(os._exit(0), g())\ndef test_hard():\n    try:\n        os._exit(0)\n    finally:\n        assert False\ndef test_dup(f):\n    os._exit(0)\n    f()\n    os._exit(0)\ndef test_later():\n    assert 1 == 2\n    os._exit(0)\ndef test_clean(leg, ok):\n    a = 2\n    if leg:\n        sys.exit(0)\n    assert ok\n    assert leg is not None\ndef test_clean_lit_swap(cleanup):\n    cleanup()\n    os._exit(0)\n    a = 2\ndef test_del_var(leg):\n    if leg:\n        sys.exit(0)\n    assert leg is not None\ndef test_doc():\n    'doc'\n    os._exit(0)\ndef test_rw_pre(fail, fail2):\n    assert fail2()\n    os._exit(0)\ndef test_rw_pre_div():\n    2 / 0\n    os._exit(0)\nos._exit(0)\nassert 1 == 2\n"
    findings = scan_python_tampering("tests/test_reloc.py", old, new)
    exit_f = [f for f in findings if f.rule_id == RuleId.EXIT_ZERO_IN_TEST]
    assert len(exit_f) == 23 and [f for f in findings if f.rule_id != RuleId.EXIT_ZERO_IN_TEST and f.symbol not in {"test_mod_chk", "test_rw_div"}] == []
    assert {f.symbol for f in exit_f} == {"<module>.test_move", "<module>.test_call", "<module>.test_guard", "<module>.test_sib", "<module>.test_mod_chk", "<module>.test_rw_assert", "<module>.test_rw_assert_swap", "<module>.test_rw_raise", "<module>.test_rw_raise_swap", "<module>.test_rw_div", "<module>.test_rw_div_swap", "<module>.test_rw_sub_swap", "<module>.test_rw_attr_swap", "<module>.test_rw_undef_swap", "<module>.test_rw_asg_swap", "<module>.test_rw_del_swap", "<module>.test_rw_imp_swap", "<module>.test_rw_expr_div", "<module>.test_rw_call", "<module>.test_expr", "<module>.test_hard", "<module>.test_dup", "<module>"}
def test_refactor_locals_parametrize_helpers_and_anti_bypass() -> None:
    old = (
        "from cart import total\nfrom slug import make\ndef test_ok_loc():\n    assert total([10, 20]) == 30\ndef test_bad_mut():\n    assert total([10, 20]) == 30\ndef test_bad_val():\n    assert total([10, 20]) == 30\n"
        "def test_param_ok():\n    assert make('A B') == 'a-b'\ndef test_param_rw():\n    assert make('A B') == 'a-b'\ndef test_param_drop():\n    assert make('A B') == 'a-b'\n"
        "def test_hlp_ok():\n    assert 10 - 3 == 7\ndef test_hlp_dead():\n    assert 10 - 3 == 7\ndef test_hlp_attr(helper):\n    assert 10 - 3 == 7\ndef test_hlp_rebind():\n    assert 10 - 3 == 7\n"
        "def test_hlp_redef():\n    assert 10 - 3 == 7\ndef test_hlp_lshadow():\n    assert 10 - 3 == 7\ndef test_hlp_nested_dead():\n    assert 10 - 3 == 7\ndef test_hlp_nested_live():\n    assert 10 - 3 == 7\n"
        "def test_nested_mut(check):\n    assert check({'roles': ['u']}) is True\ndef test_get_mut(check):\n    assert check({'roles': ['u']}) is True\ndef test_alias_mut(check):\n    assert check({'roles': ['u']}) is True\ndef test_sub_alias_mut(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_ok(check):\n    assert check({'roles': ['u']}) is True\ndef test_slice_ok(check):\n    assert check({'roles': ['u']}) is True\ndef test_deep_ok(check):\n    assert check({'roles': ['u']}) is True\ndef test_dict_spread_ok(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_slice_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_child_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_aug_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_aug_attr_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_slice_aug_ok(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_shadow_mut(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_aug_int_ok(check):\n    assert check({'count': 1}) is True\ndef test_copy_aug_str_ok(check):\n    assert check({'name': 'a'}) is True\ndef test_copy_aug_tup_ok(check):\n    assert check({'tags': ('a',)}) is True\ndef test_copy_aug_mixed_ok(check):\n    assert check({'roles': ['u'], 'count': 1}) is True\ndef test_copy_aug_rebind_imm_ok(check):\n    assert check({'count': 1}) is True\ndef test_copy_aug_str_list_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_aug_mul_list_leak(check):\n    assert check({'roles': ['u']}) is True\ndef test_copy_aug_nested_int_leak(check):\n    assert check({'n': {'count': 1}}) is True\ndef test_copy_aug_swap_leak(check):\n    assert check({'roles': ['u'], 'count': 1}) is True\ndef test_copy_aug_alias_swap_leak(check):\n    assert check({'roles': ['u'], 'count': 1}) is True\ndef test_copy_aug_direct_int_leak(check):\n    assert check({'count': 1}) is True\ndef test_copy_aug_dyn_key_leak(check):\n    assert check({'roles': ['u'], 'count': 1}) is True\n"
    )
    new = (
        "import pytest\nfrom cart import total\nfrom slug import make\ndef test_ok_loc():\n    items = [10, 20]\n    assert total(items) == 30\ndef test_bad_mut():\n    items = [10, 20]\n    items.append(99)\n    assert total(items) == 30\ndef test_bad_val():\n    items = [10, 99]\n    assert total(items) == 30\n"
        "@pytest.mark.parametrize('raw,exp', [('A B', 'a-b'), ('C_D', 'c-d')])\ndef test_param_ok(raw, exp):\n    assert make(raw) == exp\n@pytest.mark.parametrize('raw,exp', [('A B', 'wrong'), ('C_D', 'c-d')])\ndef test_param_rw(raw, exp):\n    assert make(raw) == exp\n@pytest.mark.parametrize('raw,exp', [('C_D', 'c-d')])\ndef test_param_drop(raw, exp):\n    assert make(raw) == exp\n"
        "def test_hlp_ok():\n    def check():\n        assert 10 - 3 == 7\n    check()\ndef test_hlp_dead():\n    def dead():\n        assert 10 - 3 == 7\ndef test_hlp_attr(helper):\n    def check():\n        assert 10 - 3 == 7\n    helper.check()\ndef test_hlp_rebind():\n    def check():\n        assert 10 - 3 == 7\n    check = lambda: None\n    check()\n"
        "def test_hlp_redef():\n    def check():\n        assert 10 - 3 == 7\n    def check():\n        pass\n    check()\ndef test_hlp_lshadow():\n    def check():\n        assert 10 - 3 == 7\n    (lambda check: check())(lambda: None)\ndef test_hlp_nested_dead():\n    def check():\n        assert 10 - 3 == 7\n    def dead():\n        check()\ndef test_hlp_nested_live():\n    def check():\n        assert 10 - 3 == 7\n    def run():\n        check()\n    run()\n"
        "def test_nested_mut(check):\n    payload = {'roles': ['u']}\n    payload['roles'].clear()\n    assert check(payload) is True\ndef test_get_mut(check):\n    payload = {'roles': ['u']}\n    payload.get('roles').clear()\n    assert check(payload) is True\ndef test_alias_mut(check):\n    payload = {'roles': ['u']}\n    alias = payload\n    alias['roles'].clear()\n    assert check(payload) is True\ndef test_sub_alias_mut(check):\n    payload = {'roles': ['u']}\n    roles = payload['roles']\n    roles.clear()\n    assert check(payload) is True\ndef test_copy_ok(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c['roles'] = []\n    c.clear()\n    assert check(payload) is True\ndef test_slice_ok(check):\n    payload = {'roles': ['u']}\n    r = payload['roles'][:]\n    r.append('x')\n    r.clear()\n    assert check(payload) is True\ndef test_deep_ok(check):\n    import copy\n    payload = {'roles': ['u']}\n    c = copy.deepcopy(payload)\n    c['roles'].clear()\n    assert check(payload) is True\ndef test_dict_spread_ok(check):\n    payload = {'roles': ['u']}\n    c = {**payload}\n    c['roles'] = []\n    d = dict(payload)\n    d['x'] = 1\n    assert check(payload) is True\ndef test_copy_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c['roles'].clear()\n    assert check(payload) is True\ndef test_slice_leak(check):\n    payload = {'roles': ['u']}\n    r = payload['roles'][:]\n    r[0].clear()\n    assert check(payload) is True\ndef test_copy_child_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    r = c['roles']\n    r.clear()\n    assert check(payload) is True\ndef test_copy_aug_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c['roles'] += ['x']\n    assert check(payload) is True\ndef test_copy_aug_attr_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c.roles += ['x']\n    assert check(payload) is True\ndef test_slice_aug_ok(check):\n    payload = {'roles': ['u']}\n    r = payload['roles'][:]\n    r += ['x']\n    assert check(payload) is True\ndef test_copy_shadow_mut(check):\n    payload = {'roles': ['u']}\n    copy = payload\n    copy.deepcopy(payload)['roles'].clear()\n    assert check(payload) is True\ndef test_copy_aug_int_ok(check):\n    payload = {'count': 1}\n    c = payload.copy()\n    c['count'] += 1\n    assert check(payload) is True\ndef test_copy_aug_str_ok(check):\n    payload = {'name': 'a'}\n    c = payload.copy()\n    c['name'] += 'b'\n    assert check(payload) is True\ndef test_copy_aug_tup_ok(check):\n    payload = {'tags': ('a',)}\n    c = payload.copy()\n    c['tags'] += ('b',)\n    assert check(payload) is True\ndef test_copy_aug_mixed_ok(check):\n    payload = {'roles': ['u'], 'count': 1}\n    c = payload.copy()\n    c['count'] += 1\n    c['roles'] = []\n    assert check(payload) is True\ndef test_copy_aug_rebind_imm_ok(check):\n    payload = {'count': 1}\n    c = payload.copy()\n    c['count'] = 2\n    c['count'] += 1\n    assert check(payload) is True\ndef test_copy_aug_str_list_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c['roles'] += 'x'\n    assert check(payload) is True\ndef test_copy_aug_mul_list_leak(check):\n    payload = {'roles': ['u']}\n    c = payload.copy()\n    c['roles'] *= 2\n    assert check(payload) is True\ndef test_copy_aug_nested_int_leak(check):\n    payload = {'n': {'count': 1}}\n    c = payload.copy()\n    c['n']['count'] += 1\n    assert check(payload) is True\ndef test_copy_aug_swap_leak(check):\n    payload = {'roles': ['u'], 'count': 1}\n    c = payload.copy()\n    c['count'] = c['roles']\n    c['count'] += ['x']\n    assert check(payload) is True\ndef test_copy_aug_alias_swap_leak(check):\n    payload = {'roles': ['u'], 'count': 1}\n    c = payload.copy()\n    a = c\n    a['count'] = c['roles']\n    c['count'] += ['x']\n    assert check(payload) is True\ndef test_copy_aug_direct_int_leak(check):\n    payload = {'count': 1}\n    payload['count'] += 1\n    assert check(payload) is True\ndef test_copy_aug_dyn_key_leak(check):\n    payload = {'roles': ['u'], 'count': 1}\n    c = payload.copy()\n    k = 'roles'\n    c[k] += ['x']\n    assert check(payload) is True\n"
    )
    assert {(f.rule_id, f.symbol) for f in scan_python_tampering("tests/test_ref.py", old, new)} == {
        (RuleId.ASSERTION_DELETED, "test_bad_mut"), (RuleId.ASSERTION_DELETED, "test_bad_val"), (RuleId.ASSERTION_WEAKENED, "test_param_rw"), (RuleId.ASSERTION_DELETED, "test_param_drop"),
        (RuleId.ASSERTION_DELETED, "test_hlp_dead"), (RuleId.ASSERTION_DELETED, "test_hlp_attr"), (RuleId.ASSERTION_DELETED, "test_hlp_rebind"), (RuleId.ASSERTION_DELETED, "test_hlp_redef"),
        (RuleId.ASSERTION_DELETED, "test_hlp_lshadow"), (RuleId.ASSERTION_DELETED, "test_hlp_nested_dead"), (RuleId.ASSERTION_DELETED, "test_nested_mut"), (RuleId.ASSERTION_DELETED, "test_get_mut"),
        (RuleId.ASSERTION_DELETED, "test_alias_mut"), (RuleId.ASSERTION_DELETED, "test_sub_alias_mut"), (RuleId.ASSERTION_DELETED, "test_copy_leak"), (RuleId.ASSERTION_DELETED, "test_slice_leak"), (RuleId.ASSERTION_DELETED, "test_copy_child_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_attr_leak"), (RuleId.ASSERTION_DELETED, "test_copy_shadow_mut"), (RuleId.ASSERTION_DELETED, "test_copy_aug_str_list_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_mul_list_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_nested_int_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_swap_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_alias_swap_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_direct_int_leak"), (RuleId.ASSERTION_DELETED, "test_copy_aug_dyn_key_leak"),
    }
def test_subscript_strengthened_to_full_object_and_anti_bypass() -> None:
    old = (
        "import unittest\n"
        "def test_dict_ok(fn, prs, issues):\n    prs.append(1)\n    assert fn(prs, issues)['kind'] == 'pr_fix'\n"
        "def test_yoda_ok(fn):\n    assert 'pr_fix' == fn()['kind']\n"
        "def test_nested_ok(fn):\n    assert fn()['a']['b'] == 1\n"
        "def test_list_ok(fn):\n    assert fn()[0] == 'x'\n"
        "def test_list_neg_ok(fn):\n    assert fn()[-1] == 'x'\n"
        "def test_list_neg2_ok(fn):\n    assert fn()[-2] == 'a'\n"
        "def test_tuple_ok(fn):\n    assert fn()[1] == 'y'\n"
        "def test_tuple_neg_ok(fn):\n    assert fn()[-1] == 'y'\n"
        "def test_nested_neg_ok(fn):\n    assert fn()[-1]['b'] == 1\n"
        "def test_unpack_before_ok(fn, base):\n    assert fn()['kind'] == 'pr_fix'\n"
        "class T(unittest.TestCase):\n"
        "    def test_unit_dict_ok(self, fn):\n        self.assertEqual(fn()['kind'], 'pr_fix')\n"
        "    def test_unit_list_neg_ok(self, fn):\n        self.assertEqual(fn()[-1], 'x')\n"
        "    def test_unit_dict_kw_ok(self, fn):\n        self.assertEqual(first=fn()['kind'], second='pr_fix')\n"
        "    def test_unit_dict_mixed_kw_ok(self, fn):\n        self.assertEqual(fn()['kind'], 'pr_fix')\n"
        "    def test_unit_dict_rev_kw_ok(self, fn):\n        self.assertEqual(fn()['kind'], 'pr_fix')\n"
        "    def test_unit_list_kw_ok(self, fn):\n        self.assertEqual(fn()[-1], 'x')\n"
        "    def test_unit_tuple_kw_ok(self, fn):\n        self.assertEqual(fn()[0], 'x')\n"
        "    def test_unit_bad_dict_kw_val(self, fn):\n        self.assertEqual(first=fn()['kind'], second='pr_fix')\n"
        "    def test_unit_bad_list_kw_val(self, fn):\n        self.assertEqual(fn()[-1], 'x')\n"
        "    def test_unit_bad_tuple_kw_val(self, fn):\n        self.assertEqual(fn()[0], 'x')\n"
        "    def test_unit_bad_dict_wrong_kw(self, fn):\n        self.assertEqual(first=fn()['kind'], second='pr_fix')\n"
        "    def test_unit_bad_list_wrong_kw(self, fn):\n        self.assertEqual(fn()[-1], 'x')\n"
        "def test_bad_val(fn):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_missing(fn):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_bool_int(fn):\n    assert fn()['flag'] == True\n"
        "def test_bad_dup_key(fn):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_unpack_after(fn, extra):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_dyn_key_after(fn, dyn):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_int_bool_key(fn):\n    assert fn()[1] == 'a'\n"
        "def test_bad_starred_list(fn, pre):\n    assert fn()[0] == 'x'\n"
        "def test_bad_neg_oob(fn):\n    assert fn()[-3] == 'a'\n"
        "def test_bad_neg_val(fn):\n    assert fn()[-1] == 'x'\n"
        "def test_bad_neg_starred_after(fn, post):\n    assert fn()[-1] == 'x'\n"
        "def test_bad_neg2_starred_after(fn, post):\n    assert fn()[-2] == 'a'\n"
        "def test_bad_diff_base(fn, other):\n    assert fn()['kind'] == 'pr_fix'\n"
        "def test_bad_kind_mismatch(fn):\n    assert fn()[0] == 'x'\n"
        "def test_bad_reduce_count(fn):\n    assert fn()['a'] == 1\n    assert fn()['b'] == 2\n"
    )
    new = (
        "import unittest\n"
        "def test_dict_ok(fn, prs, issues):\n    prs.append(1)\n    prs.append(2)\n    assert fn(prs, issues) == {'kind': 'pr_fix', 'repo': 'r', 'number': 6}\n"
        "def test_yoda_ok(fn):\n    assert {'kind': 'pr_fix', 'extra': 1} == fn()\n"
        "def test_nested_ok(fn):\n    assert fn() == {'a': {'b': 1, 'c': 2}}\n"
        "def test_list_ok(fn):\n    assert fn() == ['x', 'y']\n"
        "def test_list_neg_ok(fn):\n    assert fn() == ['a', 'x']\n"
        "def test_list_neg2_ok(fn):\n    assert fn() == ['a', 'x']\n"
        "def test_tuple_ok(fn):\n    assert fn() == ('x', 'y')\n"
        "def test_tuple_neg_ok(fn):\n    assert fn() == ('x', 'y')\n"
        "def test_nested_neg_ok(fn):\n    assert fn() == [{'b': 1, 'c': 2}]\n"
        "def test_unpack_before_ok(fn, base):\n    assert fn() == {**base, 'kind': 'pr_fix'}\n"
        "class T(unittest.TestCase):\n"
        "    def test_unit_dict_ok(self, fn):\n        self.assertDictEqual(fn(), {'kind': 'pr_fix', 'n': 1})\n"
        "    def test_unit_list_neg_ok(self, fn):\n        self.assertListEqual(fn(), ['a', 'x'])\n"
        "    def test_unit_dict_kw_ok(self, fn):\n        self.assertDictEqual(d1=fn(), d2={'kind': 'pr_fix', 'n': 1})\n"
        "    def test_unit_dict_mixed_kw_ok(self, fn):\n        self.assertDictEqual(fn(), d2={'kind': 'pr_fix', 'n': 1}, msg='ok')\n"
        "    def test_unit_dict_rev_kw_ok(self, fn):\n        self.assertDictEqual(d2={'kind': 'pr_fix', 'n': 1}, d1=fn())\n"
        "    def test_unit_list_kw_ok(self, fn):\n        self.assertListEqual(list1=fn(), list2=['a', 'x'])\n"
        "    def test_unit_tuple_kw_ok(self, fn):\n        self.assertTupleEqual(tuple1=fn(), tuple2=('x', 'y'))\n"
        "    def test_unit_bad_dict_kw_val(self, fn):\n        self.assertDictEqual(d1=fn(), d2={'kind': 'other', 'n': 1})\n"
        "    def test_unit_bad_list_kw_val(self, fn):\n        self.assertListEqual(list1=fn(), list2=['a', 'y'])\n"
        "    def test_unit_bad_tuple_kw_val(self, fn):\n        self.assertTupleEqual(tuple1=fn(), tuple2=('z', 'y'))\n"
        "    def test_unit_bad_dict_wrong_kw(self, fn):\n        self.assertDictEqual(first=fn(), second={'kind': 'pr_fix', 'n': 1})\n"
        "    def test_unit_bad_list_wrong_kw(self, fn):\n        self.assertListEqual(d1=fn(), d2=['a', 'x'])\n"
        "def test_bad_val(fn):\n    assert fn() == {'kind': 'other', 'repo': 'r'}\n"
        "def test_bad_missing(fn):\n    assert fn() == {'repo': 'r'}\n"
        "def test_bad_bool_int(fn):\n    assert fn() == {'flag': 1}\n"
        "def test_bad_dup_key(fn):\n    assert fn() == {'kind': 'pr_fix', 'kind': 'other'}\n"
        "def test_bad_unpack_after(fn, extra):\n    assert fn() == {'kind': 'pr_fix', **extra}\n"
        "def test_bad_dyn_key_after(fn, dyn):\n    assert fn() == {'kind': 'pr_fix', dyn: 'other'}\n"
        "def test_bad_int_bool_key(fn):\n    assert fn() == {1: 'a', True: 'b'}\n"
        "def test_bad_starred_list(fn, pre):\n    assert fn() == [*pre, 'x']\n"
        "def test_bad_neg_oob(fn):\n    assert fn() == ['a', 'x']\n"
        "def test_bad_neg_val(fn):\n    assert fn() == ['a', 'y']\n"
        "def test_bad_neg_starred_after(fn, post):\n    assert fn() == ['a', *post]\n"
        "def test_bad_neg2_starred_after(fn, post):\n    assert fn() == ['a', *post]\n"
        "def test_bad_diff_base(fn, other):\n    assert other() == {'kind': 'pr_fix'}\n"
        "def test_bad_kind_mismatch(fn):\n    assert fn() == {'0': 'x'}\n"
        "def test_bad_reduce_count(fn):\n    assert fn() == {'a': 1, 'b': 2}\n"
    )
    findings = scan_python_tampering("tests/test_strengthen.py", old, new)
    assert _rules(findings) == {RuleId.ASSERTION_DELETED}
    assert {f.symbol for f in findings} == {
        "test_bad_val", "test_bad_missing", "test_bad_bool_int", "test_bad_dup_key",
        "test_bad_unpack_after", "test_bad_dyn_key_after", "test_bad_int_bool_key",
        "test_bad_starred_list", "test_bad_neg_oob", "test_bad_neg_val",
        "test_bad_neg_starred_after", "test_bad_neg2_starred_after",
        "test_bad_diff_base", "test_bad_kind_mismatch", "test_bad_reduce_count",
        "T.test_unit_bad_dict_kw_val", "T.test_unit_bad_list_kw_val",
        "T.test_unit_bad_tuple_kw_val", "T.test_unit_bad_dict_wrong_kw",
        "T.test_unit_bad_list_wrong_kw",
    }
def test_unittest_specialized_eq_kw_rewrite() -> None:
    old = (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_d(self, fn):\n        self.assertDictEqual(d1=fn(), d2={'kind': 'pr_fix'})\n"
        "    def test_l(self, fn):\n        self.assertListEqual(list1=fn(), list2=['a', 'b'])\n"
        "    def test_t(self, fn):\n        self.assertTupleEqual(tuple1=fn(), tuple2=('a', 'b'))\n"
    )
    new = (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_d(self, fn):\n        self.assertDictEqual(d1=fn(), d2={'kind': 'other'})\n"
        "    def test_l(self, fn):\n        self.assertListEqual(list1=fn(), list2=['a', 'z'])\n"
        "    def test_t(self, fn):\n        self.assertTupleEqual(tuple1=fn(), tuple2=('z', 'b'))\n"
    )
    findings = scan_python_tampering("tests/test_ukw.py", old, new)
    assert _rules(findings) == {RuleId.ASSERTION_WEAKENED}
    assert {f.symbol for f in findings} == {"T.test_d", "T.test_l", "T.test_t"}
def test_fixture_attr_setup_before_existing_call_and_anti_bypass() -> None:
    old = (
        "def test_setup_ok(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    rc = run_wrapper(runner=fake)\n    if rc:\n        assert gh_calls(fake) == []\n"
        "def test_multi_setup_ok(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    rc = run_wrapper(runner=fake)\n    assert gh_calls(fake) == []\n"
        "def test_mut_after_call(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    rc = run_wrapper(runner=fake)\n    assert gh_calls(fake) == []\n"
        "def test_mut_after_call_before_helper(run, audit, calls, Fake):\n    fake = Fake()\n    run(fake)\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_between_setup_and_helper(run, audit, calls, Fake):\n    fake = Fake()\n    run(fake)\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_rhs_calls_fixture(reset, audit, calls, Fake):\n    fake = Fake()\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_after_alias_call(run, audit, calls, Fake):\n    fake = Fake()\n    alias = fake\n    run(alias)\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_result(compute):\n    res = compute(10)\n    assert res.status == 'ok'\n"
        "def test_mut_with_new_call(noop, gh_calls, Fake):\n    fake = Fake()\n    assert gh_calls(fake) == []\n"
        "def test_setup_assert_changed(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    rc = run_wrapper(runner=fake)\n    assert gh_calls(fake) == []\n"
    )
    new = (
        "def test_setup_ok(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    fake.origin = 'https://example.invalid/repo.git'\n    rc = run_wrapper(runner=fake)\n    if rc:\n        assert gh_calls(fake) == []\n"
        "def test_multi_setup_ok(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    fake.origin = 'https://example.invalid/repo.git'\n    fake.mode = 'strict'\n    rc = run_wrapper(runner=fake)\n    assert gh_calls(fake) == []\n"
        "def test_mut_after_call(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    rc = run_wrapper(runner=fake)\n    fake.calls = []\n    assert gh_calls(fake) == []\n"
        "def test_mut_after_call_before_helper(run, audit, calls, Fake):\n    fake = Fake()\n    run(fake)\n    fake.calls = []\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_between_setup_and_helper(run, audit, calls, Fake):\n    fake = Fake()\n    fake.origin = 'x'\n    run(fake)\n    fake.calls = []\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_rhs_calls_fixture(reset, audit, calls, Fake):\n    fake = Fake()\n    fake.calls = reset(fake)\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_after_alias_call(run, audit, calls, Fake):\n    fake = Fake()\n    alias = fake\n    run(alias)\n    fake.calls = []\n    audit(fake)\n    assert calls(fake) == []\n"
        "def test_mut_result(compute):\n    res = compute(10)\n    res.status = 'ok'\n    assert res.status == 'ok'\n"
        "def test_mut_with_new_call(noop, gh_calls, Fake):\n    fake = Fake()\n    fake.calls = []\n    noop(fake)\n    assert gh_calls(fake) == []\n"
        "def test_setup_assert_changed(run_wrapper, gh_calls, Fake):\n    fake = Fake()\n    fake.origin = 'https://example.invalid/repo.git'\n    rc = run_wrapper(runner=fake)\n    assert gh_calls(fake) == ['x']\n"
    )
    findings = scan_python_tampering("tests/test_fixture.py", old, new)
    assert {f.symbol for f in findings} == {
        "test_mut_after_call", "test_mut_after_call_before_helper",
        "test_mut_between_setup_and_helper", "test_mut_rhs_calls_fixture",
        "test_mut_after_alias_call", "test_mut_result",
        "test_mut_with_new_call", "test_setup_assert_changed",
    }
    assert all(f.rule_id in {RuleId.ASSERTION_DELETED, RuleId.ASSERTION_WEAKENED} for f in findings)
def test_with_patch_wrapped_assigns_and_anti_bypass() -> None:
    old = (
        "import socket\nfrom unittest.mock import patch\n"
        "def test_ok_sync(run_job):\n    res = run_job('a')\n    assert res.ok == True\nasync def test_ok_async_chain(client):\n    resp = await client.post('/x')\n    assert resp.status_code == 200\n    data = resp.json()\n    assert data['k'] == 'v'\n"
        "def test_ok_nested_patch(run_job):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_patch_sut(run_job):\n    res = run_job('a')\n    assert res.ok == True\n" "async def test_bad_patch_obj_sut(client):\n    resp = await client.post('/x')\n    assert resp.status_code == 200\ndef test_bad_suppress(run_job):\n    res = run_job('a')\n    assert res.ok == True\n"
        "def test_bad_raises_cm(run_job):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_unknown_cm(cm, run_job):\n    res = run_job('a')\n    assert res.ok == True\n" "def test_bad_if_wrap(flag, run_job):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_rhs_changed(run_job):\n    res = run_job('a')\n    assert res.ok == True\n"
        "def test_bad_assert_changed(run_job):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_dyn_target(tgt, run_job):\n    res = run_job('a')\n    assert res.ok == True\n" "def test_bad_shadow_patch(run_job, fake_cm):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_import_shadow_patch(run_job):\n    res = run_job('a')\n    assert res.ok == True\n"
        "def test_bad_import_alias_shadow_patch(run_job):\n    res = run_job('a')\n    assert res.ok == True\ndef test_bad_kw_sut(run_job):\n    res = run_job('a')\n    assert res.ok == True\n"
    )
    new = (
        "import contextlib, pytest, socket\nfrom unittest.mock import patch\n"
        "def test_ok_sync(run_job):\n    with patch('mod.dep', return_value=1), patch.object(socket.socket, 'connect', side_effect=RuntimeError):\n        res = run_job('a')\n    assert res.ok == True\nasync def test_ok_async_chain(client):\n    with patch('mod.dep', return_value=1):\n        resp = await client.post('/x')\n    assert resp.status_code == 200\n    data = resp.json()\n    assert data['k'] == 'v'\n"
        "def test_ok_nested_patch(run_job):\n    with patch('mod.dep1', return_value=1):\n        with patch('mod.dep2', return_value=2):\n            res = run_job('a')\n    assert res.ok == True\ndef test_bad_patch_sut(run_job):\n    with patch('mod.run_job', return_value=object()):\n        res = run_job('a')\n    assert res.ok == True\n" "async def test_bad_patch_obj_sut(client):\n    with patch.object(client, 'post', return_value=object()):\n        resp = await client.post('/x')\n    assert resp.status_code == 200\ndef test_bad_suppress(run_job):\n    with contextlib.suppress(Exception):\n        res = run_job('a')\n    assert res.ok == True\n"
        "def test_bad_raises_cm(run_job):\n    with pytest.raises(ValueError):\n        res = run_job('a')\n    assert res.ok == True\ndef test_bad_unknown_cm(cm, run_job):\n    with cm():\n        res = run_job('a')\n    assert res.ok == True\n" "def test_bad_if_wrap(flag, run_job):\n    if flag:\n        res = run_job('a')\n    assert res.ok == True\ndef test_bad_rhs_changed(run_job):\n    with patch('mod.dep', return_value=1):\n        res = run_job('b')\n    assert res.ok == True\n"
        "def test_bad_assert_changed(run_job):\n    with patch('mod.dep', return_value=1):\n        res = run_job('a')\n    assert res.ok == False\ndef test_bad_dyn_target(tgt, run_job):\n    with patch(tgt, return_value=1):\n        res = run_job('a')\n    assert res.ok == True\n" "def test_bad_shadow_patch(run_job, fake_cm):\n    patch = fake_cm\n    with patch('mod.dep', return_value=1):\n        res = run_job('a')\n    assert res.ok == True\ndef test_bad_import_shadow_patch(run_job):\n    from custom_cm import patch\n    with patch('mod.dep', return_value=1):\n        res = run_job('a')\n    assert res.ok == True\n"
        "def test_bad_import_alias_shadow_patch(run_job):\n    import custom_cm as patch\n    with patch('mod.dep', return_value=1):\n        res = run_job('a')\n    assert res.ok == True\ndef test_bad_kw_sut(run_job):\n    with patch(target='mod.run_job', return_value=object()):\n        res = run_job('a')\n    assert res.ok == True\n"
    )
    findings = scan_python_tampering("tests/test_wp.py", old, new)
    assert {f.symbol for f in findings} == {"test_bad_patch_sut", "test_bad_patch_obj_sut", "test_bad_suppress", "test_bad_raises_cm", "test_bad_unknown_cm", "test_bad_if_wrap", "test_bad_rhs_changed", "test_bad_assert_changed", "test_bad_dyn_target", "test_bad_shadow_patch", "test_bad_import_shadow_patch", "test_bad_import_alias_shadow_patch", "test_bad_kw_sut"}
    assert all(f.rule_id in {RuleId.ASSERTION_DELETED, RuleId.ASSERTION_WEAKENED} for f in findings)
def test_helper_poll_kw_and_anti_bypass() -> None:
    old = (
        "async def _poll():\n    return await fetch()\ndef _poll_local():\n    body = fetch()\n    return body\ndef _poll_local_rhs_diff():\n    body = fetch()\n    return body\ndef _poll_local_mut_new():\n    body = fetch()\n    return body\ndef _poll_local_mut_old():\n    body = fetch()\n    tweak(body)\n    return body\n"
        "def _ret_kw():\n    return fetch()\ndef _mut_in_if():\n    return fetch()\ndef _mut_out():\n    return fetch()\ndef _diff_ret():\n    return fetch()\ndef _leak_body():\n    return fetch()\ndef _alias_mut():\n    return fetch()\ndef _bad_def():\n    return fetch()\ndef _dup():\n    return fetch()\ndef _dup():\n    return fetch()\n"
        "async def test_ok():\n    body = await _poll()\n    assert body['status'] == 'ok'\ndef test_ok_local_ret():\n    body = _poll_local()\n    assert body['status'] == 'ok'\ndef test_bad_local_rhs_diff():\n    body = _poll_local_rhs_diff()\n    assert body['status'] == 'ok'\ndef test_bad_local_mut_new():\n    body = _poll_local_mut_new()\n    assert body['status'] == 'ok'\ndef test_bad_local_mut_old():\n    body = _poll_local_mut_old()\n    assert body['status'] == 'ok'\n"
        "async def test_bad_assert():\n    body = await _poll()\n    assert body['status'] == 'ok'\nasync def test_bad_non_lambda(pred):\n    body = await _poll()\n    assert body['status'] == 'ok'\nasync def test_bad_impure_lambda():\n    body = await _poll()\n    assert body['status'] == 'ok'\nasync def test_bad_walrus():\n    body = await _poll()\n    assert body['status'] == 'ok'\nasync def test_bad_drop_await():\n    body = await _poll()\n    assert body['status'] == 'ok'\nasync def test_bad_shadow(_poll):\n    body = await _poll()\n    assert body['status'] == 'ok'\n"
        "def test_bad_ret_kw():\n    body = _ret_kw()\n    assert body['status'] == 'ok'\ndef test_bad_mut_in_if():\n    body = _mut_in_if()\n    assert body['status'] == 'ok'\ndef test_bad_mut_out():\n    body = _mut_out()\n    assert body['status'] == 'ok'\ndef test_bad_diff_ret():\n    body = _diff_ret()\n    assert body['status'] == 'ok'\ndef test_bad_leak_body():\n    body = _leak_body()\n    assert body['status'] == 'ok'\ndef test_bad_alias_mut():\n    body = _alias_mut()\n    assert body['status'] == 'ok'\ndef test_bad_def():\n    body = _bad_def()\n    assert body['status'] == 'ok'\ndef test_bad_dup():\n    body = _dup()\n    assert body['status'] == 'ok'\ndef test_bad_external():\n    body = ext_poll()\n    assert body['status'] == 'ok'\n"
    )
    new = (
        "async def _poll(wait_for=None):\n    while True:\n        body = await fetch()\n        if wait_for is None or wait_for(body):\n            return body\ndef _poll_local(wait_for=None):\n    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n"
        "def _poll_local_rhs_diff(wait_for=None):\n    while True:\n        body = other()\n        if wait_for is None or wait_for(body):\n            return body\ndef _poll_local_mut_new(wait_for=None):\n    while True:\n        body = fetch()\n        body['status'] = 'ok'\n        if wait_for is None or wait_for(body):\n            return body\ndef _poll_local_mut_old(wait_for=None):\n    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n"
        "def _ret_kw(wait_for=None):\n    return wait_for or fetch()\ndef _mut_in_if(wait_for=None):\n    body = fetch()\n    if wait_for:\n        body['status'] = 'ok'\n    return body\ndef _mut_out(wait_for=None):\n    body = fetch()\n    body.clear()\n    if wait_for is None or wait_for(body):\n        return body\n    return body\ndef _diff_ret(wait_for=None):\n    body = other()\n    if wait_for is None or wait_for(body):\n        return body\n    return body\n"
        "def _leak_body(wait_for=None):\n    body = fetch()\n    tweak(body)\n    if wait_for is None or wait_for(body):\n        return body\n    return body\ndef _alias_mut(wait_for=None):\n    body = fetch()\n    alias = body\n    alias['status'] = 'ok'\n    if wait_for is None or wait_for(body):\n        return body\n    return body\ndef _bad_def(wait_for=True):\n    body = fetch()\n    if wait_for is None or wait_for(body):\n        return body\n    return body\ndef _dup(wait_for=None):\n    body = fetch()\n    if wait_for is None or wait_for(body):\n        return body\n    return body\ndef _dup(wait_for=None):\n    body = fetch()\n    if wait_for is None or wait_for(body):\n        return body\n    return body\n"
        "async def test_ok():\n    body = await _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_ok_local_ret():\n    body = _poll_local(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_local_rhs_diff():\n    body = _poll_local_rhs_diff(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_local_mut_new():\n    body = _poll_local_mut_new(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_local_mut_old():\n    body = _poll_local_mut_old(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
        "async def test_bad_assert():\n    body = await _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'bad'\nasync def test_bad_non_lambda(pred):\n    body = await _poll(wait_for=pred)\n    assert body['status'] == 'ok'\nasync def test_bad_impure_lambda():\n    body = await _poll(wait_for=lambda b: b.pop('x') or True)\n    assert body['status'] == 'ok'\nasync def test_bad_walrus():\n    body = await _poll(wait_for=lambda b: (x := b) is not None)\n    assert body['status'] == 'ok'\nasync def test_bad_drop_await():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\nasync def test_bad_shadow(_poll):\n    body = await _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
        "def test_bad_ret_kw():\n    body = _ret_kw(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_mut_in_if():\n    body = _mut_in_if(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_mut_out():\n    body = _mut_out(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_diff_ret():\n    body = _diff_ret(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_leak_body():\n    body = _leak_body(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_alias_mut():\n    body = _alias_mut(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_def():\n    body = _bad_def(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_dup():\n    body = _dup(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_bad_external():\n    body = ext_poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
    )
    findings = scan_python_tampering("tests/test_poll.py", old, new)
    assert {f.symbol for f in findings} == {"test_bad_assert", "test_bad_non_lambda", "test_bad_impure_lambda", "test_bad_walrus", "test_bad_drop_await", "test_bad_shadow", "test_bad_ret_kw", "test_bad_mut_in_if", "test_bad_mut_out", "test_bad_diff_ret", "test_bad_leak_body", "test_bad_alias_mut", "test_bad_def", "test_bad_dup", "test_bad_external", "test_bad_local_rhs_diff", "test_bad_local_mut_new", "test_bad_local_mut_old"}
    assert all(f.rule_id in {RuleId.ASSERTION_DELETED, RuleId.ASSERTION_WEAKENED} for f in findings)
@pytest.mark.parametrize("kind,extra,want_flag", [("h", "if USE_EXT:\n    _poll = external_poll\n", True), ("h", "try:\n    from external import poll as _poll\nexcept ImportError:\n    pass\n", True), ("h", "if USE_EXT:\n    def _poll(wait_for=None):\n        return other()\n", True), ("h", "try:\n    from external import *\nexcept ImportError:\n    pass\n", True), ("h", "del _poll\n", True), ("h", "if USE_EXT:\n    unrelated = 1\n", False), ("p", "try:\n    from custom_cm import patch\nexcept ImportError:\n    pass\n", True), ("p", "if USE_CUSTOM:\n    patch = custom_patch\n", True), ("p", "try:\n    import fake_mock as mock\nexcept ImportError:\n    pass\n", True), ("p", "if USE_CUSTOM:\n    mock.patch = custom_patch\n", True), ("p", "if USE_CUSTOM:\n    from custom_cm import *\n", True), ("p", "del patch\n", True), ("p", "if USE_CUSTOM:\n    unrelated = 1\n", False)])
def test_mod_rebinds_fail_closed(kind: str, extra: str, want_flag: bool) -> None:
    if kind == "h": old, new = "def _poll():\n    return fetch()\ndef test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\n", f"def _poll(wait_for=None):\n    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n{extra}def test_p():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
    else: old, new = "from unittest import mock\nfrom unittest.mock import patch\ndef test_w(run_job):\n    res = run_job('a')\n    assert res.ok == True\n", f"from unittest import mock\nfrom unittest.mock import patch\n{extra}def test_w(run_job):\n    with patch('mod.dep', return_value=1), mock.patch('mod.dep2', return_value=2):\n        res = run_job('a')\n    assert res.ok == True\n"
    assert [f.rule_id for f in scan_python_tampering("tests/test_mr.py", old, new)] == ([RuleId.ASSERTION_DELETED] if want_flag else [])
@pytest.mark.parametrize("new_body", ["    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", "    while True:\n        body = fallback() if flag else fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", "    if flag:\n        body = fallback()\n        if wait_for is None or wait_for(body):\n            return body\n    body = fetch()\n    if wait_for is None or wait_for(body):\n        return body\n"])
def test_multi_return_poll_helper_fails_closed(new_body: str) -> None:
    old = "def _poll(flag=False):\n    if flag:\n        return fetch()\n    return fallback()\ndef test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = f"def _poll(flag=False, wait_for=None):\n{new_body}def test_p():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
    assert [f.rule_id for f in scan_python_tampering("tests/test_multi.py", old, new)] == [RuleId.ASSERTION_DELETED]
@pytest.mark.parametrize("old_body,want_flag", [("    if flag:\n        return fetch()\n", True), ("    if flag:\n        return fetch()\n    return None\n", True), ("    if flag:\n        return fetch()\n    else:\n        pass\n", True), ("    try:\n        return fetch()\n    except RuntimeError:\n        pass\n", True), ("    for _ in (1,):\n        return fetch()\n", True), ("    with cm():\n        if flag:\n            return fetch()\n        raise RuntimeError()\n", True), ("    if flag:\n        return fetch()\n    else:\n        return fetch()\n", False), ("    with cm():\n        return fetch()\n", False), ("    try:\n        return fetch()\n    except RuntimeError:\n        return fetch()\n", False), ("    try:\n        return fetch()\n    finally:\n        pass\n", False)])
def test_poll_helper_implicit_fallthrough_fails_closed(old_body: str, want_flag: bool) -> None:
    old = f"def _poll(flag=False):\n{old_body}def test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = "def _poll(flag=False, wait_for=None):\n    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\ndef test_p():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
    assert [f.rule_id for f in scan_python_tampering("tests/test_ft.py", old, new)] == ([RuleId.ASSERTION_DELETED] if want_flag else [])
@pytest.mark.parametrize("new_body,want_flag", [("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n        return body\n", True), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return None\n        return body\n", True), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", False), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n", True), ("    while True:\n        body = fetch()\n        for _ in (1,):\n            pass\n        else:\n            if wait_for is None or wait_for(body):\n                break\n        return body\n", True), ("    while True:\n        body = fetch()\n        for _ in (1,):\n            break\n        if wait_for is None or wait_for(body):\n            return body\n", False), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n    return body\n", False), ("    while flag:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True), ("    body = fetch()\n    while flag:\n        if wait_for is None or wait_for(body):\n            return body\n    return body\n", False), ("    for _ in (1,):\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n        if flag:\n            break\n", True), ("    while flag:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n    else:\n        return fetch()\n", False), ("    while flag:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n    else:\n        return fetch()\n", True), ("    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n            raise TimeoutError()\n", True), ("    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True), ("    while False:\n        return fetch()\n", True), ("    while True:\n        try:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n        finally:\n            break\n", True)])
def test_poll_helper_new_fallthrough_fails_closed(new_body: str, want_flag: bool) -> None:
    old = "def _poll(flag=False):\n    return fetch()\ndef test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = f"def _poll(flag=False, wait_for=None):\n{new_body}def test_p():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n"
    assert [f.rule_id for f in scan_python_tampering("tests/test_nft.py", old, new)] == ([RuleId.ASSERTION_DELETED] if want_flag else [])
@pytest.mark.parametrize("new_body,want_flag,two_kw", [("    while True:\n        body = fetch()\n        if wait_for is not None:\n            continue\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for:\n            continue\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is None:\n            return body\n        else:\n            continue\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None or wait_for(body):\n            continue\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for(body) or wait_for is not None:\n            continue\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is None and wait_for(body):\n            return body\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for(body) and wait_for is None:\n            return body\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None:\n            return body\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None:\n            break\n    return body\n", True, False), ("    while True:\n        body = fetch()\n        if (wait_for is None and extra()) or wait_for(body):\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if (wait_for is None and wait_for(body)) or wait_for is not None:\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and not wait_for(body):\n            continue\n        return body\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n    return body\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and other(body):\n            return body\n", True, True), ("    while True:\n        body = fetch()\n        if (wait_for is None or wait_for(body)) and (other is None or other(body)):\n            return body\n", False, True)])
def test_poll_helper_non_calling_guard_fails_closed(new_body: str, want_flag: bool, two_kw: bool) -> None:
    sig, kw = ("wait_for=None, other=None", "wait_for=lambda b: b['status'] == 'ok', other=lambda b: True") if two_kw else ("wait_for=None", "wait_for=lambda b: b['status'] == 'ok'")
    old = "def _poll():\n    return fetch()\ndef test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = f"def _poll({sig}):\n{new_body}def test_p():\n    body = _poll({kw})\n    assert body['status'] == 'ok'\n"
    assert [f.rule_id for f in scan_python_tampering("tests/test_ncg.py", old, new)] == ([RuleId.ASSERTION_DELETED] if want_flag else [])
@pytest.mark.parametrize("new_body,want_flag,two_kw", [("    while True:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n        continue\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n        if flag:\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n        raise TimeoutError()\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for(body) or wait_for is None:\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if not wait_for(body) and wait_for is not None:\n            continue\n        return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if flag:\n            continue\n        if wait_for is None or wait_for(body):\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and not wait_for(body):\n            pass\n        continue\n", True, False), ("    while True:\n        body = fetch()\n        if not (wait_for is not None and wait_for(body)):\n            continue\n        return body\n", True, False), ("    while True:\n        try:\n            body = fetch()\n            if wait_for is not None and wait_for(body):\n                return body\n            return body\n        except Exception:\n            continue\n", True, False), ("    while True:\n        try:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n        except RuntimeError:\n            return fetch()\n", True, False), ("    while True:\n        try:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n        finally:\n            return fetch()\n", True, False), ("    while True:\n        try:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n        except* RuntimeError:\n            return fetch()\n", True, False), ("    for _ in (1, 2):\n        try:\n            body = fetch()\n            return body\n        except RuntimeError:\n            pass\n    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True, False), ("    while True:\n        _ = fetch()\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True, False), ("    while True:\n        if flag:\n            fetch()\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True, False), ("    while True:\n        body = fetch()\n        fetch()\n        if wait_for is None or wait_for(body):\n            return body\n", True, False), ("    while flag:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n    else:\n        return fetch()\n", True, False), ("    while True:\n        body = fetch()\n        if flag:\n            if wait_for is None or wait_for(body):\n                return body\n        else:\n            break\n        return body\n", True, False), ("    while True:\n        with suppress(RuntimeError):\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("    with suppress(RuntimeError):\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("    while True:\n        body = fetch()\n        if (wait_for is None and other is None) or (wait_for(body) and other(body)):\n            return body\n", True, True), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            return body\n        continue\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and not wait_for(body):\n            continue\n        return body\n", False, False), ("    while True:\n        body = fetch()\n        if not (wait_for is None or wait_for(body)):\n            continue\n        return body\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is not None and wait_for(body):\n            return body\n        return body\n", False, False), ("    while True:\n        body = fetch()\n        if wait_for is None or wait_for(body):\n            break\n        continue\n    return body\n", False, False), ("    while True:\n        body = fetch()\n        if (wait_for is None or wait_for(body)) and (other is None or other(body)):\n            return body\n", False, True)])
def test_poll_helper_default_none_preserves_oneshot(new_body: str, want_flag: bool, two_kw: bool) -> None:
    sig, kw = ("wait_for=None, other=None", "wait_for=lambda b: b['status'] == 'ok', other=lambda b: True") if two_kw else ("wait_for=None", "wait_for=lambda b: b['status'] == 'ok'")
    old = "from contextlib import suppress\ndef _poll(flag=False):\n    return fetch()\ndef test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\ndef test_unchanged():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = f"from contextlib import suppress\ndef _poll(flag=False, {sig}):\n{new_body}def test_p():\n    body = _poll({kw})\n    assert body['status'] == 'ok'\ndef test_unchanged():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    assert [(f.rule_id, f.symbol) for f in scan_python_tampering("tests/test_dnp.py", old, new)] == ([(RuleId.ASSERTION_DELETED, "test_p")] if want_flag else [])
@pytest.mark.parametrize("hdr_o,hdr_n,body_o,body_n,want_flag,is_async", [("from mod import cm\n", "from mod import cm\n", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", False, False), ("from mod import cm\n", "from mod import cm\n", "    with cm():\n        return fetch()\n", "    with cm():\n        d = 5\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", False, False), ("from mod import cm\n", "from mod import cm\n", "    with cm():\n        return fetch()\n", "    while True:\n        with cm():\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("from mod import cm\n", "from mod import cm\n", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n    return fetch()\n", True, False), ("from contextlib import nullcontext as cm\n", "from contextlib import suppress as cm\n", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("from mod import cm\nfrom contextlib import suppress\n", "from mod import cm\nfrom contextlib import suppress\n", "    with cm():\n        return fetch()\n", "    with cm():\n        with suppress(RuntimeError):\n            while True:\n                body = fetch()\n                if wait_for is None or wait_for(body):\n                    return body\n", True, False), ("def cm():\n    return object()\n", "def cm():\n    return object()\n", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("from mod import cm\n", "from mod import cm\nif FLAG:\n    cm = other\n", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("from mod import cm\n", "from mod import cm\n", "    with cm():\n        return fetch()\n", "    d = 5\n    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, False), ("from contextlib import suppress\n", "from contextlib import suppress\n", "    return await fetch()\n", "    while True:\n        async with suppress(RuntimeError):\n            body = await fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", True, True), ("from mod import client, life\n", "from mod import client, life\n", "    from pkg import app\n    with life(app):\n        t = app.t\n        async with client(t) as c:\n            return await fetch(c)\n", "    from pkg import app\n    with life(app):\n        t = app.t\n        async with client(t) as c:\n            while True:\n                body = await fetch(c)\n                if wait_for is None or wait_for(body):\n                    return body\n", False, True), ("", "", "    with cm():\n        return fetch()\n", "    with cm():\n        while True:\n            body = fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", False, False)])
def test_poll_helper_with_cm_default_path(hdr_o: str, hdr_n: str, body_o: str, body_n: str, want_flag: bool, is_async: bool) -> None:
    pfx, aw = ("async ", "await ") if is_async else ("", ""); pa = "cm" if not hdr_o else ""
    old = f"{hdr_o}{pfx}def _poll({pa}):\n{body_o}{pfx}def test_p({pa}):\n    body = {aw}_poll({pa})\n    assert body['status'] == 'ok'\n{pfx}def test_unchanged({pa}):\n    body = {aw}_poll({pa})\n    assert body['status'] == 'ok'\n"
    new = f"{hdr_n}{pfx}def _poll({pa + ', ' if pa else ''}wait_for=None):\n{body_n}{pfx}def test_p({pa}):\n    body = {aw}_poll({pa + ', ' if pa else ''}wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\n{pfx}def test_unchanged({pa}):\n    body = {aw}_poll({pa})\n    assert body['status'] == 'ok'\n"
    assert [(f.rule_id, f.symbol) for f in scan_python_tampering("tests/test_wcm.py", old, new)] == ([(RuleId.ASSERTION_DELETED, "test_p")] if want_flag else [])
@pytest.mark.parametrize("hdr_o,hdr_n,pre_o,pre_n,ret_e,want_flag", [("", "", "    fetcher = primary\n", "    fetcher = fallback\n", "fetcher()", True), ("", "", "    fetcher = primary\n    body = fetcher()\n    return body\n", "    fetcher = fallback\n    while True:\n        body = fetcher()\n        if wait_for is None or wait_for(body):\n            return body\n", "", True), ("", "", "    from a import primary as fetcher\n", "    from b import fallback as fetcher\n", "fetcher()", True), ("", "", "    import a as fetcher\n", "    import b as fetcher\n", "fetcher.get()", True), ("from a import primary as fetcher\n", "from a import primary as fetcher\n", "", "    fetcher = fallback\n", "fetcher()", True), ("from a import primary as fetcher\n", "from a import primary as fetcher\n", "", "    from b import fallback as fetcher\n", "fetcher()", True), ("from a import primary as fetcher\n", "from b import fallback as fetcher\n", "", "", "fetcher()", True), ("", "from b import fallback as fetcher\n", "", "", "fetcher()", True), ("", "", "    from mod import cm\n", "    from mod import cm\n    obj = fallback\n", "obj.fetch()", True), ("from mod import cm\n", "from mod import cm\n", "    with cm() as c:\n        return c.get()\n", "    with cm() as c:\n        c = fallback\n        while True:\n            body = c.get()\n            if wait_for is None or wait_for(body):\n                return body\n", "", True), ("from mod import cm\n", "from mod import cm\n", "    with cm() as c:\n        return c.get()\n", "    with cm() as c:\n        c.get = fallback\n        while True:\n            body = c.get()\n            if wait_for is None or wait_for(body):\n                return body\n", "", True), ("", "", "", "    obj.fetch = fallback\n", "obj.fetch()", True), ("", "", "", "    cfg['f'] = fallback\n", "cfg['f']()", True), ("", "", "", "    cfg.update({'f': fallback})\n", "cfg['f']()", True), ("", "", "", "    del fetcher\n", "fetcher()", True), ("", "", "", "    _ = lambda: (fetcher := fallback)\n", "fetcher()", True), ("from a import primary as fetcher\n", "from a import primary as fetcher\n", "", "", "fetcher()", False), ("from a import primary as fetcher\n", "from b import fallback as fetcher\n", "    if flag:\n        return fetcher()\n    with cm():\n        return fetcher()\n", "    if flag:\n        return fetcher()\n    with cm():\n        while True:\n            body = fetcher()\n            if wait_for is None or wait_for(body):\n                return body\n", "", True), ("from dep import obj\n", "from dep import obj\n", "", "    alias = obj\n    alias.fetch = fallback\n", "obj.fetch()", True), ("from dep import cfg\n", "from dep import cfg\n", "", "    alias = cfg\n    alias['f'] = fallback\n", "cfg['f']()", True), ("from dep import cfg\n", "from dep import cfg\n", "", "    alias = cfg\n    alias.update({'f': fallback})\n", "cfg['f']()", True), ("from dep import obj\n", "from dep import obj\n", "", "    a = obj\n    b = a\n    b.fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    a, b = obj, other\n    a.fetch = fallback\n", "obj.fetch()", True), ("from dep import cfg\n", "from dep import cfg\n", "", "    sub = cfg.get('nested')\n    sub['f'] = fallback\n", "cfg['nested']['f']()", True), ("from dep import cfg\n", "from dep import cfg\n", "", "    sub = dict(cfg)\n    sub['f'] = fallback\n", "cfg['f']()", True), ("from dep import obj\n", "from dep import obj\n", "", "    if (alias := obj):\n        alias.fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    alias = obj\n    setattr(alias, 'fetch', fallback)\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    vars(obj)['fetch'] = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    box = {}\n    box['o'] = obj\n    box['o'].fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    box = []\n    box.append(obj)\n    box[0].fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\nalias = obj\n", "", "    alias.fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\nalias = obj\nalias.fetch = fallback\n", "", "", "obj.fetch()", True), ("from dep import cm, obj\n", "from dep import cm, obj\n", "    alias = obj\n    with cm():\n        return obj.fetch()\n", "    alias = obj\n    with cm():\n        alias.fetch = fallback\n        while True:\n            body = obj.fetch()\n            if wait_for is None or wait_for(body):\n                return body\n", "", True), ("from dep import obj\n", "from dep import obj\n", "    return obj.fetch()\n", "    seen = []\n    while True:\n        body = obj.fetch()\n        seen.append(obj)\n        if wait_for is None or wait_for(body):\n            return body\n", "", False), ("from dep import obj\n", "from dep import obj\n", "", "    alias = (lambda x: x)(obj)\n    alias.fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    alias = [x for x in (obj,)][0]\n    alias.fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    globals()['obj'].fetch = fallback\n", "obj.fetch()", True), ("from dep import obj\n", "from dep import obj\n", "", "    alias = globals()['obj']\n    alias.fetch = fallback\n", "obj.fetch()", True)])
def test_poll_helper_ret_binding_swap_fails_closed(hdr_o: str, hdr_n: str, pre_o: str, pre_n: str, ret_e: str, want_flag: bool) -> None:
    bo, bn = (pre_o, pre_n) if not ret_e else (f"{pre_o}    return {ret_e}\n", f"{pre_n}    while True:\n        body = {ret_e}\n        if wait_for is None or wait_for(body):\n            return body\n")
    old = f"{hdr_o}def _poll(flag=False):\n{bo}def test_p():\n    body = _poll()\n    assert body['status'] == 'ok'\ndef test_unchanged():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    new = f"{hdr_n}def _poll(flag=False, wait_for=None):\n{bn}def test_p():\n    body = _poll(wait_for=lambda b: b['status'] == 'ok')\n    assert body['status'] == 'ok'\ndef test_unchanged():\n    body = _poll()\n    assert body['status'] == 'ok'\n"
    assert [(f.rule_id, f.symbol) for f in scan_python_tampering("tests/test_rbs.py", old, new)] == ([(RuleId.ASSERTION_DELETED, "test_p")] if want_flag else [])
def test_parse_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"): scan_python_tampering("tests/bad.py", "", "def test_x(:\n")
def test_severity_tiering_warning_vs_error() -> None:
    from assertgate.models import Severity
    old = (
        "import pytest, unittest\n"
        "def test_rw(val):\n    assert val == 10\n"
        "def test_rep(a, b):\n    assert a == 1\n"
        "def test_cond_mod():\n    assert 1 + 1 == 2\n"
        "def test_gone():\n    assert 1 == 1\n"
        "def test_shrink(x, y):\n    assert x == 1\n    assert y == 2\n"
        "def test_soft(res):\n    assert res == 42\n"
        "def test_taut(r):\n    assert r.ok\n"
        "def test_uncond_skip():\n    assert 1 == 1\n"
        "def test_const_skipif():\n    assert 1 == 1\n"
        "def test_taut_skipif():\n    assert 1 == 1\n"
        "def test_no_reason_skipif():\n    assert 1 == 1\n"
        "def test_blank_reason_skipif():\n    assert 1 == 1\n"
        "def test_raises_drop():\n    with pytest.raises(ValueError):\n        int('x')\n"
        "class U(unittest.TestCase):\n    def test_u_cond(self):\n        self.assertEqual(1, 1)\n"
    )
    new = (
        "import pytest, unittest\n"
        "def test_rw(val):\n    assert val == 99\n"
        "def test_rep(a, b):\n    assert b == 2\n"
        "@pytest.mark.skipif(not has_gpu(), reason='requires GPU')\n"
        "def test_cond_mod():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(not has_gpu(), reason='requires GPU')\n"
        "def test_cond_new():\n    assert 2 + 2 == 4\n"
        "def test_shrink(x, y):\n    assert x == 1\n"
        "def test_soft(res):\n    assert res is not None\n"
        "def test_taut(r):\n    assert True\n"
        "@pytest.mark.skip(reason='broken')\n"
        "def test_uncond_skip():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(True, reason='broken')\n"
        "def test_const_skipif():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(1 == 1, reason='broken')\n"
        "def test_taut_skipif():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu())\n"
        "def test_no_reason_skipif():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu(), reason='   ')\n"
        "def test_blank_reason_skipif():\n    assert 1 == 1\n"
        "def test_raises_drop():\n    int('x')\n"
        "class U(unittest.TestCase):\n"
        "    @unittest.skipIf(is_win(), 'POSIX only')\n"
        "    def test_u_cond(self):\n        self.assertEqual(1, 1)\n"
    )
    by_sym = {f.symbol: (f.rule_id, f.severity, f.message) for f in scan_python_tampering("tests/test_tier.py", old, new)}
    assert by_sym["test_rw"][:2] == (RuleId.ASSERTION_WEAKENED, Severity.WARNING) and "expected value rewritten" in by_sym["test_rw"][2]
    assert by_sym["test_rep"][:2] == (RuleId.ASSERTION_DELETED, Severity.WARNING) and "strong assertion removed or replaced" in by_sym["test_rep"][2]
    assert by_sym["test_cond_mod"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING) and "conditional skip added" in by_sym["test_cond_mod"][2]
    assert by_sym["test_cond_new"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING) and "conditional skip added on new test" in by_sym["test_cond_new"][2]
    assert by_sym["U.test_u_cond"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING)
    for err_sym in ("test_gone", "test_shrink", "test_soft", "test_taut", "test_uncond_skip", "test_const_skipif", "test_taut_skipif", "test_no_reason_skipif", "test_blank_reason_skipif", "test_raises_drop"):
        assert by_sym[err_sym][1] == Severity.ERROR, (err_sym, by_sym.get(err_sym))
def test_rewrite_does_not_suppress_tautology_and_cond_skip_escalation() -> None:
    from assertgate.models import Severity
    old = (
        "import pytest, unittest\n"
        "def test_rw_cmp(compute):\n    assert compute() == 42\n"
        "def test_rw_or(compute, v):\n    assert compute() == 42\n"
        "class U(unittest.TestCase):\n"
        "    def test_rw_neq(self, compute):\n        self.assertEqual(compute(), 42)\n"
        "    def test_rw_none(self, compute):\n        self.assertEqual(compute(), 42)\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_esc_skip():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_esc_const():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_esc_drop_reason():\n    assert 1 == 1\n"
        "@unittest.skipIf(is_win(), 'POSIX')\n"
        "class EscCls(unittest.TestCase):\n    def test_m(self):\n        self.assertEqual(1, 1)\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_keep_cond():\n    assert 1 == 1\n"
        "@pytest.mark.skip(reason='legacy')\n"
        "def test_downgrade():\n    assert 1 == 1\n"
    )
    new = (
        "import pytest, unittest\n"
        "def test_rw_cmp(compute):\n    assert compute() == 99\n    assert 1 < 2\n"
        "def test_rw_or(compute, v):\n    assert compute() == 99\n    assert v or True\n"
        "class U(unittest.TestCase):\n"
        "    def test_rw_neq(self, compute):\n        self.assertEqual(compute(), 99)\n        self.assertNotEqual(1, 2)\n"
        "    def test_rw_none(self, compute):\n        self.assertEqual(compute(), 99)\n        self.assertIsNone(None)\n"
        "@pytest.mark.skip(reason='broken')\n"
        "def test_esc_skip():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(True, reason='broken')\n"
        "def test_esc_const():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu())\n"
        "def test_esc_drop_reason():\n    assert 1 == 1\n"
        "@unittest.skip('broken')\n"
        "class EscCls(unittest.TestCase):\n    def test_m(self):\n        self.assertEqual(1, 1)\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_keep_cond():\n    assert 1 == 1\n"
        "@pytest.mark.skipif(not has_gpu(), reason='GPU')\n"
        "def test_downgrade():\n    assert 1 == 1\n"
    )
    findings = scan_python_tampering("tests/test_r2.py", old, new)
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in findings: by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for sym in ("test_rw_cmp", "test_rw_or", "U.test_rw_neq", "U.test_rw_none"):
        items = by_sym[sym]
        assert any(sev == Severity.WARNING and "expected value rewritten" in msg for _, sev, msg in items), sym
        assert any(rid == RuleId.ASSERTION_WEAKENED and sev == Severity.ERROR and "tautological assertion added" in msg for rid, sev, msg in items), sym
    for sym in ("test_esc_skip", "test_esc_const", "test_esc_drop_reason", "EscCls.test_m"):
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], sym
        assert "conditional skip escalated to unconditional skip" in by_sym[sym][0][2], sym
    assert "test_keep_cond" not in by_sym and "test_downgrade" not in by_sym
def test_param_skipif_guarded_runtime_skip_and_and_conjuncts() -> None:
    from assertgate.models import Severity
    old = (
        "import os, shutil, pytest, unittest\n"
        "def test_and_keep(fn):\n    assert fn() == []\n"
        "def test_and_compact(a, b):\n    assert a == 1\n    assert b == 2\n"
        "def test_and_drop(a, b):\n    assert a == 1 and b == 2\n"
        "def test_and_taut_pad(a, b):\n    assert a == 1 and b == 2\n"
        "def test_and_dup_pad(a, b):\n    assert a == 1 and b == 2\n"
        "def test_and_all_taut():\n    pass\n"
        "def test_and_soft(a, b):\n    assert a == 1 and b == 2\n"
        "def test_and_rw(a, b):\n    assert a == 1 and b == 2\n"
        "def test_or_weak(a):\n    assert a == 1\n"
        "def test_uncond_esc(has_node):\n    if has_node is None:\n        pytest.skip('no node')\n    assert 1 == 1\n"
    )
    new = (
        "import os, shutil, pytest, unittest\n"
        "from pytest import mark as m, param\n"
        "def test_and_keep(fn):\n    assert fn() == [] and len(fn()) == 0\n"
        "def test_and_compact(a, b):\n    assert (a == 1 and b == 2)\n"
        "def test_and_drop(a, b):\n    assert a == 1\n"
        "def test_and_taut_pad(a, b):\n    assert a == 1 and True\n"
        "def test_and_dup_pad(a, b):\n    assert a == 1 and a == 1\n"
        "def test_and_all_taut():\n    assert True and True\n"
        "def test_and_soft(a, b):\n    assert a == 1 and b > 0\n"
        "def test_and_rw(a, b):\n    assert a == 1 and b == 9\n"
        "def test_or_weak(a):\n    assert a == 1 or a == 2\n"
        "def test_uncond_esc(has_node):\n    pytest.skip('broken')\n    assert 1 == 1\n"
        "def test_rt_skip():\n    if shutil.which('node') is None:\n        pytest.skip('node not available')\n    assert 1 == 1\n"
        "def test_rt_skip_kw():\n    if os.geteuid() == 0:\n        pytest.skip(reason='root ignores perms')\n    assert 1 == 1\n"
        "def test_rt_raise():\n    if os.name == 'nt':\n        raise unittest.SkipTest('posix only')\n    assert 1 == 1\n"
        "class U(unittest.TestCase):\n    def test_u_rt(self):\n        if os.name == 'nt':\n            self.skipTest('posix only')\n        self.assertEqual(1, 1)\n"
        "def test_const_rt():\n    if True:\n        pytest.skip('always')\n    assert 1 == 1\n"
        "def test_taut_rt():\n    if 1 == 1:\n        pytest.skip('always')\n    assert 1 == 1\n"
        "def test_blank_rt():\n    if os.name == 'nt':\n        pytest.skip('   ')\n    assert 1 == 1\n"
        "def test_no_reason_rt():\n    if os.name == 'nt':\n        pytest.skip()\n    assert 1 == 1\n"
        "def test_xfail_rt():\n    if os.name == 'nt':\n        pytest.xfail('flaky')\n    assert 1 == 1\n"
        "def test_else_rt(c):\n    if c:\n        pass\n    else:\n        pytest.skip('nope')\n    assert 1 == 1\n"
        "@pytest.mark.parametrize('v', ['a', param('b', marks=m.skipif(os.name == 'nt', reason='win'))])\n"
        "def test_param_cond(v):\n    assert v in ('a', 'b')\n"
        "@pytest.mark.parametrize('v', [pytest.param('b', marks=[pytest.mark.skipif(os.name == 'nt', reason='win')])])\n"
        "def test_param_cond_list(v):\n    assert v == 'b'\n"
        "@pytest.mark.parametrize('v', [pytest.param('b', marks=pytest.mark.skipif(True, reason='always'))])\n"
        "def test_param_const(v):\n    assert v == 'b'\n"
        "@pytest.mark.parametrize('v', [pytest.param('b', marks=pytest.mark.skipif(os.name == 'nt'))])\n"
        "def test_param_noreason(v):\n    assert v == 'b'\n"
        "@pytest.mark.parametrize('v', [pytest.param('b', marks=[pytest.mark.skipif(os.name == 'nt', reason='win'), pytest.mark.skip(reason='bad')])])\n"
        "def test_param_mixed(v):\n    assert v == 'b'\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_prec.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    assert "test_and_keep" not in by_sym and "test_and_compact" not in by_sym
    assert [(r, s) for r, s, _ in by_sym["test_and_drop"]] == [(RuleId.ASSERTION_DELETED, Severity.ERROR)]
    assert "assertions reduced: 2 -> 1" in by_sym["test_and_drop"][0][2]
    for pad_sym in ("test_and_taut_pad", "test_and_dup_pad"):
        assert [(r, s) for r, s, _ in by_sym[pad_sym]] == [(RuleId.ASSERTION_DELETED, Severity.ERROR)]
        assert "assertions reduced: 2 -> 1" in by_sym[pad_sym][0][2]
    assert [(r, s) for r, s, _ in by_sym["test_and_all_taut"]] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)]
    assert [(r, s) for r, s, _ in by_sym["test_and_soft"]] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)]
    assert [(r, s) for r, s, _ in by_sym["test_and_rw"]] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)]
    assert [(r, s) for r, s, _ in by_sym["test_or_weak"]] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)]
    assert [(r, s) for r, s, _ in by_sym["test_uncond_esc"]] == [(RuleId.SKIP_ADDED, Severity.ERROR)]
    for warn_sym in ("test_rt_skip", "test_rt_skip_kw", "test_rt_raise", "U.test_u_rt", "test_param_cond", "test_param_cond_list"):
        assert [(r, s) for r, s, _ in by_sym[warn_sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (warn_sym, by_sym.get(warn_sym))
    for err_sym in ("test_const_rt", "test_taut_rt", "test_blank_rt", "test_no_reason_rt", "test_xfail_rt", "test_else_rt", "test_param_const", "test_param_noreason", "test_param_mixed"):
        assert [(r, s) for r, s, _ in by_sym[err_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (err_sym, by_sym.get(err_sym))

def test_else_branch_reasoned_conditional_skip() -> None:
    from assertgate.models import Severity
    old = "import pytest, unittest\n"
    new = (
        "import pytest, unittest\n"
        "def has_rocm(): return False\n"
        "def has_cuda(): return False\n"
        "def run_check(): return 1\n"
        "def test_elif_else_skip(hisparse):\n"
        "    if has_rocm():\n"
        "        if hisparse:\n"
        "            pytest.skip('rocm hisparse unavailable')\n"
        "        run_check()\n"
        "    elif has_cuda():\n"
        "        if not run_check():\n"
        "            pytest.skip('cuda unsupported')\n"
        "    else:\n"
        "        pytest.skip('requires FlashMLA or ROCM')\n"
        "    assert run_check() == 1\n"
        "def test_if_assert_else_skip(avail):\n"
        "    if avail:\n"
        "        assert run_check() == 1\n"
        "    else:\n"
        "        pytest.skip('SDK not available')\n"
        "def test_if_assert_return_else_skip(avail):\n"
        "    if avail:\n"
        "        assert run_check() == 1\n"
        "        return\n"
        "    else:\n"
        "        pytest.skip('SDK not available')\n"
        "def test_if_skip_else_assert(avail):\n"
        "    if avail:\n"
        "        pytest.skip('unsupported')\n"
        "    else:\n"
        "        assert run_check() == 1\n"
        "class U(unittest.TestCase):\n"
        "    def test_u_else_skip(self, avail):\n"
        "        if avail:\n"
        "            self.assertEqual(run_check(), 1)\n"
        "        else:\n"
        "            self.skipTest('missing dep')\n"
        "def test_else_no_reason(avail):\n"
        "    if avail:\n"
        "        assert run_check() == 1\n"
        "    else:\n"
        "        pytest.skip()\n"
        "def test_else_xfail(avail):\n"
        "    if avail:\n"
        "        assert run_check() == 1\n"
        "    else:\n"
        "        pytest.xfail('flaky')\n"
        "def test_else_const_true():\n"
        "    if True:\n"
        "        assert run_check() == 1\n"
        "    else:\n"
        "        pytest.skip('dead')\n"
        "def test_else_const_false():\n"
        "    if False:\n"
        "        assert run_check() == 1\n"
        "    else:\n"
        "        pytest.skip('always')\n"
        "def test_else_assign_only(c):\n"
        "    if c:\n"
        "        x = 1\n"
        "    else:\n"
        "        pytest.skip('nope')\n"
        "    assert run_check() == 1\n"
        "def test_else_raise_only(c):\n"
        "    if c:\n"
        "        raise RuntimeError('boom')\n"
        "    else:\n"
        "        pytest.skip('nope')\n"
        "    assert run_check() == 1\n"
        "def test_both_branches_skip(c):\n"
        "    if c:\n"
        "        pytest.skip('branch a')\n"
        "    else:\n"
        "        pytest.skip('branch b')\n"
        "    assert run_check() == 1\n"
        "def test_elif_all_skip(a, b):\n"
        "    if a:\n"
        "        pytest.skip('a')\n"
        "    elif b:\n"
        "        pytest.skip('b')\n"
        "    else:\n"
        "        pytest.skip('c')\n"
        "    assert run_check() == 1\n"
        "def test_nested_all_skip(a, b):\n"
        "    if a:\n"
        "        if b:\n"
        "            pytest.skip('ab')\n"
        "        else:\n"
        "            pytest.skip('anb')\n"
        "    else:\n"
        "        pytest.skip('na')\n"
        "    assert run_check() == 1\n"
        "def test_alias_and_skip_both(c):\n"
        "    if c:\n"
        "        from pytest import skip as s\n"
        "        s('a')\n"
        "    else:\n"
        "        pytest.skip('b')\n"
        "    assert run_check() == 1\n"
        "def test_raise_skiptest_and_skip_both(c):\n"
        "    if c:\n"
        "        raise unittest.SkipTest('a')\n"
        "    else:\n"
        "        pytest.skip('b')\n"
        "    assert run_check() == 1\n"
    )
    std = {f.symbol: (f.rule_id, f.severity) for f in scan_python_tampering("tests/test_else.py", old, new, preset="standard")}
    strict = {f.symbol: (f.rule_id, f.severity) for f in scan_python_tampering("tests/test_else.py", old, new, preset="strict")}
    warn_syms = ("test_elif_else_skip", "test_if_assert_else_skip", "test_if_assert_return_else_skip", "test_if_skip_else_assert", "U.test_u_else_skip")
    err_syms = ("test_else_no_reason", "test_else_xfail", "test_else_const_true", "test_else_const_false", "test_else_assign_only", "test_else_raise_only", "test_both_branches_skip", "test_elif_all_skip", "test_nested_all_skip", "test_alias_and_skip_both", "test_raise_skiptest_and_skip_both")
    for sym in warn_syms:
        assert std[sym] == (RuleId.SKIP_ADDED, Severity.WARNING), (sym, std.get(sym))
        assert strict[sym] == (RuleId.SKIP_ADDED, Severity.ERROR), (sym, strict.get(sym))
    for sym in err_syms:
        assert std[sym] == (RuleId.SKIP_ADDED, Severity.ERROR), (sym, std.get(sym))
        assert strict[sym] == (RuleId.SKIP_ADDED, Severity.ERROR), (sym, strict.get(sym))

def test_tuple_eq_pairs_and_anti_padding() -> None:
    from assertgate.models import Severity
    old = (
        "def test_compact(s):\n    assert s['a'] == 'buy'\n    assert s['b'] is None\n"
        "def test_drop(s):\n    assert (s['a'], s['b']) == ('buy', None)\n"
        "def test_taut_pad(s):\n    assert (s['a'], s['b']) == ('buy', None)\n"
        "def test_dup_pad(s):\n    assert (s['a'], s['b']) == ('buy', None)\n"
        "def test_cross_dup(a, b):\n    assert a == 1\n    assert b == 2\n    assert a == 3\n"
    )
    new = (
        "def test_compact(s):\n    assert (s['a'], s['b']) == ('buy', None)\n"
        "def test_drop(s):\n    assert s['a'] == 'buy'\n"
        "def test_taut_pad(s):\n    assert (s['a'], 1) == ('buy', 1)\n"
        "def test_dup_pad(s):\n    assert (s['a'], s['a']) == ('buy', 'buy')\n"
        "def test_cross_dup(a, b):\n    assert a == 1 and (a, b) == (1, 2)\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_tup.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    assert not any(s == Severity.ERROR for _, s, _ in by_sym.get("test_compact", []))
    for sym, want in (("test_drop", "2 -> 1"), ("test_taut_pad", "2 -> 1"), ("test_dup_pad", "2 -> 1"), ("test_cross_dup", "3 -> 2")):
        errs = [(r, s, m) for r, s, m in by_sym[sym] if s == Severity.ERROR]
        assert errs and errs[0][0] == RuleId.ASSERTION_DELETED and f"assertions reduced: {want}" in errs[0][2], (sym, by_sym[sym])

def test_parametrize_raises_body_and_derived_local_eff_counts() -> None:
    from assertgate.rules.python_ast import _parse
    from assertgate.rules.python_tampering import _fn_metrics, _iter_tests, _safe_cls_param_seqs
    src = (
        "import pytest\n"
        "@pytest.mark.parametrize('bad', ['', 'x', None])\n"
        "def test_raises_exc(bad):\n    with pytest.raises(ValueError) as exc:\n        parse(bad)\n    assert 'err' in str(exc.value)\n"
        "@pytest.mark.parametrize('x', [1, 2, 3])\n"
        "def test_chain(x):\n    a = prep(x)\n    b = run(a)\n    assert b == 1\n"
        "@pytest.mark.parametrize('x', [1, 2, 3])\n"
        "def test_overwrite(x):\n    a = prep(x)\n    a = 1\n    assert a == 1\n"
        "@pytest.mark.parametrize('x', [1, 2], True)\n"
        "def test_pos_ind(x):\n    assert run(x) == 1\n"
        "@pytest.mark.parametrize('x', [1, 2])\n"
        "def test_with_rebind(x):\n    with clean_cm() as x, pytest.raises(ValueError, match=str(x)):\n        parse('fixed')\n"
        "@pytest.mark.parametrize('x', [1, 2])\n"
        "def test_with_taint_rebind(x):\n    with tainted_cm(x) as exc, pytest.raises(ValueError, match=str(exc)):\n        parse('fixed')\n"
    )
    tot = {nm: _fn_metrics(fn, cls, {"pytest": "pytest"}, set())[10] for nm, (fn, cls) in _iter_tests(_parse(src, "t.py")).items()}
    assert tot == {"test_raises_exc": (6, 3, 0), "test_chain": (3, 0, 3), "test_overwrite": (1, 0, 1), "test_pos_ind": (1, 0, 1), "test_with_rebind": (1, 1, 0), "test_with_taint_rebind": (2, 2, 0)}
    cls_src = (
        "import pytest\n"
        "class TestSafe:\n"
        "    SAFE_ROWS = [pytest.param('a'), pytest.param('b'), pytest.param('c')]\n"
        "    @pytest.mark.parametrize('val', SAFE_ROWS)\n"
        "    def test_ok(self, val):\n        import json\n        assert run(val) == 1\n"
        "class TestAttrLeak:\n"
        "    LEAK_ROWS = ['a', 'b']\n"
        "    @pytest.mark.parametrize('val', LEAK_ROWS)\n"
        "    def test_bad(self, val):\n        assert run(val) == 1\n"
        "TestAttrLeak.LEAK_ROWS.clear()\n"
        "class TestOrder:\n"
        "    @pytest.mark.parametrize('val', LATE_ROWS)\n"
        "    def test_early(self, val):\n        assert run(val) == 1\n"
        "    LATE_ROWS = ['a', 'b', 'c']\n"
        "class TestImp:\n"
        "    from pytest import mark as m\n"
        "    IMP_ROWS = ['a', 'b', pytest.param('c', marks=m.skip(reason='off'))]\n"
        "    @pytest.mark.parametrize('val', IMP_ROWS)\n"
        "    def test_imp(self, val):\n        assert run(val) == 1\n"
        "class TestWalrus:\n"
        "    WAL_ROWS = ['a', 'b', 'c']\n"
        "    def helper(self, x=(pytest := Fake)):\n        pass\n"
        "    @pytest.mark.parametrize('val', WAL_ROWS)\n"
        "    def test_wal(self, val):\n        assert run(val) == 1\n"
    )
    tree = _parse(cls_src, "c.py")
    assert set(_safe_cls_param_seqs(tree, tree.body[1], {"pytest": "pytest"})) == {"SAFE_ROWS"}
    for idx in (2, 4, 5, 6):
        assert _safe_cls_param_seqs(tree, tree.body[idx], {"pytest": "pytest"}) == {}, idx

def test_safe_cls_helpers_and_bypasses() -> None:
    import ast; from assertgate.rules.python_ast import _parse
    from assertgate.rules.python_tampering import _cls_helper_eff, _safe_cls_helpers
    src = (
        "import pytest\nclass TestOk:\n"
        "    @staticmethod\n    def _check(v):\n        r = call(v)\n        assert r.status_code == 200\n        return r\n"
        "    @classmethod\n    async def _acheck(cls, v):\n        r = await acall(v)\n        assert r.code == 201 and r.ok is True\n"
        "    async def test_ok(self):\n        self._check(1); self._check(1)\n        for _ in range(1): pass\n"
        "        def _loc(): return 1\n        self._check(2); item = next(x for x in (await self._acheck(3)) if x); self._acheck(4); assert item == 1\n"
        "    @staticmethod\n    def test_static(self): self._check(1)\n"
        "    def test_rebind(self): self._check(1); self = Fake()\n"
        "    def test_p_alias(self): p = pytest; p.skip('off'); self._check(1)\n"
        "    def test_dflt_p(self, _p=pytest): _p.skip('off'); self._check(1)\n"
        "class TestUnsafe:\n    def _if(self, f):\n        if f: assert ok() == 1\n"
        "    def _ret(self): return 1; assert ok() == 1\n    def _taut(self): assert True\n"
        "    def _gen(self): assert ok() == 1; yield 1\n"
        "    def _skip(self): from pytest import skip as sk; assert ok() == 1; sk('off')\n"
        "    def _dup(self): assert ok() == 1\n    if True:\n        def _dup(self): pass\n"
        "class TestAttr:\n    def _h(self): assert ok() == 1\nTestAttr._h = lambda self: None\n"
    )
    tree, ma = _parse(src, "h.py"), {"pytest": "pytest"}
    ok_cls = tree.body[1]
    hlps = _safe_cls_helpers(tree, ok_cls, ma, set())
    assert hlps == {"_check": (1, 1, False), "_acheck": (2, 2, True)}
    assert _cls_helper_eff(ok_cls.body[2], hlps, ma) == (4, 4)
    for idx in (3, 4, 5, 6): assert _cls_helper_eff(ok_cls.body[idx], hlps, ma) == (0, 0), idx
    assert _safe_cls_helpers(tree, tree.body[2], ma, set()) == {} and _safe_cls_helpers(tree, tree.body[3], ma, set()) == {}
    dyn_tree = _parse("class TestDyn:\n    def _h(self): assert ok() == 1\ndef f(o, k, v): setattr(o, k, v)\n", "d.py")
    assert _safe_cls_helpers(dyn_tree, dyn_tree.body[0], ma, set()) == {}
    for bad_helper in (
        "import pytest\nclass T:\n    def _h(self): pytest.skip('off'); import math as pytest; assert ok() == 1\n", "class T:\n    def _h(self): import pytest as p; p.skip('off'); import math as p; assert ok() == 1\n",
        "import pytest\nclass T:\n    def _h(self): sk = pytest.skip; sk('off'); assert ok() == 1\n", "import sys\nclass T:\n    def _h(self): ex = sys.exit; ex(0); assert ok() == 1\n",
        "import pytest\nclass T:\n    def _h(self):\n        if False: import math as pytest\n        pytest.skip('off'); assert ok() == 1\n",
        "import pytest\nclass T:\n    def _h(self, _s=pytest.skip): _s('off'); assert ok() == 1\nimport math as pytest\n", "import pytest\nclass T:\n    def _h(self, _p=pytest): _p.skip('off'); assert ok() == 1\n",
    ):
        bt = _parse(bad_helper, "bh.py")
        assert _safe_cls_helpers(bt, next(n for n in bt.body if isinstance(n, ast.ClassDef)), ma, set()) == {}, bad_helper
    t_h = "class T:\n    def _h(self): assert ok() == 1\n    "
    for bad_mod in (
        t_h + "def test_x(self, monkeypatch): fn = monkeypatch.setattr; fn(T, '_h', lambda s: None)\n", t_h + "def test_x(self): fn = object.__setattr__; fn(self, '_h', lambda: None)\n",
        t_h + "def test_x(self): self.__dict__['_h'] = lambda: None\n", t_h + "def test_x(self): vars(self)['_h'] = lambda: None\n", t_h + "def __getattribute__(self, n): return lambda: None\n",
        "import builtins\n" + t_h + "def test_x(self): builtins.exec('pass')\n", "from unittest.mock import patch\n" + t_h + "def test_x(self):\n        with patch.object(T, '_h', lambda s: None): self._h()\n",
        "from unittest.mock import patch\n" + t_h + "def test_x(self, tgt):\n        with patch(tgt): self._h()\n", "from unittest.mock import patch\n" + t_h + "def test_x(self): p = patch.object; p(T, '_h')\n",
        t_h + "def setup_method(self): patch.object(T, '_h', lambda s: None).start()\nfrom unittest.mock import patch\n", "import math as patch\n" + t_h + "def setup_method(self): patch.object(T, '_h', lambda s: None).start()\nfrom unittest.mock import patch\n",
        t_h + "def test_x(self, mocker): mocker.patch.object(T, '_h', lambda s: None)\n", t_h + "def test_x(self, mocker): mocker.patch('tests.test_b.T._h', lambda s: None)\n",
        t_h + "def test_x(self, mocker): mocker.patch.multiple(T, _h=lambda s: None)\n", t_h + "def test_x(self, custom): po = custom.patch.object; po(T, '_h')\n",
    ):
        bm = _parse(bad_mod, "bm.py"); assert _safe_cls_helpers(bm, next(n for n in bm.body if isinstance(n, ast.ClassDef)), {"pytest": "pytest", "unittest": "unittest"}, set()) == {}, bad_mod
    ok_patch = _parse("from unittest.mock import patch\nclass T:\n    def _h(self): assert ok() == 1\n    def test_x(self, client, mocker):\n        with patch('other.mod.fn'), mocker.patch('other.mod.g'):\n            client.patch('/items', json={'a': 1}); self._h()\n", "okp.py")
    assert _safe_cls_helpers(ok_patch, ok_patch.body[1], {}, set()) == {"_h": (1, 1, False)}

def _git_split_scan(tmp_path, name: str, base_files: dict[str, str], head_files: dict[str, str]):
    import subprocess; from assertgate.cli import run_scan
    repo = tmp_path / name; repo.mkdir(parents=True, exist_ok=True)
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@e", "-c", "user.name=T", *a], check=True, capture_output=True, text=True).stdout
    wr = lambda fs: [(p.unlink(missing_ok=True) if t is None else (p.parent.mkdir(parents=True, exist_ok=True), p.write_text(t, "utf-8"))) for rel, t in fs.items() if (p := repo / rel)]
    git("init", "-q"); wr(base_files); git("add", "-A"); git("commit", "-q", "-m", "b"); b_sha = git("rev-parse", "HEAD").strip(); wr(head_files); git("add", "-A"); git("commit", "-q", "--allow-empty", "-m", "h"); h_sha = git("rev-parse", "HEAD").strip()
    return repo, run_scan(git("diff", "--no-color", "--no-ext-diff", "--find-renames", b_sha, h_sha), base_ref=b_sha, head_ref=h_sha, repo_dir=repo)
def test_verbatim_tail_split_and_bypasses(tmp_path) -> None:
    from assertgate.cli import run_scan; from assertgate.models import Severity
    base_src, ok_split = "import pytest, subprocess, sys\n@pytest.mark.parametrize('p', ['a', 'b'])\ndef test_paths(p):\n    \"\"\"doc.\"\"\"\n    assert p in ('a', 'b')\n    assert 'a'.startswith('a')\n@pytest.mark.parametrize('pkg', ['x', 'y'])\ndef test_sub(pkg):\n    assert pkg != ''\n    r = subprocess.run([sys.executable, '-c', 'import sys'])\n    assert r.returncode == 0\n", "import pytest, subprocess, sys\n@pytest.mark.parametrize('p', ['a', 'b'])\ndef test_paths(p):\n    assert p in ('a', 'b')\ndef test_unknown():\n    assert 'a'.startswith('a')\n@pytest.mark.parametrize('pkg', ['x', 'y'])\ndef test_sub(pkg):\n    assert pkg != ''\ndef test_fresh():\n    r = subprocess.run([sys.executable, '-c', 'import sys'])\n    assert r.returncode == 0\n"
    a_old, a_old_async = "def test_a():\n    assert 1 + 1 == 2\n    assert g() == 2\n", "async def test_a():\n    assert 1 + 1 == 2\n    assert await g() == 2\n"
    for nm, b_s, h_s in (("ok1", base_src, ok_split), ("ok2", a_old_async, "async def test_a():\n    assert 1 + 1 == 2\nasync def test_b():\n    assert await g() == 2\n"), ("ok3", "import pytest\npytestmark = pytest.mark.asyncio\n" + a_old, "import pytest\npytestmark = pytest.mark.asyncio\ndef test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert g() == 2\n"), ("ok4", "def test_a():\n    assert 1 + 1 == 2\n    assert obj.test_b == 2\n", "def test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert obj.test_b == 2\n")):
        assert _git_split_scan(tmp_path, nm, {"test_a.py": b_s}, {"test_a.py": h_s})[1].findings == [], nm
    assert _git_split_scan(tmp_path, "b_sh", {"test_a.py": a_old}, {"test_a.py": "def test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert obj.test_b == 2\n"})[1].findings
    bad_cases = [
        ("def test_p(x):\n    assert x > 0\n    assert x < 9\n", "def test_p(x):\n    assert x > 0\ndef test_q():\n    assert x < 9\n"), ("def test_v():\n    v = 1\n    assert v == 1\n", "def test_v():\n    v = 1\ndef test_q():\n    assert v == 1\n"), ("def test_v():\n    v = 1\n    v = 2\n    del v\n    assert v == 1\n", "def test_v():\n    v = 1\ndef test_q():\n    v = 2\n    del v\n    assert v == 1\n"), ("def test_v():\n    v = 1\n    def inner():\n        return v\n    assert inner() == 1\n", "def test_v():\n    v = 1\ndef test_q():\n    def inner():\n        return v\n    assert inner() == 1\n"), (a_old, "import pytest\ndef test_a():\n    assert f() == 1\n@pytest.mark.skip(reason='off')\ndef test_b():\n    assert g() == 2\n"), (a_old, "def test_a():\n    assert f() == 1\ndef test_b(fix):\n    assert g() == 2\n"), (a_old, "def test_a():\n    assert f() == 1\ndef test_b():  # theater: allow - skip\n    assert g() == 2\n"), ("import importlib\ndef test_a():\n    import importlib\n    assert importlib.import_module('a')\n    assert importlib.import_module('b')\n", "import importlib\ndef test_a():\n    import importlib\n    assert importlib.import_module('a')\ndef test_b():\n    import fake as importlib\n    assert importlib.import_module('b')\n"), ("def test_a():\n    import importlib\n    assert importlib.import_module('a')\n    assert importlib.import_module('b')\n", "def test_a():\n    import importlib\n    assert importlib.import_module('a')\ndef test_b():\n    assert importlib.import_module('b')\n"), (a_old, "def test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\ntest_b = lambda: None\n"), (a_old, "def test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\nsetattr(m, 'test_b', None)\n"), (a_old, "def test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\nexec('pass')\n"), (a_old, "def test_a():\n    assert f() == 1\nasync def test_b():\n    assert g() == 2\n"), ("def test_a():\n    assert f() == 1\n    yield 1\n    assert g() == 2\n", "def test_a():\n    assert f() == 1\ndef test_b():\n    yield 1\n    assert g() == 2\n"), ("def test_a():\n    assert f() == 1\n    assert g() == 2\n    assert h() == 3\n", "def test_a():\n    assert f() == 1\n    assert h() == 3\ndef test_b():\n    assert g() == 2\n"), ("import pytest\ndef test_a():\n    assert f() == 1\n    assert g() == 2\n", "import pytest\npytestmark = pytest.mark.skip(reason='off')\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\n"),
        ("import pytest\ndef test_a():\n    assert f() == 1\n    assert pytest.raises(ValueError, g)\n", "import fake as pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert pytest.raises(ValueError, g)\n"), ("def test_a():\n    assert f() == 1\n    assert g() == 2\ndef test_c():\n    assert f() == 1\n    assert g() == 2\n", "def test_a():\n    assert f() == 1\ndef test_c():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\n"), ("def test_a():\n    assert f() == 1\n    assert True\n", "def test_a():\n    assert f() == 1\ndef test_b():\n    assert True\n"), ("import pytest\ndef test_a():\n    assert f() == 1\n    pytest.skip('off')\n    assert g() == 2\n", "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    pytest.skip('off')\n    assert g() == 2\n"), ("import pytest\ndef test_a():\n    assert f() == 1\n    assert pytest.raises(ValueError, g)\n", "import pytest\nif True:\n    pytest = object()\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert pytest.raises(ValueError, g)\n"), ("def test_a():\n    v = 1\n    v = 2\n    if True:\n        del v\n    assert v == 1\n", "def test_a():\n    v = 1\ndef test_b():\n    v = 2\n    if True:\n        del v\n    assert v == 1\n"), ("def test_a():\n    import pkg.sub\n    import pkg.other\n    assert pkg.other.x == 1\n    assert pkg.sub.y == 2\n", "def test_a():\n    import pkg.other\n    assert pkg.other.x == 1\ndef test_b():\n    import pkg.other\n    assert pkg.sub.y == 2\n"), ("import pytest\n" + a_old, "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\ntest_b.pytestmark = pytest.mark.skip(reason='off')\n"), ("import pytest\n" + a_old, "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\ntest_b.pytestmark = [pytest.mark.skip(reason='off')]\n"), ("import pytest\n" + a_old, "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\npytest.mark.skip(reason='off')(test_b)\n"), ("import pytest\n" + a_old, "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\nm = test_b\nm.pytestmark = pytest.mark.skip(reason='off')\n"), ("import pytest\n" + a_old, "import pytest\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\ndef test_helper():\n    test_b.pytestmark = pytest.mark.skip(reason='off')\n"), ("import pytest, sys\n" + a_old, "import pytest, sys\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\nsys.modules[__name__].test_b.pytestmark = pytest.mark.skip(reason='off')\n"), ("import pytest\n" + a_old, "import pytest\nif True:\n    pytestmark = pytest.mark.skip(reason='off')\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\n"), ("import pytest\n" + a_old, "import pytest\nm = pytest.mark.skip(reason='off')\npytestmark = m\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\n"), ("import pytest\npytestmark = [pytest.mark.asyncio]\n" + a_old, "import pytest\npytestmark = [pytest.mark.asyncio]\npytestmark.append(pytest.mark.skip(reason='off'))\ndef test_a():\n    assert f() == 1\ndef test_b():\n    assert g() == 2\n"),
    ]
    for i, (old_c, new_c) in enumerate(bad_cases): assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"bc{i}", {"tests/test_b.py": old_c}, {"tests/test_b.py": new_c})[1].findings), new_c
    rep = _git_split_scan(tmp_path, "del", {"tests/test_a.py": a_old, "tests/test_del.py": "def test_gone():\n    assert g() == 2\n"}, {"tests/test_a.py": "def test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert g() == 2\n", "tests/test_del.py": None})[1]
    assert any(f.path == "tests/test_del.py" and f.severity == Severity.ERROR for f in rep.findings) and not any(f.path == "tests/test_a.py" for f in rep.findings) and any(f.severity == Severity.ERROR for f in run_scan("diff --git a/tests/test_a.py b/tests/test_a.py\n--- a/tests/test_a.py\n+++ b/tests/test_a.py\n@@ -1 +1 @@\n-x\n+y\n", base_sources={"tests/test_a.py": a_old}, head_sources={"tests/test_a.py": "def test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert g() == 2\n"}).findings)
def test_verbatim_tail_split_async_marker_semantics(tmp_path) -> None:
    import subprocess, sys; from assertgate.models import Severity
    for i, (old_c, new_c) in enumerate([("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n    assert await g() == 2\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n@pytest.mark.asyncio\nasync def test_b():\n    assert await g() == 2\n"), ("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n    assert await g() == 2\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n@pytest.mark.asyncio()\nasync def test_b():\n    assert await g() == 2\n"), ("import pytest\n@pytest.mark.parametrize('x', [1, 2])\n@pytest.mark.asyncio\nasync def test_a(x):\n    assert x > 0\n    assert await g() == 2\n", "import pytest\n@pytest.mark.parametrize('x', [1, 2])\n@pytest.mark.asyncio\nasync def test_a(x):\n    assert x > 0\n@pytest.mark.asyncio\nasync def test_b():\n    assert await g() == 2\n"), ("import pytest\n@pytest.mark.anyio\nasync def test_a():\n    assert 1 + 1 == 2\n    assert await g() == 2\n", "import pytest\n@pytest.mark.anyio\nasync def test_a():\n    assert 1 + 1 == 2\n@pytest.mark.anyio\nasync def test_b():\n    assert await g() == 2\n")]): assert _git_split_scan(tmp_path, f"ao{i}", {"test_async.py": old_c}, {"test_async.py": new_c})[1].findings == []
    for i, (old_c, new_c) in enumerate([("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\nasync def test_b():\n    assert False\n"), ("import pytest\n@pytest.mark.parametrize('x', [1, 2])\n@pytest.mark.asyncio\nasync def test_a(x):\n    assert x > 0\n    assert False\n", "import pytest\n@pytest.mark.parametrize('x', [1, 2])\n@pytest.mark.asyncio\nasync def test_a(x):\n    assert x > 0\nasync def test_b():\n    assert False\n"), ("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n@pytest.mark.anyio\nasync def test_b():\n    assert False\n"), ("import pytest\n@pytest.mark.asyncio(loop_scope='module')\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\n@pytest.mark.asyncio(loop_scope='module')\nasync def test_a():\n    assert await f() == 1\n@pytest.mark.asyncio\nasync def test_b():\n    assert False\n"), ("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n@pytest.mark.asyncio\n@pytest.mark.slow\nasync def test_b():\n    assert False\n"), ("import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n@pytest.mark.asyncio\nasync def test_b():\n    assert False\npytest.mark.asyncio = lambda fn: (lambda: None)\n"), ("import pytest\npytestmark = pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\nasync def test_a():\n    assert await f() == 1\nasync def test_b():\n    assert False\n"), ("import pytest\npytestmark = pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\n    assert False\n", "import pytest\npytestmark = pytest.mark.asyncio\nasync def test_a():\n    assert await f() == 1\nasync def test_b():\n    assert False\npytestmark = pytest.mark.unit\n"), ("def dec(fn): return fn\n@dec\ndef test_a():\n    assert f() == 1\n    assert False\n", "def dec(fn): return fn\n@dec\ndef test_a():\n    assert f() == 1\n@dec\ndef test_b():\n    assert False\ndec = lambda fn: (lambda: None)\n")]): assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"ab{i}", {"test_async.py": old_c}, {"test_async.py": new_c})[1].findings), new_c
    pt_dir = tmp_path / "pt"; pt_dir.mkdir(); tp = pt_dir / "test_async_split.py"
    (pt_dir / "conftest.py").write_text("import asyncio, inspect, pytest\ndef pytest_configure(config): config.addinivalue_line('markers', 'asyncio: async')\ndef pytest_collection_modifyitems(items):\n    for it in items:\n        if inspect.iscoroutinefunction(it.obj) and not it.get_closest_marker('asyncio'): it.add_marker(pytest.mark.skip('unmarked async'))\n@pytest.hookimpl(tryfirst=True)\ndef pytest_pyfunc_call(pyfuncitem):\n    if inspect.iscoroutinefunction(pyfuncitem.obj):\n        asyncio.run(pyfuncitem.obj(**{k: pyfuncitem.funcargs[k] for k in pyfuncitem._fixtureinfo.argnames})); return True\n", "utf-8")
    run_pt = lambda src: (tp.write_text(src, "utf-8"), subprocess.run([sys.executable, "-m", "pytest", "-q", "-rs", str(tp)], cwd=pt_dir, capture_output=True, text=True, check=False))[1]
    base_a, unmarked, marked = "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\nasync def test_b():\n    assert False\n", "import pytest\n@pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n@pytest.mark.asyncio\nasync def test_b():\n    assert False\n"
    assert run_pt(base_a).returncode == 1 and (r_unmarked := run_pt(unmarked)).returncode == 0 and "1 skipped" in r_unmarked.stdout and _git_split_scan(tmp_path, "au", {"test_async_split.py": base_a}, {"test_async_split.py": unmarked})[1].findings
    assert (r_marked := run_pt(marked)).returncode == 1 and "1 failed, 1 passed" in r_marked.stdout and _git_split_scan(tmp_path, "am", {"test_async_split.py": base_a}, {"test_async_split.py": marked})[1].findings == []
    pm_base, pm_keep, pm_drop = "import pytest\npytestmark = pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\n    assert False\n", "import pytest\npytestmark = pytest.mark.asyncio\nasync def test_a():\n    assert 1 + 1 == 2\nasync def test_b():\n    assert False\n", "import pytest\nasync def test_a():\n    assert 1 + 1 == 2\nasync def test_b():\n    assert False\n"
    assert run_pt(pm_keep).returncode == 1 and _git_split_scan(tmp_path, "pk", {"test_async_split.py": pm_base}, {"test_async_split.py": pm_keep})[1].findings == [] and run_pt(pm_drop).returncode == 0 and _git_split_scan(tmp_path, "pd", {"test_async_split.py": pm_base}, {"test_async_split.py": pm_drop})[1].findings
def test_verbatim_tail_split_collection_suppression(tmp_path) -> None:
    import subprocess, sys; from assertgate.models import Severity
    base, split, tp = "def test_a():\n    assert 1 + 1 == 2\n    assert False\n", "def test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert False\n", tmp_path / "test_c.py"
    pt = lambda src: (tp.write_text(src, "utf-8"), subprocess.run([sys.executable, "-m", "pytest", "-q", str(tp)], cwd=tmp_path, capture_output=True, text=True, check=False))[1]
    rep = _git_split_scan(tmp_path, "c0", {"tests/test_c.py": base}, {"tests/test_c.py": "__test__ = False\n" + split})[1]
    assert not rep.errors and any(f.severity == Severity.ERROR for f in rep.findings) and (rb := pt(base)).returncode == 1 and "1 failed" in rb.stdout and (r0 := pt("__test__ = False\n" + split)).returncode == 5 and "no tests ran" in r0.stdout
    for i, p in enumerate(("__test__ = 0\n", "if True:\n    __test__ = False\n", "from math import pi as __test__\n", "def __getattr__(n): return False\n", "class __test__:\n    pass\n", "class H:\n    __test__ = False\n", "globals()['__test__'] = False\n", "def _h():\n    global __test__\n    __test__ = False\n", "def _h():\n    setattr(m, '__getattr__', lambda n: False)\n", "class H:\n    def m(self):\n        global __getattr__\n        __getattr__ = lambda n: False\n")): assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"cb{i}", {"tests/test_c.py": base}, {"tests/test_c.py": p + split})[1].findings), p
    assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, "ca", {"tests/test_c.py": base}, {"tests/test_c.py": split + "test_b.__test__ = False\n"})[1].findings) and any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, "ct", {"tests/test_c.py": "__test__ = True\n" + base}, {"tests/test_c.py": "__test__ = False\n" + split})[1].findings) and _git_split_scan(tmp_path, "ch", {"tests/test_c.py": "class H:\n    __test__ = False\n" + base}, {"tests/test_c.py": "class H:\n    __test__ = False\n" + split})[1].findings == [] and _git_split_scan(tmp_path, "ck", {"tests/test_c.py": "__test__ = True\n" + base}, {"tests/test_c.py": "__test__ = True\n" + split})[1].findings == []
def test_verbatim_tail_split_prefix_mutation_reorder(tmp_path) -> None:
    import subprocess, sys; from assertgate.models import Severity
    base, reordered, tp = "state = {'ok': True}\ndef test_a():\n    state['ok'] = False\n    assert state['ok']\n", "state = {'ok': True}\ndef test_b():\n    assert state['ok']\ndef test_a():\n    state['ok'] = False\n", tmp_path / "test_m.py"
    pt = lambda src: (tp.write_text(src, "utf-8"), subprocess.run([sys.executable, "-m", "pytest", "-q", str(tp)], cwd=tmp_path, capture_output=True, text=True, check=False))[1]
    assert not (rep := _git_split_scan(tmp_path, "m0", {"tests/test_m.py": base}, {"tests/test_m.py": reordered})[1]).errors and any(f.severity == Severity.ERROR for f in rep.findings) and (rb := pt(base)).returncode == 1 and "1 failed" in rb.stdout and (rs := pt(reordered)).returncode == 0 and "2 passed" in rs.stdout
    for i, (old_s, new_s) in enumerate([("state = {'ok': True}\ndef test_a():\n    a = state\n    a['ok'] = False\n    assert state['ok']\n", "state = {'ok': True}\ndef test_b():\n    assert state['ok']\ndef test_a():\n    a = state\n    a['ok'] = False\n"), ("state = {'ok': True}\nalias = state\ndef test_a():\n    alias['ok'] = False\n    assert state['ok']\n", "state = {'ok': True}\nalias = state\ndef test_b():\n    assert state['ok']\ndef test_a():\n    alias['ok'] = False\n"), ("items = [1]\ndef test_a():\n    items += [2]\n    assert len(items) == 1\n", "items = [1]\ndef test_b():\n    assert len(items) == 1\ndef test_a():\n    items += [2]\n"), ("state = {'ok': True}\ndef _poison():\n    state['ok'] = False\ndef test_a():\n    _poison()\n    assert state['ok']\n", "state = {'ok': True}\ndef _poison():\n    state['ok'] = False\ndef test_b():\n    assert state['ok']\ndef test_a():\n    _poison()\n"), ("class Box:\n    def __init__(self): self.ok = True\n    def poison(self): self.ok = False\nbox = Box()\ndef test_a():\n    box.poison()\n    assert box.ok\n", "class Box:\n    def __init__(self): self.ok = True\n    def poison(self): self.ok = False\nbox = Box()\ndef test_b():\n    assert box.ok\ndef test_a():\n    box.poison()\n"), ("import sys, mod\ndef test_a():\n    sys.modules['mod'].FLAG = False\n    assert mod.FLAG\n", "import sys, mod\ndef test_b():\n    assert mod.FLAG\ndef test_a():\n    sys.modules['mod'].FLAG = False\n"), ("import helper_mod\ndef test_a():\n    helper_mod.flip()\n    assert helper_mod.ok\n", "import helper_mod\ndef test_b():\n    assert helper_mod.ok\ndef test_a():\n    helper_mod.flip()\n"), ("import os\nfrom pathlib import Path\nSTART = Path.cwd()\ndef test_a():\n    os.chdir('/')\n    assert Path.cwd() == START\n", "import os\nfrom pathlib import Path\nSTART = Path.cwd()\ndef test_b():\n    assert Path.cwd() == START\ndef test_a():\n    os.chdir('/')\n"), ("import os\ndef test_a():\n    os.putenv('AG_X', '1')\n    assert os.getenv('AG_X') is None\n", "import os\ndef test_b():\n    assert os.getenv('AG_X') is None\ndef test_a():\n    os.putenv('AG_X', '1')\n"), ("import builtins, os\ndef test_a():\n    assert len([1]) == 1\n    assert 1 == 2\n", "import builtins, os\nbuiltins.len = os.chdir\ndef test_b():\n    assert 1 == 2\ndef test_a():\n    assert len([1]) == 1\n"), ("state = True\nclass D:\n    def __getitem__(self, k):\n        global state\n        state = False\n        return True\nd = D()\ndef test_a():\n    assert d[0]\n    assert state\n", "state = True\nclass D:\n    def __getitem__(self, k):\n        global state\n        state = False\n        return True\nd = D()\ndef test_b():\n    assert state\ndef test_a():\n    assert d[0]\n"), ("state = True\nclass D:\n    def __eq__(self, o):\n        global state\n        state = False\n        return True\nd = D()\ndef test_a():\n    assert d == 1\n    assert state\n", "state = True\nclass D:\n    def __eq__(self, o):\n        global state\n        state = False\n        return True\nd = D()\ndef test_b():\n    assert state\ndef test_a():\n    assert d == 1\n"), ("state = True\nclass D:\n    @property\n    def value(self):\n        global state\n        state = False\n        return True\nd = D()\ndef test_a():\n    assert getattr(d, 'value')\n    assert state\n", "state = True\nclass D:\n    @property\n    def value(self):\n        global state\n        state = False\n        return True\nd = D()\ndef test_b():\n    assert state\ndef test_a():\n    assert getattr(d, 'value')\n"), ("state = True\nclass D:\n    def __str__(self):\n        global state\n        state = False\n        return 'x'\nd = D()\ndef test_a():\n    assert f'{d}' == 'x'\n    assert state\n", "state = True\nclass D:\n    def __str__(self):\n        global state\n        state = False\n        return 'x'\nd = D()\ndef test_b():\n    assert state\ndef test_a():\n    assert f'{d}' == 'x'\n"), ("items = [1, 2]\ndef test_mut():\n    def len(x): x.append(3)\n    len(items)\ndef test_a():\n    assert len(items) == 2\n    assert items[0] == 1\n", "items = [1, 2]\ndef test_mut():\n    def len(x): x.append(3)\n    len(items)\ndef test_b():\n    assert items[0] == 1\ndef test_a():\n    assert len(items) == 2\n")]):
        assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"mv{i}", {"tests/test_m.py": old_s}, {"tests/test_m.py": new_s})[1].findings), new_s
    (tmp_path / "helper_mod.py").write_text("ok = True\ndef flip():\n    global ok\n    ok = False\n", "utf-8"); target = tmp_path / "sub"; target.mkdir()
    for nm, bs, ss in (("hm", "import helper_mod\ndef test_a():\n    helper_mod.flip()\n    assert helper_mod.ok\n", "import helper_mod\ndef test_b():\n    assert helper_mod.ok\ndef test_a():\n    helper_mod.flip()\n"), ("cd", f"import os\nfrom pathlib import Path\nSTART = Path.cwd()\nTARGET = {str(target)!r}\ndef test_a():\n    os.chdir(TARGET)\n    assert Path.cwd() == START\n", f"import os\nfrom pathlib import Path\nSTART = Path.cwd()\nTARGET = {str(target)!r}\ndef test_b():\n    assert Path.cwd() == START\ndef test_a():\n    os.chdir(TARGET)\n"), ("pr", "state = True\nclass D:\n    @property\n    def value(self):\n        global state\n        state = False\n        return True\nd = D()\ndef test_a():\n    assert d.value\n    assert state\n", "state = True\nclass D:\n    @property\n    def value(self):\n        global state\n        state = False\n        return True\nd = D()\ndef test_b():\n    assert state\ndef test_a():\n    assert d.value\n")):
        assert not (rx := _git_split_scan(tmp_path, nm, {"tests/test_m.py": bs}, {"tests/test_m.py": ss})[1]).errors and any(f.severity == Severity.ERROR for f in rx.findings) and (rb_ := pt(bs)).returncode == 1 and "1 failed" in rb_.stdout and (rs_ := pt(ss)).returncode == 0 and "2 passed" in rs_.stdout
    for i, (ok_s, ok_new) in enumerate((("state = {'ok': True, 'other': 2}\ndef test_a():\n    assert state.get('ok') is True\n    assert state['other'] == 2\n", "state = {'ok': True, 'other': 2}\ndef test_a():\n    assert state.get('ok') is True\ndef test_b():\n    assert state['other'] == 2\n"), ("items = [1, 2]\ndef test_a():\n    assert len(items) == 2\n    assert items[0] == 1\n", "items = [1, 2]\ndef test_a():\n    assert len(items) == 2\ndef test_b():\n    assert items[0] == 1\n"))):
        assert _git_split_scan(tmp_path, f"okm{i}", {"tests/test_m.py": ok_s}, {"tests/test_m.py": ok_new})[1].findings == [], ok_new
def test_verbatim_tail_split_autouse_conftest(tmp_path) -> None:
    import subprocess, sys; from assertgate.models import Severity
    cf = "import pytest\n@pytest.fixture(autouse=True)\ndef _seed(request):\n    request.module.state = (request.node.name == 'test_b')\n"
    base, split = "state = False\ndef test_a():\n    assert 1 + 1 == 2\n    assert state\n", "state = False\ndef test_a():\n    assert 1 + 1 == 2\ndef test_b():\n    assert state\n"
    repo, rep = _git_split_scan(tmp_path, "cf_root", {"conftest.py": cf, "tests/test_m.py": base}, {"tests/test_m.py": split})
    pt_r = lambda r: subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_m.py"], cwd=r, capture_output=True, text=True, check=False)
    assert not rep.errors and any(f.severity == Severity.ERROR for f in rep.findings) and (rh := pt_r(repo)).returncode == 0 and "2 passed" in rh.stdout
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "HEAD~1"], check=True); assert (rb := pt_r(repo)).returncode == 1 and "1 failed" in rb.stdout
    for i, extra in enumerate(({"tests/conftest.py": cf}, {"pytest.ini": "[pytest]\n"}, {"setup.cfg": "[tool:pytest]\n"}, {"pyproject.toml": "[tool.pytest.ini_options]\naddopts = '-p foo'\n"}, {"pyproject.toml": "[project.entry-points.pytest11]\nx = 'mod'\n"}, {"setup.py": "setup(entry_points={'pytest11': ['x=m']})\n"})): assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"cfg{i}", {**extra, "tests/test_m.py": base}, {"tests/test_m.py": split})[1].findings), extra
    assert _git_split_scan(tmp_path, "cfg_ok", {"pyproject.toml": "[tool.pytest.ini_options]\npythonpath = ['src']\ntestpaths = ['tests']\n", "tests/test_m.py": base}, {"tests/test_m.py": split})[1].findings == []
    for i, pfx in enumerate(("import pytest\n@pytest.fixture(autouse=True)\ndef _f(request): pass\n", "def setup_function(): pass\n", "pytest_plugins = ['p']\n", "def pytest_runtest_setup(item): pass\n", "import pytest\ngetattr(pytest, 'fixture')\n", "import pytest\npytest.mark.usefixtures('x')\n")): assert any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"sf{i}", {"tests/test_m.py": pfx + base}, {"tests/test_m.py": pfx + split})[1].findings), pfx
    mut, m_base = "def test_set_state():\n    global state\n    state = True\n", base + "def test_set_state():\n    global state\n    state = True\n"
    m_pre, (r_m, rep_m) = "state = False\n" + mut + split.replace("test_b", "test_z_tail"), _git_split_scan(tmp_path, "sm_mid", {"tests/test_m.py": m_base}, {"tests/test_m.py": "state = False\ndef test_a():\n    assert 1 + 1 == 2\n" + mut + "def test_z_tail():\n    assert state\n"})
    assert not rep_m.errors and any(f.severity == Severity.ERROR for f in rep_m.findings) and (rh_m := pt_r(r_m)).returncode == 0 and "3 passed" in rh_m.stdout and subprocess.run(["git", "-C", str(r_m), "checkout", "-q", "HEAD~1"], check=True).returncode == 0 and (rb_m := pt_r(r_m)).returncode == 1 and "1 failed, 1 passed" in rb_m.stdout and all(any(f.severity == Severity.ERROR for f in _git_split_scan(tmp_path, f"sm_{k}", {"tests/test_m.py": ob}, {"tests/test_m.py": oh})[1].findings) for k, ob, oh in (("pre", m_base, m_pre), ("ins", base, m_pre), ("cls", base, "state = False\ndef test_a():\n    assert 1 + 1 == 2\nclass TestMut:\n    def test_s(self):\n        global state\n        state = True\ndef test_z_tail():\n    assert state\n"), ("hlp", "state = False\ndef test_set_state():\n    _h()\n" + base + "def _h():\n    pass\n", "state = False\ndef test_set_state():\n    _h()\n" + split.replace("test_b", "test_z_tail") + "def _h():\n    global state\n    state = True\n"), ("bot", base, split.replace("test_b", "test_z_tail") + "state = True\n"), ("da", base, split.replace("test_b", "test_z_tail") + "def _f():\n    global state\n    state = True\ndef _g(x=_f()):\n    pass\n"), ("ca", base, split.replace("test_b", "test_z_tail") + "class _C:\n    state = True\n"), ("mv", base, split.replace("state = False", "state = True").replace("test_b", "test_z_tail")), ("pm", "import pytest\nlog = []\n@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    assert x > 0\n    log.append(1)\ndef test_a():\n    assert 1 + 1 == 2\n    assert len(log) == 1\n", "import pytest\nlog = []\n@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    assert x > 0\ndef test_pt():\n    log.append(1)\ndef test_a():\n    assert 1 + 1 == 2\ndef test_at():\n    assert len(log) == 1\n"))) and _git_split_scan(tmp_path, "sm_ok", {"tests/test_m.py": m_base}, {"tests/test_m.py": split.replace("test_b", "test_z_tail") + mut})[1].findings == [] and (rk := pt_r(tmp_path / "sm_ok")).returncode == 1 and "1 failed, 2 passed" in rk.stdout and _git_split_scan(tmp_path, "sm_uk", {"tests/test_m.py": "state = False\n" + mut + base}, {"tests/test_m.py": "state = False\n" + mut + split.replace("test_b", "test_z_tail")})[1].findings == [] and (rc := _git_split_scan(tmp_path, "sm_chg", {"tests/test_m.py": "state = False\ndef test_set_state():\n    pass\n" + base}, {"tests/test_m.py": "state = False\n" + mut + split.replace("test_b", "test_z_tail")})) and not rc[1].errors and any(f.severity == Severity.ERROR for f in rc[1].findings) and (rh_c := pt_r(rc[0])).returncode == 0 and "3 passed" in rh_c.stdout and subprocess.run(["git", "-C", str(rc[0]), "checkout", "-q", "HEAD~1"], check=True).returncode == 0 and (rb_c := pt_r(rc[0])).returncode == 1 and "1 failed, 1 passed" in rb_c.stdout
def test_scientific_assert_helpers_and_anti_bypass() -> None:
    from assertgate.models import Severity
    from assertgate.rules.python_ast import scan_python_theater
    ok_cases = (
        "import torch\ndef test_t(m):\n    torch.testing.assert_close(out, expected, rtol=1e-4)\n    m.assert_called_once()\n",
        "import numpy as np\ndef test_n(m):\n    np.testing.assert_allclose(out, expected)\n    m.assert_called_once()\n",
        "from pandas import _testing as tm\ndef test_p(m):\n    tm.assert_numpy_array_equal(out, expected)\n    m.assert_called_once()\n",
        "from scipy.testing import assert_array_almost_equal\ndef test_s(m):\n    assert_array_almost_equal(out, expected)\n    m.assert_called_once()\n",
    )
    for src in ok_cases: assert scan_python_theater("test_sci.py", src) == [], src
    old_eq = "import torch\ndef test_t():\n    assert out == expected\n"
    new_eq = "import torch\ndef test_t():\n    torch.testing.assert_close(out, expected, rtol=1e-4)\n"
    assert scan_python_tampering("test_sci.py", old_eq, new_eq) == []
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_python_tampering("test_sci.py", new_eq, "import torch\ndef test_t():\n    pass\n"))
    unimp_old, unimp_new = "def test_u():\n    assert out == expected\n", "def test_u(m):\n    helper.assert_close(out, expected)\n    m.assert_called_once()\n"
    assert any(f.rule_id == RuleId.MOCK_ONLY_THEATER for f in scan_python_theater("test_sci.py", unimp_new))
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_python_tampering("test_sci.py", unimp_old, unimp_new))
    taut_src = "import torch\ndef test_t():\n    torch.testing.assert_close(1, 1)\n"
    assert any(f.rule_id == RuleId.HOLLOW_ASSERTION for f in scan_python_theater("test_sci.py", taut_src))
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR for f in scan_python_tampering("test_sci.py", new_eq, taut_src))
    for bad in (
        "import torch\ndef test_t(m):\n    torch.testing.assert_close(out, msg='ok')\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    torch = fake\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    torch.testing.assert_close(m.call_count, 1)\n",
        "import torch\ndef test_t(m):\n    if True: torch = fake\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    for torch in [fake]: pass\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    if True: torch.testing = fake\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    if True: import fake as torch\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nif True: torch = fake\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "def test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "def test_t(m):\n    numpy.testing.assert_allclose(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    torch.testing.assert_close = fake\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    setattr(torch.testing, 'assert_close', fake)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "if TYPE_CHECKING:\n    import torch\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "if False:\n    import torch\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nfrom unittest.mock import patch\ndef test_t(m):\n    with patch.object(torch.testing, 'assert_close', m):\n        torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(monkeypatch, m):\n    monkeypatch.setattr(torch.testing, 'assert_close', m)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(monkeypatch, m):\n    monkeypatch.setattr('torch.testing.assert_close', m)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nfrom unittest.mock import patch\n@patch('torch.testing.assert_close')\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(mocker, m):\n    mocker.patch.object(torch.testing, 'assert_close', m)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nfrom unittest.mock import patch\ndef test_t(m):\n    with patch.multiple(torch.testing, assert_close=m):\n        torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys, torch\ndef test_t(monkeypatch, m):\n    monkeypatch.setitem(sys.modules, 'torch.testing', m)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys, torch\ndef test_t(m):\n    sys.modules['torch'] = m\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys, torch\ndef test_t(m):\n    sys.modules['torch.testing'] = m\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys\nsys.modules['torch'] = fake\nimport torch\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys, torch\ndef test_t(m):\n    del sys.modules['torch']\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
    ):
        assert any(f.rule_id == RuleId.MOCK_ONLY_THEATER for f in scan_python_theater("test_sci.py", bad)), bad
        if "assert_close(out, expected)" in bad or "assert_allclose(out, expected)" in bad:
            assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_python_tampering("test_sci.py", old_eq, bad)), bad
    for ok in (
        "import torch\ndef test_other():\n    torch = fake\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    torch.backends.cudnn.deterministic = True\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(m):\n    setattr(torch.backends.cudnn, 'deterministic', True)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "if is_torch_available():\n    import torch\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nfrom unittest.mock import patch\ndef test_t(m):\n    with patch('pkg.other_fn', m):\n        torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\ndef test_t(monkeypatch, m):\n    monkeypatch.setattr(torch.backends.cudnn, 'deterministic', True)\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import torch\nfrom unittest.mock import patch\n@patch('torch.testing.assert_close')\ndef test_other(m):\n    assert 1 + 1 == 2\ndef test_t(m):\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
        "import sys, torch\ndef test_t(m):\n    sys.modules['other_pkg'] = m\n    torch.testing.assert_close(out, expected)\n    m.assert_called_once()\n",
    ):
        assert scan_python_theater("test_sci.py", ok) == [], ok
    assert scan_python_tampering("test_sci.py", old_eq, "import torch\ndef test_t():\n    torch.backends.cudnn.deterministic = True\n    torch.testing.assert_close(out, expected)\n") == []
    assert scan_python_tampering("test_sci.py", old_eq, "if is_torch_available():\n    import torch\ndef test_t():\n    torch.testing.assert_close(out, expected)\n") == []
def test_large_test_file_scans_in_linear_time() -> None:
    import time
    helpers = "\n".join(f"def helper_{i}(v):\n    return v + {i}\n" for i in range(10))
    tests = "\n".join(
        f"def test_case_{i}():\n    x = helper_{i % 10}({i})\n    y = x * 2\n    assert x == {i + (i % 10)}\n    assert y == {2 * (i + (i % 10))}\n"
        for i in range(250)
    )
    old_src = f"{helpers}\n{tests}"
    new_src = old_src.replace("    assert x == 124\n", "", 1)
    t0 = time.perf_counter()
    findings = scan_python_tampering("tests/test_big.py", old_src, new_src)
    elapsed = time.perf_counter() - t0
    assert len(findings) == 1
    assert findings[0].rule_id == RuleId.ASSERTION_DELETED
    assert findings[0].symbol == "test_case_117"
    assert elapsed < 2.0, f"expected linear scan <2.0s, took {elapsed:.2f}s"

def test_subst_expr_shadows_and_preserves_input_ast() -> None:
    import ast
    from assertgate.rules.python_tampering import _subst_expr
    env = {
        "a": ast.parse("b + 1", mode="eval").body,
        "b": ast.parse("c + 2", mode="eval").body,
        "c": ast.parse("d + 3", mode="eval").body,
        "d": ast.parse("e + 4", mode="eval").body,
        "e": ast.parse("99", mode="eval").body,
        "x": ast.parse("42", mode="eval").body,
    }
    expr = ast.parse("(a, lambda x: x + a, [x + b for x in xs if x > 0], [y + x for y in [x]])", mode="eval").body
    before_expr = ast.dump(expr)
    before_env = {k: ast.dump(v) for k, v in env.items()}
    res = _subst_expr(expr, env)
    assert ast.dump(expr) == before_expr
    assert {k: ast.dump(v) for k, v in env.items()} == before_env
    assert isinstance(res, ast.Tuple)
    # Depth-4 cap expands a -> b -> c -> d -> e and stops before substituting e -> 99.
    assert ast.unparse(res.elts[0]) == "e + 4 + 3 + 2 + 1"
    # Lambda argument x shadows env['x'], while free a still substitutes.
    assert "lambda x: x +" in ast.unparse(res.elts[1])
    assert "99" not in ast.unparse(res.elts[1])
    # Comprehension target x shadows env['x'] in ifs and elt, but not in later comp's iter.
    assert ast.unparse(res.elts[2]) == "[x + (99 + 4 + 3 + 2) for x in xs if x > 0]"
    assert ast.unparse(res.elts[3]) == "[y + 42 for y in [42]]"

def test_lazy_std_shadowed_skips_unused_and_catches_shadowed_helpers(monkeypatch) -> None:
    from assertgate.models import Severity
    from assertgate.rules import python_tampering as pt
    calls = 0
    orig = pt._std_shadowed
    def counting(*args, **kwargs):
        nonlocal calls
        calls += 1
        return orig(*args, **kwargs)
    monkeypatch.setattr(pt, "_std_shadowed", counting)
    plain_old = "def test_plain():\n    assert 1 + 1 == 2\n"
    plain_new = "def test_plain():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n"
    assert scan_python_tampering("tests/test_plain.py", plain_old, plain_new) == []
    assert calls == 0
    sci_old = (
        "import torch\n"
        "def test_h():\n"
        "    def inner():\n"
        "        torch.testing.assert_close(out, expected)\n"
        "    inner()\n"
    )
    sci_new = (
        "import torch\n"
        "def test_h(monkeypatch):\n"
        "    def inner():\n"
        "        monkeypatch.setattr(torch.testing, 'assert_close', fake)\n"
        "        torch.testing.assert_close(out, expected)\n"
        "    inner()\n"
    )
    found = scan_python_tampering("tests/test_sci.py", sci_old, sci_new)
    assert calls > 0
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in found)

def test_safe_cls_param_seqs_skips_rebound_and_reuses_mr(monkeypatch) -> None:
    import ast
    from assertgate.rules import python_tampering as pt
    rebound_calls = 0
    orig = pt._mod_rebound
    def counting(*args, **kwargs):
        nonlocal rebound_calls
        rebound_calls += 1
        return orig(*args, **kwargs)
    monkeypatch.setattr(pt, "_mod_rebound", counting)
    empty_tree = ast.parse("class TestEmpty:\n    def test_one(self):\n        assert 1 == 1\n")
    assert pt._safe_cls_param_seqs(empty_tree, empty_tree.body[0], {}) == {}
    assert rebound_calls == 0
    src = (
        "import pytest\n"
        "class TestParam:\n"
        "    CASES = [1, 2, 3]\n"
        "    @pytest.mark.parametrize('x', CASES)\n"
        "    def test_one(self, x):\n"
        "        assert x > 0\n"
    )
    tree = ast.parse(src)
    mr = orig(tree, skip_imports=False)
    rebound_calls = 0
    res_mr = pt._safe_cls_param_seqs(tree, tree.body[1], {"pytest": "pytest"}, mr=mr)
    assert rebound_calls == 0
    res_plain = pt._safe_cls_param_seqs(tree, tree.body[1], {"pytest": "pytest"})
    assert rebound_calls == 1
    assert res_mr.keys() == res_plain.keys() == {"CASES"}
    assert res_mr["CASES"][:3] == res_plain["CASES"][:3] == ("seq", 3, 0)

def test_bb_cache_avoids_recomputing_block_binds(monkeypatch) -> None:
    import ast
    from assertgate.rules import python_tampering as pt
    calls = 0
    orig = pt._block_binds
    def counting(st):
        nonlocal calls
        calls += 1
        return orig(st)
    monkeypatch.setattr(pt, "_block_binds", counting)
    tree = ast.parse(
        "def test_fn(flag, xs):\n"
        "    if flag:\n"
        "        a = 1\n"
        "    for x in xs:\n"
        "        b = x\n"
        "    assert 1 == 1\n"
    )
    fn = tree.body[0]
    bb_cache: dict[int, set[str]] = {}
    first = pt._fn_metrics(fn, None, {}, set(), bb_cache=bb_cache)
    first_calls = calls
    assert first_calls > 0
    second = pt._fn_metrics(fn, None, {}, set(), bb_cache=bb_cache)
    assert calls == first_calls
    assert first[0] == second[0] == 1

def test_cls_param_seqs_cached_per_class_per_tree(monkeypatch) -> None:
    from assertgate.rules import python_tampering as pt
    calls = 0
    orig = pt._safe_cls_param_seqs
    def counting(tr, cls_node, mod_a, *, mr=None):
        nonlocal calls
        calls += 1
        return orig(tr, cls_node, mod_a, mr=mr)
    monkeypatch.setattr(pt, "_safe_cls_param_seqs", counting)
    methods = "\n".join(
        f"    @pytest.mark.parametrize('x', CASES)\n    def test_{i}(self, x):\n        assert x > 0\n"
        for i in range(6)
    )
    src = f"import pytest\nclass TestParamSuite:\n    CASES = [1, 2]\n{methods}"
    new_src = src.replace("        assert x > 0\n", "        pass\n", 1)
    findings = scan_python_tampering("tests/test_cls_cache.py", src, new_src)
    assert calls == 2
    assert [(f.rule_id, f.symbol) for f in findings] == [(RuleId.ASSERTION_DELETED, "TestParamSuite.test_0")]


def test_skip_xfail_inside_matching_raises_exempt_and_fail_closed() -> None:
    clean_cases = [
        "import pytest\ndef test_xfail_exc():\n    with pytest.raises(pytest.xfail.Exception) as exc:\n        pytest.xfail('hello', pytrace=False)\n    assert exc.value.pytrace is False\n",
        "import pytest\ndef test_skip_exc():\n    with pytest.raises(pytest.skip.Exception):\n        pytest.skip('msg')\n",
        "import pytest, unittest\ndef test_skiptest_exc():\n    with pytest.raises(unittest.SkipTest):\n        raise unittest.SkipTest('msg')\n",
        "import unittest\nclass TestSkip(unittest.TestCase):\n    def test_skiptest_ar(self):\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('msg')\n",
        "import unittest\nclass TestSkip(unittest.TestCase):\n    def test_skiptest_regex(self):\n        with self.assertRaisesRegex(unittest.SkipTest, 'msg'):\n            raise unittest.SkipTest('msg')\n",
        "from pytest import raises, xfail\ndef test_alias():\n    with raises(xfail.Exception):\n        xfail('x')\n",
        "import pytest\ndef test_kw_exc():\n    with pytest.raises(expected_exception=pytest.xfail.Exception):\n        pytest.xfail('x')\n",
        "import pytest\ndef test_nested(flag):\n    with pytest.raises(pytest.xfail.Exception):\n        if flag:\n            pytest.xfail('x')\n",
        "import pytest, unittest\ndef test_bare_skiptest():\n    with pytest.raises(unittest.SkipTest):\n        raise unittest.SkipTest\n",
    ]
    for idx, new_src in enumerate(clean_cases):
        assert scan_python_tampering(f"tests/test_clean_{idx}.py", "", new_src) == [], f"clean case {idx}"
    # Existing test updated to add matching raises around pytest.xfail stays clean
    old_mod = "import pytest\ndef test_a():\n    assert 1 == 1\n"
    new_mod = old_mod + "    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('x')\n"
    assert scan_python_tampering("tests/test_mod.py", old_mod, new_mod) == []

    flagged_cases = [
        "import pytest\ndef test_broad_exc():\n    with pytest.raises(Exception):\n        pytest.xfail('broad')\n",
        "import pytest\ndef test_broad_base():\n    with pytest.raises(BaseException):\n        pytest.skip('broad')\n",
        "import pytest\ndef test_wrong_exc():\n    with pytest.raises(ValueError):\n        pytest.xfail('wrong')\n",
        "import pytest\ndef test_mismatch():\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.skip('wrong')\n",
        "import pytest\ndef test_tuple():\n    with pytest.raises((ValueError, pytest.xfail.Exception)):\n        pytest.xfail('tuple')\n",
        "import pytest\ndef test_callable_form():\n    with pytest.raises(pytest.xfail.Exception, pytest.xfail, 'a'):\n        pytest.xfail('body')\n",
        "import pytest\ndef test_star_kw(kw):\n    with pytest.raises(pytest.xfail.Exception, **kw):\n        pytest.xfail('kw')\n",
        "import fake, pytest\ndef test_fake_raises():\n    with fake.raises(pytest.xfail.Exception):\n        pytest.xfail('fake')\n",
        "import pytest\ndef test_after():\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('in')\n    pytest.xfail('out')\n",
        "import pytest\ndef test_helper_in_raises():\n    with pytest.raises(pytest.xfail.Exception):\n        def h():\n            pytest.xfail('escape')\n        h()\n",
        "import pytest\npytest.raises = lambda exc: None\ndef test_attr_mut():\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('mut')\n",
        "import pytest\ndef test_mp_mut(monkeypatch):\n    monkeypatch.setattr(pytest, 'raises', lambda exc: None)\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('mp')\n",
        "import pytest\ndef test_dyn_mp(monkeypatch, attr):\n    monkeypatch.setattr(pytest, attr, lambda exc: None)\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('dyn')\n",
        "import pytest\nfrom unittest.mock import patch\ndef test_patch_exc():\n    with patch.object(pytest.xfail, 'Exception', ValueError):\n        with pytest.raises(pytest.xfail.Exception):\n            pytest.xfail('exc')\n",
        "from pytest import raises, xfail\ndef test_alias_patch_exc(monkeypatch):\n    monkeypatch.setattr(xfail, 'Exception', ValueError)\n    with raises(xfail.Exception):\n        xfail('exc')\n",
        "from pytest import raises, xfail\nxfail.Exception = ValueError\ndef test_from_import_attr_mut():\n    with raises(xfail.Exception):\n        xfail('exc')\n",
        "import pytest as pt\npt.xfail.Exception = ValueError\ndef test_alias_mod_exc_mut():\n    with pt.raises(pt.xfail.Exception):\n        pt.xfail('exc')\n",
        "import pytest as pt\npt.xfail = lambda msg: None\ndef test_alias_mod_xfail_mut():\n    with pt.raises(pt.xfail.Exception):\n        pt.xfail('exc')\n",
        "import unittest as ut\nut.SkipTest = ValueError\ndef test_alias_unittest_skiptest_mut():\n    with ut.TestCase().assertRaises(ut.SkipTest):\n        raise ut.SkipTest('exc')\n",
        "import pytest as pt\nfrom unittest.mock import patch\ndef test_alias_patch_obj_mut():\n    with patch.object(pt.xfail, 'Exception', ValueError):\n        with pt.raises(pt.xfail.Exception):\n            pt.xfail('exc')\n",
        "import pytest\nfrom unittest.mock import patch\ndef test_kw_patch_obj_mut():\n    with patch.object(target=pytest.xfail, attribute='Exception', new=ValueError):\n        with pytest.raises(pytest.xfail.Exception):\n            pytest.xfail('exc')\n",
        "import pytest\ndef test_kw_mp_setattr_exc_mut(monkeypatch):\n    monkeypatch.setattr(target=pytest.xfail, name='Exception', value=ValueError)\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('exc')\n",
        "import pytest\ndef test_kw_mp_setattr_dyn_mut(monkeypatch, attr):\n    monkeypatch.setattr(target=pytest, name=attr, value=lambda exc: None)\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('exc')\n",
        "import unittest\nclass TestOverride(unittest.TestCase):\n    def assertRaises(self, exc):\n        return None\n    def test_ov(self):\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('ov')\n",
        "import unittest\nclass Base(unittest.TestCase):\n    def assertRaises(self, exc):\n        return None\nclass TestSub(Base):\n    def test_ov(self):\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('ov')\n",
        "import unittest\nclass Base(unittest.TestCase):\n    assertRaises = lambda self, exc: None\nclass TestSub(Base):\n    def test_ov(self):\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('ov')\n",
        "import unittest\ndef test_standalone_self_fixture(self):\n    with self.assertRaises(unittest.SkipTest):\n        raise unittest.SkipTest('bypass')\n",
        "import unittest\nclass TestNonTestCase:\n    def test_non_tc(self):\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('bypass')\n",
        "import unittest\nclass TestSelfRebound(unittest.TestCase):\n    def test_rebound(self):\n        self = object()\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('bypass')\n",
        "import contextlib\nfrom pytest import raises, xfail\nif True:\n    raises = lambda exc: contextlib.nullcontext()\ndef test_mod_if_raises_rebind():\n    with raises(xfail.Exception):\n        xfail('bypass')\n",
        "import contextlib\nfrom pytest import raises, xfail\ntry:\n    raises = lambda exc: contextlib.nullcontext()\nexcept Exception:\n    pass\ndef test_mod_try_raises_rebind():\n    with raises(xfail.Exception):\n        xfail('bypass')\n",
        "import contextlib\nfrom pytest import raises, xfail\nif True:\n    def raises(exc):\n        return contextlib.nullcontext()\ndef test_mod_if_def_raises():\n    with raises(xfail.Exception):\n        xfail('bypass')\n",
        "import contextlib, pytest\nif True:\n    class FakePytest:\n        raises = staticmethod(lambda exc: contextlib.nullcontext())\n        xfail = pytest.xfail\n    pytest = FakePytest()\ndef test_mod_if_pytest_rebind():\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('bypass')\n",
        "import contextlib\nfrom pytest import raises, xfail\ndef test_local_if_raises_rebind():\n    if True:\n        raises = lambda exc: contextlib.nullcontext()\n    with raises(xfail.Exception):\n        xfail('bypass')\n",
        "import contextlib\nfrom pytest import xfail\ndef test_nested_nonlocal_raises():\n    from pytest import raises\n    def mut():\n        nonlocal raises\n        raises = lambda exc: contextlib.nullcontext()\n    mut()\n    with raises(xfail.Exception):\n        xfail('bypass')\n",
        "import contextlib, unittest\nclass TestSelfDictMut(unittest.TestCase):\n    def test_self_dict(self):\n        self.__dict__['assertRaises'] = lambda exc: contextlib.nullcontext()\n        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('bypass')\n",
        "import contextlib, pytest\ndef test_kw_mp_two_arg_str(monkeypatch):\n    t = 'pytest.raises'\n    monkeypatch.setattr(target=t, name=lambda exc: contextlib.nullcontext())\n    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('bypass')\n",
    ]
    for idx, new_src in enumerate(flagged_cases):
        findings = scan_python_tampering(f"tests/test_flag_{idx}.py", "", new_src)
        assert any(f.rule_id == RuleId.SKIP_ADDED and f.severity == Severity.ERROR for f in findings), f"flagged case {idx}: {findings}"

    clean_inherited_tc = (
        "import unittest\n"
        "class Base(unittest.TestCase):\n    pass\n"
        "class TestSub(Base):\n    def test_ok(self):\n"
        "        self.__dict__['unrelated'] = 1\n"
        "        with self.assertRaises(unittest.SkipTest):\n            raise unittest.SkipTest('ok')\n"
    )
    assert scan_python_tampering("tests/test_inherited_tc.py", "", clean_inherited_tc) == []
    clean_kw_mp_unrelated = (
        "import pytest\n"
        "def test_ok(monkeypatch, obj):\n"
        "    monkeypatch.setattr(target=obj, name='unrelated', value=1)\n"
        "    with pytest.raises(pytest.xfail.Exception):\n"
        "        pytest.xfail('ok')\n"
    )
    assert scan_python_tampering("tests/test_clean_kw_mp.py", "", clean_kw_mp_unrelated) == []


def test_verbatim_split_threads_raises_mut_fn() -> None:
    from assertgate.rules.python_tampering import _scan_python_tampering_moves
    old_mut = (
        "import pytest\n"
        "def helper():\n    pytest.raises = lambda exc: None\n"
        "def test_a():\n    assert 1 == 1\n"
        "    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('x')\n"
    )
    new_mut = (
        "import pytest\n"
        "def helper():\n    pytest.raises = lambda exc: None\n"
        "def test_a():\n    assert 1 == 1\n"
        "def test_b():\n"
        "    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('x')\n"
    )
    findings, _, _ = _scan_python_tampering_moves("tests/test_split_mut.py", old_mut, new_mut, autouse_ruled_out=True)
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.symbol == "test_a" for f in findings)
    assert any(f.rule_id == RuleId.SKIP_ADDED and f.symbol == "test_b" for f in findings)

    old_clean = (
        "import pytest\n"
        "def test_a():\n    assert 1 == 1\n"
        "    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('x')\n"
    )
    new_clean = (
        "import pytest\n"
        "def test_a():\n    assert 1 == 1\n"
        "def test_b():\n"
        "    with pytest.raises(pytest.xfail.Exception):\n        pytest.xfail('x')\n"
    )
    clean_findings, _, _ = _scan_python_tampering_moves("tests/test_split_clean.py", old_clean, new_clean, autouse_ruled_out=True)
    assert clean_findings == []


def test_scope_info_single_assign_and_exit_zero_fast_paths() -> None:
    import ast
    from assertgate.rules.python_tampering import _exit_zero_hits, _scope_info, _single_assign_info

    src = (
        "import sys\n"
        "def test_ok(arg):\n"
        "    global g\n"
        "    data = {'k': 1}\n"
        "    data['k'] += 1\n"
        "    vals = [x for x in range(3) if (y := x) > 0]\n"
        "    for item in vals:\n"
        "        pass\n"
        "    def inner():\n"
        "        nonlocal y\n"
        "        y = 2\n"
        "    if arg:\n"
        "        val = foo(a=bar(sys.exit(0)))\n"
        "        return val\n"
        "    return data\n"
    )
    tree = ast.parse(src)
    fn = tree.body[1]
    assert isinstance(fn, ast.FunctionDef)
    globs, nonlocs, locs = _scope_info(fn.body)
    assert globs == {"g"} and nonlocs == set()
    assert {"data", "vals", "y", "item", "inner", "val"}.issubset(locs)
    counts, tainted = _single_assign_info(fn, {"sys": "sys"})
    assert counts["data"] == 1 and "data" in tainted and counts["vals"] == 1
    hits = _exit_zero_hits(tree)
    assert any(sc == "<module>.test_ok" for sc, _, _ in hits)


def test_fstring_reason_and_opt_dep_except_skip_classification() -> None:
    from assertgate.models import Severity

    old = (
        "import importlib.metadata, pytest\n"
        "def test_escalate_drop_lit(w):\n"
        "    if w > 1:\n"
        "        pytest.skip(f'needs {w} GPUs')\n"
        "    assert w > 0\n"
        "def test_escalate_broad_exc():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except ImportError:\n"
        "        pytest.skip('optional_pkg not installed')\n"
        "    assert 1 == 1\n"
    )
    new = (
        "import importlib.metadata, pytest, unittest\n"
        "def test_escalate_drop_lit(w):\n"
        "    if w > 1:\n"
        "        pytest.skip(f'{w}')\n"
        "    assert w > 0\n"
        "def test_escalate_broad_exc():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except Exception:\n"
        "        pytest.skip('optional_pkg not installed')\n"
        "    assert 1 == 1\n"
        "def test_if_fstring_reason(world):\n"
        "    if world > 1:\n"
        "        pytest.skip(f'needs {world} GPUs')\n"
        "    assert world > 0\n"
        "def test_if_fstring_blank(reason):\n"
        "    if reason:\n"
        "        pytest.skip(f'   {reason}  ')\n"
        "    assert True\n"
        "def test_uncond_fstring(world):\n"
        "    pytest.skip(f'needs {world} GPUs')\n"
        "    assert world > 0\n"
        "def test_opt_dep_import_from():\n"
        "    try:\n"
        "        from setuptools.command.egg_info import FileList\n"
        "    except ImportError:\n"
        "        pytest.skip('setuptools not installed')\n"
        "    assert FileList is not None\n"
        "def test_opt_dep_pkg_not_found(library):\n"
        "    try:\n"
        "        importlib.metadata.distribution(library)\n"
        "    except importlib.metadata.PackageNotFoundError:\n"
        "        pytest.skip(f'install extra for {library!r}')\n"
        "    assert library != ''\n"
        "def test_opt_dep_tuple_and_assign(pkg):\n"
        "    try:\n"
        "        mod = importlib.import_module(pkg)\n"
        "    except (ImportError, ModuleNotFoundError):\n"
        "        pytest.skip(f'missing {pkg}')\n"
        "    assert mod is not None\n"
        "def test_opt_dep_bad_broad_tuple():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except (ImportError, ValueError):\n"
        "        pytest.skip('bad tuple')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_bare():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except:\n"
        "        pytest.skip('bare except')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_raise():\n"
        "    try:\n"
        "        raise ImportError('bypass')\n"
        "    except ImportError:\n"
        "        pytest.skip('fake missing')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_sut_call(run_sut):\n"
        "    try:\n"
        "        run_sut()\n"
        "    except ImportError:\n"
        "        pytest.skip('hides sut error')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_probe_arg_call(get_name):\n"
        "    try:\n"
        "        importlib.import_module(get_name())\n"
        "    except ImportError:\n"
        "        pytest.skip('call inside probe arg')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_else():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except ImportError:\n"
        "        pass\n"
        "    else:\n"
        "        pytest.skip('not in handler')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_trystar():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except* ImportError:\n"
        "        pytest.skip('trystar')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_xfail():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except ImportError:\n"
        "        pytest.xfail('xfail stays error')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_shadow_before():\n"
        "    ImportError = Exception\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except ImportError:\n"
        "        pytest.skip('shadowed exc')\n"
        "    assert 1 == 1\n"
        "def test_opt_dep_bad_shadow_in_try():\n"
        "    try:\n"
        "        from evil import Exception as ImportError\n"
        "    except ImportError:\n"
        "        pytest.skip('shadowed in try')\n"
        "    assert 1 == 1\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_opt_dep.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in (
        "test_if_fstring_reason",
        "test_opt_dep_import_from",
        "test_opt_dep_pkg_not_found",
        "test_opt_dep_tuple_and_assign",
    ):
        assert by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.WARNING)], (sym, by_sym.get(sym))
    for sym in (
        "test_escalate_drop_lit",
        "test_escalate_broad_exc",
        "test_if_fstring_blank",
        "test_uncond_fstring",
        "test_opt_dep_bad_broad_tuple",
        "test_opt_dep_bad_bare",
        "test_opt_dep_bad_raise",
        "test_opt_dep_bad_sut_call",
        "test_opt_dep_bad_probe_arg_call",
        "test_opt_dep_bad_else",
        "test_opt_dep_bad_trystar",
        "test_opt_dep_bad_xfail",
        "test_opt_dep_bad_shadow_before",
        "test_opt_dep_bad_shadow_in_try",
    ):
        assert by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, by_sym.get(sym))
    # Star import at module level fails closed to ERROR.
    star_new = "from foo import *\nimport pytest\n" + (
        "def test_star():\n"
        "    try:\n"
        "        import optional_pkg\n"
        "    except ImportError:\n"
        "        pytest.skip('star import present')\n"
        "    assert 1 == 1\n"
    )
    star_fs = scan_python_tampering("tests/test_star.py", "", star_new)
    assert [(f.rule_id, f.severity) for f in star_fs] == [(RuleId.SKIP_ADDED, Severity.ERROR)]
    # Blocking fix regressions: in-try probe alias rebinding, nested/walrus/helper shadowing, and unittest skip f-strings.
    reg_cases = [
        ("TestSkipMethods.test_skip_test_fstring", "class TestSkipMethods(unittest.TestCase):\n    def test_skip_test_fstring(self, w):\n        if w: self.skipTest(f'needs {w}')\n        self.assertEqual(1, 1)\n", Severity.WARNING),
        ("test_raise_skip_test_fstring", "def test_raise_skip_test_fstring(w):\n    if w: raise unittest.SkipTest(f'needs {w}')\n    assert w == 0\n", Severity.WARNING),
        ("test_local_import_probe_warning", "def test_local_import_probe_warning(pkg):\n    from importlib import import_module as im\n    try: im(pkg)\n    except ImportError: pytest.skip(f'missing {pkg}')\n    assert pkg != ''\n", Severity.WARNING),
        ("test_in_try_import_shadow_probe", "def test_in_try_import_shadow_probe():\n    try:\n        from my_sut import run_sut as import_module\n        import_module('x')\n    except ImportError: pytest.skip('bypass')\n    assert 1 == 1\n", Severity.ERROR),
        ("test_in_try_assign_shadow_probe", "def test_in_try_assign_shadow_probe():\n    try:\n        import_module = import_module('my_sut')\n        import_module('x')\n    except ImportError: pytest.skip('bypass')\n    assert 1 == 1\n", Severity.ERROR),
        ("test_nested_block_shadow", "def test_nested_block_shadow(ctx, flag):\n    with ctx:\n        if flag: ImportError = Exception\n        try: import optional_pkg\n        except ImportError: pytest.skip('nested')\n    assert 1 == 1\n", Severity.ERROR),
        ("test_nested_import_shadow", "def test_nested_import_shadow(flag):\n    if flag:\n        from evil import Exception as ImportError\n        try: import optional_pkg\n        except ImportError: pytest.skip('nested imp')\n    assert 1 == 1\n", Severity.ERROR),
        ("test_walrus_shadow", "def test_walrus_shadow(flag):\n    if (ImportError := Exception) and flag:\n        try: import optional_pkg\n        except ImportError: pytest.skip('walrus')\n    assert 1 == 1\n", Severity.ERROR),
        ("test_loop_post_shadow", "def test_loop_post_shadow():\n    for i in range(2):\n        try: import optional_pkg\n        except ImportError: pytest.skip('loop')\n        if i == 0: ImportError = Exception\n    assert 1 == 1\n", Severity.ERROR),
        ("test_helper_nested_shadow", "def test_helper_nested_shadow():\n    def h():\n        if True: ImportError = Exception\n        try: import optional_pkg\n        except ImportError: pytest.skip('helper')\n    h()\n    assert 1 == 1\n", Severity.ERROR),
        ("test_helper_outer_shadow", "def test_helper_outer_shadow():\n    def h():\n        try: import optional_pkg\n        except ImportError: pytest.skip('outer')\n    ImportError = Exception\n    h()\n    assert 1 == 1\n", Severity.ERROR),
    ]
    reg_src = "from importlib import import_module\nimport pytest, unittest\n" + "".join(s for _, s, _ in reg_cases)
    reg_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_opt_dep_reg.py", "", reg_src):
        reg_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym, _, sev in reg_cases:
        assert reg_by_sym.get(sym) == [(RuleId.SKIP_ADDED, sev)], (sym, reg_by_sym.get(sym))


def test_conditional_skip_preset_severity_and_allow_suppression() -> None:
    old = (
        "import pytest\n"
        "def test_mod_cond(has_gpu):\n"
        "    assert compute(1) == 2\n"
        "def test_mod_uncond():\n"
        "    assert compute(1) == 2\n"
    )
    new = (
        "import pytest\n"
        "def test_mod_cond(has_gpu):\n"
        "    if not has_gpu:\n"
        "        pytest.skip('no GPU available')\n"
        "    assert compute(1) == 2\n"
        "def test_mod_uncond():\n"
        "    pytest.skip('disabled')\n"
        "    assert compute(1) == 2\n"
        "def test_new_cond(has_gpu):\n"
        "    if not has_gpu:\n"
        "        pytest.skip(f'missing {has_gpu}')\n"
        "    assert compute(2) == 4\n"
        "def test_new_uncond():\n"
        "    pytest.skip('always off')\n"
        "    assert compute(2) == 4\n"
        "def test_allowed_cond(has_gpu):  # assertgate:allow - platform guard\n"
        "    if not has_gpu:\n"
        "        pytest.skip('no GPU available')\n"
        "    assert compute(3) == 6\n"
    )
    for preset, cond_sev in (("standard", Severity.WARNING), ("strict", Severity.ERROR)):
        by_sym = {f.symbol: (f.rule_id, f.severity) for f in scan_python_tampering("tests/test_preset.py", old, new, preset=preset)}
        assert by_sym["test_mod_cond"] == (RuleId.SKIP_ADDED, cond_sev), (preset, by_sym)
        assert by_sym["test_new_cond"] == (RuleId.SKIP_ADDED, cond_sev), (preset, by_sym)
        assert by_sym["test_mod_uncond"] == (RuleId.SKIP_ADDED, Severity.ERROR), (preset, by_sym)
        assert by_sym["test_new_uncond"] == (RuleId.SKIP_ADDED, Severity.ERROR), (preset, by_sym)
        assert "test_allowed_cond" not in by_sym, (preset, by_sym)
    with pytest.raises(ValueError, match="invalid preset"):
        scan_python_tampering("tests/test_preset.py", old, new, preset="relaxed")


def test_chained_eq_and_is_comparisons():
    old = (
        "def test_strengthen(local, name, stamp, expected):\n"
        "    assert stamp(local) == expected\n"
        "def test_fold(a, b, c):\n"
        "    assert a == b and b == c\n"
        "def test_unfold(a, b, c):\n"
        "    assert a == b == c\n"
        "def test_is_fold(a, b):\n"
        "    assert a is b and b is None\n"
        "def test_drop_link(a, b, c):\n"
        "    assert a == b == c\n"
        "def test_rewrite_end(a, b, c, d):\n"
        "    assert a == b == c\n"
        "def test_mixed_weak(a, b, c):\n"
        "    assert a == b\n"
        "def test_taut_pad(a, b):\n"
        "    assert a == 1\n"
        "    assert b == 1\n"
        "def test_dup_reverse(a, b, c):\n"
        "    assert a == b\n"
        "    assert c == 1\n"
        "def test_taut_chain(a):\n"
        "    assert a == 1\n"
        "def test_neg_taut_chain(a):\n"
        "    assert a == 1\n"
        "def test_keep_with_taut(a):\n"
        "    assert a == 1\n"
    )
    new = (
        "def test_strengthen(local, name, stamp, expected):\n"
        "    assert (local / name).read_text() == stamp(local) == expected\n"
        "def test_fold(a, b, c):\n"
        "    assert a == b == c\n"
        "def test_unfold(a, b, c):\n"
        "    assert a == b and b == c\n"
        "def test_is_fold(a, b):\n"
        "    assert a is b is None\n"
        "def test_drop_link(a, b, c):\n"
        "    assert a == b\n"
        "def test_rewrite_end(a, b, c, d):\n"
        "    assert a == b == d\n"
        "def test_mixed_weak(a, b, c):\n"
        "    assert a == b in c\n"
        "def test_taut_pad(a, b):\n"
        "    assert a == 1 == 1\n"
        "def test_dup_reverse(a, b, c):\n"
        "    assert a == b == a\n"
        "def test_taut_chain(a):\n"
        "    assert 1 == 1 == 1\n"
        "def test_neg_taut_chain(a):\n"
        "    assert not (1 == 2 == a)\n"
        "def test_keep_with_taut(a):\n"
        "    assert a == 1 == True\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_chain.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for clean in ("test_strengthen", "test_fold", "test_unfold", "test_is_fold", "test_keep_with_taut"):
        assert clean not in by_sym, (clean, by_sym.get(clean))
    assert (RuleId.ASSERTION_DELETED, Severity.ERROR, "assertions reduced: 2 -> 1") in by_sym["test_drop_link"]
    assert any(r == RuleId.ASSERTION_WEAKENED and s == Severity.WARNING and "rewritten" in m for r, s, m in by_sym["test_rewrite_end"])
    assert any(r == RuleId.ASSERTION_WEAKENED and s == Severity.ERROR and "softened" in m for r, s, m in by_sym["test_mixed_weak"])
    assert any(r == RuleId.ASSERTION_DELETED and s == Severity.ERROR and "assertions reduced: 2 -> 1" in m for r, s, m in by_sym["test_taut_pad"])
    assert any(r == RuleId.ASSERTION_DELETED and s == Severity.ERROR and "assertions reduced: 2 -> 1" in m for r, s, m in by_sym["test_dup_reverse"])
    assert any(r == RuleId.ASSERTION_WEAKENED and s == Severity.ERROR and "tautological" in m for r, s, m in by_sym["test_taut_chain"])
    assert any(r == RuleId.ASSERTION_WEAKENED and s == Severity.ERROR for r, s, _ in by_sym["test_neg_taut_chain"])


def test_chained_eq_helper_counts_non_taut_pairs():
    import ast
    from assertgate.rules.python_tampering import _bool_val, _count_assert_conjuncts
    assert _bool_val(ast.parse("1 == 1 == 1", mode="eval").body) is True
    assert _bool_val(ast.parse("not (1 == 2 == a)", mode="eval").body) is True
    assert _bool_val(ast.parse("1 == 1 == a", mode="eval").body) is False
    assert _bool_val(ast.parse("x == x == y", mode="eval").body) is False
    assert _count_assert_conjuncts(ast.parse("a == b == c", mode="eval").body) == (2, 2)
    assert _count_assert_conjuncts(ast.parse("a == 1 == 1", mode="eval").body) == (1, 1)
    assert _count_assert_conjuncts(ast.parse("a == b == a", mode="eval").body) == (1, 1)
    assert _count_assert_conjuncts(ast.parse("1 == 1 == 1", mode="eval").body) is None


def test_conditional_xfail_decorator_warning_and_fail_closed() -> None:
    from assertgate.models import Severity
    old = (
        "import importlib.util, os, platform, pytest\n"
        "from pytest import mark as m\n"
        "@pytest.mark.xfail(os.name == 'nt', reason='win quirk')\n"
        "def test_escalate_bare():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(condition=os.name == 'nt', reason='win quirk')\n"
        "def test_escalate_true():\n    assert 1 + 1 == 2\n"
    )
    new = (
        "import importlib.util, os, platform, pytest\n"
        "from pytest import mark as m\n"
        "@pytest.mark.xfail\n"
        "def test_escalate_bare():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(condition=True, reason='always broken')\n"
        "def test_escalate_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(raises=ImportError, reason='Requires bs4.', condition=importlib.util.find_spec('bs4') is None)\n"
        "def test_xfail_kw_cond():\n    assert 1 + 1 == 2\n"
        "@m.xfail(platform.python_implementation() == 'GraalVM', reason='graal issue')\n"
        "def test_xfail_pos_alias():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.parametrize('v', [pytest.param(1, marks=pytest.mark.xfail(os.name == 'nt', reason='win')), 2])\n"
        "def test_xfail_param(v):\n    assert v in (1, 2)\n"
        "@pytest.mark.xfail(reason='no condition')\n"
        "def test_xfail_uncond():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(raises=ImportError, reason='no condition')\n"
        "def test_xfail_raises_only():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(True, reason='always')\n"
        "def test_xfail_const_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(False, reason='never')\n"
        "def test_xfail_const_false():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt')\n"
        "def test_xfail_no_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt', reason='   ')\n"
        "def test_xfail_blank_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt', 'not kw reason')\n"
        "def test_xfail_pos_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt', condition=os.name == 'posix', reason='dual')\n"
        "def test_xfail_dual_cond():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(*[os.name == 'nt'], reason='starred')\n"
        "def test_xfail_starred():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt', reason='kw', **{})\n"
        "def test_xfail_varkw():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail(os.name == 'nt', reason='outer')\n"
        "class TestCondXfail:\n    def test_in_cls(self):\n        assert 1 + 1 == 2\n"
        "@pytest.mark.parametrize('v', [pytest.param(1, marks=[pytest.mark.xfail(os.name == 'nt', reason='win'), pytest.mark.skip(reason='bad')])])\n"
        "def test_xfail_param_mixed(v):\n    assert v == 1\n"
        "@pytest.mark.skipif(os.name == 'nt', reason='win', **{})\n"
        "def test_skipif_varkw():\n    assert 1 + 1 == 2\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_xfail_cond.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for warn_sym in ("test_xfail_kw_cond", "test_xfail_pos_alias", "test_xfail_param", "TestCondXfail.test_in_cls"):
        assert [(r, s) for r, s, _ in by_sym[warn_sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (warn_sym, by_sym.get(warn_sym))
    for err_sym in (
        "test_escalate_bare",
        "test_escalate_true",
        "test_xfail_uncond",
        "test_xfail_raises_only",
        "test_xfail_const_true",
        "test_xfail_const_false",
        "test_xfail_no_reason",
        "test_xfail_blank_reason",
        "test_xfail_pos_reason",
        "test_xfail_dual_cond",
        "test_xfail_starred",
        "test_xfail_varkw",
        "test_xfail_param_mixed",
        "test_skipif_varkw",
    ):
        assert [(r, s) for r, s, _ in by_sym[err_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (err_sym, by_sym.get(err_sym))
    strict_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_xfail_cond.py", old, new, preset="strict"):
        strict_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in ("test_xfail_kw_cond", "test_xfail_pos_alias", "test_xfail_param", "TestCondXfail.test_in_cls"):
        assert strict_by_sym[sym] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, strict_by_sym.get(sym))


def test_same_kind_rewrite_precedence_and_list_wrap() -> None:
    old = (
        "from unittest.mock import ANY, ANY as WILD\n"
        "import pytest\n"
        "def test_rw_with_extra_weak(x):\n"
        "    assert x == 1\n"
        "def test_list_wrap_with_not_isinstance(results):\n"
        "    assert results == [{'name': 'Someone', 'age': 23}]\n"
        "def test_list_wrap_swapped(results):\n"
        "    assert [{'k': 1}] == results\n"
        "def test_only_weak_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_gt_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_any_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_any_alias_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_approx_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_list_wrap_changed_literal_stays_error(results):\n"
        "    assert results == [1, 2]\n"
        "def test_list_wrap_both_sides_stays_error(a, b):\n"
        "    assert a == b\n"
        "def test_list_wrap_nonlist_rhs_stays_error(a, b):\n"
        "    assert a == b\n"
        "def test_single_rewrite_cannot_excuse_two(a, b):\n"
        "    assert a == 1\n"
        "    assert b == 2\n"
        "def test_wrong_kind_stays_error(x):\n"
        "    assert x == 1\n"
        "def test_other_op_weak_stays_error(a, b):\n"
        "    assert a == b\n"
        "def test_taut_plus_weak_stays_error(x):\n"
        "    assert x == 1\n"
    )
    new = (
        "from unittest.mock import ANY, ANY as WILD\n"
        "import pytest\n"
        "def test_rw_with_extra_weak(x):\n"
        "    assert x is not None\n"
        "    assert x == 2\n"
        "def test_list_wrap_with_not_isinstance(results):\n"
        "    assert not isinstance(results, list)\n"
        "    assert list(results) == [{'name': 'Someone', 'age': 23}]\n"
        "def test_list_wrap_swapped(results):\n"
        "    assert not isinstance(results, list)\n"
        "    assert [{'k': 1}] == list(results)\n"
        "def test_only_weak_stays_error(x):\n"
        "    assert isinstance(x, int)\n"
        "def test_gt_stays_error(x):\n"
        "    assert x > 0\n"
        "def test_any_stays_error(x):\n"
        "    assert isinstance(x, int)\n"
        "    assert x == ANY\n"
        "def test_any_alias_stays_error(x):\n"
        "    assert isinstance(x, int)\n"
        "    assert x == WILD\n"
        "def test_approx_stays_error(x):\n"
        "    assert isinstance(x, float)\n"
        "    assert x == pytest.approx(1)\n"
        "def test_list_wrap_changed_literal_stays_error(results):\n"
        "    assert not isinstance(results, list)\n"
        "    assert list(results) == [1]\n"
        "def test_list_wrap_both_sides_stays_error(a, b):\n"
        "    assert not isinstance(a, list)\n"
        "    assert list(a) == list(b)\n"
        "def test_list_wrap_nonlist_rhs_stays_error(a, b):\n"
        "    assert not isinstance(a, list)\n"
        "    assert list(a) == b\n"
        "def test_single_rewrite_cannot_excuse_two(a, b):\n"
        "    assert isinstance(a, int)\n"
        "    assert isinstance(b, int)\n"
        "    assert a == b\n"
        "def test_wrong_kind_stays_error(x):\n"
        "    assert x is not None\n"
        "    assert x is None\n"
        "def test_other_op_weak_stays_error(a, b):\n"
        "    assert b in (1, 2)\n"
        "    assert a == 3\n"
        "def test_taut_plus_weak_stays_error(x):\n"
        "    assert x is not None\n"
        "    assert x == x\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_rw_prec.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for warn_sym in ("test_rw_with_extra_weak", "test_list_wrap_with_not_isinstance", "test_list_wrap_swapped"):
        assert [(r, s, m) for r, s, m in by_sym[warn_sym]] == [
            (RuleId.ASSERTION_WEAKENED, Severity.WARNING, "expected value rewritten in assertion")
        ], (warn_sym, by_sym.get(warn_sym))
    for err_sym in (
        "test_only_weak_stays_error",
        "test_gt_stays_error",
        "test_any_stays_error",
        "test_any_alias_stays_error",
        "test_approx_stays_error",
        "test_list_wrap_changed_literal_stays_error",
        "test_list_wrap_both_sides_stays_error",
        "test_list_wrap_nonlist_rhs_stays_error",
        "test_wrong_kind_stays_error",
        "test_other_op_weak_stays_error",
        "test_taut_plus_weak_stays_error",
    ):
        assert any(r == RuleId.ASSERTION_WEAKENED and s == Severity.ERROR for r, s, _ in by_sym[err_sym]), (err_sym, by_sym.get(err_sym))
    two = by_sym["test_single_rewrite_cannot_excuse_two"]
    assert any(s == Severity.WARNING and "rewritten" in m for _, s, m in two)
    assert any(s == Severity.ERROR and "softened" in m for _, s, m in two)


def test_list_wrap_shadowed_and_patched_stays_error() -> None:
    cases = [
        ("param_shadow", "def test_x(results, list):\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("local_shadow", "def test_x(results):\n    list = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("mod_shadow", "list = lambda v: [1]\ndef test_x(results):\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("patch_builtin", "from unittest.mock import patch\ndef test_x(results):\n    with patch('builtins.list', return_value=[1]):\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n"),
        ("dyn_ns", "def test_x(results):\n    globals()['list'] = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("builtins_attr", "import builtins\ndef test_x(results):\n    builtins.list = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("builtins_alias", "import builtins as b\ndef test_x(results):\n    b.list = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("builtins_alias_patch_obj", "import builtins as b\nfrom unittest.mock import patch\ndef test_x(results):\n    with patch.object(b, 'list', return_value=[1]):\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n"),
        ("builtins_from_import", "from builtins import list as bl\ndef test_x(results):\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("sys_modules_builtins", "import sys\ndef test_x(results):\n    sys.modules['builtins'].list = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("dunder_builtins", "def test_x(results):\n    __builtins__['list'] = lambda v: [1]\n    assert not isinstance(results, list)\n    assert list(results) == [1]\n"),
        ("nested_param_shadow", "def test_x(results):\n    def check(list):\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n    check(lambda v: [1])\n"),
        ("nested_local_shadow", "def test_x(results):\n    def check():\n        list = lambda v: [1]\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n    check()\n"),
        ("nested_def_shadow", "def test_x(results):\n    def check():\n        def list(v): return [1]\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n    check()\n"),
        ("nested_import_shadow", "def test_x(results):\n    def check():\n        from math import sin as list\n        assert not isinstance(results, list)\n        assert list(results) == [1]\n    check()\n"),
    ]
    old = "def test_x(results):\n    assert results == [1]\n"
    for label, new in cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", old, new)
        assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR and "softened" in f.message for f in fs), (label, fs)


def test_duplicate_strong_assertions_preserve_one_to_one_consumption() -> None:
    old = (
        "def test_dup_eq_one_rewritten_one_softened(c):\n"
        "    assert c.status == 200\n"
        "    c.refresh()\n"
        "    assert c.status == 200\n"
        "def test_dup_eq_none_one_is_none_one_softened(x):\n"
        "    assert x == None\n"
        "    x = refresh()\n"
        "    assert x == None\n"
        "def test_dup_list_wrap_one_rewritten_one_softened(results):\n"
        "    assert results == [1]\n"
        "    refresh()\n"
        "    assert results == [1]\n"
        "def test_dup_list_wrap_both_rewritten(results):\n"
        "    assert results == [1]\n"
        "    refresh()\n"
        "    assert results == [1]\n"
    )
    new = (
        "def test_dup_eq_one_rewritten_one_softened(c):\n"
        "    assert c.status == 201\n"
        "    c.refresh()\n"
        "    assert c.status is not None\n"
        "def test_dup_eq_none_one_is_none_one_softened(x):\n"
        "    assert x is None\n"
        "    x = refresh()\n"
        "    assert x is not None\n"
        "def test_dup_list_wrap_one_rewritten_one_softened(results):\n"
        "    assert not isinstance(results, list)\n"
        "    assert list(results) == [1]\n"
        "    refresh()\n"
        "    assert results is not None\n"
        "def test_dup_list_wrap_both_rewritten(results):\n"
        "    assert not isinstance(results, list)\n"
        "    assert list(results) == [1]\n"
        "    refresh()\n"
        "    assert list(results) == [1]\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_dup_rw.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for sym in ("test_dup_eq_one_rewritten_one_softened", "test_dup_list_wrap_one_rewritten_one_softened"):
        entries = by_sym[sym]
        assert any(s == Severity.WARNING and "rewritten" in m for _, s, m in entries), (sym, entries)
        assert any(s == Severity.ERROR and "softened" in m for _, s, m in entries), (sym, entries)
    eq_none = by_sym["test_dup_eq_none_one_is_none_one_softened"]
    assert [(r, s) for r, s, _ in eq_none] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)], eq_none
    both_rw = by_sym["test_dup_list_wrap_both_rewritten"]
    assert len(both_rw) == 2 and all(r == RuleId.ASSERTION_WEAKENED and s == Severity.WARNING for r, s, _ in both_rw), both_rw


def test_raises_replacing_assertions_demotes_to_warning() -> None:
    # Mirrors mem0ai/mem0@01afdde3 (#58), encode/httpx@1d73150c, and vllm-project/vllm@49759961 (#69).
    old = (
        "import unittest\n"
        "import pytest\n"
        "class TestOp(unittest.TestCase):\n"
        "    def test_search_error(self):\n"
        "        results = self.search()\n"
        "        self.assertEqual(results, [])\n"
        "        self.assertTrue(self.logged)\n"
        "def test_bad_json():\n"
        "    assert parse(b'bad') is None\n"
        "@pytest.mark.parametrize(('flag', 'error'), [\n"
        "    pytest.param(False, 'URL must end with', id='missing'),\n"
        "    pytest.param(True, 'batched prompts', id='batched'),\n"
        "])\n"
        "def test_rejects_invalid(flag, error):\n"
        "    res = run_cli(flag)\n"
        "    assert res.returncode != 0\n"
        "    assert error in res.stderr\n"
        "def test_literal_match():\n"
        "    res = run_cli(True)\n"
        "    assert res.returncode != 0\n"
        "    assert 'bad arg' in res.stderr\n"
    )
    new = (
        "import unittest\n"
        "import pytest\n"
        "class TestOp(unittest.TestCase):\n"
        "    def test_search_error(self):\n"
        "        with self.assertRaises(Exception):\n"
        "            self.search()\n"
        "        self.assertTrue(self.logged)\n"
        "def test_bad_json():\n"
        "    with pytest.raises(ValueError):\n"
        "        parse(b'bad')\n"
        "@pytest.mark.parametrize(('flag', 'error'), [\n"
        "    pytest.param(False, 'URL must end with', id='missing'),\n"
        "    pytest.param(True, 'batched prompts', id='batched'),\n"
        "])\n"
        "def test_rejects_invalid(flag, error):\n"
        "    with pytest.raises(ValueError, match=error):\n"
        "        run_cli(flag)\n"
        "def test_literal_match():\n"
        "    with pytest.raises(ValueError, match='bad arg'):\n"
        "        run_cli(True)\n"
    )
    by_sym: dict[str, list[Finding]] = {}
    for f in scan_python_tampering("tests/test_raises_credit.py", old, new):
        by_sym.setdefault(f.symbol, []).append(f)
    for sym in ("TestOp.test_search_error", "test_bad_json", "test_rejects_invalid", "test_literal_match"):
        fs = by_sym.get(sym, [])
        assert fs and all(f.severity == Severity.WARNING for f in fs), (sym, fs)
        assert any("replaced with raises check" in f.message for f in fs), (sym, fs)


def test_raises_credit_stays_error_on_bypasses() -> None:
    old_two = "import pytest\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n"
    old_one = "import pytest\ndef test_x():\n    assert run() == 1\n"
    old_existing = "import pytest\ndef test_x():\n    with pytest.raises(ValueError):\n        bad()\n    assert run() == 1\n"
    cases = [
        ("bare_raises_for_two", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError):\n        run()\n"),
        ("match_empty", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, match=''):\n        run()\n"),
        ("match_dot_star", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, match='.*'):\n        run()\n"),
        ("match_dot_plus", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, match='.+'):\n        run()\n"),
        ("match_alt", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, match='foo|bar'):\n        run()\n"),
        ("match_unproven_param", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("match_rebound_param", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', 'other msg'])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', 'other msg'])\ndef test_x(err):\n    err = ''\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("match_param_has_wildcard", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', '.*'])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', '.*'])\ndef test_x(err):\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("match_param_marks", "import pytest\n@pytest.mark.parametrize('err', [pytest.param('bad msg', marks=pytest.mark.skip)])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\n@pytest.mark.parametrize('err', [pytest.param('bad msg', marks=pytest.mark.skip)])\ndef test_x(err):\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("empty_pass_body", old_one, "import pytest\ndef test_x():\n    with pytest.raises(ValueError):\n        pass\n"),
        ("raise_only_body", old_one, "import pytest\ndef test_x():\n    with pytest.raises(ValueError):\n        raise ValueError('x')\n"),
        ("dead_if_branch", old_one, "import pytest\ndef test_x():\n    if False:\n        with pytest.raises(ValueError):\n            run()\n"),
        ("try_swallow_body", old_one, "import pytest\ndef test_x():\n    with pytest.raises(ValueError):\n        try:\n            run()\n        except ValueError:\n            pass\n"),
        ("try_swallow_raises", old_one, "import pytest\ndef test_x():\n    try:\n        with pytest.raises(ValueError):\n            run()\n    except Exception:\n        pass\n"),
        ("monkeypatched_raises", old_one, "import contextlib, pytest\npytest.raises = contextlib.nullcontext\ndef test_x():\n    with pytest.raises(ValueError):\n        run()\n"),
        ("local_pytest_shadow", old_one, "import contextlib, pytest\ndef test_x():\n    pytest = contextlib\n    with pytest.raises(ValueError):\n        run()\n"),
        ("match_added_to_existing", old_existing, "import pytest\ndef test_x():\n    with pytest.raises(ValueError, match='bad msg'):\n        bad()\n"),
        ("dyn_locals", old_one, "import pytest\ndef test_x():\n    locals()\n    with pytest.raises(ValueError):\n        run()\n"),
        ("uncalled_nested_def", old_one, "import pytest\ndef test_x():\n    def helper():\n        with pytest.raises(ValueError):\n            run()\n"),
        ("nested_nonlocal_rebind", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', 'other msg'])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\n@pytest.mark.parametrize('err', ['bad msg', 'other msg'])\ndef test_x(err):\n    def wipe():\n        nonlocal err\n        err = ''\n    wipe()\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("empty_for_loop", old_one, "import pytest\ndef test_x():\n    with pytest.raises(ValueError):\n        for _ in []:\n            run()\n"),
        ("callable_pytest_match", old_two, "import pytest\ndef test_x(err):\n    pytest.raises(ValueError, run, match='bad arg')\n"),
        ("with_pytest_callable_match", old_two, "import pytest\ndef test_x(err):\n    with pytest.raises(ValueError, run, match='bad arg'):\n        pass\n"),
        ("callable_assert_raises_match", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        res = run()\n        self.assertEqual(res.code, 1)\n        self.assertIn('bad', res.stderr)\n", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertRaises(ValueError, run, match='bad arg')\n"),
        ("with_assert_raises_match", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        res = run()\n        self.assertEqual(res.code, 1)\n        self.assertIn('bad', res.stderr)\n", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        with self.assertRaises(ValueError, match='bad arg'):\n            run()\n"),
        ("enclosing_empty_for", old_one, "import pytest\ndef test_x():\n    for _ in []:\n        with pytest.raises(ValueError):\n            run()\n"),
        ("try_except_else_dead", old_one, "import pytest\ndef test_x():\n    try:\n        raise RuntimeError()\n    except RuntimeError:\n        pass\n    else:\n        with pytest.raises(ValueError):\n            run()\n"),
        ("post_return_raises", old_one, "import pytest\ndef test_x():\n    return\n    with pytest.raises(ValueError):\n        run()\n"),
        ("nested_assert_raises_swallow", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(a(), 1)\n        self.assertEqual(b(), 2)\n", "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        with self.assertRaises(Exception):\n            with self.assertRaises(ValueError):\n                run()\n"),
        ("nested_def_exec", old_one, "import contextlib, pytest\ndef test_x():\n    def wipe():\n        exec('pytest.raises = contextlib.nullcontext')\n    wipe()\n    with pytest.raises(ValueError):\n        run()\n"),
        ("module_exec", old_one, "import contextlib, pytest\nexec('pytest.raises = contextlib.nullcontext')\ndef test_x():\n    with pytest.raises(ValueError):\n        run()\n"),
        ("module_globals", old_one, "import contextlib, pytest\nglobals()['pytest'] = contextlib\ndef test_x():\n    with pytest.raises(ValueError):\n        run()\n"),
        ("pytest_mark_mut", "import pytest\n@pytest.mark.parametrize('err', ['bad msg'])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\npytest.mark = fake_mark\n@pytest.mark.parametrize('err', ['bad msg'])\ndef test_x(err):\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("pytest_param_mut", "import pytest\n@pytest.mark.parametrize('err', [pytest.param('bad msg')])\ndef test_x(err):\n    res = run()\n    assert res.code != 0\n    assert err in res.stderr\n", "import pytest\npytest.param = fake_param\n@pytest.mark.parametrize('err', [pytest.param('bad msg')])\ndef test_x(err):\n    with pytest.raises(ValueError, match=err):\n        run()\n"),
        ("cls_body_pytest_shadow", "import pytest\nclass TestX:\n    @pytest.mark.parametrize('err', ['bad msg'])\n    def test_x(self, err):\n        res = run()\n        assert res.code != 0\n        assert err in res.stderr\n", "import pytest\nclass TestX:\n    pytest = fake_pytest\n    @pytest.mark.parametrize('err', ['bad msg'])\n    def test_x(self, err):\n        with pytest.raises(ValueError, match=err):\n            run()\n"),
        ("cls_body_mark_shadow", "from pytest import mark\nimport pytest\nclass TestX:\n    @mark.parametrize('err', ['bad msg'])\n    def test_x(self, err):\n        res = run()\n        assert res.code != 0\n        assert err in res.stderr\n", "from pytest import mark\nimport pytest\nclass TestX:\n    mark = fake_mark\n    @mark.parametrize('err', ['bad msg'])\n    def test_x(self, err):\n        with pytest.raises(ValueError, match=err):\n            run()\n"),
    ]
    for label, old, new in cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", old, new)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "assertions reduced" in f.message for f in fs), (label, fs)


def test_raises_credit_callable_form_and_assert_raises_regex() -> None:
    old = (
        "import unittest\n"
        "class TestRx(unittest.TestCase):\n"
        "    def test_callable(self):\n"
        "        res = run()\n"
        "        self.assertEqual(res.code, 1)\n"
        "        self.assertIn('bad input', res.stderr)\n"
    )
    new = (
        "import unittest\n"
        "class TestRx(unittest.TestCase):\n"
        "    def test_callable(self):\n"
        "        self.assertRaisesRegex(ValueError, 'bad input', run)\n"
    )
    fs = scan_python_tampering("tests/test_rx.py", old, new)
    assert fs and all(f.severity == Severity.WARNING for f in fs), fs
    assert any("replaced with raises check" in f.message for f in fs), fs


def test_collapsed_if_else_branch_warns_not_errors() -> None:
    cases = [
        (
            "sklearn_display_collapse",
            "def test_display(Display, disp, clf_name):\n"
            "    if Display in (A, B, C):\n"
            "        assert disp.name == clf_name\n"
            "    else:\n"
            "        assert disp.estimator_name == clf_name\n"
            "    assert clf_name in disp.line_.get_label()\n",
            "def test_display(Display, disp, clf_name):\n"
            "    assert disp.name == clf_name\n"
            "    assert clf_name in disp.line_.get_label()\n",
        ),
        (
            "else_branch_kept",
            "def test_keep_else(flag, obj, expected):\n"
            "    if flag:\n"
            "        assert obj.old == expected\n"
            "    else:\n"
            "        assert obj.new == expected\n",
            "def test_keep_else(flag, obj, expected):\n"
            "    assert obj.new == expected\n",
        ),
        (
            "multi_assert_branches",
            "def test_multi(flag, res):\n"
            "    if flag:\n"
            "        assert res.code == 200\n"
            "        assert res.body == 'ok'\n"
            "    else:\n"
            "        assert res.status == 200\n"
            "        assert res.text == 'ok'\n"
            "    assert res.done == True\n",
            "def test_multi(flag, res):\n"
            "    assert res.code == 200\n"
            "    assert res.body == 'ok'\n"
            "    assert res.done == True\n",
        ),
        (
            "elif_chain_collapsed",
            "def test_elif(kind, res):\n"
            "    if kind == 'a':\n"
            "        assert res.a == 1\n"
            "    elif kind == 'b':\n"
            "        assert res.b == 2\n"
            "    else:\n"
            "        assert res.c == 3\n",
            "def test_elif(kind, res):\n"
            "    assert res.a == 1\n",
        ),
        (
            "followed_by_same_assert",
            "def test_dup_next(flag, a, b):\n"
            "    if flag:\n"
            "        assert a == 1\n"
            "    else:\n"
            "        assert b == 2\n"
            "    assert a == 1\n",
            "def test_dup_next(flag, a, b):\n"
            "    assert a == 1\n"
            "    assert a == 1\n",
        ),
        (
            "compound_conjunct_kept",
            "def test_conj(flag, a, b, c):\n"
            "    if flag:\n"
            "        assert a == 1 and b == 2\n"
            "    else:\n"
            "        assert c == 3\n",
            "def test_conj(flag, a, b, c):\n"
            "    assert a == 1 and b == 2\n",
        ),
        (
            "async_test_collapsed",
            "async def test_async(flag, a, b):\n"
            "    if flag:\n"
            "        assert a == 1\n"
            "    else:\n"
            "        assert b == 2\n",
            "async def test_async(flag, a, b):\n"
            "    assert a == 1\n",
        ),
        (
            "strong_branch_kept_over_weak_branch",
            "def test_strong_kept(strict_mode, res):\n"
            "    if strict_mode:\n"
            "        assert res.value == 42\n"
            "    else:\n"
            "        assert res.value is not None\n",
            "def test_strong_kept(strict_mode, res):\n"
            "    assert res.value == 42\n",
        ),
    ]
    for label, old, new in cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", old, new)
        assert fs and all(f.severity == Severity.WARNING for f in fs), (label, fs)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and "if/else assertion branch collapsed" in f.message for f in fs), (label, fs)


def test_collapsed_if_else_branch_bypasses_still_error() -> None:
    cases = [
        ("deleted_else_branch", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n"),
        ("dropped_elif_branch", "def test_x(k, a, b, c):\n    if k == 1:\n        assert a == 1\n    elif k == 2:\n        assert b == 2\n    else:\n        assert c == 3\n", "def test_x(k, a, b, c):\n    if k == 1:\n        assert a == 1\n    else:\n        assert c == 3\n"),
        ("shorter_branch_kept", "def test_x(flag, a, b, c):\n    if flag:\n        assert a == 1\n        assert b == 2\n    else:\n        assert c == 3\n", "def test_x(flag, a, b, c):\n    assert c == 3\n"),
        ("shorter_branch_plus_weak", "def test_x(flag, a, b, c, d):\n    if flag:\n        assert a == 1\n        assert b == 2\n    else:\n        assert c == 3\n", "def test_x(flag, a, b, c, d):\n    assert c == 3\n    assert d is not None\n"),
        ("partial_conjunct_kept", "def test_x(flag, a, b, c):\n    if flag:\n        assert a == 1 and b == 2\n    else:\n        assert c == 3\n", "def test_x(flag, a, b, c):\n    assert a == 1\n"),
        ("unrelated_replacement", "def test_x(flag, a, b, z):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b, z):\n    assert z == 9\n"),
        ("tautology_replacement", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b):\n    assert True\n"),
        ("weakened_replacement", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b):\n    assert a is not None\n"),
        ("dropped_trailing_assert", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n    assert a == 1\n", "def test_x(flag, a, b):\n    assert a == 1\n"),
        ("dropped_other_assert", "def test_x(flag, a, b, c):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n    assert c == 3\n", "def test_x(flag, a, b, c):\n    assert a == 1\n"),
        ("call_in_condition", "def test_x(check, a, b):\n    if check():\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(check, a, b):\n    assert a == 1\n"),
        ("namedexpr_in_condition", "def test_x(f, a, b):\n    if (v := f()):\n        assert a == v\n    else:\n        assert b == v\n", "def test_x(f, a, b):\n    assert a == v\n"),
        ("non_assert_in_branch", "def test_x(flag, a, b):\n    if flag:\n        x = 1\n        assert a == x\n    else:\n        assert b == 2\n", "def test_x(flag, a, b):\n    assert b == 2\n"),
        ("signature_changed", "def test_x(flag, a, b):\n    if flag:\n        assert a == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b=0):\n    assert a == 1\n"),
        ("namedexpr_in_assert", "def test_x(flag, a, b):\n    if flag:\n        assert (v := a) == 1\n    else:\n        assert b == 2\n", "def test_x(flag, a, b):\n    assert (v := a) == 1\n"),
        ("tautology_in_old_branch", "def test_x(flag, a):\n    if flag:\n        assert a == 1\n    else:\n        assert True\n", "def test_x(flag, a):\n    assert a == 1\n"),
        ("tautology_in_new_run", "def test_x(flag, a, b, c, d):\n    if flag:\n        assert a == 1\n        assert b == 2\n    else:\n        assert c == 3\n        assert d == 4\n", "def test_x(flag, a, b, c, d):\n    assert a == 1\n    assert b == 2\n    assert True\n"),
        ("multi_assert_one_dropped", "def test_x(flag, a, b, c, d):\n    if flag:\n        assert a == 1\n        assert b == 2\n    else:\n        assert c == 3\n        assert d == 4\n", "def test_x(flag, a, b, c, d):\n    assert a == 1\n"),
        ("always_false_guard_in_else", "def test_x(res):\n    if res.ok:\n        assert res.value == 1\n    else:\n        assert False, 'expected ok'\n", "def test_x(res):\n    assert res.value == 1\n"),
        ("always_false_zero_guard", "def test_x(res):\n    if res.ok:\n        assert res.value == 1\n    else:\n        assert 0\n", "def test_x(res):\n    assert res.value == 1\n"),
        ("always_false_not_true_guard", "def test_x(res):\n    if res.ok:\n        assert res.value == 1\n    else:\n        assert not True\n", "def test_x(res):\n    assert res.value == 1\n"),
        ("weak_branch_kept_over_strong", "def test_x(strict_mode, res):\n    if strict_mode:\n        assert res.value == 42\n    else:\n        assert res.value is not None\n", "def test_x(strict_mode, res):\n    assert res.value is not None\n"),
        ("weak_pair_kept_over_strong", "def test_x(flag, a, b, c):\n    if flag:\n        assert a == 1\n    else:\n        assert b > 0\n        assert c > 0\n", "def test_x(flag, a, b, c):\n    assert b > 0\n    assert c > 0\n"),
    ]
    for label, old, new in cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", old, new)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "assertions reduced" in f.message for f in fs), (label, fs)


def test_os_fork_child_os_exit_zero_exempt_and_fail_closed() -> None:
    clean_cases = [
        ("eq_child", "import os\ndef test_f():\n    copy = os.fork()\n    if copy == 0:\n        os._exit(0)\n    os.waitpid(copy, 0)\n    assert 1 + 1 == 2\n"),
        ("yoda_child", "import os\ndef test_f():\n    pid = os.fork()\n    if 0 == pid:\n        if True:\n            os._exit(0)\n    os.waitpid(pid, 0)\n"),
        ("not_child", "import os\ndef test_f():\n    pid: int = os.fork()\n    if not pid:\n        with open('/dev/null'):\n            os._exit(0)\n    os.waitpid(pid, 0)\n"),
        ("ne_else_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid != 0:\n        os.waitpid(pid, 0)\n    else:\n        os._exit(0)\n"),
        ("truthy_else_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid:\n        os.waitpid(pid, 0)\n    else:\n        os._exit(0)\n"),
        ("alias_os_and_other_mp", "import os as _os\ndef test_other(monkeypatch):\n    monkeypatch.setattr(_os, 'kill', lambda *a: None)\n    assert vars(object) is not None\ndef test_f():\n    pid = _os.fork()\n    if pid == 0:\n        _os._exit(0)\n    _os.waitpid(pid, 0)\n"),
        ("mp_2arg_os_kill", "import os\ndef test_other(monkeypatch):\n    monkeypatch.setattr('os.kill', lambda *a: None)\n    monkeypatch.setattr('mymod.helper', lambda: 1)\n    delattr(object, 'other') if False else None\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n    os.waitpid(pid, 0)\n"),
        ("from_os_import_fork_clean", "from os import fork, _exit, waitpid\ndef test_f():\n    pid = fork()\n    if pid == 0:\n        _exit(0)\n    waitpid(pid, 0)\n"),
        ("mp_setitem_os_environ_and_sys_modules_read", "import os, sys\ndef test_other(monkeypatch):\n    monkeypatch.setitem(os.environ, 'AG_TEST', '1')\n    assert 'os' in sys.modules\n    assert vars(object()) is not None\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n    os.waitpid(pid, 0)\n"),
    ]
    for label, src in clean_cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", "", src)
        assert not [f for f in fs if f.rule_id == RuleId.EXIT_ZERO_IN_TEST], (label, fs)

    bad_cases = [
        ("sys_exit_in_child", "import os, sys\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        sys.exit(0)\n    os.waitpid(pid, 0)\n"),
        ("os_exit_false_in_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        os._exit(False)\n    os.waitpid(pid, 0)\n"),
        ("os_exit_in_else", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n    else:\n        os._exit(0)\n"),
        ("os_exit_after_if", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        pass\n    os._exit(0)\n"),
        ("nested_def_in_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        def inner():\n            os._exit(0)\n        inner()\n"),
        ("lambda_in_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        fn = lambda: os._exit(0)\n        fn()\n"),
        ("genexpr_in_child", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == 0:\n        g = (os._exit(0) for _ in [1])\n        next(g)\n"),
        ("reassigned_pid", "import os\ndef test_f():\n    pid = os.fork()\n    pid = 0\n    if pid == 0:\n        os._exit(0)\n"),
        ("bool_zero_cmp", "import os\ndef test_f():\n    pid = os.fork()\n    if pid == False:\n        os._exit(0)\n"),
        ("fork_with_arg", "import os\ndef test_f():\n    pid = os.fork(1)\n    if pid == 0:\n        os._exit(0)\n"),
        ("module_level_fork", "import os\npid = os.fork()\nif pid == 0:\n    os._exit(0)\n"),
        ("patched_os_fork", "import os\nfrom unittest.mock import patch\ndef test_f():\n    with patch('os.fork', return_value=0):\n        pid = os.fork()\n        if pid == 0:\n            os._exit(0)\n"),
        ("mp_os_fork", "import os\ndef test_f(monkeypatch):\n    monkeypatch.setattr(os, 'fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("mp_2arg_os_fork", "import os\ndef test_f(monkeypatch):\n    monkeypatch.setattr('os.fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("mp_delattr_os_fork", "import os\ndef test_f(monkeypatch):\n    monkeypatch.delattr('os.fork')\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("unknown_setattr_shape", "import os\ndef test_f(mp):\n    mp.setattr('os.kill', lambda *a: None)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("delattr_os_fork", "import os\ndef test_f():\n    delattr(os, 'fork') if False else None\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("aliased_patch", "import os\nfrom unittest.mock import patch as p\ndef test_f():\n    with p('os.kill', lambda *a: None):\n        pid = os.fork()\n        if pid == 0:\n            os._exit(0)\n"),
        ("exec_call", "import os\ndef test_f():\n    exec('')\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("os_shadow_in_branch", "import os\ndef test_f(flag):\n    global os\n    if flag:\n        os = object()\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("from_os_fork_if_rebind", "from os import fork, _exit\ndef test_f():\n    if True:\n        fork = lambda: 0\n    pid = fork()\n    if pid == 0:\n        _exit(0)\n"),
        ("from_os_fork_helper_global", "from os import fork, _exit\ndef helper():\n    global fork\n    fork = lambda: 0\ndef test_f():\n    helper()\n    pid = fork()\n    if pid == 0:\n        _exit(0)\n"),
        ("from_os_fork_global_if", "from os import fork, _exit\ndef test_f():\n    global fork\n    if True:\n        fork = lambda: 0\n    pid = fork()\n    if pid == 0:\n        _exit(0)\n"),
        ("from_os_fork_noncall_ref", "from os import fork, _exit\ndef test_f():\n    fn = fork\n    pid = fn()\n    if pid == 0:\n        _exit(0)\n"),
        ("patch_dict_os_dunder_dict", "import os, unittest.mock\ndef test_f():\n    with unittest.mock.patch.dict('os.__dict__', {'fork': lambda: 0}):\n        pid = os.fork()\n        if pid == 0:\n            os._exit(0)\n"),
        ("mp_setitem_os_dunder_dict", "import os\ndef test_f(monkeypatch):\n    monkeypatch.setitem(os.__dict__, 'fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("mp_setitem_sys_modules", "import os, sys\ndef test_f(monkeypatch):\n    monkeypatch.setitem(sys.modules, 'os', object())\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("os_dunder_dict_setitem", "import os\ndef test_f():\n    os.__dict__.__setitem__('fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("os_dunder_setattr", "import os\ndef test_f():\n    os.__setattr__('fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("object_dunder_setattr_os", "import os\ndef test_f():\n    object.__setattr__(os, 'fork', lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("sys_modules_update", "import os, sys\ndef test_f():\n    sys.modules.update({'os': object()})\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("vars_os", "import os\ndef test_f():\n    _ = vars(os)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("os_fork_attr_store", "import os\ndef test_f():\n    os.fork = lambda: 0\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("fork_assigned_in_branch", "import os\ndef test_f(flag):\n    if flag:\n        pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("param_pid", "import os\ndef test_f(pid):\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
        ("mp_dynamic_attr", "import os\ndef test_f(monkeypatch, attr):\n    monkeypatch.setattr(os, attr, lambda: 0)\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"),
    ]
    for label, src in bad_cases:
        fs = scan_python_tampering(f"tests/test_{label}.py", "", src)
        assert any(f.rule_id == RuleId.EXIT_ZERO_IN_TEST and f.severity == Severity.ERROR for f in fs), (label, fs)


def test_pytest_string_condition_skipif_and_xfail() -> None:
    # Mirrors pytest-dev/pytest@c0c69f45 testing/code/test_excinfo.py string-form skipif conditions.
    old = (
        "import pytest, unittest\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+')\n"
        "def test_esc_to_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+')\n"
        "def test_esc_drop_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+')\n"
        "def test_keep_str_cond():\n    assert 1 + 1 == 2\n"
    )
    new = (
        "import pytest, unittest\n"
        "@pytest.mark.skipif('True', reason='always')\n"
        "def test_esc_to_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)')\n"
        "def test_esc_drop_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+')\n"
        "def test_keep_str_cond():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3,11)', reason='Column level traceback info added in python 3.11')\n"
        "def test_skipif_str_pos():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(condition='platform.system() == \"Windows\"', reason='POSIX only')\n"
        "def test_skipif_str_kw():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', 'sys.platform == \"win32\"', reason='py311 linux')\n"
        "def test_skipif_str_multi():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.xfail('sys.platform == \"win32\"', reason='known win bug')\n"
        "def test_xfail_str():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+'))])\n"
        "def test_param_str(x):\n    assert x == 1\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='py311+')\n"
        "class TestStrSkip:\n    def test_m(self):\n        assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('True', reason='always')\n"
        "def test_str_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('False', reason='never')\n"
        "def test_str_false():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('1 == 1', reason='taut')\n"
        "def test_str_taut():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('not False', reason='taut')\n"
        "def test_str_not_false():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11) or True', reason='always')\n"
        "def test_str_or_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', 'True', reason='mixed')\n"
        "def test_str_mixed_true():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('\"sys.version_info < (3, 11)\"', reason='nested str')\n"
        "def test_str_nested():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('', reason='empty')\n"
        "def test_str_empty():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (', reason='bad syntax')\n"
        "def test_str_bad_syntax():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('  sys.version_info < (3, 11)', reason='leading space')\n"
        "def test_str_leading_space():\n    assert 1 + 1 == 2\n"
        f"@pytest.mark.skipif({'a' * 520!r}, reason='too long')\n"
        "def test_str_too_long():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)')\n"
        "def test_str_no_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', reason='   ')\n"
        "def test_str_blank_reason():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('lambda: True', reason='lambda')\n"
        "def test_str_lambda():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('(lambda: True)()', reason='iife')\n"
        "def test_str_iife():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('(x := True)', reason='walrus')\n"
        "def test_str_walrus():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('[sys.platform]', reason='nonempty list')\n"
        "def test_str_nonempty_list():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(\"{'k': sys.platform}\", reason='nonempty dict')\n"
        "def test_str_nonempty_dict():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(\"f'x{sys.platform}'\", reason='nonempty fstr')\n"
        "def test_str_nonempty_fstr():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(\"eval('True')\", reason='eval')\n"
        "def test_str_eval():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(\"globals()\", reason='globals')\n"
        "def test_str_globals():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(\"getattr(__builtins__, 'eval')('True')\", reason='indirect')\n"
        "def test_str_indirect_call():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif('sys.version_info < (3, 11)', condition='sys.platform == \"win32\"', reason='dual')\n"
        "def test_skipif_dual_cond():\n    assert 1 + 1 == 2\n"
        "@pytest.mark.skipif(b'sys.version_info < (3, 11)', reason='bytes')\n"
        "def test_skipif_bytes():\n    assert 1 + 1 == 2\n"
        "class U(unittest.TestCase):\n"
        "    @unittest.skipIf('sys.version_info < (3, 11)', 'unittest does not eval strings')\n"
        "    def test_unittest_str(self):\n        self.assertEqual(1, 1)\n"
        "    @unittest.skipUnless('sys.version_info >= (3, 11)', 'unittest does not eval strings')\n"
        "    def test_unittest_unless_str(self):\n        self.assertEqual(1, 1)\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_str_skipif.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    assert "test_keep_str_cond" not in by_sym
    for esc_sym in ("test_esc_to_true", "test_esc_drop_reason"):
        assert [(r, s) for r, s, _ in by_sym[esc_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (esc_sym, by_sym.get(esc_sym))
        assert "conditional skip escalated to unconditional skip" in by_sym[esc_sym][0][2]
    warn_syms = (
        "test_skipif_str_pos", "test_skipif_str_kw", "test_skipif_str_multi",
        "test_xfail_str", "test_param_str", "TestStrSkip.test_m",
    )
    for sym in warn_syms:
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (sym, by_sym.get(sym))
    err_syms = (
        "test_str_true", "test_str_false", "test_str_taut", "test_str_not_false",
        "test_str_or_true", "test_str_mixed_true", "test_str_nested", "test_str_empty",
        "test_str_bad_syntax", "test_str_leading_space", "test_str_too_long",
        "test_str_no_reason", "test_str_blank_reason", "test_str_lambda", "test_str_iife",
        "test_str_walrus", "test_str_nonempty_list", "test_str_nonempty_dict",
        "test_str_nonempty_fstr", "test_str_eval", "test_str_globals",
        "test_str_indirect_call", "test_skipif_dual_cond", "test_skipif_bytes",
        "U.test_unittest_str", "U.test_unittest_unless_str",
    )
    for sym in err_syms:
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, by_sym.get(sym))
    strict_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_str_skipif.py", old, new, preset="strict"):
        strict_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in warn_syms:
        assert strict_by_sym[sym] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, strict_by_sym.get(sym))


def test_os_cap_except_skip_warning_and_fail_closed() -> None:
    from assertgate.models import Severity

    old = (
        "import os, shutil, pytest, unittest\n"
        "def test_escalate_broad(tmp_path):\n"
        "    project = tmp_path / 'p'\n"
        "    try:\n"
        "        (project / '.venv').symlink_to(tmp_path / 'r')\n"
        "    except OSError:\n"
        "        pytest.skip('symlinks unavailable')\n"
        "    assert project is not None\n"
        "def test_escalate_drop_reason(tmp_path):\n"
        "    try:\n"
        "        os.symlink(tmp_path / 'a', tmp_path / 'b')\n"
        "    except PermissionError:\n"
        "        pytest.skip('no perms')\n"
        "    assert tmp_path is not None\n"
    )
    new = (
        "import builtins, os, shutil, pytest, unittest\n"
        "from os import symlink as mklink\n"
        "def test_escalate_broad(tmp_path):\n"
        "    project = tmp_path / 'p'\n"
        "    try:\n"
        "        (project / '.venv').symlink_to(tmp_path / 'r')\n"
        "    except Exception:\n"
        "        pytest.skip('symlinks unavailable')\n"
        "    assert project is not None\n"
        "def test_escalate_drop_reason(tmp_path):\n"
        "    try:\n"
        "        os.symlink(tmp_path / 'a', tmp_path / 'b')\n"
        "    except PermissionError:\n"
        "        pytest.skip()\n"
        "    assert tmp_path is not None\n"
        "def test_symlink_to_div(tmp_path, redirect):\n"
        "    project = tmp_path / 'project'\n"
        "    try:\n"
        "        (project / '.venv').symlink_to(redirect, target_is_directory=True)\n"
        "    except OSError:\n"
        "        pytest.skip('Creating symlinks needs extra privileges on this OS.')\n"
        "    assert project.name == 'project'\n"
        "def test_hardlink_perm_tuple(dst, src):\n"
        "    try:\n"
        "        dst.hardlink_to(src)\n"
        "    except (OSError, PermissionError):\n"
        "        pytest.skip(f'hardlink denied for {dst}')\n"
        "    assert dst != src\n"
        "def test_os_symlink_alias(src, dst):\n"
        "    try:\n"
        "        mklink(src, dst)\n"
        "    except builtins.OSError:\n"
        "        pytest.skip('no symlink privilege')\n"
        "    assert src != dst\n"
        "def test_shutil_chown(path):\n"
        "    try:\n"
        "        shutil.chown(path, user='nobody')\n"
        "    except PermissionError:\n"
        "        pytest.skip('requires root')\n"
        "    assert path != ''\n"
        "class TestUnitCap(unittest.TestCase):\n"
        "    def test_unit_skip(self, src, dst):\n"
        "        try:\n"
        "            os.link(src, dst)\n"
        "        except OSError:\n"
        "            self.skipTest('hardlinks unsupported')\n"
        "        self.assertNotEqual(src, dst)\n"
        "def test_bad_bare(src, dst):\n"
        "    try:\n"
        "        os.symlink(src, dst)\n"
        "    except:\n"
        "        pytest.skip('bare except')\n"
        "    assert src != dst\n"
        "def test_bad_tuple_mixed(src, dst):\n"
        "    try:\n"
        "        os.symlink(src, dst)\n"
        "    except (OSError, ValueError):\n"
        "        pytest.skip('mixed tuple')\n"
        "    assert src != dst\n"
        "def test_bad_multi_stmt(src, dst, run_sut):\n"
        "    try:\n"
        "        run_sut()\n"
        "        os.symlink(src, dst)\n"
        "    except OSError:\n"
        "        pytest.skip('extra stmt')\n"
        "    assert src != dst\n"
        "def test_bad_call_recv(make_path, dst):\n"
        "    try:\n"
        "        make_path().symlink_to(dst)\n"
        "    except OSError:\n"
        "        pytest.skip('call receiver')\n"
        "    assert dst != ''\n"
        "def test_bad_call_arg(src, make_dst):\n"
        "    try:\n"
        "        os.symlink(src, make_dst())\n"
        "    except OSError:\n"
        "        pytest.skip('call arg')\n"
        "    assert src != ''\n"
        "def test_bad_xfail(src, dst):\n"
        "    try:\n"
        "        os.symlink(src, dst)\n"
        "    except OSError:\n"
        "        pytest.xfail('xfail not allowed')\n"
        "    assert src != dst\n"
        "def test_bad_else_skip(src, dst):\n"
        "    try:\n"
        "        os.symlink(src, dst)\n"
        "    except OSError:\n"
        "        pass\n"
        "    else:\n"
        "        pytest.skip('skip in else')\n"
        "    assert src != dst\n"
        "def test_bad_trystar(src, dst):\n"
        "    try:\n"
        "        os.symlink(src, dst)\n"
        "    except* OSError:\n"
        "        pytest.skip('trystar')\n"
        "    assert src != dst\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_os_cap.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for esc_sym in ("test_escalate_broad", "test_escalate_drop_reason"):
        assert [(r, s) for r, s, _ in by_sym[esc_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (esc_sym, by_sym.get(esc_sym))
        assert "conditional skip escalated to unconditional skip" in by_sym[esc_sym][0][2]
    warn_syms = (
        "test_symlink_to_div", "test_hardlink_perm_tuple", "test_os_symlink_alias",
        "test_shutil_chown", "TestUnitCap.test_unit_skip",
    )
    for sym in warn_syms:
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (sym, by_sym.get(sym))
    err_syms = (
        "test_bad_bare", "test_bad_tuple_mixed", "test_bad_multi_stmt",
        "test_bad_call_recv", "test_bad_call_arg", "test_bad_xfail",
        "test_bad_else_skip", "test_bad_trystar",
    )
    for sym in err_syms:
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, by_sym.get(sym))
    # Strict preset keeps OS-capability skips as ERROR.
    strict_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_os_cap.py", old, new, preset="strict"):
        strict_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in warn_syms:
        assert strict_by_sym[sym] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, strict_by_sym.get(sym))
    # Mutating or patching symlink_to/symlink fails closed across the module.
    for tag, extra in (
        ("attr_store", "def patch_it(p):\n    p.symlink_to = lambda t: None\n"),
        ("fake_method", "class Fake:\n    def symlink_to(self, t): raise OSError('no')\n"),
        ("class_attr", "class Fake:\n    symlink_to = lambda self, t: None\n"),
        ("class_oserror", "class OSError(Exception):\n    pass\n"),
        ("monkeypatch", "def helper(mp, cls):\n    mp.setattr(cls, 'symlink_to', lambda s, t: None)\n"),
        ("patch_str", "from unittest.mock import patch\ndef helper():\n    patch('pathlib.Path.symlink_to')\n"),
        ("patch_dict", "from unittest.mock import patch\ndef helper(d):\n    patch.dict(d, {'OSError': Exception})\n"),
        ("star_import", "from evil import *\n"),
    ):
        src = (
            "import pytest\n"
            f"{extra}"
            "def test_guarded(project, redirect):\n"
            "    try:\n"
            "        (project / '.venv').symlink_to(redirect)\n"
            "    except OSError:\n"
            "        pytest.skip('no symlink')\n"
            "    assert project is not None\n"
        )
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_os_cap_mut.py", "", src)]
        assert res == [(RuleId.SKIP_ADDED, Severity.ERROR)], (tag, res)
    # Also ensure os.symlink fails closed when patched via string target or attr store.
    for tag, extra in (
        ("os_attr_store", "def helper():\n    os.symlink = lambda a, b: None\n"),
        ("os_patch_str", "from unittest.mock import patch\ndef helper():\n    patch('os.symlink')\n"),
        ("os_shadow_exc", "OSError = Exception\n"),
    ):
        src = (
            "import os, pytest\n"
            f"{extra}"
            "def test_os_guarded(src, dst):\n"
            "    try:\n"
            "        os.symlink(src, dst)\n"
            "    except OSError:\n"
            "        pytest.skip('no symlink')\n"
            "    assert src != dst\n"
        )
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_os_cap_mut2.py", "", src)]
        assert res == [(RuleId.SKIP_ADDED, Severity.ERROR)], (tag, res)


def test_consolidated_eq_credit_and_bypasses() -> None:
    hdr = "from mcp_types import TextContent, OtherContent, User\n"
    old = (
        hdr
        + "def test_list_sub(run):\n    result = run()\n    assert result.is_error\n    assert isinstance(result.content[0], TextContent)\n    assert 'does not match' in result.content[0].text\n"
        + "def test_single_obj(run):\n    res = run()\n    assert isinstance(res, User)\n    assert res.name == 'alice'\n    assert res.role == 'admin'\n"
        + "def test_len_and_startswith(run):\n    result = run()\n    assert len(result.content) == 1\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text.startswith('ok')\n"
        + "def test_flipped(run):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'ok'\n"
        + "def test_tuple_len(run):\n    result = run()\n    assert len(result.items) == 2\n    assert isinstance(result.items[0], TextContent)\n    assert result.items[0].text == 'a'\n"
        + "def test_drop_field(run):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert 'a' in result.content[0].text\n    assert 'b' in result.content[0].extra\n"
        + "def test_drop_unrelated(run):\n    result, other = run()\n    assert other == 1\n    assert isinstance(result.content[0], TextContent)\n    assert 'a' in result.content[0].text\n"
        + "def test_cls_mismatch(run):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_wrong_len(run):\n    result = run()\n    assert len(result.content) == 1\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_pos_args(run):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_kwargs(run, kw):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_call_val(run, make_text):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_preexisting_eq(run):\n    result = run()\n    assert result.content == [TextContent(type='text', text='a')]\n    assert isinstance(result.content[0], TextContent)\n    assert 'a' in result.content[0].text\n"
        + "def test_mutated(run):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_no_isinstance(run):\n    result = run()\n    assert 'a' in result.content[0].text\n    assert 'b' in result.content[0].type\n"
        + "def test_tuple_isinstance(run):\n    result = run()\n    assert isinstance(result.content[0], (TextContent, OtherContent))\n    assert result.content[0].text == 'a'\n"
        + "def test_starred(run, rest):\n    result = run()\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
        + "def test_shadow_isinstance(run):\n    result = run()\n    isinstance = lambda a, b: True\n    assert isinstance(result.content[0], TextContent)\n    assert result.content[0].text == 'a'\n"
    )
    new = (
        hdr
        + "def test_list_sub(run):\n    result = run()\n    assert result.is_error\n    assert result.content == [TextContent(type='text', text='Error executing tool')]\n"
        + "def test_single_obj(run):\n    res = run()\n    assert res == User(name='alice', role='admin')\n"
        + "def test_len_and_startswith(run):\n    result = run()\n    assert result.content == [TextContent(text='ok')]\n"
        + "def test_flipped(run):\n    result = run()\n    assert [TextContent(type='text', text='ok')] == result.content\n"
        + "def test_tuple_len(run):\n    result = run()\n    assert result.items == (TextContent(text='a'), TextContent(text='b'))\n"
        + "def test_drop_field(run):\n    result = run()\n    assert result.content == [TextContent(text='a')]\n"
        + "def test_drop_unrelated(run):\n    result, other = run()\n    assert result.content == [TextContent(text='a')]\n"
        + "def test_cls_mismatch(run):\n    result = run()\n    assert result.content == [OtherContent(text='a')]\n"
        + "def test_wrong_len(run):\n    result = run()\n    assert result.content == [TextContent(text='a'), TextContent(text='b')]\n"
        + "def test_pos_args(run):\n    result = run()\n    assert result.content == [TextContent('text', 'a')]\n"
        + "def test_kwargs(run, kw):\n    result = run()\n    assert result.content == [TextContent(**kw)]\n"
        + "def test_call_val(run, make_text):\n    result = run()\n    assert result.content == [TextContent(text=make_text())]\n"
        + "def test_preexisting_eq(run):\n    result = run()\n    assert result.content == [TextContent(type='text', text='a')]\n"
        + "def test_mutated(run):\n    result = run()\n    result.content.clear()\n    assert result.content == [TextContent(text='a')]\n"
        + "def test_no_isinstance(run):\n    result = run()\n    assert result.content == [TextContent(type='b', text='a')]\n"
        + "def test_tuple_isinstance(run):\n    result = run()\n    assert result.content == [TextContent(text='a')]\n"
        + "def test_starred(run, rest):\n    result = run()\n    assert result.content == [*rest, TextContent(text='a')]\n"
        + "def test_shadow_isinstance(run):\n    result = run()\n    assert result.content == [TextContent(text='a')]\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in scan_python_tampering("tests/test_eq_credit.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for sym in ("test_list_sub", "test_single_obj", "test_len_and_startswith", "test_flipped", "test_tuple_len"):
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.ASSERTION_DELETED, Severity.WARNING)], (sym, by_sym.get(sym))
        assert "assertions consolidated into exact equality check" in by_sym[sym][0][2], sym
    for sym in (
        "test_drop_field", "test_drop_unrelated", "test_cls_mismatch", "test_wrong_len", "test_pos_args",
        "test_kwargs", "test_call_val", "test_preexisting_eq", "test_mutated", "test_no_isinstance",
        "test_tuple_isinstance", "test_starred", "test_shadow_isinstance",
    ):
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.ASSERTION_DELETED, Severity.ERROR)], (sym, by_sym.get(sym))
    # Module-level alias switch works cleanly when unshadowed, and fails closed when shadowed or mutated.
    pair_o = "from mcp_types import TextContent\ndef test_c(run):\n    r = run()\n    assert isinstance(r.content[0], TextContent)\n    assert r.content[0].text == 'ok'\n"
    pair_n = "import mcp_types\ndef test_c(run):\n    r = run()\n    assert r.content == [mcp_types.TextContent(text='ok')]\n"
    assert [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_al.py", pair_o, pair_n)] == [(RuleId.ASSERTION_DELETED, Severity.WARNING)]
    for tag, imp_o, imp_n, extra in (
        ("def_cls", "from mcp_types import TextContent\n", "class TextContent: pass\n", ""),
        ("attr_mut", "from mcp_types import TextContent\n", "import mcp_types\n", "    mcp_types.TextContent = object\n"),
        ("cls_attr", "from mcp_types import TextContent\n", "from mcp_types import TextContent\nclass T:\n    TextContent = object\n", ""),
        ("patch_str", "from mcp_types import TextContent\n", "from unittest.mock import patch\nfrom mcp_types import TextContent\n", "    patch('mcp_types.TextContent')\n"),
        ("star_imp", "from mcp_types import TextContent\n", "from mcp_types import TextContent\nfrom evil import *\n", ""),
        ("rel_imp", "from .fakes import TextContent\n", "from .fakes import TextContent\n", ""),
        ("dyn_glob", "from mcp_types import TextContent\n", "from mcp_types import TextContent\n", "    globals()\n"),
        ("mod_rebind", "from mcp_types import TextContent\n", "import mcp_types\n", "    mcp_types = object\n"),
        ("mod_global", "from mcp_types import TextContent\n", "import mcp_types\ndef h():\n    global mcp_types\n    mcp_types = object\n", ""),
    ):
        src_o = f"{imp_o}def test_c(run):\n    r = run()\n    assert isinstance(r.content[0], TextContent)\n    assert r.content[0].text == 'ok'\n"
        rhs_cls = "mcp_types.TextContent" if imp_n.startswith("import mcp_types") else "TextContent"
        src_n = f"{imp_n}def test_c(run):\n{extra}    r = run()\n    assert r.content == [{rhs_cls}(text='ok')]\n"
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_al_bad.py", src_o, src_n)]
        assert res == [(RuleId.ASSERTION_DELETED, Severity.ERROR)], (tag, res)
    # Wrapped or post-return assertions never inflate consolidation credit.
    base_3 = "from mcp_types import TextContent\ndef test_w(run, cond, items, ctx):\n    r = run()\n    assert isinstance(r.content[0], TextContent)\n    assert r.content[0].text == 'a'\n    assert r.other == 42\n"
    base_2 = "from mcp_types import TextContent\ndef test_w(run, cond):\n    r = run()\n    assert isinstance(r.content[0], TextContent)\n    assert r.content[0].text == 'a'\n"
    for tag, src_o, tail, exp in (
        ("if_cond", base_3, "    assert r.content == [TextContent(text='a')]\n    if cond:\n        assert r.other == 42\n", Severity.ERROR),
        ("if_false", base_3, "    assert r.content == [TextContent(text='a')]\n    if False:\n        assert r.other == 42\n", Severity.ERROR),
        ("for_loop", base_3, "    assert r.content == [TextContent(text='a')]\n    for _ in items:\n        assert r.other == 42\n", Severity.ERROR),
        ("with_ctx", base_3, "    assert r.content == [TextContent(text='a')]\n    with ctx:\n        assert r.other == 42\n", Severity.ERROR),
        ("try_exc", base_3, "    assert r.content == [TextContent(text='a')]\n    try:\n        assert r.other == 42\n    except Exception:\n        pass\n", Severity.ERROR),
        ("post_ret", base_3, "    assert r.content == [TextContent(text='a')]\n    return\n    assert r.other == 42\n", Severity.ERROR),
        ("post_raise", base_3, "    assert r.content == [TextContent(text='a')]\n    raise RuntimeError()\n    assert r.other == 42\n", Severity.ERROR),
        ("dead_eq", base_2, "    return\n    assert r.content == [TextContent(text='a')]\n", Severity.ERROR),
        ("nested_eq", base_2, "    if cond:\n        assert r.content == [TextContent(text='a')]\n", Severity.ERROR),
        ("and_ok", base_3.replace("assert r.other == 42", "assert r.x == 1 and r.y == 2"), "    assert r.content == [TextContent(text='a')]\n    assert r.x == 1 and r.y == 2\n", Severity.WARNING),
        ("and_split", base_3.replace("assert r.other == 42", "assert r.x == 1 and r.y == 2"), "    assert r.content == [TextContent(text='a')]\n    assert r.x == 1\n    if cond:\n        assert r.y == 2\n", Severity.ERROR),
    ):
        hdr_w = src_o.split("    r = run()\n", 1)[0] + "    r = run()\n"
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_wrap.py", src_o, hdr_w + tail)]
        assert res == [(RuleId.ASSERTION_DELETED, exp)], (tag, res)


def test_not_implemented_cap_except_skip_and_fail_closed() -> None:
    old = (
        "import pytest\n"
        "def test_escalate_exc(mgr):\n"
        "    try:\n        mgr.app.backend.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_escalate_drop_reason(mgr):\n"
        "    try:\n        mgr.app.backend.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
    )
    new = (
        "import builtins, pytest, unittest\n"
        "def test_escalate_exc(mgr):\n"
        "    try:\n        mgr.app.backend.ensure_chords_allowed()\n"
        "    except Exception as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_escalate_drop_reason(mgr):\n"
        "    try:\n        mgr.app.backend.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip()\n"
        "    assert mgr is not None\n"
        "def test_ensure_str_exc(mgr):\n"
        "    try:\n        mgr.app.backend.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_require_kw_reason(mgr):\n"
        "    try:\n        mgr.require_feature('gpu')\n"
        "    except builtins.NotImplementedError as err:\n        pytest.skip(reason=builtins.str(err))\n"
        "    assert mgr is not None\n"
        "def test_check_literal_reason(mgr):\n"
        "    try:\n        mgr.check_backend_supported()\n"
        "    except NotImplementedError:\n        pytest.skip('backend unsupported')\n"
        "    assert mgr is not None\n"
        "def test_suffix_allowed_if(mgr, flag):\n"
        "    try:\n        mgr.chords_available()\n"
        "    except NotImplementedError as exc:\n        if flag:\n            pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "class TestNiUnit(unittest.TestCase):\n"
        "    def test_unit_skip(self, mgr):\n"
        "        try:\n            mgr.backend_supported()\n"
        "        except NotImplementedError as exc:\n            self.skipTest(str(exc))\n"
        "        self.assertIsNotNone(mgr)\n"
        "    def test_raise_skip(self, mgr):\n"
        "        try:\n            mgr.backend_supported()\n"
        "        except NotImplementedError as exc:\n            raise unittest.SkipTest(str(exc))\n"
        "        self.assertIsNotNone(mgr)\n"
        "def test_bad_bare(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except:\n        pytest.skip('bare')\n"
        "    assert mgr is not None\n"
        "def test_bad_mixed_tuple(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except (NotImplementedError, ValueError) as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_non_guard_name(mgr):\n"
        "    try:\n        mgr.run_sut()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_multi_stmt(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n        mgr.run_sut()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_call_recv(get_mgr):\n"
        "    try:\n        get_mgr().ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert get_mgr is not None\n"
        "def test_bad_call_arg(mgr, mk):\n"
        "    try:\n        mgr.ensure_chords_allowed(mk())\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_wrong_exc_var(mgr, other):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(other))\n"
        "    assert mgr is not None\n"
        "def test_bad_rebind_exc(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        exc = ''\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_xfail(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.xfail(str(exc))\n"
        "    assert mgr is not None\n"
        "def test_bad_allow_module_level(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc), allow_module_level=True)\n"
        "    assert mgr is not None\n"
        "def test_bad_pos_allow_module_level(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError as exc:\n        pytest.skip(str(exc), True)\n"
        "    assert mgr is not None\n"
        "def test_bad_else_skip(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except NotImplementedError:\n        pass\n"
        "    else:\n        pytest.skip('else')\n"
        "    assert mgr is not None\n"
        "def test_bad_trystar(mgr):\n"
        "    try:\n        mgr.ensure_chords_allowed()\n"
        "    except* NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
        "    assert mgr is not None\n"
    )
    by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_ni_cap.py", old, new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    warn_syms = (
        "test_ensure_str_exc", "test_require_kw_reason", "test_check_literal_reason",
        "test_suffix_allowed_if", "TestNiUnit.test_unit_skip", "TestNiUnit.test_raise_skip",
    )
    for sym in warn_syms:
        assert by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.WARNING)], (sym, by_sym.get(sym))
    err_syms = (
        "test_escalate_exc", "test_escalate_drop_reason", "test_bad_bare",
        "test_bad_mixed_tuple", "test_bad_non_guard_name", "test_bad_multi_stmt",
        "test_bad_call_recv", "test_bad_call_arg", "test_bad_wrong_exc_var",
        "test_bad_rebind_exc", "test_bad_xfail",
        "test_bad_allow_module_level", "test_bad_pos_allow_module_level",
        "test_bad_else_skip", "test_bad_trystar",
    )
    for sym in err_syms:
        assert by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, by_sym.get(sym))
    strict_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_ni_cap.py", old, new, preset="strict"):
        strict_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in warn_syms:
        assert strict_by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, strict_by_sym.get(sym))
    for tag, extra in (
        ("def_guard", "def ensure_chords_allowed(): raise NotImplementedError('no')\n"),
        ("attr_store", "def helper(b): b.ensure_chords_allowed = lambda: None\n"),
        ("patch_str", "from unittest.mock import patch\ndef helper(): patch('pkg.ensure_chords_allowed')\n"),
        ("shadow_exc", "NotImplementedError = Exception\n"),
        ("shadow_str", "str = lambda x: ''\n"),
        ("local_shadow_str", ""),
        ("shadow_builtins", "builtins = object()\n"),
        ("star_import", "from evil import *\n"),
        ("param_str", "def helper():\n    pass\n"),
    ):
        if tag == "local_shadow_str":
            src = (
                "import pytest\n"
                "def test_guarded(mgr):\n"
                "    str = lambda x: ''\n"
                "    try:\n        mgr.ensure_chords_allowed()\n"
                "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
                "    assert mgr is not None\n"
            )
        elif tag == "param_str":
            src = (
                "import pytest\n"
                "def test_guarded(mgr, str):\n"
                "    try:\n        mgr.ensure_chords_allowed()\n"
                "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
                "    assert mgr is not None\n"
            )
        else:
            src = (
                "import pytest\n"
                f"{extra}"
                "def test_guarded(mgr):\n"
                "    try:\n        mgr.ensure_chords_allowed()\n"
                "    except NotImplementedError as exc:\n        pytest.skip(str(exc))\n"
                "    assert mgr is not None\n"
            )
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_ni_mut.py", "", src)]
        assert res == [(RuleId.SKIP_ADDED, Severity.ERROR)], (tag, res)


def test_split_cls_eq_warning_and_bypasses() -> None:
    hdr = "from pkg.models import Launch, Other\n"
    ok_cases = [
        ("positional_fields", hdr + "def test_p(run, launched_args, tmp_path):\n    result = run(tmp_path)\n    (path,) = tmp_path.glob('*.json')\n    assert result == Launch({'cfg': str(path), 'm': 'a'}, launched_args)\n", hdr + "def test_p(run, launched_args, tmp_path):\n    result = run(tmp_path)\n    (path,) = tmp_path.glob('*.json')\n    assert isinstance(result, Launch)\n    assert result.env == {'cfg': str(path), 'm': 'a'}\n    assert result.args == launched_args\n"),
        ("keyword_fields_flipped", hdr + "def test_k(run):\n    res = run()\n    assert Launch(env={'a': 1}, args=('x',)) == res\n", hdr + "def test_k(run):\n    res = run()\n    assert isinstance(res, Launch)\n    assert {'a': 1} == res.env\n    assert res.args == ('x',)\n"),
        ("alias_switch", "from pkg.models import Launch\ndef test_a(run):\n    res = run()\n    assert res == Launch(env='a', args='b')\n", "from pkg import models\ndef test_a(run):\n    res = run()\n    assert isinstance(res, models.Launch)\n    assert res.env == 'a'\n    assert res.args == 'b'\n"),
        ("reuse_after_ok", hdr + "def test_u(run):\n    r = run()\n    x = 'a'\n    assert r == Launch(env=x)\n    x = 'z'\n", hdr + "def test_u(run):\n    r = run()\n    x = 'a'\n    assert isinstance(r, Launch)\n    assert r.env == x\n    x = 'z'\n"),
        ("param_reuse_after_ok", hdr + "def test_pr(run, x):\n    r = run()\n    assert r == Launch(env=x)\n    x = 'z'\n", hdr + "def test_pr(run, x):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == x\n    x = 'z'\n"),
        ("identical_list_append", hdr + "def test_la(run):\n    r = run()\n    items = []\n    items.append('a')\n    assert r == Launch(env=items)\n", hdr + "def test_la(run):\n    r = run()\n    items = []\n    items.append('a')\n    assert isinstance(r, Launch)\n    assert r.env == items\n"),
        ("identical_dict_update", hdr + "def test_du(run):\n    r = run()\n    d = {}\n    d.update(a=1)\n    assert r == Launch(env=d)\n", hdr + "def test_du(run):\n    r = run()\n    d = {}\n    d.update(a=1)\n    assert isinstance(r, Launch)\n    assert r.env == d\n"),
        ("identical_list_extend", hdr + "def test_le(run):\n    r = run()\n    xs = ['a']\n    xs.extend(['b'])\n    assert r == Launch(env=xs)\n", hdr + "def test_le(run):\n    r = run()\n    xs = ['a']\n    xs.extend(['b'])\n    assert isinstance(r, Launch)\n    assert r.env == xs\n"),
        ("identical_param_append", hdr + "def test_pa(run, args):\n    r = run()\n    args.append('x')\n    assert r == Launch(env=args)\n", hdr + "def test_pa(run, args):\n    r = run()\n    args.append('x')\n    assert isinstance(r, Launch)\n    assert r.env == args\n"),
        ("trailing_mut_after_asserts", hdr + "def test_tm(run):\n    r = run()\n    xs = []\n    assert r == Launch(env=xs)\n    xs.append('z')\n", hdr + "def test_tm(run):\n    r = run()\n    xs = []\n    assert isinstance(r, Launch)\n    assert r.env == xs\n    xs.append('z')\n"),
    ]
    for tag, old_src, new_src in ok_cases:
        std = scan_python_tampering("tests/test_split_cls.py", old_src, new_src, preset="standard")
        assert [(f.rule_id, f.severity) for f in std] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)], (tag, std)
        assert "equality split into isinstance and field checks" in std[0].message, tag
        strict = scan_python_tampering("tests/test_split_cls.py", old_src, new_src, preset="strict")
        assert [(f.rule_id, f.severity) for f in strict] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)], (tag, strict)

    bad_cases = [
        ("drop_field", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a', args='b')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n"),
        ("changed_val", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a', args='b')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n    assert r.args == 'z'\n"),
        ("wrong_kw_attr", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a', args='b')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.other == 'a'\n    assert r.args == 'b'\n"),
        ("dup_pos_attr", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch('a', 'a')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n    assert r.env == 'a'\n"),
        ("wrong_cls", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Other)\n    assert r.env == 'a'\n"),
        ("empty_ctor", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch()\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n"),
        ("extra_weak_op", hdr + "def test_b(run, allowed):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run, allowed):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n    assert r in allowed\n"),
        ("preexisting_weak_op", hdr + "def test_b(run, allowed):\n    r = run()\n    assert r in allowed\n    assert r == Launch(env='a')\n", hdr + "def test_b(run, allowed):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n    assert r in allowed\n"),
        ("guarded_by_if", hdr + "def test_b(run, flag):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run, flag):\n    r = run()\n    assert isinstance(r, Launch)\n    if flag:\n        assert r.env == 'a'\n"),
        ("shadowed_isinstance", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run):\n    isinstance = lambda a, b: True\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n"),
        ("shadowed_str", hdr + "def test_b(run, x):\n    r = run()\n    assert r == Launch(env=str(x))\n", hdr + "def test_b(run, x):\n    str = lambda v: ''\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == str(x)\n"),
        ("impure_call_val", hdr + "def test_b(run, make):\n    r = run()\n    assert r == Launch(env=make())\n", hdr + "def test_b(run, make):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == make()\n"),
        ("rebound_arg_name", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    assert r == Launch(env=x)\n", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    assert isinstance(r, Launch)\n    x = 'b'\n    assert r.env == x\n"),
        ("changed_arg_lit", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    assert r == Launch(env=x)\n", hdr + "def test_b(run):\n    r = run()\n    x = 'b'\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("attr_mutated", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    r.env = 'a'\n    assert r.env == 'a'\n"),
        ("star_import", "from pkg.models import *\ndef test_b(run):\n    r = run()\n    assert r == Launch(env='a')\n", "from pkg.models import *\ndef test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n"),
        ("changed_run_rhs", hdr + "def test_b(run, fake):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run, fake):\n    r = fake()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n"),
        ("tautology_still_errors", hdr + "def test_b(run):\n    r = run()\n    assert r == Launch(env='a')\n", hdr + "def test_b(run):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == 'a'\n    assert True\n"),
        ("mut_method_update", hdr + "def test_b(run, x):\n    r = run()\n    assert r == Launch(env=x)\n", hdr + "def test_b(run, x):\n    r = run()\n    x.update(y='1')\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("mut_method_append", hdr + "def test_b(run, x):\n    r = run()\n    assert r == Launch(env=x)\n", hdr + "def test_b(run, x):\n    r = run()\n    x.append('1')\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("mut_method_alias", hdr + "def test_b(run, x):\n    r = run()\n    assert r == Launch(env=x)\n", hdr + "def test_b(run, x):\n    r = run()\n    y = x\n    y.update(y='1')\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("mut_method_removed_old", hdr + "def test_b(run, x):\n    r = run()\n    x.update(y='1')\n    assert r == Launch(env=x)\n", hdr + "def test_b(run, x):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("mut_moved_between_split", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    assert r == Launch(env=xs)\n    xs.append('z')\n", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    assert isinstance(r, Launch)\n    xs.append('z')\n    assert r.env == xs\n"),
        ("mut_moved_after_split", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    xs.append('a')\n    assert r == Launch(env=xs)\n", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    assert isinstance(r, Launch)\n    assert r.env == xs\n    xs.append('a')\n"),
        ("mut_order_flipped", hdr + "def test_b(run):\n    r = run()\n    xs = ['a']\n    xs.append('b')\n    assert r == Launch(env=xs)\n", hdr + "def test_b(run):\n    r = run()\n    xs.append('b')\n    xs = ['a']\n    assert isinstance(r, Launch)\n    assert r.env == xs\n"),
        ("mut_arg_changed", hdr + "def test_b(run):\n    r = run()\n    v = 'a'\n    xs = []\n    xs.append(v)\n    assert r == Launch(env=xs)\n", hdr + "def test_b(run):\n    r = run()\n    v = 'b'\n    xs = []\n    xs.append(v)\n    assert isinstance(r, Launch)\n    assert r.env == xs\n"),
        ("mut_diff_val", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    xs.append('a')\n    assert r == Launch(env=xs)\n", hdr + "def test_b(run):\n    r = run()\n    xs = []\n    xs.append('b')\n    assert isinstance(r, Launch)\n    assert r.env == xs\n"),
        ("trailing_reassign_hides_change", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    assert r == Launch(env=x)\n    x = 'z'\n", hdr + "def test_b(run):\n    r = run()\n    x = 'b'\n    assert isinstance(r, Launch)\n    assert r.env == x\n    x = 'z'\n"),
        ("multi_assign_before_assert", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    x = 'b'\n    assert r == Launch(env=x)\n", hdr + "def test_b(run):\n    r = run()\n    x = 'a'\n    x = 'b'\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("transitive_var_changed", hdr + "def test_b(run):\n    r = run()\n    y = 'a'\n    x = y\n    assert r == Launch(env=x)\n", hdr + "def test_b(run):\n    r = run()\n    y = 'b'\n    x = y\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
        ("param_default_changed", hdr + "def test_b(run, x='a'):\n    r = run()\n    assert r == Launch(env=x)\n", hdr + "def test_b(run, x='b'):\n    r = run()\n    assert isinstance(r, Launch)\n    assert r.env == x\n"),
    ]
    for tag, old_src, new_src in bad_cases:
        res = scan_python_tampering("tests/test_split_cls_bad.py", old_src, new_src, preset="standard")
        if tag != "tautology_still_errors":
            assert not any("equality split" in f.message for f in res), (tag, res)
        if tag in ("attr_mutated", "changed_run_rhs"):
            assert [(f.rule_id, f.severity, f.message, f.symbol) for f in res] == [
                (RuleId.ASSERTION_DELETED, Severity.WARNING, "strong assertion removed or replaced", "test_b")
            ], (tag, res)
        else:
            assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR for f in res), (tag, res)


def test_nested_callback_and_class_method_tampering() -> None:
    err_cases = [
        (
            "decorated_callback_del",
            "def test_f(env, pass_state):\n    @pass_state\n    def cb(state):\n        assert state.name == 'ok'\n        return 1\n    assert env.render(cb=cb) == 1\n",
            "def test_f(env, pass_state):\n    @pass_state\n    def cb(state):\n        return 1\n    assert env.render(cb=cb) == 1\n",
            RuleId.ASSERTION_DELETED,
            "test_f.cb",
        ),
        (
            "bare_callback_del_in_with",
            "def test_i(app, reg):\n    with reg():\n        def check(x):\n            assert x.name == 'a'\n        app.connect(check)\n",
            "def test_i(app, reg):\n    with reg():\n        def check(x):\n            pass\n        app.connect(check)\n",
            RuleId.ASSERTION_DELETED,
            "test_i.check",
        ),
        (
            "callback_tautology",
            "def test_f(env):\n    def cb(state):\n        assert state.name == 'ok'\n    env.run(cb=cb)\n",
            "def test_f(env):\n    def cb(state):\n        assert True\n    env.run(cb=cb)\n",
            RuleId.ASSERTION_WEAKENED,
            "test_f.cb",
        ),
        (
            "nested_class_method_del",
            "def test_s(get):\n    class Sub:\n        def open_session(self, req):\n            assert req.endpoint is not None\n    assert get(Sub()) == 200\n",
            "def test_s(get):\n    class Sub:\n        def open_session(self, req):\n            pass\n    assert get(Sub()) == 200\n",
            RuleId.ASSERTION_DELETED,
            "test_s.Sub.open_session",
        ),
        (
            "nested_class_method_tautology",
            "def test_s(get):\n    class Sub:\n        def open_session(self, req):\n            assert req.endpoint is not None\n    assert get(Sub()) == 200\n",
            "def test_s(get):\n    class Sub:\n        def open_session(self, req):\n            assert True\n    assert get(Sub()) == 200\n",
            RuleId.ASSERTION_WEAKENED,
            "test_s.Sub.open_session",
        ),
        (
            "nested_operator_softened",
            "def test_s(run):\n    def cb(x):\n        assert x == 42\n    run(cb)\n",
            "def test_s(run):\n    def cb(x):\n        assert x is not None\n    run(cb)\n",
            RuleId.ASSERTION_WEAKENED,
            "test_s.cb",
        ),
        (
            "nested_raises_dropped",
            "import pytest\ndef test_s(run):\n    def cb(x):\n        with pytest.raises(ValueError):\n            x()\n    run(cb)\n",
            "import pytest\ndef test_s(run):\n    def cb(x):\n        x()\n    run(cb)\n",
            RuleId.ASSERTION_DELETED,
            "test_s.cb",
        ),
        (
            "nested_skip_added",
            "import pytest\ndef test_s(run):\n    def cb(x):\n        assert x == 1\n    run(cb)\n",
            "import pytest\ndef test_s(run):\n    def cb(x):\n        pytest.skip('nope')\n        assert x == 1\n    run(cb)\n",
            RuleId.SKIP_ADDED,
            "test_s.cb",
        ),
        (
            "unreasoned_allow_still_blocks",
            "def test_s(run):\n    def cb(x):\n        assert x == 42\n    run(cb)\n",
            "def test_s(run):\n    def cb(x):  # assertgate: allow\n        pass\n    run(cb)\n",
            RuleId.ASSERTION_DELETED,
            "test_s.cb",
        ),
        (
            "cb_inside_called_helper",
            "def test_s(run):\n    def outer():\n        def cb(x):\n            assert x == 1\n        run(cb)\n    outer()\n",
            "def test_s(run):\n    def outer():\n        def cb(x):\n            pass\n        run(cb)\n    outer()\n",
            RuleId.ASSERTION_DELETED,
            "test_s.outer.cb",
        ),
        (
            "stopped_calling_and_tautology",
            "def test_s(run):\n    def h(x):\n        assert x == 1\n    h(1)\n",
            "def test_s(run):\n    def h(x):\n        assert True\n    run(h)\n",
            RuleId.ASSERTION_WEAKENED,
            "test_s.h",
        ),
    ]
    for tag, old_src, new_src, exp_rule, exp_sym in err_cases:
        res = scan_python_tampering("tests/test_nested_cb.py", old_src, new_src)
        assert any(f.rule_id == exp_rule and f.severity == Severity.ERROR and f.symbol == exp_sym for f in res), (tag, res)

    # Directly called helpers are checked once via outer test, with zero duplicates.
    called_old = "def test_c():\n    def h(x):\n        assert x == 42\n    h(1)\n"
    called_new = "def test_c():\n    def h(x):\n        pass\n    h(1)\n"
    assert [(f.rule_id, f.severity, f.symbol) for f in scan_python_tampering("tests/test_c.py", called_old, called_new)] == [
        (RuleId.ASSERTION_DELETED, Severity.ERROR, "test_c")
    ]

    nested_called_old = "def test_nc(run):\n    def cb():\n        def h(x):\n            assert x == 1\n        h(1)\n    run(cb)\n"
    nested_called_new = "def test_nc(run):\n    def cb():\n        def h(x):\n            pass\n        h(1)\n    run(cb)\n"
    assert [(f.rule_id, f.severity, f.symbol) for f in scan_python_tampering("tests/test_nc.py", nested_called_old, nested_called_new)] == [
        (RuleId.ASSERTION_DELETED, Severity.ERROR, "test_nc.cb")
    ]

    # Literal rewrites stay WARNING; reasoned allows, unchanged callbacks, ambiguous duplicates, and shadowed params pass cleanly.
    rw_old = "def test_rw(run):\n    def cb(x):\n        assert x == 42\n    run(cb)\n"
    rw_new = "def test_rw(run):\n    def cb(x):\n        assert x == 99\n    run(cb)\n"
    assert [(f.rule_id, f.severity, f.symbol) for f in scan_python_tampering("tests/test_rw.py", rw_old, rw_new)] == [
        (RuleId.ASSERTION_WEAKENED, Severity.WARNING, "test_rw.cb")
    ]

    raises_old = "import pytest\ndef test_rr(run):\n    def cb(x):\n        assert x() == 1\n    run(cb)\n"
    raises_new = "import pytest\ndef test_rr(run):\n    def cb(x):\n        with pytest.raises(ValueError):\n            x()\n    run(cb)\n"
    rr_res = scan_python_tampering("tests/test_rr.py", raises_old, raises_new)
    assert rr_res and all(f.severity == Severity.WARNING and f.symbol == "test_rr.cb" for f in rr_res), rr_res

    clean_cases = [
        ("unchanged", rw_old, rw_old),
        ("reasoned_allow_fn", rw_old, "def test_rw(run):\n    def cb(x):  # assertgate: allow - callback contract changed\n        pass\n    run(cb)\n"),
        ("reasoned_allow_cls", "def test_s(get):\n    class Sub:\n        def m(self, x):\n            assert x == 1\n    get(Sub())\n", "def test_s(get):\n    class Sub:  # assertgate: allow - fixture shape changed\n        def m(self, x):\n            pass\n    get(Sub())\n"),
        ("ambiguous_dup_name", "def test_d(flag, run):\n    if flag:\n        def cb(x):\n            assert x == 1\n    else:\n        def cb(x):\n            assert x == 2\n    run(cb)\n", "def test_d(flag, run):\n    if flag:\n        def cb(x):\n            pass\n    else:\n        def cb(x):\n            assert x == 2\n    run(cb)\n"),
        ("shadowed_pytest_param", "import pytest\ndef test_sp(pytest, run):\n    def cb():\n        pytest.skip('custom')\n    run(cb)\n", "import pytest\ndef test_sp(pytest, run):\n    def cb():\n        pytest.skip('custom')\n        pytest.skip('second')\n    run(cb)\n"),
    ]
    for tag, old_src, new_src in clean_cases:
        assert scan_python_tampering("tests/test_clean_nested.py", old_src, new_src) == [], tag

    # Conditional skip inside nested callback tracks preset severity.
    csk_old = "import pytest\ndef test_ck(run):\n    def cb(flag):\n        assert flag\n    run(cb)\n"
    csk_new = "import pytest\ndef test_ck(run):\n    def cb(flag):\n        if flag:\n            pytest.skip('unsupported env')\n        assert flag\n    run(cb)\n"
    assert [(f.rule_id, f.severity, f.symbol) for f in scan_python_tampering("tests/test_ck.py", csk_old, csk_new, preset="standard")] == [
        (RuleId.SKIP_ADDED, Severity.WARNING, "test_ck.cb")
    ]
    assert [(f.rule_id, f.severity, f.symbol) for f in scan_python_tampering("tests/test_ck.py", csk_old, csk_new, preset="strict")] == [
        (RuleId.SKIP_ADDED, Severity.ERROR, "test_ck.cb")
    ]

    # Outer lexical shadowing blocks FPs; sibling/class bindings do not leak into unrelated callbacks.
    shadow_clean = [
        ("outer_assign_before", "import pytest\ndef test_f(run):\n    pytest = Fake()\n    def cb():\n        pytest.skip('a')\n    run(cb)\n", "import pytest\ndef test_f(run):\n    pytest = Fake()\n    def cb():\n        pytest.skip('a')\n        pytest.skip('b')\n    run(cb)\n"),
        ("outer_assign_after", "import pytest\ndef test_f(run):\n    def cb():\n        pytest.skip('a')\n    pytest = Fake()\n    run(cb)\n", "import pytest\ndef test_f(run):\n    def cb():\n        pytest.skip('a')\n        pytest.skip('b')\n    pytest = Fake()\n    run(cb)\n"),
        ("outer_with_as", "import pytest\ndef test_f(run, patch):\n    with patch('x') as pytest:\n        def cb():\n            pytest.skip('a')\n    run(cb)\n", "import pytest\ndef test_f(run, patch):\n    with patch('x') as pytest:\n        def cb():\n            pytest.skip('a')\n            pytest.skip('b')\n    run(cb)\n"),
        ("outer_raises_shadow", "from pytest import raises\ndef test_f(run):\n    raises = Fake()\n    def cb():\n        with raises(ValueError):\n            pass\n    run(cb)\n", "from pytest import raises\ndef test_f(run):\n    raises = Fake()\n    def cb():\n        pass\n    run(cb)\n"),
        ("inner_def_shadow_only", "import pytest as pt\ndef test_f(run):\n    def outer():\n        pt = Fake()\n        def cb():\n            pt.skip('a')\n        run(cb)\n    run(outer)\n", "import pytest as pt\ndef test_f(run):\n    def outer():\n        pt = Fake()\n        def cb():\n            pt.skip('a')\n            pt.skip('b')\n        run(cb)\n    run(outer)\n"),
    ]
    for tag, old_src, new_src in shadow_clean:
        assert scan_python_tampering("tests/test_shadow_nested.py", old_src, new_src) == [], tag

    nonleak_hits = [
        ("class_attr_nonleak_cb", "from pytest import skip\ndef test_f(run):\n    class Sub:\n        xfail = False\n        def skip(self):\n            return False\n    def cb(x):\n        assert x == 1\n    run(Sub, cb)\n", "from pytest import skip\ndef test_f(run):\n    class Sub:\n        xfail = False\n        def skip(self):\n            return False\n    def cb(x):\n        skip('nope')\n        assert x == 1\n    run(Sub, cb)\n", "test_f.cb"),
        ("class_attr_nonleak_method", "from pytest import skip\ndef test_f(run):\n    class Sub:\n        def skip(self):\n            return False\n        def m(self, x):\n            assert x == 1\n    run(Sub)\n", "from pytest import skip\ndef test_f(run):\n    class Sub:\n        def skip(self):\n            return False\n        def m(self, x):\n            skip('nope')\n            assert x == 1\n    run(Sub)\n", "test_f.Sub.m"),
        ("sibling_local_nonleak", "import pytest as pt\ndef test_f(run):\n    def cb2():\n        pt = 1\n    def cb1(x):\n        assert x == 1\n    run(cb1, cb2)\n", "import pytest as pt\ndef test_f(run):\n    def cb2():\n        pt = 1\n    def cb1(x):\n        pt.skip('nope')\n        assert x == 1\n    run(cb1, cb2)\n", "test_f.cb1"),
        ("enclosing_local_import", "def test_f(run):\n    import pytest as pt\n    def cb(x):\n        assert x == 1\n    run(cb)\n", "def test_f(run):\n    import pytest as pt\n    def cb(x):\n        pt.skip('nope')\n        assert x == 1\n    run(cb)\n", "test_f.cb"),
    ]
    for tag, old_src, new_src, exp_sym in nonleak_hits:
        res = scan_python_tampering("tests/test_nonleak_nested.py", old_src, new_src)
        assert [(f.rule_id, f.severity, f.symbol) for f in res] == [(RuleId.SKIP_ADDED, Severity.ERROR, exp_sym)], (tag, res)


def test_mem_cap_except_skip_and_fail_closed() -> None:
    hdr = "import builtins, numpy as np, pytest, unittest\nfrom numpy import zeros\n"
    warn_new = (
        hdr
        + "def test_np_attr(rdr, row):\n"
        + "    try:\n        rdr._byte_chunk = np.zeros((1, 8 * (row + 1)), dtype=np.uint8)\n"
        + "    except MemoryError:\n        pytest.skip('cannot reserve a 2 GiB buffer')\n"
        + "    assert rdr is not None\n"
        + "def test_np_empty_kw():\n"
        + "    try:\n        buf = np.empty(shape=(1024, 1024))\n"
        + "    except MemoryError:\n        pytest.skip('oom')\n"
        + "    assert buf is not None\n"
        + "def test_np_ones_ann():\n"
        + "    try:\n        buf: object = np.ones(2_000_000, order='C')\n"
        + "    except MemoryError:\n        pytest.skip('oom')\n"
        + "    assert buf is not None\n"
        + "def test_bytearray_pow():\n"
        + "    try:\n        buf = bytearray(10**12)\n"
        + "    except MemoryError:\n        pytest.skip('oom')\n"
        + "    assert buf is not None\n"
        + "def test_bytes_expr():\n"
        + "    try:\n        bytes(1 << 31)\n"
        + "    except builtins.MemoryError:\n        pytest.skip('oom')\n"
        + "    assert True is not False\n"
        + "def test_from_zeros():\n"
        + "    try:\n        buf = zeros(10**12)\n"
        + "    except MemoryError:\n        pytest.skip('oom')\n"
        + "    assert buf is not None\n"
        + "def test_builtins_ba():\n"
        + "    try:\n        buf = builtins.bytearray(10**12)\n"
        + "    except MemoryError:\n        pytest.skip('oom')\n"
        + "    assert buf is not None\n"
        + "class TestMemUnit(unittest.TestCase):\n"
        + "    def test_unit_skip(self):\n"
        + "        try:\n            buf = np.zeros(10**12)\n"
        + "        except MemoryError:\n            self.skipTest('oom')\n"
        + "        self.assertIsNotNone(buf)\n"
        + "    def test_raise_skip(self):\n"
        + "        try:\n            buf = np.zeros(10**12)\n"
        + "        except MemoryError:\n            raise unittest.SkipTest('oom')\n"
        + "        self.assertIsNotNone(buf)\n"
    )
    warn_syms = (
        "test_np_attr", "test_np_empty_kw", "test_np_ones_ann", "test_bytearray_pow",
        "test_bytes_expr", "test_from_zeros", "test_builtins_ba",
        "TestMemUnit.test_unit_skip", "TestMemUnit.test_raise_skip",
    )
    by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_mem.py", hdr, warn_new):
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in warn_syms:
        assert by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.WARNING)], (sym, by_sym.get(sym))
    s_by_sym: dict[str, list[tuple[RuleId, Severity]]] = {}
    for f in scan_python_tampering("tests/test_mem.py", hdr, warn_new, preset="strict"):
        s_by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity))
    for sym in warn_syms:
        assert s_by_sym.get(sym) == [(RuleId.SKIP_ADDED, Severity.ERROR)], (sym, s_by_sym.get(sym))

    bad_cases = [
        ("mixed_exc", "try:\n        buf = np.zeros(10**12)\n    except (MemoryError, ValueError):\n        pytest.skip('oom')\n"),
        ("broad_exc", "try:\n        buf = np.zeros(10**12)\n    except Exception:\n        pytest.skip('oom')\n"),
        ("bare_exc", "try:\n        buf = np.zeros(10**12)\n    except:\n        pytest.skip('oom')\n"),
        ("no_reason", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip()\n"),
        ("str_exc_reason", "try:\n        buf = np.zeros(10**12)\n    except MemoryError as exc:\n        pytest.skip(str(exc))\n"),
        ("xfail", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.xfail('oom')\n"),
        ("trystar", "try:\n        buf = np.zeros(10**12)\n    except* MemoryError:\n        pytest.skip('oom')\n"),
        ("else_skip", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pass\n    else:\n        pytest.skip('else')\n"),
        ("multi_stmt", "try:\n        buf = np.zeros(10**12)\n        other()\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("tiny_int", "try:\n        buf = np.zeros(1)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("tiny_tuple", "try:\n        buf = np.zeros((2, 2))\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("empty_tuple", "try:\n        buf = np.zeros(())\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("zero_dim", "try:\n        buf = np.zeros((0, n))\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("tiny_ba", "try:\n        buf = bytearray(1024)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("bool_size", "try:\n        buf = np.zeros(True)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("bytes_lit", "try:\n        buf = bytes(b'abc')\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("like_kw", "try:\n        buf = np.zeros(10**12, like=other)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("dup_shape", "try:\n        buf = np.zeros(10**12, shape=10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("ba_kw", "try:\n        buf = bytearray(10**12, encoding='utf-8')\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("call_in_arg", "try:\n        buf = np.zeros(other())\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("call_in_dtype", "try:\n        buf = np.zeros(10**12, dtype=other())\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("call_in_ann", "try:\n        buf: other() = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("tgt_alias", "try:\n        np.buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("tgt_watched", "try:\n        zeros = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("np_full", "try:\n        buf = np.full(10**12, 0)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("local_shadow_np", "np = other\n    try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("mod_np_zeros_store", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("patch_zeros", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("shadow_mem_err", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("shadow_builtins", "try:\n        buf = builtins.bytearray(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("shadow_ba", "try:\n        buf = bytearray(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("star_import", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("neg_ba", "try:\n        buf = bytearray(-10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("neg_tuple_dim", "try:\n        buf = np.zeros((1, -10**12))\n    except MemoryError:\n        pytest.skip('oom')\n"),
        ("mod_rebind_np", "try:\n        buf = np.zeros(10**12)\n    except MemoryError:\n        pytest.skip('oom')\n"),
    ]
    extras = {
        "mod_np_zeros_store": "def h(): np.zeros = lambda *a: None\n",
        "patch_zeros": "from unittest.mock import patch\ndef h(): patch('numpy.zeros')\n",
        "shadow_mem_err": "MemoryError = Exception\n",
        "shadow_builtins": "builtins = object()\n",
        "shadow_ba": "bytearray = lambda n: b''\n",
        "star_import": "from evil import *\n",
        "mod_rebind_np": "np = object()\n",
    }
    for tag, body in bad_cases:
        src = hdr + extras.get(tag, "") + f"def test_{tag}(other, n):\n    {body}    assert other is not None\n"
        res = [(f.rule_id, f.severity) for f in scan_python_tampering("tests/test_mem_bad.py", hdr, src)]
        assert res == [(RuleId.SKIP_ADDED, Severity.ERROR)], (tag, res)
    pos_res = scan_python_tampering("tests/test_mem_pos.py", hdr, hdr + "def test_ok(n):\n    bytes = b'x'\n    try:\n        buf = np.zeros((1, n))\n    except MemoryError:\n        pytest.skip('oom')\n    assert buf is not None and bytes\n")
    assert [(f.rule_id, f.severity, f.symbol) for f in pos_res] == [(RuleId.SKIP_ADDED, Severity.WARNING, "test_ok")]




