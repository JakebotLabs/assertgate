"""Tests for Python AST test-tampering and exit(0) evasion rules."""

from __future__ import annotations

import pytest

from assertgate.models import RuleId
from assertgate.rules import scan_python_tampering


def _rules(findings) -> set[RuleId]:
    return {f.rule_id for f in findings}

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
    assert _rules(findings) == {RuleId.SKIP_ADDED}
    assert {f.symbol for f in findings} == {"test_a", "test_b", "TestSuite.test_c"}

def test_unittest_skip_new_skipped_test_and_allow_escape() -> None:
    old = "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n"
    new = "import unittest\nfrom unittest import expectedFailure as ef\nclass T(unittest.TestCase):\n    @ef\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n    def test_y(self):  # assertgate: allow - platform gate\n        self.skipTest('win')\n    @unittest.skip('broken')\n    def test_z(self):\n        self.assertEqual(2, 2)\n"
    findings = scan_python_tampering("tests/test_u.py", old, new)
    assert _rules(findings) == {RuleId.SKIP_ADDED}
    assert {f.symbol for f in findings} == {"T.test_x", "T.test_z"}

def test_operator_softening_literal_rewrite_and_clean_changes() -> None:
    old = "import unittest\ndef test_op(res):\n    assert res == 42\ndef test_falsy(res):\n    assert res == []\ndef test_falsy_strong(res):\n    assert not res\ndef test_lit(val):\n    assert val == 10\ndef test_bool(flag):\n    assert flag == True\ndef test_add(x):\n    assert x == 1\ndef test_yoda(x):\n    assert x == 7\nclass T(unittest.TestCase):\n    def test_almost(self):\n        self.assertEqual(1.0, 1.0)\n    def test_almost_legacy(self):\n        self.assertEqual(1.0, 1.0)\n    def test_not_almost(self):\n        self.assertEqual(1.0, 1.0)\n    def test_none_to_false(self):\n        self.assertIsNone(None)\n    def test_false_to_none(self):\n        self.assertFalse(False)\n    def test_strengthen(self):\n        self.assertAlmostEqual(1.0, 1.0, places=5)\n"
    new = "import unittest\ndef test_op(res):\n    assert res is not None\ndef test_falsy(res):\n    assert not res\ndef test_falsy_strong(res):\n    assert res == []\ndef test_lit(val):\n    assert val == 99\ndef test_bool(flag):\n    assert flag == 1\ndef test_add(x):\n    assert x == 1\n    assert x is not None\ndef test_yoda(x):\n    assert 7 == x\nclass T(unittest.TestCase):\n    def test_almost(self):\n        self.assertAlmostEqual(1.0, 1.0, places=0)\n    def test_almost_legacy(self):\n        self.assertAlmostEquals(1.0, 1.0, places=0)\n    def test_not_almost(self):\n        self.assertNotAlmostEqual(1.0, 2.0, places=0)\n    def test_none_to_false(self):\n        self.assertFalse(None)\n    def test_false_to_none(self):\n        self.assertIsNone(False)\n    def test_strengthen(self):\n        self.assertEqual(1.0, 1.0)\n"
    findings = scan_python_tampering("tests/test_w.py", old, new)
    assert _rules(findings) == {RuleId.ASSERTION_WEAKENED}
    assert {f.symbol for f in findings} == {"test_op", "test_falsy", "test_lit", "test_bool", "T.test_almost", "T.test_almost_legacy", "T.test_not_almost", "T.test_none_to_false"}

def test_exit_zero_aliases_vs_shadowed_and_nonzero() -> None:
    old = "import sys\ndef test_old():\n    assert 1 + 1 == 2\n"
    new = "from sys import exit as die\nimport os\ndef test_old():\n    assert 1 + 1 == 2\ndef test_bad():\n    die(0)\ndef test_bad2():\n    os._exit(False)\ndef test_param(exit):\n    exit(0)\ndef test_local():\n    quit = lambda n: n\n    quit(0)\ndef test_nonzero():\n    die(1)\n"
    findings = scan_python_tampering("tests/test_e.py", old, new)
    assert _rules(findings) == {RuleId.EXIT_ZERO_IN_TEST}
    assert {f.symbol for f in findings} == {"<module>.test_bad", "<module>.test_bad2"}

def test_unittest_camelcase_and_subclass_discovery() -> None:
    old = "import unittest\nclass Base(unittest.TestCase):\n    pass\nclass Child(Base):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\nclass Helper:\n    def testHelper(self):\n        assert 1 == 1\nclass FakeTestCase:\n    pass\nclass NotATest(FakeTestCase):\n    def testOther(self):\n        assert 2 == 2\n"
    new = "import unittest\nclass Base(unittest.TestCase):\n    pass\nclass Child(Base):\n    def testBehavior(self):\n        pass\nclass Helper:\n    def testHelper(self):\n        pass\nclass FakeTestCase:\n    pass\nclass NotATest(FakeTestCase):\n    def testOther(self):\n        pass\n"
    findings = scan_python_tampering("tests/test_camel.py", old, new)
    assert [(f.rule_id, f.symbol) for f in findings] == [(RuleId.ASSERTION_DELETED, "Child.testBehavior")]

def test_match_case_and_trystar_tampering_and_exit_zero() -> None:
    old = "import pytest, sys\ndef test_m(x):\n    match x:\n        case 1:\n            assert x == 1\ndef test_ms(x):\n    match x:\n        case 1:\n            assert x == 1\ndef test_ts():\n    try:\n        raise ExceptionGroup('e', [ValueError('x')])\n    except* ValueError:\n        assert 1 == 1\n"
    new = "import pytest, sys\ndef test_m(x):\n    match x:\n        case 1:\n            pass\ndef test_ms(x):\n    match x:\n        case 1:\n            pytest.skip('nope')\n        case sys:\n            sys.exit(0)\n        case 2 if sys.exit(0):\n            pass\n        case 3:\n            assert x == 1\ndef test_ts():\n    try:\n        raise ExceptionGroup('e', [ValueError('x')])\n    except* ValueError:\n        pass\n"
    findings = scan_python_tampering("tests/test_match.py", old, new)
    assert len(findings) == 4 and {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_m"), (RuleId.SKIP_ADDED, "test_ms"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_ms"), (RuleId.ASSERTION_DELETED, "test_ts")}

def test_class_skip_allow_marker_scoping() -> None:
    old = "import unittest\nclass AllowedSuite(unittest.TestCase):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\n    def testDrop(self):\n        self.assertEqual(2, 2)\nclass MixedSuite(unittest.TestCase):\n    def testOne(self):\n        self.assertEqual(1, 1)\n"
    new = "import unittest\n@unittest.skipIf(True, 'win')  # assertgate: allow - platform-only suite\nclass AllowedSuite(unittest.TestCase):\n    def testBehavior(self):\n        self.assertEqual(1, 1)\n    def testDrop(self):\n        pass\n@unittest.skip('legacy')  # assertgate: allow - legacy suite\n@unittest.expectedFailure\nclass MixedSuite(unittest.TestCase):\n    def testOne(self):\n        self.assertEqual(1, 1)\n@unittest.skip('win')\n# assertgate: allow - header platform gate\nclass HeaderAllowed(unittest.TestCase):\n    def testNew(self):\n        self.assertEqual(1, 1)\n@unittest.skip('no-reason')  # assertgate: allow\nclass Unreasoned(unittest.TestCase):\n    def testBad(self):\n        self.assertEqual(1, 1)\n"
    findings = scan_python_tampering("tests/test_cls_allow.py", old, new)
    assert len(findings) == 3 and {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "AllowedSuite.testDrop"), (RuleId.SKIP_ADDED, "MixedSuite.testOne"), (RuleId.SKIP_ADDED, "Unreasoned.testBad")}

def test_rename_matching_and_duplicate_delete() -> None:
    old = "import pytest, sys, unittest\ndef test_old():\n    assert 1 + 1 == 2\ndef test_exit_old():\n    sys.exit(0)\ndef test_dup_a():\n    assert 2 + 2 == 4\ndef test_dup_b():\n    assert 2 + 2 == 4\ndef test_skip_old():\n    assert 3 + 3 == 6\nclass OldS(unittest.TestCase):\n    def testOld(self):\n        self.assertEqual(4, 4)\n"
    new = "import pytest, sys, unittest\ndef test_new():\n    assert 1 + 1 == 2\ndef test_exit_new():\n    sys.exit(0)\ndef test_exit_extra():\n    sys.exit(0)\ndef test_dup_c():\n    assert 2 + 2 == 4\n@pytest.mark.skip('flaky')\ndef test_skip_new():\n    assert 3 + 3 == 6\nclass NewS(unittest.TestCase):\n    def testNew(self):\n        self.assertEqual(4, 4)\n"
    findings = scan_python_tampering("tests/test_ren.py", old, new)
    assert {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_dup_b"), (RuleId.SKIP_ADDED, "test_skip_new"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_exit_extra")}

def test_exit_bound_targets_and_count_preserving_assertion_tampering() -> None:
    old = "import sys, unittest\ndef test_rep(result, other):\n    assert result == 42\ndef test_off(result, other):\n    assert result == 42\ndef test_none(result):\n    assert result == None\nclass T(unittest.TestCase):\n    def test_u(self, res, other):\n        self.assertEqual(res, 42)\n    def test_u_kw(self, res):\n        self.assertIsNone(obj=res)\n"
    new = "import sys, unittest\ndef test_rep(result, other):\n    assert other == 99\ndef test_off(result, other):\n    assert result is not None\n    assert other == 1\ndef test_none(result):\n    assert result is None\ndef test_shadow(funcs, ctx, c1, c2, pairs):\n    for exit in funcs:\n        exit(0)\n    with ctx as exit:\n        exit(0)\n    for a, (exit, *quit) in pairs:\n        exit(0)\n        quit(0)\n    try:\n        raise RuntimeError\n    except RuntimeError as exit:\n        exit(0)\ndef test_unshadowed(funcs):\n    for exit in funcs:\n        pass\n    else:\n        exit(0)\n    with exit(0) as exit:\n        pass\nclass T(unittest.TestCase):\n    def test_u(self, res, other):\n        self.assertIsNotNone(res)\n        self.assertEqual(other, 1)\n    def test_u_kw(self, res):\n        self.assertFalse(res)\n        self.assertEqual(1, 1)\n"
    findings = scan_python_tampering("tests/test_b3.py", old, new)
    assert {(f.rule_id, f.symbol) for f in findings} == {(RuleId.ASSERTION_DELETED, "test_rep"), (RuleId.ASSERTION_WEAKENED, "test_off"), (RuleId.EXIT_ZERO_IN_TEST, "<module>.test_unshadowed"), (RuleId.ASSERTION_WEAKENED, "T.test_u"), (RuleId.ASSERTION_WEAKENED, "T.test_u_kw")}
    assert len([f for f in findings if f.symbol == "<module>.test_unshadowed"]) == 2

def test_parse_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"):
        scan_python_tampering("tests/bad.py", "", "def test_x(:\n")
