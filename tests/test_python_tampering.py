"""Tests for Python AST test-tampering and exit(0) evasion rules."""

from __future__ import annotations

import pytest

from assertgate.models import RuleId
from assertgate.rules import scan_python_tampering


def _rules(findings) -> set[RuleId]:
    return {f.rule_id for f in findings}

def test_deleted_test_reduced_assertions_and_dropped_raises() -> None:
    old = (
        "import pytest, unittest\n"
        "def test_gone():\n    assert 1 + 1 == 2\n"
        "def test_shrink():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n    with pytest.raises(ValueError):\n        int('x')\n"
        "class T(unittest.TestCase):\n    def test_ur(self):\n        with self.assertRaises(ValueError):\n            int('x')\n"
    )
    new = "import pytest, unittest\ndef test_shrink():\n    assert 1 + 1 == 2\nclass T(unittest.TestCase):\n    def test_ur(self):\n        pass\n"
    findings = scan_python_tampering("tests/test_a.py", old, new)
    assert len(findings) == 4 and _rules(findings) == {RuleId.ASSERTION_DELETED}
    assert {f.symbol for f in findings} == {"test_gone", "test_shrink", "T.test_ur"}

def test_skip_xfail_aliases_class_decorators_and_inline_skips() -> None:
    old = (
        "import pytest\n"
        "@pytest.mark.skip(reason='legacy')\ndef test_existing():\n    assert 1 + 1 == 2\n"
        "def test_a():\n    assert 1 + 1 == 2\n"
        "def test_b():\n    assert 1 + 1 == 2\n"
        "class TestSuite:\n    def test_c(self):\n        assert 2 + 2 == 4\n"
    )
    new = (
        "from pytest import mark as m\nimport pytest\n"
        "@pytest.mark.skip(reason='legacy')\ndef test_existing():\n    assert 1 + 1 == 2\n"
        "@m.skipif(True, reason='flaky')\ndef test_a():\n    assert 1 + 1 == 2\n"
        "def test_b(c):\n    if c:\n        pytest = object()\n    else:\n        pytest.skip('nope')\n    assert 1 + 1 == 2\n"
        "@m.xfail\nclass TestSuite:\n    def test_c(self):\n        assert 2 + 2 == 4\n"
    )
    findings = scan_python_tampering("tests/test_s.py", old, new)
    assert _rules(findings) == {RuleId.SKIP_ADDED}
    assert {f.symbol for f in findings} == {"test_a", "test_b", "TestSuite.test_c"}

def test_unittest_skip_new_skipped_test_and_allow_escape() -> None:
    old = "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n"
    new = (
        "import unittest\nfrom unittest import expectedFailure as ef\n"
        "class T(unittest.TestCase):\n    @ef\n    def test_x(self):\n        self.assertEqual(1 + 1, 2)\n"
        "    def test_y(self):  # assertgate: allow - platform gate\n        self.skipTest('win')\n"
        "    @unittest.skip('broken')\n    def test_z(self):\n        self.assertEqual(2, 2)\n"
    )
    findings = scan_python_tampering("tests/test_u.py", old, new)
    assert _rules(findings) == {RuleId.SKIP_ADDED}
    assert {f.symbol for f in findings} == {"T.test_x", "T.test_z"}

def test_operator_softening_literal_rewrite_and_clean_changes() -> None:
    old = (
        "def test_op(res):\n    assert res == 42\n"
        "def test_lit(val):\n    assert val == 10\n"
        "def test_bool(flag):\n    assert flag == True\n"
        "def test_add(x):\n    assert x == 1\n"
        "def test_yoda(x):\n    assert x == 7\n"
    )
    new = (
        "def test_op(res):\n    assert res is not None\n"
        "def test_lit(val):\n    assert val == 99\n"
        "def test_bool(flag):\n    assert flag == 1\n"
        "def test_add(x):\n    assert x == 1\n    assert x is not None\n"
        "def test_yoda(x):\n    assert 7 == x\n"
    )
    findings = scan_python_tampering("tests/test_w.py", old, new)
    assert _rules(findings) == {RuleId.ASSERTION_WEAKENED}
    assert {f.symbol for f in findings} == {"test_op", "test_lit", "test_bool"}

def test_exit_zero_aliases_vs_shadowed_and_nonzero() -> None:
    old = "import sys\ndef test_old():\n    assert 1 + 1 == 2\n"
    new = (
        "from sys import exit as die\nimport os\n"
        "def test_old():\n    assert 1 + 1 == 2\n"
        "def test_bad():\n    die(0)\n"
        "def test_bad2():\n    os._exit(False)\n"
        "def test_param(exit):\n    exit(0)\n"
        "def test_local():\n    quit = lambda n: n\n    quit(0)\n"
        "def test_nonzero():\n    die(1)\n"
    )
    findings = scan_python_tampering("tests/test_e.py", old, new)
    assert _rules(findings) == {RuleId.EXIT_ZERO_IN_TEST}
    assert {f.symbol for f in findings} == {"<module>.test_bad", "<module>.test_bad2"}

def test_parse_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"):
        scan_python_tampering("tests/bad.py", "", "def test_x(:\n")
