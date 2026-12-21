"""Tests for Python AST theater, hollow, SUT mock, destructive, and allow rules."""

from __future__ import annotations

import pytest

from assertgate.models import RuleId, ScanReport
from assertgate.rules import scan_python_theater


def _rules(findings) -> set[RuleId]:
    return {f.rule_id for f in findings}

def test_mock_only_hollow_and_sut_mocking() -> None:
    src = (
        "from unittest.mock import patch\n"
        "@patch('pkg.parse_row')\n"
        "def test_parse_row(mock_fn):\n"
        "    mock_fn('a')\n"
        "    assert 1 == mock_fn.call_count\n"
        "def test_hollow():\n"
        "    assert True\n"
        "    assert 1 == 1\n"
        "    assert get_value() == get_value()\n"
    )
    findings = scan_python_theater("tests/test_pkg.py", src)
    assert _rules(findings) == {RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION, RuleId.SUT_MOCKING}
    assert sum(1 for f in findings if f.rule_id == RuleId.HOLLOW_ASSERTION) == 2
    assert ScanReport(findings=findings, files_scanned=1).has_errors is True

def test_nested_called_vs_uncalled_asserts() -> None:
    uncalled = "def test_u(m):\n    def dead():\n        assert 1 == 2\n    m.assert_called_once()\n"
    called = "def test_c(m):\n    def check():\n        assert 1 + 1 == 2\n    check()\n    m.assert_called_once()\n"
    assert _rules(scan_python_theater("tests/test_n.py", uncalled)) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_python_theater("tests/test_n.py", called) == []

def test_real_unittest_pytest_raises_and_collaborator_patch_are_clean() -> None:
    src = (
        "import pytest, unittest\nfrom unittest.mock import patch\n"
        "@patch('pkg.http_client')\n"
        "def test_parse_row(mock_http):\n"
        "    mock_http.assert_called_once()\n"
        "    with pytest.raises(ValueError):\n        int('x')\n"
        "class TestCase(unittest.TestCase):\n"
        "    def test_val(self, m):\n"
        "        m.assert_called()\n        self.assertEqual(2 + 2, 4)\n"
    )
    assert scan_python_theater("tests/test_ok.py", src) == []

def test_allow_markers_reasoned_vs_unreasoned() -> None:
    reasoned = "def test_ok(m):  # theater: allow - verifies callback contract\n    m.assert_called_once()\n"
    unreasoned = "def test_bad(m):  # assertgate: allow\n    m.assert_called_once()\n"
    placeholder = "def test_p(m):\n    'theater: allow: todo'\n    m.assert_called_once()\n"
    assert scan_python_theater("tests/test_a.py", reasoned) == []
    assert _rules(scan_python_theater("tests/test_b.py", unreasoned)) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_python_theater("tests/test_p.py", placeholder)) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}

def test_destructive_unshimmed_var_shim_unrelated_tmp_and_help() -> None:
    bad = "from subprocess import run as sp_run\ndef test_unit(tmp_path):\n    (tmp_path / 'cfg').write_text('x')\n    sp_run(['systemctl', 'stop', 'x'])\n"
    safe = "import subprocess\ndef test_help():\n    subprocess.run(['systemctl', '--help'])\n"
    shimmed = "import subprocess\ndef test_shim(tmp_path):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    subprocess.run(['systemctl', 'status'])\n"
    assert _rules(scan_python_theater("tests/test_ops.py", bad)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    assert scan_python_theater("tests/test_ops.py", safe) == []
    assert scan_python_theater("tests/test_ops.py", shimmed) == []

def test_syntax_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"):
        scan_python_theater("tests/broken.py", "def broken(:\n")
