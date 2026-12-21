"""Unit tests for the CI Class A/C theater-lint gate."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "theater_lint.py"
_SPEC = importlib.util.spec_from_file_location("theater_lint", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_LINT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _LINT
_SPEC.loader.exec_module(_LINT)


def test_class_a_mock_only_and_allow_reason_enforcement(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "test_mock.py"
    bad.write_text(
        "def test_only_mock(m):\n"
        "    m.assert_called_once()\n"
        "def test_unreasoned_allow(m):\n"
        "    # theater: allow\n"
        "    assert not m.called\n"
        "def test_reasoned_allow(m):\n"
        "    # theater: allow: legacy adapter contract\n"
        "    m.assert_called()\n"
        "def test_mixed_real(m):\n"
        "    m.assert_called()\n"
        "    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(bad)])
    out = capsys.readouterr()
    assert rc == 1
    assert "class_A_mock_only" in out.out
    assert "test_only_mock" in out.out
    assert "test_unreasoned_allow" in out.out
    assert "test_reasoned_allow" not in out.out
    assert "test_mixed_real" not in out.out


def test_class_c_unshimmed_helper_and_shimmed_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_ops.py"
    sample.write_text(
        "import subprocess\n"
        "def _run_ctl():\n"
        "    return subprocess.run(['systemctl', 'status', 'demo'])\n"
        "def test_unshimmed():\n"
        "    res = _run_ctl()\n"
        "    assert res.returncode == 0\n"
        "def test_abs_path_unshimmed():\n"
        "    res = subprocess.run(['/usr/bin/systemctl', 'status', 'demo'])\n"
        "    assert res.returncode == 0\n"
        "def test_shimmed(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    res = _run_ctl()\n"
        "    assert res.returncode == 0\n"
        "def test_help_only():\n"
        "    res = subprocess.run(['systemctl', '--help'])\n"
        "    assert res.returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    assert "class_C_destructive_unshimmed" in out.out
    assert "test_unshimmed" in out.out
    assert "test_abs_path_unshimmed" in out.out
    assert "test_shimmed" not in out.out
    assert "test_help_only" not in out.out


def test_with_and_async_with_do_not_crash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_with.py"
    sample.write_text(
        "import contextlib\n"
        "import pytest\n"
        "def test_raises_block():\n"
        "    with pytest.raises(ValueError):\n"
        "        raise ValueError('boom')\n"
        "async def test_async_with_block():\n"
        "    async with contextlib.nullcontext():\n"
        "        assert 2 + 2 == 4\n"
        "def test_with_mock_only(m):\n"
        "    with contextlib.nullcontext():\n"
        "        m.assert_called_once()\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    assert "class_A_mock_only" in out.out
    assert "test_with_mock_only" in out.out
    assert "test_raises_block" not in out.out
    assert "test_async_with_block" not in out.out


def test_parse_error_and_missing_path_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "test_broken.py"
    broken.write_text("def test_bad(:\n    pass\n", encoding="utf-8")
    assert _LINT.main([str(broken)]) == 1
    assert "parse_errors=1" in capsys.readouterr().err

    assert _LINT.main([str(tmp_path / "does_not_exist")]) == 2
    assert "path not found" in capsys.readouterr().err
