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


def test_class_c_variable_held_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_var_ops.py"
    sample.write_text(
        "import subprocess\n"
        "CTL_BIN = '/usr/bin/systemctl'\n"
        "def _run_var_helper():\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    return subprocess.run(cmd)\n"
        "def _exec(argv):\n"
        "    return subprocess.run(argv)\n"
        "def _run_concat():\n"
        "    exe = [CTL_BIN]\n"
        "    args = ['status']\n"
        "    return subprocess.run(exe + args)\n"
        "def test_helper_local_var():\n"
        "    assert _run_var_helper().returncode == 0\n"
        "def test_helper_local_var_with_unrelated_tmp_path(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    assert _run_var_helper().returncode == 0\n"
        "def test_passed_var_to_helper(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_module_const_concat():\n"
        "    assert _run_concat().returncode == 0\n"
        "def test_branch_help_cannot_mask_restart(flag):\n"
        "    cmd = ['/usr/bin/systemctl', '--help']\n"
        "    if flag:\n"
        "        cmd = ['/usr/bin/systemctl', 'restart', 'demo']\n"
        "    assert subprocess.run(cmd).returncode == 0\n"
        "def test_help_var_then_restart_var():\n"
        "    cmd = ['/usr/bin/systemctl', '--help']\n"
        "    assert subprocess.run(cmd).returncode == 0\n"
        "    cmd = ['/usr/bin/systemctl', 'restart', 'demo']\n"
        "    assert subprocess.run(cmd).returncode == 0\n"
        "def test_shell_true_var():\n"
        "    cmd = '/usr/bin/systemctl status demo'\n"
        "    assert subprocess.run(cmd, shell=True).returncode == 0\n"
        "def test_help_var_only():\n"
        "    cmd = ['/usr/bin/systemctl', '--help']\n"
        "    assert subprocess.run(cmd).returncode == 0\n"
        "def test_shimmed_var_cmd(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert subprocess.run(cmd).returncode == 0\n"
        "def test_mixed_help_and_bad_helper():\n"
        "    assert _exec(['/usr/bin/systemctl', '--help']).returncode == 0\n"
        "    assert _exec(['/usr/bin/systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_append_force_on_help():\n"
        "    cmd = ['/usr/bin/systemctl', '--help']\n"
        "    cmd.append('--force')\n"
        "    assert subprocess.run(cmd).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_helper_local_var",
        "test_helper_local_var_with_unrelated_tmp_path",
        "test_passed_var_to_helper",
        "test_module_const_concat",
        "test_branch_help_cannot_mask_restart",
        "test_help_var_then_restart_var",
        "test_shell_true_var",
        "test_mixed_help_and_bad_helper",
        "test_append_force_on_help",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    assert "test_help_var_only" not in out.out
    assert "test_shimmed_var_cmd" not in out.out


def test_class_c_same_name_helper_param(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_same_name.py"
    sample.write_text(
        "import subprocess\n"
        "cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "def _exec(cmd):\n"
        "    return subprocess.run(cmd)\n"
        "def _outer(cmd):\n"
        "    return _exec(cmd)\n"
        "def _exec_append(cmd):\n"
        "    cmd = cmd + ['--no-pager']\n"
        "    return subprocess.run(cmd)\n"
        "def test_same_name_direct():\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_same_name_unrelated_tmp_path(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_same_name_multihop():\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _outer(cmd).returncode == 0\n"
        "def test_same_name_kwarg():\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec(cmd=cmd).returncode == 0\n"
        "def test_same_name_helper_reassign():\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec_append(cmd).returncode == 0\n"
        "def test_same_name_module_global():\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_same_name_shadow_safe():\n"
        "    cmd = ['/usr/bin/echo', 'safe']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_same_name_help_only():\n"
        "    cmd = ['/usr/bin/systemctl', '--help']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_same_name_shimmed(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    cmd = ['/usr/bin/systemctl', 'status', 'demo']\n"
        "    assert _exec(cmd).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_same_name_direct",
        "test_same_name_unrelated_tmp_path",
        "test_same_name_multihop",
        "test_same_name_kwarg",
        "test_same_name_helper_reassign",
        "test_same_name_module_global",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    for safe_fn in ("test_same_name_shadow_safe", "test_same_name_help_only", "test_same_name_shimmed"):
        assert safe_fn not in out.out


def test_class_c_subprocess_import_forms(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    direct = tmp_path / "test_direct_import.py"
    direct.write_text(
        "from subprocess import Popen, run, run as exec_cmd\n"
        "def test_direct_run_unshimmed():\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_direct_run_with_unrelated_tmp_path(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_direct_run_cwd_tmp_path_is_not_shim(tmp_path):\n"
        "    assert run(\n"
        "        ['systemctl', 'restart', 'demo'],\n"
        "        cwd=tmp_path,\n"
        "    ).returncode == 0\n"
        "def test_direct_run_help_cannot_mask_restart(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    assert run(['systemctl', '--help']).returncode == 0\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_aliased_run_unshimmed():\n"
        "    assert exec_cmd(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_direct_popen_unshimmed():\n"
        "    assert Popen(['systemctl', 'restart', 'demo']).wait() == 0\n"
        "def test_direct_run_shimmed(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_direct_run_help_only():\n"
        "    assert run(['systemctl', '--help']).returncode == 0\n"
        "def test_param_shadows_direct_run(run):\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_reimport_shadows_direct_run():\n"
        "    from custom_runner import run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(direct)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_direct_run_unshimmed",
        "test_direct_run_with_unrelated_tmp_path",
        "test_direct_run_cwd_tmp_path_is_not_shim",
        "test_direct_run_help_cannot_mask_restart",
        "test_aliased_run_unshimmed",
        "test_direct_popen_unshimmed",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    for safe_fn in (
        "test_direct_run_shimmed",
        "test_direct_run_help_only",
        "test_param_shadows_direct_run",
        "test_reimport_shadows_direct_run",
    ):
        assert safe_fn not in out.out

    aliased = tmp_path / "test_aliased_import.py"
    aliased.write_text(
        "import subprocess as sp\n"
        "def _exec(cmd):\n"
        "    return sp.run(cmd)\n"
        "def test_alias_unshimmed():\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_alias_with_unrelated_tmp_path(tmp_path):\n"
        "    (tmp_path / 'note.txt').write_text('ok')\n"
        "    assert sp.check_output(['systemctl', 'restart', 'demo']) == b''\n"
        "def test_alias_helper_var():\n"
        "    cmd = ['/usr/bin/systemctl', 'restart', 'demo']\n"
        "    assert _exec(cmd).returncode == 0\n"
        "def test_alias_shimmed(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_alias_shadowed_by_other_import():\n"
        "    import other as sp\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(aliased)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in ("test_alias_unshimmed", "test_alias_with_unrelated_tmp_path", "test_alias_helper_var"):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    for safe_fn in ("test_alias_shimmed", "test_alias_shadowed_by_other_import"):
        assert safe_fn not in out.out

    local_and_star = tmp_path / "test_local_and_star.py"
    local_and_star.write_text(
        "def test_local_direct_import():\n"
        "    from subprocess import run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_local_alias_import():\n"
        "    import subprocess as sp\n"
        "    assert sp.call(['systemctl', 'restart', 'demo']) == 0\n"
        "def test_conditional_local_import(flag):\n"
        "    if flag:\n"
        "        from subprocess import run\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    assert True\n"
        "def test_unrelated_run_without_import():\n"
        "    def run(cmd):\n"
        "        return cmd\n"
        "    assert run(['systemctl', 'restart', 'demo'])[0] == 'systemctl'\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(local_and_star)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in ("test_local_direct_import", "test_local_alias_import", "test_conditional_local_import"):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    assert "test_unrelated_run_without_import" not in out.out

    star = tmp_path / "test_star_import.py"
    star.write_text(
        "from subprocess import *\n"
        "def test_star_check_call():\n"
        "    assert check_call(['systemctl', 'restart', 'demo']) == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(star)])
    out = capsys.readouterr()
    assert rc == 1
    assert "class_C_destructive_unshimmed] test_star_check_call" in out.out


def test_class_c_subprocess_assignment_shadowing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_shadowing.py"
    sample.write_text(
        "import subprocess\n"
        "import subprocess as sp\n"
        "from subprocess import run\n"
        "def _helper():\n"
        "    return run(['systemctl', 'restart', 'demo'])\n"
        "def test_shadow_run_safe(fake_run):\n"
        "    run = fake_run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_sp_safe(fake_mod):\n"
        "    sp = fake_mod\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_subprocess_safe(fake_mod):\n"
        "    subprocess = fake_mod\n"
        "    assert subprocess.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_annassign_unpack_and_blocks(fake_run, runners, ctx):\n"
        "    run: object = fake_run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    sp, _other = fake_run, 1\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    for run in runners:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    with ctx() as run:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    try:\n"
        "        pass\n"
        "    except Exception as run:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_both_branches_safe(flag, fake_a, fake_b):\n"
        "    if flag:\n"
        "        run = fake_a\n"
        "    else:\n"
        "        run = fake_b\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_in_if_body_only_safe(flag, fake_run):\n"
        "    if flag:\n"
        "        run = fake_run\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    assert True\n"
        "def test_shadow_del_and_augassign_safe():\n"
        "    del run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    sp += 1\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_local_does_not_hide_helper(fake_run):\n"
        "    run = fake_run\n"
        "    assert _helper().returncode == 0\n"
        "def test_rhs_before_shadow_still_flags():\n"
        "    run = run(['systemctl', 'restart', 'demo'])\n"
        "    assert run.returncode == 0\n"
        "def test_conditional_shadow_still_flags(flag, fake_run):\n"
        "    if flag:\n"
        "        run = fake_run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_rebind_to_subprocess_still_flags():\n"
        "    run = subprocess.run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    sp = sp\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_reimport_after_shadow_still_flags(fake_run):\n"
        "    run = fake_run\n"
        "    from subprocess import run\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_bare_annotation_and_attr_assign_still_flag(obj, d):\n"
        "    run: object\n"
        "    obj.run = lambda cmd: None\n"
        "    d[run] = 1\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_alias_saved_before_shadow_still_flags(fake_run):\n"
        "    saved = run\n"
        "    run = fake_run\n"
        "    assert saved(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for safe_fn in (
        "test_shadow_run_safe",
        "test_shadow_sp_safe",
        "test_shadow_subprocess_safe",
        "test_shadow_annassign_unpack_and_blocks",
        "test_shadow_both_branches_safe",
        "test_shadow_in_if_body_only_safe",
        "test_shadow_del_and_augassign_safe",
    ):
        assert safe_fn not in out.out
    for bad_fn in (
        "test_shadow_local_does_not_hide_helper",
        "test_rhs_before_shadow_still_flags",
        "test_conditional_shadow_still_flags",
        "test_rebind_to_subprocess_still_flags",
        "test_reimport_after_shadow_still_flags",
        "test_bare_annotation_and_attr_assign_still_flag",
        "test_alias_saved_before_shadow_still_flags",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out

    mod_shadow = tmp_path / "test_mod_shadow.py"
    mod_shadow.write_text(
        "from subprocess import run\n"
        "import subprocess as sp\n"
        "run = lambda cmd: type('R', (), {'returncode': 0})()\n"
        "sp = object()\n"
        "def test_module_level_shadow_safe():\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    assert sp.run(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(mod_shadow)])
    out = capsys.readouterr()
    assert rc == 0
    assert out.out == ""


def test_class_c_try_handler_raise_point_shadowing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_try_shadow.py"
    sample.write_text(
        "from subprocess import run\n"
        "def _boom():\n"
        "    raise RuntimeError('boom')\n"
        "def test_shadow_before_raise_safe(fake_run):\n"
        "    try:\n"
        "        run = fake_run\n"
        "        _boom()\n"
        "    except RuntimeError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_lambda_shadow_before_raise_safe():\n"
        "    try:\n"
        "        run = lambda cmd: type('R', (), {'returncode': 0})()\n"
        "        raise ValueError('x')\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_before_raise_finally_safe(fake_run):\n"
        "    try:\n"
        "        run = fake_run\n"
        "        _boom()\n"
        "    except RuntimeError:\n"
        "        pass\n"
        "    finally:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadow_before_raise_after_try_safe(fake_run):\n"
        "    try:\n"
        "        run = fake_run\n"
        "        _boom()\n"
        "    except RuntimeError:\n"
        "        return\n"
        "    assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_raise_before_shadow_flags(fake_run):\n"
        "    try:\n"
        "        _boom()\n"
        "        run = fake_run\n"
        "    except RuntimeError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_raising_rhs_before_handler_flags():\n"
        "    try:\n"
        "        run = _boom()\n"
        "    except RuntimeError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_branch_only_shadow_in_try_flags(flag, fake_run):\n"
        "    try:\n"
        "        if flag:\n"
        "            run = fake_run\n"
        "        _boom()\n"
        "    except RuntimeError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_handlers_do_not_leak_shadow_or_import(fake_run):\n"
        "    try:\n"
        "        _boom()\n"
        "    except ValueError as run:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    except RuntimeError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_after_handler_param_shadow_clears_or_flags(fake_run):\n"
        "    try:\n"
        "        run = fake_run\n"
        "        _boom()\n"
        "    except RuntimeError:\n"
        "        from subprocess import run\n"
        "        return\n"
        "    finally:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_unbound_rhs_may_raise_nameerror_flags():\n"
        "    try:\n"
        "        run = missing_fake\n"
        "    except NameError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for safe_fn in (
        "test_shadow_before_raise_safe",
        "test_lambda_shadow_before_raise_safe",
        "test_shadow_before_raise_finally_safe",
        "test_shadow_before_raise_after_try_safe",
    ):
        assert safe_fn not in out.out
    for bad_fn in (
        "test_raise_before_shadow_flags",
        "test_raising_rhs_before_handler_flags",
        "test_branch_only_shadow_in_try_flags",
        "test_handlers_do_not_leak_shadow_or_import",
        "test_after_handler_param_shadow_clears_or_flags",
        "test_unbound_rhs_may_raise_nameerror_flags",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out


def test_class_c_class_helper_methods(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_class_helpers.py"
    sample.write_text(
        "import subprocess\n"
        "class TestBase:\n"
        "    def _base_restart(self):\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    def _override_exec(self, cmd):\n"
        "        return subprocess.run(cmd)\n"
        "    def _call_exec(self, cmd):\n"
        "        return self._override_exec(cmd)\n"
        "class TestOps(TestBase):\n"
        "    def _restart(self):\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    def _exec(self, cmd):\n"
        "        return subprocess.run(cmd)\n"
        "    @staticmethod\n"
        "    def _static_exec(cmd):\n"
        "        return subprocess.run(cmd)\n"
        "    @classmethod\n"
        "    def _cls_exec(cls, cmd):\n"
        "        return subprocess.run(cmd)\n"
        "    def _chain(self):\n"
        "        return self._exec(['systemctl', 'restart', 'demo'])\n"
        "    def test_self_helper_unshimmed(self):\n"
        "        assert self._restart().returncode == 0\n"
        "    def test_self_helper_arg_forwarding(self):\n"
        "        cmd = ['/usr/bin/systemctl', 'restart', 'demo']\n"
        "        assert self._exec(cmd).returncode == 0\n"
        "    def test_self_helper_multihop(self):\n"
        "        assert self._chain().returncode == 0\n"
        "    def test_staticmethod_unshimmed(self):\n"
        "        assert self._static_exec(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    def test_classmethod_unshimmed(self):\n"
        "        assert TestOps._cls_exec(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    def test_unbound_class_call_unshimmed(self):\n"
        "        assert TestOps._exec(self, ['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    def test_inherited_helper_unshimmed(self):\n"
        "        assert self._base_restart().returncode == 0\n"
        "    def test_super_helper_unshimmed(self):\n"
        "        assert super()._base_restart().returncode == 0\n"
        "    def test_self_helper_shimmed(self, tmp_path):\n"
        "        shim = tmp_path / 'systemctl'\n"
        "        shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "        assert self._restart().returncode == 0\n"
        "    def test_self_helper_safe_arg(self):\n"
        "        assert self._exec(['/usr/bin/echo', 'ok']).returncode == 0\n"
        "    def test_self_helper_help_only(self):\n"
        "        assert self._exec(['systemctl', '--help']).returncode == 0\n"
        "    def test_other_receiver_safe(self, other):\n"
        "        assert other._restart().returncode == 0\n"
        "    def test_shadowed_self_safe(self, fake):\n"
        "        self = fake\n"
        "        assert self._restart().returncode == 0\n"
        "class TestOverrideSafe(TestBase):\n"
        "    def _override_exec(self, cmd):\n"
        "        return type('R', (), {'returncode': 0})()\n"
        "    def test_override_safe(self):\n"
        "        assert self._call_exec(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "    def test_unrelated_class_no_leak(self):\n"
        "        assert self._restart().returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_self_helper_unshimmed",
        "test_self_helper_arg_forwarding",
        "test_self_helper_multihop",
        "test_staticmethod_unshimmed",
        "test_classmethod_unshimmed",
        "test_unbound_class_call_unshimmed",
        "test_inherited_helper_unshimmed",
        "test_super_helper_unshimmed",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    for safe_fn in (
        "test_self_helper_shimmed",
        "test_self_helper_safe_arg",
        "test_self_helper_help_only",
        "test_other_receiver_safe",
        "test_shadowed_self_safe",
        "test_override_safe",
        "test_unrelated_class_no_leak",
    ):
        assert safe_fn not in out.out


def test_class_c_try_handler_typed_exceptions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_try_typed.py"
    sample.write_text(
        "from subprocess import run\n"
        "def test_const_arith_before_shadow_valueerror_safe(fake_run):\n"
        "    try:\n"
        "        x = 1 + 2\n"
        "        y = x * 3\n"
        "        run = fake_run\n"
        "        raise ValueError('boom')\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_zero_div_before_shadow_valueerror_safe(fake_run):\n"
        "    try:\n"
        "        _ = 1 / 0\n"
        "        run = fake_run\n"
        "        raise ValueError('boom')\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_zero_div_before_shadow_caught_flags(fake_run):\n"
        "    try:\n"
        "        _ = 1 / 0\n"
        "        run = fake_run\n"
        "    except ZeroDivisionError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_zero_div_before_shadow_arith_flags(fake_run):\n"
        "    try:\n"
        "        _ = 1 / 0\n"
        "        run = fake_run\n"
        "    except ArithmeticError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_zero_div_before_shadow_finally_flags(fake_run):\n"
        "    try:\n"
        "        _ = 1 / 0\n"
        "        run = fake_run\n"
        "    except ValueError:\n"
        "        return\n"
        "    finally:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_raise_keyerror_does_not_hit_valueerror_safe(fake_run):\n"
        "    try:\n"
        "        if fake_run:\n"
        "            raise KeyError('k')\n"
        "        run = fake_run\n"
        "        raise ValueError('v')\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_shadowed_exception_name_stays_conservative(fake_run):\n"
        "    ValueError = ZeroDivisionError\n"
        "    try:\n"
        "        _ = 1 / 0\n"
        "        run = fake_run\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_unbound_name_skips_valueerror_safe(fake_run):\n"
        "    try:\n"
        "        run = missing_fake\n"
        "        run = fake_run\n"
        "        raise ValueError('v')\n"
        "    except ValueError:\n"
        "        assert run(['systemctl', 'restart', 'demo']).returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for safe_fn in (
        "test_const_arith_before_shadow_valueerror_safe",
        "test_zero_div_before_shadow_valueerror_safe",
        "test_raise_keyerror_does_not_hit_valueerror_safe",
        "test_unbound_name_skips_valueerror_safe",
    ):
        assert safe_fn not in out.out
    for bad_fn in (
        "test_zero_div_before_shadow_caught_flags",
        "test_zero_div_before_shadow_arith_flags",
        "test_zero_div_before_shadow_finally_flags",
        "test_shadowed_exception_name_stays_conservative",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out


def test_class_c_mro_c3_dispatch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_mro.py"
    sample.write_text(
        "import subprocess\n"
        "class DestructiveMixin:\n"
        "    def _restart(self):\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "class SafeMixin:\n"
        "    def _restart(self):\n"
        "        return type('R', (), {'returncode': 0})()\n"
        "class ParentBad(DestructiveMixin, SafeMixin):\n"
        "    pass\n"
        "class ParentSafe(SafeMixin, DestructiveMixin):\n"
        "    pass\n"
        "class CallingMixin:\n"
        "    def _restart(self):\n"
        "        return super()._restart()\n"
        "class TestOpsBadMro(ParentBad, SafeMixin):\n"
        "    def test_mro_selects_destructive(self):\n"
        "        assert self._restart().returncode == 0\n"
        "class TestOpsSafeMro(ParentSafe, DestructiveMixin):\n"
        "    def test_mro_selects_safe(self):\n"
        "        assert self._restart().returncode == 0\n"
        "class TestOpsSuperMixin(CallingMixin, DestructiveMixin):\n"
        "    def test_cooperative_super_hits_destructive(self):\n"
        "        assert self._restart().returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    assert "class_C_destructive_unshimmed] test_mro_selects_destructive" in out.out
    assert "class_C_destructive_unshimmed] test_cooperative_super_hits_destructive" in out.out
    assert "test_mro_selects_safe" not in out.out


def test_class_c_nested_helpers_and_closures(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_nested_c.py"
    sample.write_text(
        "import subprocess\n"
        "from subprocess import run\n"
        "def _invoke(cb):\n"
        "    return cb()\n"
        "def _mod_restart():\n"
        "    return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "class BaseOps:\n"
        "    def _base_restart(self):\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "def test_local_helper_unshimmed():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert restart().returncode == 0\n"
        "def test_local_helper_closure_cmd():\n"
        "    cmd = ['/usr/bin/systemctl', 'restart', 'demo']\n"
        "    def restart():\n"
        "        return subprocess.run(cmd)\n"
        "    assert restart().returncode == 0\n"
        "def test_local_helper_late_bind_cmd():\n"
        "    cmd = ['echo', 'ok']\n"
        "    def restart():\n"
        "        return subprocess.run(cmd)\n"
        "    cmd = ['systemctl', 'restart', 'demo']\n"
        "    assert restart().returncode == 0\n"
        "def test_local_helper_two_calls_second_bad():\n"
        "    cmd = ['echo', 'ok']\n"
        "    def run_cmd():\n"
        "        return subprocess.run(cmd)\n"
        "    assert run_cmd().returncode == 0\n"
        "    cmd = ['systemctl', 'restart', 'demo']\n"
        "    assert run_cmd().returncode == 0\n"
        "def test_local_helper_alias_call():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    fn = restart\n"
        "    assert fn().returncode == 0\n"
        "def test_local_helper_callback_module():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert _invoke(restart).returncode == 0\n"
        "def test_local_helper_nested_multihop():\n"
        "    def outer():\n"
        "        def inner():\n"
        "            return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "        return inner()\n"
        "    assert outer().returncode == 0\n"
        "def test_local_helper_wrapper_local_does_not_mask_outer():\n"
        "    cmd = ['systemctl', 'restart', 'demo']\n"
        "    def restart():\n"
        "        return subprocess.run(cmd)\n"
        "    def wrapper():\n"
        "        cmd = ['echo', 'safe']\n"
        "        return restart()\n"
        "    assert wrapper().returncode == 0\n"
        "def test_local_helper_rebind_run_before_call_flags(fake_run):\n"
        "    run = fake_run\n"
        "    def restart():\n"
        "        return run(['systemctl', 'restart', 'demo'])\n"
        "    from subprocess import run\n"
        "    assert restart().returncode == 0\n"
        "def test_local_helper_default_arg_destructive():\n"
        "    def run_cmd(cmd=['systemctl', 'restart', 'demo']):\n"
        "        return subprocess.run(cmd)\n"
        "    assert run_cmd().returncode == 0\n"
        "def test_local_lambda_called_and_iife():\n"
        "    f = lambda: subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert f().returncode == 0\n"
        "def test_local_iife_lambda():\n"
        "    assert (lambda: subprocess.run(['systemctl', 'restart', 'demo']))().returncode == 0\n"
        "def test_local_class_method_unshimmed():\n"
        "    class Local:\n"
        "        def restart(self):\n"
        "            return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert Local().restart().returncode == 0\n"
        "def test_local_class_instance_and_init():\n"
        "    class Local:\n"
        "        def __init__(self):\n"
        "            self.res = subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert Local().res.returncode == 0\n"
        "def test_local_class_super_and_body():\n"
        "    class Local(BaseOps):\n"
        "        def go(self):\n"
        "            return super()._base_restart()\n"
        "    assert Local().go().returncode == 0\n"
        "def test_local_class_body_exec():\n"
        "    class Local:\n"
        "        res = subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert Local.res.returncode == 0\n"
        "def test_dead_nested_shim_does_not_mask_unshimmed(tmp_path):\n"
        "    def fake_shim():\n"
        "        (tmp_path / 'systemctl').write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    assert subprocess.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "def test_local_helper_uncalled_safe():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert callable(restart)\n"
        "def test_local_lambda_uncalled_safe():\n"
        "    f = lambda: subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert callable(f)\n"
        "def test_local_helper_shimmed_safe(tmp_path):\n"
        "    shim = tmp_path / 'systemctl'\n"
        "    shim.write_text('#!/bin/sh\\nexit 0\\n')\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    assert restart().returncode == 0\n"
        "def test_local_helper_shadowed_safe():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    def restart():\n"
        "        return type('R', (), {'returncode': 0})()\n"
        "    assert restart().returncode == 0\n"
        "def test_local_overrides_module_helper_safe():\n"
        "    def _mod_restart():\n"
        "        return type('R', (), {'returncode': 0})()\n"
        "    assert _mod_restart().returncode == 0\n"
        "def test_local_shadow_run_after_def_before_call_safe(fake_run):\n"
        "    def restart():\n"
        "        return run(['systemctl', 'restart', 'demo'])\n"
        "    run = fake_run\n"
        "    assert restart().returncode == 0\n"
        "def test_local_wrapper_import_does_not_pollute_outer_shadow_safe(fake_run):\n"
        "    run = fake_run\n"
        "    def restart():\n"
        "        return run(['systemctl', 'restart', 'demo'])\n"
        "    def wrapper():\n"
        "        from subprocess import run\n"
        "        return restart()\n"
        "    assert wrapper().returncode == 0\n"
        "def test_local_param_shadows_destructive_safe():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    def run_with(restart):\n"
        "        return restart()\n"
        "    assert run_with(lambda: type('R', (), {'returncode': 0})()).returncode == 0\n"
        "def test_local_helper_help_only_safe():\n"
        "    def restart():\n"
        "        return subprocess.run(['systemctl', '--help'])\n"
        "    assert restart().returncode == 0\n"
        "def test_local_bound_method_ref():\n"
        "    class L:\n"
        "        def r(self):\n"
        "            return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    fn = L().r\n"
        "    assert fn().returncode == 0\n"
        "def test_local_decorator_calls_now():\n"
        "    def call_now(fn):\n"
        "        return fn()\n"
        "    @call_now\n"
        "    def r():\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "def test_local_default_captured_at_def_bad():\n"
        "    cmd = ['systemctl', 'restart', 'demo']\n"
        "    def r(c=cmd):\n"
        "        return subprocess.run(c)\n"
        "    cmd = ['echo', 'ok']\n"
        "    assert r().returncode == 0\n"
        "def test_local_default_captured_at_def_safe():\n"
        "    cmd = ['echo', 'ok']\n"
        "    def r(c=cmd):\n"
        "        return subprocess.run(c)\n"
        "    cmd = ['systemctl', 'restart', 'demo']\n"
        "    assert r().returncode == 0\n"
        "def test_local_diamond_mro_bad():\n"
        "    class D:\n"
        "        def r(self): return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    class S:\n"
        "        def r(self): return type('R', (), {'returncode': 0})()\n"
        "    class P(D, S): pass\n"
        "    class T(P, S): pass\n"
        "    assert T().r().returncode == 0\n"
        "def test_local_diamond_mro_safe():\n"
        "    class D:\n"
        "        def r(self): return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    class S:\n"
        "        def r(self): return type('R', (), {'returncode': 0})()\n"
        "    class P(S, D): pass\n"
        "    class T(P, D): pass\n"
        "    assert T().r().returncode == 0\n"
        "def test_local_dead_shim_oneliner(tmp_path):\n"
        "    def fake(): (tmp_path / 'systemctl').write_text('x')\n"
        "    assert subprocess.run(['systemctl', 'restart', 'demo']).returncode == 0\n"
        "class TestMethodNested:\n"
        "    def _restart(self):\n"
        "        return subprocess.run(['systemctl', 'restart', 'demo'])\n"
        "    def test_nested_calls_self_method(self):\n"
        "        def go():\n"
        "            return self._restart()\n"
        "        assert go().returncode == 0\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_local_helper_unshimmed",
        "test_local_helper_closure_cmd",
        "test_local_helper_late_bind_cmd",
        "test_local_helper_two_calls_second_bad",
        "test_local_helper_alias_call",
        "test_local_helper_callback_module",
        "test_local_helper_nested_multihop",
        "test_local_helper_wrapper_local_does_not_mask_outer",
        "test_local_helper_rebind_run_before_call_flags",
        "test_local_helper_default_arg_destructive",
        "test_local_lambda_called_and_iife",
        "test_local_iife_lambda",
        "test_local_class_method_unshimmed",
        "test_local_class_instance_and_init",
        "test_local_class_super_and_body",
        "test_local_class_body_exec",
        "test_dead_nested_shim_does_not_mask_unshimmed",
        "test_local_bound_method_ref",
        "test_local_decorator_calls_now",
        "test_local_default_captured_at_def_bad",
        "test_local_diamond_mro_bad",
        "test_local_dead_shim_oneliner",
        "test_nested_calls_self_method",
    ):
        assert f"class_C_destructive_unshimmed] {bad_fn}" in out.out
    for safe_fn in (
        "test_local_helper_uncalled_safe",
        "test_local_lambda_uncalled_safe",
        "test_local_helper_shimmed_safe",
        "test_local_helper_shadowed_safe",
        "test_local_overrides_module_helper_safe",
        "test_local_shadow_run_after_def_before_call_safe",
        "test_local_wrapper_import_does_not_pollute_outer_shadow_safe",
        "test_local_param_shadows_destructive_safe",
        "test_local_helper_help_only_safe",
        "test_local_default_captured_at_def_safe",
        "test_local_diamond_mro_safe",
    ):
        assert safe_fn not in out.out


def test_class_a_nested_definitions_called_vs_uncalled(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "test_nested_a.py"
    sample.write_text(
        "def test_dead_nested_def_evades_no_more(m):\n"
        "    m.assert_called_once()\n"
        "    def dead():\n"
        "        assert True\n"
        "async def test_dead_nested_async_def(m):\n"
        "    m.assert_called_once()\n"
        "    async def dead():\n"
        "        assert True\n"
        "def test_dead_nested_class_method(m):\n"
        "    m.assert_called_once()\n"
        "    class Dead:\n"
        "        def check(self):\n"
        "            assert True\n"
        "def test_nested_shadowed_before_call(m):\n"
        "    m.assert_called_once()\n"
        "    def check():\n"
        "        assert True\n"
        "    check = lambda: None\n"
        "    check()\n"
        "def test_nested_returned_not_called(m):\n"
        "    m.assert_called_once()\n"
        "    def check():\n"
        "        assert True\n"
        "    return check\n"
        "def test_nested_if_false_not_called(m):\n"
        "    m.assert_called_once()\n"
        "    def check():\n"
        "        assert True\n"
        "    if False:\n"
        "        check()\n"
        "def test_outer_called_inner_uncalled(m):\n"
        "    m.assert_called_once()\n"
        "    def outer():\n"
        "        def inner():\n"
        "            assert True\n"
        "        return inner\n"
        "    outer()\n"
        "def test_assert_after_return_unreachable(m):\n"
        "    m.assert_called_once()\n"
        "    return\n"
        "    assert True\n"
        "def test_called_nested_mock_only(m):\n"
        "    def check():\n"
        "        m.assert_called_once()\n"
        "    check()\n"
        "def test_called_nested_real_assert_safe(m):\n"
        "    def check(val):\n"
        "        assert val == 2\n"
        "    m.assert_called_once()\n"
        "    check(2)\n"
        "def test_called_nested_alias_safe(m):\n"
        "    def check(val):\n"
        "        assert val == 2\n"
        "    m.assert_called_once()\n"
        "    fn = check\n"
        "    fn(2)\n"
        "def test_called_nested_multihop_safe(m):\n"
        "    def outer():\n"
        "        def inner(v):\n"
        "            assert v == 2\n"
        "        inner(2)\n"
        "    m.assert_called_once()\n"
        "    outer()\n"
        "def test_called_nested_class_method_safe(m):\n"
        "    class Checker:\n"
        "        def check(self, v):\n"
        "            assert v == 2\n"
        "    m.assert_called_once()\n"
        "    Checker().check(2)\n"
        "async def test_called_nested_async_safe(m):\n"
        "    async def check(v):\n"
        "        assert v == 2\n"
        "    m.assert_called_once()\n"
        "    await check(2)\n"
        "def test_nested_class_body_assert_executes_safe(m):\n"
        "    m.assert_called_once()\n"
        "    class Local:\n"
        "        assert 1 == 1\n"
        "def test_nested_decorator_calls_assert_safe(m):\n"
        "    def run_now(fn):\n"
        "        fn()\n"
        "        return fn\n"
        "    m.assert_called_once()\n"
        "    @run_now\n"
        "    def check():\n"
        "        assert True\n"
        "def test_nested_noop_decorator_still_flags(m):\n"
        "    def noop(fn):\n"
        "        return fn\n"
        "    m.assert_called_once()\n"
        "    @noop\n"
        "    def check():\n"
        "        assert True\n"
        "def test_nested_try_raise_before_def(m):\n"
        "    m.assert_called_once()\n"
        "    try:\n"
        "        raise ValueError()\n"
        "        def check():\n"
        "            assert True\n"
        "    except ValueError:\n"
        "        check()\n"
        "def test_nested_const_false_var(m):\n"
        "    m.assert_called_once()\n"
        "    flag = False\n"
        "    if flag:\n"
        "        assert True\n",
        encoding="utf-8",
    )
    rc = _LINT.main([str(sample)])
    out = capsys.readouterr()
    assert rc == 1
    for bad_fn in (
        "test_dead_nested_def_evades_no_more",
        "test_dead_nested_async_def",
        "test_dead_nested_class_method",
        "test_nested_shadowed_before_call",
        "test_nested_returned_not_called",
        "test_nested_if_false_not_called",
        "test_outer_called_inner_uncalled",
        "test_assert_after_return_unreachable",
        "test_called_nested_mock_only",
        "test_nested_noop_decorator_still_flags",
        "test_nested_try_raise_before_def",
        "test_nested_const_false_var",
    ):
        assert f"class_A_mock_only] {bad_fn}" in out.out
    for safe_fn in (
        "test_called_nested_real_assert_safe",
        "test_called_nested_alias_safe",
        "test_called_nested_multihop_safe",
        "test_called_nested_class_method_safe",
        "test_called_nested_async_safe",
        "test_nested_class_body_assert_executes_safe",
        "test_nested_decorator_calls_assert_safe",
    ):
        assert safe_fn not in out.out


def test_parse_error_and_missing_path_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "test_broken.py"
    broken.write_text("def test_bad(:\n    pass\n", encoding="utf-8")
    assert _LINT.main([str(broken)]) == 1
    assert "parse_errors=1" in capsys.readouterr().err

    assert _LINT.main([str(tmp_path / "does_not_exist")]) == 2
    assert "path not found" in capsys.readouterr().err
