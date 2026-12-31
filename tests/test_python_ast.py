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

def test_raises_bare_vs_callable() -> None:
    bare_pytest = "import pytest\ndef test_b(m):\n    m.assert_called_once()\n    pytest.raises(ValueError)\n"
    bare_match = "import pytest\ndef test_bm(m):\n    m.assert_called_once()\n    pytest.raises(ValueError, match='bad')\n"
    bare_unit = "import unittest\nclass T(unittest.TestCase):\n    def test_u(self, m):\n        m.assert_called_once()\n        self.assertRaises(ValueError)\n"
    bare_regex = "import unittest\nclass T(unittest.TestCase):\n    def test_ur(self, m):\n        m.assert_called_once()\n        self.assertRaisesRegex(ValueError, 'bad')\n"
    callable_ok = "import pytest, unittest\ndef test_c(m):\n    m.assert_called_once()\n    pytest.raises(ValueError, int, 'x')\nclass T(unittest.TestCase):\n    def test_cr(self, m):\n        m.assert_called_once()\n        self.assertRaisesRegex(ValueError, 'bad', int, 'x')\n"
    for src in (bare_pytest, bare_match, bare_unit, bare_regex):
        assert _rules(scan_python_theater("tests/test_r.py", src)) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_python_theater("tests/test_r.py", callable_ok) == []

def test_monkeypatch_setattr_dotted_and_attr_forms() -> None:
    dotted = "def test_parse_row(monkeypatch):\n    monkeypatch.setattr('pkg.parse_row', lambda x: x)\n    assert 1 + 1 == 2\n"
    dotted_str_val = "def test_parse_row(monkeypatch):\n    monkeypatch.setattr('pkg.parse_row', 'fake')\n    assert 1 + 1 == 2\n"
    attr_3 = "def test_parse_row(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', lambda x: x)\n    assert 1 + 1 == 2\n"
    attr_kw = "def test_parse_row(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', value=lambda x: x)\n    assert 1 + 1 == 2\n"
    dotted_kw = "def test_parse_row(monkeypatch):\n    monkeypatch.setattr('pkg.parse_row', value=lambda x: x)\n    assert 1 + 1 == 2\n"
    collab = "def test_parse_row(monkeypatch):\n    monkeypatch.setattr('pkg.http_client', 'parse_row')\n    assert 1 + 1 == 2\n"
    for src in (dotted, dotted_str_val, attr_3, attr_kw, dotted_kw):
        assert _rules(scan_python_theater("tests/test_mp.py", src)) == {RuleId.SUT_MOCKING}
    assert scan_python_theater("tests/test_mp.py", collab) == []

def test_allow_markers_reasoned_vs_unreasoned() -> None:
    reasoned = "def test_ok(m):  # theater: allow - verifies callback contract\n    m.assert_called_once()\n"
    unreasoned = "def test_bad(m):  # assertgate: allow\n    m.assert_called_once()\n"
    placeholder = "def test_p(m):\n    'theater: allow: todo'\n    m.assert_called_once()\n"
    assert scan_python_theater("tests/test_a.py", reasoned) == []
    assert _rules(scan_python_theater("tests/test_b.py", unreasoned)) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_python_theater("tests/test_p.py", placeholder)) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}

def test_destructive_unshimmed_var_shim_unrelated_tmp_and_help() -> None:
    bad = "from subprocess import run as sp_run\ndef test_unit(tmp_path):\n    (tmp_path / 'cfg').write_text('x')\n    sp_run(['systemctl', 'stop', 'x'])\n"
    var_cmd = "import subprocess\ndef test_v():\n    cmd = ['systemctl', 'stop', 'x']\n    subprocess.run(cmd)\n"
    pathless = "import subprocess\ndef test_p(tmp_path):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    subprocess.run(['systemctl', 'status'])\n"
    helper = "import subprocess\ndef test_fmt():\n    subprocess.list2cmdline(['systemctl', 'stop'])\n"
    safe = "import subprocess\ndef test_help():\n    subprocess.run(['systemctl', '--help'])\n"
    shimmed = "import subprocess, os\ndef test_shim(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', f\"{tmp_path}:{os.environ['PATH']}\")\n    subprocess.run(['systemctl', 'status'])\n"
    direct = "import subprocess\ndef test_d(tmp_path):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    subprocess.run([str(s), 'status'])\n"
    env_ok = "import subprocess, os\ndef test_e(tmp_path):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    os.chmod(s, 0o755)\n    env = os.environ.copy()\n    env['PATH'] = f\"{tmp_path}:{env['PATH']}\"\n    subprocess.run(['systemctl', 'status'], env=env)\n"
    noncopy_env = "import subprocess, os\ndef test_nc(tmp_path, monkeypatch):\n    (tmp_path / 'systemctl').write_text('#!/bin/sh\\n')\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'], env={'FOO': os.environ['BAR']})\n"
    for src in (bad, var_cmd, pathless, noncopy_env):
        assert _rules(scan_python_theater("tests/test_ops.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in (helper, safe, shimmed, direct, env_ok):
        assert scan_python_theater("tests/test_ops.py", src) == []

def test_destructive_edge_cases() -> None:
    wrong_dir = "import subprocess\ndef test_w(tmp_path):\n    (tmp_path / 'bin' / 'systemctl').write_text('#!/bin/sh\\n')\n    subprocess.run(['systemctl', 'status'], env={'PATH': str(tmp_path)})\n"
    patch_in = "import subprocess, os\nfrom unittest.mock import patch\ndef test_pi(tmp_path):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    with patch.dict(os.environ, {'PATH': str(tmp_path)}):\n        subprocess.run(['systemctl', 'status'])\n"
    patch_out = "import subprocess, os\nfrom unittest.mock import patch\ndef test_po(tmp_path):\n    (tmp_path / 'systemctl').write_text('#!/bin/sh\\n')\n    with patch.dict(os.environ, {'PATH': str(tmp_path)}):\n        pass\n    subprocess.run(['systemctl', 'status'])\n"
    if_cmd = "import subprocess\ndef test_i(c):\n    cmd = ['systemctl', 'stop'] if c else ['echo', 'ok']\n    subprocess.run(cmd)\n"
    if_stmt = "import subprocess\ndef test_is(c):\n    if c:\n        cmd = ['systemctl', 'stop']\n    else:\n        cmd = ['echo', 'ok']\n    subprocess.run(cmd)\n"
    if_path = "import subprocess\ndef test_ip(tmp_path, monkeypatch, c):\n    (tmp_path / 'systemctl').write_text('#!/bin/sh\\n')\n    if c:\n        monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    mod_cmd = "import subprocess\nCMD = ['systemctl', 'stop']\ndef test_m():\n    subprocess.run(CMD)\n"
    after = "import subprocess\ndef test_a(tmp_path, monkeypatch):\n    subprocess.run(['systemctl', 'status'])\n    (tmp_path / 'systemctl').write_text('#!/bin/sh\\n')\n    monkeypatch.setenv('PATH', str(tmp_path))\n"
    for src in (wrong_dir, patch_out, if_cmd, if_stmt, if_path, mod_cmd, after):
        assert _rules(scan_python_theater("tests/test_ops.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    assert scan_python_theater("tests/test_ops.py", patch_in) == []

def test_path_shim_must_be_executable() -> None:
    write_only = "import subprocess, os\ndef test_wo(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    monkeypatch.setenv('PATH', f\"{tmp_path}:{os.environ['PATH']}\")\n    subprocess.run(['systemctl', 'status'])\n"
    bytes_only = "import subprocess\ndef test_bo(tmp_path, monkeypatch):\n    (tmp_path / 'systemctl').write_bytes(b'#!/bin/sh\\n')\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    chmod_600 = "import subprocess\ndef test_c6(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o600)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    chmod_055 = "import subprocess\ndef test_c5(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o055)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    revoked = "import subprocess\ndef test_rv(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    s.chmod(0o644)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    sym_nonexec = "import subprocess\ndef test_sn(tmp_path, monkeypatch):\n    t = tmp_path / 'target'\n    t.write_text('#!/bin/sh\\n')\n    (tmp_path / 'systemctl').symlink_to(t)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    sym_unknown = "import subprocess\ndef test_su(tmp_path, monkeypatch, target):\n    (tmp_path / 'systemctl').symlink_to(target)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    cond_chmod = "import subprocess\ndef test_cc(tmp_path, monkeypatch, c):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    if c:\n        s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    stat_or_ok = "import subprocess, stat\ndef test_so(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(s.stat().st_mode | stat.S_IXUSR)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    sym_exec_ok = "import subprocess\ndef test_se(tmp_path, monkeypatch):\n    t = tmp_path / 'fake.sh'\n    t.write_text('#!/bin/sh\\n')\n    t.chmod(0o755)\n    (tmp_path / 'systemctl').symlink_to(t)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    subprocess.run(['systemctl', 'status'])\n"
    for src in (write_only, bytes_only, chmod_600, chmod_055, revoked, sym_nonexec, sym_unknown, cond_chmod):
        assert _rules(scan_python_theater("tests/test_exec.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in (stat_or_ok, sym_exec_ok):
        assert scan_python_theater("tests/test_exec.py", src) == []

def test_destructive_checks_invoked_executable_only() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    clean_cases = [
        "import subprocess\ndef test_e():\n    subprocess.run(['echo', 'systemctl'], check=True)\n",
        "import subprocess\ndef test_g():\n    subprocess.run(['git', 'commit', '-m', 'fix systemctl'])\n",
        "import subprocess\ndef test_s():\n    subprocess.run('echo systemctl', shell=True)\n",
        "import subprocess\ndef test_q():\n    subprocess.run(\"echo 'a; systemctl stop'\", shell=True)\n",
        "import subprocess\ndef test_u(runner):\n    subprocess.run([runner, 'systemctl'])\n",
        "import subprocess\ndef test_bc():\n    subprocess.run(['bash', '-c', 'echo systemctl'])\n",
        "import subprocess\ndef test_eu():\n    subprocess.run(['env', '-u', 'systemctl', 'echo', 'ok'])\n",
        "import subprocess\ndef test_ex():\n    subprocess.run(['systemctl', 'status'], executable='/bin/echo')\n",
        "import subprocess\ndef test_bh():\n    subprocess.run(['bash', '-c', 'systemctl --help'])\n",
        "import subprocess\ndef test_su_echo():\n    subprocess.run(['sudo', '--user', 'systemctl', 'echo', 'ok'])\n",
    ]
    bad_cases = [
        "import subprocess\ndef test_b1():\n    subprocess.run(['env', 'FOO=1', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b2():\n    subprocess.run(['sudo', '-u', 'root', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b3():\n    subprocess.run(['bash', '-c', 'systemctl stop'])\n",
        "import subprocess\ndef test_b4():\n    subprocess.run('echo ok; systemctl stop', shell=True)\n",
        "import os\ndef test_b5():\n    os.system('FOO=1 reboot')\n",
        "import subprocess\ndef test_b6():\n    subprocess.run(['echo', 'systemctl'], executable='/usr/bin/systemctl')\n",
        "import subprocess\ndef test_b7(c):\n    cmd = ['systemctl', '--help'] if c else ['systemctl', 'stop']\n    subprocess.run(cmd)\n",
        "import subprocess\ndef test_b8():\n    subprocess.run(['sudo', '--user', 'root', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b9():\n    subprocess.run(['sudo', '--group', 'root', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b10():\n    subprocess.run(['sudo', '-nu', 'root', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b11():\n    subprocess.run(['sudo', '--chroot', '/mnt', 'systemctl', 'stop'])\n",
        "import subprocess\ndef test_b12():\n    subprocess.run(['sudo', 'FOO=1', 'systemctl', 'stop'])\n",
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_argv.py", src) == []
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_argv.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}

def test_destructive_respects_local_and_param_shadowing() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    clean_cases = [
        "import subprocess\ndef test_p(subprocess):\n    subprocess.run(['systemctl', 'stop'])\n",
        "import os\ndef test_po(os):\n    os.system('reboot')\n",
        "from subprocess import run as sp_run\ndef test_pa(sp_run):\n    sp_run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_local():\n    class FakeSubprocess:\n        def run(self, cmd): return 0\n    subprocess = FakeSubprocess()\n    subprocess.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_cls():\n    class subprocess:\n        @staticmethod\n        def run(cmd): return 0\n    subprocess.run(['systemctl', 'stop'])\n",
        "def test_a():\n    import subprocess as sp\n    sp.run(['echo', 'ok'])\ndef test_b():\n    class F:\n        def run(self, cmd): return 0\n    sp = F()\n    sp.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_imp():\n    from fake_mod import subprocess\n    subprocess.run(['systemctl', 'stop'])\n",
        "from .subprocess import run\ndef test_rel():\n    run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_with(fake):\n    with fake() as subprocess:\n        subprocess.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_for(fakes):\n    for subprocess in fakes:\n        subprocess.run(['systemctl', 'stop'])\n",
    ]
    bad_cases = [
        "import subprocess\ndef test_real():\n    subprocess.run(['systemctl', 'stop'])\ndef test_other():\n    import fake_mod as subprocess\n    subprocess.run(['echo', 'ok'])\n",
        "import subprocess\ndef test_reimport(subprocess):\n    import subprocess\n    subprocess.run(['systemctl', 'stop'])\n",
        "def test_alias():\n    import subprocess as sp\n    sp.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_try_except():\n    try:\n        import subprocess as sp\n    except ImportError:\n        sp = object()\n    sp.run(['systemctl', 'stop'])\n",
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_shadow.py", src) == []
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_shadow.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}

def test_nested_helper_side_effects_follow_call_order() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    wire = "    def wire_path(d):\n        s = d / 'systemctl'\n        s.write_text('#!/bin/sh\\n')\n        s.chmod(0o755)\n        monkeypatch.setenv('PATH', str(d))\n"
    after = f"import subprocess\ndef test_late(tmp_path, monkeypatch):\n{wire}    subprocess.run(['systemctl', 'stop'])\n    wire_path(tmp_path)\n"
    before = f"import subprocess\ndef test_early(tmp_path, monkeypatch):\n{wire}    wire_path(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n"
    cond = f"import subprocess\ndef test_cond(tmp_path, monkeypatch, c):\n{wire}    if c:\n        wire_path(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n"
    rev_base = "import subprocess\ndef test_rev(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    def revoke():\n        s.chmod(0o644)\n"
    rev_after = f"{rev_base}    subprocess.run(['systemctl', 'stop'])\n    revoke()\n"
    rev_before = f"{rev_base}    revoke()\n    subprocess.run(['systemctl', 'stop'])\n"
    recurse = "import subprocess\ndef test_rec():\n    def f():\n        f()\n    f()\n    subprocess.run(['systemctl', 'stop'])\n"
    for src in (after, cond, rev_before, recurse):
        assert _rules(scan_python_theater("tests/test_hlp.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in (before, rev_after):
        assert scan_python_theater("tests/test_hlp.py", src) == []

def test_assignment_aliases_preserve_execution_symbols() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    bad_cases = [
        "import subprocess\ndef test_mod_alias():\n    runner = subprocess\n    runner.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_fn_alias():\n    runner = subprocess.run\n    runner(['systemctl', 'stop'])\n",
        "import subprocess\nrunner = subprocess\ndef test_top_mod_alias():\n    runner.run(['systemctl', 'stop'])\n",
        "import subprocess\nrunner = subprocess.run\ndef test_top_fn_alias():\n    runner(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_chain():\n    a = subprocess\n    b = a.run\n    b(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_swap():\n    a, b = subprocess, subprocess.run\n    a, b = b, a\n    a(['systemctl', 'stop'])\n",
        "import os\ndef test_os_alias():\n    exec_fn = os.system\n    exec_fn('reboot')\n",
        "import subprocess\ndef test_walrus():\n    if (r := subprocess):\n        r.run(['systemctl', 'stop'])\n",
    ]
    clean_cases = [
        "import subprocess\ndef test_reassigned():\n    runner = subprocess\n    runner = type('F', (), {'run': staticmethod(lambda c: 0)})()\n    runner.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_non_exec():\n    fmt = subprocess.list2cmdline\n    fmt(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_param_not_aliased(subprocess):\n    runner = subprocess\n    runner.run(['systemctl', 'stop'])\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_alias.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in clean_cases:
        assert scan_python_theater("tests/test_alias.py", src) == []

def test_module_level_helpers_and_arguments() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    bad_cases = [
        "import subprocess\ndef _restart():\n    subprocess.run(['systemctl', 'stop'])\ndef test_direct():\n    _restart()\n",
        "import subprocess\ndef _run(cmd):\n    subprocess.run(cmd)\ndef test_arg():\n    _run(['systemctl', 'stop'])\n",
        "import subprocess\ndef _run(cmd):\n    subprocess.run(cmd)\ndef test_kw():\n    _run(cmd=['systemctl', 'stop'])\n",
        "import subprocess\ndef _wrap(cmd):\n    _run(cmd)\ndef _run(cmd):\n    subprocess.run(cmd)\ndef test_hop():\n    _wrap(['systemctl', 'stop'])\n",
        "import subprocess\ndef _restart():\n    subprocess.run(['systemctl', 'stop'])\ndef test_param_no_leak(subprocess):\n    _restart()\n",
        "import subprocess\ndef _run(cmd, runner=subprocess.run):\n    runner(cmd)\ndef test_default_runner():\n    _run(['systemctl', 'stop'])\n",
        "import subprocess\ndef _run(cmd, runner):\n    runner(cmd)\ndef test_passed_runner():\n    _run(['systemctl', 'stop'], subprocess.run)\n",
        "import subprocess\ndef _restart():\n    subprocess.run(['systemctl', 'stop'])\n_alias = _restart\ndef test_alias_helper():\n    _alias()\n",
        "import subprocess\ndef _b():\n    subprocess.run(['systemctl', 'stop'])\ndef _a():\n    _b()\ndef test_nested_no_shadow():\n    def _b():\n        return None\n    _a()\n",
    ]
    clean_cases = [
        "import subprocess\ndef _run(cmd):\n    subprocess.run(cmd)\ndef test_local_no_leak():\n    cmd = ['systemctl', 'stop']\n    _run(['echo', 'ok'])\n",
        "import subprocess\ndef _run(cmd, subprocess):\n    subprocess.run(cmd)\ndef test_helper_param_shadow():\n    _run(['systemctl', 'stop'], object())\n",
        "import subprocess\ndef _restart():\n    subprocess.run(['systemctl', 'stop'])\ndef test_shadowed_helper(_restart):\n    _restart()\n",
        "import subprocess\ndef _wire(d, monkeypatch):\n    s = d / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(d))\ndef test_shimmed_helper(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'status'])\n",
        "import subprocess\ndef _restart():\n    subprocess.run(['systemctl', 'stop'])\ndef test_uncalled():\n    assert 1 + 1 == 2\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_modhlp.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in clean_cases:
        assert scan_python_theater("tests/test_modhlp.py", src) == []

def test_unawaited_async_helper_has_no_side_effects() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    wire = "    async def wire_path(d):\n        s = d / 'systemctl'\n        s.write_text('#!/bin/sh\\n')\n        s.chmod(0o755)\n        monkeypatch.setenv('PATH', str(d))\n"
    unawaited_shim = f"import subprocess\nasync def test_u(tmp_path, monkeypatch):\n{wire}    wire_path(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n"
    stored_coro = f"import subprocess\nasync def test_s(tmp_path, monkeypatch):\n{wire}    c = wire_path(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n"
    awaited_shim = f"import subprocess\nasync def test_a(tmp_path, monkeypatch):\n{wire}    await wire_path(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n"
    mod_unawaited = "import subprocess\nasync def _wire(d, monkeypatch):\n    s = d / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(d))\nasync def test_mu(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n"
    mod_awaited = "import subprocess\nasync def _wire(d, monkeypatch):\n    s = d / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(d))\nasync def test_ma(tmp_path, monkeypatch):\n    await _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n"
    arg_eval = "import subprocess\nasync def _noop(x):\n    return x\nasync def test_ae():\n    _noop(subprocess.run(['systemctl', 'stop']))\n"
    unawaited_op = "import subprocess\nasync def _restart():\n    subprocess.run(['systemctl', 'stop'])\nasync def test_uo():\n    _restart()\n"
    awaited_op = "import subprocess\nasync def _restart():\n    subprocess.run(['systemctl', 'stop'])\nasync def test_ao():\n    await _restart()\n"
    ifexp_partial = f"import subprocess\nasync def test_ie(tmp_path, monkeypatch, c):\n{wire}    async def noop():\n        pass\n    await (wire_path(tmp_path) if c else noop())\n    subprocess.run(['systemctl', 'stop'])\n"
    for src in (unawaited_shim, stored_coro, mod_unawaited, arg_eval, awaited_op, ifexp_partial):
        assert _rules(scan_python_theater("tests/test_async.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in (awaited_shim, mod_awaited, unawaited_op):
        assert scan_python_theater("tests/test_async.py", src) == []

def test_helper_tuple_and_list_unpacking_and_swaps() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    hdr = "import subprocess\ndef _r(): subprocess.run(['systemctl', 'stop'])\ndef _n(): pass\n"
    bad = [f"{hdr}_ra, _na = _r, _n\ndef test_m(): _ra()\n", "import subprocess\ndef test_l():\n    def _r(): subprocess.run(['systemctl', 'stop'])\n    def _n(): pass\n    [_ra, _na] = [_r, _n]; _ra()\n", f"{hdr}_a, _b = _r, _n\n_a, _b = _b, _a\ndef test_s(): _b()\n"]
    ok = [f"{hdr}_a, _b = _r, _n\n_a, _b = _b, _a\ndef test_ok(): _a()\n", f"{hdr}def test_st():\n    *a, b = _r, 1\n    a()\n"]
    assert all(_rules(scan_python_theater("tests/test_u.py", s)) == {RuleId.DESTRUCTIVE_UNSHIMMED} for s in bad) and all(scan_python_theater("tests/test_u.py", s) == [] for s in ok)

def test_class_static_instance_and_local_helpers() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    sp, ops = "import subprocess\n", "import subprocess\nclass Ops:\n    "
    bad = [f"{ops}@staticmethod\n    def r(): subprocess.run(['systemctl', 'stop'])\ndef test_s(): Ops.r()\n", f"{ops}@classmethod\n    def r(cls): subprocess.run(['systemctl', 'stop'])\ndef test_c(): Ops.r()\n", f"{ops}def r(self): subprocess.run(['systemctl', 'stop'])\ndef test_i(): Ops().r()\n", f"{ops}def r(self): subprocess.run(['systemctl', 'stop'])\ndef test_v():\n    o = Ops(); o.r()\n", f"{sp}def test_loc():\n    class Ops:\n        @staticmethod\n        def r(): subprocess.run(['systemctl', 'stop'])\n    Ops.r()\n", f"{sp}class B:\n    def r(self): subprocess.run(['systemctl', 'stop'])\nclass S(B):\n    def r(self): super().r()\ndef test_sup(): S().r()\n", f"{ops}def __init__(self): subprocess.run(['systemctl', 'stop'])\ndef test_init(): Ops()\n", f"{sp}class TestOps:\n    def _r(self): subprocess.run(['systemctl', 'stop'])\n    def test_self(self): self._r()\n", f"{ops}def __call__(self): subprocess.run(['systemctl', 'stop'])\ndef test_call(): Ops()()\n"]
    ok = [f"{ops}@staticmethod\n    def r(): subprocess.run(['systemctl', 'stop'])\ndef test_sh(Ops): Ops.r()\n", f"{ops}def __init__(self): pass\n    def r(self): subprocess.run(['systemctl', 'stop'])\ndef test_un(): fn = Ops().r\n"]
    assert all(_rules(scan_python_theater("tests/test_c.py", s)) == {RuleId.DESTRUCTIVE_UNSHIMMED} for s in bad) and all(scan_python_theater("tests/test_c.py", s) == [] for s in ok)

def test_deferred_asyncio_and_contextmanager_semantics() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    sh = "    s = d / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755); monkeypatch.setenv('PATH', str(d))\n"
    aw, ag = f"    async def wire(d):\n    {sh}", "import asyncio, subprocess\nasync def test_x(tmp_path, monkeypatch):\n"
    cm = f"from contextlib import contextmanager\nimport subprocess\n@contextmanager\ndef wire(d, monkeypatch):\n{sh}    yield\n"
    acm = f"from contextlib import asynccontextmanager\nimport subprocess\n@asynccontextmanager\nasync def wire(d, monkeypatch):\n{sh}    yield\n"
    ok = [f"{ag}{aw}    await asyncio.gather(wire(tmp_path))\n    subprocess.run(['systemctl', 'stop'])\n", f"{ag}{aw}    await asyncio.wait_for(wire(tmp_path), timeout=5)\n    subprocess.run(['systemctl', 'stop'])\n", f"{ag}{aw}    await asyncio.wait(fs=[wire(tmp_path)])\n    subprocess.run(['systemctl', 'stop'])\n", f"import asyncio, subprocess\nasync def _w(d, monkeypatch):\n{sh}def test_r(tmp_path, monkeypatch):\n    asyncio.run(_w(tmp_path, monkeypatch)); subprocess.run(['systemctl', 'stop'])\n", f"{cm}def test_cm(tmp_path, monkeypatch):\n    with wire(tmp_path, monkeypatch): subprocess.run(['systemctl', 'stop'])\n", f"{cm}def test_cmv(tmp_path, monkeypatch):\n    c = wire(tmp_path, monkeypatch)\n    with c: subprocess.run(['systemctl', 'stop'])\n", f"{acm}async def test_acm(tmp_path, monkeypatch):\n    async with wire(tmp_path, monkeypatch): subprocess.run(['systemctl', 'stop'])\n", "from contextlib import contextmanager\nimport subprocess\n@contextmanager\ndef b(): subprocess.run(['systemctl', 'stop']); yield\ndef test_u(): c = b()\n"]
    bad = [f"{ag}{aw}    g = asyncio.gather(wire(tmp_path)); subprocess.run(['systemctl', 'stop'])\n", f"{ag[:-3]}, c):\n{aw}    async def noop(): pass\n    await asyncio.gather(wire(tmp_path) if c else noop()); subprocess.run(['systemctl', 'stop'])\n", f"{cm}def test_cmu(tmp_path, monkeypatch):\n    wire(tmp_path, monkeypatch); subprocess.run(['systemctl', 'stop'])\n", f"{cm}def test_cms(tmp_path, monkeypatch):\n    c = wire(tmp_path, monkeypatch); subprocess.run(['systemctl', 'stop'])\n", f"{cm}    s.chmod(0o644)\ndef test_cmp(tmp_path, monkeypatch):\n    with wire(tmp_path, monkeypatch): pass\n    subprocess.run(['systemctl', 'stop'])\n", f"{acm}async def test_sw(tmp_path, monkeypatch):\n    with wire(tmp_path, monkeypatch): subprocess.run(['systemctl', 'stop'])\n", "from contextlib import contextmanager\nimport subprocess\n@contextmanager\ndef b(): subprocess.run(['systemctl', 'stop']); yield\ndef test_e():\n    with b(): pass\n", "import subprocess\nclass C:\n    def __enter__(self): subprocess.run(['systemctl', 'stop'])\n    def __exit__(self, *a): pass\ndef test_d():\n    c = C()\n    with c: pass\n"]
    assert all(scan_python_theater("tests/test_d.py", s) == [] for s in ok) and all(_rules(scan_python_theater("tests/test_d.py", s)) == {RuleId.DESTRUCTIVE_UNSHIMMED} for s in bad)

def test_sut_mocking_in_descriptive_test_names() -> None:
    bad_cases = [
        "from unittest.mock import patch\n@patch('pkg.parse_row')\ndef test_parse_row_rejects_bad_input(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\ndef test_parse_row_with_empty_dict(pkg):\n    with patch.object(pkg, 'parse_row', return_value=None):\n        assert 1 + 1 == 2\n",
        "def test_parse_row_handles_none(monkeypatch):\n    monkeypatch.setattr('pkg.parse_row', lambda x: x)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_returns_default(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', lambda x: x)\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('pkg.normalize')\ndef test_normalize_rejects_bad_input(m):\n    assert 1 + 1 == 2\n",
    ]
    clean_cases = [
        "from unittest.mock import patch\n@patch('pkg.http_client')\ndef test_parse_row_calls_http_client(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('pkg.parse')\ndef test_parse_row_rejects_bad_input(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('pkg.parse_row_helper')\ndef test_parse_row_rejects_bad_input(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('json.load')\ndef test_load_config_reads_file(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('builtins.open')\ndef test_open_with_encoding(m):\n    assert 1 + 1 == 2\n",
        "from unittest.mock import patch\n@patch('subprocess.run')\ndef test_run_returns_zero(m):\n    assert 1 + 1 == 2\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_sut.py", src)) == {RuleId.SUT_MOCKING}
    for src in clean_cases:
        assert scan_python_theater("tests/test_sut.py", src) == []

def test_monkeypatch_setattr_bool_flag_and_self_restore() -> None:
    clean_cases = [
        "def test_modify_params_lowers_max_tokens(monkeypatch, litellm):\n    monkeypatch.setattr(litellm, 'modify_params', True)\n    assert litellm.modify_params is True\n",
        "def test_modify_params_disables_rewrite(monkeypatch, litellm):\n    monkeypatch.setattr(litellm, 'modify_params', False, raising=False)\n    assert litellm.modify_params is False\n",
        "def test_modify_params_kw_value(monkeypatch, litellm):\n    monkeypatch.setattr(litellm, 'modify_params', value=True)\n    assert litellm.modify_params is True\n",
        "def test_modify_params_dotted_bool(monkeypatch):\n    monkeypatch.setattr('litellm.modify_params', True)\n    assert 1 + 1 == 2\n",
        "def test_modify_params_dotted_kw_bool(monkeypatch):\n    monkeypatch.setattr('litellm.modify_params', value=False)\n    assert 1 + 1 == 2\n",
        "def test_page_info_restores_attr(monkeypatch, helpers):\n    monkeypatch.setattr(helpers, 'page_info', helpers.page_info)\n    assert helpers.page_info is not None\n",
        "def test_page_info_restores_nested_attr(monkeypatch, pkg):\n    monkeypatch.setattr(pkg.helpers, 'page_info', value=pkg.helpers.page_info)\n    assert pkg.helpers.page_info is not None\n",
    ]
    bad_cases = [
        "def test_parse_row_none(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', None)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_int_not_bool(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', 1)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_str(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', 'fake')\n    assert 1 + 1 == 2\n",
        "def test_parse_row_callable(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', lambda x: x)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_bool_var(monkeypatch, pkg, flag):\n    monkeypatch.setattr(pkg, 'parse_row', flag)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_starred(monkeypatch, pkg, extra):\n    monkeypatch.setattr(pkg, 'parse_row', True, *extra)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_kw_splat(monkeypatch, pkg, opts):\n    monkeypatch.setattr(pkg, 'parse_row', True, **opts)\n    assert 1 + 1 == 2\n",
        "def test_parse_row_dup_value_kw(monkeypatch, pkg):\n    monkeypatch.setattr(pkg, 'parse_row', True, value=lambda x: x)\n    assert 1 + 1 == 2\n",
        "def test_page_info_other_attr(monkeypatch, helpers):\n    monkeypatch.setattr(helpers, 'page_info', helpers.fake_page_info)\n    assert 1 + 1 == 2\n",
        "def test_page_info_other_obj(monkeypatch, helpers, fake):\n    monkeypatch.setattr(helpers, 'page_info', fake.page_info)\n    assert 1 + 1 == 2\n",
        "def test_page_info_dotted_self_ref(monkeypatch, helpers):\n    monkeypatch.setattr('helpers.page_info', helpers.page_info)\n    assert 1 + 1 == 2\n",
        "def test_page_info_call_target(monkeypatch, get_helpers):\n    monkeypatch.setattr(get_helpers(), 'page_info', get_helpers().page_info)\n    assert 1 + 1 == 2\n",
        "def test_modify_params_patch_object_bool(pkg):\n    from unittest.mock import patch\n    with patch.object(pkg, 'modify_params', True):\n        assert 1 + 1 == 2\n",
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_mp.py", src) == [], src
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_mp.py", src)) == {RuleId.SUT_MOCKING}, src

def test_destructive_control_flow_intersection() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    shim = "s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755); monkeypatch.setenv('PATH', str(tmp_path))"
    bad_cases = [
        f"import subprocess\ndef test_try(tmp_path, monkeypatch):\n    try:\n        {shim}\n    except Exception:\n        pass\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_try_call_exc(tmp_path, monkeypatch):\n    try:\n        {shim}\n    except Exception:\n        subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_try_fin(tmp_path, monkeypatch):\n    try:\n        {shim}\n    finally:\n        subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_try_else(tmp_path, monkeypatch):\n    try:\n        pass\n    except Exception:\n        pass\n    else:\n        {shim}\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_try_revoke(tmp_path, monkeypatch):\n    {shim}\n    try:\n        s.chmod(0o644)\n    except Exception:\n        pass\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_for(tmp_path, monkeypatch):\n    for _ in []:\n        {shim}\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\nasync def test_afor(tmp_path, monkeypatch, xs):\n    async for _ in xs:\n        {shim}\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_while(tmp_path, monkeypatch):\n    while False:\n        {shim}\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_for_else_brk(tmp_path, monkeypatch, xs, c):\n    for _ in xs:\n        if c:\n            break\n    else:\n        {shim}\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_for_rev(tmp_path, monkeypatch, xs):\n    {shim}\n    for _ in xs:\n        s.chmod(0o644)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef test_if_rev(tmp_path, monkeypatch, c):\n    {shim}\n    if c:\n        s.chmod(0o644)\n    subprocess.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef test_try_cmd():\n    try:\n        cmd = ['systemctl', 'stop']\n    except Exception:\n        cmd = ['echo', 'ok']\n    subprocess.run(cmd)\n",
    ]
    clean_cases = [
        f"import subprocess\ndef test_pre_try(tmp_path, monkeypatch):\n    {shim}\n    try:\n        assert 1 + 1 == 2\n    except Exception:\n        pass\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\ndef test_pre_loop(tmp_path, monkeypatch, xs):\n    {shim}\n    for _ in xs:\n        assert 1 + 1 == 2\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\ndef test_fin_ok(tmp_path, monkeypatch):\n    try:\n        {shim}\n    finally:\n        pass\n    subprocess.run(['systemctl', 'status'])\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_cf.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in clean_cases:
        assert scan_python_theater("tests/test_cf.py", src) == []

def test_helper_early_return_control_flow() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    shim = "s = d / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755); monkeypatch.setenv('PATH', str(d))"
    bad_cases = [
        f"import subprocess\ndef test_l(tmp_path, monkeypatch, ready):\n    def wire(d):\n        if not ready:\n            return\n        {shim}\n    wire(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch, ready):\n    if not ready:\n        return\n    {shim}\ndef test_m(tmp_path, monkeypatch, ready):\n    _wire(tmp_path, monkeypatch, ready)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch, ready):\n    if ready:\n        {shim}\n        return\n    subprocess.run(['systemctl', 'stop'])\ndef test_after_if(tmp_path, monkeypatch, ready):\n    _wire(tmp_path, monkeypatch, ready)\n",
        f"import subprocess\ndef _wire(d, monkeypatch, ready):\n    try:\n        if not ready:\n            return\n        {shim}\n    finally:\n        pass\ndef test_try_fin(tmp_path, monkeypatch, ready):\n    _wire(tmp_path, monkeypatch, ready)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch):\n    try:\n        {shim}\n        return\n    finally:\n        s.chmod(0o644)\ndef test_fin_revoke(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch, bad):\n    {shim}\n    if bad:\n        s.chmod(0o644)\n        return\ndef test_ret_revoke(tmp_path, monkeypatch, bad):\n    _wire(tmp_path, monkeypatch, bad)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch, xs):\n    for x in xs:\n        if x:\n            return\n    {shim}\ndef test_loop_ret(tmp_path, monkeypatch, xs):\n    _wire(tmp_path, monkeypatch, xs)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\nimport os\nfrom unittest.mock import patch\ndef _wire(d):\n    s = d / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    with patch.dict(os.environ, {{'PATH': str(d)}}):\n        return\ndef test_with_ret(tmp_path):\n    _wire(tmp_path)\n    subprocess.run(['systemctl', 'stop'])\n",
        "import subprocess\ndef _wire(d, monkeypatch):\n    return subprocess.run(['systemctl', 'stop'])\ndef test_ret_expr(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n",
        f"import subprocess\ndef _wire(d, monkeypatch):\n    return\n    {shim}\ndef test_dead(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _inner(d, monkeypatch, ready):\n    if not ready:\n        return\n    {shim}\ndef _outer(d, monkeypatch, ready):\n    _inner(d, monkeypatch, ready)\ndef test_nested(tmp_path, monkeypatch, ready):\n    _outer(tmp_path, monkeypatch, ready)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"from contextlib import contextmanager\nimport subprocess\n@contextmanager\ndef rev(d):\n    yield\n    (d / 'systemctl').chmod(0o644)\ndef _wire(d, monkeypatch):\n    {shim}\n    with rev(d):\n        return\ndef test_cm_rev(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch):\n    try:\n        {shim}\n        raise RuntimeError()\n    finally:\n        return\ndef test_fin_ret(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'stop'])\n",
    ]
    clean_cases = [
        f"import subprocess\ndef _wire(d, monkeypatch, done):\n    {shim}\n    if done:\n        return\n    assert 1 + 1 == 2\ndef test_post_shim_ret(tmp_path, monkeypatch, done):\n    _wire(tmp_path, monkeypatch, done)\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch):\n    try:\n        return\n    finally:\n        {shim}\ndef test_fin_shim(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch, ok):\n    if not ok:\n        raise RuntimeError('nope')\n    {shim}\ndef test_raise_guard(tmp_path, monkeypatch, ok):\n    _wire(tmp_path, monkeypatch, ok)\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\ndef test_dead_after_ret():\n    return\n    subprocess.run(['systemctl', 'stop'])\n",
        f"import subprocess\ndef _wire(d, monkeypatch):\n    {shim}\n    if False:\n        return\ndef test_both_shimmed(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'status'])\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_ret.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}
    for src in clean_cases:
        assert scan_python_theater("tests/test_ret.py", src) == []

def test_path_proof_join_normalizes_resolved_paths() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    shim_fn = "def _shim(d, monkeypatch):\n    s = d / 'systemctl'\n    s.write_text('#!/bin/sh\\n')\n    s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(d))\n"
    clean_cases = [
        f"import subprocess\n{shim_fn}def _wire(d, monkeypatch, ready):\n    if ready:\n        _shim(d, monkeypatch)\n        return\n    _shim(d, monkeypatch)\ndef test_ret_and_fall(tmp_path, monkeypatch, ready):\n    _wire(tmp_path, monkeypatch, ready)\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\n{shim_fn}def _wire(d, monkeypatch):\n    try:\n        _shim(d, monkeypatch)\n    except RuntimeError:\n        _shim(d, monkeypatch)\ndef test_try_except(tmp_path, monkeypatch):\n    _wire(tmp_path, monkeypatch)\n    subprocess.run(['systemctl', 'status'])\n",
        "import os, subprocess\ndef test_spellings(tmp_path, monkeypatch, c):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    if c:\n        monkeypatch.setenv('PATH', f\"{tmp_path}:{os.environ['PATH']}\")\n    else:\n        monkeypatch.setenv('PATH', str(s.parent))\n    subprocess.run(['systemctl', 'status'])\n",
        "import os, subprocess\ndef test_dirname_env(tmp_path, c):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    env = os.environ.copy()\n    if c:\n        env['PATH'] = str(tmp_path)\n    else:\n        env['PATH'] = os.path.dirname(s)\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"import subprocess\n{shim_fn}def test_extra_dir(tmp_path, monkeypatch, ready):\n    if ready:\n        _shim(tmp_path, monkeypatch)\n    else:\n        _shim(tmp_path, monkeypatch)\n        monkeypatch.setenv('PATH', f\"{{tmp_path / 'extra'}}:{{tmp_path}}\")\n    subprocess.run(['systemctl', 'status'])\n",
        "import subprocess\ndef test_rebind_after_env_ok(tmp_path, other):\n    d = tmp_path\n    s = d / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    env = {'PATH': str(d)}\n    d = other\n    subprocess.run(['systemctl', 'status'], env=env)\n",
    ]
    bad_cases = [
        f"import subprocess\n{shim_fn}def _wire(d, other, monkeypatch, ready):\n    if ready:\n        _shim(d, monkeypatch)\n        return\n    _shim(other, monkeypatch)\ndef test_diff_helper(tmp_path, other, monkeypatch, ready):\n    _wire(tmp_path, other, monkeypatch, ready)\n    subprocess.run(['systemctl', 'status'])\n",
        f"import subprocess\n{shim_fn}def _wire(d, other, monkeypatch):\n    try:\n        _shim(d, monkeypatch)\n    except RuntimeError:\n        monkeypatch.setenv('PATH', str(other))\ndef test_try_other(tmp_path, other, monkeypatch):\n    _wire(tmp_path, other, monkeypatch)\n    subprocess.run(['systemctl', 'status'])\n",
        "import subprocess\ndef test_multidir_no_leak(tmp_path, monkeypatch, c):\n    d1, d2, d3 = tmp_path / 'a', tmp_path / 'b', tmp_path / 'c'\n    s = d2 / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    if c:\n        monkeypatch.setenv('PATH', f'{d1}:{d2}')\n    else:\n        monkeypatch.setenv('PATH', f'{d1}:{d3}')\n    subprocess.run(['systemctl', 'status'])\n",
        "import subprocess\ndef test_triple_no_leak(tmp_path, monkeypatch, c1, c2):\n    d1, d2, d3 = tmp_path / 'a', tmp_path / 'b', tmp_path / 'c'\n    s = d2 / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    if c1:\n        monkeypatch.setenv('PATH', f'{d1}:{d2}')\n    else:\n        monkeypatch.setenv('PATH', f'{d1}:{d3}')\n    if c2:\n        monkeypatch.setenv('PATH', f'{d2}:{d3}')\n    subprocess.run(['systemctl', 'status'])\n",
        "import subprocess\ndef test_rebind_before_env_bad(tmp_path, other):\n    d = tmp_path\n    s = d / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    d = other\n    env = {'PATH': str(d)}\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        "import os, subprocess\nfrom pathlib import Path\ndef test_environ_path_literal_bad(monkeypatch):\n    s = Path('PATH') / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    monkeypatch.setenv('PATH', os.environ['PATH'])\n    subprocess.run(['systemctl', 'status'])\n",
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_join.py", src) == []
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_join.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}

def test_path_segments_and_mutations() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    setup = "import os, subprocess\nfrom unittest.mock import patch\ndef test_x(tmp_path, monkeypatch, c):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n"
    clean_cases = [
        f"{setup}    monkeypatch.setenv('PATH', f'{{tmp_path}}:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    b = tmp_path / 'bin' / 'systemctl'; b.write_text('#!/bin/sh\\n'); b.chmod(0o755)\n    monkeypatch.setenv('PATH', f'{{tmp_path}}/bin:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    p = f'{{tmp_path}}'\n    monkeypatch.setenv('PATH', f'{{p}}:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', f'{{s.parent}}:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.setenv('PATH', f'{{tmp_path}}/extra', prepend=':')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', os.pathsep.join([str(tmp_path), '/usr/bin']))\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    monkeypatch.delenv('PATH', raising=False)\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ['PATH'] += ':/usr/bin'\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ.update({{'FOO': '1'}})\n    subprocess.run(['systemctl', 'status'])\n",
    ]
    bad_cases = [
        f"{setup}    monkeypatch.setenv('PATH', f'{{tmp_path}}/bin:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', f'{{tmp_path}}bin:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', f'/usr/bin:{{tmp_path}}')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', f\"{{os.environ['PATH']}}:{{tmp_path}}\")\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', f'{{s.parent}}/bin:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    p = f'{{tmp_path}}/bin:/usr/bin'\n    monkeypatch.setenv('PATH', p)\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.delenv('PATH', raising=False)\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.delitem(os.environ, 'PATH', raising=False)\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    del os.environ['PATH']\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ.pop('PATH', None)\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ.clear()\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.unsetenv('PATH')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.undo()\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    if c:\n        monkeypatch.delenv('PATH')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.setenv('PATH', '/usr/bin', prepend=':')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ['PATH'] += 'bin'\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    env = os.environ.copy(); env['PATH'] = str(tmp_path); env.pop('PATH')\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    env = os.environ.copy(); monkeypatch.delitem(env, 'PATH')\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    env = os.environ.copy(); del env['PATH']\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}; env.clear()\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    monkeypatch.setenv('PATH', f':{{tmp_path}}')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    if c:\n        del env['PATH']\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.putenv('PATH', f'{{tmp_path}}/bin:/usr/bin')\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    with patch.dict(os.environ, {{'PATH': f'{{tmp_path}}/bin:/usr/bin'}}):\n        subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    os.environ.update(extra_env)\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    p = str(tmp_path) if c else '/usr/bin'\n    monkeypatch.setenv('PATH', p)\n    subprocess.run(['systemctl', 'status'])\n",
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_seg.py", src) == [], src
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_seg.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}, src

def test_unittest_mock_only_assertions() -> None:
    bad_cases = [
        "import unittest\nclass T(unittest.TestCase):\n    def test_c(self, mock):\n        self.assertTrue(mock.called)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_cnt(self, mock):\n        self.assertEqual(mock.call_count, 1)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_rev(self, mock):\n        self.assertEqual(1, mock.call_count, 'once')\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_f(self, mock):\n        self.assertFalse(mock.called)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_n(self, mock):\n        self.assertIsNone(mock.call_args)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_gt(self, mock):\n        self.assertGreater(mock.call_count, 0)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_len(self, mock):\n        self.assertEqual(len(mock.call_args_list), 1)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_inst(self, mock):\n        self.assertIsInstance(mock.call_count, int)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_not_inst(self, mock):\n        self.assertNotIsInstance(mock.call_args, dict)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_custom(self, mock):\n        self.assertCustom(mock.call_count, 'ok')\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_kw(self, mock):\n        self.assertTrue(expr=mock.called)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_regex_str(self, mock):\n        self.assertRegex(str(mock.call_args), 'x')\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_is_type(self, mock):\n        self.assertIs(type(mock.call_count), int)\n",
    ]
    clean_cases = [
        "import unittest\nclass T(unittest.TestCase):\n    def test_mix(self, mock):\n        self.assertTrue(mock.called)\n        self.assertEqual(2 + 2, 4)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_msg(self, mock):\n        self.assertEqual(2 + 2, 4, msg=mock.call_count)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_inst_msg(self, mock, res):\n        self.assertIsInstance(res, int, msg=mock.call_count)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_inst_pos_msg(self, mock, res):\n        self.assertIsInstance(res, int, mock.call_count)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_rv(self, mock):\n        self.assertEqual(mock.return_value, 4)\n",
        "import unittest\nclass T(unittest.TestCase):\n    def test_both(self, mock, res):\n        self.assertTrue(res.ok and mock.called)\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_ut.py", src)) == {RuleId.MOCK_ONLY_THEATER}, src
    for src in clean_cases:
        assert scan_python_theater("tests/test_ut.py", src) == [], src

def test_env_alias_identity_tracking() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    setup = "import os, subprocess\nfrom unittest.mock import patch\ndef test_x(tmp_path, monkeypatch, c):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n"
    bad_cases = [
        f"{setup}    env = os.environ.copy(); env['PATH'] = str(tmp_path)\n    alias = env\n    alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    a = env; b = a\n    b.pop('PATH')\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    del alias['PATH']\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    alias.update({{'PATH': '/usr/bin'}})\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    alias |= {{'PATH': '/usr/bin'}}\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    monkeypatch.delitem(alias, 'PATH')\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    alias.clear()\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    a = b = env\n    b['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=a)\n",
        f"{setup}    a = b = {{'PATH': str(tmp_path)}}\n    b['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=a)\n",
        f"{setup}    monkeypatch.setenv('PATH', str(tmp_path))\n    alias = os.environ\n    alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    alias = os.environ\n    monkeypatch.setenv('PATH', str(tmp_path))\n    monkeypatch.delenv('PATH')\n    subprocess.run(['systemctl', 'status'], env=alias)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env if c else {{}}\n    alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    if c:\n        alias = env\n    else:\n        alias = {{}}\n    alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    if c:\n        alias = env\n        alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    alias['PATH'] = '/usr/bin'\n    monkeypatch.setenv('PATH', f\"{{env['PATH']}}:/usr/bin\")\n    subprocess.run(['systemctl', 'status'])\n",
        f"{setup}    def clobber(d):\n        d['PATH'] = '/usr/bin'\n    env = {{'PATH': str(tmp_path)}}\n    clobber(env)\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    with patch.dict(alias, {{'PATH': '/usr/bin'}}):\n        subprocess.run(['systemctl', 'status'], env=env)\n",
    ]
    clean_cases = [
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    copy_env = env.copy()\n    copy_env['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    copy_env = dict(env)\n    copy_env['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    copy_env = {{**env}}\n    copy_env['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    env = {{'PATH': str(tmp_path)}}\n    alias['PATH'] = '/usr/bin'\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    env |= {{'FOO': '1'}}\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = {{'PATH': str(tmp_path)}}\n    alias = env\n    alias['PATH'] = '/usr/bin'\n    alias['PATH'] = str(tmp_path)\n    subprocess.run(['systemctl', 'status'], env=env)\n",
        f"{setup}    env = os.environ.copy(); env['PATH'] = str(tmp_path)\n    alias = env\n    with patch.dict(alias, {{'PATH': '/usr/bin'}}):\n        pass\n    subprocess.run(['systemctl', 'status'], env=env)\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_alias.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}, src
    for src in clean_cases:
        assert scan_python_theater("tests/test_alias.py", src) == [], src

def test_conditional_command_fstring_and_string_helpers() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    bad_cases = [
        "import subprocess\ndef test_a(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([f'{binary}', 'status'])\n",
        "import subprocess\ndef test_b(dry_run):\n    binary = 'systemctl' if not dry_run else 'echo'\n    subprocess.run([f'{binary}', 'status'])\n",
        "import subprocess\ndef test_c(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run(f'{binary} status', shell=True)\n",
        "import subprocess\ndef test_d(dry_run):\n    subprocess.run([f\"{'echo' if dry_run else 'systemctl'}\", 'status'])\n",
        "import subprocess\ndef test_e(dry_run):\n    if dry_run:\n        binary = 'echo'\n    else:\n        binary = 'systemctl'\n    subprocess.run([f'{binary}', 'status'])\n",
        "import subprocess\ndef test_f(use_abs, dry_run):\n    prefix = '/usr/bin/' if use_abs else ''\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([f'{prefix}{binary}', 'status'])\n",
        "import subprocess\ndef test_g(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    cmd = f\"{f'{binary}'} status\"\n    subprocess.run(cmd, shell=True)\n",
        "import shlex, subprocess\ndef test_h(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run(shlex.split(f'{binary} status'))\n",
        "import subprocess\ndef test_i(dry_run):\n    cmd = 'echo ok' if dry_run else 'systemctl status'\n    subprocess.run(cmd.split())\n",
        "import os, subprocess\ndef test_j(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([os.path.join('/usr/bin', binary), 'status'])\n",
        "import os, subprocess\ndef test_k(rel, dry_run):\n    prefix = '' if rel else '/usr/bin'\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([os.path.join(prefix, binary), 'status'])\n",
        "import subprocess\ndef test_l(direct, dry_run):\n    wrapper = '' if direct else 'env FOO=1 '\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run(f'{wrapper}{binary} status', shell=True)\n",
        "import subprocess\ndef test_m(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run(f'{binary} status'.split())\n",
    ]
    clean_cases = [
        "import subprocess\ndef test_ok1(dry_run):\n    binary = 'echo' if dry_run else 'printf'\n    subprocess.run([f'{binary}', 'systemctl'])\n",
        "import subprocess\ndef test_ok2(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([f'{binary}', '--help'])\n",
        "import subprocess\ndef test_ok3(tmp_path, monkeypatch, dry_run):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([f'{binary}', 'status'])\n",
        "import subprocess\ndef test_ok4(dry_run):\n    cmd = 'echo ok' if dry_run else 'printf systemctl'\n    subprocess.run(cmd.split())\n",
        "import os, subprocess\ndef test_ok5(dry_run):\n    binary = 'echo' if dry_run else 'printf'\n    subprocess.run([os.path.join('/usr/bin', binary), 'systemctl'])\n",
        "import subprocess\ndef test_ok6():\n    subprocess.run([f''], shell=True)\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_fstr.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}, src
    for src in clean_cases:
        assert scan_python_theater("tests/test_fstr.py", src) == [], src

def test_string_and_list_concatenation_commands() -> None:  # theater: allow - AST scanner test passes source strings, never runs subprocess
    bad_cases = [
        "import subprocess\ndef test_prefix_lit():\n    prefix = '/usr/bin/'\n    subprocess.run([prefix + 'systemctl', 'status'])\n",
        "import subprocess\ndef test_var_plus_var():\n    prefix = '/usr/bin/'\n    binary = 'systemctl'\n    subprocess.run([prefix + binary, 'status'])\n",
        "import subprocess\ndef test_chained_parts():\n    a = 'sys'\n    b = 'tem'\n    subprocess.run([a + b + 'ctl', 'status'])\n",
        "import subprocess\ndef test_cond_concat(use_abs, dry_run):\n    prefix = '/usr/bin/' if use_abs else ''\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run([prefix + binary, 'status'])\n",
        "import subprocess\ndef test_if_branch_prefix(use_abs):\n    if use_abs:\n        prefix = '/usr/bin/'\n    else:\n        prefix = ''\n    subprocess.run([prefix + 'systemctl', 'status'])\n",
        "import subprocess\ndef test_shell_concat():\n    wrapper = 'env FOO=1 '\n    subprocess.run(wrapper + 'systemctl status', shell=True)\n",
        "import subprocess\ndef test_split_concat(dry_run):\n    binary = 'echo' if dry_run else 'systemctl'\n    subprocess.run((binary + ' status').split())\n",
        "import shlex, subprocess\ndef test_shlex_concat():\n    prefix = '/usr/bin/'\n    subprocess.run(shlex.split(prefix + 'systemctl status'))\n",
        "import subprocess\ndef test_unk_prefix_concat(prefix):\n    subprocess.run([prefix + 'systemctl', 'status'])\n",
        "import os, subprocess\ndef test_join_plus_str():\n    subprocess.run([os.path.join('/usr', 'bin') + '/systemctl', 'status'])\n",
        "import subprocess\ndef test_list_plus_list():\n    base = ['env', 'FOO=1']\n    subprocess.run(base + ['systemctl', 'status'])\n",
    ]
    clean_cases = [
        "import subprocess\ndef test_ok_prefix_echo():\n    prefix = '/usr/bin/'\n    subprocess.run([prefix + 'echo', 'systemctl'])\n",
        "import subprocess\ndef test_ok_shell_echo():\n    prefix = 'echo '\n    subprocess.run(prefix + 'systemctl', shell=True)\n",
        "import subprocess\ndef test_ok_prefix_help():\n    prefix = '/usr/bin/'\n    subprocess.run([prefix + 'systemctl', '--help'])\n",
        "import subprocess\ndef test_ok_empty_prefix_shimmed(tmp_path, monkeypatch):\n    s = tmp_path / 'systemctl'; s.write_text('#!/bin/sh\\n'); s.chmod(0o755)\n    monkeypatch.setenv('PATH', str(tmp_path))\n    prefix = ''\n    subprocess.run([prefix + 'systemctl', 'status'])\n",
        "import subprocess\ndef test_ok_unk_list_concat(args):\n    subprocess.run(args + ['systemctl'])\n",
        "import subprocess\ndef test_ok_list_concat_echo():\n    base = ['echo', 'ok']\n    subprocess.run(base + ['systemctl'])\n",
        "import subprocess\ndef test_ok_split_concat():\n    binary = 'echo'\n    subprocess.run((binary + ' systemctl').split())\n",
    ]
    for src in bad_cases:
        assert _rules(scan_python_theater("tests/test_concat.py", src)) == {RuleId.DESTRUCTIVE_UNSHIMMED}, src
    for src in clean_cases:
        assert scan_python_theater("tests/test_concat.py", src) == [], src

def test_syntax_error_raises_value_error() -> None:
    with pytest.raises(ValueError, match="parse error"):
        scan_python_theater("tests/broken.py", "def broken(:\n")


def test_scan_allows_skips_tokenize_without_hint_and_keeps_escaped_docstring(monkeypatch: pytest.MonkeyPatch) -> None:
    import ast, tokenize
    from assertgate.rules.python_ast import _scan_allows

    calls = 0
    orig = tokenize.generate_tokens

    def counting(readline):
        nonlocal calls
        calls += 1
        return orig(readline)

    monkeypatch.setattr(tokenize, "generate_tokens", counting)
    no_hint = "def test_plain():\n    x = 1 # normal comment\n    assert x == 1\n"
    f0, r0 = _scan_allows(ast.parse(no_hint), no_hint, "tests/plain.py")
    assert f0 == [] and r0 == set() and calls == 0

    esc_doc = 'def test_esc():\n    "\\x74heater: allow"\n    assert 1 == 1\n'
    f1, r1 = _scan_allows(ast.parse(esc_doc), esc_doc, "tests/esc.py")
    assert len(f1) == 1 and f1[0].rule_id == RuleId.UNREASONED_ALLOW and r1 == set() and calls == 0

    cmt_src = "def test_cmt():\n    # theater: allow\n    # ASSERTGATE: allow ticket-9\n    assert 1 == 1\n"
    f2, r2 = _scan_allows(ast.parse(cmt_src), cmt_src, "tests/cmt.py")
    assert [f.line for f in f2] == [2] and r2 == {3} and calls == 1


def test_attr_identity_check_warns_only_with_real_assertion() -> None:
    from assertgate.cli import run_scan
    from assertgate.models import Severity

    warn_cases = [
        # Mirrors Track B #123 (anthropics/anthropic-sdk-python@2a5f51c8)
        "def test_text_stream(stream):\n    assert stream.text_stream is stream.text_stream\n    assert list(stream.text_stream) == ['Hello']\n",
        # Mirrors Track B #124 (streamlit/streamlit@257129f8)
        "def test_header_extras(card):\n    assert card.header_extras is card.header_extras\n    assert card.header_extras is not card\n",
        # Chained attribute access on a named root
        "def test_chained(client):\n    assert client.stream.text_stream is client.stream.text_stream\n    assert client.stream is not None\n",
    ]
    for src in warn_cases:
        findings = scan_python_theater("tests/test_prop.py", src)
        assert [(f.rule_id, f.severity, f.line) for f in findings] == [(RuleId.HOLLOW_ASSERTION, Severity.WARNING, 2)], src
        assert findings[0].message == "property identity check or tautological assertion"

    # Mixed property-identity check + constant hollow assert keeps constant as ERROR
    mixed = "def test_mix(obj):\n    assert obj.prop is obj.prop\n    assert True\n    assert obj.value == 1\n"
    mf = scan_python_theater("tests/test_mix.py", mixed)
    assert [(f.line, f.severity) for f in mf] == [(2, Severity.WARNING), (3, Severity.ERROR)]

    # Fail-closed cases that must stay ERROR
    error_cases = [
        ("solo_attr_is", "def test_solo(obj):\n    assert obj.prop is obj.prop\n", {RuleId.HOLLOW_ASSERTION}),
        ("mock_plus_attr_is", "def test_mp(m, obj):\n    m.assert_called_once()\n    assert obj.prop is obj.prop\n", {RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION}),
        ("uncalled_real_fn", "def test_dead(obj):\n    def inner():\n        assert obj.val == 1\n    assert obj.prop is obj.prop\n", {RuleId.HOLLOW_ASSERTION}),
        ("attr_eq_not_is", "def test_eq(obj):\n    assert obj.prop == obj.prop\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("local_name_is", "def test_nm(x, obj):\n    assert x is x\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("subscript_root_is", "def test_sub(items, obj):\n    assert items[0].prop is items[0].prop\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("const_root_is", "def test_c(obj):\n    assert (1).real is (1).real\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("call_root_is", "def test_call(make, obj):\n    assert make().prop is make().prop\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("const_true", "def test_t(obj):\n    assert True\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("std_assert_eq", "import numpy as np\ndef test_std(obj):\n    np.testing.assert_equal(obj.prop, obj.prop)\n    assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
        ("unittest_assert_true", "import unittest\nclass T(unittest.TestCase):\n    def test_u(self, obj):\n        self.assertTrue(True)\n        assert obj.val == 1\n", {RuleId.HOLLOW_ASSERTION}),
    ]
    for label, src, expected_rules in error_cases:
        findings = scan_python_theater("tests/test_bad.py", src)
        assert _rules(findings) == expected_rules, (label, findings)
        assert all(f.severity == Severity.ERROR for f in findings), (label, findings)

    # Dropping the companion real assertion in an edit must escalate back to ERROR (not suppressed as preexisting)
    diff = "diff --git a/tests/test_prop.py b/tests/test_prop.py\n--- a/tests/test_prop.py\n+++ b/tests/test_prop.py\n@@ -1,3 +1,2 @@\n def test_prop(obj):\n     assert obj.prop is obj.prop\n-    assert obj.prop is not obj\n"
    old_s = "def test_prop(obj):\n    assert obj.prop is obj.prop\n    assert obj.prop is not obj\n"
    new_s = "def test_prop(obj):\n    assert obj.prop is obj.prop\n"
    rep = run_scan(diff, base_sources={"tests/test_prop.py": old_s}, head_sources={"tests/test_prop.py": new_s})
    hollow_errs = [f for f in rep.findings if f.rule_id == RuleId.HOLLOW_ASSERTION]
    assert len(hollow_errs) == 1 and hollow_errs[0].severity == Severity.ERROR

    # Adding obj.prop is obj.prop in an edit must remain blocked by tampering tautology detection
    add_diff = "diff --git a/tests/test_edit.py b/tests/test_edit.py\n--- a/tests/test_edit.py\n+++ b/tests/test_edit.py\n@@ -1,2 +1,3 @@\n def test_edit(obj):\n     assert obj.val == 1\n+    assert obj.prop is obj.prop\n"
    rep_add = run_scan(
        add_diff,
        base_sources={"tests/test_edit.py": "def test_edit(obj):\n    assert obj.val == 1\n"},
        head_sources={"tests/test_edit.py": "def test_edit(obj):\n    assert obj.val == 1\n    assert obj.prop is obj.prop\n"},
    )
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR for f in rep_add.findings)


def test_patch_object_passthrough_spy_exempts_sut_mocking_only() -> None:
    clean_cases = [
        # Mirrors huggingface/transformers@71c2a8c1 (wraps exact target + real assertions)
        (
            "from unittest import mock\n"
            "def test_decode(processor):\n"
            "    with mock.patch.object(processor.audio_tokenizer, 'decode', wraps=processor.audio_tokenizer.decode) as spy:\n"
            "        out = processor.decode([1, 2])\n"
            "    assert spy.call_args.args[0] == [1, 2]\n"
            "    assert out == [1, 2]\n"
        ),
        # Unbound with patch.object(..., side_effect=...)
        (
            "from unittest.mock import patch\n"
            "def test_setup_defaults(WorkController, Worker):\n"
            "    with patch.object(WorkController, 'setup_defaults', autospec=True, side_effect=WorkController.setup_defaults):\n"
            "        w = Worker()\n"
            "    assert w.ready is True\n"
        ),
        # Async with
        (
            "from unittest.mock import patch\n"
            "async def test_fetch(client):\n"
            "    async with patch.object(client, 'fetch', wraps=client.fetch) as spy:\n"
            "        res = await client.fetch('/x')\n"
            "    assert spy.call_count >= 0 and res == 'ok'\n"
        ),
        # Unbound direct call + safe read-only mock inspection on obj.attr
        (
            "from unittest.mock import patch\n"
            "def test_decode(p):\n"
            "    with patch.object(p, 'decode', wraps=p.decode):\n"
            "        out = p.decode([1, 2])\n"
            "        assert p.decode.call_count == 1\n"
            "    assert out == [1, 2]\n"
        ),
        # Sequential spies on the same target
        (
            "from unittest.mock import patch\n"
            "def test_decode(p):\n"
            "    with patch.object(p, 'decode', wraps=p.decode) as spy1:\n"
            "        r1 = p.decode(1)\n"
            "    with patch.object(p, 'decode', wraps=p.decode) as spy2:\n"
            "        r2 = p.decode(2)\n"
            "    assert r1 == 1 and r2 == 2 and spy1.call_count == 1 and spy2.call_count == 1\n"
        ),
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_spy.py", src) == [], src

    # Mirrors celery/celery@8a2f3872: no sut_mocking, still caught by mock_only_theater
    celery_src = (
        "from unittest.mock import patch\n"
        "def test_setup_defaults_called_once(WorkController, Worker):\n"
        "    with patch.object(WorkController, 'setup_defaults', autospec=True, side_effect=WorkController.setup_defaults) as setup_defaults:\n"
        "        Worker()\n"
        "    setup_defaults.assert_called_once()\n"
    )
    assert _rules(scan_python_theater("tests/test_worker.py", celery_src)) == {RuleId.MOCK_ONLY_THEATER}

    # Fail-closed cases that must still report sut_mocking
    bad_cases = [
        ("plain_patch", "def test_decode(p):\n    with patch.object(p, 'decode'):\n        assert p.decode() == 1\n"),
        ("wrong_wraps", "def test_decode(p, q):\n    with patch.object(p, 'decode', wraps=q.decode):\n        assert p.decode() == 1\n"),
        ("wrong_side_effect", "def test_decode(p):\n    with patch.object(p, 'decode', side_effect=lambda: 1):\n        assert p.decode() == 1\n"),
        ("both_wraps_and_se", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode, side_effect=lambda: 1):\n        assert p.decode() == 1\n"),
        ("return_value_override", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode, return_value=1):\n        assert p.decode() == 1\n"),
        ("new_pos_arg", "def test_decode(p):\n    with patch.object(p, 'decode', lambda: 1, wraps=p.decode):\n        assert p.decode() == 1\n"),
        ("unknown_kw", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode, _mock_return_value=1):\n        assert p.decode() == 1\n"),
        ("kwargs_splat", "def test_decode(p, kw):\n    with patch.object(p, 'decode', wraps=p.decode, **kw):\n        assert p.decode() == 1\n"),
        ("mutated_return_value", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        spy.return_value = 1\n        assert p.decode() == 1\n"),
        ("mutated_side_effect", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        spy.side_effect = lambda: 1\n        assert p.decode() == 1\n"),
        ("configure_mock", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        spy.configure_mock(return_value=1)\n        assert p.decode() == 1\n"),
        ("spy_dunder_init", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        spy.__init__(return_value=99)\n        assert p.decode() == 99\n"),
        ("spy_mangled_setter", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        spy._NonCallableMock__set_return_value(99)\n        assert p.decode() == 99\n"),
        ("alias_escape", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        s = spy\n        assert p.decode() == 1\n"),
        ("setattr_alias", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        setattr(spy, 'return_value', 1)\n        assert p.decode() == 1\n"),
        ("unbound_direct_return_value", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        p.decode.return_value = 42\n        assert p.decode(1) == 42\n"),
        ("bound_direct_return_value", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        p.decode.return_value = 42\n        assert p.decode(1) == 42\n"),
        ("unbound_direct_side_effect", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        p.decode.side_effect = lambda: 42\n        assert p.decode() == 42\n"),
        ("unbound_direct_configure_mock", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        p.decode.configure_mock(return_value=42)\n        assert p.decode() == 42\n"),
        ("bound_direct_configure_mock", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        p.decode.configure_mock(return_value=42)\n        assert p.decode() == 42\n"),
        ("unbound_direct_setattr", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        setattr(p.decode, 'return_value', 42)\n        assert p.decode() == 42\n"),
        ("bound_direct_setattr", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        setattr(p.decode, 'return_value', 42)\n        assert p.decode() == 42\n"),
        ("unbound_direct_alias", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        m = p.decode\n        m.return_value = 42\n        assert p.decode() == 42\n"),
        ("bound_direct_alias", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        m = p.decode\n        m.return_value = 42\n        assert p.decode() == 42\n"),
        ("unbound_direct_getattr", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        m = getattr(p, 'decode')\n        m.return_value = 42\n        assert p.decode() == 42\n"),
        ("unbound_direct_dunder_init", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        p.decode.__init__(return_value=99)\n        assert p.decode() == 99\n"),
        ("unbound_direct_mangled_setter", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode):\n        p.decode._NonCallableMock__set_return_value(99)\n        assert p.decode() == 99\n"),
        ("target_mutated", "def test_decode(p):\n    p.decode = lambda: 1\n    with patch.object(p, 'decode', wraps=p.decode):\n        assert p.decode() == 1\n"),
        ("target_setattr", "def test_decode(p):\n    setattr(p, 'decode', lambda: 1)\n    with patch.object(p, 'decode', wraps=p.decode):\n        assert p.decode() == 1\n"),
        ("non_with_start", "def test_decode(p):\n    cm = patch.object(p, 'decode', wraps=p.decode)\n    m = cm.start()\n    m.return_value = 1\n    assert p.decode() == 1\n"),
        ("decorator_form", "@patch.object(p, 'decode', wraps=p.decode)\ndef test_decode(m):\n    m.return_value = 1\n    assert p.decode() == 1\n"),
        ("call_root", "def test_decode(get_p):\n    with patch.object(get_p(), 'decode', wraps=get_p().decode):\n        assert 1 + 1 == 2\n"),
        ("tuple_alias", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as (spy,):\n        assert p.decode() == 1\n"),
        ("reused_alias", "def test_decode(p):\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        assert p.decode() == 1\n    with patch.object(p, 'decode', wraps=p.decode) as spy:\n        assert p.decode() == 1\n"),
    ]
    for label, src in bad_cases:
        assert _rules(scan_python_theater("tests/test_bad_spy.py", src)) == {RuleId.SUT_MOCKING}, (label, src)


def test_distinct_pkg_collaborator_patch_exempts_sut_mocking_only() -> None:
    clean_cases = [
        # Mirrors browser-use/browser-use@518b6393 and 9eee74e3
        (
            "def test_page_info_wrapper_is_skipped(monkeypatch):\n"
            "    from browser_harness import helpers\n"
            "    from browser_use.repl import page_info\n"
            "    def harness_page_info():\n"
            "        return {}\n"
            "    monkeypatch.setattr(helpers, 'page_info', harness_page_info)\n"
            "    page_info.install()\n"
            "    assert helpers.page_info is harness_page_info\n"
        ),
        # Module-level imports + patch.object + keyword value=
        (
            "from unittest.mock import patch\n"
            "from dep_pkg import helpers\n"
            "from app_pkg.repl import page_info\n"
            "def test_page_info_behavior(monkeypatch):\n"
            "    with patch.object(helpers, 'page_info', return_value={'ok': True}):\n"
            "        res = page_info.install()\n"
            "    assert res == {'ok': True}\n"
        ),
        (
            "from dep_pkg import helpers\n"
            "from app_pkg.repl import page_info\n"
            "def test_page_info_kw_value(monkeypatch):\n"
            "    monkeypatch.setattr(helpers, 'page_info', value=lambda: 1)\n"
            "    assert page_info.install() == 1\n"
        ),
        # Direct callable target import + unrelated patch on another package
        (
            "from unittest.mock import patch\n"
            "def test_sync_data_uses_adapter(monkeypatch):\n"
            "    from ext_sdk import client\n"
            "    from my_app.sync import sync_data\n"
            "    with patch('ext_sdk.timeout', 5):\n"
            "        monkeypatch.setattr(client, 'sync_data', lambda: 'ok')\n"
            "        assert sync_data() == 'ok'\n"
        ),
    ]
    for src in clean_cases:
        assert scan_python_theater("tests/test_collab.py", src) == [], src

    # Still caught by mock_only_theater when there are no real assertions
    mock_only_src = (
        "from unittest.mock import patch\n"
        "def test_page_info_called(monkeypatch):\n"
        "    from dep_pkg import helpers\n"
        "    from app_pkg.repl import page_info\n"
        "    with patch.object(helpers, 'page_info') as spy:\n"
        "        page_info.install()\n"
        "    spy.assert_called_once()\n"
    )
    assert _rules(scan_python_theater("tests/test_collab_mock.py", mock_only_src)) == {RuleId.MOCK_ONLY_THEATER}

    # Fail-closed cases that must still report sut_mocking
    bad_cases = [
        ("same_pkg", "def test_page_info_x(monkeypatch):\n    from app.other import helpers\n    from app.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("relative_import", "def test_page_info_x(monkeypatch):\n    from .other import helpers\n    from app.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("target_not_called", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert helpers.page_info() == 1\n"),
        ("target_called_only_in_nested_def", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    def unused():\n        return page_info.install()\n    assert helpers.page_info() == 1\n"),
        ("disallowed_sys", "def test_page_info_x(monkeypatch):\n    import sys\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(sys, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("aliased_target", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    p = page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n    assert p is not None\n"),
        ("string_patch_on_target", "from unittest.mock import patch\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    with patch('app_pkg.repl.page_info.install', return_value=1):\n        assert page_info.install() == 1\n"),
        ("patch_sys_modules", "from unittest.mock import patch\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    with patch.dict('sys.modules', {'app_pkg.repl.page_info': helpers}):\n        assert page_info.install() == 1\n"),
        ("patch_parent_pkg", "from unittest.mock import patch\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    with patch('app_pkg.repl'):\n        assert page_info.install() == 1\n"),
        ("mp_setitem_modules", "import sys\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    monkeypatch.setitem(sys.modules, 'app_pkg.repl.page_info', helpers)\n    assert page_info.install() == 1\n"),
        ("sys_modules_update", "import sys\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    sys.modules.update({'app_pkg.repl.page_info': helpers})\n    assert page_info.install() == 1\n"),
        ("aliased_patch_import", "def test_page_info_x(monkeypatch):\n    from unittest.mock import patch as p\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    with p('app_pkg.repl.page_info.install'):\n        assert page_info.install() == 1\n"),
        ("dynamic_patch_arg", "from unittest.mock import patch\ndef test_page_info_x(monkeypatch, name):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    with patch(name):\n        assert page_info.install() == 1\n"),
        ("exec_escape", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    exec('x = 1')\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("star_import", "from other import *\ndef test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("rebound_helpers", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    helpers = page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
        ("import_after_patch", "def test_page_info_x(monkeypatch):\n    from dep_pkg import helpers\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    from app_pkg.repl import page_info\n    assert page_info.install() == 1\n"),
        ("kwargs_splat", "def test_page_info_x(monkeypatch, kw):\n    from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1, **kw)\n    assert page_info.install() == 1\n"),
        ("conditional_import", "def test_page_info_x(monkeypatch, flag):\n    if flag:\n        from dep_pkg import helpers\n    from app_pkg.repl import page_info\n    monkeypatch.setattr(helpers, 'page_info', lambda: 1)\n    assert page_info.install() == 1\n"),
    ]
    for label, src in bad_cases:
        assert RuleId.SUT_MOCKING in _rules(scan_python_theater("tests/test_bad_collab.py", src)), (label, src)

