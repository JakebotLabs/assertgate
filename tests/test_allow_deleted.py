"""Behavioral tests for reasoned allow-deleted overrides."""
from __future__ import annotations

import pytest

from assertgate.cli import run_scan
from assertgate.models import RuleId, Severity
from assertgate.rules.python_tampering import scan_python_tampering
from assertgate.rules.ts_js_tampering import scan_ts_tampering


def _diff_hdr(old_p: str, new_p: str, old_t: str, new_t: str, *, status: str = "modified") -> str:
    ol, nl = (old_t.splitlines() if old_t else []), (new_t.splitlines() if new_t else [])
    if status == "deleted":
        body = f"deleted file mode 100644\n--- a/{old_p}\n+++ /dev/null\n@@ -1,{len(ol)} +0,0 @@\n" + "".join(f"-{x}\n" for x in ol)
        return f"diff --git a/{old_p} b/{old_p}\n{body}"
    if status == "added":
        body = f"new file mode 100644\n--- /dev/null\n+++ b/{new_p}\n@@ -0,0 +1,{len(nl)} @@\n" + "".join(f"+{x}\n" for x in nl)
        return f"diff --git a/{new_p} b/{new_p}\n{body}"
    body = f"--- a/{old_p}\n+++ b/{new_p}\n@@ -1,{len(ol)} +1,{len(nl)} @@\n" + "".join(f"-{x}\n" for x in ol) + "".join(f"+{x}\n" for x in nl)
    return f"diff --git a/{old_p} b/{new_p}\n{body}"


def test_python_same_file_allow_deleted_and_module_docstring() -> None:
    old = "class TestLegacy:\n    def test_old(self):\n        assert 1 == 1\ndef test_other():\n    assert 2 == 2\ndef test_keep():\n    assert 3 == 3\n"
    new = '"""Module.\nassertgate: allow-deleted test_other - retired helper\n"""\n# THEATER: ALLOW-DELETED TestLegacy.test_old: retired endpoint\ndef test_keep():\n    assert 3 == 3\n'
    assert scan_python_tampering("tests/test_a.py", old, new, preset="strict") == []
    old2 = "class TestS:\n    def test_gone(self):\n        assert 1 == 1\n    def test_stay(self):\n        assert 2 == 2\n"
    f2 = scan_python_tampering("tests/test_a.py", old2, "# assertgate: allow-deleted test_gone - retired\n")
    assert [(f.rule_id, f.severity, f.symbol) for f in f2] == [(RuleId.ASSERTION_DELETED, Severity.ERROR, "TestS.test_stay")]
    new_q = "# assertgate: allow-deleted tests/test_a.py::TestS.test_gone - retired\n# assertgate: allow-deleted tests/test_a.py::TestS.test_stay - retired\n"
    assert scan_python_tampering("./tests/test_a.py", old2, new_q) == []
    assert {f.symbol for f in scan_python_tampering("tests/test_a.py", old2, "# assertgate: allow-deleted tests/test_a.py - retired\n")} == {"TestS.test_gone", "TestS.test_stay"}


def test_python_allow_deleted_does_not_bypass_other_rules() -> None:
    old = "def test_old():\n    assert 1 == 1\ndef test_m(hook):\n    assert 2 == 2\n"
    new = "# assertgate: allow-deleted test_old - retired feature\ndef test_m(hook):  # assertgate: allow-deleted test_old - retired feature\n    hook.assert_called_once()\n"
    diff = _diff_hdr("tests/test_a.py", "tests/test_a.py", old, new)
    rep = run_scan(diff, base_sources={"tests/test_a.py": old}, head_sources={"tests/test_a.py": new})
    assert [(f.rule_id, f.symbol) for f in rep.findings] == [(RuleId.ASSERTION_DELETED, "test_m"), (RuleId.MOCK_ONLY_THEATER, "test_m")]


def test_python_and_ts_duplicate_leaf_disambiguation() -> None:
    py_old = "class TestA:\n    def test_dup(self):\n        assert 1 == 1\nclass TestB:\n    def test_dup(self):\n        assert 2 == 2\n"
    py_bare = "# assertgate: allow-deleted test_dup - retired\n# assertgate: allow-deleted test_dup - retired\n"
    assert {f.symbol for f in scan_python_tampering("tests/test_dup.py", py_old, py_bare)} == {"TestA.test_dup", "TestB.test_dup"}
    py_one = "# assertgate: allow-deleted TestA.test_dup - retired\n# assertgate: allow-deleted test_dup - retired\n"
    assert [f.symbol for f in scan_python_tampering("tests/test_dup.py", py_old, py_one)] == ["TestB.test_dup"]

    ts_old = "describe('A', () => { it('dup', () => { expect(1).toBe(1); }); });\ndescribe('B', () => { it('dup', () => { expect(2).toBe(2); }); });\n"
    ts_bare = "// assertgate: allow-deleted dup - retired\n"
    assert {f.symbol for f in scan_ts_tampering("a.test.ts", ts_old, ts_bare)} == {"A > dup", "B > dup"}
    ts_one = "/* assertgate: allow-deleted A > dup - retired */\n"
    assert [f.symbol for f in scan_ts_tampering("a.test.ts", ts_old, ts_one)] == ["B > dup"]
    ts_same = "it('dup', () => { expect(1).toBe(1); });\nit('dup', () => { expect(2).toBe(2); });\n"
    assert {f.symbol for f in scan_ts_tampering("a.test.ts", ts_same, "// assertgate: allow-deleted dup - retired\n// assertgate: allow-deleted dup - retired\n")} == {"dup#2"}
    assert [f.symbol for f in scan_ts_tampering("a.test.ts", ts_same, "// assertgate: allow-deleted dup#2 - retired\n")] == ["dup"]


def test_ts_same_file_allow_deleted_comment_forms() -> None:
    old = "describe('suite', () => {\n  it('old case', () => { expect(1).toBe(1); });\n  it('other', () => { expect(2).toBe(2); });\n});\n"
    new = "/* header\n * theater: allow-deleted suite > old case - retired endpoint\n */\n// ASSERTGATE: ALLOW-DELETED other: retired helper\n"
    assert scan_ts_tampering("tests/a.test.ts", old, new, preset="strict") == []


def test_cross_file_deleted_test_file_resolution_and_guards() -> None:
    py_old_a = "def test_a1():\n    assert 1 == 1\ndef test_a2():\n    assert 2 == 2\n"
    py_old_b = "def test_b():\n    assert run(3) == 3\n"
    py_new_b = "def test_b():\n    assert run(3) == 3\n# assertgate: allow-deleted ./tests/test_old_a.py - retired feature\n"
    diff = _diff_hdr("tests/test_old_a.py", "", py_old_a, "", status="deleted") + _diff_hdr("tests/test_b.py", "tests/test_b.py", py_old_b, py_new_b)
    rep = run_scan(diff, base_sources={"tests/test_old_a.py": py_old_a, "tests/test_b.py": py_old_b}, head_sources={"tests/test_b.py": py_new_b}, preset="strict")
    assert rep.findings == []

    # Root-level deleted file and exact path isolation (other deleted file still errors).
    py_new_root = "# assertgate: allow-deleted test_root.py - retired root suite\n"
    diff_r = _diff_hdr("test_root.py", "", py_old_a, "", status="deleted") + _diff_hdr("tests/test_other.py", "", py_old_b, "", status="deleted") + _diff_hdr("tests/test_note.py", "tests/test_note.py", "", py_new_root, status="added")
    rep_r = run_scan(diff_r, base_sources={"test_root.py": py_old_a, "tests/test_other.py": py_old_b}, head_sources={"tests/test_note.py": py_new_root})
    assert [(f.path, f.symbol) for f in rep_r.findings] == [("tests/test_other.py", "test_b")]

    # Qualified <old_rel_path>::<target> + dup leaf guard on deleted file.
    py_dup = "class C1:\n    def test_x(self):\n        assert 1 == 1\nclass C2:\n    def test_x(self):\n        assert 2 == 2\n"
    py_note = "# assertgate: allow-deleted tests/test_dup.py::C1.test_x - retired\n# assertgate: allow-deleted tests/test_dup.py::test_x - ambiguous\n"
    diff_d = _diff_hdr("tests/test_dup.py", "", py_dup, "", status="deleted") + _diff_hdr("tests/test_note.py", "tests/test_note.py", "", py_note, status="added")
    rep_d = run_scan(diff_d, base_sources={"tests/test_dup.py": py_dup}, head_sources={"tests/test_note.py": py_note})
    assert [(f.path, f.symbol) for f in rep_d.findings] == [("tests/test_dup.py", "C2.test_x")]

    # Cross-file marker must NOT suppress deletions in a modified (non-deleted) file.
    diff_m = _diff_hdr("tests/test_old_a.py", "tests/test_old_a.py", py_old_a, "") + _diff_hdr("tests/test_b.py", "tests/test_b.py", py_old_b, py_new_b)
    rep_m = run_scan(diff_m, base_sources={"tests/test_old_a.py": py_old_a, "tests/test_b.py": py_old_b}, head_sources={"tests/test_old_a.py": "", "tests/test_b.py": py_new_b})
    assert {f.symbol for f in rep_m.findings} == {"test_a1", "test_a2"}

    # TS cross-file works; TS marker cannot suppress deleted Python file.
    ts_old = "it('gone', () => { expect(1).toBe(1); });\n"
    ts_note = "// assertgate: allow-deleted tests/old.test.ts::gone - retired\n// assertgate: allow-deleted tests/test_py.py - wrong lang\n"
    diff_x = _diff_hdr("tests/old.test.ts", "", ts_old, "", status="deleted") + _diff_hdr("tests/test_py.py", "", py_old_b, "", status="deleted") + _diff_hdr("tests/note.test.ts", "tests/note.test.ts", "", ts_note, status="added")
    rep_x = run_scan(diff_x, base_sources={"tests/old.test.ts": ts_old, "tests/test_py.py": py_old_b}, head_sources={"tests/note.test.ts": ts_note})
    assert [(f.path, f.symbol) for f in rep_x.findings] == [("tests/test_py.py", "test_b")]


@pytest.mark.parametrize("marker", [
    "assertgate: allow-deleted * - retired", "assertgate: allow-deleted test_* - retired",
    "assertgate: allow-deleted test_? - retired", "assertgate: allow-deleted tests/ - retired",
    "assertgate: allow-deleted ../test_a.py - retired", "assertgate: allow-deleted /abs/test_a.py - retired",
    "assertgate: allow-deleted tests/./test_a.py - retired", "assertgate: allow-deleted tests//test_a.py - retired",
    "assertgate: allow-deleted tests/test_a.py::* - retired", "assertgate: allow-deleted tests/test_a.py:: - retired",
    "assertgate: allow-deleted ::test_a - retired", "assertgate: allow-deleted all - retired",
    "assertgate: allow-deleted test_old", "assertgate: allow-deleted test_old - ",
    "assertgate: allow-deleted test_old - todo", "assertgate: allow-deleted test_old: n/a",
    "assertgate: allow-deleted test_old - none", "assertgate: allow-deleted test_old - ok",
    "assertgate: allow-deleted - retired", "assertgate: allow-deleted",
])
def test_invalid_allow_deleted_rejected_and_does_not_suppress(marker: str) -> None:
    py_old = "def test_old():\n    assert 1 == 1\n"
    py_f = scan_python_tampering("tests/test_a.py", py_old, f"# {marker}\n")
    assert {f.rule_id for f in py_f} == {RuleId.ASSERTION_DELETED, RuleId.UNREASONED_ALLOW}
    assert all(f.severity == Severity.ERROR for f in py_f)

    ts_old = "it('test_old', () => { expect(1).toBe(1); });\n"
    ts_f = scan_ts_tampering("tests/a.test.ts", ts_old, f"// {marker}\n")
    assert {f.rule_id for f in ts_f} == {RuleId.ASSERTION_DELETED, RuleId.UNREASONED_ALLOW}


def test_preexisting_unreasoned_allow_deleted_deduped() -> None:
    bad = "# assertgate: allow-deleted * - bad\n"
    assert scan_python_tampering("tests/test_a.py", bad, bad) == []
    assert [f.rule_id for f in scan_python_tampering("tests/test_a.py", bad, bad + bad)] == [RuleId.UNREASONED_ALLOW]
    ts_bad = "// assertgate: allow-deleted test_old - todo\n"
    assert scan_ts_tampering("tests/a.test.ts", ts_bad, ts_bad) == []
    assert [f.rule_id for f in scan_ts_tampering("tests/a.test.ts", ts_bad, ts_bad + ts_bad)] == [RuleId.UNREASONED_ALLOW]
