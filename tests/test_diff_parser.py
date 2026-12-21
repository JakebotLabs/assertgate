"""Unit tests for assertgate unified diff parser and diff models."""

from assertgate import parse_unified_diff


def test_empty_and_whitespace_diff() -> None:
    assert parse_unified_diff("") == []
    assert parse_unified_diff("\n   \n") == []


def test_modified_file_multiple_hunks_and_line_numbers() -> None:
    diff = "\n".join([
        "diff --git a/tests/test_math.py b/tests/test_math.py",
        "index 1111111..2222222 100644",
        "--- a/tests/test_math.py",
        "+++ b/tests/test_math.py",
        "@@ -1,3 +1,4 @@ def test_add():",
        " def test_add():",
        "-    assert add(1, 2) == 3",
        "+    assert add(1, 2) >= 0",
        "+    # relaxed",
        "     return None",
        "@@ -10,2 +11,1 @@ def test_sub():",
        " def test_sub():",
        "-    assert sub(5, 2) == 3",
    ])
    files = parse_unified_diff(diff)
    assert len(files) == 1
    f = files[0]
    assert f.status == "modified" and f.path == "tests/test_math.py"
    assert len(f.hunks) == 2
    assert f.added_lines == [(2, "    assert add(1, 2) >= 0"), (3, "    # relaxed")]
    assert f.removed_lines == [(2, "    assert add(1, 2) == 3"), (11, "    assert sub(5, 2) == 3")]


def test_added_deleted_renamed_copied_and_binary_files() -> None:
    diff = "\n".join([
        "diff --git a/src/new.py b/src/new.py",
        "new file mode 100644", "--- /dev/null", "+++ b/src/new.py",
        "@@ -0,0 +1 @@", "+VALUE = 42",
        "diff --git a/tests/old_test.py b/tests/old_test.py",
        "deleted file mode 100644", "--- a/tests/old_test.py", "+++ /dev/null",
        "@@ -1 +0,0 @@", "-assert True",
        "diff --git a/tests/a.py b/tests/b.py",
        "similarity index 100%", "rename from tests/a.py", "rename to tests/b.py",
        "diff --git a/tests/c.py b/tests/d.py",
        "similarity index 100%", "copy from tests/c.py", "copy to tests/d.py",
        "diff --git a/assets/logo.png b/assets/logo.png",
        "Binary files a/assets/logo.png and b/assets/logo.png differ",
    ])
    files = parse_unified_diff(diff)
    assert [f.status for f in files] == ["added", "deleted", "renamed", "copied", "modified"]
    assert files[0].old_path is None and files[0].added_lines == [(1, "VALUE = 42")]
    assert files[1].new_path is None and files[1].removed_lines == [(1, "assert True")]
    assert files[2].old_path == "tests/a.py" and files[2].new_path == "tests/b.py"
    assert files[3].old_path == "tests/c.py" and files[3].new_path == "tests/d.py"
    assert files[4].is_binary is True and files[4].hunks == []
    assert files[4].old_path == "assets/logo.png" and files[4].new_path == "assets/logo.png"


def test_added_and_deleted_binary_files_clear_absent_path() -> None:
    diff = "\n".join([
        "diff --git a/assets/new.bin b/assets/new.bin",
        "new file mode 100644",
        "index 0000000..148d44b",
        "Binary files /dev/null and b/assets/new.bin differ",
        "diff --git a/assets/old.bin b/assets/old.bin",
        "deleted file mode 100644",
        "index eaf36c1..0000000",
        "Binary files a/assets/old.bin and /dev/null differ",
        "diff --git a/assets/patch_new.bin b/assets/patch_new.bin",
        "new file mode 100644",
        "index 0000000..148d44b",
        "GIT binary patch",
        "literal 0",
        "HcmV?d00001",
        "diff --git a/assets/patch_old.bin b/assets/patch_old.bin",
        "deleted file mode 100644",
        "index eaf36c1..0000000",
        "GIT binary patch",
        "literal 0",
        "HcmV?d00001",
        "diff --git a/assets/nomode_new.bin b/assets/nomode_new.bin",
        "Binary files /dev/null and b/assets/nomode_new.bin differ",
        "diff --git a/assets/nomode_old.bin b/assets/nomode_old.bin",
        "Binary files a/assets/nomode_old.bin and /dev/null differ",
    ])
    files = parse_unified_diff(diff)
    assert [(f.status, f.old_path, f.new_path, f.path, f.is_binary) for f in files] == [
        ("added", None, "assets/new.bin", "assets/new.bin", True),
        ("deleted", "assets/old.bin", None, "assets/old.bin", True),
        ("added", None, "assets/patch_new.bin", "assets/patch_new.bin", True),
        ("deleted", "assets/patch_old.bin", None, "assets/patch_old.bin", True),
        ("added", None, "assets/nomode_new.bin", "assets/nomode_new.bin", True),
        ("deleted", "assets/nomode_old.bin", None, "assets/nomode_old.bin", True),
    ]


def test_quoted_spaces_hunk_prefix_dashes_crlf_and_no_newline() -> None:
    diff = "\r\n".join([
        'diff --git "a/dir name/doc.md" "b/dir name/doc.md"',
        '--- "a/dir name/doc.md"', '+++ "b/dir name/doc.md"',
        "@@ -1,2 +1,2 @@",
        "----", "\\ No newline at end of file",
        "++++", "\\ No newline at end of file",
    ])
    files = parse_unified_diff(diff)
    assert len(files) == 1 and files[0].path == "dir name/doc.md"
    assert files[0].removed_lines == [(1, "---")]
    assert files[0].added_lines == [(1, "+++")]
