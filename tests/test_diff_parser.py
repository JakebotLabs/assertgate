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
