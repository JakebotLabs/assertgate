"""Unified git diff parser preserving line numbers, renames, and binary flags."""

from __future__ import annotations

import re

from assertgate.models import DiffFile, DiffHunk, DiffLine

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: ?(.*))?$")
_DIFF_GIT_RE = re.compile(r'^diff --git ("(?:\\.|[^"\\])*"|\S+) ("(?:\\.|[^"\\])*"|\S+)$')
_BINARY_RE = re.compile(r"^Binary files .+ differ$")
_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\", '"': '"'}


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return re.sub(r'\\([tnr\\"])', lambda m: _ESCAPES[m.group(1)], token[1:-1])
    return token


def _strip_prefix(raw: str) -> str | None:
    cleaned = _unquote(raw.split("\t", 1)[0].strip())
    if cleaned == "/dev/null":
        return None
    return cleaned[2:] if cleaned.startswith(("a/", "b/")) else cleaned


def parse_unified_diff(text: str) -> list[DiffFile]:
    """Parse git unified diff output into structured DiffFile entries."""
    files: list[DiffFile] = []
    cur: DiffFile | None = None
    hunk_meta: tuple[int, int, int, int, str] | None = None
    hunk_lines: list[DiffLine] = []
    old_ln = new_ln = old_rem = new_rem = 0

    def flush_hunk() -> None:
        nonlocal hunk_meta, hunk_lines
        if cur is not None and hunk_meta is not None:
            cur.hunks.append(DiffHunk(*hunk_meta, tuple(hunk_lines)))
        hunk_meta, hunk_lines = None, []

    def flush_file() -> None:
        nonlocal cur
        flush_hunk()
        if cur is not None:
            files.append(cur)
        cur = None

    for line in text.splitlines():
        if hunk_meta is not None and (old_rem > 0 or new_rem > 0):
            if line.startswith("\\"):
                continue
            tag, content = (line[0], line[1:]) if line else (" ", "")
            if tag == "+" and new_rem > 0:
                hunk_lines.append(DiffLine("add", content, None, new_ln))
                new_ln, new_rem = new_ln + 1, new_rem - 1
                continue
            if tag == "-" and old_rem > 0:
                hunk_lines.append(DiffLine("del", content, old_ln, None))
                old_ln, old_rem = old_ln + 1, old_rem - 1
                continue
            if tag == " " and old_rem > 0 and new_rem > 0:
                hunk_lines.append(DiffLine("ctx", content, old_ln, new_ln))
                old_ln, new_ln, old_rem, new_rem = old_ln + 1, new_ln + 1, old_rem - 1, new_rem - 1
                continue

        if line.startswith("diff --git "):
            flush_file()
            m = _DIFF_GIT_RE.match(line)
            cur = DiffFile(_strip_prefix(m.group(1)) if m else None, _strip_prefix(m.group(2)) if m else None)
        elif cur is None:
            continue
        elif line.startswith("new file mode "):
            cur.status = "added"
            cur.old_path = None
        elif line.startswith("deleted file mode "):
            cur.status = "deleted"
            cur.new_path = None
        elif line.startswith(("rename from ", "copy from ")):
            cur.status = "renamed" if line.startswith("rename") else "copied"
            cur.old_path = _unquote(line.split("from ", 1)[1].strip())
        elif line.startswith(("rename to ", "copy to ")):
            cur.status = "renamed" if line.startswith("rename") else "copied"
            cur.new_path = _unquote(line.split("to ", 1)[1].strip())
        elif _BINARY_RE.match(line) or line == "GIT binary patch":
            cur.is_binary = True
            if line.startswith("Binary files /dev/null and "):
                cur.status = "added"
                cur.old_path = None
            elif line.endswith(" and /dev/null differ"):
                cur.status = "deleted"
                cur.new_path = None
        elif line.startswith("--- "):
            cur.old_path = _strip_prefix(line[4:])
            if cur.old_path is None:
                cur.status = "added"
        elif line.startswith("+++ "):
            cur.new_path = _strip_prefix(line[4:])
            if cur.new_path is None:
                cur.status = "deleted"
        elif hm := _HUNK_RE.match(line):
            flush_hunk()
            old_ln = int(hm.group(1))
            old_rem = int(hm.group(2)) if hm.group(2) is not None else 1
            new_ln = int(hm.group(3))
            new_rem = int(hm.group(4)) if hm.group(4) is not None else 1
            hunk_meta = (old_ln, old_rem, new_ln, new_rem, hm.group(5) or "")

    flush_file()
    return files
