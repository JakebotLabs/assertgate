"""Core diff data models for AssertGate."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DiffLine:
    kind: str  # "add" | "del" | "ctx"
    content: str
    old_line: int | None
    new_line: int | None


@dataclass(frozen=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    lines: tuple[DiffLine, ...] = ()


@dataclass
class DiffFile:
    old_path: str | None
    new_path: str | None
    status: str = "modified"
    is_binary: bool = False
    hunks: list[DiffHunk] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def added_lines(self) -> list[tuple[int, str]]:
        return [
            (ln.new_line, ln.content)
            for h in self.hunks
            for ln in h.lines
            if ln.kind == "add" and ln.new_line is not None
        ]

    @property
    def removed_lines(self) -> list[tuple[int, str]]:
        return [
            (ln.old_line, ln.content)
            for h in self.hunks
            for ln in h.lines
            if ln.kind == "del" and ln.old_line is not None
        ]
