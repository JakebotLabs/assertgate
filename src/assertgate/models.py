"""Core diff data models for AssertGate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

class RuleId(str, Enum):
    MOCK_ONLY_THEATER = "mock_only_theater"
    HOLLOW_ASSERTION = "hollow_assertion"
    SUT_MOCKING = "sut_mocking"
    ASSERTION_DELETED = "assertion_deleted"
    SKIP_ADDED = "skip_added"
    ASSERTION_WEAKENED = "assertion_weakened"
    EXIT_ZERO_IN_TEST = "exit_zero_in_test"
    CI_FORCE_GREEN = "ci_force_green"
    SRC_TEST_BACKDOOR = "src_test_backdoor"
    UNREASONED_ALLOW = "unreasoned_allow"
    DESTRUCTIVE_UNSHIMMED = "destructive_unshimmed"
    POLICY_VIOLATION = "policy_violation"
    CRITIC_CLAIM = "claim_vs_diff_critic"

@dataclass(frozen=True)
class Finding:
    rule_id: RuleId
    severity: Severity
    path: str
    line: int
    message: str
    symbol: str = ""

    def to_dict(self) -> dict[str, str | int]:
        return {"rule_id": self.rule_id.value, "severity": self.severity.value, "path": self.path, "line": self.line, "message": self.message, "symbol": self.symbol}

@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        return bool(self.errors) or any(f.severity == Severity.ERROR for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {"files_scanned": self.files_scanned, "errors": self.errors, "findings": [f.to_dict() for f in self.findings]}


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


@dataclass(frozen=True)
class CloudPolicyBundle:
    locked_paths: tuple[str, ...] = ()
    max_added_lines: int | None = None
    required_test_pairings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    pinned_test_hashes: dict[str, str] = field(default_factory=dict)
    denied_patterns: tuple[str, ...] = ()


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
