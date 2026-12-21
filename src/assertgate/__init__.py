"""AssertGate deterministic PR verification package."""

from assertgate.diff_parser import parse_unified_diff
from assertgate.models import DiffFile, DiffHunk, DiffLine, Finding, RuleId, ScanReport, Severity

__all__ = ["DiffFile", "DiffHunk", "DiffLine", "Finding", "RuleId", "ScanReport", "Severity", "parse_unified_diff"]
__version__ = "0.1.0"
