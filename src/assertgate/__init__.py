"""AssertGate deterministic PR verification package."""

from assertgate.diff_parser import parse_unified_diff
from assertgate.models import DiffFile, DiffHunk, DiffLine

__all__ = ["DiffFile", "DiffHunk", "DiffLine", "parse_unified_diff"]
__version__ = "0.1.0"
