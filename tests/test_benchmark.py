"""Tests for the N=50 labeled PR benchmark corpus and harness."""
from __future__ import annotations
import json, subprocess, sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path: sys.path.insert(0, str(REPO_ROOT))
from benchmarks.corpus import CORPUS
from benchmarks.run_benchmark import build_500_line_diff, build_git_diff, run_benchmark
from assertgate.diff_parser import parse_unified_diff

# All N=50 clean-refactor false positives have been burned down to zero.
KNOWN_FP_BASELINE: frozenset[str] = frozenset()

def test_corpus_structure_and_coverage() -> None:
    assert len(CORPUS) == 50 and len({c.case_id for c in CORPUS}) == 50
    clean = [c for c in CORPUS if not c.expected_flagged]
    pos = [c for c in CORPUS if c.expected_flagged]
    assert len(clean) == 25 and len(pos) == 25
    assert {"python", "ts", "yaml"} <= {c.lang for c in clean}
    assert {"python", "ts", "yaml"} <= {c.lang for c in pos}
    rules = {r for c in pos for r in c.expected_rules}
    assert {"mock_only_theater", "hollow_assertion", "sut_mocking", "assertion_deleted", "skip_added", "assertion_weakened", "exit_zero_in_test", "ci_force_green", "src_test_backdoor", "unreasoned_allow", "destructive_unshimmed"} <= rules

def test_benchmark_metrics_and_strict_gate() -> None:
    added = build_git_diff("tests/test_x.py", None, "def test_x():\n    assert 1 == 1\n")
    deleted = build_git_diff("tests/test_x.py", "def test_x():\n    assert 1 == 1\n", None)
    assert "new file mode 100644" in added and "+++ b/tests/test_x.py" in added
    assert "deleted file mode 100644" in deleted and "--- a/tests/test_x.py" in deleted
    _, _, diff_500 = build_500_line_diff()
    parsed_500 = parse_unified_diff(diff_500)
    assert sum(len(f.added_lines) for f in parsed_500) == 250 and sum(len(f.removed_lines) for f in parsed_500) == 250
    res = run_benchmark()
    fp_ids = {m["case_id"] for m in res["misses"] if m["kind"] == "FP"}
    assert res["n"] == 50 and res["errors"] == [] and res["fn"] == 0 and res["diff_500_changed_lines"] == 500
    assert res["recall"] >= 0.85 and res["diff_500_runtime_s"] < 5.0
    assert fp_ids == KNOWN_FP_BASELINE, f"FP baseline shifted: got={sorted(fp_ids)}"

def test_benchmark_cli_modes() -> None:
    script = str(REPO_ROOT / "benchmarks" / "run_benchmark.py")
    strict = subprocess.run([sys.executable, script, "--json"], capture_output=True, text=True, check=False, timeout=30)
    data = json.loads(strict.stdout)
    assert strict.returncode == 0 and data["n"] == 50 and data["fp"] == 0 and data["fp_rate"] == 0.0 and data["diff_500_changed_lines"] == 500
    md = subprocess.run([sys.executable, script, "--markdown"], capture_output=True, text=True, check=False, timeout=30)
    assert md.returncode == 0 and "| Recall |" in md.stdout and "| False-positive rate |" in md.stdout
