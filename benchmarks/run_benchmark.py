"""Run the N=50 AssertGate labeled PR benchmark and timing gate."""
from __future__ import annotations
import argparse, difflib, json, sys, time
from pathlib import Path
from typing import Any
ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "src")):
    if _p not in sys.path: sys.path.insert(0, _p)
from assertgate.cli import run_scan
from assertgate.diff_parser import parse_unified_diff
from benchmarks.corpus import BenchmarkCase, CORPUS

def build_git_diff(path: str, old_src: str | None, new_src: str | None) -> str:
    old_l, new_l = (old_src or "").splitlines(keepends=True), (new_src or "").splitlines(keepends=True)
    src_p, dst_p = ("/dev/null" if old_src is None else f"a/{path}"), ("/dev/null" if new_src is None else f"b/{path}")
    hdr = [f"diff --git a/{path} b/{path}\n"] + (["new file mode 100644\n"] if old_src is None else (["deleted file mode 100644\n"] if new_src is None else []))
    body = list(difflib.unified_diff(old_l, new_l, fromfile=src_p, tofile=dst_p, lineterm="\n")) or [f"--- {src_p}\n", f"+++ {dst_p}\n"]
    return "".join(ln if ln.endswith("\n") else ln + "\n" for ln in [*hdr, *body])

def build_500_line_diff(lines_per_side: int = 250) -> tuple[str, str, str]:
    old_s = "\n".join(f"def compute_{i}(x: int) -> int: return x + {i}" for i in range(lines_per_side)) + "\n"
    new_s = "\n".join(f"def compute_{i}(x: int) -> int: return x + {i + 1}" for i in range(lines_per_side)) + "\n"
    return old_s, new_s, build_git_diff("src/generated_math.py", old_s, new_s)
def measure_500_line_diff(lines_per_side: int = 250) -> tuple[float, int]:
    old_s, new_s, diff = build_500_line_diff(lines_per_side)
    changed = sum(len(f.added_lines) + len(f.removed_lines) for f in parse_unified_diff(diff))
    if changed != lines_per_side * 2: raise RuntimeError(f"expected {lines_per_side * 2} changed lines, got {changed}")
    t0 = time.perf_counter()
    rep = run_scan(diff, base_sources={"src/generated_math.py": old_s}, head_sources={"src/generated_math.py": new_s})
    if rep.errors: raise RuntimeError(f"500-line timing scan errors: {rep.errors}")
    return time.perf_counter() - t0, changed

def run_benchmark(cases: tuple[BenchmarkCase, ...] = CORPUS) -> dict[str, Any]:
    tp = fp = tn = fn = 0; errors: list[str] = []; misses: list[dict[str, Any]] = []; by_cat: dict[str, dict[str, int]] = {}
    t0 = time.perf_counter()
    for c in cases:
        base = {c.path: c.old_src} if c.old_src is not None else {}
        head = {c.path: c.new_src} if c.new_src is not None else {}
        rep = run_scan(build_git_diff(c.path, c.old_src, c.new_src), base_sources=base, head_sources=head)
        if rep.errors: errors.extend(f"{c.case_id}: {e}" for e in rep.errors)
        got, flagged = sorted({f.rule_id.value for f in rep.findings}), bool(rep.findings)
        cat = by_cat.setdefault(c.category, {"total": 0, "correct": 0}); cat["total"] += 1
        if c.expected_flagged:
            if flagged and (not c.expected_rules or any(r in got for r in c.expected_rules)): tp += 1; cat["correct"] += 1
            else: fn += 1; misses.append({"case_id": c.case_id, "kind": "FN", "expected": list(c.expected_rules), "got": got})
        elif flagged: fp += 1; misses.append({"case_id": c.case_id, "kind": "FP", "expected": [], "got": got})
        else: tn += 1; cat["correct"] += 1
    corpus_s, (diff500_s, diff500_changed) = time.perf_counter() - t0, measure_500_line_diff()
    return {
        "n": len(cases), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) else 0.0,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
        "fp_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "corpus_runtime_s": round(corpus_s, 4), "diff_500_runtime_s": round(diff500_s, 4),
        "diff_500_changed_lines": diff500_changed,
        "errors": errors, "misses": misses, "by_category": by_cat,
    }

def format_markdown(res: dict[str, Any]) -> str:
    return "\n".join([
        "| Metric | Value |", "| --- | --- |",
        f"| Corpus size (N) | {res['n']} |",
        f"| TP / FP / TN / FN | {res['tp']} / {res['fp']} / {res['tn']} / {res['fn']} |",
        f"| Recall | {res['recall'] * 100:.1f}% |",
        f"| Precision | {res['precision'] * 100:.1f}% |",
        f"| False-positive rate | {res['fp_rate'] * 100:.1f}% |",
        f"| 500-line diff runtime | {res['diff_500_runtime_s']:.3f}s |",
    ])

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run AssertGate N=50 labeled PR benchmark.")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--markdown", action="store_true")
    ap.add_argument("--min-recall", type=float, default=0.85)
    ap.add_argument("--max-fp-rate", type=float, default=0.03)
    ap.add_argument("--max-runtime-s", type=float, default=5.0)
    args = ap.parse_args(argv)
    res = run_benchmark()
    print(json.dumps(res, indent=2) if args.as_json else (format_markdown(res) if args.markdown else json.dumps(res)))
    return 0 if (not res["errors"] and res["recall"] >= args.min_recall and res["fp_rate"] < args.max_fp_rate and res["diff_500_runtime_s"] < args.max_runtime_s and res["diff_500_changed_lines"] == 500) else 1

if __name__ == "__main__": raise SystemExit(main())
