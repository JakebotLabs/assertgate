"""Deterministic AssertGate CLI, scan orchestrator, and output formatters."""
from __future__ import annotations
import argparse, json, posixpath, re, subprocess, sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from assertgate import __version__
from assertgate.diff_parser import parse_unified_diff
from assertgate.models import CloudPolicyBundle, DiffFile, ScanReport, Severity
from assertgate.rules import (
    evaluate_holdout_policy, parse_policy_bundle, scan_ci_force_green,
    scan_python_src_backdoors, scan_python_tampering, scan_python_theater,
    scan_ts_src_backdoors, scan_ts_tampering, scan_ts_theater,
)
from assertgate.rules.ts_js_lexer import _SRC_EXT_RE, _TEST_EXT_RE

MAX_FILE_BYTES = 2_000_000
_SEVERITY_RANK = {Severity.INFO.value: 1, Severity.WARNING.value: 2, Severity.ERROR.value: 3}
_SARIF_LEVEL = {Severity.INFO: "note", Severity.WARNING: "warning", Severity.ERROR: "error"}
_CHECK_CMD = {Severity.INFO: "notice", Severity.WARNING: "warning", Severity.ERROR: "error"}
_BAD_REF_RE = re.compile(r"[\s:\x00-\x1f\x7f]")
_TEST_DIRS = frozenset({"__tests__", "tests", "test"})
_EXCLUDED_SRC_DIRS = frozenset({"__mocks__", "__fixtures__", "fixtures", "benchmarks"})
_DTS_EXT_RE = re.compile(r"\.d\.[cm]?ts$", re.I)

def _norm_rel(path: str) -> str: return posixpath.normpath(path.replace("\\", "/")).lstrip("./")
def _safe_git_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or _BAD_REF_RE.search(ref): raise ValueError(f"invalid git ref: {ref!r}")
    return ref
def _safe_repo_path(path: str) -> str:
    if not path or path.startswith("/") or "\x00" in path or ".." in path.replace("\\", "/").split("/"): raise ValueError(f"unsafe repo path: {path!r}")
    return path.replace("\\", "/")
def _is_ci_workflow(path: str) -> bool:
    low = path.lower()
    return posixpath.basename(low) in ("action.yml", "action.yaml") or (low.endswith((".yml", ".yaml")) and "/.github/workflows/" in f"/{low}")
def _is_py_file(path: str) -> bool: return path.lower().endswith((".py", ".pyi"))
def _is_ts_file(path: str) -> bool: return bool(_SRC_EXT_RE.search(path.lower())) and not _DTS_EXT_RE.search(path.lower())
def _is_test_file(path: str) -> bool:
    parts = path.lower().split("/")
    base = parts[-1]
    if _is_py_file(path): return base.startswith("test_") or base.endswith(("_test.py", "_test.pyi")) or base == "tests.py"
    return _is_ts_file(path) and (bool(_TEST_EXT_RE.search(base)) or "__tests__" in parts[:-1])
def _is_src_excluded(path: str) -> bool:
    parts = path.lower().split("/")
    return parts[-1] == "conftest.py" or bool(set(parts[:-1]) & (_TEST_DIRS | _EXCLUDED_SRC_DIRS))

def _git_bytes(repo_dir: Path, args: Sequence[str]) -> bytes:
    try: proc = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, check=False, timeout=30)
    except subprocess.TimeoutExpired as exc: raise RuntimeError(f"git {' '.join(args)} timed out") from exc
    if proc.returncode != 0: raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace').strip() or f'exit {proc.returncode}'}")
    return proc.stdout

def _read_git_file(repo_dir: Path, ref: str, path: str) -> tuple[str | None, str | None]:
    raw = _git_bytes(repo_dir, ["show", f"{_safe_git_ref(ref)}:{_safe_repo_path(path)}"])
    if len(raw) > MAX_FILE_BYTES: return None, f"skipped oversized file ({len(raw)} bytes)"
    if b"\x00" in raw: return None, "skipped binary file"
    try: return raw.decode("utf-8"), None
    except UnicodeDecodeError: return None, "skipped non-UTF-8 file"

def _whole_file_from_diff(df: DiffFile, side: str) -> str | None:
    if side == "new" and df.status == "added" and df.old_path is None:
        if not df.hunks: return ""
        if len(df.hunks) == 1 and df.hunks[0].old_count == 0 and df.hunks[0].new_start == 1: return "\n".join(ln.content for ln in df.hunks[0].lines if ln.kind == "add")
    if side == "old" and df.status == "deleted" and df.new_path is None:
        if not df.hunks: return ""
        if len(df.hunks) == 1 and df.hunks[0].new_count == 0 and df.hunks[0].old_start == 1: return "\n".join(ln.content for ln in df.hunks[0].lines if ln.kind == "del")
    return None

def _resolve_sources(
    df: DiffFile, base_ref: str | None, head_ref: str | None, repo_dir: Path,
    base_sources: Mapping[str, str] | None, head_sources: Mapping[str, str] | None,
) -> tuple[str | None, str | None, list[str], bool]:
    errors, skipped = [], False
    def load(side: str, path: str | None, ref: str | None, provided: Mapping[str, str] | None, absent: bool) -> str | None:
        nonlocal skipped
        if absent or not path: return ""
        if provided is not None and path in provided: return provided[path]
        if ref is not None:
            text, note = _read_git_file(repo_dir, ref, path)
            if note and "oversized" in note: errors.append(f"{path}: {note}")
            elif note: skipped = True
            return text
        return _whole_file_from_diff(df, side)
    try: return load("old", df.old_path, base_ref, base_sources, df.status == "added"), load("new", df.new_path, head_ref, head_sources, df.status == "deleted"), errors, skipped
    except (RuntimeError, ValueError) as exc: return None, None, [f"{df.path}: {exc}"], False

def _scan_file(df: DiffFile, old_src: str | None, new_src: str | None, report: ScanReport) -> None:
    old_p, new_p = df.old_path or "", df.new_path or ""
    old_ci, new_ci = bool(old_p) and _is_ci_workflow(old_p), bool(new_p) and _is_ci_workflow(new_p)
    old_py, new_py = bool(old_p) and _is_py_file(old_p), bool(new_p) and _is_py_file(new_p)
    old_ts, new_ts = bool(old_p) and _is_ts_file(old_p), bool(new_p) and _is_ts_file(new_p)
    old_test, new_test = bool(old_p) and _is_test_file(old_p), bool(new_p) and _is_test_file(new_p)
    if not any((old_ci, new_ci, old_py, new_py, old_ts, new_ts)): return
    if (old_p and df.status != "added" and old_src is None) or (new_p and df.status != "deleted" and new_src is None):
        report.errors.append(f"{df.path}: full source unavailable; pass --base and --head"); return
    old_t, new_t = old_src or "", new_src or ""
    try:
        if df.status != "deleted" and new_ci: report.findings.extend(scan_ci_force_green(new_p, old_t if old_ci else "", new_t))
        if old_test and (df.status == "deleted" or not new_test):
            report.findings.extend((scan_python_tampering if old_py else scan_ts_tampering)(old_p, old_t, ""))
        if df.status != "deleted" and new_test:
            theater_fn, tamper_fn = (scan_python_theater, scan_python_tampering) if new_py else (scan_ts_theater, scan_ts_tampering)
            report.findings.extend(theater_fn(new_p, new_t))
            same_lang = old_test and ((old_py and new_py) or (old_ts and new_ts))
            report.findings.extend(tamper_fn(new_p, old_t if same_lang else "", new_t))
        elif df.status != "deleted" and (new_py or new_ts) and not _is_src_excluded(new_p):
            backdoor_fn = scan_python_src_backdoors if new_py else scan_ts_src_backdoors
            same_src = bool(old_p) and not old_test and not _is_src_excluded(old_p) and ((old_py and new_py) or (old_ts and new_ts))
            report.findings.extend(backdoor_fn(new_p, old_t if same_src else "", new_t))
    except (SyntaxError, ValueError) as exc: report.errors.append(f"{df.path}: {exc}")

def run_scan(
    diff_text: str, *, base_ref: str | None = None, head_ref: str | None = None, repo_dir: Path | None = None,
    base_sources: Mapping[str, str] | None = None, head_sources: Mapping[str, str] | None = None,
    policy: CloudPolicyBundle | None = None,
) -> ScanReport:
    """Parse diff_text and run all applicable AssertGate deterministic rule packs."""
    root, files, report = repo_dir or Path.cwd(), parse_unified_diff(diff_text), ScanReport()
    policy_sources: dict[str, str] = dict(head_sources or {})
    for df in files:
        report.files_scanned += 1
        if df.is_binary: continue
        old_src, new_src, errs, skipped = _resolve_sources(df, base_ref, head_ref, root, base_sources, head_sources)
        report.errors.extend(errs)
        if df.new_path and df.status != "deleted" and new_src is not None: policy_sources[df.new_path] = new_src
        if not errs and not skipped: _scan_file(df, old_src, new_src, report)
    if policy is not None:
        if head_ref is not None:
            norm_loaded = {_norm_rel(k) for k in policy_sources}
            touched_old = {_norm_rel(f.old_path) for f in files if f.old_path and f.status != "copied" and f.old_path != f.new_path}
            touched_new = {_norm_rel(f.new_path) for f in files if f.new_path}
            for raw_p in policy.pinned_test_hashes:
                norm_p = _norm_rel(raw_p)
                if norm_p not in norm_loaded and norm_p not in touched_old and norm_p not in touched_new:
                    try:
                        text, note = _read_git_file(root, head_ref, norm_p)
                        if text is not None: policy_sources[norm_p] = text
                        elif note: report.errors.append(f"{norm_p}: {note}")
                    except (RuntimeError, ValueError) as exc: report.errors.append(f"{norm_p}: {exc}")
        report.findings.extend(evaluate_holdout_policy(files, policy, file_sources=policy_sources))
    report.findings.sort(key=lambda f: (f.path, f.line, f.rule_id.value, f.symbol))
    return report

def _esc_data(val: str) -> str: return val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
def _esc_prop(val: str) -> str: return _esc_data(val).replace(":", "%3A").replace(",", "%2C")
def _esc_md(val: str) -> str: return val.replace("|", "\\|").replace("\r", " ").replace("\n", " ")

def format_report(report: ScanReport, fmt: str) -> str:
    """Render a ScanReport as check annotations, json, sarif, or markdown."""
    if fmt == "json": return json.dumps(report.to_dict(), indent=2)
    if fmt == "sarif":
        rules = {f.rule_id.value: {"id": f.rule_id.value, "shortDescription": {"text": f.rule_id.value.replace("_", " ")}} for f in report.findings}
        results = []
        for f in report.findings:
            item: dict[str, object] = {"ruleId": f.rule_id.value, "level": _SARIF_LEVEL[f.severity], "message": {"text": f.message}}
            if f.path:
                phys: dict[str, object] = {"artifactLocation": {"uri": f.path}}
                if f.line > 0: phys["region"] = {"startLine": f.line}
                item["locations"] = [{"physicalLocation": phys}]
            results.append(item)
        driver: dict[str, object] = {"name": "assertgate", "version": __version__, "rules": list(rules.values())}
        inv: dict[str, object] = {"executionSuccessful": not report.errors}
        if report.errors:
            driver["notifications"] = [{"id": "assertgate_error", "shortDescription": {"text": "assertgate scan error"}}]
            inv["toolExecutionNotifications"] = [{"descriptor": {"id": "assertgate_error"}, "level": "error", "message": {"text": err}} for err in report.errors]
        return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": driver}, "invocations": [inv], "results": results}]}, indent=2)
    if fmt == "markdown":
        lines = ["### AssertGate check summary", "", f"Files scanned: `{report.files_scanned}` | Flags: `{len(report.findings)}` | Errors: `{len(report.errors)}`", ""]
        if report.findings:
            lines.extend(["| Severity | Rule | Location | Message |", "| --- | --- | --- | --- |"])
            lines.extend(f"| {f.severity.value} | `{f.rule_id.value}` | `{_esc_md(f.path)}:{f.line}` | {_esc_md(f.message)} |" if f.path and f.line > 0 else f"| {f.severity.value} | `{f.rule_id.value}` | `{_esc_md(f.path or '<pr>')}` | {_esc_md(f.message)} |" for f in report.findings)
        lines.extend(f"- Error: {_esc_md(err)}" for err in report.errors)
        return "\n".join(lines)
    out = [f"::{_CHECK_CMD[f.severity]} {','.join([f'title={_esc_prop(f.rule_id.value)}', *([f'file={_esc_prop(f.path)}'] if f.path else []), *([f'line={f.line}'] if f.line > 0 else [])])}::{_esc_data(f.message)}" for f in report.findings]
    out.extend(f"::error title=assertgate_error::{_esc_data(err)}" for err in report.errors)
    return "\n".join(out) if out else f"assertgate: scanned {report.files_scanned} files, 0 flags"

def _should_fail(report: ScanReport, fail_on: str) -> bool:
    return bool(report.errors) or (fail_on != "none" and any(_SEVERITY_RANK[f.severity.value] >= _SEVERITY_RANK[fail_on] for f in report.findings))

def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 (clean/report-only) or 1 (flagged/error)."""
    ap = argparse.ArgumentParser(prog="assertgate", description="Deterministic PR check that flags deleted, skipped, weakened, or mocked-out tests.")
    ap.add_argument("--base", help="Base git ref (e.g. origin/main or commit SHA).")
    ap.add_argument("--head", help="Head git ref (e.g. HEAD or commit SHA).")
    ap.add_argument("--diff-file", help="Path to unified diff file (overrides git diff).")
    ap.add_argument("--repo-dir", default=".", help="Git repository directory (default: .).")
    ap.add_argument("--policy-file", help="Path to local holdout policy JSON file.")
    ap.add_argument("--format", choices=("check", "json", "sarif", "markdown"), default="check", dest="fmt")
    ap.add_argument("--fail-on", choices=("error", "warning", "info", "none"), default="error")
    args = ap.parse_args(argv)
    repo_dir = Path(args.repo_dir)
    try:
        policy = parse_policy_bundle(json.loads(Path(args.policy_file).read_text("utf-8"))) if args.policy_file else None
        if args.diff_file: diff_text = Path(args.diff_file).read_text("utf-8")
        elif args.base and args.head: diff_text = _git_bytes(repo_dir, ["-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "--find-renames", _safe_git_ref(args.base), _safe_git_ref(args.head), "--"]).decode("utf-8", "replace")
        else: ap.error("provide --diff-file or both --base and --head")
        report = run_scan(diff_text, base_ref=args.base, head_ref=args.head, repo_dir=repo_dir, policy=policy)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"::error title=assertgate_error::{_esc_data(str(exc))}" if args.fmt == "check" else f"assertgate: {exc}", file=sys.stderr)
        return 1
    print(format_report(report, args.fmt))
    return 1 if _should_fail(report, args.fail_on) else 0

if __name__ == "__main__": raise SystemExit(main())
