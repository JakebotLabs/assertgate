"""Deterministic out-of-repo holdout policy evaluation for AssertGate."""

from __future__ import annotations

import ast
import hashlib
import json
import posixpath
import re
from collections.abc import Mapping, Sequence
from functools import lru_cache

from assertgate.models import CloudPolicyBundle, DiffFile, Finding, RuleId, Severity
from assertgate.rules.ts_js_lexer import _SRC_EXT_RE, tokenize_ts

_PY_EXT_RE = re.compile(r"\.pyi?$", re.I)
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_GLOB_META = frozenset("*?[")


def _norm_path(raw: str) -> str:
    if "\x00" in raw:
        raise ValueError("path contains null byte")
    norm = posixpath.normpath(raw.replace("\\", "/")) if raw else ""
    return "" if norm == "." else (norm if norm.startswith("..") else norm.lstrip("/"))


def _pv(path: str, line: int, msg: str, symbol: str) -> Finding:
    return Finding(RuleId.POLICY_VIOLATION, Severity.ERROR, path, line, msg, symbol)


def _first_line(diff_file: DiffFile) -> int:
    return diff_file.added_lines[0][0] if diff_file.added_lines else 0


def _str_tuple(raw: object, name: str) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"{name} must be a list of non-empty strings")
    return tuple(x.strip() for x in raw)


def parse_policy_bundle(raw: Mapping[str, object]) -> CloudPolicyBundle:
    """Validate and deserialize a JSON holdout policy payload into CloudPolicyBundle."""
    if not isinstance(raw, Mapping):
        raise ValueError("policy must be a JSON object")
    locked = _str_tuple(raw["locked_paths"], "locked_paths") if "locked_paths" in raw else ()
    max_added = raw.get("max_added_lines")
    if max_added is not None and (not isinstance(max_added, int) or isinstance(max_added, bool) or max_added < 0):
        raise ValueError("max_added_lines must be a non-negative integer")
    pairings: dict[str, tuple[str, ...]] = {}
    if "required_test_pairings" in raw:
        if not isinstance(rp := raw["required_test_pairings"], Mapping):
            raise ValueError("required_test_pairings must be a mapping")
        for src_pat, dst_pats in rp.items():
            if not isinstance(src_pat, str) or not src_pat.strip():
                raise ValueError("required_test_pairings keys must be non-empty strings")
            vals = (dst_pats.strip(),) if isinstance(dst_pats, str) and dst_pats.strip() else _str_tuple(dst_pats, "required_test_pairings value")
            if not vals:
                raise ValueError("required_test_pairings values must be non-empty")
            pairings[src_pat.strip()] = vals
    pinned: dict[str, str] = {}
    if "pinned_test_hashes" in raw:
        if not isinstance(ph := raw["pinned_test_hashes"], Mapping):
            raise ValueError("pinned_test_hashes must be a mapping")
        for path, digest in ph.items():
            if not isinstance(path, str) or not path.strip() or not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
                raise ValueError("pinned_test_hashes requires non-empty paths and 64-char lowercase hex SHA-256")
            if not (norm := _norm_path(path.strip())) or norm.startswith(".."):
                raise ValueError(f"invalid pinned test path: {path!r}")
            if norm in pinned and pinned[norm] != digest:
                raise ValueError(f"conflicting pinned hashes for {norm!r}")
            pinned[norm] = digest
    denied = _str_tuple(raw["denied_patterns"], "denied_patterns") if "denied_patterns" in raw else ()
    for pat in denied:
        try:
            re.compile(pat)
        except re.error as exc:
            raise ValueError(f"invalid denied_patterns regex {pat!r}: {exc}") from exc
    return CloudPolicyBundle(locked, max_added, pairings, pinned, denied)


@lru_cache(maxsize=256)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    out, i, n = ["^"], 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*" and i + 1 < n and pattern[i + 1] == "*":
            is_dir = i + 2 < n and pattern[i + 2] == "/"
            out.append("(?:.*/)?" if is_dir else ".*")
            i += 3 if is_dir else 2
        elif ch in "*?":
            out.append("[^/]*" if ch == "*" else "[^/]")
            i += 1
        elif ch == "[":
            j = i + 1 + (i + 1 < n and pattern[i + 1] in "!^")
            j += j < n and pattern[j] == "]"
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
                i += 1
            else:
                body = pattern[i + 1 : j].replace("\\", "\\\\")
                out.append(f"[{'^' + body[1:] if body.startswith('!') else body}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("".join(out) + "$")


def _match_path(pattern: str, path: str) -> bool:
    if not path:
        return False
    raw_pat = pattern.replace("\\", "/")
    is_dir = raw_pat.endswith("/")
    try:
        pat = _norm_path(raw_pat.rstrip("/") if is_dir else raw_pat)
    except ValueError:
        return False
    if not pat:
        return False
    if is_dir:
        return path == pat or path.startswith(pat + "/")
    return bool(_glob_regex(pat).match(path)) if any(c in _GLOB_META for c in pat) else path == pat


def compute_test_ast_hash(path: str, source: str) -> str:
    """Return lowercase SHA-256 hex digest of a normalized AST or token stream."""
    if _PY_EXT_RE.search(path):
        payload = ast.dump(ast.parse(source, filename=path), annotate_fields=True, include_attributes=False).encode("utf-8")
    elif _SRC_EXT_RE.search(path):
        payload = json.dumps([(t.kind, t.val) for t in tokenize_ts(source)[0]], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    else:
        payload = source.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _verify_hash(path: str, source: str, expected: str, line: int) -> Finding | None:
    try:
        actual = compute_test_ast_hash(path, source)
    except (SyntaxError, ValueError) as exc:
        return _pv(path, line, f"pinned test file could not be parsed: {exc}", "pinned_test_hashes")
    return None if actual == expected else _pv(path, line, f"pinned test hash mismatch: expected {expected[:12]}, got {actual[:12]}", "pinned_test_hashes")


def _check_pinned(norm_files: list[tuple[DiffFile, str, str]], pinned_raw: Mapping[str, str], file_sources: Mapping[str, str] | None) -> list[Finding]:
    findings, sources, pinned, checked = [], {}, {}, set()
    for raw_p, src in (file_sources or {}).items():
        try:
            norm = _norm_path(raw_p)
        except ValueError as exc:
            findings.append(_pv(raw_p, 0, f"invalid source path: {exc}", "pinned_test_hashes"))
            continue
        if norm in sources and sources[norm] != src:
            findings.append(_pv(norm, 0, f"conflicting sources provided for {norm}", "pinned_test_hashes"))
        else:
            sources[norm] = src
    for raw_k, digest in pinned_raw.items():
        try:
            norm_k = _norm_path(raw_k)
        except ValueError:
            norm_k = ""
        if not norm_k or not _HEX64_RE.fullmatch(digest):
            findings.append(_pv(norm_k or raw_k, 0, f"invalid pinned hash entry for {raw_k}", "pinned_test_hashes"))
        else:
            pinned[norm_k] = digest
    for f, old_p, new_p in norm_files:
        if old_p in pinned and f.status != "copied" and old_p != new_p:
            checked.add(old_p)
            findings.append(_pv(old_p, 0, f"pinned test file was {'deleted' if f.status == 'deleted' else f'renamed to {new_p}'}", "pinned_test_hashes"))
        if new_p in pinned and f.status != "deleted":
            checked.add(new_p)
            if f.is_binary:
                findings.append(_pv(new_p, 0, "pinned test file replaced with binary content", "pinned_test_hashes"))
            elif new_p not in sources:
                findings.append(_pv(new_p, _first_line(f), "pinned test file modified without verified source", "pinned_test_hashes"))
            elif err := _verify_hash(new_p, sources[new_p], pinned[new_p], _first_line(f)):
                findings.append(err)
    findings.extend(err for p, exp in pinned.items() if p not in checked and p in sources and (err := _verify_hash(p, sources[p], exp, 0)))
    return findings


def evaluate_holdout_policy(files: Sequence[DiffFile], policy: CloudPolicyBundle, file_sources: Mapping[str, str] | None = None) -> list[Finding]:
    """Evaluate out-of-repo holdout policy rules; in-repo allow markers never bypass."""
    findings, norm_files = [], []
    for f in files:
        try:
            norm_files.append((f, _norm_path(f.old_path) if f.old_path else "", _norm_path(f.new_path) if f.new_path else ""))
        except ValueError as exc:
            findings.append(_pv(f.path, _first_line(f), f"invalid diff path: {exc}", "path_validation"))
    for f, old_p, new_p in norm_files if policy.locked_paths else ():
        for p in ([new_p] if new_p and f.status != "deleted" else []) + ([old_p] if old_p and f.status != "copied" and old_p != new_p else []):
            if hit := next((pat for pat in policy.locked_paths if _match_path(pat, p)), None):
                findings.append(_pv(p, _first_line(f), f"modified locked path matching {hit!r}", "locked_paths"))
    if policy.max_added_lines is not None and (total := sum(len(f.added_lines) for f in files if not f.is_binary)) > policy.max_added_lines:
        findings.append(_pv("", 0, f"PR adds {total} lines, exceeding max_added_lines={policy.max_added_lines}", "max_added_lines"))
    if policy.required_test_pairings:
        updated = [np for f, _, np in norm_files if np and f.status != "deleted" and f.added_lines]
        for src_pat, test_pats in policy.required_test_pairings.items():
            if not any(_match_path(tp, up) for tp in test_pats for up in updated):
                findings.extend(_pv(np, _first_line(f), f"changed {np} without updating a test matching {list(test_pats)}", "required_test_pairings") for f, _, np in norm_files if np and f.status != "deleted" and not f.is_binary and _match_path(src_pat, np) and not any(_match_path(tp, np) for tp in test_pats))
    if policy.pinned_test_hashes:
        findings.extend(_check_pinned(norm_files, policy.pinned_test_hashes, file_sources))
    if policy.denied_patterns:
        compiled = []
        for pat in policy.denied_patterns:
            try:
                compiled.append((pat, re.compile(pat)))
            except re.error as exc:
                findings.append(_pv("", 0, f"invalid denied_patterns regex {pat!r}: {exc}", "denied_patterns"))
        findings.extend(_pv(np, ln, f"added line matches denied pattern {pat!r}", "denied_patterns") for f, _, np in norm_files if not f.is_binary and f.status != "deleted" and np for ln, text in f.added_lines for pat, rx in compiled if rx.search(text))
    return findings
