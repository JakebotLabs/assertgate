"""Zero-dependency 4-gate release-packet.json validator for AssertGate CI and PyPI OIDC publish."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_DEFAULT_FORBID = ("Pending N=", "TODO:", "TBD")
_BANNED_WORDS = (
    "delve", "crucial", "robust", "comprehensive", "nuanced", "multifaceted", "furthermore", "moreover", "additionally",
    "pivotal", "landscape", "tapestry", "underscore", "foster", "showcase", "intricate", "vibrant", "fundamental", "significant",
)
_BANNED_RE = re.compile(r"\b(" + "|".join(re.escape(w) for w in _BANNED_WORDS) + r")\b", re.IGNORECASE)
_LEAK_RE = re.compile(r"(?:192\.168\.\d+\.\d+|\bgx10-[a-z0-9]+\b|\buid=100[0-9]\b|/home/(?:botlab|jakebot|pantheon|gaspard|antigravity)/)", re.IGNORECASE)
_SHA40_RE, _SHA64_RE = re.compile(r"^[0-9a-f]{40}$"), re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_KEYS = ("schema_version", "product", "version", "candidate_sha", "namespaces", "public_surfaces", "claims", "dry_runs", "launch_packet_md", "approval")

HttpGetter = Callable[[str, dict[str, str] | None], tuple[int, str]]


class PacketError(ValueError):
    """Malformed or schema-invalid release-packet.json."""


class TransientCheckError(RuntimeError):
    """Upstream HTTP/RDAP/GitHub API returned transient error; fail closed with exit 2."""


def _default_http_get(url: str, extra_headers: dict[str, str] | None = None, *, timeout_s: float = 6.0) -> tuple[int, str]:
    hdrs = {"User-Agent": "AssertGate-ReleaseGate/1.0", "Accept": "application/json, text/html, */*", **(extra_headers or {})}
    for attempt in range(2):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=timeout_s) as resp:
                return int(resp.status), resp.read(65536).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if code in (429, 500, 502, 503, 504):
                if attempt == 0:
                    time.sleep(0.25)
                    continue
                raise TransientCheckError(f"HTTP {code} probing {url}") from exc
            try:
                body = exc.read(16384).decode("utf-8", errors="replace")
            except OSError:
                body = ""
            return code, body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 0:
                time.sleep(0.25)
                continue
            raise TransientCheckError(f"network error probing {url}: {exc}") from exc
    raise TransientCheckError(f"probe failed: {url}")


def _under_root(root: Path, rel: str) -> Path:
    base = root.resolve()
    cand = (base / rel).resolve()
    if cand != base and base not in cand.parents:
        raise PacketError(f"path escapes repo root: {rel!r}")
    return cand


def _json_pointer(doc: Any, ptr: str) -> Any:
    if ptr in ("", "/"):
        return doc
    if not ptr.startswith("/"):
        raise KeyError(f"invalid json_pointer: {ptr!r}")
    cur = doc
    for raw in ptr.lstrip("/").split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def _lint_text(label: str, text: str, forbid: tuple[str, ...], *, strict: bool) -> list[str]:
    errs = [f"Gate 2 ({label}): forbidden placeholder {s!r}" for s in forbid if s in text]
    if hit := _LEAK_RE.search(text):
        errs.append(f"Gate 2 ({label}): internal host/IP leak {hit.group(0)!r}")
    if strict:
        if "\u2014" in text or "\u2013" in text:
            errs.append(f"Gate 2 ({label}): forbidden em/en dash")
        if w := _BANNED_RE.search(text):
            errs.append(f"Gate 2 ({label}): banned filler word {w.group(0)!r}")
    return errs


def evaluate_packet(
    packet_path: Path,
    *,
    repo_root: Path | None = None,
    offline: bool = False,
    require_t3_stamp: bool = False,
    now_utc: datetime | None = None,
    http_get: HttpGetter = _default_http_get,
    github_api_base: str = "https://api.github.com",
    github_token: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    if not packet_path.is_file():
        raise PacketError(f"packet not found: {packet_path}")
    try:
        pkt = json.loads(packet_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PacketError(f"invalid JSON in {packet_path}: {exc}") from exc
    if not isinstance(pkt, dict) or any(k not in pkt for k in _REQUIRED_KEYS):
        raise PacketError(f"missing required keys in {packet_path}")
    if pkt["schema_version"] != 1 or not _SHA40_RE.match(str(pkt["candidate_sha"])):
        raise PacketError("invalid schema_version or candidate_sha")

    root = (repo_root or packet_path.resolve().parents[3]).resolve()
    failures: list[str] = []
    ns = pkt["namespaces"]
    if not offline:
        for d in ns.get("domains") or []:
            if (st := http_get(f"https://rdap.org/domain/{d['domain']}", None)[0]) != 200:
                failures.append(f"Gate 1 (domain): {d['domain']} RDAP HTTP {st}")
    for key in ("pypi", "npm", "crates_io"):
        t = ns.get(key)
        if not isinstance(t, dict):
            continue
        mode, name = t.get("mode"), t.get("name", key)
        if mode == "oidc_trusted_publisher":
            wf = t.get("workflow_path") or ""
            p = _under_root(root, wf) if wf else None
            if not p or not p.is_file():
                failures.append(f"Gate 1 ({key}): missing OIDC workflow {wf!r}")
            elif "id-token: write" not in p.read_text(encoding="utf-8", errors="replace"):
                failures.append(f"Gate 1 ({key}): {wf} lacks 'id-token: write'")
        elif mode == "live_owned" and not offline:
            if (st := http_get(t["url"], None)[0]) != 200:
                failures.append(f"Gate 1 ({key}): {name} HTTP {st}")
        elif mode == "deferred_t0" and not str(t.get("reason") or "").strip():
            failures.append(f"Gate 1 ({key}): deferred_t0 requires reason")
    url_targets = ([ns["github_org"]] if isinstance(ns.get("github_org"), dict) else []) + list(ns.get("social_handles") or [])
    for t in url_targets:
        if t.get("mode") == "deferred_t0":
            if not str(t.get("reason") or "").strip():
                failures.append(f"Gate 1 ({t.get('name')}): deferred_t0 requires reason")
        elif not offline and (st := http_get(t["url"], None)[0]) != 200:
            failures.append(f"Gate 1 ({t.get('name')}): {t['url']} HTTP {st}")

    lp_rel = pkt["launch_packet_md"]["path"]
    lp_file = _under_root(root, lp_rel)
    failures.extend([f"Gate 2: missing {lp_rel}"] if not lp_file.is_file() else _lint_text(lp_rel, lp_file.read_text(encoding="utf-8"), _DEFAULT_FORBID, strict=True))
    for surf in pkt["public_surfaces"]:
        sp = _under_root(root, surf["path"])
        if not sp.is_file():
            failures.append(f"Gate 2: missing surface {surf['path']}")
            continue
        forbid = tuple(dict.fromkeys([*_DEFAULT_FORBID, *(surf.get("forbid_substrings") or [])]))
        failures.extend(_lint_text(surf["path"], sp.read_text(encoding="utf-8"), forbid, strict=False))
    for c in pkt["claims"]:
        cid, arel = c["id"], c["artifact_path"]
        if not _SHA64_RE.match(str(c.get("artifact_sha256", ""))):
            raise PacketError(f"claim {cid} invalid artifact_sha256")
        ap = _under_root(root, arel)
        if not ap.is_file():
            failures.append(f"Gate 2 ({cid}): missing artifact {arel}")
            continue
        raw = ap.read_bytes()
        if (got := hashlib.sha256(raw).hexdigest()) != c["artifact_sha256"]:
            failures.append(f"Gate 2 ({cid}): SHA-256 mismatch on {arel} ({got[:12]} != {c['artifact_sha256'][:12]})")
            continue
        if "json_pointer" in c:
            val = _json_pointer(json.loads(raw.decode("utf-8")), c["json_pointer"])
            if "expected_value" in c and val != c["expected_value"]:
                failures.append(f"Gate 2 ({cid}): {c['json_pointer']} == {val!r}, expected {c['expected_value']!r}")
        if "regex_match" in c and not re.search(c["regex_match"], raw.decode("utf-8", errors="replace"), re.MULTILINE):
            failures.append(f"Gate 2 ({cid}): regex_match not found in {arel}")

    clock, cand = now_utc or datetime.now(timezone.utc), pkt["candidate_sha"]
    for dr in pkt["dry_runs"]:
        if dr["exit_code"] != 0:
            failures.append(f"Gate 3 ({dr['kind']}): exit_code={dr['exit_code']}")
        if dr["head_sha"] != cand:
            failures.append(f"Gate 3 ({dr['kind']}): head_sha != candidate_sha")
        ts = dr["ran_at_utc"].strip()
        dt = datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts).astimezone(timezone.utc)
        if (clock - dt) > timedelta(days=7) or (clock - dt) < timedelta(minutes=-5):
            failures.append(f"Gate 3 ({dr['kind']}): out-of-window ran_at_utc {dr['ran_at_utc']}")

    if require_t3_stamp:
        repo, pr_num = pkt["approval"]["repo"], int(pkt["approval"]["pr_number"])
        tok = (github_token if github_token is not None else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")).strip()
        gh_hdrs = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
        base_api = f"{github_api_base.rstrip('/')}/repos/{repo}/pulls/{pr_num}"
        st_pr, body_pr = http_get(base_api, gh_hdrs)
        st_rv, body_rv = http_get(f"{base_api}/reviews?per_page=100", gh_hdrs)
        if st_pr != 200 or st_rv != 200:
            raise TransientCheckError(f"GitHub PR/reviews fetch failed ({st_pr}/{st_rv}) for {repo}#{pr_num}")
        pr_obj, rv_list = json.loads(body_pr), json.loads(body_rv)
        author = str(((pr_obj.get("user") or {}).get("login")) or "").lower()
        labels = {str(lbl.get("name") or "") for lbl in (pr_obj.get("labels") or []) if isinstance(lbl, dict)}
        if "director-authorized" not in labels:
            failures.append(f"Gate 4: {repo}#{pr_num} lacks 'director-authorized' T3 label")
        latest_by_user: dict[str, str] = {}
        for rv in rv_list if isinstance(rv_list, list) else []:
            login = str(((rv.get("user") or {}).get("login")) or "").lower()
            state = str(rv.get("state") or "")
            if login and login != author and state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                latest_by_user[login] = state
        if not any(s == "APPROVED" for s in latest_by_user.values()):
            failures.append(f"Gate 4: {repo}#{pr_num} lacks non-author APPROVED review")

    return pkt, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--packet", type=Path, default=None)
    ap.add_argument("--all", action="store_true", help="Check all docs/releases/*/release-packet.json files")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--require-t3-stamp", action="store_true")
    args = ap.parse_args(argv)
    packets = sorted((args.repo_root / "docs" / "releases").glob("*/release-packet.json")) if args.all else ([args.packet] if args.packet else [])
    if not args.all and not packets:
        print("error: specify --packet <path> or --all", file=sys.stderr)
        return 2
    for pkt_path in packets:
        try:
            pkt, failures = evaluate_packet(pkt_path, repo_root=args.repo_root, offline=args.offline, require_t3_stamp=args.require_t3_stamp)
        except (PacketError, TransientCheckError) as exc:
            print(f"release-gate error ({pkt_path}): {exc}", file=sys.stderr)
            return 2
        if failures:
            for item in failures:
                print(f"FAIL ({pkt['version']}): {item}", file=sys.stderr)
            return 1
        print(f"PASS: {pkt['product']} v{pkt['version']} ({pkt['candidate_sha'][:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
