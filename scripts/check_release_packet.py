"""Zero-dependency 4-gate release-packet.json validator for AssertGate CI and PyPI OIDC publish."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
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
_MAX_HTTP_BYTES = 8 * 1024 * 1024

HttpGetter = Callable[[str, dict[str, str] | None], tuple[int, str]]


class PacketError(ValueError):
    """Malformed or schema-invalid release-packet.json."""


class TransientCheckError(RuntimeError):
    """Upstream HTTP/RDAP/GitHub API returned transient or truncated error; fail closed with exit 2."""


def _default_http_get(
    url: str,
    extra_headers: dict[str, str] | None = None,
    *,
    timeout_s: float = 6.0,
    max_bytes: int = _MAX_HTTP_BYTES,
) -> tuple[int, str]:
    hdrs = {"User-Agent": "AssertGate-ReleaseGate/1.0", "Accept": "application/json, text/html, */*", **(extra_headers or {})}
    for attempt in range(2):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=timeout_s) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise TransientCheckError(f"response exceeded {max_bytes} bytes probing {url}")
                return int(resp.status), raw.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if code in (429, 500, 502, 503, 504):
                if attempt == 0:
                    time.sleep(0.25)
                    continue
                raise TransientCheckError(f"HTTP {code} probing {url}") from exc
            try:
                body = exc.read(65536).decode("utf-8", errors="replace")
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


def _resolve_artifact_root(meta_root: Path, tagged_root: Path | None, rel: str) -> Path:
    norm = rel.replace("\\", "/").lstrip("/")
    if tagged_root is not None and not norm.startswith("docs/releases/"):
        return _under_root(tagged_root, rel)
    return _under_root(meta_root, rel)


def _is_version_tagged(repo_root: Path, version: str) -> bool:
    tag = f"v{version.lstrip('v')}"
    if (repo_root / ".git" / "refs" / "tags" / tag).is_file():
        return True
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=5,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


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


def _fetch_all_reviews(base_api: str, gh_hdrs: dict[str, str], http_get: HttpGetter, repo: str, pr_num: int) -> list[dict[str, Any]]:
    reviews: list[dict[str, Any]] = []
    for page in range(1, 21):
        st_rv, body_rv = http_get(f"{base_api}/reviews?per_page=100&page={page}", gh_hdrs)
        if st_rv != 200:
            raise TransientCheckError(f"GitHub reviews fetch failed ({st_rv}) for {repo}#{pr_num} page {page}")
        try:
            chunk = json.loads(body_rv)
        except json.JSONDecodeError as exc:
            raise TransientCheckError(f"invalid reviews JSON for {repo}#{pr_num} page {page}: {exc}") from exc
        if not isinstance(chunk, list):
            raise TransientCheckError(f"unexpected reviews payload type for {repo}#{pr_num}")
        reviews.extend(rv for rv in chunk if isinstance(rv, dict))
        if len(chunk) < 100:
            break
    return reviews


def evaluate_packet(
    packet_path: Path,
    *,
    repo_root: Path | None = None,
    tagged_root: Path | None = None,
    offline: bool = False,
    require_t3_stamp: bool = False,
    skip_tagged_freshness: bool = False,
    expected_repo: str | None = None,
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
    troot = tagged_root.resolve() if tagged_root is not None else None
    tok = (github_token if github_token is not None else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")).strip()
    gh_hdrs = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    failures: list[str] = []

    if troot is not None and (troot / ".git").exists():
        res = subprocess.run(
            ["git", "-C", str(troot), "rev-parse", "HEAD"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip() != pkt["candidate_sha"]:
            failures.append(f"Gate 3: tagged checkout HEAD {res.stdout.strip()[:12]} != candidate_sha {pkt['candidate_sha'][:12]}")

    ns = pkt["namespaces"]
    for d in ns.get("domains") or []:
        dmode = d.get("mode", "live_owned")
        if dmode == "deferred_t0":
            if not str(d.get("reason") or "").strip():
                failures.append(f"Gate 1 (domain {d.get('domain')}): deferred_t0 requires reason")
        elif dmode == "live_owned":
            if not offline and (st := http_get(f"https://rdap.org/domain/{d['domain']}", None)[0]) != 200:
                failures.append(f"Gate 1 (domain): {d['domain']} RDAP HTTP {st}")
        else:
            failures.append(f"Gate 1 (domain {d.get('domain')}): unsupported mode {dmode!r}")

    for key in ("pypi", "npm", "crates_io"):
        t = ns.get(key)
        if not isinstance(t, dict):
            continue
        mode, name = t.get("mode"), t.get("name", key)
        if mode == "oidc_trusted_publisher":
            wf = t.get("workflow_path") or ""
            p = _resolve_artifact_root(root, troot, wf) if wf else None
            if not p or not p.is_file():
                failures.append(f"Gate 1 ({key}): missing OIDC workflow {wf!r}")
            elif "id-token: write" not in p.read_text(encoding="utf-8", errors="replace"):
                failures.append(f"Gate 1 ({key}): {wf} lacks 'id-token: write'")
        elif mode == "live_owned":
            if not offline and (st := http_get(t["url"], None)[0]) != 200:
                failures.append(f"Gate 1 ({key}): {name} HTTP {st}")
        elif mode == "deferred_t0":
            if not str(t.get("reason") or "").strip():
                failures.append(f"Gate 1 ({key}): deferred_t0 requires reason")
        else:
            failures.append(f"Gate 1 ({key}): unsupported mode {mode!r}")

    url_targets = ([ns["github_org"]] if isinstance(ns.get("github_org"), dict) else []) + list(ns.get("social_handles") or [])
    for t in url_targets:
        umode = t.get("mode", "live_owned")
        if umode == "deferred_t0":
            if not str(t.get("reason") or "").strip():
                failures.append(f"Gate 1 ({t.get('name')}): deferred_t0 requires reason")
        elif umode == "live_owned":
            if not offline:
                url = str(t["url"])
                hdr = gh_hdrs if "api.github.com/" in url else None
                if (st := http_get(url, hdr)[0]) != 200:
                    failures.append(f"Gate 1 ({t.get('name')}): {url} HTTP {st}")
        else:
            failures.append(f"Gate 1 ({t.get('name')}): unsupported mode {umode!r}")

    lp_rel = pkt["launch_packet_md"]["path"]
    lp_file = _under_root(root, lp_rel)
    failures.extend([f"Gate 2: missing {lp_rel}"] if not lp_file.is_file() else _lint_text(lp_rel, lp_file.read_text(encoding="utf-8"), _DEFAULT_FORBID, strict=True))
    for surf in pkt["public_surfaces"]:
        sp = _resolve_artifact_root(root, troot, surf["path"])
        if not sp.is_file():
            failures.append(f"Gate 2: missing surface {surf['path']}")
            continue
        forbid = tuple(dict.fromkeys([*_DEFAULT_FORBID, *(surf.get("forbid_substrings") or [])]))
        failures.extend(_lint_text(surf["path"], sp.read_text(encoding="utf-8"), forbid, strict=False))
    for c in pkt["claims"]:
        cid, arel = c["id"], c["artifact_path"]
        if not _SHA64_RE.match(str(c.get("artifact_sha256", ""))):
            raise PacketError(f"claim {cid} invalid artifact_sha256")
        ap = _resolve_artifact_root(root, troot, arel)
        if not ap.is_file():
            failures.append(f"Gate 2 ({cid}): missing artifact {arel}")
            continue
        raw = ap.read_bytes()
        if (got := hashlib.sha256(raw).hexdigest()) != c["artifact_sha256"]:
            failures.append(f"Gate 2 ({cid}): SHA-256 mismatch on {arel} ({got[:12]} != {c['artifact_sha256'][:12]})")
            continue
        if "json_pointer" in c:
            try:
                val = _json_pointer(json.loads(raw.decode("utf-8")), c["json_pointer"])
            except (KeyError, IndexError, ValueError, TypeError, json.JSONDecodeError) as exc:
                failures.append(f"Gate 2 ({cid}): invalid json_pointer {c['json_pointer']!r} ({exc})")
            else:
                if "expected_value" in c and val != c["expected_value"]:
                    failures.append(f"Gate 2 ({cid}): {c['json_pointer']} == {val!r}, expected {c['expected_value']!r}")
        if "regex_match" in c and not re.search(c["regex_match"], raw.decode("utf-8", errors="replace"), re.MULTILINE):
            failures.append(f"Gate 2 ({cid}): regex_match not found in {arel}")

    clock, cand = now_utc or datetime.now(timezone.utc), pkt["candidate_sha"]
    dry_runs = pkt["dry_runs"]
    if not isinstance(dry_runs, list) or len(dry_runs) < 1:
        failures.append("Gate 3: dry_runs must contain at least one receipt")
    else:
        exempt_freshness = skip_tagged_freshness and _is_version_tagged(root, str(pkt["version"]))
        for dr in dry_runs:
            if dr["exit_code"] != 0:
                failures.append(f"Gate 3 ({dr['kind']}): exit_code={dr['exit_code']}")
            if dr["head_sha"] != cand:
                failures.append(f"Gate 3 ({dr['kind']}): head_sha != candidate_sha")
            ts = dr["ran_at_utc"].strip()
            dt = datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts).astimezone(timezone.utc)
            if not exempt_freshness and ((clock - dt) > timedelta(days=7) or (clock - dt) < timedelta(minutes=-5)):
                failures.append(f"Gate 3 ({dr['kind']}): out-of-window ran_at_utc {dr['ran_at_utc']}")

    if require_t3_stamp:
        repo, pr_num = str(pkt["approval"]["repo"]), int(pkt["approval"]["pr_number"])
        env_repo = (expected_repo if expected_repo is not None else os.environ.get("GITHUB_REPOSITORY", "")).strip()
        if env_repo and repo.lower() != env_repo.lower():
            failures.append(f"Gate 4: approval.repo {repo!r} != GITHUB_REPOSITORY {env_repo!r}")
        base_api = f"{github_api_base.rstrip('/')}/repos/{repo}/pulls/{pr_num}"
        st_pr, body_pr = http_get(base_api, gh_hdrs)
        if st_pr != 200:
            raise TransientCheckError(f"GitHub PR fetch failed ({st_pr}) for {repo}#{pr_num}")
        try:
            pr_obj = json.loads(body_pr)
        except json.JSONDecodeError as exc:
            raise TransientCheckError(f"invalid PR JSON for {repo}#{pr_num}: {exc}") from exc
        rv_list = _fetch_all_reviews(base_api, gh_hdrs, http_get, repo, pr_num)

        if not bool(pr_obj.get("merged")):
            failures.append(f"Gate 4: {repo}#{pr_num} is not merged (state={pr_obj.get('state')!r})")
        author = str(((pr_obj.get("user") or {}).get("login")) or "").lower()
        pr_head_sha = str(((pr_obj.get("head") or {}).get("sha")) or "")
        labels = {str(lbl.get("name") or "") for lbl in (pr_obj.get("labels") or []) if isinstance(lbl, dict)}
        if "director-authorized" not in labels:
            failures.append(f"Gate 4: {repo}#{pr_num} lacks 'director-authorized' T3 label")

        latest_by_user: dict[str, tuple[str, str]] = {}
        for rv in rv_list:
            login = str(((rv.get("user") or {}).get("login")) or "").lower()
            state = str(rv.get("state") or "")
            commit_id = str(rv.get("commit_id") or "")
            if login and login != author and state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                latest_by_user[login] = (state, commit_id)
        for login, (state, _) in latest_by_user.items():
            if state == "CHANGES_REQUESTED":
                failures.append(f"Gate 4: {repo}#{pr_num} has active CHANGES_REQUESTED from {login}")
        if not pr_head_sha or not any(st == "APPROVED" and cid == pr_head_sha for st, cid in latest_by_user.values()):
            failures.append(f"Gate 4: {repo}#{pr_num} lacks head-bound non-author APPROVED review")

    return pkt, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--packet", type=Path, action="append", default=None)
    ap.add_argument("--all", action="store_true", help="Check all docs/releases/*/release-packet.json files")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--tagged-root", type=Path, default=None)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--require-t3-stamp", action="store_true")
    ap.add_argument("--skip-tagged-freshness", action="store_true")
    args = ap.parse_args(argv)
    packets: list[Path] = []
    if args.packet:
        packets.extend(args.packet)
    if args.all:
        for p in sorted((args.repo_root / "docs" / "releases").glob("*/release-packet.json")):
            if p not in packets:
                packets.append(p)
    if not args.all and not packets:
        print("error: specify --packet <path> or --all", file=sys.stderr)
        return 2

    rc = 0
    for pkt_path in packets:
        try:
            pkt, failures = evaluate_packet(
                pkt_path,
                repo_root=args.repo_root,
                tagged_root=args.tagged_root,
                offline=args.offline,
                require_t3_stamp=args.require_t3_stamp,
                skip_tagged_freshness=args.skip_tagged_freshness,
            )
        except (PacketError, TransientCheckError) as exc:
            print(f"release-gate error ({pkt_path}): {exc}", file=sys.stderr)
            rc = max(rc, 2)
            continue
        if failures:
            for item in failures:
                print(f"FAIL ({pkt['version']}): {item}", file=sys.stderr)
            rc = max(rc, 1)
            continue
        print(f"PASS: {pkt['product']} v{pkt['version']} ({pkt['candidate_sha'][:12]})")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
