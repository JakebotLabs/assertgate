"""Tests for scripts/check_release_packet.py (4-gate release packet + T3 PyPI publish validator)."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_release_packet", ROOT / "scripts" / "check_release_packet.py")
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

CANDIDATE_SHA = "4e6a79c2e4f22fc39e5612908cf786530c2e9a4a"
PR_HEAD_SHA = "9999999988888888777777776666666655555555"
NOW_UTC = datetime(2027, 1, 1, 22, 0, 0, tzinfo=timezone.utc)


def _seed_repo(tmp_path: Path, *, version: str = "1.0.0", ran_at: datetime = NOW_UTC - timedelta(hours=4)) -> tuple[Path, Path]:
    (tmp_path / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".github" / "workflows" / "publish-pypi.yml").write_text("permissions:\n  id-token: write\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# AssertGate\n\n12,000 PRs evaluated (0.92% FP).\n", encoding="utf-8")
    bdir = tmp_path / "docs" / "releases" / f"v{version}"
    bdir.mkdir(parents=True, exist_ok=True)
    raw = json.dumps({"corpus_prs": 12000, "residual_fp_pct": 0.92}, sort_keys=True).encode("utf-8")
    (bdir / "bench10k-summary.json").write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    (bdir / "launch-packet.md").write_text(f"# AssertGate v{version}\n\n- Show HN: 12,000 PRs (0.92% FP).\n", encoding="utf-8")
    pkt: dict[str, Any] = {
        "schema_version": 1, "product": "assertgate", "version": version, "candidate_sha": CANDIDATE_SHA,
        "namespaces": {
            "domains": [{"domain": "assertgate.com", "mode": "live_owned"}],
            "pypi": {"name": "assertgate", "mode": "oidc_trusted_publisher", "workflow_path": ".github/workflows/publish-pypi.yml"},
            "crates_io": {"name": "assertgate", "mode": "deferred_t0", "reason": "Publish at T0."},
            "github_org": {"name": "assertgate", "url": "https://api.github.com/orgs/assertgate", "mode": "live_owned"},
            "social_handles": [{"name": "youtube:@assertgate", "url": "https://www.youtube.com/@assertgate", "mode": "live_owned"}],
        },
        "public_surfaces": [{"path": "README.md", "forbid_substrings": ["Pending N=50"]}],
        "claims": [{"id": "corpus", "statement": "12,000 PRs", "artifact_path": f"docs/releases/v{version}/bench10k-summary.json", "artifact_sha256": sha, "json_pointer": "/corpus_prs", "expected_value": 12000}],
        "dry_runs": [{"kind": "quickstart_cli", "ran_at_utc": ran_at.isoformat(), "head_sha": CANDIDATE_SHA, "command": "pytest -q", "exit_code": 0, "evidence_ref": "411 passed"}],
        "launch_packet_md": {"path": f"docs/releases/v{version}/launch-packet.md"},
        "approval": {"repo": "JakebotLabs/assertgate", "pr_number": 125},
    }
    pfile = bdir / "release-packet.json"
    pfile.write_text(json.dumps(pkt), encoding="utf-8")
    return tmp_path, pfile


def test_gates_1_to_4_large_reviews_pagination_and_rejections(tmp_path: Path) -> None:
    repo_root, pfile = _seed_repo(tmp_path)
    big_pad = "x" * 10000
    page1_reviews = [{"user": {"login": f"bot-{i}"}, "state": "COMMENTED", "commit_id": PR_HEAD_SHA, "body": big_pad if i < 9 else "ok"} for i in range(100)]
    state: dict[str, Any] = {
        "merged": True,
        "pr_state": "closed",
        "head_sha": PR_HEAD_SHA,
        "labels": [{"name": "lane:release"}, {"name": "director-authorized"}],
        "page1": page1_reviews,
        "page2": [{"user": {"login": "Jakebot-ops"}, "state": "APPROVED", "commit_id": PR_HEAD_SHA, "body": big_pad}],
        "domain_code": 200,
        "corrupt_reviews_json": False,
        "seen_org_auth": "",
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path.endswith("/domain/assertgate.com"):
                self.send_response(state["domain_code"]); self.end_headers(); return
            if parsed.path == "/orgs/assertgate":
                state["seen_org_auth"] = self.headers.get("Authorization", "")
                self.send_response(200); self.end_headers(); self.wfile.write(b"{}"); return
            if parsed.path == "/repos/JakebotLabs/assertgate/pulls/125":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({
                    "user": {"login": "jasonbennett-founded"},
                    "merged": state["merged"],
                    "state": state["pr_state"],
                    "head": {"sha": state["head_sha"]},
                    "labels": state["labels"],
                }).encode("utf-8")); return
            if parsed.path == "/repos/JakebotLabs/assertgate/pulls/125/reviews":
                self.send_response(200); self.end_headers()
                if state["corrupt_reviews_json"]:
                    self.wfile.write(b'[{"user": "truncated')
                    return
                pg = int((qs.get("page") or ["1"])[0])
                payload = state["page1"] if pg == 1 else (state["page2"] if pg == 2 else [])
                self.wfile.write(json.dumps(payload).encode("utf-8")); return
            self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
        def log_message(self, fmt: str, *args: object) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        def getter(url: str, hdrs: dict[str, str] | None) -> tuple[int, str]:
            rewritten = url.replace("https://rdap.org", base).replace("https://api.github.com", base).replace("https://www.youtube.com", base)
            return gate._default_http_get(rewritten, hdrs, timeout_s=2.0)

        # >90 KB multi-page reviews payload succeeds without 64 KiB truncation, and Gate 1 sends Bearer token to api.github.com
        _, failures = gate.evaluate_packet(
            pfile, repo_root=repo_root, require_t3_stamp=True, expected_repo="JakebotLabs/assertgate",
            now_utc=NOW_UTC, http_get=getter, github_api_base=base, github_token="ghs_tok_123",
        )
        assert failures == []
        assert state["seen_org_auth"] == "Bearer ghs_tok_123"

        # Closed unmerged PR, stale commit_id approval, active CHANGES_REQUESTED, and repo mismatch all fail Gate 4
        state["merged"] = False
        state["page2"] = [
            {"user": {"login": "Jakebot-ops"}, "state": "APPROVED", "commit_id": "1" * 40},
            {"user": {"login": "gaspard-eng"}, "state": "CHANGES_REQUESTED", "commit_id": PR_HEAD_SHA},
        ]
        _, rej = gate.evaluate_packet(
            pfile, repo_root=repo_root, offline=True, require_t3_stamp=True, expected_repo="JakebotLabs/other",
            now_utc=NOW_UTC, http_get=getter, github_api_base=base,
        )
        joined_rej = "\n".join(rej)
        assert "approval.repo" in joined_rej
        assert "is not merged" in joined_rej
        assert "active CHANGES_REQUESTED from gaspard-eng" in joined_rej
        assert "lacks head-bound non-author APPROVED" in joined_rej

        # Truncated/invalid JSON fails closed as TransientCheckError (exit 2)
        state["corrupt_reviews_json"] = True
        with pytest.raises(gate.TransientCheckError, match="invalid reviews JSON"):
            gate.evaluate_packet(pfile, repo_root=repo_root, offline=True, require_t3_stamp=True, now_utc=NOW_UTC, http_get=getter, github_api_base=base)

        state["corrupt_reviews_json"] = False
        state["domain_code"] = 503
        with pytest.raises(gate.TransientCheckError, match="503"):
            gate.evaluate_packet(pfile, repo_root=repo_root, offline=False, now_utc=NOW_UTC, http_get=getter)
    finally:
        srv.shutdown(); srv.server_close()


def test_empty_dry_runs_tagged_historical_exemption_and_multi_packet_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. Historical 10-day-old v1.0.0 packet + fresh v1.0.1 packet
    repo_root, p_old = _seed_repo(tmp_path, version="1.0.0", ran_at=NOW_UTC - timedelta(days=10))
    _, p_new = _seed_repo(tmp_path, version="1.0.1", ran_at=NOW_UTC - timedelta(hours=1))

    # Empty dry_runs fails Gate 3
    pkt_empty = json.loads(p_new.read_text(encoding="utf-8"))
    pkt_empty["dry_runs"] = []
    p_new.write_text(json.dumps(pkt_empty), encoding="utf-8")
    _, empty_f = gate.evaluate_packet(p_new, repo_root=repo_root, offline=True, now_utc=NOW_UTC)
    assert any("at least one receipt" in f for f in empty_f)

    # Restore valid dry_runs on v1.0.1, break v1.0.1 copy too so main(--all) proves BOTH packets are evaluated
    _seed_repo(tmp_path, version="1.0.1", ran_at=datetime.now(timezone.utc) - timedelta(hours=1))
    (repo_root / "docs" / "releases" / "v1.0.1" / "launch-packet.md").write_text("Bad \u2014 dash\n", encoding="utf-8")
    rc = gate.main(["--all", "--offline", "--repo-root", str(repo_root)])
    err = capsys.readouterr().err
    assert rc == 1 and "FAIL (1.0.0):" in err and "FAIL (1.0.1):" in err

    # Fix v1.0.1 copy and mark v1.0.0 as tagged -> --all --skip-tagged-freshness passes both
    (repo_root / "docs" / "releases" / "v1.0.1" / "launch-packet.md").write_text("# AssertGate v1.0.1\n\nClean copy.\n", encoding="utf-8")
    tag_ref = repo_root / ".git" / "refs" / "tags" / "v1.0.0"
    tag_ref.parent.mkdir(parents=True, exist_ok=True)
    tag_ref.write_text(CANDIDATE_SHA + "\n", encoding="utf-8")
    rc_ok = gate.main(["--all", "--offline", "--skip-tagged-freshness", "--repo-root", str(repo_root)])
    out_ok = capsys.readouterr().out
    assert rc_ok == 0 and "v1.0.0" in out_ok and "v1.0.1" in out_ok


def test_detects_corrupt_sha_bad_pointer_unknown_mode_and_tagged_root(tmp_path: Path) -> None:
    meta_root, pfile = _seed_repo(tmp_path / "meta")
    tagged_root = tmp_path / "tagged"
    (tagged_root / ".github" / "workflows").mkdir(parents=True)
    (tagged_root / ".github" / "workflows" / "publish-pypi.yml").write_text("permissions:\n  id-token: write\n", encoding="utf-8")
    (tagged_root / "README.md").write_text("# Tagged README clean\n", encoding="utf-8")
    # Corrupt meta README to prove --tagged-root resolves non-release-packet surfaces from tagged_root
    (meta_root / "README.md").write_text("Pending N=50 in meta\n", encoding="utf-8")
    assert gate.evaluate_packet(pfile, repo_root=meta_root, tagged_root=tagged_root, offline=True, now_utc=NOW_UTC)[1] == []

    # Invalid json_pointer and unsupported namespace mode produce Gate 1/2 failures instead of unhandled exceptions
    pkt = json.loads(pfile.read_text(encoding="utf-8"))
    pkt["namespaces"]["pypi"]["mode"] = "bogus_mode"
    pkt["claims"][0]["json_pointer"] = "/missing_key"
    pfile.write_text(json.dumps(pkt), encoding="utf-8")
    joined = "\n".join(gate.evaluate_packet(pfile, repo_root=meta_root, offline=True, now_utc=NOW_UTC)[1])
    assert "unsupported mode 'bogus_mode'" in joined and "invalid json_pointer '/missing_key'" in joined
