"""Tests for scripts/check_release_packet.py (4-gate release packet + T3 PyPI publish validator)."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import threading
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
NOW_UTC = datetime(2027, 1, 1, 22, 0, 0, tzinfo=timezone.utc)


def _seed_repo(tmp_path: Path) -> tuple[Path, Path]:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "publish-pypi.yml").write_text("permissions:\n  id-token: write\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# AssertGate\n\n12,000 PRs evaluated (0.92% FP).\n", encoding="utf-8")
    bdir = tmp_path / "docs" / "releases" / "v1.0.0"
    bdir.mkdir(parents=True)
    raw = json.dumps({"corpus_prs": 12000, "residual_fp_pct": 0.92}, sort_keys=True).encode("utf-8")
    (bdir / "bench10k-summary.json").write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    (bdir / "launch-packet.md").write_text("# AssertGate v1.0.0\n\n- Show HN: 12,000 PRs (0.92% FP).\n", encoding="utf-8")
    pkt: dict[str, Any] = {
        "schema_version": 1, "product": "assertgate", "version": "1.0.0", "candidate_sha": CANDIDATE_SHA,
        "namespaces": {
            "domains": [{"domain": "assertgate.com", "mode": "live_owned"}],
            "pypi": {"name": "assertgate", "mode": "oidc_trusted_publisher", "workflow_path": ".github/workflows/publish-pypi.yml"},
            "crates_io": {"name": "assertgate", "mode": "deferred_t0", "reason": "Publish at T0."},
            "github_org": {"name": "assertgate", "url": "https://api.github.com/orgs/assertgate", "mode": "live_owned"},
            "social_handles": [{"name": "youtube:@assertgate", "url": "https://www.youtube.com/@assertgate", "mode": "live_owned"}],
        },
        "public_surfaces": [{"path": "README.md", "forbid_substrings": ["Pending N=50"]}],
        "claims": [{"id": "corpus", "statement": "12,000 PRs", "artifact_path": "docs/releases/v1.0.0/bench10k-summary.json", "artifact_sha256": sha, "json_pointer": "/corpus_prs", "expected_value": 12000}],
        "dry_runs": [{"kind": "quickstart_cli", "ran_at_utc": "2027-01-01T18:00:00Z", "head_sha": CANDIDATE_SHA, "command": "pytest -q", "exit_code": 0, "evidence_ref": "411 passed"}],
        "launch_packet_md": {"path": "docs/releases/v1.0.0/launch-packet.md"},
        "approval": {"repo": "JakebotLabs/assertgate", "pr_number": 125},
    }
    pfile = bdir / "release-packet.json"
    pfile.write_text(json.dumps(pkt), encoding="utf-8")
    return tmp_path, pfile


def test_gates_1_to_4_with_loopback_http(tmp_path: Path) -> None:
    repo_root, pfile = _seed_repo(tmp_path)
    state: dict[str, Any] = {
        "labels": [{"name": "lane:release"}, {"name": "director-authorized"}],
        "reviews": [{"user": {"login": "Jakebot-ops"}, "state": "APPROVED"}],
        "domain_code": 200,
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.endswith("/domain/assertgate.com"):
                self.send_response(state["domain_code"]); self.end_headers(); return
            if self.path == "/repos/JakebotLabs/assertgate/pulls/125":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"user": {"login": "jasonbennett-founded"}, "labels": state["labels"]}).encode("utf-8")); return
            if self.path.startswith("/repos/JakebotLabs/assertgate/pulls/125/reviews"):
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps(state["reviews"]).encode("utf-8")); return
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

        _, failures = gate.evaluate_packet(pfile, repo_root=repo_root, require_t3_stamp=True, now_utc=NOW_UTC, http_get=getter, github_api_base=base, github_token="tok")
        assert failures == []

        state["labels"] = [{"name": "lane:release"}]
        state["reviews"] = [{"user": {"login": "jasonbennett-founded"}, "state": "APPROVED"}]
        _, t3_failures = gate.evaluate_packet(pfile, repo_root=repo_root, offline=True, require_t3_stamp=True, now_utc=NOW_UTC, http_get=getter, github_api_base=base)
        assert len(t3_failures) == 2 and any("director-authorized" in f for f in t3_failures) and any("non-author APPROVED" in f for f in t3_failures)

        state["domain_code"] = 503
        with pytest.raises(gate.TransientCheckError, match="503"):
            gate.evaluate_packet(pfile, repo_root=repo_root, offline=False, now_utc=NOW_UTC, http_get=getter)
    finally:
        srv.shutdown(); srv.server_close()


def test_detects_corrupt_sha_leaks_fluff_and_stale_dry_run(tmp_path: Path) -> None:
    repo_root, pfile = _seed_repo(tmp_path)
    (repo_root / "docs" / "releases" / "v1.0.0" / "bench10k-summary.json").write_text('{"corpus_prs": 10}', encoding="utf-8")
    (repo_root / "README.md").write_text("Pending N=50 at 192.168.1.250\n", encoding="utf-8")
    (repo_root / "docs" / "releases" / "v1.0.0" / "launch-packet.md").write_text("A robust gate \u2014 on gx10-3fd5.\n", encoding="utf-8")
    pkt = json.loads(pfile.read_text(encoding="utf-8"))
    pkt["dry_runs"][0]["ran_at_utc"] = (NOW_UTC - timedelta(days=10)).isoformat()
    pfile.write_text(json.dumps(pkt), encoding="utf-8")
    joined = "\n".join(gate.evaluate_packet(pfile, repo_root=repo_root, offline=True, now_utc=NOW_UTC)[1])
    for needle in ("SHA-256 mismatch", "Pending N=50", "192.168.1.250", "em/en dash", "robust", "out-of-window"):
        assert needle in joined
