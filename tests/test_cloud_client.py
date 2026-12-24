"""Integration tests for assertgate.cloud_client using a local HTTP server."""

from __future__ import annotations

import hashlib, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from assertgate import __version__
from assertgate.cloud_client import CloudClientError, build_receipt_payload, fetch_holdout_policy, hash_repo, post_signed_receipt
from assertgate.models import CloudPolicyBundle

API_KEY, DIFF_HEX = "ag_live_deadbeef_" + ("a" * 48), "0123456789abcdef" * 4


def _serve(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes = b"", location: str | None = None) -> None:
    handler.send_response(status)
    if location: handler.send_header("Location", location)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body: handler.wfile.write(body)


def test_fetch_policy_and_receipt_roundtrip() -> None:
    seen, user_agents, pinned_hash = [], [], "f" * 64

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append({"method": "GET", "path": self.path, "auth": self.headers.get("Authorization")})
            user_agents.append(self.headers.get("User-Agent"))
            policy = {"locked_paths": ["security/"], "max_added_lines": 250, "required_test_pairings": {"src/*.py": ["tests/test_*.py"]}, "pinned_test_hashes": {"tests/test_auth.py": pinned_hash}, "denied_patterns": [r"skip\("]}
            _send(self, 200, json.dumps({"org_id": "org_1", "repo": "acme/web", "policy": policy}).encode("utf-8"))

        def do_POST(self) -> None:
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
            seen.append({"method": "POST", "path": self.path, "auth": self.headers.get("Authorization"), "payload": payload})
            user_agents.append(self.headers.get("User-Agent"))
            _send(self, 201, json.dumps({"id": "rcpt_1", "org_id": "org_1", "status": payload["status"], "pr_number": payload["pr_number"], "head_sha": payload["head_sha"]}).encode("utf-8"))

        def log_message(self, format: str, *args: object) -> None: pass

    server, thread, base_url = _serve(Handler)
    try:
        bundle = fetch_holdout_policy(base_url + "/", API_KEY, "acme/web")
        assert bundle == CloudPolicyBundle(("security/",), 250, {"src/*.py": ("tests/test_*.py",)}, {"tests/test_auth.py": pinned_hash}, (r"skip\(",))
        receipt = build_receipt_payload("acme/web", 42, "abcdef1234", "pass", {"findings": 0, "pinned_test_hashes_verified": 1, "diff_sha256": DIFF_HEX})
        assert receipt["repo_hash"] == hashlib.sha256(b"acme/web").hexdigest()
        assert post_signed_receipt(base_url, API_KEY, receipt) == {"id": "rcpt_1", "org_id": "org_1", "status": "pass", "pr_number": 42, "head_sha": "abcdef1234"}
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)

    assert seen[0] == {"method": "GET", "path": "/v1/policy/bundle?repo=acme%2Fweb", "auth": f"Bearer {API_KEY}"}
    assert seen[1] == {"method": "POST", "path": "/v1/receipts", "auth": f"Bearer {API_KEY}", "payload": receipt}
    assert user_agents == [f"assertgate/{__version__}", f"assertgate/{__version__}"]


def test_fail_mode_open_vs_closed_on_outage_timeout_and_refused() -> None:
    release_slow = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if "repo=slow" in self.path: release_slow.wait(timeout=1.0); return
            _send(self, 503)
        def do_POST(self) -> None: _send(self, 429)
        def log_message(self, format: str, *args: object) -> None: pass

    server, thread, base_url = _serve(Handler)
    receipt = build_receipt_payload("acme/web", 7, "1234567", "warn", {"findings": 1})
    try:
        assert fetch_holdout_policy(base_url, API_KEY, "acme/web", fail_mode="open") is None
        with pytest.raises(CloudClientError) as exc_503:
            fetch_holdout_policy(base_url, API_KEY, "acme/web", fail_mode="closed")
        assert exc_503.value.status == 503 and exc_503.value.retryable is True
        assert fetch_holdout_policy(base_url, API_KEY, "slow", timeout=0.08, fail_mode="open") is None
        with pytest.raises(CloudClientError) as exc_to:
            fetch_holdout_policy(base_url, API_KEY, "slow", timeout=0.08, fail_mode="closed")
        assert exc_to.value.retryable is True
        assert post_signed_receipt(base_url, API_KEY, receipt, fail_mode="open") is None
        with pytest.raises(CloudClientError) as exc_429:
            post_signed_receipt(base_url, API_KEY, receipt, fail_mode="closed")
        assert exc_429.value.status == 429 and exc_429.value.retryable is True
    finally:
        release_slow.set(); server.shutdown(); server.server_close(); thread.join(timeout=2)

    assert fetch_holdout_policy(base_url, API_KEY, "acme/web", timeout=0.5, fail_mode="open") is None
    with pytest.raises(CloudClientError) as exc_conn:
        fetch_holdout_policy(base_url, API_KEY, "acme/web", timeout=0.5, fail_mode="closed")
    assert exc_conn.value.retryable is True


def test_auth_error_redirect_and_invalid_responses_fail_closed() -> None:
    cases = {
        "unauth": (401, b"", None), "redir": (302, b"", "http://127.0.0.1:9/leak"), "missing": (404, b"", None),
        "badpolicy": (200, json.dumps({"policy": {"pinned_test_hashes": {"tests/a.py": "BAD"}}}).encode("utf-8"), None),
        "nopolicy": (200, b"{}", None), "nondict": (200, b"[]", None), "badjson": (200, b"nope", None),
        "huge": (200, b"{" + (b" " * 140_100) + b"}", None),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None: _send(self, *cases[self.path.split("repo=", 1)[-1]])
        def log_message(self, format: str, *args: object) -> None: pass

    server, thread, base_url = _serve(Handler)
    try:
        for repo, (expected_status, _, _) in cases.items():
            with pytest.raises(CloudClientError) as exc_info:
                fetch_holdout_policy(base_url, API_KEY, repo, fail_mode="open")
            assert exc_info.value.status == expected_status and exc_info.value.retryable is False and API_KEY not in str(exc_info.value)
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)


def test_local_validation_rejects_bad_inputs_and_source_leak_fields() -> None:
    assert len(hash_repo("acme/web")) == 64
    for bad_url in ("file:///etc/passwd", "https://user:pass@example.com", "https://example.com?a=1", "https://example.com#x"):
        with pytest.raises(ValueError): fetch_holdout_policy(bad_url, API_KEY, "acme/web")
    for bad_key in ("", "bad token\r\n", "ag_live_\u2603"):
        with pytest.raises(ValueError): fetch_holdout_policy("https://example.com", bad_key, "acme/web")
    for kwargs in ({"timeout": 0}, {"timeout": True}, {"fail_mode": "ignore"}):
        with pytest.raises(ValueError): fetch_holdout_policy("https://example.com", API_KEY, "acme/web", **kwargs)
    for pr, sha, summary in ((True, "1234567", {"findings": 0}), (1, "ABCDEF1", {"findings": 0}), (1, "1234567", {"findings": True}), (1, "1234567", {"raw_source": "secret"})):
        with pytest.raises(ValueError): build_receipt_payload("acme/web", pr, sha, "pass", summary)
    with pytest.raises(ValueError):
        post_signed_receipt("https://example.com", API_KEY, {"repo_hash": DIFF_HEX, "pr_number": 1, "head_sha": "1234567", "status": "pass", "rule_summary": {"raw_diff": "nope"}})
