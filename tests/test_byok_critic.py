"""Integration tests for assertgate.critic.byok_critic using a local HTTP server."""

from __future__ import annotations

import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from assertgate import __version__
from assertgate.critic import ClaimResult, ClaimStatus, CriticError, CriticVerdict, parse_critic_verdict, run_claim_vs_diff_critic

API_KEY = "sk-test-" + ("x" * 24)
SAMPLE_DIFF = "diff --git a/src/a.py b/src/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"


def _serve(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes = b"", location: str | None = None) -> None:
    handler.send_response(status)
    if location: handler.send_header("Location", location)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body: handler.wfile.write(body)


def test_openai_style_and_fenced_json_verdict_roundtrip() -> None:
    captured: list[dict[str, object]] = []
    verdict_json = {"summary": "1v/1u/1c", "claims": [
        {"claim": "updates x to 2", "status": "VERIFIED", "evidence": "line 1 sets x = 2", "path": "src/a.py", "line": 1},
        {"claim": "adds retry logic", "status": "UNSUPPORTED", "evidence": "no retry code in diff"},
        {"claim": "keeps x equal to 1", "status": "CONTRADICTED", "evidence": "diff changes x from 1 to 2", "path": "src/a.py", "line": 1},
    ]}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            captured.append({"path": self.path, "auth": self.headers.get("Authorization"), "ua": self.headers.get("User-Agent"), "body": json.loads(raw.decode("utf-8"))})
            content = "```json\n" + json.dumps(verdict_json) + "\n```"
            _send(self, 200, json.dumps({"id": "resp_1", "choices": [{"message": {"content": content}}]}).encode("utf-8"))
        def log_message(self, format: str, *args: object) -> None: pass

    server, thread, url = _serve(Handler)
    try: verdict = run_claim_vs_diff_critic("Update x", "Adds retry logic and keeps x equal to 1", SAMPLE_DIFF, url, API_KEY, "gpt-test")
    finally: server.shutdown(); server.server_close(); thread.join(timeout=2)

    assert captured[0]["path"] == "/v1/chat/completions" and captured[0]["auth"] == f"Bearer {API_KEY}" and captured[0]["ua"] == f"assertgate/{__version__}"
    req_body = captured[0]["body"]
    assert isinstance(req_body, dict) and req_body["model"] == "gpt-test" and req_body["temperature"] == 0
    assert verdict.raw_response_id == "resp_1" and verdict.has_issues is True
    assert verdict.to_summary_counts() == {"critic_claims_verified": 1, "critic_claims_unsupported": 1, "critic_claims_contradicted": 1}
    assert verdict.claims[0] == ClaimResult("updates x to 2", ClaimStatus.VERIFIED, "line 1 sets x = 2", "src/a.py", 1)
    assert verdict.to_dict()["model"] == "gpt-test"


def test_direct_verdict_truncation_and_empty_claims_shortcircuit() -> None:
    seen_payloads: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen_payloads.append(json.loads(raw.decode("utf-8")))
            _send(self, 200, json.dumps({"summary": "clean", "claims": [{"claim": "big diff", "status": "VERIFIED", "evidence": "ok", "path": "a.py", "line": None}]}).encode("utf-8"))
        def log_message(self, format: str, *args: object) -> None: pass

    empty = run_claim_vs_diff_critic("   ", "", SAMPLE_DIFF, "http://127.0.0.1:9/v1/chat/completions", API_KEY, "m1")
    assert empty == CriticVerdict(model="m1", claims=(), summary="no PR claims provided") and empty.has_issues is False

    server, thread, url = _serve(Handler)
    try: verdict = run_claim_vs_diff_critic("Large PR", "Refactors module", "+" + ("a" * 65_000), url, API_KEY, "m2")
    finally: server.shutdown(); server.server_close(); thread.join(timeout=2)

    assert verdict.verified_count == 1 and verdict.has_issues is False
    user_content = json.loads(seen_payloads[0]["messages"][1]["content"])
    assert user_content["diff_truncated"] is True and "[TRUNCATED:" in user_content["diff_text"]


def test_http_errors_redirects_timeouts_and_malformed_payloads() -> None:
    release_slow, mode = threading.Event(), {"case": "429"}
    responses = {
        "429": (429, b'{"error":"rate"}', None, True), "503": (503, b'{"error":"tier_locked_pending_mrr_gate"}', None, True),
        "401": (401, API_KEY.encode("utf-8"), None, False), "302": (302, b"", "http://127.0.0.1:9/leak", False),
        "badjson": (200, b"not-json", None, False), "nondict": (200, b"[]", None, False), "huge": (200, b"{" + (b" " * 262_200) + b"}", None, False),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if mode["case"] == "slow": release_slow.wait(timeout=1.0); return
            status, body, location, _ = responses[mode["case"]]
            _send(self, status, body, location)
        def log_message(self, format: str, *args: object) -> None: pass

    server, thread, url = _serve(Handler)
    try:
        for case, (expected_status, _, _, retryable) in responses.items():
            mode["case"] = case
            with pytest.raises(CriticError) as exc_info: run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, url, API_KEY, "m")
            assert exc_info.value.status == expected_status and exc_info.value.retryable is retryable and API_KEY not in str(exc_info.value)
        mode["case"] = "slow"
        with pytest.raises(CriticError) as exc_to: run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, url, API_KEY, "m", timeout=0.08)
        assert exc_to.value.retryable is True
    finally: release_slow.set(); server.shutdown(); server.server_close(); thread.join(timeout=2)
    with pytest.raises(CriticError) as exc_conn: run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, url, API_KEY, "m", timeout=0.5)
    assert exc_conn.value.retryable is True and exc_conn.value.status is None


def test_input_and_verdict_validation_errors() -> None:
    for bad_url in ("ftp://example.com/v1", "https://u:p@example.com/v1", "https://example.com/v1?x=1", "https://example.com/v1#f"):
        with pytest.raises(ValueError): run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, bad_url, API_KEY, "m")
    for bad_key in ("", "a b", "sk_\u2603"):
        with pytest.raises(ValueError): run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, "https://example.com/v1", bad_key, "m")
    for bad_model in ("", "a\nb", "m" * 129):
        with pytest.raises(ValueError): run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, "https://example.com/v1", API_KEY, bad_model)
    for bad_timeout in (0, -1, True, float("inf")):
        with pytest.raises(ValueError): run_claim_vs_diff_critic("t", "b", SAMPLE_DIFF, "https://example.com/v1", API_KEY, "m", timeout=bad_timeout)
    bad_payloads = [
        {"choices": []}, {"choices": [{"message": {"content": ""}}]}, {"choices": [{"message": {"content": "not json"}}]},
        {"choices": [{"message": {"content": "[]"}}]}, {"claims": [{}] * 101}, {"claims": [{"claim": "x", "status": "MAYBE", "evidence": "e"}]},
        {"claims": [{"claim": "", "status": "VERIFIED", "evidence": "e"}]}, {"claims": [{"claim": "x", "status": "VERIFIED", "evidence": "e", "line": True}]},
        {"claims": [{"claim": "x", "status": "VERIFIED", "evidence": "e", "line": 0}]}, {"claims": [{"claim": "x", "status": "VERIFIED", "evidence": "e", "path": 1}]},
        {"summary": 123, "claims": []},
    ]
    for bad in bad_payloads:
        with pytest.raises(CriticError): parse_critic_verdict(bad, "m")
