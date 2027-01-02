"""HTTP client for the optional AssertGate Cloud holdout policy and receipt API."""

from __future__ import annotations

import hashlib, json, re, urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass

from assertgate import _http
from assertgate._http import HTTPClientError
from assertgate.models import CloudPolicyBundle
from assertgate.rules.policy_rules import parse_policy_bundle

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_POLICY_RESPONSE_BYTES, MAX_RECEIPT_SUMMARY_BYTES = 140_000, 16_384
MAX_RECEIPT_PAYLOAD_BYTES, MAX_RECEIPT_RESPONSE_BYTES = 20_480, 16_384
_MAX_SAFE_INT = (1 << 53) - 1
_HEX64_RE, _SHA_RE = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{7,64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_RECEIPT_STATUSES, _FAIL_MODES = frozenset({"pass", "fail", "warn"}), frozenset({"open", "closed"})
_HASH_KEYS = frozenset({"diff_sha256", "receipt_sha256"})
_COUNT_KEYS = frozenset({
    "findings", "pinned_test_hashes_verified", "pinned_test_hashes_failed", "mock_only", "tampering",
    "src_backdoors", "policy_violations", "critic_claims_verified", "critic_claims_unsupported", "critic_claims_contradicted",
})


@dataclass
class CloudClientError(HTTPClientError):
    """Error raised when communicating with or validating AssertGate Cloud."""


def _normalize_base_url(base_url: str) -> str:
    return _http.validate_url(base_url, "base_url").rstrip("/")


def _validate_repo(repo: str) -> str:
    cleaned = repo.strip() if isinstance(repo, str) else ""
    if not cleaned or len(cleaned) > 200 or _CTRL_RE.search(cleaned):
        raise ValueError("repo must be 1..200 printable characters")
    return cleaned


def _validate_options(timeout: float, fail_mode: str) -> None:
    if not _http.is_valid_timeout(timeout) or fail_mode not in _FAIL_MODES:
        raise ValueError("timeout must be positive/finite and fail_mode must be 'open' or 'closed'")


def _is_safe_int(value: object, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and minimum <= value <= _MAX_SAFE_INT


def hash_repo(repo: str) -> str:
    """Return the lowercase SHA-256 hex digest for a repository identifier."""
    return hashlib.sha256(_validate_repo(repo).encode("utf-8")).hexdigest()


def _validate_receipt_payload(payload: Mapping[str, object]) -> bytes:
    if not isinstance(payload, Mapping):
        raise ValueError("receipt payload must be a mapping")
    repo_hash, pr_number, head_sha, status, summary = (payload.get(k) for k in ("repo_hash", "pr_number", "head_sha", "status", "rule_summary"))
    if not isinstance(repo_hash, str) or not _HEX64_RE.fullmatch(repo_hash) or not _is_safe_int(pr_number, 1):
        raise ValueError("invalid repo_hash or pr_number")
    if not isinstance(head_sha, str) or not _SHA_RE.fullmatch(head_sha) or not isinstance(status, str) or status not in _RECEIPT_STATUSES or not isinstance(summary, Mapping):
        raise ValueError("invalid head_sha, status, or rule_summary")
    clean: dict[str, int | str] = {}
    for key, val in summary.items():
        if (key in _COUNT_KEYS and _is_safe_int(val, 0)) or (key in _HASH_KEYS and isinstance(val, str) and _HEX64_RE.fullmatch(val)):
            clean[key] = val
        else:
            raise ValueError(f"invalid or disallowed rule_summary entry: {key!r}")
    if len(json.dumps(clean, separators=(",", ":")).encode("utf-8")) > MAX_RECEIPT_SUMMARY_BYTES:
        raise ValueError("rule_summary exceeds 16384 bytes")
    body = json.dumps({"repo_hash": repo_hash, "pr_number": pr_number, "head_sha": head_sha, "status": status, "rule_summary": clean}, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_RECEIPT_PAYLOAD_BYTES: raise ValueError("receipt payload exceeds 20480 bytes")
    return body


def build_receipt_payload(repo: str, pr_number: int, head_sha: str, status: str, rule_summary: Mapping[str, int | str]) -> dict[str, object]:
    """Build a validated hash-and-count-only receipt payload for /v1/receipts."""
    payload: dict[str, object] = {"repo_hash": hash_repo(repo), "pr_number": pr_number, "head_sha": head_sha, "status": status, "rule_summary": dict(rule_summary)}
    _validate_receipt_payload(payload); return payload


def _request_json(method: str, url: str, api_key: str, body: bytes | None, timeout: float, max_bytes: int, ok_statuses: frozenset[int]) -> dict[str, object]:
    return _http.request_json(method, url, api_key, body, timeout, max_bytes, ok_statuses, error_type=CloudClientError, endpoint_name="AssertGate Cloud", service_name="AssertGate Cloud")


def fetch_holdout_policy(base_url: str, api_key: str, repo: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS, fail_mode: str = "closed") -> CloudPolicyBundle | None:
    """Fetch and validate an out-of-repo holdout policy bundle for repo."""
    _validate_options(timeout, fail_mode)
    url = f"{_normalize_base_url(base_url)}/v1/policy/bundle?{urllib.parse.urlencode({'repo': _validate_repo(repo)})}"
    token = _http.validate_api_key(api_key)
    try:
        payload = _request_json("GET", url, token, None, timeout, MAX_POLICY_RESPONSE_BYTES, frozenset({200}))
        raw_policy = payload.get("policy")
        if not isinstance(raw_policy, Mapping):
            raise CloudClientError("policy bundle response missing 'policy' object", status=200, retryable=False)
        return parse_policy_bundle(raw_policy)
    except ValueError as exc:
        raise CloudClientError(f"invalid holdout policy bundle: {exc}", status=200, retryable=False) from exc
    except CloudClientError as exc:
        if fail_mode == "open" and exc.retryable:
            return None
        raise


def post_signed_receipt(base_url: str, api_key: str, receipt_hash_payload: Mapping[str, object], *, timeout: float = DEFAULT_TIMEOUT_SECONDS, fail_mode: str = "closed") -> dict[str, object] | None:
    """Upload a validated hash-and-count-only verification receipt."""
    _validate_options(timeout, fail_mode)
    url, token, body = f"{_normalize_base_url(base_url)}/v1/receipts", _http.validate_api_key(api_key), _validate_receipt_payload(receipt_hash_payload)
    try:
        return _request_json("POST", url, token, body, timeout, MAX_RECEIPT_RESPONSE_BYTES, frozenset({200, 201}))
    except CloudClientError as exc:
        if fail_mode == "open" and exc.retryable:
            return None
        raise
