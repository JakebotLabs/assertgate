"""Shared stdlib HTTP transport for AssertGate JSON API clients."""

from __future__ import annotations

import http.client, json, math, re, urllib.error, urllib.parse, urllib.request
from dataclasses import dataclass
from typing import TypeVar

from assertgate import __version__

_WS_CTRL_RE = re.compile(r"[\s\x00-\x1f\x7f]")


@dataclass
class HTTPClientError(RuntimeError):
    """Base error raised when communicating with an HTTP API."""

    message: str
    status: int | None = None
    retryable: bool = False

    def __str__(self) -> str: return self.message


E = TypeVar("E", bound=HTTPClientError)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def validate_url(url: str, field: str) -> str:
    raw = url.strip() if isinstance(url, str) else ""
    if not raw or _WS_CTRL_RE.search(raw):
        raise ValueError(f"{field} must be a non-empty URL without whitespace or control chars")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError(f"{field} must be a clean http or https URL without credentials, query, or fragment")
    return raw


def validate_api_key(api_key: str) -> str:
    if not isinstance(api_key, str) or not api_key or not api_key.isascii() or _WS_CTRL_RE.search(api_key):
        raise ValueError("api_key must be a non-empty ASCII token without whitespace")
    return api_key


def is_valid_timeout(timeout: float) -> bool:
    return not (isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0)


def request_json(method: str, url: str, api_key: str, body: bytes | None, timeout: float, max_bytes: int, ok_statuses: frozenset[int], *, error_type: type[E], endpoint_name: str, service_name: str) -> dict[str, object]:
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json", "User-Agent": f"assertgate/{__version__}", "Connection": "close"}
    if body is not None: headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp: status, raw = int(resp.getcode()), resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code); exc.close()
        raise error_type(f"{endpoint_name} returned HTTP {status}", status=status, retryable=status == 429 or 500 <= status <= 599) from exc
    except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
        raise error_type(f"{service_name} request failed: {type(exc).__name__}", retryable=True) from exc
    if status not in ok_statuses:
        raise error_type(f"{endpoint_name} returned unexpected HTTP {status}", status=status, retryable=status == 429 or 500 <= status <= 599)
    if len(raw) > max_bytes: raise error_type(f"{service_name} response exceeded size limit", status=status, retryable=False)
    try: parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc: raise error_type(f"{endpoint_name} returned invalid JSON", status=status, retryable=False) from exc
    if not isinstance(parsed, dict): raise error_type(f"{service_name} response must be a JSON object", status=status, retryable=False)
    return parsed
