"""Shared local HTTP server helper for HTTP client tests."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def serve(handler_cls: type[BaseHTTPRequestHandler], path: str = ""):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}{path}"


def send(handler: BaseHTTPRequestHandler, status: int, body: bytes = b"", location: str | None = None) -> None:
    handler.send_response(status)
    if location: handler.send_header("Location", location)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body: handler.wfile.write(body)
