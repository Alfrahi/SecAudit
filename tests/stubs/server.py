"""Stub-server base: routing table, request capture, programmatic responses.

Everything binds ``127.0.0.1`` on an ephemeral port and serves on a daemon
thread, so service-client tests can assert what actually went over the wire
without any external network.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Union
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"


class StubRequest:
    """One captured request.

    ``query`` holds the single value of each query parameter (the service
    clients only send single-valued parameters); ``headers`` keys are
    lower-cased, because HTTP header names are case-insensitive and the
    capture normalises them for assertions.
    """

    __slots__ = ("method", "path", "query", "headers", "body")

    def __init__(self, method: str, path: str, query: dict[str, str],
                 headers: dict[str, str], body: bytes):
        self.method = method
        self.path = path
        self.query = query
        self.headers = headers
        self.body = body

    def form(self) -> dict[str, str]:
        """The urlencoded request body parsed into a dict (empty when absent)."""
        if not self.body:
            return {}
        return {k: vs[-1] for k, vs in
                parse_qs(self.body.decode("utf-8", "replace"),
                         keep_blank_values=True).items()}


class StubResponse:
    """One programmable response: status, body bytes, content type, headers."""

    def __init__(self, status: int = 200, body: bytes = b"",
                 content_type: str = "application/json",
                 headers: dict[str, str] | None = None):
        self.status = status
        self.body = body if isinstance(body, bytes) else str(body).encode("utf-8")
        self.content_type = content_type
        self.headers = dict(headers or {})


def json_response(payload: Any, status: int = 200,
                  headers: dict[str, str] | None = None) -> StubResponse:
    """A JSON response built from any JSON-serialisable payload."""
    return StubResponse(status, json.dumps(payload).encode("utf-8"),
                        "application/json", headers)


def text_response(body: str, status: int = 200,
                  content_type: str = "text/plain",
                  headers: dict[str, str] | None = None) -> StubResponse:
    """A plain-text (or arbitrary content-type) response."""
    return StubResponse(status, body.encode("utf-8"), content_type, headers)


def payload_response(payload: object, status: int = 200) -> StubResponse:
    """Build a response from the programmable payload shapes the stubs use:
    dict/list → JSON, bytes → raw body, anything else → its string form."""
    if isinstance(payload, (dict, list)):
        return json_response(payload, status=status)
    if isinstance(payload, bytes):
        return StubResponse(status, payload, "application/octet-stream")
    return text_response(str(payload), status=status)


RouteHandler = Union[StubResponse, Callable[[StubRequest], StubResponse]]


class _StubHandler(BaseHTTPRequestHandler):
    """Serves every request through the owning :class:`StubServer`."""

    server_version = "secaudit-stub/1.0"

    def _serve(self, method: str) -> None:
        stub: StubServer = self.server.stub
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        parts = urlsplit(self.path)
        query = {k: vs[-1] for k, vs in
                 parse_qs(parts.query, keep_blank_values=True).items()}
        request = StubRequest(method, parts.path, query,
                              {k.lower(): v for k, v in self.headers.items()},
                              body)
        stub.requests.append(request)
        response = stub._respond(request)
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        for key, value in response.headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(response.body)

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        self._serve("POST")

    def log_message(self, fmt: str, *args: Any) -> None:
        # Keep test output clean; the stub's capture list holds what tests need.
        return


class StubServer:
    """A loopback HTTP server with a routing table and full request capture.

    Routes map ``(method, path)`` to a :class:`StubResponse` or a callable
    returning one (re-evaluated per request, which is how the client stubs
    expose their programmable state).  Unrouted requests get a 404.  Use as a
    context manager, or :meth:`start` / :meth:`stop` explicitly.
    """

    def __init__(self) -> None:
        self.requests: list[StubRequest] = []
        self._routes: dict[tuple[str, str], RouteHandler] = {}
        self._httpd = ThreadingHTTPServer((HOST, 0), _StubHandler)
        self._httpd.stub = self
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        name="secaudit-stub", daemon=True)
        self._running = False

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "StubServer":
        """Start serving (idempotent while running) and return self.

        The stub is deliberately *not* restartable: :meth:`stop` closes the
        listening socket, so starting a stopped stub would raise.  Tests
        build one stub per test and never reuse a stopped instance.
        """
        if not self._running:
            self._running = True
            self._thread.start()
        return self

    def stop(self) -> None:
        """Stop the serve loop, close the listening socket, join the thread."""
        if self._running:
            self._running = False
            self._httpd.shutdown()
            self._thread.join(timeout=5)
        self._httpd.server_close()

    def __enter__(self) -> "StubServer":
        return self.start()

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()

    # -- routing -----------------------------------------------------------

    @property
    def port(self) -> int:
        """The bound ephemeral port."""
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        """The loopback base URL to point a client at."""
        return f"http://{HOST}:{self.port}"

    def route(self, method: str, path: str, handler: RouteHandler) -> None:
        """Register (or replace) the handler for one method+path pair."""
        self._routes[(method.upper(), path)] = handler

    def requests_to(self, path: str) -> list[StubRequest]:
        """Every captured request for one path, in arrival order."""
        return [r for r in self.requests if r.path == path]

    def _respond(self, request: StubRequest) -> StubResponse:
        handler = self._routes.get((request.method, request.path))
        if handler is None:
            return text_response(
                f"no stub route for {request.method} {request.path}", status=404)
        if callable(handler):
            response = handler(request)
            if not isinstance(response, StubResponse):
                raise TypeError(
                    f"stub route {request.method} {request.path} returned "
                    f"{type(response).__name__}, not a StubResponse")
            return response
        return handler
