"""Controlled loopback HTTP/TLS servers for the endpoint-evidence tests.

The scenarios need ground truth about what was actually presented on the
wire — which certificate, which chain validity, which hostname — so the tests
drive real local servers built from the synthetic fixture PKI under
``tests/fixtures/netevidence/`` instead of inventing event payloads by hand.
Everything binds to ``127.0.0.1`` on an ephemeral port, runs on a daemon
thread for the lifetime of a context manager, and never contacts anything
off-host.

Deliberately not a ``test_*`` module: unittest discovery must not collect it.
"""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "netevidence"

HOST = "127.0.0.1"
_BODY = b'{"ok": true}'
_RESPONSE_HEADERS = {"Content-Type": "application/json", "X-Test-Server": "secaudit"}


def fixture_path(name: str) -> Path:
    return FIXTURE_DIR / name


def cert_fingerprint(pem_path: Path) -> str:
    """SHA-256 digest of the DER cert a fixture file holds (the 'pin')."""
    der = ssl.PEM_cert_to_DER_cert(pem_path.read_text(encoding="utf-8"))
    return hashlib.sha256(der).hexdigest()


class _RecordingHandler(BaseHTTPRequestHandler):
    """Records each request's method/path/headers/body; never logs values."""

    server_version = "secaudit-evidence-test/1.0"

    def _record(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.requests.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        })

    def _respond(self) -> None:
        payload = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        for k, v in _RESPONSE_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._record()
        self._respond()

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        self._record()
        self._respond()

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        # Keep test output clean; the recorder holds what assertions need.
        return


class _RecordingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr):
        super().__init__(addr, _RecordingHandler)
        self.requests: list[dict] = []

    def handle_error(self, request, client_address) -> None:
        # Handshake-only clients (chain-validation scenarios) hang up before
        # an HTTP exchange; the server thread must not spill a traceback into
        # the test output for a scenario that expects exactly that.
        return


@contextlib.contextmanager
def http_server():
    """Plain-HTTP loopback server; yields ``(host, port, requests)``."""
    srv = _RecordingServer((HOST, 0))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield HOST, srv.server_address[1], srv.requests
    finally:
        srv.shutdown()
        srv.server_close()


@contextlib.contextmanager
def tls_server(cert_name: str):
    """TLS loopback server presenting one fixture cert; yields ``(host, port, requests)``.

    The server side never verifies the client; the *client* side of each
    scenario decides what to trust, which is what gives the tests their
    controlled chain-validity ground truth.
    """
    srv = _RecordingServer((HOST, 0))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(
        fixture_path(f"{cert_name}.pem"), fixture_path(f"{cert_name}.key")
    )
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield HOST, srv.server_address[1], srv.requests
    finally:
        srv.shutdown()
        srv.server_close()


def client_ssl_context(cafile: Path | None) -> ssl.SSLContext:
    """Client context trusting exactly the given CA (or nothing)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = cafile is not None
    if cafile is None:
        # Verification disabled on purpose for raw-connection scenarios; the
        # point is what the server presented, not client-side trust.
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(cafile))
    return ctx


def http_get(host: str, port: int, path: str, *, headers: dict | None = None,
             body: bytes | None = None, timeout: float = 5.0) -> tuple[int, bytes]:
    """One plain-HTTP request; returns ``(status, body)``."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST" if body is not None else "GET", path,
                     body=body,
                     headers={"Content-Type": "application/json", **(headers or {})})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def https_raw(host: str, port: int, path: str, *, server_hostname: str,
              cafile: Path | None, headers: dict | None = None,
              body: bytes | None = None, timeout: float = 5.0) -> tuple[int, bytes]:
    """One HTTPS request with an explicit SNI/hostname, via a raw socket.

    ``server_hostname`` drives both SNI and the client's hostname check
    independently of the TCP target, which creates the mismatch scenario
    without a second server.  Validation failures propagate as the
    underlying ssl.SSLError to the caller.
    """
    ctx = client_ssl_context(cafile)
    method = "POST" if body is not None else "GET"
    hdrs = {"Host": server_hostname, "Content-Type": "application/json",
            "Content-Length": str(len(body or b"")), **(headers or {})}
    wire = f"{method} {path} HTTP/1.1\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in hdrs.items()) + "Connection: close\r\n\r\n"
    payload = wire.encode("latin-1") + (body or b"")
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_hostname) as tls:
            tls.sendall(payload)
            raw = b""
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                raw += chunk
    head, _, resp_body = raw.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, resp_body


def tls_handshake(host: str, port: int, *, server_hostname: str,
                  cafile: Path | None, timeout: float = 5.0) -> bytes:
    """Complete one TLS handshake; returns the peer cert DER bytes.

    Raises the underlying ssl.SSLError (certificate verify failed, hostname
    mismatch, expired) when the client-side validation rejects the server —
    the controlled rejection the endpoint scenarios assert against.
    """
    ctx = client_ssl_context(cafile)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_hostname) as tls:
            return tls.getpeercert(binary_form=True)
