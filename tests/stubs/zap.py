"""A stub of the ZAP daemon JSON API surface :mod:`lib.zap` talks to.

Serves the ``/JSON/...`` endpoints under a configurable alert set with
server-side pagination (the ``start``/``count`` query parameters the client
sends), the session snapshot/reset actions, the passive-scan configuration
calls and the network local-servers views.  The stub pages the configured
alert list; it does not filter alerts by the requested ``baseurl`` (the
client's pagination contract is what these tests exercise).  Every request —
including its ``X-ZAP-API-Key`` header — is captured for server-side
assertions.
"""
from __future__ import annotations

from .server import StubRequest, StubResponse, StubServer, json_response, payload_response

PAGE_SIZE_DEFAULT = 500


def zap_alert(index: int, host: str = "app.example.com") -> dict:
    """One minimal passive-scan alert the schema adapter accepts."""
    return {"alert": f"Alert-{index}", "risk": "Low", "confidence": "Medium",
            "url": f"https://{host}/{index}", "hostname": host}


def zap_alerts(count: int, host: str = "app.example.com") -> list[dict]:
    """``count`` synthetic alerts, index-ordered (pagination fixtures)."""
    return [zap_alert(i, host=host) for i in range(count)]


def _ok(request: StubRequest) -> StubResponse:
    return json_response({"Result": "OK"})


# The passive-scan configuration surface: every action call answers OK.
_CONFIG_PASSIVE_PATHS = (
    "/JSON/core/action/setMode/",
    "/JSON/pscan/action/enableAllScanners/",
    "/JSON/pscan/action/setEnabled/",
    "/JSON/pscan/action/setScanOnlyInScope/",
    "/JSON/ascan/action/disableAllScanners/",
)


class ZapStub(StubServer):
    """Programmable ZAP daemon stub (see the module docstring).

    A ``*_payload`` attribute set to a non-``None`` value replaces the whole
    response body of that endpoint (bytes give a raw, possibly non-JSON
    body); ``*_status`` overrides the HTTP status; ``alerts_error_from``
    fails alert pages from the given ``start`` offset with a 500, which is
    how a mid-pagination backend failure is simulated.
    """

    def __init__(self) -> None:
        super().__init__()
        self.version = "2.17.0"
        self.alerts: list[dict] = []
        self.sites: list[str] = []
        self.records_to_scan: dict = {}
        self.local_servers: list[dict] = []
        self.version_status = 200
        self.sites_status = 200
        self.sites_payload: object = None
        self.alerts_status = 200
        self.alerts_payload: object = None
        self.alerts_error_from: int | None = None
        self.records_status = 200
        self.records_payload: object = None
        self.route("GET", "/JSON/core/view/version/", self._version)
        self.route("GET", "/JSON/pscan/view/recordsToScan/", self._records)
        self.route("GET", "/JSON/core/view/sites/", self._sites)
        self.route("GET", "/JSON/core/view/alerts/", self._alerts)
        self.route("GET", "/JSON/core/view/numberOfAlerts/", self._count)
        self.route("GET", "/JSON/core/action/snapshotSession/", _ok)
        self.route("GET", "/JSON/core/action/newSession/", self._new_session)
        for path in _CONFIG_PASSIVE_PATHS:
            self.route("GET", path, _ok)
        self.route("GET", "/JSON/network/view/getLocalServers/", self._local_servers)
        self.route("GET", "/JSON/network/action/addLocalServer/", _ok)

    def _version(self, request: StubRequest) -> StubResponse:
        body = self.version.encode("utf-8")
        return StubResponse(self.version_status, body, "text/plain")

    def _records(self, request: StubRequest) -> StubResponse:
        if self.records_payload is not None:
            return payload_response(self.records_payload, status=self.records_status)
        if self.records_status != 200:
            return StubResponse(self.records_status, b"records unavailable", "text/plain")
        return json_response(self.records_to_scan)

    def _sites(self, request: StubRequest) -> StubResponse:
        if self.sites_payload is not None:
            return payload_response(self.sites_payload, status=self.sites_status)
        if self.sites_status != 200:
            return StubResponse(self.sites_status, b"sites unavailable", "text/plain")
        return json_response({"sites": self.sites})

    def _alerts(self, request: StubRequest) -> StubResponse:
        if self.alerts_payload is not None:
            return payload_response(self.alerts_payload, status=self.alerts_status)
        if self.alerts_status != 200:
            return StubResponse(self.alerts_status, b"alerts unavailable", "text/plain")
        try:
            start = int(request.query.get("start", "0"))
            count = int(request.query.get("count", str(PAGE_SIZE_DEFAULT)))
        except ValueError:
            return StubResponse(400, b"bad pagination parameters", "text/plain")
        if self.alerts_error_from is not None and start >= self.alerts_error_from:
            return StubResponse(500, b"alerts backend failure", "text/plain")
        return json_response({"alerts": self.alerts[start:start + count]})

    def _count(self, request: StubRequest) -> StubResponse:
        return json_response({"numberOfAlerts": len(self.alerts)})

    def _new_session(self, request: StubRequest) -> StubResponse:
        # A fresh ZAP session discards the previous one's alerts.
        self.alerts = []
        return json_response({"Result": "OK"})

    def _local_servers(self, request: StubRequest) -> StubResponse:
        return json_response({"getLocalServers": self.local_servers})
