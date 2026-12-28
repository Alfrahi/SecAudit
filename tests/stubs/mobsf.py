"""A stub of the MobSF REST API surface :mod:`lib.mobsf` talks to.

The endpoints mirror the real service's static-scan flow: the authenticated
scans probe, the multipart upload, the scan start and the JSON report fetch.
Every response is programmable through the stub's attributes, so tests can
drive success, 401, server-error and malformed-body behaviour over real HTTP
and assert from the server side what arrived (auth header, upload encoding,
form payloads).
"""
from __future__ import annotations

from .server import StubRequest, StubResponse, StubServer, payload_response

DEFAULT_HASH = "a1" * 16

# One high-severity code-analysis finding plus a dangerous permission: enough
# shape for the client to normalise, adapt and persist a non-empty result.
SAMPLE_REPORT: dict = {
    "code_analysis": {
        "findings": {
            "insecure_logging": {
                "metadata": {
                    "severity": "high",
                    "description": "App writes the session token to logcat.",
                    "cwe": "200",
                },
                "files": {"Logger.java": "12"},
            },
        },
    },
    "permissions": [
        {"name": "android.permission.READ_CONTACTS", "status": "dangerous",
         "description": "Read the user's contacts"},
    ],
}


class MobsfStub(StubServer):
    """Programmable MobSF API stub (see the module docstring)."""

    def __init__(self) -> None:
        super().__init__()
        self.api_status = 200
        self.upload_status = 200
        self.upload_payload: object = {"hash": DEFAULT_HASH}
        self.scan_status = 200
        self.scan_payload: object = {"Result": "OK"}
        self.report_status = 200
        self.report_payload: object = SAMPLE_REPORT
        self.route("GET", "/api/v1/scans", self._scans)
        self.route("POST", "/api/v1/upload", self._upload)
        self.route("POST", "/api/v1/scan", self._scan)
        self.route("POST", "/api/v1/report_json", self._report)

    def _scans(self, request: StubRequest) -> StubResponse:
        return payload_response({"count": 0}, status=self.api_status)

    def _upload(self, request: StubRequest) -> StubResponse:
        return payload_response(self.upload_payload, status=self.upload_status)

    def _scan(self, request: StubRequest) -> StubResponse:
        return payload_response(self.scan_payload, status=self.scan_status)

    def _report(self, request: StubRequest) -> StubResponse:
        return payload_response(self.report_payload, status=self.report_status)
