"""Loopback HTTP stub servers for the service-client integration tests.

The MobSF and ZAP clients in :mod:`lib.mobsf` / :mod:`lib.zap` are exercised
against real in-process HTTP servers here instead of mocks: the stubs bind
``127.0.0.1`` on an ephemeral port, capture every request (method, path,
query, headers, body) and answer from a programmable routing table, so tests
can assert what actually went over the wire — auth transport, pagination,
upload encoding and error mapping — without any Docker, device or external
network.

Deliberately not a ``test_*`` module: unittest discovery must not collect it.
"""
from __future__ import annotations

from .mobsf import DEFAULT_HASH, SAMPLE_REPORT, MobsfStub
from .server import (StubRequest, StubResponse, StubServer, json_response,
                     payload_response, text_response)
from .zap import ZapStub, zap_alert, zap_alerts

__all__ = [
    "DEFAULT_HASH",
    "SAMPLE_REPORT",
    "MobsfStub",
    "StubRequest",
    "StubResponse",
    "StubServer",
    "ZapStub",
    "json_response",
    "payload_response",
    "text_response",
    "zap_alert",
    "zap_alerts",
]
