"""
Webhook sink — POST events to a SOAR/SIEM intake (e.g. Splunk HEC, a SOAR
playbook trigger, an internal collector).

DISABLED by default. It only sends when explicitly enabled AND a URL is set,
and it is intended for an endpoint the LJK owns and trusts, with the token
supplied from a secret manager / environment — never hard-coded in the RoE.

This is one-way telemetry export (decisions/actions with correlation IDs),
not a channel for the agent to receive commands. It never pulls or executes
anything returned by the endpoint.
"""
from __future__ import annotations

import json
import urllib.request

from ..telemetry import PurpleEvent
from .base import SiemSink


class WebhookSink(SiemSink):
    name = "webhook"

    def __init__(self, url: str, auth_header: str = "", enabled: bool = False, timeout: float = 5.0):
        self.url = url
        self.auth_header = auth_header
        self.enabled = enabled
        self.timeout = timeout

    def emit(self, event: PurpleEvent) -> None:
        if not self.enabled or not self.url:
            return  # hard off-by-default guard
        body = json.dumps(event.as_dict(), default=str).encode()
        req = urllib.request.Request(self.url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.auth_header and ":" in self.auth_header:
            name, _, value = self.auth_header.partition(":")
            req.add_header(name.strip(), value.strip())
        # errors are swallowed by SiemDispatcher; export must not block a run
        urllib.request.urlopen(req, timeout=self.timeout).read(0)
