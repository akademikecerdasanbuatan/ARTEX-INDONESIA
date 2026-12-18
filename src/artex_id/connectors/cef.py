"""
CEF sink — emit ArcSight Common Event Format lines.

CEF is widely accepted by SIEMs (ArcSight, QRadar, Splunk via add-ons) and
by many SOAR intakes. This sink writes CEF lines to a file/stream that a
syslog forwarder can ship. Fields are escaped per the CEF spec.

Format:
CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import TextIO

from ..telemetry import PurpleEvent
from .base import SiemSink

# Map tier -> CEF severity 0..10 so blue-team rules can prioritize.
_SEV = {"PASSIVE": 2, "ACTIVE_LOW": 4, "ACTIVE_HIGH": 6, "EXPLOIT": 9, "DESTRUCTIVE": 10}


def _esc_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _esc_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")


class CefSink(SiemSink):
    name = "cef"

    def __init__(self, stream: TextIO | None = None, path: str | Path | None = None,
                 product_version: str = "0.1.0"):
        self.version = product_version
        self._owns = False
        if path is not None:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._out = open(path, "a")
            self._owns = True
        else:
            self._out = stream or sys.stdout

    def emit(self, event: PurpleEvent) -> None:
        sig = f"{event.kind}.{event.tool}"
        name = f"{event.kind} {event.outcome} {event.tool} -> {event.target}"
        sev = _SEV.get(event.tier, 4)
        ext = (
            f"cs1Label=correlationId cs1={event.correlation_id} "
            f"cs2Label=engagement cs2={_esc_ext(event.engagement_id)} "
            f"act={_esc_ext(event.outcome)} dhost={_esc_ext(event.target)} "
            f"cat={_esc_ext(event.tier)} suser={_esc_ext(event.actor)} "
            f"msg={_esc_ext(event.detail)} rt={event.at} "
            f"cs3Label=dryRun cs3={event.dry_run}"
        )
        line = (
            f"CEF:0|ARTEX-ID|ARTEX-ID|{self.version}|"
            f"{_esc_header(sig)}|{_esc_header(name)}|{sev}|{ext}"
        )
        self._out.write(line + "\n")
        self._out.flush()

    def close(self) -> None:
        if self._owns:
            self._out.close()
