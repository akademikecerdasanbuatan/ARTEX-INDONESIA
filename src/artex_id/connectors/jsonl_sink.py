"""JSONL sink — append each PurpleEvent as one JSON line.

The simplest, always-available export. A SIEM universal forwarder or a
SOAR ingest job can tail this file. Default sink for every engagement.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..telemetry import PurpleEvent
from .base import SiemSink


class JsonlSink(SiemSink):
    name = "jsonl"

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a")

    def emit(self, event: PurpleEvent) -> None:
        self._fh.write(json.dumps(event.as_dict(), default=str) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()
