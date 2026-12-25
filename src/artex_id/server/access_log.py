"""
AccessLog — who signed in and who took the report or the audit log.

Kept apart from the signed audit chain on purpose: failed logins come from
people who have not proven who they are, and they must not be able to add
events to the engagement's evidence. Ship this file to the SIEM. It is plain
JSONL without signatures, so it is an operational log, not proof.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from ..models import _now


class AccessLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(self, event: str, *, user: str, address: str, **extra) -> None:
        line = json.dumps({"at": _now(), "event": event, "user": user, "address": address, **extra})
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
