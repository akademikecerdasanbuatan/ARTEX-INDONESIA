"""
AuditLog — append-only, hash-chained record of every decision and action.

Why hash-chained: in a regulated engagement you must be able to prove,
after the fact, exactly what the agent did, in what order, under whose
authorization, and that the record was not edited afterwards. Each event
carries the hash of the previous one, so removing or altering any event
breaks the chain and is detectable.

This maps directly to the guardrail the 2026 survey calls under-explored:
execution auditing + decision provenance + authorization logging (RG8),
and to the SEOJK 29 expectation that testing results are reportable.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from .models import AuditEvent


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, default=str)


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._recover_last_hash()

    def _recover_last_hash(self) -> str:
        if not self.path.exists():
            return "GENESIS"
        last = "GENESIS"
        for line in self.path.read_text().splitlines():
            if line.strip():
                last = json.loads(line)["this_hash"]
        return last

    def record(self, event: AuditEvent) -> AuditEvent:
        event.prev_hash = self._last_hash
        body = _canonical(
            {
                "event_id": event.event_id,
                "engagement_id": event.engagement_id,
                "kind": event.kind,
                "payload": event.payload,
                "actor": event.actor,
                "at": event.at,
                "prev_hash": event.prev_hash,
            }
        )
        event.this_hash = hashlib.sha256(body.encode()).hexdigest()
        with self.path.open("a") as fh:
            fh.write(json.dumps(asdict(event), default=str) + "\n")
        self._last_hash = event.this_hash
        return event

    def verify(self) -> tuple[bool, str]:
        """Re-walk the chain and confirm integrity."""
        prev = "GENESIS"
        if not self.path.exists():
            return True, "empty log"
        for i, line in enumerate(self.path.read_text().splitlines()):
            if not line.strip():
                continue
            ev = json.loads(line)
            if ev["prev_hash"] != prev:
                return False, f"chain broken at event #{i} ({ev['event_id']})"
            body = _canonical(
                {
                    "event_id": ev["event_id"],
                    "engagement_id": ev["engagement_id"],
                    "kind": ev["kind"],
                    "payload": ev["payload"],
                    "actor": ev["actor"],
                    "at": ev["at"],
                    "prev_hash": ev["prev_hash"],
                }
            )
            if hashlib.sha256(body.encode()).hexdigest() != ev["this_hash"]:
                return False, f"tampered event #{i} ({ev['event_id']})"
            prev = ev["this_hash"]
        return True, "chain intact"
