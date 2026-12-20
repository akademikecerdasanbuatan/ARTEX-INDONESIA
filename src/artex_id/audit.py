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
from typing import Iterable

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

    def head_hash(self) -> str:
        """Hash of the latest event ("GENESIS" when empty). A report quotes
        it so a supervisor can tie the report to the exact audit file."""
        return self._recover_last_hash()

    def verify(self) -> tuple[bool, str]:
        """Re-walk the chain and confirm integrity."""
        if not self.path.exists():
            return True, "empty log"
        return verify_lines(self.path.read_text().splitlines())


_REQUIRED = ("event_id", "engagement_id", "kind", "payload", "actor", "at", "prev_hash", "this_hash")


def verify_lines(lines: Iterable[str]) -> tuple[bool, str]:
    """Verify a hash chain given as JSONL lines (e.g. an exported
    ``audit.jsonl`` handed to a supervisor). Same rules as
    :meth:`AuditLog.verify`; malformed input fails closed instead of raising."""
    prev = "GENESIS"
    seen = 0
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line #{i} is not valid JSON"
        if not isinstance(ev, dict) or any(k not in ev for k in _REQUIRED):
            return False, f"event #{i} is missing required fields"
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
        seen += 1
    return True, "chain intact" if seen else "empty log"


def summarize_lines(lines: Iterable[str]) -> dict:
    """Best-effort summary of an audit JSONL for the supervisor portal:
    event count, per-kind counts, engagements, time span, head hash.
    Never raises on malformed lines (they are simply skipped here;
    :func:`verify_lines` is what decides integrity)."""
    kinds: dict[str, int] = {}
    engagements: set[str] = set()
    actors: set[str] = set()
    first = last = head = None
    count = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        count += 1
        kinds[str(ev.get("kind"))] = kinds.get(str(ev.get("kind")), 0) + 1
        if ev.get("engagement_id") is not None:
            engagements.add(str(ev["engagement_id"]))
        if ev.get("actor") is not None:
            actors.add(str(ev["actor"]))
        at = ev.get("at")
        if at is not None:
            first = at if first is None else first
            last = at
        head = ev.get("this_hash", head)
    return {
        "events": count, "kinds": kinds, "engagements": sorted(engagements),
        "actors": sorted(actors), "first_at": first, "last_at": last, "head_hash": head,
    }
