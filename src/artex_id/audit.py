"""
AuditLog — append-only, hash-chained, signed record of every decision and action.

In a regulated engagement you must be able to prove, after the fact, exactly
what the agent did, in what order, under whose authorization, and that the
record was not edited afterwards. Three layers, each covering what the
previous one cannot:

  1. Hash chain   each event carries the hash of the previous one. Catches
                  accidental or careless edits. Anyone who can write the file
                  can recompute it, so alone it is NOT tamper-proof.
  2. Signature    each event is signed (Ed25519) with a key kept outside the
                  repo. Without the key a recomputed chain does not verify.
  3. Anchor       the latest hash is also stored off the server
                  (audit_anchor.py). Catches a cut-off tail, a deleted file,
                  and a rewrite by someone who does hold the key.

This maps directly to the guardrail the 2026 survey calls under-explored:
execution auditing + decision provenance + authorization logging (RG8),
and to the SEOJK 29 expectation that testing results are reportable.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Iterable

from . import signing
from .models import AuditEvent

_HASHED = ("event_id", "engagement_id", "kind", "payload", "actor", "at", "prev_hash")
_REQUIRED = _HASHED + ("this_hash",)
_SIGNED = _REQUIRED + ("seq", "key_id", "signature")


class AuditIntegrityError(Exception):
    """The existing log does not verify, so nothing may be appended to it."""


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, default=str)


def _event_hash(ev: dict) -> str:
    return hashlib.sha256(_canonical({k: ev[k] for k in _HASHED}).encode()).hexdigest()


def _signed_bytes(engagement_id: str, seq: int, this_hash: str) -> bytes:
    """What a signature covers. The hash already commits to the content and to
    every earlier event; an anchor record reuses the same signature."""
    return _canonical({"engagement_id": engagement_id, "seq": seq, "hash": this_hash}).encode()


class AuditLog:
    """`signing_key` is an Ed25519 private key (signing.load_private_key) and
    `anchors` a list of FileAnchor / WebhookAnchor. With a key, an existing
    log is verified before the first append and AuditIntegrityError is raised
    if it fails: continuing would bury the evidence under valid events."""

    def __init__(self, path: str | Path, signing_key=None, anchors: Iterable = (),
                 engagement_id: str = ""):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.anchors = list(anchors)
        if self.anchors and signing_key is None:
            raise ValueError("hash luar membutuhkan kunci tanda tangan audit")
        self.engagement_id = engagement_id
        self._key = signing_key
        self.public_key = signing_key.public_key() if signing_key is not None else None
        self.key_id = signing.key_id(self.public_key) if signing_key is not None else ""
        self._lock = threading.RLock()   # console and orchestrator threads both write
        self._verified: tuple[str, tuple[bool, str]] | None = None
        if self._key is not None:
            ok, msg = self.verify()
            if not ok:
                raise AuditIntegrityError(f"{self.path}: {msg}")
        self._last_hash = self._recover_last_hash()
        lines = [l for l in self.read_lines() if l.strip()]
        self._seq = len(lines)
        self._existing_signed = bool(lines) and "signature" in json.loads(lines[-1])

    def read_lines(self) -> list[str]:
        with self._lock:
            if not self.path.exists():
                return []
            return self.path.read_text(encoding="utf-8").splitlines()

    def _recover_last_hash(self) -> str:
        last = "GENESIS"
        for line in self.read_lines():
            if line.strip():
                last = json.loads(line)["this_hash"]
        return last

    def record(self, event: AuditEvent) -> AuditEvent:
        with self._lock:
            if self._key is None and self._existing_signed:
                raise AuditIntegrityError(
                    f"{self.path}: jejak ini bertanda tangan; kunci audit wajib untuk melanjutkannya")
            event.prev_hash = self._last_hash
            # Hash exactly what a reader will parse back from the file.
            ev = json.loads(json.dumps(asdict(event), default=str))
            event.this_hash = ev["this_hash"] = _event_hash(ev)
            seq = self._seq + 1
            if self._key is not None:
                ev["seq"] = seq
                ev["key_id"] = self.key_id
                ev["signature"] = signing.sign(self._key, signing.DOMAIN_AUDIT, _signed_bytes(
                    ev["engagement_id"], seq, ev["this_hash"]))
            self._append(json.dumps(ev) + "\n")
            self._seq, self._last_hash = seq, event.this_hash
            if self.anchors:
                rec = _anchor_record(ev)
                for a in self.anchors:
                    a.publish(rec)
            return event

    def _append(self, line: str) -> None:
        """Durable append; a half-written line is rolled back, not left behind."""
        with self.path.open("ab") as fh:
            start = fh.tell()
            try:
                fh.write(line.encode())
                fh.flush()
                os.fsync(fh.fileno())
            except OSError:
                os.truncate(self.path, start)
                raise

    def head_hash(self) -> str:
        """Hash of the latest event ("GENESIS" when empty). A report quotes
        it so a supervisor can tie the report to the exact audit file."""
        return self._recover_last_hash()

    def verify(self) -> tuple[bool, str]:
        """Re-walk the chain, plus signatures and readable anchors when set."""
        with self._lock:
            lines = self.read_lines()
            anchors: list[str] | None = None
            for a in self.anchors:
                try:
                    got = a.read()
                except (OSError, UnicodeDecodeError) as exc:
                    return False, f"external hash unreadable: {exc}"
                if got is not None:
                    if lines and not got:
                        return False, "external hash store is empty or missing"
                    anchors = (anchors or []) + got
        # The console polls this. The result depends only on these bytes, so it
        # is reused until one of them changes. Checked outside the lock so a
        # long log does not hold up new events.
        digest = hashlib.sha256(json.dumps([lines, anchors]).encode()).hexdigest()
        cached = self._verified
        if cached is None or cached[0] != digest:
            cached = self._verified = (digest, verify_lines(
                lines, public_key=self.public_key, anchors=anchors,
                engagement_id=self.engagement_id))
        return cached[1]

    def protection(self) -> dict:
        """Which layers are active, for the console, report and checklist."""
        return {"signed": self._key is not None, "key_id": self.key_id,
                "anchored": bool(self.anchors), "events": self._seq,
                "anchor_error": "; ".join(a.error for a in self.anchors if a.error)}

    def publish_anchor(self) -> bool:
        """Publish the current head again, e.g. to start a new anchor store."""
        with self._lock:
            lines = [l for l in self.read_lines() if l.strip()]
            if not lines or not self.anchors:
                return False
            for a in self.anchors:
                a.publish(_anchor_record(json.loads(lines[-1])))
            return not any(a.error for a in self.anchors)

    def close(self) -> None:
        for a in self.anchors:
            a.close()


def _anchor_record(ev: dict) -> dict:
    return {"engagement_id": ev["engagement_id"], "seq": ev["seq"], "head_hash": ev["this_hash"],
            "at": ev["at"], "key_id": ev["key_id"], "signature": ev["signature"]}


def _check_signature(ev: dict, seq: int, this_hash: str, public_key, kid: str) -> str:
    """Empty string when valid, else the reason."""
    if ev.get("key_id") != kid:
        return f"signed by another key ({ev.get('key_id')}, expected {kid})"
    if not signing.verify(public_key, signing.DOMAIN_AUDIT,
                          _signed_bytes(ev["engagement_id"], seq, this_hash), ev["signature"]):
        return "invalid signature"
    return ""


def verify_lines(lines: Iterable[str], *, public_key=None, anchors: Iterable[str] | None = None,
                 engagement_id: str = "") -> tuple[bool, str]:
    """Verify an audit log given as JSONL lines (e.g. an exported
    ``audit.jsonl`` handed to a supervisor). Same rules as
    :meth:`AuditLog.verify`; malformed input fails closed instead of raising.

    Without `public_key` only the hash chain is checked, which does not stop
    someone who recomputes it. Without `anchors` (JSONL lines from the external
    store) a cut-off tail goes unnoticed. The message says what was checked."""
    try:
        return _verify_lines(lines, public_key, anchors, engagement_id)
    except (ValueError, TypeError, RecursionError) as exc:
        return False, f"unreadable event ({type(exc).__name__})"


def _verify_lines(lines, public_key, anchors, engagement_id) -> tuple[bool, str]:
    kid = signing.key_id(public_key) if public_key is not None else ""
    prev = "GENESIS"
    hashes: list[str] = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except (ValueError, RecursionError):
            return False, f"line #{i} is not valid JSON"
        if not isinstance(ev, dict) or any(k not in ev for k in _REQUIRED):
            return False, f"event #{i} is missing required fields"
        if ev["prev_hash"] != prev:
            return False, f"chain broken at event #{i} ({ev['event_id']})"
        if _event_hash(ev) != ev["this_hash"]:
            return False, f"tampered event #{i} ({ev['event_id']})"
        prev = ev["this_hash"]
        hashes.append(prev)
        if public_key is not None:
            if "signature" not in ev:
                return False, f"event #{i} ({ev['event_id']}) is not signed"
            # Reject content outside the signature: extra or duplicate fields.
            if set(ev) != set(_SIGNED) or json.dumps(ev) != line.strip():
                return False, f"event #{i} ({ev['event_id']}) has unsigned content"
            if ev["seq"] != len(hashes):
                return False, f"event #{i} ({ev['event_id']}) has a wrong sequence number"
            why = _check_signature(ev, ev["seq"], prev, public_key, kid)
            if why:
                return False, f"event #{i} ({ev['event_id']}): {why}"
            engagement_id = engagement_id or ev["engagement_id"]
            if ev["engagement_id"] != engagement_id:
                return False, f"event #{i} ({ev['event_id']}) belongs to another engagement"
        elif not engagement_id:
            engagement_id = str(ev["engagement_id"])

    newest = 0
    if anchors is not None:
        ok, msg, newest = _check_anchors(anchors, hashes, engagement_id, public_key, kid)
        if not ok:
            return False, msg
    if not hashes:
        return True, "empty log"
    msg = "chain intact"
    if public_key is not None:
        msg += "; signatures valid"
    if anchors is not None:
        msg += f"; matches external hash up to event {newest} of {len(hashes)}"
    return True, msg


def _check_anchors(anchors: Iterable[str], hashes: list[str], engagement_id: str,
                   public_key, kid: str) -> tuple[bool, str, int]:
    """Every anchored hash of this engagement must still be in the log, at the
    same position. One store may serve several engagements."""
    newest = 0
    for i, line in enumerate(anchors):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            seq, head, eid = a["seq"], a["head_hash"], a["engagement_id"]
        except (json.JSONDecodeError, RecursionError, KeyError, TypeError):
            return False, f"external hash record #{i} is malformed", 0
        if engagement_id and eid != engagement_id:
            continue
        if type(seq) is not int or seq < 1:
            return False, f"external hash record #{i} is malformed", 0
        if public_key is not None:
            why = _check_signature(a, seq, head, public_key, kid) if "signature" in a else "not signed"
            if why:
                return False, f"external hash record #{i}: {why}", 0
        if seq > len(hashes):
            return False, (f"log is truncated: external hash covers {seq} events, "
                           f"log has {len(hashes)}"), 0
        if hashes[seq - 1] != head:
            return False, f"log was rewritten: event {seq} differs from its external hash", 0
        newest = max(newest, seq)
    if hashes and not newest:
        return False, "no external hash found for this engagement", 0
    return True, "", newest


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
        except (ValueError, RecursionError):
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
