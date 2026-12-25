"""
EvidenceStore — findings and their evidence.

Every finding is stored with its asset, the request/response that evidences
it, the tool output reference, a confidence level, impact and remediation
hypothesis, and its retest status — the fields SEOJK 29 reporting and the
ARTEX report spec both expect. Confirmed findings are kept separate from
hypotheses so a report never presents an unvalidated guess as fact.

Personal data and secrets are masked on the way in (pii.py), whatever the
source of the finding, so they never reach the file, the console or a report.
"""
from __future__ import annotations

import enum
import json
import os
import threading
from dataclasses import asdict, replace
from pathlib import Path

from .models import Finding, FindingStatus
from .pii import mask_text

_MASKED = ("title", "asset_identifier", "preconditions", "evidence_request",
           "evidence_response", "impact", "remediation")


def _enc(o):
    """JSON encoder: serialize enums by their .value so they round-trip."""
    if isinstance(o, enum.Enum):
        return o.value
    return str(o)


def _mask(f: Finding) -> Finding:
    return replace(f, **{k: mask_text(getattr(f, k)) for k in _MASKED})


class EvidenceStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.findings: dict[str, Finding] = {}
        self._lock = threading.RLock()       # console and orchestrator threads
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    d = json.loads(line)
                    d["status"] = FindingStatus(d["status"])
                    from .models import Confidence
                    d["confidence"] = Confidence(d["confidence"])
                    self.findings[d["finding_id"]] = _mask(Finding(**d))

    def _persist(self) -> None:
        # Replace the file in one step: a crash halfway must not lose findings.
        tmp = self.path.with_name(self.path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for f in self.findings.values():
                fh.write(json.dumps(asdict(f), default=_enc) + "\n")
        os.replace(tmp, self.path)

    def add(self, finding: Finding) -> Finding:
        finding = _mask(finding)
        with self._lock:
            self.findings[finding.finding_id] = finding
            self._persist()
        return finding

    def add_hypothesis(self, finding: Finding) -> tuple[Finding, bool]:
        """Store what a tool reported; returns (finding, is_new). If it is
        already known, the status a human gave it stays, and the repeat
        detection is only noted."""
        with self._lock:
            known = self.findings.get(finding.finding_id)
            if known is None:
                return self.add(finding), True
            self.set_status(known.finding_id, known.status,
                            f"terdeteksi lagi {finding.created_at} ({finding.source_action_id})")
            return known, False

    def set_status(self, finding_id: str, status: FindingStatus, note: str = "") -> None:
        with self._lock:
            f = self.findings[finding_id]
            f.status = status
            if note:
                f.retest_history.append(note)
            self._persist()

    def all(self) -> list[Finding]:
        with self._lock:
            return list(self.findings.values())

    def confirmed(self) -> list[Finding]:
        return [f for f in self.all() if f.status == FindingStatus.CONFIRMED]

    def hypotheses(self) -> list[Finding]:
        return [f for f in self.all() if f.status == FindingStatus.HYPOTHESIS]
