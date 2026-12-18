"""
EvidenceStore — findings and their evidence.

Every finding is stored with its asset, the request/response that evidences
it, the tool output reference, a confidence level, impact and remediation
hypothesis, and its retest status — the fields SEOJK 29 reporting and the
ARTEX report spec both expect. Confirmed findings are kept separate from
hypotheses so a report never presents an unvalidated guess as fact.
"""
from __future__ import annotations

import enum
import json
from dataclasses import asdict
from pathlib import Path

from .models import Finding, FindingStatus


def _enc(o):
    """JSON encoder: serialize enums by their .value so they round-trip."""
    if isinstance(o, enum.Enum):
        return o.value
    return str(o)


class EvidenceStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.findings: dict[str, Finding] = {}
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    d = json.loads(line)
                    d["status"] = FindingStatus(d["status"])
                    from .models import Confidence
                    d["confidence"] = Confidence(d["confidence"])
                    self.findings[d["finding_id"]] = Finding(**d)

    def _persist(self) -> None:
        with self.path.open("w") as fh:
            for f in self.findings.values():
                fh.write(json.dumps(asdict(f), default=_enc) + "\n")

    def add(self, finding: Finding) -> Finding:
        self.findings[finding.finding_id] = finding
        self._persist()
        return finding

    def set_status(self, finding_id: str, status: FindingStatus, note: str = "") -> None:
        f = self.findings[finding_id]
        f.status = status
        if note:
            f.retest_history.append(note)
        self._persist()

    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings.values() if f.status == FindingStatus.CONFIRMED]

    def hypotheses(self) -> list[Finding]:
        return [f for f in self.findings.values() if f.status == FindingStatus.HYPOTHESIS]
