"""
Purple-team telemetry.

Every decision, approval, and action the control plane takes can be emitted
as a structured telemetry event carrying a stable correlation ID. The blue
team feeds these into the SIEM so each simulated action can be matched
against the alert it should (or should not) have raised. That is what turns
an authorized offensive run into a *measurement* of detection coverage —
the purple-team loop.

The event schema is intentionally small and vendor-neutral; connectors in
`connectors/` map it to JSONL, CEF/syslog, or a webhook payload.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PurpleEvent:
    correlation_id: str          # == action_id, so SIEM can join on it
    engagement_id: str
    kind: str                    # decision | approval | action
    tool: str
    target: str
    tier: str
    outcome: str                 # allow|deny|require_approval|granted|refused|ok|fail
    actor: str
    detail: str = ""
    dry_run: bool = True
    at: str = field(default_factory=_now)

    def as_dict(self) -> dict:
        return asdict(self)
