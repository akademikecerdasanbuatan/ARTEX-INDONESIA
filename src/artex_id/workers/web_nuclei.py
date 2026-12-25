"""
Web detection adapter: nuclei templated checks (ACTIVE_LOW).

Runs community/known-CVE *detection* templates against an in-scope URL.
This is detection, not exploitation: nuclei templates here are restricted
to non-intrusive severity discovery. Any template tagged intrusive/dos/
fuzz is excluded; findings it raises are HYPOTHESES that a human validates
before they are marked CONFIRMED.

Rationale for keeping it at detection only: in a production bank or
payment switch, confirming impact by actually exploiting is a decision a
human engagement lead must own, under the maintenance window and with the
client's incident team on standby.
"""
from __future__ import annotations

import json

from ..models import ActionRequest, ActionResult, RiskTier
from ..target import parse_target
from .base import ToolAdapter


class NucleiWebAdapter(ToolAdapter):
    name = "web_nuclei"
    tier = RiskTier.ACTIVE_LOW
    requires_binary = "nuclei"

    def plan_command(self, action: ActionRequest) -> list[str]:
        url = str(parse_target(action.target))
        severity = action.params.get("severity", "low,medium,high,critical")
        # -ni: no interactsh (no external callbacks). -etags excludes
        # intrusive categories. -dr: a redirect may lead to a host that was
        # never scope-checked, so none is followed. -jsonl for machine-readable findings.
        return [
            "nuclei", "-u", url, "-jsonl", "-silent",
            "-ni", "-dr",
            "-etags", "intrusive,dos,fuzz,brute-force",
            "-severity", severity,
        ]

    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        hits = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                hits.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return ActionResult(
            action_id=action.action_id,
            ok=True,
            summary=f"nuclei raised {len(hits)} detection hypothesis/es on {action.target}",
            raw_output=json.dumps(hits)[:20000],
        )
